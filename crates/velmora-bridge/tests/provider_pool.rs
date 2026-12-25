mod nntp_support;

use nntp_support::*;
use velmora_bridge::fetch::ColdFetch;
use velmora_bridge::*;

const PLAIN_LEN: usize = 1_500_000;
const DAY_SECS: u32 = 86_400;

async fn pool_rig(n: usize) -> Rig {
    const NAMES: [&str; 3] = ["bb0", "bb1", "bb2"];
    let specs: Vec<Spec> = (0..n)
        .map(|i| Spec {
            backbone: NAMES[i],
            post: true,
            max_conns: 2,
        })
        .collect();
    rig(&specs).await
}

impl Rig {
    fn set_priorities(&mut self, priorities: &[u8]) {
        for (p, priority) in self.bridge.cfg.providers.iter_mut().zip(priorities) {
            p.priority = *priority;
        }
    }

    async fn posted_on(&mut self, n: u8, to: &[usize]) -> (Seeded, Vec<ArticleRow>) {
        let s = self.seed(n, &marked_plaintext(PLAIN_LEN)).await;
        let tiers: Vec<u8> = self
            .bridge
            .cfg
            .providers
            .iter()
            .map(|p| p.priority)
            .collect();
        for p in self.bridge.cfg.providers.iter_mut().skip(1) {
            p.priority = u8::MAX;
        }
        let plan = self.post(&s).await;
        self.set_priorities(&tiers);
        assert!(plan.iter().all(|a| a.provider_id.as_deref() == Some("p0")));
        for &i in to {
            self.propagate(&s, 0, i).await;
        }
        self.bridge
            .safety
            .delete(&s.extent.safety_key())
            .await
            .unwrap();
        (s, plan)
    }

    async fn fetch(&self, s: &Seeded) -> ColdFetch {
        let extent = self.bridge.catalog.extent(&s.extent);
        self.bridge.fetch_cold(&extent).await.unwrap()
    }

    async fn load(&self, i: usize) -> ProviderLoad {
        let id = format!("p{i}");
        let now = self.bridge.clock.now();
        let all = self.bridge.catalog.provider_load(now).await.unwrap();
        let found = all.into_iter().find(|l| l.provider_id == id);
        found.unwrap_or(ProviderLoad {
            provider_id: id,
            held: 0,
            holders: 0,
            background_holders: 0,
            uses: 0,
            failures: 0,
            cooldowns: 0,
            cooldown_until: UnixMs(0),
            fault: None,
        })
    }

    async fn uses(&self, i: usize) -> u64 {
        self.load(i).await.uses
    }

    async fn cooling(&self, i: usize) -> bool {
        self.load(i).await.cooldown_until > self.bridge.clock.now()
    }

    fn unplug(&mut self, i: usize) -> u16 {
        let dead = DeadPort::reserve();
        let port = core::mem::replace(&mut self.bridge.cfg.providers[i].port, dead.port());
        self.dead_ports.push(dead);
        port
    }
}

#[tokio::test]
async fn an_unplugged_port_refuses_and_stays_taken() {
    let mut rig = pool_rig(1).await;
    rig.unplug(0);
    let dead = ("127.0.0.1", rig.bridge.cfg.providers[0].port);

    let refused = tokio::net::TcpStream::connect(dead).await.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    let taken = std::net::TcpListener::bind(dead).unwrap_err();
    assert_eq!(taken.kind(), std::io::ErrorKind::AddrInUse);
}

#[tokio::test]
async fn reads_follow_priority() {
    let mut rig = pool_rig(2).await;
    let (s, _) = rig.posted_on(1, &[1]).await;

    rig.set_priorities(&[1, 0]);
    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before.0);
    assert_eq!(rig.uses(1).await, before.1 + 1);

    rig.set_priorities(&[0, 1]);
    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before.0 + 1);
    assert_eq!(rig.uses(1).await, before.1);

    rig.bridge.cfg.providers[0].enabled = false;
    let before = rig.uses(0).await;
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before);
}

#[tokio::test]
async fn reads_spread_inside_a_tier() {
    let mut rig = pool_rig(3).await;
    let (s, _) = rig.posted_on(2, &[1, 2]).await;
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;

    let mut busy = Vec::new();
    for i in [0, 1] {
        let p = &rig.bridge.cfg.providers[i];
        let permit = catalog.acquire_permit(p, PermitClass::Read, "t", now);
        busy.push(permit.await.unwrap().expect("free slot"));
    }
    let before = rig.uses(2).await;
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(2).await, before + 1);
    for permit in &busy {
        catalog.release_permit(permit).await.unwrap();
    }

    let before = [rig.uses(0).await, rig.uses(1).await, rig.uses(2).await];
    for _ in 0..9 {
        assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    }
    let after = [rig.uses(0).await, rig.uses(1).await, rig.uses(2).await];
    let total: u64 = (0..3).map(|i| after[i] - before[i]).sum();
    assert_eq!(total, 9);
    let most = (0..3).map(|i| after[i]).max().unwrap();
    let least = (0..3).map(|i| after[i]).min().unwrap();
    assert!(most - least <= 1, "uneven: {before:?} -> {after:?}");
}

#[tokio::test]
async fn article_missing_on_one_provider_is_read_from_the_next() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let (s, plan) = rig.posted_on(3, &[1]).await;
    rig.servers[0].hide(&plan[1].message_id).await;

    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before.0 + 1);
    assert_eq!(rig.uses(1).await, before.1 + 1);
    assert_eq!(rig.load(0).await.failures, 0);

    rig.servers[1].hide(&plan[1].message_id).await;
    assert_eq!(rig.fetch(&s).await, ColdFetch::Unavailable);
    assert_eq!(rig.load(0).await.failures, 0);
    assert_eq!(rig.load(1).await.failures, 0);
}

#[tokio::test]
async fn reads_skip_a_provider_past_its_retention() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    rig.bridge.cfg.providers[0].retention_days = Some(10);
    let (s, _) = rig.posted_on(4, &[1]).await;

    rig.bridge.clock.advance_secs(9 * DAY_SECS);
    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(
        (rig.uses(0).await, rig.uses(1).await),
        (before.0 + 1, before.1)
    );

    rig.bridge.clock.advance_secs(2 * DAY_SECS);
    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(
        (rig.uses(0).await, rig.uses(1).await),
        (before.0, before.1 + 1)
    );

    rig.bridge.cfg.providers[1].backbone = "bb0".to_string();
    let lease = rig.claim(&s, OutboxStage::Verify).await;
    let job = rig.job(&s).await;
    let before = (rig.uses(0).await, rig.uses(1).await);
    rig.bridge.verify_stage(&lease, &job).await;
    assert_eq!(
        (rig.uses(0).await, rig.uses(1).await),
        (before.0, before.1 + 1)
    );
    let seen = rig.bridge.catalog.verifications(&s.extent);
    assert_eq!(seen.last().unwrap().provider_id, "p1");
}

#[tokio::test]
async fn article_past_every_retention_is_still_asked_for() {
    let mut rig = pool_rig(2).await;
    rig.bridge.cfg.providers[0].retention_days = Some(10);
    rig.bridge.cfg.providers[1].retention_days = Some(5);
    let (s, _) = rig.posted_on(21, &[]).await;
    rig.bridge.clock.advance_secs(11 * DAY_SECS);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
}

#[tokio::test]
async fn login_refused_over_the_limit_is_no_slot_not_a_fault() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let (s, _) = rig.posted_on(22, &[]).await;
    let to_post = rig.seed(23, &marked_plaintext(PLAIN_LEN)).await;

    rig.servers[0].set_limit_reply_482(true).await;
    let addr = rig.servers[0].addr();
    let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
    let held = [dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()];

    assert_eq!(rig.fetch(&s).await, ColdFetch::Busy);
    let attempts = rig.bridge.catalog.outbox(&to_post.extent).attempts;
    assert!(matches!(
        rig.run_post(&to_post).await,
        JobOutcome::Retry { .. }
    ));
    let outbox = rig.bridge.catalog.outbox(&to_post.extent);
    assert_eq!(outbox.attempts, attempts);
    assert_eq!(rig.servers[1].posted_count().await, 0);
    let load = rig.load(0).await;
    assert_eq!((load.failures, load.cooldown_until), (0, UnixMs(0)));

    for client in held {
        client.quit().await;
    }
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
}

#[tokio::test]
async fn login_refused_for_the_address_limit_is_no_slot_not_a_fault() {
    for reply in [
        "502 max number of simultaneous IPs (3) reached",
        "502 (max number of simultaneous IP addresses reached: 4)",
        "482 Already connected from different IP",
        "481 Exceeded maximum number of connections per user",
        "481 exceeded MAXIMUM number of connections (20)",
        "482 Too many connected hosts",
        "502 Too many sessions for user",
        "502 Session limit reached",
        "502 Too many connects",
        "502 Too many connections for your login",
        "481 Too many simultaneous logins",
        "502 Too many connections, temporarily blocked",
        "400 Too many connections",
    ] {
        let mut rig = pool_rig(2).await;
        rig.set_priorities(&[0, 1]);
        let (s, _) = rig.posted_on(22, &[]).await;
        let to_post = rig.seed(23, &marked_plaintext(PLAIN_LEN)).await;

        rig.servers[0].set_limit_reply(Some(reply)).await;
        let addr = rig.servers[0].addr();
        let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
        let held = [dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()];

        for _ in 0..5 {
            assert_eq!(rig.fetch(&s).await, ColdFetch::Busy, "{reply}");
            let outcome = rig.run_post(&to_post).await;
            assert!(matches!(outcome, JobOutcome::Retry { .. }), "{reply}");
            rig.bridge.clock.advance_secs(120);
        }
        let outbox = rig.bridge.catalog.outbox(&to_post.extent);
        assert_eq!((outbox.attempts, &outbox.last_error), (0, &None), "{reply}");
        assert_eq!(rig.servers[1].posted_count().await, 0, "{reply}");
        let load = rig.load(0).await;
        assert_eq!(
            (load.failures, load.cooldowns, load.cooldown_until),
            (0, 0, UnixMs(0)),
            "{reply}"
        );
        assert_eq!(rig.bridge.nntp.live(), 0, "{reply}");

        for client in held {
            client.quit().await;
        }
        assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
        assert_eq!(rig.run_post(&to_post).await, JobOutcome::Ack);
    }
}

#[tokio::test]
async fn login_refused_for_the_account_is_a_strike_and_the_work_moves_on() {
    for reply in [
        "502 Access denied: quota exceeded, see your account page",
        "502 Access denied: block quota exceeded",
        "502 Account suspended",
        "502",
        "482 Authentication rejected",
        "481 Authentication failed",
        "502 Download limit exceeded",
        "502 Quota exceeded, closing connection",
        "481 Invalid login; max attempts exceeded, connection closed",
        "502 Block exhausted (unlimited connections plan)",
    ] {
        let mut rig = pool_rig(2).await;
        rig.set_priorities(&[0, 1]);
        let (s, _) = rig.posted_on(22, &[1]).await;
        let to_post = rig.seed(23, &marked_plaintext(PLAIN_LEN)).await;
        let had = rig.servers[1].posted_count().await;

        rig.servers[0].set_limit_reply(Some(reply)).await;
        let addr = rig.servers[0].addr();
        let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
        let held = [dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()];

        assert_eq!(rig.run_post(&to_post).await, JobOutcome::Ack, "{reply}");
        let plan = rig.bridge.catalog.articles(&to_post.extent).await.unwrap();
        assert!(!plan.is_empty(), "{reply}");
        for row in &plan {
            assert_eq!(row.state, ArticleState::Posted, "{reply}");
            assert_eq!(row.provider_id.as_deref(), Some("p1"), "{reply}");
        }
        assert_eq!(
            rig.servers[1].posted_count().await,
            had + plan.len(),
            "{reply}"
        );
        let load = rig.load(0).await;
        assert_eq!(
            (load.failures, load.fault, load.healthy()),
            (1, Some(ProviderFault::LoginRefused), false),
            "{reply}"
        );

        let asked = rig.bridge.nntp.dials_to("p0");
        assert_eq!(
            rig.fetch(&s).await,
            ColdFetch::Filled(s.cipher.clone()),
            "{reply}"
        );
        assert_eq!(rig.bridge.nntp.dials_to("p0"), asked + 1, "{reply}");
        assert_eq!(rig.load(0).await.failures, 2, "{reply}");

        assert_eq!(
            rig.fetch(&s).await,
            ColdFetch::Filled(s.cipher.clone()),
            "{reply}"
        );
        let now = rig.bridge.clock.now();
        let load = rig.load(0).await;
        assert!(load.cooldown_until > now, "{reply}");
        assert_eq!(load.fault, Some(ProviderFault::LoginRefused), "{reply}");
        let asked = rig.bridge.nntp.dials_to("p0");
        assert_eq!(
            rig.fetch(&s).await,
            ColdFetch::Filled(s.cipher.clone()),
            "{reply}"
        );
        assert_eq!(rig.bridge.nntp.dials_to("p0"), asked, "{reply}");
        assert_eq!(rig.bridge.nntp.live(), 0, "{reply}");

        rig.servers[0].set_limit_reply(None).await;
        for client in held {
            client.quit().await;
        }
        rig.bridge.clock.advance_secs(61);
        assert_eq!(
            rig.fetch(&s).await,
            ColdFetch::Filled(s.cipher.clone()),
            "{reply}"
        );
        let load = rig.load(0).await;
        assert_eq!((load.healthy(), load.fault), (true, None), "{reply}");
    }
}

#[tokio::test]
async fn a_refused_account_next_to_a_busy_provider_still_waits_for_the_tier() {
    let mut rig = pool_rig(3).await;
    rig.set_priorities(&[0, 0, 1]);
    let to_post = rig.seed(23, &marked_plaintext(PLAIN_LEN)).await;

    rig.servers[0]
        .set_limit_reply(Some("502 Account suspended"))
        .await;
    let held: Vec<_> = {
        let mut held = Vec::new();
        for server in &rig.servers[..2] {
            let addr = server.addr();
            let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
            held.push(dial(&cfg).await.unwrap());
            held.push(dial(&cfg).await.unwrap());
        }
        held
    };

    let outcome = rig.run_post(&to_post).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    assert_eq!(rig.bridge.catalog.outbox(&to_post.extent).attempts, 0);
    assert_eq!(rig.servers[2].posted_count().await, 0);
    let (refused, busy) = (rig.load(0).await, rig.load(1).await);
    assert_eq!(
        (refused.failures, refused.fault),
        (1, Some(ProviderFault::LoginRefused))
    );
    assert_eq!((busy.failures, busy.fault), (0, None));
    for client in held {
        client.quit().await;
    }
}

#[tokio::test]
async fn reads_leave_a_provider_that_cools_for_a_refused_login_alone() {
    let rig = {
        let mut rig = pool_rig(1).await;
        let (s, _) = rig.posted_on(31, &[]).await;
        (rig, s)
    };
    let (rig, s) = rig;
    rig.servers[0]
        .set_limit_reply(Some("502 Account suspended"))
        .await;
    let addr = rig.servers[0].addr();
    let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
    let held = [dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()];

    for strike in 1..=3 {
        assert!(!rig.cooling(0).await);
        let asked = rig.bridge.nntp.dials_to("p0");
        assert_eq!(rig.fetch(&s).await, ColdFetch::Interrupted);
        assert_eq!(rig.bridge.nntp.dials_to("p0"), asked + 1, "strike {strike}");
    }
    assert!(rig.cooling(0).await);
    let asked = rig.bridge.nntp.dials_to("p0");
    for _ in 0..10 {
        assert_eq!(rig.fetch(&s).await, ColdFetch::Interrupted);
    }
    assert_eq!(rig.bridge.nntp.dials_to("p0"), asked);
    for client in held {
        client.quit().await;
    }

    for (fault, probed) in [
        (ProviderFault::LoginRefused, false),
        (ProviderFault::ConnectRefused, true),
        (ProviderFault::SessionFailed, true),
    ] {
        let mut rig = pool_rig(1).await;
        let (s, _) = rig.posted_on(32, &[]).await;
        let now = rig.bridge.clock.now();
        for _ in 0..3 {
            let failed = rig.bridge.catalog.provider_failed("p0", fault, now);
            failed.await.unwrap();
        }
        assert!(rig.cooling(0).await);
        let asked = rig.bridge.nntp.dials_to("p0");
        let got = rig.fetch(&s).await;
        let dials = rig.bridge.nntp.dials_to("p0") - asked;
        if probed {
            assert_eq!((got, dials), (ColdFetch::Filled(s.cipher.clone()), 1));
        } else {
            assert_eq!((got, dials), (ColdFetch::Interrupted, 0), "{fault:?}");
        }
    }
}

#[tokio::test]
async fn a_provider_with_no_address_left_is_asked_last() {
    let mut rig = pool_rig(2).await;
    let (s, _) = rig.posted_on(2, &[1]).await;
    rig.bridge.cfg.providers[0].max_conns = 8;
    rig.bridge.cfg.providers[0].max_ips = Some(1);
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;
    let mut busy = Vec::new();
    for i in [0, 1] {
        let p = &rig.bridge.cfg.providers[i];
        let permit = catalog.acquire_permit(p, PermitClass::Read, "t", now);
        busy.push(permit.await.unwrap().expect("free slot"));
    }
    let (refused, before) = (catalog.permit_refusals.get(), rig.uses(1).await);

    for n in 1..=3 {
        assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
        assert_eq!(rig.uses(1).await, before + n);
    }
    assert_eq!(catalog.permit_refusals.get(), refused);

    catalog.release_permit(&busy[0]).await.unwrap();
    let before = rig.uses(0).await;
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before + 1);
}

#[tokio::test]
async fn a_481_without_a_connection_limit_is_a_failed_login() {
    for reply in ["481 Authentication failed", "481 Too many bad logins"] {
        let mut rig = pool_rig(2).await;
        rig.set_priorities(&[0, 1]);
        let (s, _) = rig.posted_on(24, &[1]).await;
        rig.servers[0].set_limit_reply(Some(reply)).await;
        let addr = rig.servers[0].addr();
        let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
        let _held = [dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()];

        for strike in 1..=3u32 {
            assert!(!rig.cooling(0).await, "{reply}");
            assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
            let load = rig.load(0).await;
            assert_eq!(load.failures + 3 * load.cooldowns, strike, "{reply}");
        }
        assert!(rig.cooling(0).await, "{reply}");
    }
}

#[tokio::test]
async fn two_reads_at_once_are_two_addresses() {
    for max_ips in [Some(1), None] {
        let mut rig = pool_rig(1).await;
        let (s, _) = rig.posted_on(25, &[]).await;
        rig.bridge.cfg.providers[0].max_conns = 4;
        rig.bridge.cfg.providers[0].max_ips = max_ips;
        rig.bridge.catalog.granted.borrow_mut().clear();

        let (first, second) = tokio::join!(rig.fetch(&s), rig.fetch(&s));

        let filled = ColdFetch::Filled(s.cipher.clone());
        let busy = [&first, &second]
            .iter()
            .filter(|got| ***got == ColdFetch::Busy)
            .count();
        let served = [&first, &second]
            .iter()
            .filter(|got| ***got == filled)
            .count();
        let expected = if max_ips.is_some() { (1, 1) } else { (2, 0) };
        assert_eq!((served, busy), expected, "max_ips {max_ips:?}");
        let granted = rig.bridge.catalog.granted.borrow();
        let names: std::collections::BTreeSet<&str> =
            granted.iter().map(|(_, holder)| holder.as_str()).collect();
        assert_eq!(names.len(), served, "{granted:?}");
        assert!(names.iter().all(|name| name.starts_with("get:")));
        assert_eq!(rig.bridge.nntp.live(), 0);
    }
}

#[tokio::test]
async fn a_provider_with_no_address_left_for_jobs_is_asked_last_by_jobs() {
    let mut rig = pool_rig(2).await;
    let (s, _) = rig.posted_on(3, &[1]).await;
    rig.bridge.cfg.providers[0].max_conns = 8;
    rig.bridge.cfg.providers[0].max_ips = Some(2);
    rig.bridge.cfg.post_sockets = 1;
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;
    let p0 = &rig.bridge.cfg.providers[0];
    let job = catalog.acquire_permit(p0, PermitClass::Background, "job:other", now);
    job.await.unwrap().expect("free slot");
    let load = rig.load(0).await;
    assert_eq!((load.holders, load.background_holders), (1, 1));
    let refused = catalog.permit_refusals.get();
    let on_first = rig.servers[0].posted_count().await;

    let before = rig.uses(0).await;
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before + 1);

    let to_post = rig.seed(4, &marked_plaintext(PLAIN_LEN)).await;
    let plan = rig.post(&to_post).await;
    assert!(plan.iter().all(|a| a.provider_id.as_deref() == Some("p1")));
    assert_eq!(rig.servers[0].posted_count().await, on_first);
    assert_eq!(catalog.permit_refusals.get(), refused);
}

#[tokio::test]
async fn provider_cools_down_after_repeated_failures_and_recovers() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let (s, _) = rig.posted_on(5, &[1]).await;
    let port = rig.unplug(0);

    for strike in 1..=3u32 {
        assert!(!rig.cooling(0).await);
        let before = rig.uses(0).await;
        assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
        assert_eq!(rig.uses(0).await, before + 1, "strike {strike}");
    }
    let start = rig.bridge.clock.now();
    let load = rig.load(0).await;
    assert_eq!(load.cooldown_until, start.plus_secs(60));
    assert_eq!(rig.load(1).await.failures, 0);

    let before = rig.uses(0).await;
    rig.bridge.clock.advance_secs(59);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before);

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.uses(0).await, before + 1);
    let now = rig.bridge.clock.now();
    assert_eq!(rig.load(0).await.cooldown_until, now.plus_secs(120));

    rig.bridge.cfg.providers[0].port = port;
    rig.bridge.clock.advance_secs(120);
    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(
        (rig.uses(0).await, rig.uses(1).await),
        (before.0 + 1, before.1)
    );
    let load = rig.load(0).await;
    assert_eq!(
        (load.failures, load.cooldowns, load.cooldown_until),
        (0, 0, UnixMs(0))
    );
}

#[tokio::test]
async fn read_while_the_only_source_cools_is_retryable() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let (s, _) = rig.posted_on(6, &[]).await;
    let port = rig.unplug(0);
    for _ in 0..3 {
        assert_eq!(rig.fetch(&s).await, ColdFetch::Interrupted);
    }
    assert!(rig.cooling(0).await);
    let before = rig.uses(0).await;
    assert_eq!(rig.fetch(&s).await, ColdFetch::Interrupted);
    assert_eq!(rig.uses(0).await, before);

    rig.bridge.cfg.providers[0].port = port;
    rig.bridge.clock.advance_secs(60);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
}

#[tokio::test]
async fn read_tries_the_soonest_cooling_provider_when_all_cool() {
    let mut rig = pool_rig(2).await;
    let (s, _) = rig.posted_on(24, &[]).await;
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;
    for at in [0, 0, 0, 60] {
        let failed = catalog.provider_failed("p1", ProviderFault::SessionFailed, now.plus_secs(at));
        failed.await.unwrap();
    }
    rig.bridge.clock.set(now.plus_secs(100));
    for _ in 0..3 {
        let failed =
            catalog.provider_failed("p0", ProviderFault::SessionFailed, now.plus_secs(100));
        failed.await.unwrap();
    }
    assert!(rig.cooling(0).await && rig.cooling(1).await);
    assert!(rig.load(0).await.cooldown_until < rig.load(1).await.cooldown_until);

    let before = (rig.uses(0).await, rig.uses(1).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(
        (rig.uses(0).await, rig.uses(1).await),
        (before.0 + 1, before.1)
    );
}

#[tokio::test]
async fn cooling_provider_past_its_retention_is_not_waited_for() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let (s, plan) = rig.posted_on(12, &[1]).await;
    rig.servers[1].hide(&plan[0].message_id).await;
    rig.bridge.cfg.providers[0].retention_days = Some(10);
    rig.bridge.clock.advance_secs(11 * DAY_SECS);
    let now = rig.bridge.clock.now();
    for _ in 0..3 {
        let failed = rig
            .bridge
            .catalog
            .provider_failed("p0", ProviderFault::SessionFailed, now);
        failed.await.unwrap();
    }
    assert!(rig.cooling(0).await);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Unavailable);

    rig.bridge.cfg.providers[0].retention_days = Some(12);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Interrupted);
}

#[tokio::test]
async fn posting_follows_priority() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[1, 0]);
    let s = rig.seed(7, &marked_plaintext(PLAIN_LEN)).await;
    let plan = rig.post(&s).await;
    assert!(plan.iter().all(|a| a.provider_id.as_deref() == Some("p1")));
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    assert_eq!(rig.servers[0].posted_count().await, 0);
}

#[tokio::test]
async fn post_fails_over_with_the_same_message_ids() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let s = rig.seed(8, &marked_plaintext(PLAIN_LEN)).await;

    rig.servers[0].set_posting_allowed(false).await;
    rig.servers[1].set_posting_allowed(false).await;
    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));
    let planned = rig.plan(&s).await;
    assert!(planned.len() >= 2);
    assert!(planned.iter().all(|a| a.state == ArticleState::Planned));
    let ids = |rows: &[ArticleRow]| -> Vec<String> {
        rows.iter().map(|a| a.message_id.clone()).collect()
    };

    rig.servers[1].set_posting_allowed(true).await;
    rig.bridge.clock.advance_secs(3600);
    let plan = rig.post(&s).await;
    assert_eq!(ids(&plan), ids(&planned));
    for (after, before) in plan.iter().zip(&planned) {
        assert_eq!(after.headers, before.headers);
        assert_eq!(after.state, ArticleState::Posted);
        assert_eq!(after.provider_id.as_deref(), Some("p1"));
    }
    let wanted: Vec<&str> = plan.iter().map(|a| a.message_id.as_str()).collect();
    assert_eq!(rig.servers[1].posted_count_for(&wanted).await, plan.len());
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    assert_eq!(rig.servers[0].posted_count().await, 0);
    assert_eq!(rig.load(0).await.failures, 0);
}

async fn planned_then_peered_to_p1(rig: &mut Rig, s: &Seeded) -> Vec<ArticleRow> {
    rig.set_priorities(&[0, 1]);
    rig.servers[1].set_posting_allowed(false).await;
    rig.servers[0].set_stat_lag(true).await;
    rig.servers[0].drop_next_posts(usize::MAX / 2).await;
    assert!(matches!(rig.run_post(s).await, JobOutcome::Retry { .. }));
    rig.servers[0].drop_next_posts(0).await;
    rig.servers[0].set_stat_lag(false).await;
    let planned = rig.plan(s).await;
    assert!(planned.iter().all(|a| a.state == ArticleState::Planned));

    let mut peer = rig.raw_client(1).await;
    rig.servers[1].set_posting_allowed(true).await;
    for row in &planned {
        let article = render(&planned, row, &s.cipher, false);
        peer.post_article(&row.message_id, &article).await.unwrap();
    }
    peer.quit().await;
    assert_eq!(rig.servers[1].posted_count().await, planned.len());
    planned
}

#[tokio::test]
async fn duplicate_on_the_failover_provider_confirms() {
    let mut rig = pool_rig(2).await;
    let s = rig.seed(9, &marked_plaintext(PLAIN_LEN)).await;
    let planned = planned_then_peered_to_p1(&mut rig, &s).await;
    let on_p0 = rig.servers[0].posted_count().await;

    rig.servers[0].set_stat_lag(true).await;
    rig.servers[0].set_posting_allowed(false).await;
    rig.bridge.clock.advance_secs(3600);
    let plan = rig.post(&s).await;
    for (after, before) in plan.iter().zip(&planned) {
        assert_eq!(after.message_id, before.message_id);
        assert_eq!(after.state, ArticleState::Posted);
        assert_eq!(after.provider_id.as_deref(), Some("p1"));
    }
    assert_eq!(rig.servers[1].posted_count().await, planned.len());
    assert_eq!(rig.servers[0].posted_count().await, on_p0);
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!(outbox.stage, OutboxStage::Verify);
}

#[tokio::test]
async fn failover_after_an_unknown_post_looks_the_article_up_first() {
    let mut rig = pool_rig(2).await;
    let s = rig.seed(13, &marked_plaintext(PLAIN_LEN)).await;
    let planned = planned_then_peered_to_p1(&mut rig, &s).await;
    let on_p0 = rig.servers[0].posted_count().await;

    rig.servers[1].set_posting_allowed(false).await;
    rig.unplug(0);
    rig.bridge.clock.advance_secs(3600);
    let plan = rig.post(&s).await;
    for (after, before) in plan.iter().zip(&planned) {
        assert_eq!(after.message_id, before.message_id);
        assert_eq!(after.headers, before.headers);
        assert_eq!(after.state, ArticleState::Posted);
        assert_eq!(after.provider_id.as_deref(), Some("p1"));
    }
    assert_eq!(rig.servers[1].posted_count().await, planned.len());
    assert_eq!(rig.servers[0].posted_count().await, on_p0);
    assert_eq!(rig.load(0).await.failures, 2);
}

#[tokio::test]
async fn failover_posts_only_what_is_still_planned() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let s = rig.seed(10, &marked_plaintext(PLAIN_LEN)).await;
    rig.servers[0].set_posting_allowed(false).await;
    rig.servers[1].set_posting_allowed(false).await;
    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));
    let planned = rig.plan(&s).await;
    assert!(planned.len() >= 2);

    let first = &planned[0];
    let mut peer = rig.raw_client(0).await;
    rig.servers[0].set_posting_allowed(true).await;
    let article = render(&planned, first, &s.cipher, false);
    peer.post_article(&first.message_id, &article)
        .await
        .unwrap();
    peer.quit().await;
    rig.servers[0].set_posting_allowed(false).await;
    rig.servers[1].set_posting_allowed(true).await;

    rig.bridge.clock.advance_secs(3600);
    let plan = rig.post(&s).await;
    assert!(plan.iter().all(|a| a.state == ArticleState::Posted));
    assert_eq!(rig.servers[0].posted_count().await, 1);
    let on_p1 = rig.servers[1].posted_count().await;
    let by_p1 = plan
        .iter()
        .filter(|a| a.provider_id.as_deref() == Some("p1"))
        .count();
    assert_eq!(on_p1, by_p1);
    assert!(on_p1 == plan.len() || on_p1 == plan.len() - 1);
}

#[tokio::test]
async fn posting_spreads_inside_a_tier() {
    let rig = pool_rig(2).await;
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;
    let p0 = &rig.bridge.cfg.providers[0];
    for _ in 0..2 {
        let permit = catalog.acquire_permit(p0, PermitClass::Read, "t", now);
        permit.await.unwrap().expect("free slot");
    }
    let s = rig.seed(8, &marked_plaintext(PLAIN_LEN)).await;
    let plan = rig.post(&s).await;
    assert!(plan.iter().all(|a| a.provider_id.as_deref() == Some("p1")));
    assert_eq!(rig.servers[0].posted_count().await, 0);
}

#[tokio::test]
async fn post_passes_over_a_tier_member_without_a_permit() {
    let mut rig = pool_rig(2).await;
    rig.bridge.cfg.providers[0].max_conns = 3;
    rig.bridge.cfg.providers[1].max_conns = 1;
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;
    let (p0, p1) = (&rig.bridge.cfg.providers[0], &rig.bridge.cfg.providers[1]);
    for _ in 0..4 {
        let permit = catalog.acquire_permit(p1, PermitClass::Read, "t", now);
        let permit = permit.await.unwrap().expect("free slot");
        catalog.release_permit(&permit).await.unwrap();
    }
    for _ in 0..2 {
        let permit = catalog.acquire_permit(p0, PermitClass::Background, "t", now);
        permit.await.unwrap().expect("free slot");
    }

    let s = rig.seed(9, &marked_plaintext(PLAIN_LEN)).await;
    let plan = rig.post(&s).await;
    assert!(plan.iter().all(|a| a.provider_id.as_deref() == Some("p1")));
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    assert_eq!(rig.servers[0].posted_count().await, 0);
}

#[tokio::test]
async fn post_does_not_drop_a_tier_when_the_top_one_is_busy() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let now = rig.bridge.clock.now();
    let p0 = &rig.bridge.cfg.providers[0];
    for _ in 0..2 {
        let permit = rig
            .bridge
            .catalog
            .acquire_permit(p0, PermitClass::Read, "t", now);
        permit.await.unwrap().expect("free slot");
    }
    let s = rig.seed(10, &marked_plaintext(PLAIN_LEN)).await;
    let attempts = rig.bridge.catalog.outbox(&s.extent).attempts;
    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));
    assert_eq!(rig.bridge.catalog.outbox(&s.extent).attempts, attempts);
    assert_eq!(rig.servers[0].posted_count().await, 0);
    assert_eq!(rig.servers[1].posted_count().await, 0);
}

#[tokio::test]
async fn failover_stays_in_a_tier_that_is_only_busy() {
    let mut rig = pool_rig(3).await;
    rig.set_priorities(&[0, 0, 1]);
    rig.servers[0].set_posting_allowed(false).await;
    let now = rig.bridge.clock.now();
    let p1 = &rig.bridge.cfg.providers[1];
    for _ in 0..2 {
        let permit = rig
            .bridge
            .catalog
            .acquire_permit(p1, PermitClass::Read, "t", now);
        permit.await.unwrap().expect("free slot");
    }
    let s = rig.seed(12, &marked_plaintext(PLAIN_LEN)).await;
    let attempts = rig.bridge.catalog.outbox(&s.extent).attempts;
    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));
    assert_eq!(rig.bridge.catalog.outbox(&s.extent).attempts, attempts);
    for server in &rig.servers {
        assert_eq!(server.posted_count().await, 0);
    }
    assert!(rig.uses(0).await > 0, "p0 was not tried");
    assert_eq!(rig.uses(2).await, 0);
}

async fn refuse_logins(
    rig: &Rig,
    i: usize,
    reply: &'static str,
) -> [velmora::nntp::NntpClient<velmora::transports::NativeTlsTransport>; 2] {
    rig.servers[i].set_limit_reply(Some(reply)).await;
    let addr = rig.servers[i].addr();
    let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
    [dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()]
}

impl Rig {
    async fn rerun_post(&self, s: &Seeded) -> JobOutcome {
        self.bridge.catalog.edit(&s.extent, |e| {
            e.outbox.next_at = UnixMs(0);
            e.outbox.lease_until = None;
        });
        self.run_post(s).await
    }
}

#[tokio::test]
async fn a_lasting_refusal_never_spends_an_attempt() {
    let mut rig = pool_rig(1).await;
    let s = rig.seed(41, &marked_plaintext(PLAIN_LEN)).await;
    rig.bridge.cfg.providers[0].max_conns = 4;
    let held = refuse_logins(&rig, 0, "502 Account suspended").await;

    let nntp = &rig.bridge.nntp;
    let mut dials = Vec::new();
    for _ in 0..3 {
        assert!(!rig.cooling(0).await);
        let before = nntp.dials_to("p0");
        let outcome = rig.rerun_post(&s).await;
        assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
        dials.push(nntp.dials_to("p0") - before);
    }
    assert_eq!(dials, [3, 1, 1]);
    assert!(rig.cooling(0).await);
    assert_eq!(nntp.live(), 0);

    let before = nntp.dials_to("p0");
    let mut probes = 0;
    for _ in 0..200 {
        probes += usize::from(!rig.cooling(0).await);
        let outcome = rig.rerun_post(&s).await;
        assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
        rig.bridge.clock.advance_secs(3600);
    }
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!((outbox.attempts, &outbox.last_error), (0, &None));
    assert_eq!(nntp.dials_to("p0") - before, probes);
    assert!((30..=44).contains(&probes), "{probes}");
    assert_eq!(rig.load(0).await.fault, Some(ProviderFault::LoginRefused));

    rig.servers[0].set_limit_reply(None).await;
    for client in held {
        client.quit().await;
    }
    rig.bridge.clock.advance_secs(6 * 3600);
    assert_eq!(rig.rerun_post(&s).await, JobOutcome::Ack);
    let plan = rig.bridge.catalog.articles(&s.extent).await.unwrap();
    assert!(plan.iter().all(|a| a.state == ArticleState::Posted));
    let load = rig.load(0).await;
    assert_eq!((load.healthy(), load.fault), (true, None));
}

fn behind_a_dead_proxy(rig: &mut Rig, i: usize) {
    rig.bridge.cfg.providers[i].proxies = vec![serde_json::from_value(serde_json::json!({
        "host": "proxy.example", "port": 1080, "user": "proxy-login", "pass": "proxy-secret"
    }))
    .unwrap()];
}

#[tokio::test]
async fn a_dead_proxy_never_spends_an_attempt() {
    let mut rig = pool_rig(1).await;
    let s = rig.seed(43, &marked_plaintext(PLAIN_LEN)).await;
    behind_a_dead_proxy(&mut rig, 0);
    let nntp = &rig.bridge.nntp;
    let sessions = nntp.connects();

    for _ in 0..3 {
        assert!(!rig.cooling(0).await);
        let outcome = rig.rerun_post(&s).await;
        assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    }
    assert!(rig.cooling(0).await);
    let load = rig.load(0).await;
    assert_eq!(
        (load.healthy(), load.fault),
        (false, Some(ProviderFault::ProxyFailed))
    );

    let before = nntp.dials_to("p0");
    let mut probes = 0;
    for _ in 0..200 {
        probes += usize::from(!rig.cooling(0).await);
        let outcome = rig.rerun_post(&s).await;
        assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
        rig.bridge.clock.advance_secs(3600);
    }
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!((outbox.attempts, &outbox.last_error), (0, &None));
    assert_ne!(outbox.stage, OutboxStage::Dead);
    assert_eq!(nntp.dials_to("p0") - before, probes);
    assert!(probes > 0);
    assert_eq!(nntp.connects(), sessions);
    assert_eq!(rig.servers[0].posted_count().await, 0);

    rig.bridge.cfg.providers[0].proxies.clear();
    rig.bridge.clock.advance_secs(3600);
    assert_eq!(rig.rerun_post(&s).await, JobOutcome::Ack);
    let load = rig.load(0).await;
    assert_eq!((load.healthy(), load.fault), (true, None));
}

#[tokio::test]
async fn a_read_goes_past_a_provider_behind_a_dead_proxy() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let (s, _) = rig.posted_on(44, &[1]).await;
    behind_a_dead_proxy(&mut rig, 0);
    assert_eq!(rig.fetch(&s).await, ColdFetch::Filled(s.cipher.clone()));
    assert_eq!(rig.load(0).await.fault, Some(ProviderFault::ProxyFailed));
    assert_eq!(rig.load(1).await.fault, None);
}

#[tokio::test]
async fn only_a_real_failure_next_to_a_refusal_spends_an_attempt() {
    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let s = rig.seed(42, &marked_plaintext(PLAIN_LEN)).await;
    let mut held = Vec::new();
    for i in [0, 1] {
        held.extend(refuse_logins(&rig, i, "502 Account suspended").await);
    }
    let outcome = rig.rerun_post(&s).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!((outbox.attempts, &outbox.last_error), (0, &None));
    for i in [0, 1] {
        let load = rig.load(i).await;
        assert_eq!(
            (load.failures, load.fault),
            (1, Some(ProviderFault::LoginRefused))
        );
    }

    rig.unplug(1);
    let outcome = rig.rerun_post(&s).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!(outbox.attempts, 1);
    assert!(outbox.last_error.is_some());
    assert_eq!(rig.load(1).await.fault, Some(ProviderFault::SessionFailed));
    for client in held {
        client.quit().await;
    }
}

#[tokio::test]
async fn a_refusal_next_to_a_logged_in_socket_is_the_connection_limit() {
    for reply in ["502 Please try again later", "481 Not now", "502"] {
        let mut rig = pool_rig(2).await;
        rig.set_priorities(&[0, 1]);
        let s = rig.seed(43, &marked_plaintext(PLAIN_LEN)).await;
        rig.bridge.cfg.providers[0].max_conns = 4;
        rig.servers[0].set_limit_reply(Some(reply)).await;

        assert_eq!(rig.run_post(&s).await, JobOutcome::Ack, "{reply}");
        assert_eq!(rig.bridge.nntp.dials_to("p0"), 3, "{reply}");
        let plan = rig.bridge.catalog.articles(&s.extent).await.unwrap();
        assert!(plan.len() >= 3, "{reply}");
        for row in &plan {
            assert_eq!(row.state, ArticleState::Posted, "{reply}");
            assert_eq!(row.provider_id.as_deref(), Some("p0"), "{reply}");
        }
        assert_eq!(rig.servers[1].posted_count().await, 0, "{reply}");
        let load = rig.load(0).await;
        assert_eq!((load.failures, load.fault), (0, None), "{reply}");
        assert_eq!(rig.bridge.nntp.live(), 0, "{reply}");
    }

    let mut rig = pool_rig(2).await;
    rig.set_priorities(&[0, 1]);
    let s = rig.seed(44, &marked_plaintext(PLAIN_LEN)).await;
    rig.bridge.cfg.providers[0].max_conns = 4;
    rig.servers[0].set_limit_reply(Some("502")).await;
    let now = rig.bridge.clock.now();
    for _ in 0..2 {
        let failed = rig
            .bridge
            .catalog
            .provider_failed("p0", ProviderFault::SessionFailed, now);
        failed.await.unwrap();
    }
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert_eq!(rig.servers[1].posted_count().await, 0);
    let load = rig.load(0).await;
    assert_eq!((load.healthy(), load.cooldowns), (true, 0));
}

#[tokio::test]
async fn a_refusal_inside_the_round_next_to_a_logged_in_socket_is_the_limit() {
    let mut rig = pool_rig(3).await;
    rig.set_priorities(&[0, 1, 2]);
    let s = rig.seed(45, &marked_plaintext(PLAIN_LEN)).await;
    rig.unplug(0);
    rig.bridge.cfg.providers[1].max_conns = 4;
    rig.servers[1]
        .set_limit_reply(Some("502 Please try again later"))
        .await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.dials_to("p1"), 3);
    let plan = rig.bridge.catalog.articles(&s.extent).await.unwrap();
    assert!(plan.len() >= 3);
    for row in &plan {
        assert_eq!(row.state, ArticleState::Posted);
        assert_eq!(row.provider_id.as_deref(), Some("p1"));
    }
    assert_eq!(rig.servers[2].posted_count().await, 0);
    let load = rig.load(1).await;
    assert_eq!((load.failures, load.fault), (0, None));
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn post_waits_while_every_poster_cools() {
    let mut rig = pool_rig(1).await;
    let port = rig.unplug(0);
    let s = rig.seed(11, &marked_plaintext(PLAIN_LEN)).await;
    for run in 0..3 {
        assert!(!rig.cooling(0).await);
        assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));
        if run < 2 {
            rig.bridge.clock.advance_secs(3600);
        }
    }
    assert!(rig.cooling(0).await);
    let until = rig.load(0).await.cooldown_until;
    rig.bridge.clock.set(until.plus_ms(-30_000));
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.next_at = UnixMs(0);
        e.outbox.lease_until = None;
    });
    let attempts = rig.bridge.catalog.outbox(&s.extent).attempts;
    let uses = rig.uses(0).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Retry { delay_secs: 30 });
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!(outbox.attempts, attempts);
    assert_eq!(outbox.next_at, until);
    assert_eq!(rig.uses(0).await, uses);

    rig.bridge.cfg.providers[0].port = port;
    rig.bridge.clock.set(until);
    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.outbox.lease_until = None);
    let plan = rig.post(&s).await;
    assert!(plan.iter().all(|a| a.state == ArticleState::Posted));
    assert!(!rig.cooling(0).await);
}

#[tokio::test]
async fn a_refusal_inside_the_round_is_no_strike_when_no_socket_ends_well() {
    let mut rig = pool_rig(3).await;
    rig.set_priorities(&[0, 1, 2]);
    let s = rig.seed(46, &marked_plaintext(PLAIN_LEN)).await;
    rig.unplug(0);
    rig.bridge.cfg.providers[1].max_conns = 4;
    rig.servers[1]
        .set_limit_reply(Some("502 Please try again later"))
        .await;
    rig.servers[1].set_posting_allowed(false).await;

    let outcome = rig.run_post(&s).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    assert_eq!(rig.bridge.nntp.dials_to("p1"), 3);
    let load = rig.load(1).await;
    assert_eq!((load.failures, load.fault, load.held), (0, None, 0));
    assert_eq!(rig.bridge.nntp.live(), 0);
}
