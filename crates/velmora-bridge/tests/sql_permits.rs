use std::collections::BTreeSet;

use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::*;

const T0: UnixMs = UnixMs(1_762_992_000_123);
const TTL_MS: i64 = 120_000;
const READ_TTL_MS: i64 = 35_000;

fn provider(id: &str, max_conns: u32) -> ProviderConfig {
    let json = format!(
        "{{\"id\":\"{id}\",\"host\":\"news.example.invalid\",\"port\":563,\"tls\":true,\
         \"user\":\"u\",\"pass\":\"p\",\"backbone\":\"bb\",\"post\":true,\"read\":true,\
         \"max_conns\":{max_conns}}}"
    );
    serde_json::from_str(&json).unwrap()
}

fn catalog() -> SqlCatalog<TestSql> {
    SqlCatalog::new(TestSql::with_schema().unwrap())
}

async fn count(c: &SqlCatalog<TestSql>, sql: &str) -> i64 {
    match c.sql.fixture_query(sql, &[]).await.unwrap()[0][0] {
        SqlValue::Int(n) => n,
        ref other => panic!("not an integer: {other:?}"),
    }
}

async fn held(c: &SqlCatalog<TestSql>, now: UnixMs) -> i64 {
    let sql = format!(
        "SELECT COUNT(*) FROM provider_permits WHERE lease_until >= {}",
        now.0
    );
    count(c, &sql).await
}

async fn acquire(
    c: &SqlCatalog<TestSql>,
    p: &ProviderConfig,
    class: PermitClass,
    now: UnixMs,
) -> Option<Permit> {
    c.acquire_permit(p, class, "holder", now).await.unwrap()
}

#[tokio::test]
async fn seeding_is_idempotent_and_per_provider() {
    let c = catalog();
    let providers = [provider("p1", 3), provider("p2", 1), provider("p0", 0)];
    c.seed_permits(&providers).await.unwrap();
    let p1 = acquire(&c, &providers[0], PermitClass::Read, T0)
        .await
        .unwrap();
    c.seed_permits(&providers).await.unwrap();
    assert_eq!(count(&c, "SELECT COUNT(*) FROM provider_permits").await, 4);
    assert_eq!(held(&c, T0).await, 1);
    assert!(c.renew_permit(&p1, T0).await.unwrap());
    assert!(acquire(&c, &providers[2], PermitClass::Read, T0)
        .await
        .is_none());
    assert!(acquire(&c, &providers[2], PermitClass::Background, T0)
        .await
        .is_none());
    assert_eq!(count(&c, "SELECT COUNT(*) FROM provider_permits").await, 4);
}

#[tokio::test]
async fn permits_never_exceed_max_conns() {
    for max_conns in [1u32, 2, 3, 5] {
        let c = catalog();
        let p = provider("p1", max_conns);
        let other = provider("p2", 1);
        let background_cap = if max_conns >= 2 { max_conns - 1 } else { 1 };
        let mut live: Vec<(Permit, PermitClass)> = Vec::new();
        let mut peak = 0;
        for round in 0..40u32 {
            let now = T0.plus_ms(i64::from(round));
            let class = if round % 3 == 0 {
                PermitClass::Read
            } else {
                PermitClass::Background
            };
            if let Some(permit) = acquire(&c, &p, class, now).await {
                assert!(permit.slot < max_conns);
                assert_eq!(permit.provider, "p1");
                live.push((permit, class));
            } else {
                let background = live
                    .iter()
                    .filter(|(_, k)| *k == PermitClass::Background)
                    .count();
                match class {
                    PermitClass::Read => assert_eq!(live.len(), max_conns as usize),
                    PermitClass::Drill => unreachable!("no drill slot is asked for here"),
                    PermitClass::Background => assert!(
                        live.len() == max_conns as usize
                            || live.iter().filter(|(p, _)| p.slot < background_cap).count()
                                == background_cap as usize,
                        "background refused with {background} of {background_cap} in use"
                    ),
                }
            }
            let slots: BTreeSet<u32> = live.iter().map(|(p, _)| p.slot).collect();
            assert_eq!(slots.len(), live.len(), "one slot handed out twice");
            assert!(live.len() <= max_conns as usize);
            assert_eq!(held(&c, now).await, live.len() as i64);
            for (permit, class) in &live {
                if *class == PermitClass::Background {
                    assert!(
                        permit.slot < background_cap,
                        "background took the read reserve"
                    );
                }
            }
            peak = peak.max(live.len());
            if round % 4 == 3 {
                let (permit, _) = live.remove(0);
                c.release_permit(&permit).await.unwrap();
            }
        }
        assert_eq!(
            peak, max_conns as usize,
            "the schedule never filled the provider"
        );
        assert_eq!(
            count(&c, "SELECT COUNT(*) FROM provider_permits").await,
            i64::from(max_conns)
        );
        assert!(acquire(&c, &other, PermitClass::Read, T0).await.is_some());
    }
}

#[tokio::test]
async fn background_leaves_one_slot_for_reads() {
    let c = catalog();
    let p = provider("p1", 2);
    let job = acquire(&c, &p, PermitClass::Background, T0).await.unwrap();
    assert_eq!(job.slot, 0);
    assert!(acquire(&c, &p, PermitClass::Background, T0).await.is_none());
    let read = acquire(&c, &p, PermitClass::Read, T0).await.unwrap();
    assert_eq!(read.slot, 1);
    assert!(acquire(&c, &p, PermitClass::Read, T0).await.is_none());
    c.release_permit(&job).await.unwrap();
    assert_eq!(
        acquire(&c, &p, PermitClass::Read, T0).await.unwrap().slot,
        0
    );

    let single = provider("solo", 1);
    assert!(acquire(&c, &single, PermitClass::Background, T0)
        .await
        .is_some());
    assert!(acquire(&c, &single, PermitClass::Read, T0).await.is_none());
}

#[tokio::test]
async fn expired_permit_is_reclaimed_and_fenced() {
    let c = catalog();
    let p = provider("p1", 1);
    let stale = acquire(&c, &p, PermitClass::Read, T0).await.unwrap();
    assert_eq!((stale.slot, stale.token), (0, 1));

    let expiry = T0.plus_ms(READ_TTL_MS);
    assert!(acquire(&c, &p, PermitClass::Read, expiry).await.is_none());
    assert!(c.renew_permit(&stale, T0.plus_ms(1000)).await.unwrap());
    let expiry = T0.plus_ms(1000 + READ_TTL_MS);
    assert!(acquire(&c, &p, PermitClass::Read, expiry).await.is_none());

    let after = expiry.plus_ms(1);
    assert!(!c.renew_permit(&stale, after).await.unwrap());

    let owner = acquire(&c, &p, PermitClass::Read, after).await.unwrap();
    assert_eq!((owner.slot, owner.token), (0, 2));
    assert!(!c.renew_permit(&stale, after).await.unwrap());
    c.release_permit(&stale).await.unwrap();
    assert_eq!(held(&c, after).await, 1);
    assert!(acquire(&c, &p, PermitClass::Read, after).await.is_none());
    assert!(c.renew_permit(&owner, after).await.unwrap());

    c.release_permit(&owner).await.unwrap();
    assert_eq!(held(&c, after).await, 0);
    assert!(!c.renew_permit(&owner, after).await.unwrap());
    let next = acquire(&c, &p, PermitClass::Read, after).await.unwrap();
    assert_eq!(next.token, 3);
    c.release_permit(&owner).await.unwrap();
    assert_eq!(held(&c, after).await, 1);
}

#[tokio::test]
async fn a_full_provider_cannot_borrow_from_another() {
    let c = catalog();
    let (p1, p2) = (provider("p1", 2), provider("p2", 2));
    c.seed_permits(&[p1.clone(), p2.clone()]).await.unwrap();
    let a = acquire(&c, &p1, PermitClass::Read, T0).await.unwrap();
    let b = acquire(&c, &p1, PermitClass::Read, T0).await.unwrap();
    assert!(acquire(&c, &p1, PermitClass::Read, T0).await.is_none());
    assert!(acquire(&c, &p1, PermitClass::Background, T0)
        .await
        .is_none());
    assert_eq!((a.token, b.token), (1, 1));
    assert!(c.renew_permit(&a, T0).await.unwrap());
    assert!(c.renew_permit(&b, T0).await.unwrap());
    assert_eq!(held(&c, T0).await, 2);
}

#[tokio::test]
async fn lowered_max_conns_is_obeyed() {
    let c = catalog();
    let wide = provider("p1", 4);
    c.seed_permits(std::slice::from_ref(&wide)).await.unwrap();
    let narrow = provider("p1", 2);
    c.seed_permits(std::slice::from_ref(&narrow)).await.unwrap();
    let mut got = Vec::new();
    while let Some(p) = acquire(&c, &narrow, PermitClass::Read, T0).await {
        got.push(p.slot);
    }
    assert_eq!(got, vec![1, 0]);
}

fn pooled(id: &str, max_conns: u32, pool: &str, pool_max_conns: u32) -> ProviderConfig {
    let mut p = provider(id, max_conns);
    p.pool = Some(pool.into());
    p.pool_max_conns = Some(pool_max_conns);
    p
}

#[tokio::test]
async fn pool_shared_permits_never_exceed_the_pool_limit() {
    const POOL_MAX: u32 = 4;
    let c = catalog();
    let accounts = [
        pooled("a", 3, "bundle", POOL_MAX),
        pooled("b", 3, "bundle", POOL_MAX),
        pooled("c", 2, "bundle", POOL_MAX),
    ];
    let alone = provider("z", 2);
    let mut live: Vec<(Permit, PermitClass)> = Vec::new();
    let mut pool_peak = 0;
    let mut refused = 0;
    for round in 0..120u32 {
        let now = T0.plus_ms(i64::from(round));
        let account = &accounts[(round % 3) as usize];
        let class = if round % 4 == 0 {
            PermitClass::Read
        } else {
            PermitClass::Background
        };
        match acquire(&c, account, class, now).await {
            Some(permit) => live.push((permit, class)),
            None => refused += 1,
        }
        if round % 5 == 4 {
            let (permit, _) = live.remove(0);
            c.release_permit(&permit).await.unwrap();
        }
        let in_pool = live.len() as u32;
        pool_peak = pool_peak.max(in_pool);
        assert!(in_pool <= POOL_MAX, "round {round}: {in_pool} held");
        assert_eq!(held(&c, now).await, i64::from(in_pool));
        for (member, account) in accounts.iter().enumerate() {
            let own = live
                .iter()
                .filter(|(p, _)| p.provider == account.id)
                .count() as u32;
            assert!(own <= account.max_conns, "round {round}: member {member}");
        }
        let background = live
            .iter()
            .filter(|(_, class)| *class == PermitClass::Background)
            .count() as u32;
        assert!(background < POOL_MAX, "round {round}: no read slot left");
        let slots: BTreeSet<(String, u32)> = live
            .iter()
            .map(|(p, _)| (p.provider.clone(), p.slot))
            .collect();
        assert_eq!(slots.len(), live.len(), "a slot is held twice");
    }
    assert_eq!(pool_peak, POOL_MAX);
    assert!(refused > 0);

    while acquire(&c, &accounts[0], PermitClass::Read, T0.plus_ms(200))
        .await
        .is_some()
    {}
    assert!(acquire(&c, &alone, PermitClass::Read, T0.plus_ms(200))
        .await
        .is_some());
}

#[tokio::test]
async fn acquires_at_once_never_exceed_the_pool_or_the_address_limit() {
    if TestSql::compares_transports() {
        return;
    }
    let c = catalog();
    let mut accounts = ["a", "b", "c", "d"].map(|id| pooled(id, 3, "bundle", 4));
    accounts[3] = capped("d", 6, 2);
    c.seed_permits(&accounts).await.unwrap();
    for round in 0..8i64 {
        let now = T0.plus_ms(round * 2 * READ_TTL_MS);
        let c = &c;
        let asks = accounts.iter().flat_map(|p| {
            (0..4).map(move |n| async move {
                let holder = format!("{}{n}", p.id);
                let got = c.acquire_permit(p, PermitClass::Read, &holder, now).await;
                got.unwrap().map(|permit| permit.provider)
            })
        });
        let got = futures_util::future::join_all(asks).await;
        let capped = got.iter().flatten().filter(|p| *p == "d").count();
        let in_pool = got.iter().flatten().count() - capped;
        assert_eq!((in_pool, capped), (4, 2), "round {round}");
    }
}

#[tokio::test]
async fn pool_limit_counts_live_slots_of_its_own_pool_only() {
    let c = catalog();
    let a = pooled("a", 2, "one", 2);
    let b = pooled("b", 2, "one", 2);
    let other = pooled("c", 2, "two", 2);
    for _ in 0..2 {
        assert!(acquire(&c, &a, PermitClass::Read, T0).await.is_some());
    }
    assert!(acquire(&c, &b, PermitClass::Read, T0).await.is_none());
    assert!(acquire(&c, &other, PermitClass::Read, T0).await.is_some());
    let later = T0.plus_ms(TTL_MS + 1);
    assert!(acquire(&c, &b, PermitClass::Read, later).await.is_some());
    assert!(acquire(&c, &b, PermitClass::Read, later).await.is_some());
    assert!(acquire(&c, &a, PermitClass::Read, later).await.is_none());
}

async fn load_of(c: &SqlCatalog<TestSql>, id: &str, now: UnixMs) -> Option<ProviderLoad> {
    let all = c.provider_load(now).await.unwrap();
    all.into_iter().find(|l| l.provider_id == id)
}

const MINUTE_MS: i64 = 60_000;

#[tokio::test]
async fn cooldown_starts_after_repeated_failures_and_doubles() {
    let c = catalog();
    assert_eq!(load_of(&c, "p1", T0).await, None);

    c.provider_failed("p1", ProviderFault::SessionFailed, T0)
        .await
        .unwrap();
    c.provider_failed("p1", ProviderFault::SessionFailed, T0.plus_ms(1))
        .await
        .unwrap();
    let before = load_of(&c, "p1", T0.plus_ms(1)).await.unwrap();
    assert_eq!((before.failures, before.cooldown_until), (2, UnixMs(0)));

    let mut now = T0.plus_ms(2);
    c.provider_failed("p1", ProviderFault::SessionFailed, now)
        .await
        .unwrap();
    let tripped = load_of(&c, "p1", now).await.unwrap();
    assert_eq!(tripped.cooldown_until, now.plus_ms(MINUTE_MS));
    assert_eq!((tripped.failures, tripped.cooldowns), (0, 1));

    c.provider_failed("p1", ProviderFault::SessionFailed, now.plus_ms(10))
        .await
        .unwrap();
    c.provider_recovered("p1", now.plus_ms(10)).await.unwrap();
    assert_eq!(load_of(&c, "p1", now).await.unwrap(), tripped);

    for minutes in [2, 4, 8, 15, 15] {
        now = load_of(&c, "p1", now).await.unwrap().cooldown_until;
        c.provider_failed("p1", ProviderFault::SessionFailed, now)
            .await
            .unwrap();
        let l = load_of(&c, "p1", now).await.unwrap();
        assert_eq!(l.cooldown_until, now.plus_ms(minutes * MINUTE_MS));
    }

    now = load_of(&c, "p1", now).await.unwrap().cooldown_until;
    c.provider_recovered("p1", now).await.unwrap();
    let clean = load_of(&c, "p1", now).await.unwrap();
    assert_eq!(
        (clean.failures, clean.cooldowns, clean.cooldown_until),
        (0, 0, UnixMs(0))
    );
    c.provider_failed("p1", ProviderFault::SessionFailed, now)
        .await
        .unwrap();
    c.provider_failed("p1", ProviderFault::SessionFailed, now)
        .await
        .unwrap();
    assert_eq!(load_of(&c, "p1", now).await.unwrap().cooldown_until.0, 0);
    assert_eq!(load_of(&c, "p2", now).await, None);
}

#[tokio::test]
async fn a_strike_keeps_its_reason_until_a_good_session() {
    let c = catalog();
    let mut now = T0;
    c.provider_failed("p1", ProviderFault::SessionFailed, now)
        .await
        .unwrap();
    let one = load_of(&c, "p1", now).await.unwrap();
    assert_eq!(one.fault, Some(ProviderFault::SessionFailed));
    assert!(!one.healthy());

    c.provider_failed("p1", ProviderFault::LoginRefused, now)
        .await
        .unwrap();
    c.provider_failed("p1", ProviderFault::LoginRefused, now)
        .await
        .unwrap();
    let tripped = load_of(&c, "p1", now).await.unwrap();
    assert!(tripped.cooldown_until > now);
    assert_eq!(tripped.fault, Some(ProviderFault::LoginRefused));

    c.provider_failed("p1", ProviderFault::SessionFailed, now.plus_ms(1))
        .await
        .unwrap();
    assert_eq!(load_of(&c, "p1", now).await.unwrap(), tripped);

    now = tripped.cooldown_until;
    let waiting = load_of(&c, "p1", now).await.unwrap();
    assert_eq!((waiting.failures, waiting.cooldown_until > now), (0, false));
    assert!(!waiting.healthy());
    assert_eq!(waiting.fault, Some(ProviderFault::LoginRefused));

    c.provider_recovered("p1", now).await.unwrap();
    let clean = load_of(&c, "p1", now).await.unwrap();
    assert!(clean.healthy());
    assert_eq!(clean.fault, None);

    c.provider_failed("p1", ProviderFault::LoginRefused, now)
        .await
        .unwrap();
    c.sql
        .fixture_exec(
            "UPDATE provider_health SET last_failure_reason = 'not_known_here'",
            &[],
        )
        .await
        .unwrap();
    let later = load_of(&c, "p1", now).await.unwrap();
    assert_eq!((later.failures, later.fault), (1, None));

    c.sql
        .fixture_exec(
            "UPDATE provider_health SET failures = 0, cooldowns = 0, cooldown_until = 0, \
               last_failure_reason = 'login_refused'",
            &[],
        )
        .await
        .unwrap();
    let stale = load_of(&c, "p1", now).await.unwrap();
    assert_eq!((stale.healthy(), stale.fault), (true, None));
}

#[tokio::test]
async fn a_refused_login_cools_down_for_up_to_six_hours() {
    for (fault, minutes) in [
        (
            ProviderFault::LoginRefused,
            vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 360, 360],
        ),
        (ProviderFault::ConnectRefused, vec![1, 2, 4, 8, 15, 15]),
        (ProviderFault::SessionFailed, vec![1, 2, 4, 8, 15, 15]),
    ] {
        let c = catalog();
        let mut now = T0;
        for _ in 0..2 {
            c.provider_failed("p1", fault, now).await.unwrap();
        }
        for wait in minutes {
            c.provider_failed("p1", fault, now).await.unwrap();
            let l = load_of(&c, "p1", now).await.unwrap();
            assert_eq!(l.cooldown_until, now.plus_ms(wait * MINUTE_MS), "{fault:?}");
            now = l.cooldown_until;
        }
    }

    let c = catalog();
    let mut now = T0;
    for _ in 0..2 {
        let failed = c.provider_failed("p1", ProviderFault::LoginRefused, now);
        failed.await.unwrap();
    }
    for _ in 0..8 {
        let failed = c.provider_failed("p1", ProviderFault::LoginRefused, now);
        failed.await.unwrap();
        now = load_of(&c, "p1", now).await.unwrap().cooldown_until;
    }
    let failed = c.provider_failed("p1", ProviderFault::SessionFailed, now);
    failed.await.unwrap();
    let l = load_of(&c, "p1", now).await.unwrap();
    assert_eq!(l.cooldown_until, now.plus_ms(15 * MINUTE_MS));
}

async fn due(c: &SqlCatalog<TestSql>, now: UnixMs) -> Vec<String> {
    use velmora_bridge::probe::{LOGIN_REFUSED_QUIET_MS, PROBE_QUIET_MS};
    let quiet = now.plus_ms(-PROBE_QUIET_MS);
    let login = now.plus_ms(-LOGIN_REFUSED_QUIET_MS);
    c.providers_to_probe(now, quiet, login).await.unwrap()
}

#[tokio::test]
async fn providers_with_strikes_nothing_cleared_are_due_for_a_probe() {
    use velmora_bridge::probe::{LOGIN_REFUSED_QUIET_MS, PROBE_QUIET_MS};
    let c = catalog();
    let session = ProviderFault::SessionFailed;
    for _ in 0..2 {
        c.provider_failed("p1", session, T0).await.unwrap();
        c.provider_failed("p3", session, T0).await.unwrap();
    }
    for _ in 0..3 {
        c.provider_failed("p2", session, T0).await.unwrap();
    }
    c.provider_recovered("p3", T0).await.unwrap();
    c.provider_failed("p4", ProviderFault::LoginRefused, T0)
        .await
        .unwrap();
    for _ in 0..3 {
        let refused = c.provider_failed("p6", ProviderFault::LoginRefused, T0);
        refused.await.unwrap();
    }
    c.seed_permits(&[provider("p5", 1)]).await.unwrap();

    assert!(due(&c, T0).await.is_empty());
    assert!(due(&c, T0.plus_ms(PROBE_QUIET_MS - 1)).await.is_empty());
    let cooled = T0.plus_ms(MINUTE_MS);
    assert_eq!(due(&c, T0.plus_ms(PROBE_QUIET_MS)).await, ["p1"]);
    assert_eq!(due(&c, cooled.plus_ms(PROBE_QUIET_MS - 1)).await, ["p1"]);
    assert_eq!(due(&c, cooled.plus_ms(PROBE_QUIET_MS)).await, ["p1", "p2"]);
    assert_eq!(
        due(&c, T0.plus_ms(LOGIN_REFUSED_QUIET_MS - 1)).await,
        ["p1", "p2"]
    );
    assert_eq!(
        due(&c, T0.plus_ms(LOGIN_REFUSED_QUIET_MS)).await,
        ["p1", "p2", "p4", "p6"]
    );
    let p6 = c.provider_recovered("p6", T0.plus_ms(LOGIN_REFUSED_QUIET_MS));
    p6.await.unwrap();

    let mut later = cooled.plus_ms(PROBE_QUIET_MS);
    for _ in 0..4 {
        c.provider_failed("p2", session, later).await.unwrap();
        later = load_of(&c, "p2", later).await.unwrap().cooldown_until;
    }
    c.provider_failed("p2", session, later).await.unwrap();
    let cooling = load_of(&c, "p2", later).await.unwrap().cooldown_until;
    assert_eq!(cooling, later.plus_ms(15 * MINUTE_MS));
    assert_eq!(due(&c, later.plus_ms(PROBE_QUIET_MS)).await, ["p1"]);
    assert_eq!(due(&c, cooling).await, ["p1"]);
    assert_eq!(due(&c, cooling.plus_ms(PROBE_QUIET_MS - 1)).await, ["p1"]);
    let quiet = cooling.plus_ms(PROBE_QUIET_MS);
    assert_eq!(due(&c, quiet).await, ["p1", "p2"]);
    c.provider_failed("p1", session, quiet).await.unwrap();
    c.provider_recovered("p2", quiet).await.unwrap();
    assert!(due(&c, quiet).await.is_empty());
    let back = quiet.plus_ms(MINUTE_MS + PROBE_QUIET_MS);
    assert!(due(&c, back.plus_ms(-1)).await.is_empty());
    assert_eq!(due(&c, back).await, ["p1"]);
}

#[test]
fn fault_codes_are_stable() {
    for (fault, code) in [
        (ProviderFault::ConnectRefused, "connect_refused"),
        (ProviderFault::LoginRefused, "login_refused"),
        (ProviderFault::SessionFailed, "session_failed"),
        (ProviderFault::ProxyFailed, "proxy_failed"),
    ] {
        assert_eq!(fault.as_str(), code);
        assert_eq!(ProviderFault::parse(code), Some(fault));
        assert_eq!(serde_json::to_value(fault).unwrap(), code);
    }
    assert_eq!(ProviderFault::parse("Login_Refused"), None);
    assert_eq!(ProviderFault::parse(""), None);
}

#[tokio::test]
async fn provider_load_reports_slots_and_health_per_provider() {
    let c = catalog();
    let p1 = provider("p1", 3);
    let p2 = provider("p2", 2);
    let first = acquire(&c, &p1, PermitClass::Read, T0).await.unwrap();
    acquire(&c, &p1, PermitClass::Read, T0).await.unwrap();
    acquire(&c, &p2, PermitClass::Read, T0).await.unwrap();
    c.release_permit(&first).await.unwrap();
    c.provider_failed("p2", ProviderFault::SessionFailed, T0)
        .await
        .unwrap();

    let l1 = load_of(&c, "p1", T0).await.unwrap();
    assert_eq!((l1.held, l1.failures), (1, 0));
    let l2 = load_of(&c, "p2", T0).await.unwrap();
    assert_eq!((l2.held, l2.failures), (1, 1));
    assert!(l1.uses > l2.uses);
    let later = T0.plus_ms(TTL_MS + 1);
    assert_eq!(load_of(&c, "p1", later).await.unwrap().held, 0);
}

fn capped(id: &str, max_conns: u32, max_ips: u32) -> ProviderConfig {
    let mut p = provider(id, max_conns);
    p.max_ips = Some(max_ips);
    p
}

async fn acquire_as(
    c: &SqlCatalog<TestSql>,
    p: &ProviderConfig,
    class: PermitClass,
    holder: &str,
    now: UnixMs,
) -> Option<Permit> {
    c.acquire_permit(p, class, holder, now).await.unwrap()
}

async fn live_slots(c: &SqlCatalog<TestSql>, id: &str, now: UnixMs) -> Vec<(u32, String, bool)> {
    let sql = format!(
        "SELECT slot, holder, background FROM provider_permits \
         WHERE provider_id = '{id}' AND lease_until >= {} ORDER BY slot",
        now.0
    );
    let rows = c.sql.fixture_query(&sql, &[]).await.unwrap();
    rows.into_iter()
        .map(|row| match (&row[0], &row[1], &row[2]) {
            (SqlValue::Int(slot), SqlValue::Text(holder), SqlValue::Int(job)) => {
                (*slot as u32, holder.clone(), *job == 1)
            }
            other => panic!("a live slot without a holder: {other:?}"),
        })
        .collect()
}

fn holders_of(live: &[(u32, String, bool)]) -> BTreeSet<&str> {
    live.iter().map(|(_, h, _)| h.as_str()).collect()
}

fn jobs_of(live: &[(u32, String, bool)]) -> BTreeSet<&str> {
    let jobs = live.iter().filter(|(_, _, job)| *job);
    jobs.map(|(_, h, _)| h.as_str()).collect()
}

#[tokio::test]
async fn one_holder_takes_several_slots_and_a_second_holder_none() {
    let c = catalog();
    let p = capped("p1", 6, 1);
    for n in 0..4 {
        let got = acquire_as(&c, &p, PermitClass::Background, "job-a", T0).await;
        assert_eq!(got.map(|permit| permit.slot), Some(n));
    }
    for class in [PermitClass::Background, PermitClass::Read] {
        assert!(acquire_as(&c, &p, class, "job-b", T0).await.is_none());
    }
    assert_eq!(held(&c, T0).await, 4);
    assert_eq!(holders_of(&live_slots(&c, "p1", T0).await).len(), 1);
}

#[tokio::test]
async fn no_connection_is_kept_back_on_an_account_with_one_address() {
    let c = catalog();
    for (id, max_ips, for_jobs) in [("p1", Some(1), 6), ("p2", Some(2), 5), ("p3", None, 5)] {
        let mut p = provider(id, 6);
        p.max_ips = max_ips;
        assert_eq!(p.background_conns(), for_jobs, "{id}");
        let mut got = 0;
        while acquire_as(&c, &p, PermitClass::Background, "job-a", T0)
            .await
            .is_some()
        {
            got += 1;
        }
        assert_eq!(got, for_jobs, "{id}");
        let read = acquire_as(&c, &p, PermitClass::Read, "job-a", T0).await;
        assert_eq!(read.is_some(), for_jobs < 6, "{id}");
    }
    assert_eq!(capped("p4", 1, 4).background_conns(), 1);
}

#[tokio::test]
async fn addresses_and_connections_stay_under_their_limits() {
    for (max_conns, max_ips) in [(1u32, 1u32), (4, 1), (6, 2), (6, 3), (3, 5), (8, 4)] {
        let c = catalog();
        let p = capped("p1", max_conns, max_ips);
        let reserve = |max: u32| u32::from(max >= 2);
        let mut permits: Vec<Permit> = Vec::new();
        let mut now = T0;
        let (mut peak_slots, mut peak_holders, mut shared) = (0, 0, false);
        let mut seed = u64::from(max_conns * 31 + max_ips);
        let mut next = |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound
        };
        for step in 0..600 {
            match next(10) {
                0..=5 => {
                    let holder = format!("h{}", next(6));
                    let class = match next(3) {
                        0 => PermitClass::Read,
                        _ => PermitClass::Background,
                    };
                    let job = class == PermitClass::Background;
                    let conns = match job && max_ips != 1 {
                        true => max_conns - reserve(max_conns),
                        false => max_conns,
                    };
                    let before = live_slots(&c, "p1", now).await;
                    let known = holders_of(&before).contains(holder.as_str());
                    let room = (holders_of(&before).len() as u32) < max_ips;
                    let job_room = !job
                        || jobs_of(&before).contains(holder.as_str())
                        || (jobs_of(&before).len() as u32) < max_ips - reserve(max_ips);
                    let address = (known || room) && job_room;
                    let slot = (0..conns).any(|s| !before.iter().any(|(live, ..)| *live == s));
                    let got = acquire_as(&c, &p, class, &holder, now).await;
                    assert_eq!(
                        got.is_some(),
                        address && slot,
                        "step {step}: {holder} {class:?} with {before:?} \
                         (max_conns {max_conns}, max_ips {max_ips})"
                    );
                    permits.extend(got);
                }
                6 | 7 if !permits.is_empty() => {
                    let at = next(permits.len() as u64) as usize;
                    c.release_permit(&permits.swap_remove(at)).await.unwrap();
                }
                8 if !permits.is_empty() => {
                    let at = next(permits.len() as u64) as usize;
                    let stale = now.plus_ms(-(next(200_000) as i64));
                    let at_time = if next(2) == 0 { now } else { stale };
                    if !c.renew_permit(&permits[at], at_time).await.unwrap() {
                        permits.swap_remove(at);
                    }
                }
                _ => now = now.plus_ms(next(50_000) as i64),
            }
            let live = live_slots(&c, "p1", now).await;
            assert!(live.len() <= max_conns as usize, "step {step}: {live:?}");
            let holders = holders_of(&live).len();
            assert!(holders <= max_ips as usize, "step {step}: {live:?}");
            let jobs = jobs_of(&live).len() as u32;
            assert!(jobs <= max_ips - reserve(max_ips), "step {step}: {live:?}");
            peak_slots = peak_slots.max(live.len());
            peak_holders = peak_holders.max(holders);
            shared |= live.len() > holders;
        }
        assert_eq!(peak_slots, max_conns as usize, "max_conns {max_conns}");
        assert_eq!(
            peak_holders,
            max_ips.min(max_conns) as usize,
            "max_ips {max_ips}"
        );
        assert_eq!(shared, max_conns > 1, "max_conns {max_conns}");
    }
}

#[tokio::test]
async fn an_expired_holder_frees_its_address_and_cannot_come_back() {
    let c = catalog();
    let p = capped("p1", 6, 1);
    let a0 = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let a1 = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    for now in [T0, T0.plus_ms(READ_TTL_MS)] {
        assert!(acquire_as(&c, &p, PermitClass::Read, "b", now)
            .await
            .is_none());
    }
    let later = T0.plus_ms(READ_TTL_MS + 1);
    let b = acquire_as(&c, &p, PermitClass::Read, "b", later)
        .await
        .unwrap();
    assert!([a0.slot, a1.slot].contains(&b.slot));
    for lost in [&a0, &a1] {
        assert!(!c.renew_permit(lost, later).await.unwrap());
    }
    assert!(acquire_as(&c, &p, PermitClass::Read, "a", later)
        .await
        .is_none());
    assert_eq!(holders_of(&live_slots(&c, "p1", later).await).len(), 1);
    for lost in [&a0, &a1] {
        c.release_permit(lost).await.unwrap();
    }
    assert!(c.renew_permit(&b, later).await.unwrap());
    assert!(acquire_as(&c, &p, PermitClass::Read, "a", later)
        .await
        .is_none());
}

#[tokio::test]
async fn a_holder_with_one_live_slot_keeps_its_address() {
    let c = catalog();
    let p = capped("p1", 6, 1);
    acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let kept = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    assert!(c.renew_permit(&kept, T0.plus_ms(20_000)).await.unwrap());

    let later = T0.plus_ms(READ_TTL_MS + 1);
    assert_eq!(live_slots(&c, "p1", later).await.len(), 1);
    assert!(acquire_as(&c, &p, PermitClass::Read, "b", later)
        .await
        .is_none());
    assert!(acquire_as(&c, &p, PermitClass::Read, "a", later)
        .await
        .is_some());
}

#[tokio::test]
async fn releasing_the_last_slot_frees_the_address() {
    let c = catalog();
    let p = capped("p1", 6, 1);
    let a0 = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let a1 = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    c.release_permit(&a0).await.unwrap();
    assert!(acquire_as(&c, &p, PermitClass::Read, "b", T0)
        .await
        .is_none());
    c.release_permit(&a1).await.unwrap();
    assert!(acquire_as(&c, &p, PermitClass::Read, "b", T0)
        .await
        .is_some());
}

#[tokio::test]
async fn background_jobs_leave_an_address_for_reads() {
    let c = catalog();
    let p = capped("p1", 8, 3);
    for job in ["job-a", "job-b"] {
        assert!(acquire_as(&c, &p, PermitClass::Background, job, T0)
            .await
            .is_some());
    }
    assert!(acquire_as(&c, &p, PermitClass::Background, "job-c", T0)
        .await
        .is_none());
    assert!(acquire_as(&c, &p, PermitClass::Background, "job-b", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p, PermitClass::Read, "get-c", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p, PermitClass::Read, "get-d", T0)
        .await
        .is_none());

    let single = capped("p2", 8, 1);
    assert!(
        acquire_as(&c, &single, PermitClass::Background, "job-a", T0)
            .await
            .is_some()
    );
}

#[tokio::test]
async fn a_read_in_flight_does_not_take_the_address_of_the_jobs() {
    let c = catalog();
    let p = capped("p1", 8, 2);
    let read = acquire_as(&c, &p, PermitClass::Read, "get-a", T0)
        .await
        .unwrap();
    let job = acquire_as(&c, &p, PermitClass::Background, "job-a", T0)
        .await
        .unwrap();
    let live = live_slots(&c, "p1", T0).await;
    assert_eq!((holders_of(&live).len(), jobs_of(&live).len()), (2, 1));
    for (class, holder) in [
        (PermitClass::Background, "job-b"),
        (PermitClass::Read, "get-b"),
    ] {
        assert!(acquire_as(&c, &p, class, holder, T0).await.is_none());
    }
    c.release_permit(&read).await.unwrap();
    assert!(acquire_as(&c, &p, PermitClass::Background, "job-b", T0)
        .await
        .is_none());
    assert!(acquire_as(&c, &p, PermitClass::Read, "get-b", T0)
        .await
        .is_some());
    c.release_permit(&job).await.unwrap();
    assert!(acquire_as(&c, &p, PermitClass::Read, "get-c", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p, PermitClass::Background, "job-b", T0)
        .await
        .is_none());
}

#[tokio::test]
async fn the_class_is_recorded_per_slot() {
    let c = catalog();
    let p = capped("p1", 8, 2);
    assert!(acquire_as(&c, &p, PermitClass::Background, "job-a", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p, PermitClass::Read, "get-a", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p, PermitClass::Background, "get-a", T0)
        .await
        .is_none());
    assert!(acquire_as(&c, &p, PermitClass::Read, "job-a", T0)
        .await
        .is_some());

    let p = capped("p2", 2, 2);
    assert!(acquire_as(&c, &p, PermitClass::Background, "job-a", T0)
        .await
        .is_some());
    assert_eq!(jobs_of(&live_slots(&c, "p2", T0).await).len(), 1);
    let later = T0.plus_ms(TTL_MS + 1);
    for holder in ["get-a", "get-b"] {
        assert!(acquire_as(&c, &p, PermitClass::Read, holder, later)
            .await
            .is_some());
    }
    let live = live_slots(&c, "p2", later).await;
    assert_eq!((holders_of(&live).len(), jobs_of(&live).len()), (2, 0));
}

#[tokio::test]
async fn a_late_renewal_cannot_revive_an_expired_holder() {
    let c = catalog();
    let p = capped("p1", 6, 1);
    let a0 = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let a1 = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let open = provider("p2", 2);
    acquire_as(&c, &open, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let kept = acquire_as(&c, &open, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let read_by_a = T0.plus_ms(READ_TTL_MS);
    let later = T0.plus_ms(READ_TTL_MS + 1);
    let b = acquire_as(&c, &p, PermitClass::Background, "b", later)
        .await
        .unwrap();
    for lost in [&a0, &a1] {
        assert!(!c.renew_permit(lost, read_by_a).await.unwrap());
    }
    let live = live_slots(&c, "p1", later).await;
    assert_eq!(holders_of(&live), BTreeSet::from(["b"]));
    assert!(c.renew_permit(&b, later).await.unwrap());

    assert!(acquire_as(&c, &open, PermitClass::Read, "b", later)
        .await
        .is_some());
    assert!(c.renew_permit(&kept, read_by_a).await.unwrap());
}

#[tokio::test]
async fn addresses_are_counted_per_provider() {
    let c = catalog();
    let (p1, p2) = (capped("p1", 4, 1), capped("p2", 4, 1));
    assert!(acquire_as(&c, &p1, PermitClass::Read, "a", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p2, PermitClass::Read, "b", T0)
        .await
        .is_some());
    assert!(acquire_as(&c, &p2, PermitClass::Read, "a", T0)
        .await
        .is_none());
    assert!(acquire_as(&c, &p1, PermitClass::Read, "b", T0)
        .await
        .is_none());
}

#[tokio::test]
async fn without_max_ips_only_connections_count() {
    let c = catalog();
    let p = provider("p1", 4);
    assert_eq!(p.max_ips, None);
    for n in 0..4 {
        let holder = format!("h{n}");
        assert!(acquire_as(&c, &p, PermitClass::Read, &holder, T0)
            .await
            .is_some());
    }
    assert!(acquire_as(&c, &p, PermitClass::Read, "h0", T0)
        .await
        .is_none());
    let load = load_of(&c, "p1", T0).await.unwrap();
    assert_eq!((load.held, load.holders), (4, 4));
}

#[tokio::test]
async fn a_slot_lives_as_long_as_its_class() {
    assert_eq!(
        i64::from(PermitClass::Read.permit_secs()) * 1000,
        READ_TTL_MS
    );
    assert_eq!(
        i64::from(PermitClass::Background.permit_secs()) * 1000,
        TTL_MS
    );
    let c = catalog();
    let p = provider("p1", 2);
    let read = acquire_as(&c, &p, PermitClass::Read, "get", T0)
        .await
        .unwrap();
    let job = acquire_as(&c, &p, PermitClass::Background, "job", T0)
        .await
        .unwrap();
    assert_eq!(
        (read.class, job.class),
        (PermitClass::Read, PermitClass::Background)
    );
    let live = |at: UnixMs| {
        let c = &c;
        async move { live_slots(c, "p1", at).await.len() }
    };
    assert_eq!(live(T0.plus_ms(READ_TTL_MS)).await, 2);
    assert_eq!(live(T0.plus_ms(READ_TTL_MS + 1)).await, 1);
    assert_eq!(live(T0.plus_ms(TTL_MS)).await, 1);
    assert_eq!(live(T0.plus_ms(TTL_MS + 1)).await, 0);

    let t1 = T0.plus_ms(10_000);
    assert!(c.renew_permit(&read, t1).await.unwrap());
    assert!(c.renew_permit(&job, t1).await.unwrap());
    assert_eq!(live(t1.plus_ms(READ_TTL_MS)).await, 2);
    assert_eq!(live(t1.plus_ms(READ_TTL_MS + 1)).await, 1);
    assert_eq!(live(t1.plus_ms(TTL_MS)).await, 1);
    assert_eq!(live(t1.plus_ms(TTL_MS + 1)).await, 0);
    let t2 = t1.plus_ms(READ_TTL_MS + 1);
    assert!(!c.renew_permit(&read, t2).await.unwrap());
    assert!(c.renew_permit(&job, t2).await.unwrap());
}

#[tokio::test]
async fn provider_load_counts_live_holders() {
    let c = catalog();
    let p = capped("p1", 6, 3);
    let a = acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    acquire_as(&c, &p, PermitClass::Read, "a", T0)
        .await
        .unwrap();
    let b = acquire_as(&c, &p, PermitClass::Background, "b", T0)
        .await
        .unwrap();
    acquire_as(&c, &p, PermitClass::Background, "b", T0)
        .await
        .unwrap();
    let load = load_of(&c, "p1", T0).await.unwrap();
    assert_eq!((load.held, load.holders), (4, 2));
    assert_eq!(load.background_holders, 1);

    c.release_permit(&b).await.unwrap();
    let later = T0.plus_ms(20_000);
    assert!(c.renew_permit(&a, later).await.unwrap());
    let load = load_of(&c, "p1", later).await.unwrap();
    assert_eq!((load.held, load.holders), (3, 2));
    let load = load_of(&c, "p1", T0.plus_ms(READ_TTL_MS + 1))
        .await
        .unwrap();
    assert_eq!((load.held, load.holders), (2, 2));
    let expired = later.plus_ms(READ_TTL_MS + 1);
    let load = load_of(&c, "p1", expired).await.unwrap();
    assert_eq!((load.held, load.holders), (1, 1));
    assert_eq!(load.background_holders, 1);
    let load = load_of(&c, "p1", T0.plus_ms(TTL_MS + 1)).await.unwrap();
    assert_eq!((load.held, load.holders), (0, 0));
}

struct Counting {
    db: TestSql,
    queries: std::cell::Cell<u32>,
    others: std::cell::Cell<u32>,
}

impl Sql for Counting {
    fn dialect(&self) -> Dialect {
        self.db.dialect()
    }
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.queries.set(self.queries.get() + 1);
        self.db.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.others.set(self.others.get() + 1);
        self.db.exec(sql, params).await
    }
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.others.set(self.others.get() + 1);
        self.db.batch(stmts).await
    }
}

/// The address count, the pool count and the take are one statement:
/// D1 runs a statement alone, so two acquires cannot both see room and
/// both take a slot. A count in a statement of its own could.
#[tokio::test]
async fn an_acquire_under_every_limit_is_one_statement() {
    let c = SqlCatalog::new(Counting {
        db: TestSql::with_schema().unwrap(),
        queries: std::cell::Cell::new(0),
        others: std::cell::Cell::new(0),
    });
    let mut p = capped("p1", 4, 2);
    p.pool = Some("bundle".into());
    p.pool_max_conns = Some(4);
    c.seed_permits(core::slice::from_ref(&p)).await.unwrap();
    let sent = || (c.sql.queries.get(), c.sql.others.get());
    let seeded = sent();

    let granted = c.acquire_permit(&p, PermitClass::Read, "a", T0).await;
    assert!(granted.unwrap().is_some());
    assert_eq!(sent(), (seeded.0 + 1, seeded.1 + 1));
    c.acquire_permit(&p, PermitClass::Read, "b", T0)
        .await
        .unwrap()
        .unwrap();
    let before = sent();
    let refused = c.acquire_permit(&p, PermitClass::Read, "c", T0).await;
    assert!(refused.unwrap().is_none());
    assert_eq!(sent(), (before.0 + 1, before.1 + 2));
    let slots = c
        .sql
        .db
        .fixture_query("SELECT COUNT(*) FROM provider_permits", &[])
        .await
        .unwrap();
    assert_eq!(slots[0][0], SqlValue::Int(4));

    // Only a limit that others share needs its expired slots freed first.
    p.max_ips = None;
    for (id, pool, frees) in [("p2", p.pool.clone(), 1), ("p3", None, 0)] {
        (p.id, p.pool) = (id.into(), pool);
        c.seed_permits(core::slice::from_ref(&p)).await.unwrap();
        let before = sent();
        let granted = c.acquire_permit(&p, PermitClass::Read, "c", T0).await;
        assert!(granted.unwrap().is_some());
        assert_eq!(sent(), (before.0 + 1, before.1 + frees));
    }
}

fn with_drill(mut p: ProviderConfig, drill_conns: u32) -> ProviderConfig {
    p.drill_conns = drill_conns;
    p
}

#[tokio::test]
async fn a_drill_takes_its_own_slots_and_none_of_the_providers() {
    let c = catalog();
    let p = with_drill(provider("p1", 2), 3);
    let mut drills = Vec::new();
    for _ in 0..3 {
        let permit = c
            .acquire_permit(&p, PermitClass::Drill, "drill:a", T0)
            .await;
        let permit = permit.unwrap().expect("a drill slot");
        assert_eq!(permit.provider, "p1");
        assert_eq!(permit.class, PermitClass::Drill);
        assert!(permit.slot < 3);
        drills.push(permit);
    }
    let slots: BTreeSet<u32> = drills.iter().map(|d| d.slot).collect();
    assert_eq!(slots.len(), 3, "one drill slot handed out twice");
    let fourth = c
        .acquire_permit(&p, PermitClass::Drill, "drill:b", T0)
        .await;
    assert_eq!(fourth.unwrap(), None, "drill_conns is the limit");
    assert_eq!(load_of(&c, "p1", T0).await.map_or(0, |l| l.held), 0);
    let job = acquire(&c, &p, PermitClass::Background, T0).await;
    let read = acquire(&c, &p, PermitClass::Read, T0).await;
    assert!(job.is_some() && read.is_some());
    assert_eq!(acquire(&c, &p, PermitClass::Read, T0).await, None);
    let load = load_of(&c, "p1", T0).await.unwrap();
    assert_eq!((load.held, load.holders), (2, 1));
    assert_eq!(held(&c, T0).await, 5);
}

#[tokio::test]
async fn a_drill_gets_its_slots_while_the_provider_is_full() {
    let c = catalog();
    let p = with_drill(provider("p1", 2), 1);
    for _ in 0..2 {
        assert!(acquire(&c, &p, PermitClass::Read, T0).await.is_some());
    }
    assert_eq!(acquire(&c, &p, PermitClass::Read, T0).await, None);
    assert!(acquire(&c, &p, PermitClass::Drill, T0).await.is_some());
    assert_eq!(acquire(&c, &p, PermitClass::Drill, T0).await, None);
}

#[tokio::test]
async fn a_provider_without_drill_conns_has_no_drill_slot() {
    let c = catalog();
    let p = provider("p1", 4);
    assert_eq!(p.drill_conns, 0, "absent from the secret = none");
    assert_eq!(acquire(&c, &p, PermitClass::Drill, T0).await, None);
    assert_eq!(held(&c, T0).await, 0);
    assert_eq!(
        count(&c, "SELECT COUNT(*) FROM provider_permits").await,
        0,
        "no slot row is made for it"
    );
}

#[tokio::test]
async fn a_drill_is_no_address_on_a_provider_with_an_address_limit() {
    let c = catalog();
    let p = with_drill(capped("p1", 4, 1), 2);
    let job = c
        .acquire_permit(&p, PermitClass::Background, "job:1", T0)
        .await;
    assert!(job.unwrap().is_some());
    for _ in 0..2 {
        let drill = c
            .acquire_permit(&p, PermitClass::Drill, "drill:a", T0)
            .await;
        assert!(drill.unwrap().is_some());
    }
    let more = c
        .acquire_permit(&p, PermitClass::Background, "job:1", T0)
        .await;
    assert!(more.unwrap().is_some());
    let other = c.acquire_permit(&p, PermitClass::Read, "get:2", T0).await;
    assert_eq!(other.unwrap(), None);
    assert_eq!(load_of(&c, "p1", T0).await.unwrap().holders, 1);
    let later = T0.plus_ms(TTL_MS + 1);
    for _ in 0..2 {
        let drill = c
            .acquire_permit(&p, PermitClass::Drill, "drill:b", later)
            .await;
        assert!(drill.unwrap().is_some());
    }
    let free = c
        .acquire_permit(&p, PermitClass::Read, "get:2", later)
        .await;
    assert!(free.unwrap().is_some());
}

#[tokio::test]
async fn a_drill_slot_is_fenced_renewed_and_freed_like_a_reads() {
    let c = catalog();
    let p = with_drill(provider("p1", 1), 1);
    let read = acquire(&c, &p, PermitClass::Read, T0).await.unwrap();
    let drill = acquire(&c, &p, PermitClass::Drill, T0).await.unwrap();
    assert_eq!((read.slot, drill.slot), (0, 0));
    let late = T0.plus_ms(READ_TTL_MS);
    assert!(c.renew_permit(&drill, late).await.unwrap());
    assert_eq!(
        acquire(&c, &p, PermitClass::Drill, late.plus_ms(READ_TTL_MS)).await,
        None
    );
    let gone = late.plus_ms(READ_TTL_MS + 1);
    assert!(!c.renew_permit(&drill, gone).await.unwrap(), "expired");
    let next = acquire(&c, &p, PermitClass::Drill, gone).await.unwrap();
    assert!(next.token > drill.token);
    c.release_permit(&drill).await.unwrap();
    assert!(!c.renew_permit(&drill, gone).await.unwrap());
    assert!(c.renew_permit(&next, gone).await.unwrap());
    let read = acquire(&c, &p, PermitClass::Read, gone).await.unwrap();
    c.release_permit(&next).await.unwrap();
    assert!(c.renew_permit(&read, gone).await.unwrap());
    assert!(!c.renew_permit(&next, gone).await.unwrap());
    let again = acquire(&c, &p, PermitClass::Drill, gone).await.unwrap();
    c.release_permit(&read).await.unwrap();
    assert!(c.renew_permit(&again, gone).await.unwrap());
}

#[tokio::test]
async fn lowered_drill_conns_is_obeyed() {
    let c = catalog();
    let wide = with_drill(provider("p1", 1), 3);
    for _ in 0..3 {
        assert!(acquire(&c, &wide, PermitClass::Drill, T0).await.is_some());
    }
    let narrow = with_drill(provider("p1", 1), 1);
    let later = T0.plus_ms(READ_TTL_MS + 1);
    let one = acquire(&c, &narrow, PermitClass::Drill, later)
        .await
        .unwrap();
    assert_eq!(one.slot, 0);
    assert_eq!(acquire(&c, &narrow, PermitClass::Drill, later).await, None);
}

/// A renewal reads its clock one millisecond before the lease ends, and a
/// second caller asks one millisecond after. Whoever commits first keeps the
/// place. In a rollout and in a rollback either side may be an older Worker.
mod renewal_beside_an_acquire {
    use super::*;
    use futures_util::future::{join, select, Either};
    use std::{future::Future, pin::pin, time::Duration};

    /// A Worker from before permits left the catalogue's writer lock, before an
    /// acquire freed the expired permits of its pool or looked again at the slot
    /// it takes, and before a renewal looked for a later caller in its pool.
    struct Older<'a>(&'a TestSql);

    impl Older<'_> {
        /// Sends `stmts` as that Worker does: it holds the writer lock alone.
        async fn alone(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
            #[cfg(feature = "testkit-pg")]
            if let Some(key) = self.0.postgres_lock_key() {
                let lock = format!("SELECT pg_advisory_xact_lock('{key}'::bigint)");
                let mut all = vec![(&*lock.leak(), Vec::new())];
                all.extend(stmts);
                return Ok(self.0.batch_unserialized(all).await?.split_off(1));
            }
            self.0.batch(stmts).await
        }
    }

    const TAKE: &str = "AND lease_until < ?5 AND slot = (";
    const OLDER_TAKE: &str = "AND slot = (";
    const RENEWAL: &str = "THEN ?4 ELSE ?6";
    const OLDER_RENEWAL: &str = "UPDATE provider_permits \
        SET lease_until = ?5 + CASE background WHEN 1 THEN ?4 ELSE ?6 END \
        WHERE provider_id = ?1 AND slot = ?2 AND token = ?3 AND lease_until >= ?5";

    impl Sql for Older<'_> {
        fn dialect(&self) -> Dialect {
            self.0.dialect()
        }
        async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
            if !sql.contains(TAKE) {
                return self.0.query(sql, params).await;
            }
            // A batch returns no rows, so the slot it took is read after it.
            let take: &'static str = sql.replacen(TAKE, OLDER_TAKE, 1).leak();
            if self.alone(vec![(take, params.to_vec())]).await? == [0] {
                return Ok(Vec::new());
            }
            let taken = "SELECT slot, token FROM provider_permits \
                WHERE provider_id = ?1 AND holder = ?2 AND lease_until = ?3";
            self.0.query(taken, &params[..3]).await
        }
        async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
            let (sql, params) = match sql.contains(RENEWAL) {
                true => (OLDER_RENEWAL, &params[..6]),
                false => (sql, params),
            };
            if sql.contains("pool = ?3") && params[2] != SqlValue::Null {
                return Ok(0);
            }
            let sql: &'static str = sql.to_owned().leak();
            Ok(self.alone(vec![(sql, params.to_vec())]).await?[0])
        }
        async fn batch(&self, mut stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
            for (sql, params) in stmts.iter_mut().filter(|(sql, _)| sql.contains(RENEWAL)) {
                *sql = OLDER_RENEWAL;
                params.truncate(6);
            }
            self.alone(stmts).await
        }
    }

    /// A job renews its permits with its lease, a read its permit alone.
    async fn renew<S: Sql>(c: &SqlCatalog<S>, p: &Permit, now: UnixMs) -> Result<bool> {
        if p.class != PermitClass::Background {
            return c.renew_permit(p, now).await;
        }
        let lease = Lease {
            extent: ExtentId::mint([7; 13]),
            generation: GenerationId::mint(T0, [7; 8]),
            stage: OutboxStage::Post,
            token: 1,
            attempts: 0,
            cursor: 0,
            claimed_at: T0,
        };
        let permits = std::slice::from_ref(p);
        Ok(c.renew_all(&lease, permits, now).await?.1[0])
    }

    /// Keeps the first of the two writes open until `gate` has a row. The
    /// sequence tells which session it is.
    const HOLD_FIRST: &str = "CREATE SEQUENCE first_pid; CREATE TABLE gate (); \
        CREATE FUNCTION hold_first() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
            IF (SELECT is_called FROM first_pid) THEN RETURN NULL; END IF; \
            PERFORM setval('first_pid', pg_backend_pid()); \
            WHILE NOT EXISTS (SELECT FROM gate) LOOP PERFORM pg_sleep(0.01); END LOOP; \
            RETURN NULL; END $$; \
        CREATE TRIGGER hold_first AFTER UPDATE ON provider_permits FOR EACH ROW \
            WHEN (NEW.lease_until > OLD.lease_until) EXECUTE FUNCTION hold_first()";
    const IS_OPEN: &str = "SELECT count(*) FROM first_pid WHERE is_called";
    const BLOCKS: &str = "SELECT count(*) FROM pg_stat_activity, first_pid \
        WHERE last_value = ANY(pg_blocking_pids(pid))";

    async fn until_some(c: &SqlCatalog<TestSql>, sql: &str) {
        while count(c, sql).await == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Runs `late` while the write of `first` is not committed yet, or after it
    /// where writes cannot overlap.
    async fn in_order<L: Future<Output = Result<bool>>>(
        c: &SqlCatalog<TestSql>,
        first: impl Future<Output = Result<bool>>,
        late: impl Fn() -> L,
    ) -> (bool, bool) {
        if !TestSql::postgres_selected() || TestSql::compares_transports() {
            return (first.await.unwrap(), late().await.unwrap());
        }
        c.sql.fixture_script(HOLD_FIRST).unwrap();
        let second = async {
            until_some(c, IS_OPEN).await;
            let (waits, blocked) = (pin!(late()), pin!(until_some(c, BLOCKS)));
            let early = select(waits, blocked).await;
            let open = "INSERT INTO gate DEFAULT VALUES";
            c.sql.fixture_script(open).unwrap();
            let done = match early {
                Either::Left((done, _)) => done,
                Either::Right((_, waits)) => waits.await,
            };
            match done {
                Ok(done) => done,
                // It waited longer than its lock timeout, and asks again.
                Err(_) => late().await.unwrap(),
            }
        };
        let (first, second) = join(first, second).await;
        (first.unwrap(), second)
    }

    /// What went wrong, unless exactly the first of the two got the place.
    async fn race(
        [p, q]: &[ProviderConfig; 2],
        class: PermitClass,
        renewal_first: bool,
        [old_renewal, old_acquire]: [bool; 2],
    ) -> Option<String> {
        // The older renewal is not one of the catalogue's statements now.
        let c = SqlCatalog::new(TestSql::with_schema_unrecorded().unwrap());
        let older = SqlCatalog::new(Older(&c.sql));
        c.seed_permits(&[p.clone(), q.clone()]).await.unwrap();
        let first = c.acquire_permit(p, class, "first", T0).await.unwrap();
        let first = first.unwrap();
        let ends = i64::from(class.permit_secs()) * 1000;
        let (renews, asks) = (T0.plus_ms(ends - 1), T0.plus_ms(ends + 1));

        let renewal = || async {
            match old_renewal {
                true => renew(&older, &first, renews).await,
                false => renew(&c, &first, renews).await,
            }
        };
        let ask = || async {
            let granted = match old_acquire {
                true => older.acquire_permit(q, class, "second", asks).await?,
                false => c.acquire_permit(q, class, "second", asks).await?,
            };
            Ok(granted.is_some())
        };
        let (renewed, granted) = if renewal_first {
            let (renewed, granted) = in_order(&c, renewal(), ask).await;
            (renewed, granted || ask().await.unwrap())
        } else {
            let (granted, renewed) = in_order(&c, ask(), renewal).await;
            (renewed, granted)
        };
        let held = held(&c, asks).await;
        ((renewed, granted, held) != (renewal_first, !renewal_first, 1))
            .then(|| format!("renewed {renewed}, granted {granted}, {held} held"))
    }

    #[tokio::test]
    async fn no_version_grants_a_permit_too_many_in_either_order() {
        use PermitClass::{Background, Drill, Read};
        let pool = |limit| ["p", "q"].map(|id| pooled(id, 2, "pool", limit));
        let twice = |p: ProviderConfig| [p.clone(), p];
        let limits = [
            ("pool", pool(1), Read),
            ("background pool", pool(2), Background),
            ("address", twice(capped("p", 2, 1)), Read),
            ("background address", twice(capped("p", 3, 2)), Background),
            ("connection", twice(provider("p", 1)), Read),
            ("drill", twice(with_drill(provider("p", 1), 1)), Drill),
        ];
        let mut broken = Vec::new();
        for (limit, providers, class) in &limits {
            for first in ["renewal", "ask"] {
                for old in [[true, true], [true, false], [false, true], [false, false]] {
                    let [renewal, acquire] = old.map(|old| if old { "old" } else { "new" });
                    if let Some(how) = race(providers, *class, first == "renewal", old).await {
                        broken.push(format!(
                            "{limit}, {first} first, {renewal} renewal, {acquire} ask: {how}"
                        ));
                    }
                }
            }
        }
        // Neither of two older Workers knows the rule.
        let both = "ask first, old renewal, old ask: renewed true, granted true, 2 held";
        let older = ["pool", "background pool"].map(|limit| format!("{limit}, {both}"));
        assert_eq!(broken, older);
    }

    /// A provider without a pool or an address limit, while the late renewal of
    /// one slot is not committed yet: each other slot is given out, and the next
    /// caller is refused, before that renewal ends.
    #[tokio::test]
    async fn an_acquire_does_not_wait_for_a_late_renewal() {
        if !TestSql::postgres_selected() || TestSql::compares_transports() {
            return;
        }
        for (class, free) in [
            (PermitClass::Read, 2),
            (PermitClass::Background, 1),
            (PermitClass::Drill, 1),
        ] {
            let c = catalog();
            let p = with_drill(provider("p", 3), 2);
            c.seed_permits(std::slice::from_ref(&p)).await.unwrap();
            let first = c.acquire_permit(&p, class, "first", T0).await.unwrap();
            let first = first.unwrap();
            let ends = i64::from(class.permit_secs()) * 1000;
            let now = T0.plus_ms(ends + 1);
            let ask = || async {
                let mut given = 0;
                while c.acquire_permit(&p, class, "second", now).await?.is_some() {
                    given += 1;
                }
                let ended = c.sql.fixture_query("SELECT 1 FROM gate", &[]).await?;
                Ok(given == free && ended.is_empty())
            };
            let renewal = renew(&c, &first, T0.plus_ms(ends - 1));
            assert_eq!(in_order(&c, renewal, ask).await, (true, true), "{class:?}");
        }
    }
}
