mod nntp_support;

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use nntp_support::*;
use velmora_bridge::*;

const PLAIN_LEN: usize = 6_500_000;

fn spec(backbone: &'static str, max_conns: u32) -> Spec {
    Spec {
        backbone,
        post: true,
        max_conns,
    }
}

fn id_set(plan: &[ArticleRow]) -> BTreeSet<String> {
    plan.iter().map(|a| format!("<{}>", a.message_id)).collect()
}

async fn stored(rig: &Rig, server: usize) -> BTreeSet<String> {
    let ids = rig.servers[server].posted_ids().await;
    let set: BTreeSet<String> = ids.iter().cloned().collect();
    assert_eq!(set.len(), ids.len(), "an article was stored twice");
    set
}

fn all_posted_by(plan: &[ArticleRow], provider: &str) -> bool {
    plan.iter()
        .all(|a| a.state == ArticleState::Posted && a.provider_id.as_deref() == Some(provider))
}

#[tokio::test]
async fn posts_on_several_sockets_at_once() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let plan = rig.plan(&s).await;
    assert_eq!(plan.len(), 10);
    assert!(all_posted_by(&plan, "p0"));
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
    assert_eq!(rig.bridge.nntp.connects(), 4);
    assert_eq!(rig.bridge.nntp.peak(), 4);
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 4);
    assert_eq!(rig.bridge.catalog.renewals.get(), 0);
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 1);
    assert_eq!(
        rig.bridge.catalog.outbox(&s.extent).stage,
        OutboxStage::Verify
    );
    assert_eq!(
        rig.run_post(&rig.seed(2, &[7; 1000]).await).await,
        JobOutcome::Ack
    );
}

#[tokio::test]
async fn sockets_follow_the_setting_and_the_work() {
    let mut rig = rig(&[spec("bb0", 9)]).await;
    rig.bridge.cfg.post_sockets = 2;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.peak(), 2);

    rig.bridge.cfg.post_sockets = 8;
    let one = rig.seed(2, &[7; 1000]).await;
    assert_eq!(rig.run_post(&one).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.connects(), 3);
    assert_eq!(rig.bridge.nntp.peak(), 2);
}

#[tokio::test]
async fn permits_bound_the_sockets_of_overlapping_jobs() {
    let rig = rig(&[spec("bb0", 6)]).await;
    let mut seeded = Vec::new();
    for n in 1..=3 {
        seeded.push(rig.seed(n, &marked_plaintext(PLAIN_LEN)).await);
    }

    let (a, b, c) = tokio::join!(
        rig.run_post(&seeded[0]),
        rig.run_post(&seeded[1]),
        rig.run_post(&seeded[2]),
    );
    assert_eq!([a, b], [JobOutcome::Ack, JobOutcome::Ack]);
    assert!(matches!(c, JobOutcome::Retry { delay_secs } if (15..=60).contains(&delay_secs)));
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 5);
    assert_eq!(rig.bridge.nntp.peak(), 5);
    assert_eq!(rig.bridge.nntp.connects(), 5);
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(rig.bridge.catalog.outbox(&seeded[2].extent).attempts, 0);
    assert_eq!(rig.servers[0].posted_count().await, 20);
}

#[tokio::test]
async fn expired_lease_with_several_sockets_writes_nothing() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    let thief = RefCell::new(None);
    let outcome = rig
        .run_post_and(&s, 0, 1, async || {
            rig.bridge.clock.advance_secs(LEASE_SECS + 1);
            *thief.borrow_mut() = rig.try_claim(&s, OutboxStage::Post).await;
        })
        .await;
    assert_eq!(outcome, JobOutcome::Ack);
    let thief = thief.into_inner().expect("the expired lease is claimable");

    let plan = rig.plan(&s).await;
    let before = rig.servers[0].posted_count().await;
    assert!(before < plan.len(), "stored {before}");
    assert!(plan.iter().all(|a| a.state == ArticleState::Planned));
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 0);
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!(outbox.stage, OutboxStage::Post);
    assert_eq!(outbox.token, thief.token);
    assert!(rig.bridge.jobs.sent().is_empty());
    assert_eq!(rig.bridge.nntp.live(), 0);

    let job = rig.job(&s).await;
    assert_eq!(rig.bridge.post_stage(&thief, &job).await, JobOutcome::Ack);
    let done = rig.plan(&s).await;
    assert!(all_posted_by(&done, "p0"));
    assert_eq!(id_set(&done), id_set(&plan));
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
}

#[tokio::test]
async fn stolen_lease_refuses_the_whole_batch() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    let outcome = rig
        .run_post_and(&s, 0, 2, async || {
            rig.bridge.catalog.edit(&s.extent, |e| e.outbox.token += 1);
        })
        .await;
    assert_eq!(outcome, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert!(plan.iter().all(|a| a.state == ArticleState::Planned));
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 1);
    assert_eq!(
        rig.bridge.catalog.outbox(&s.extent).stage,
        OutboxStage::Post
    );
    assert!(rig.bridge.jobs.sent().is_empty());
}

#[tokio::test]
async fn lost_reply_on_one_socket_is_looked_up() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    rig.servers[0].drop_next_posts(1).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p0"));
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
    assert_eq!(rig.bridge.nntp.connects(), 5);
    assert_eq!(rig.bridge.nntp.peak(), 4);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn job_metrics_count_written_bytes_even_when_the_reply_is_lost() {
    use velmora_bridge::{metrics::job_point, trace::observe_job};

    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.bridge.cfg.providers[0].id = "p1".into();
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    rig.servers[0].drop_next_posts(1).await;
    let b = &rig.bridge;
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: s.extent.clone(),
        generation: s.generation.clone(),
        stage: OutboxStage::Post,
    };
    let (outcome, trace) = observe_job(&b.clock, b.run_job(&job)).await;
    assert_eq!(outcome, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
    assert_eq!(b.nntp.connects(), 5, "the dropped reply forced a redial");
    let point = job_point(&trace, "velmora-post", 1).expect("sampled post");
    let written: u64 = plan.iter().map(|row| row.cipher_len).sum();
    assert_eq!(point.doubles[13], written as f64);
}

#[tokio::test]
async fn a_socket_without_a_provider_slot_leaves_the_rest_working() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let addr = rig.servers[0].addr();
    let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
    let held = (dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap());

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p0"));
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
    assert_eq!(rig.bridge.nntp.connects(), 3);
    held.0.quit().await;
    held.1.quit().await;
}

async fn spread_rig() -> Rig {
    rig(&[spec("bb0", 5), spec("bb1", 5)]).await
}

async fn assert_posted_once(rig: &Rig, plan: &[ArticleRow]) {
    let on = [stored(rig, 0).await, stored(rig, 1).await];
    assert!(on[0].is_disjoint(&on[1]), "an article was posted twice");
    for row in plan {
        assert_eq!(row.state, ArticleState::Posted);
        let at = usize::from(row.provider_id.as_deref() == Some("p1"));
        assert!(on[at].contains(&format!("<{}>", row.message_id)));
    }
    assert_eq!(on[0].len() + on[1].len(), plan.len());
}

#[tokio::test]
async fn articles_spread_over_the_providers_of_a_tier() {
    let rig = spread_rig().await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let plan = rig.plan(&s).await;
    assert_eq!(plan.len(), 10);
    assert_posted_once(&rig, &plan).await;
    assert!(rig.servers[0].posted_count().await > 0);
    assert!(rig.servers[1].posted_count().await > 0);
    assert_eq!(rig.bridge.nntp.connects(), 4);
    assert_eq!(rig.bridge.nntp.peak(), 4);
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 2);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p1"], 2);
    assert_eq!(rig.bridge.catalog.renewals.get(), 0);
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 1);
    assert_eq!(
        rig.bridge.catalog.outbox(&s.extent).stage,
        OutboxStage::Verify
    );
}

#[tokio::test]
async fn sockets_go_round_the_providers() {
    let rig = rig(&[spec("bb0", 5), spec("bb1", 5), spec("bb2", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let peak = rig.bridge.catalog.permit_peak.borrow().clone();
    assert_eq!([peak["p0"], peak["p1"], peak["p2"]], [2, 1, 1]);
    let mut all = BTreeSet::new();
    for server in 0..3 {
        all.extend(stored(&rig, server).await);
    }
    let plan = rig.plan(&s).await;
    assert_eq!(all, id_set(&plan));
    assert_eq!(
        rig.servers[0].posted_count().await
            + rig.servers[1].posted_count().await
            + rig.servers[2].posted_count().await,
        10
    );
}

#[tokio::test]
async fn spread_post_is_idempotent_after_a_crash() {
    let rig = spread_rig().await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    rig.bridge.catalog.fail_mark_posted.set(2);
    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));
    let planned = rig.plan(&s).await;
    assert!(planned.iter().all(|a| a.state == ArticleState::Planned));
    assert_eq!(
        rig.servers[0].posted_count().await + rig.servers[1].posted_count().await,
        10
    );

    rig.bridge.clock.advance_secs(LEASE_SECS + 1);
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert_eq!(id_set(&plan), id_set(&planned));
    let on = [stored(&rig, 0).await, stored(&rig, 1).await];
    for row in &plan {
        assert_eq!(row.state, ArticleState::Posted);
        let at = usize::from(row.provider_id.as_deref() == Some("p1"));
        assert!(on[at].contains(&format!("<{}>", row.message_id)));
    }
}

#[tokio::test]
async fn a_refusing_provider_leaves_the_work_to_the_others() {
    let rig = spread_rig().await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    rig.servers[1].set_posting_allowed(false).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p0"));
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
    assert_eq!(rig.servers[1].posted_count().await, 0);
    assert_eq!(rig.bridge.catalog.outbox(&s.extent).attempts, 1);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_provider_without_a_slot_is_passed_over() {
    let rig = spread_rig().await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let p1 = &rig.bridge.cfg.providers[1];
    let now = rig.bridge.clock.now();
    let class = PermitClass::Background;
    while let Some(_held) = rig
        .bridge
        .catalog
        .acquire_permit(p1, class, "other", now)
        .await
        .unwrap()
    {}

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p0"));
    assert_eq!(rig.servers[1].posted_count().await, 0);
    assert_eq!(rig.bridge.nntp.peak(), 4);
}

#[tokio::test]
async fn a_lower_tier_is_only_a_backup() {
    let mut rig = spread_rig().await;
    rig.bridge.cfg.providers[1].priority = 1;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert_eq!(rig.servers[0].posted_count().await, 10);
    assert_eq!(rig.servers[1].posted_count().await, 0);

    rig.servers[0].set_posting_allowed(false).await;
    let s = rig.seed(2, &marked_plaintext(PLAIN_LEN)).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p1"));
    assert_eq!(rig.servers[1].posted_count().await, 10);
}

#[tokio::test]
async fn job_metrics_separate_dials_from_wire_and_count_only_sent_bodies() {
    use velmora_bridge::{metrics::job_point, trace::observe_job};

    for deferred in [false, true] {
        let mut rig = spread_rig().await;
        let b = &mut rig.bridge;
        b.cfg.post_sockets = 1;
        b.cfg.providers[0].id = "p1".into();
        b.cfg.providers[1].id = "p2".into();
        b.cfg.providers[1].priority = 1;
        rig.servers[0].set_posting_allowed(false).await;
        let s = rig.seed(1, &[7; 1000]).await;
        let b = &rig.bridge;
        b.nntp.slow(&b.clock, 7);
        b.safety.advance_reads_on(&b.clock, 3);
        if deferred {
            b.catalog
                .slow_next_acquire
                .replace(Some((b.clock.clone(), 20_000)));
            b.catalog
                .slow_next_renewal
                .replace(Some((b.clock.clone(), 25_000)));
        }
        let job = Job::Extent {
            v: JOB_VERSION,
            extent: s.extent.clone(),
            generation: s.generation.clone(),
            stage: OutboxStage::Post,
        };
        let prior = events().len();
        let (outcome, trace) = observe_job(&b.clock, b.run_job(&job)).await;
        assert_eq!(outcome, JobOutcome::Ack);
        let point = job_point(&trace, "velmora-post", 1).expect("sampled post");
        let calls = b.nntp.calls();
        let wire_calls = calls
            .iter()
            .filter(|(kind, _)| matches!(*kind, "post" | "stat"))
            .count();
        assert_eq!(b.nntp.connects(), 2);
        let connect_ms = if deferred { 14.0 } else { 17.0 };
        assert_eq!((point.doubles[5], point.doubles[6]), (3.0, connect_ms));
        assert_eq!(point.doubles[7], (7 * wire_calls) as f64);
        assert_eq!(point.doubles[13], 0.0, "initial 440 was before the body");
        let plan = rig.plan(&s).await;
        assert!(all_posted_by(&plan, "p2"));
        assert_eq!(point.doubles[14], plan[0].cipher_len as f64);
        if deferred {
            let events = events();
            let events = &events[prior..];
            assert!(
                events.iter().position(|e| *e == "plan").unwrap()
                    < events.iter().position(|e| *e == "connect").unwrap()
            );
        }
    }
}

#[tokio::test]
async fn spread_post_with_a_stale_lease_writes_nothing() {
    let rig = spread_rig().await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    let thief = RefCell::new(None);
    let outcome = rig
        .run_post_and(&s, 1, 1, async || {
            rig.bridge.clock.advance_secs(LEASE_SECS + 1);
            *thief.borrow_mut() = rig.try_claim(&s, OutboxStage::Post).await;
        })
        .await;
    assert_eq!(outcome, JobOutcome::Ack);
    let thief = thief.into_inner().expect("the expired lease is claimable");
    let plan = rig.plan(&s).await;
    assert!(plan.iter().all(|a| a.state == ArticleState::Planned));
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 0);
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!(
        (outbox.stage, outbox.token),
        (OutboxStage::Post, thief.token)
    );
    assert!(rig.bridge.jobs.sent().is_empty());
}

#[tokio::test]
async fn one_article_reaches_the_other_provider_of_the_tier() {
    for refusing in [0, 1] {
        let rig = spread_rig().await;
        let s = rig.seed(1, &[7; 1000]).await;
        rig.servers[refusing].set_posting_allowed(false).await;

        assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
        let plan = rig.plan(&s).await;
        assert_eq!(plan.len(), 1);
        assert!(all_posted_by(&plan, &format!("p{}", 1 - refusing)));
        assert_eq!(rig.servers[refusing].posted_count().await, 0);
        assert_eq!(stored(&rig, 1 - refusing).await, id_set(&plan));
        assert_eq!(rig.bridge.nntp.live(), 0);
    }
}

#[tokio::test]
async fn providers_beyond_the_socket_limit_are_asked_too() {
    let mut rig = rig(&[spec("bb0", 5), spec("bb1", 5), spec("bb2", 5)]).await;
    rig.bridge.cfg.post_sockets = 2;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    rig.servers[0].set_posting_allowed(false).await;
    rig.servers[1].set_posting_allowed(false).await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p2"));
    assert_eq!(stored(&rig, 2).await, id_set(&plan));
    assert!(rig.bridge.nntp.peak() <= 2);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_login_refused_for_the_limit_defers_the_job() {
    let mut rig = rig(&[spec("bb0", 5), spec("bb1", 5), spec("bb2", 5)]).await;
    rig.bridge.cfg.providers[2].priority = 1;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let addr = rig.servers[0].addr();
    let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(dial(&cfg).await.unwrap());
    }
    rig.servers[1].set_posting_allowed(false).await;

    let outcome = rig.run_post(&s).await;
    assert!(matches!(outcome, JobOutcome::Retry { delay_secs } if delay_secs < 120));
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!((outbox.stage, outbox.attempts), (OutboxStage::Post, 0));
    assert_eq!(outbox.last_error, None);
    for server in &rig.servers {
        assert_eq!(server.posted_count().await, 0);
    }
    assert_eq!(rig.bridge.nntp.live(), 0);

    for client in held {
        client.quit().await;
    }
    rig.bridge.clock.advance_secs(120);
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert!(all_posted_by(&rig.plan(&s).await, "p0"));
    assert_eq!(rig.servers[2].posted_count().await, 0);
}

#[tokio::test]
async fn a_long_post_sends_quit_only_while_its_renewed_permits_have_time() {
    let cutoff_ms = i64::from(PERMIT_SECS - QUIT_SECS) * 1000;
    for (sockets, acquire_ms, call_ms, expected_quits) in [
        (1, 0, cutoff_ms, 0),
        (1, 110_000, 5_000, 1),
        (2, 0, 40_000, 2),
    ] {
        let mut rig = rig(&[spec("bb0", 5)]).await;
        rig.bridge.cfg.post_sockets = sockets;
        let s = rig.seed(1, &marked_plaintext(1_500_000)).await;
        let quits = std::rc::Rc::new(Cell::new(0));
        let count = quits.clone();
        before_quit(move |_| {
            count.set(count.get() + 1);
            None
        });
        let b = &rig.bridge;
        b.catalog
            .slow_next_acquire
            .replace(Some((b.clock.clone(), acquire_ms)));
        b.nntp.slow(&b.clock, call_ms);
        let start = b.clock.now();

        assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
        assert!(b.clock.now().0 - start.0 > cutoff_ms);
        assert_eq!(rig.server().posted_count().await, 3);
        assert_eq!(b.nntp.live(), 0);
        assert_eq!(quits.get(), expected_quits);
    }
}

#[tokio::test]
async fn slow_calls_never_start_on_an_old_renewal() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.bridge.cfg.post_sockets = 1;
    let s = rig.seed(1, &marked_plaintext(1_400_000)).await;
    rig.servers[0].drop_next_posts(1).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 55_000);
    let claimed = rig.bridge.clock.now();

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let calls = rig.bridge.nntp.calls();
    let mut renewed = rig.bridge.catalog.renewed_at.borrow().clone();
    assert!(renewed.iter().all(|r| *r > claimed));
    renewed.push(claimed);
    for what in ["connect", "stat", "post"] {
        assert!(calls.iter().any(|c| c.0 == what), "no {what} was made");
    }
    assert!(calls.len() as i64 * 55_000 > i64::from(PERMIT_SECS) * 1000);
    for (what, at) in calls {
        let fresh = renewed.iter().any(|r| (0..=19_999).contains(&(at.0 - r.0)));
        assert!(fresh, "{what} at {} started on an old renewal", at.0 - T0.0);
    }
    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p0"));
    assert_eq!(stored(&rig, 0).await, id_set(&plan));
}

#[tokio::test]
async fn a_full_account_leaves_the_work_to_the_rest_of_the_tier() {
    for full in [0, 1] {
        let mut rig = spread_rig().await;
        rig.bridge.cfg.post_sockets = 1;
        let s = rig.seed(1, &marked_plaintext(1_400_000)).await;
        let addr = rig.servers[full].addr();
        let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
        let mut held = Vec::new();
        for _ in 0..5 {
            held.push(dial(&cfg).await.unwrap());
        }

        let connects = || events().iter().filter(|e| **e == "connect").count();
        let before = connects();
        assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
        let plan = rig.plan(&s).await;
        assert!(all_posted_by(&plan, &format!("p{}", 1 - full)));
        assert_eq!(rig.servers[full].posted_count().await, 0);
        assert_eq!(connects() - before, if full == 0 { 2 } else { 1 });
        assert_eq!(rig.bridge.nntp.live(), 0);
        for client in held {
            client.quit().await;
        }
    }
}

#[tokio::test]
async fn a_provider_that_was_busy_and_then_failed_does_not_hold_the_job() {
    let mut rig = rig(&[spec("bb0", 5), spec("bb1", 5), spec("bb2", 5)]).await;
    rig.bridge.cfg.providers[2].priority = 1;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    rig.servers[0].set_posting_allowed(false).await;
    rig.servers[1].set_posting_allowed(false).await;
    let p0 = &rig.bridge.cfg.providers[0];
    let now = rig.bridge.clock.now();
    let mut held = Vec::new();
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(p0, PermitClass::Background, "other", now)
        .await
        .unwrap()
    {
        held.push(permit);
    }
    rig.bridge
        .catalog
        .free_after_refusal
        .borrow_mut()
        .extend(held);

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let plan = rig.plan(&s).await;
    assert!(all_posted_by(&plan, "p2"));
    assert_eq!(rig.servers[2].posted_count().await, 10);
}

#[tokio::test]
async fn a_lost_reply_is_remembered_across_providers() {
    let mut rig = spread_rig().await;
    rig.bridge.cfg.providers[1].priority = 1;
    rig.bridge.cfg.post_sockets = 1;
    let s = rig.seed(1, &marked_plaintext(400_000)).await;
    rig.servers[0].drop_next_posts(1).await;
    rig.servers[0].set_stat_lag(true).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);

    let refuse = async || rig.servers[0].set_posting_allowed(false).await;
    assert_eq!(rig.run_post_and(&s, 0, 1, refuse).await, JobOutcome::Ack);

    let calls: Vec<&str> = rig.bridge.nntp.calls().iter().map(|c| c.0).collect();
    assert_eq!(
        calls,
        ["connect", "post", "connect", "stat", "post", "connect", "stat", "post"]
    );
    let plan = rig.plan(&s).await;
    assert_eq!(plan.len(), 1);
    assert!(all_posted_by(&plan, "p1"));
}

#[tokio::test]
async fn a_catalogue_failure_at_the_record_is_tried_again() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.bridge.cfg.post_sockets = 1;
    let s = rig.seed(1, &marked_plaintext(1_400_000)).await;
    rig.bridge.catalog.fail_mark_posted.set(1);

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let plan = rig.plan(&s).await;
    assert!(plan.len() >= 2);
    assert!(plan.iter().all(|a| a.state == ArticleState::Posted));
    assert_eq!(rig.servers[0].posted_count().await, plan.len());
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 2);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_stale_lease_records_nothing() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.bridge.cfg.post_sockets = 1;
    let s = rig.seed(1, &marked_plaintext(1_400_000)).await;
    rig.bridge
        .catalog
        .fault
        .set(Some(Fault::StealLeaseBefore(0)));

    rig.run_post(&s).await;

    let plan = rig.plan(&s).await;
    assert!(plan.iter().all(|a| a.state == ArticleState::Planned));
    assert_eq!(rig.servers[0].posted_count().await, plan.len());
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 1);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_job_without_a_slot_does_not_load_the_extent() {
    let mut rig = rig(&[spec("bb0", 5), spec("bb1", 5)]).await;
    rig.bridge.cfg.providers[1].priority = 1;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let p0 = &rig.bridge.cfg.providers[0];
    let now = rig.bridge.clock.now();
    let mut held = Vec::new();
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(p0, PermitClass::Background, "other", now)
        .await
        .unwrap()
    {
        held.push(permit);
    }
    let reads = rig.bridge.safety.gets();

    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));

    assert_eq!(rig.bridge.safety.gets(), reads);
    assert!(rig.plan(&s).await.is_empty());
    assert_eq!(rig.bridge.nntp.connects(), 0);
    assert_eq!(rig.servers[1].posted_count().await, 0);
    for permit in held {
        rig.bridge.catalog.release_permit(&permit).await.unwrap();
    }
    assert_eq!(rig.bridge.catalog.outbox(&s.extent).attempts, 0);
    rig.bridge.clock.advance_secs(600);
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert!(all_posted_by(&rig.plan(&s).await, "p0"));
}

#[tokio::test]
async fn a_job_without_a_slot_waits_for_one_under_its_claim() {
    let mut rig = rig(&[spec("bb0", 5), spec("bb1", 5)]).await;
    rig.bridge.cfg.providers[1].priority = 1;
    rig.with_timer();
    let (gone, kept) = (
        rig.seed(1, &marked_plaintext(PLAIN_LEN)).await,
        rig.seed(2, &marked_plaintext(PLAIN_LEN)).await,
    );
    let now = rig.bridge.clock.now();
    let half = i64::from(PERMIT_SECS) * 500;
    rig.take_slots(0, now.plus_ms(-half)).await;

    assert_eq!(rig.run_post(&gone).await, JobOutcome::Ack);

    let waited = rig.bridge.clock.now().0 - now.0;
    assert!(
        (half..=jobs::SLOT_WAIT_MS - 1).contains(&waited),
        "{waited}"
    );
    assert!(all_posted_by(&rig.plan(&gone).await, "p0"));
    assert_eq!(rig.bridge.nntp.live(), 0);

    let now = rig.bridge.clock.now();
    rig.take_slots(0, now.plus_secs(30)).await;
    let reads = rig.bridge.safety.gets();

    assert!(matches!(
        rig.run_post(&kept).await,
        JobOutcome::Retry { .. }
    ));

    let waited = rig.bridge.clock.now().0 - now.0;
    let poll = i64::from(jobs::SLOT_POLL_MS);
    assert!(
        (jobs::SLOT_WAIT_MS..=jobs::SLOT_WAIT_MS + poll - 1).contains(&waited),
        "{waited}"
    );
    assert_eq!(rig.bridge.safety.gets(), reads);
    assert!(rig.plan(&kept).await.is_empty());
    assert_eq!(rig.bridge.catalog.outbox(&kept.extent).attempts, 0);
    assert_eq!(rig.servers[1].posted_count().await, 0);
}

#[tokio::test]
async fn a_wait_on_many_providers_stays_within_its_catalogue_calls() {
    assert_eq!(jobs::slot_poll_ms(1), jobs::SLOT_POLL_MS);
    for providers in [1, 2, 4, 5, 32] {
        let poll = i64::from(jobs::slot_poll_ms(providers));
        let sleeps = (jobs::SLOT_WAIT_MS + poll - 1) / poll;
        let calls = sleeps * (1 + 3 * providers as i64);
        assert!(calls <= jobs::SLOT_WAIT_CALLS, "{providers}: {calls}");
    }
    let mut rig = rig(&[
        spec("bb0", 2),
        spec("bb0", 2),
        spec("bb0", 2),
        spec("bb0", 2),
    ])
    .await;
    rig.with_timer();
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let now = rig.bridge.clock.now();
    for index in 0..4 {
        rig.take_slots(index, now.plus_secs(30)).await;
    }
    let before = rig.bridge.catalog.slot_asks();

    assert!(matches!(rig.run_post(&s).await, JobOutcome::Retry { .. }));

    let after = rig.bridge.catalog.slot_asks();
    let (loads, acquires) = (after.0 - before.0, after.1 - before.1);
    assert_eq!(acquires, 4 * loads);
    let poll = i64::from(jobs::slot_poll_ms(4));
    assert_eq!(i64::from(loads), 1 + (jobs::SLOT_WAIT_MS + poll - 1) / poll);
    let calls = i64::from(loads - 1) + 3 * i64::from(acquires - 4);
    assert!(calls <= jobs::SLOT_WAIT_CALLS, "{calls}");
    assert_eq!(rig.bridge.catalog.outbox(&s.extent).attempts, 0);
}

#[tokio::test]
async fn a_catalogue_error_at_a_later_ask_ends_the_wait_as_a_put_off() {
    for acquire in [false, true] {
        let mut rig = rig(&[spec("bb0", 5)]).await;
        rig.with_timer();
        let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
        let now = rig.bridge.clock.now();
        rig.take_slots(0, now.plus_secs(30)).await;
        let asks = rig.bridge.catalog.slot_asks().0;
        rig.bridge.catalog.fail_slot_asks(asks + 3, acquire);

        let out = rig.run_post(&s).await;

        let JobOutcome::Retry { delay_secs } = out else {
            panic!("{acquire}: {out:?}");
        };
        assert!((15..=60).contains(&delay_secs), "{acquire}: {delay_secs}");
        let ended = rig.bridge.clock.now();
        assert_eq!(ended.0 - now.0, 2 * i64::from(jobs::SLOT_POLL_MS));
        let row = rig.bridge.catalog.outbox(&s.extent);
        assert_eq!(
            (row.attempts, row.next_at),
            (0, ended.plus_secs(delay_secs))
        );
        assert_eq!(rig.bridge.nntp.connects(), 0);
    }
}

#[tokio::test]
async fn a_cooldown_that_begins_during_the_wait_puts_the_job_off() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.with_timer();
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let now = rig.bridge.clock.now();
    let half = i64::from(PERMIT_SECS) * 500;
    rig.take_slots(0, now.plus_ms(-half)).await;
    let until = now.plus_secs(600);
    rig.bridge.catalog.cool_from("p0", now.plus_secs(10), until);
    let (connects, reads) = (rig.bridge.nntp.connects(), rig.bridge.safety.gets());

    let out = rig.run_post(&s).await;

    assert!(matches!(out, JobOutcome::Retry { .. }), "{out:?}");
    let waited = rig.bridge.clock.now().0 - now.0;
    assert!((10_000..=half - 1).contains(&waited), "{waited}");
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert_eq!(rig.bridge.safety.gets(), reads);
    let row = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!((row.attempts, row.next_at), (0, until));
}

#[tokio::test]
async fn a_socket_that_lost_its_permit_mid_post_stops() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.bridge.cfg.post_sockets = 2;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let release = rig.bridge.nntp.park_next_post();
    let calls_then = Cell::new(0);
    let renewed_in_flight = Cell::new(false);

    let revoke = async || {
        let renewals = rig.bridge.catalog.renewals.get();
        rig.bridge.catalog.revoke_permits();
        rig.bridge.clock.advance_secs(30);
        calls_then.set(rig.bridge.nntp.calls().len());
        let deadline = std::time::Instant::now() + WAIT_TIMEOUT;
        while std::time::Instant::now() < deadline {
            if rig.bridge.catalog.renewals.get() != renewals {
                renewed_in_flight.set(true);
                break;
            }
            tokio::task::yield_now().await;
        }
        release.set(true);
    };
    let outcome = rig.run_post_and(&s, 0, 2, revoke).await;

    assert!(matches!(outcome, JobOutcome::Retry { .. }));
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!((outbox.stage, outbox.attempts), (OutboxStage::Post, 0));
    assert!(release.get(), "the permits were never taken over");
    assert!(
        renewed_in_flight.get(),
        "no renewal while the POST was in flight"
    );
    let calls = rig.bridge.nntp.calls();
    assert_eq!(calls.len(), calls_then.get(), "{calls:?}");
    let plan = rig.plan(&s).await;
    let on_server = stored(&rig, 0).await;
    assert!(on_server.len() >= 2 && on_server.len() < plan.len());
    assert!(plan.iter().all(|a| a.state == ArticleState::Planned));
    assert_eq!(rig.bridge.catalog.mark_batches.get(), 0);
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.bridge.clock.advance_secs(600);
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let done = rig.plan(&s).await;
    assert!(done.iter().all(|a| a.state == ArticleState::Posted));
    assert_eq!(stored(&rig, 0).await, id_set(&done));
    assert_eq!(rig.servers[0].posted_count().await, done.len());
    let calls = rig.bridge.nntp.calls();
    let count = |what: &str| {
        let second = &calls[calls_then.get()..];
        second.iter().filter(|c| c.0 == what).count()
    };
    assert_eq!(count("stat"), done.len(), "{calls:?}");
    assert_eq!(count("post"), done.len() - on_server.len(), "{calls:?}");
}

#[tokio::test]
async fn one_address_carries_every_socket_of_a_job() {
    let mut rig = rig(&[spec("bb0", 6)]).await;
    rig.bridge.cfg.providers[0].max_ips = Some(1);
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    assert!(all_posted_by(&rig.plan(&s).await, "p0"));
    assert_eq!(rig.bridge.nntp.connects(), 4);
    assert_eq!(rig.bridge.nntp.peak(), 4);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 4);
    assert_eq!(rig.bridge.catalog.holder_peak.borrow()["p0"], 1);

    rig.bridge.cfg.post_sockets = 8;
    let s = rig.seed(2, &marked_plaintext(PLAIN_LEN)).await;
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.peak(), 6);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 6);
    assert_eq!(rig.bridge.catalog.holder_peak.borrow()["p0"], 1);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn overlapping_jobs_share_addresses_not_only_connections() {
    let mut rig = rig(&[spec("bb0", 12)]).await;
    rig.bridge.cfg.providers[0].max_ips = Some(1);
    let mut seeded = Vec::new();
    for n in 1..=3 {
        seeded.push(rig.seed(n, &marked_plaintext(PLAIN_LEN)).await);
    }

    let outcomes = tokio::join!(
        rig.run_post(&seeded[0]),
        rig.run_post(&seeded[1]),
        rig.run_post(&seeded[2]),
    );
    let outcomes = [outcomes.0, outcomes.1, outcomes.2];
    assert_eq!(outcomes[0], JobOutcome::Ack);
    for (outcome, s) in outcomes.iter().zip(&seeded).skip(1) {
        assert!(
            matches!(outcome, JobOutcome::Retry { delay_secs } if (15..=60).contains(delay_secs))
        );
        let outbox = rig.bridge.catalog.outbox(&s.extent);
        assert_eq!((outbox.stage, outbox.attempts), (OutboxStage::Post, 0));
        assert_eq!(outbox.last_error, None);
    }
    assert_eq!(rig.bridge.catalog.holder_peak.borrow()["p0"], 1);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 4);
    assert_eq!(rig.bridge.nntp.peak(), 4);
    assert_eq!(rig.bridge.nntp.connects(), 4);
    assert_eq!(rig.servers[0].posted_count().await, 10);

    rig.bridge.clock.advance_secs(60);
    assert_eq!(rig.run_post(&seeded[1]).await, JobOutcome::Ack);
    assert_eq!(rig.servers[0].posted_count().await, 20);
}

#[tokio::test]
async fn jobs_leave_an_address_for_reads() {
    let mut rig = rig(&[spec("bb0", 16)]).await;
    rig.bridge.cfg.providers[0].max_ips = Some(3);
    let mut seeded = Vec::new();
    for n in 1..=3 {
        seeded.push(rig.seed(n, &marked_plaintext(PLAIN_LEN)).await);
    }

    let (a, b, c) = tokio::join!(
        rig.run_post(&seeded[0]),
        rig.run_post(&seeded[1]),
        rig.run_post(&seeded[2]),
    );
    assert_eq!([a, b], [JobOutcome::Ack, JobOutcome::Ack]);
    assert!(matches!(c, JobOutcome::Retry { .. }));
    assert_eq!(rig.bridge.catalog.outbox(&seeded[2].extent).attempts, 0);
    assert_eq!(rig.bridge.catalog.holder_peak.borrow()["p0"], 2);
    assert_eq!(rig.bridge.catalog.permit_peak.borrow()["p0"], 8);
    assert_eq!(rig.bridge.nntp.peak(), 8);
}

#[tokio::test]
async fn a_job_that_lost_its_address_stops() {
    let mut rig = rig(&[spec("bb0", 6)]).await;
    rig.bridge.cfg.providers[0].max_ips = Some(1);
    rig.bridge.cfg.post_sockets = 2;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let release = rig.bridge.nntp.park_next_post();
    let calls_then = Cell::new(0);

    let revoke = async || {
        let renewals = rig.bridge.catalog.renewals.get();
        rig.bridge.catalog.revoke_permits();
        rig.bridge.clock.advance_secs(30);
        calls_then.set(rig.bridge.nntp.calls().len());
        let deadline = std::time::Instant::now() + WAIT_TIMEOUT;
        while std::time::Instant::now() < deadline {
            if rig.bridge.catalog.renewals.get() != renewals {
                break;
            }
            tokio::task::yield_now().await;
        }
        release.set(true);
    };
    let outcome = rig.run_post_and(&s, 0, 2, revoke).await;

    assert!(matches!(outcome, JobOutcome::Retry { .. }));
    assert!(release.get(), "the permits were never taken over");
    assert_eq!(rig.bridge.catalog.outbox(&s.extent).attempts, 0);
    let calls = rig.bridge.nntp.calls();
    assert_eq!(calls.len(), calls_then.get(), "{calls:?}");
    assert_eq!(rig.bridge.nntp.connects(), 2);
    assert_eq!(rig.bridge.nntp.live(), 0);
    let load = rig
        .bridge
        .catalog
        .provider_load(rig.bridge.clock.now())
        .await
        .unwrap();
    assert_eq!((load[0].held, load[0].holders), (2, 1));
    assert!(rig.plan(&s).await.iter().any(|a| a.posted_at.is_none()));

    let first = rig.bridge.catalog.granted.borrow().clone();
    rig.bridge.clock.advance_secs(600);
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let granted = rig.bridge.catalog.granted.borrow();
    let names = |all: &[(String, String)]| -> BTreeSet<String> {
        all.iter().map(|(_, holder)| holder.clone()).collect()
    };
    let (before, after) = (names(&first), names(&granted[first.len()..]));
    assert_eq!((before.len(), after.len()), (1, 1), "{granted:?}");
    assert!(before.is_disjoint(&after), "{granted:?}");
    let job = format!("job:{}:", s.extent);
    assert!(before.union(&after).all(|name| name.starts_with(&job)));
}

#[tokio::test]
async fn a_job_asks_for_its_slots_together() {
    let two = rig(&[spec("bb0", 5), spec("bb0", 5)]).await;
    two.bridge.catalog.acquire_takes_a_turn.set(true);
    let s = two.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    assert_eq!(two.run_post(&s).await, JobOutcome::Ack);

    assert_eq!(two.bridge.catalog.acquire_peak.get(), 2);
    let asked = events().iter().filter(|e| **e == "acquire").count();
    assert_eq!(asked, 4);
    let peak = two.bridge.catalog.permit_peak.borrow().clone();
    assert_eq!((peak["p0"], peak["p1"]), (2, 2));
    assert_eq!(two.bridge.catalog.permit_refusals.get(), 0);

    let one = rig(&[spec("bb0", 5)]).await;
    one.bridge.catalog.acquire_takes_a_turn.set(true);
    let s = one.seed(2, &marked_plaintext(PLAIN_LEN)).await;
    assert_eq!(one.run_post(&s).await, JobOutcome::Ack);
    assert_eq!(one.bridge.catalog.acquire_peak.get(), 3);
    assert_eq!(one.bridge.catalog.permit_peak.borrow()["p0"], 4);
}

#[tokio::test]
async fn sockets_connect_while_the_extent_loads() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);

    let events = events();
    let plan = events.iter().position(|e| *e == "plan").expect("planned");
    let connects: Vec<usize> = (0..events.len())
        .filter(|i| events[*i] == "connect")
        .collect();
    assert_eq!(connects.len(), 4);
    assert!(connects.iter().all(|at| *at < plan), "{events:?}");
    let posts: Vec<usize> = (0..events.len()).filter(|i| events[*i] == "post").collect();
    assert_eq!(posts.len(), 10);
    assert!(posts.iter().all(|at| *at > plan), "{events:?}");
    assert_eq!(rig.bridge.catalog.renewals.get(), 0);
    assert_eq!(rig.bridge.nntp.connects(), 4);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_post_job_leaves_its_timings() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: s.extent.clone(),
        generation: s.generation.clone(),
        stage: OutboxStage::Post,
    };

    assert_eq!(rig.bridge.run_job(&job).await, JobOutcome::Ack);

    let trace = trace::take(&s.extent).expect("a record");
    assert_eq!((trace.sockets, trace.articles), (4, 10));
    let line = trace.to_string();
    assert!(!line.contains(s.extent.as_str()), "{line}");
    assert!(line.contains("sockets=4 articles=10"), "{line}");
    assert_eq!(trace::take(&s.extent), None);
}

#[tokio::test]
async fn a_slow_renewal_leaves_the_connects_to_the_round() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    *rig.bridge.catalog.slow_next_renewal.borrow_mut() = Some((rig.bridge.clock.clone(), 25_000));

    let lease = rig.claim(&s, OutboxStage::Post).await;
    let job = rig.job(&s).await;
    rig.bridge.clock.advance_secs(20);
    assert_eq!(rig.bridge.post_stage(&lease, &job).await, JobOutcome::Ack);

    let events = events();
    let plan = events.iter().position(|e| *e == "plan").expect("planned");
    let connects: Vec<usize> = (0..events.len())
        .filter(|i| events[*i] == "connect")
        .collect();
    assert_eq!(connects.len(), 4);
    assert!(connects.iter().all(|at| *at > plan), "{events:?}");
    assert_eq!(rig.bridge.catalog.renewals.get(), 2);
    assert!(all_posted_by(&rig.plan(&s).await, "p0"));
}

#[tokio::test]
async fn sockets_that_failed_together_are_one_strike() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let dead = DeadPort::reserve();
    rig.bridge.cfg.providers[0].port = dead.port();
    rig.bridge
        .safety
        .corrupt(&s.extent.safety_key(), |b| b[100] ^= 1);

    let outcome = rig.run_post(&s).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");

    assert_eq!(events().iter().filter(|e| **e == "connect").count(), 4);
    assert_eq!(rig.bridge.catalog.failures_reported.get(), 1);
    assert_eq!(
        rig.bridge.catalog.outbox(&s.extent).last_error,
        Some(FailClass::Corrupt)
    );
}

/// A clock that went back does not say how old the claim is: another job may hold the row.
#[tokio::test]
async fn a_claim_made_ahead_of_the_clock_is_renewed_before_any_connect() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let lease = rig.claim(&s, OutboxStage::Post).await;
    let job = rig.job(&s).await;
    rig.bridge.clock.advance_ms(-5_000);
    rig.bridge.catalog.take_over(&s.extent);

    rig.bridge.post_stage(&lease, &job).await;

    assert_eq!(rig.bridge.catalog.renewals.get(), 1);
    assert_eq!(rig.bridge.nntp.connects(), 0);
    assert!(rig.plan(&s).await.is_empty());
}

#[tokio::test]
async fn a_renewal_that_ends_before_its_start_leaves_the_connects_to_the_round() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    *rig.bridge.catalog.slow_next_renewal.borrow_mut() = Some((rig.bridge.clock.clone(), -5_000));
    let lease = rig.claim(&s, OutboxStage::Post).await;
    let job = rig.job(&s).await;
    rig.bridge.clock.advance_secs(20);

    assert_eq!(rig.bridge.post_stage(&lease, &job).await, JobOutcome::Ack);

    let events = events();
    let first = |what| events.iter().position(|e| *e == what).expect(what);
    assert!(first("connect") > first("plan"), "{events:?}");
}

#[tokio::test]
async fn a_clock_that_goes_back_between_posts_renews_before_the_next_one() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.bridge.cfg.post_sockets = 1;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    rig.run_post_and(&s, 0, 2, async || {
        rig.bridge.catalog.take_over(&s.extent);
        rig.bridge.clock.advance_ms(-5_000);
    })
    .await;

    assert_eq!(rig.bridge.catalog.renewals.get(), 1);
    let posted = rig.servers[0].posted_count().await;
    assert!(posted < rig.plan(&s).await.len(), "{posted} posted");
}

#[tokio::test]
async fn a_clock_that_goes_back_ends_the_wait_for_a_slot() {
    let mut rig = rig(&[spec("bb0", 5)]).await;
    rig.with_timer();
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    rig.take_slots(0, rig.bridge.clock.now().plus_secs(30))
        .await;
    let lease = rig.claim(&s, OutboxStage::Post).await;
    let job = rig.job(&s).await;
    rig.bridge.clock.advance_ms(-5_000);
    let at = rig.bridge.clock.now();

    let outcome = rig.bridge.post_stage(&lease, &job).await;

    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    assert_eq!(rig.bridge.clock.now(), at, "it waited for a slot");
}

#[tokio::test]
async fn an_old_claim_is_renewed_before_any_connect() {
    let rig = rig(&[spec("bb0", 5)]).await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;
    let lease = rig.claim(&s, OutboxStage::Post).await;
    let job = rig.job(&s).await;
    rig.bridge.clock.advance_secs(20);
    let at = rig.bridge.clock.now();
    assert_eq!(rig.bridge.post_stage(&lease, &job).await, JobOutcome::Ack);
    assert_eq!(*rig.bridge.catalog.renewed_at.borrow(), [at]);
    assert!(all_posted_by(&rig.plan(&s).await, "p0"));

    let s = rig.seed(2, &marked_plaintext(PLAIN_LEN)).await;
    let connects = rig.bridge.nntp.connects();
    let posted = rig.servers[0].posted_count().await;
    let lease = rig.claim(&s, OutboxStage::Post).await;
    let job = rig.job(&s).await;
    rig.bridge.clock.advance_secs(20);
    rig.bridge.catalog.take_over(&s.extent);
    rig.bridge.post_stage(&lease, &job).await;
    assert_eq!(rig.bridge.catalog.renewals.get(), 2);
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert_eq!(rig.servers[0].posted_count().await, posted);
    assert!(rig.plan(&s).await.is_empty());
    assert_eq!(rig.bridge.nntp.live(), 0);
    let now = rig.bridge.clock.now();
    let free = rig.bridge.catalog.acquire_permit(
        &rig.bridge.cfg.providers[0],
        PermitClass::Background,
        "other",
        now,
    );
    assert!(free.await.unwrap().is_some());
}
