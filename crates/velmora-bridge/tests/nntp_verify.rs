mod nntp_support;

use nntp_support::*;
use velmora_bridge::config::Environment;
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::verify::{MISSING_BACKOFF_SECS, REVERIFY_SECS};
use velmora_bridge::*;

const PLAIN_LEN: usize = 1_500_000;

#[tokio::test]
async fn job_verify_wire_time_excludes_permit_renewal() {
    use velmora_bridge::{metrics::job_point, trace::observe_job};

    let rig = rig(&[Spec {
        backbone: "bb0",
        post: true,
        max_conns: 2,
    }])
    .await;
    let s = rig.seed(1, &[7; 1000]).await;
    rig.post(&s).await;
    let b = &rig.bridge;
    b.catalog
        .slow_next_acquire
        .replace(Some((b.clock.clone(), 20_000)));
    b.catalog.renew_takes.replace(Some((b.clock.clone(), 2000)));
    b.nntp.slow(&b.clock, 7);
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: s.extent.clone(),
        generation: s.generation.clone(),
        stage: OutboxStage::Verify,
    };
    let (outcome, trace) = observe_job(&b.clock, b.run_job(&job)).await;
    assert_eq!(outcome, JobOutcome::Ack);
    let point = job_point(&trace, "velmora-verify", 1).expect("sampled verify");
    assert_eq!(point.doubles[6], 7.0, "one dial");
    assert!(
        point.doubles[2] >= 22_000.0,
        "acquire and renewal were timed"
    );
    assert_eq!(point.doubles[7], 7.0, "one wire command, not the renewal");
}
const LONG_GRACE_SECS: u32 = 86_400;
const SECOND_REPOSTED: u32 = 15;

fn backoff(attempts: u32) -> u32 {
    60 << (attempts - 1)
}

fn without_repost_stamps(mut plan: Vec<ArticleRow>) -> Vec<ArticleRow> {
    plan.iter_mut().for_each(|a| a.reposted_at = None);
    plan
}

fn retry_delay(outcome: &JobOutcome) -> u32 {
    match outcome {
        JobOutcome::Retry { delay_secs } => *delay_secs,
        JobOutcome::Ack => panic!("expected a retry, got an ack"),
    }
}

impl Rig {
    async fn posted(&self, n: u8) -> (Seeded, Vec<ArticleRow>) {
        let s = self.seed(n, &marked_plaintext(PLAIN_LEN)).await;
        let plan = self.post(&s).await;
        (s, plan)
    }

    async fn verified_on_two(&self, n: u8) -> (Seeded, Vec<ArticleRow>) {
        let (s, plan) = self.posted(n).await;
        self.propagate(&s, 0, 1).await;
        assert_eq!(self.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        assert_eq!(self.outbox(&s).stage, OutboxStage::Release);
        assert_eq!(self.outbox(&s).cursor, 0);
        self.bridge.jobs.take();
        self.bridge.clock.advance_secs(1);
        (s, plan)
    }

    fn outbox(&self, s: &Seeded) -> OutboxRow {
        self.bridge.catalog.outbox(&s.extent)
    }

    fn rows(&self, s: &Seeded) -> Vec<VerificationRow> {
        self.bridge.catalog.verifications(&s.extent)
    }

    fn safety_held(&self, s: &Seeded) -> bool {
        self.bridge.safety.contains(&s.extent.safety_key())
            && self.bridge.catalog.extent(&s.extent).safety_state == SafetyState::Held
    }

    fn sent_stages(&self) -> Vec<(OutboxStage, u32)> {
        let sent = self.bridge.jobs.take();
        sent.iter()
            .map(|j| match &j.job {
                Job::Extent { stage, .. } => (*stage, j.delay_secs),
                other => panic!("unexpected job {other:?}"),
            })
            .collect()
    }

    fn sent_wakes(&self) -> Vec<(OutboxStage, u32, UnixMs)> {
        let sent = self.bridge.jobs.take();
        sent.iter()
            .map(|j| match &j.job {
                Job::Wake { stage, at, .. } => (*stage, j.delay_secs, *at),
                other => panic!("unexpected job {other:?}"),
            })
            .collect()
    }
}

#[tokio::test]
async fn verify_records_a_complete_pass_and_hands_over_to_release() {
    let rig = simple_rig().await;
    let (s, _) = rig.posted(1).await;
    let now = rig.bridge.clock.now();

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);

    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, VerifyResult::Ok);
    assert_eq!((rows[0].articles_ok, rows[0].articles_total), (3, 3));
    assert_eq!(
        (rows[0].backbone.as_str(), rows[0].provider_id.as_str()),
        ("bb0", "p0")
    );
    assert_eq!(rows[0].plan_rev, 1);
    assert_eq!(rows[0].verified_at, now);
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Release);
    assert_eq!(outbox.next_at, now);
    assert_eq!(outbox.cursor, 0);
    assert_eq!(rig.sent_stages(), [(OutboxStage::Release, 0)]);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn missing_is_retried_before_recorded() {
    let mut rig = simple_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, plan) = rig.posted(2).await;
    rig.server().hide(&plan[1].message_id).await;

    assert_eq!(MISSING_BACKOFF_SECS, [120, 600, 3600, 21_600]);
    for (step, wait) in (1u32..).zip(MISSING_BACKOFF_SECS) {
        let now = rig.bridge.clock.now();
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        let outbox = rig.outbox(&s);
        assert_eq!(outbox.stage, OutboxStage::Verify);
        assert_eq!(outbox.last_error, Some(FailClass::MissingPending));
        assert_eq!(outbox.next_at, now.plus_secs(wait));
        assert_eq!(outbox.cursor, step);
        assert!(rig.rows(&s).is_empty(), "nothing recorded at step {step}");
        assert!(rig.try_claim(&s, OutboxStage::Verify).await.is_none());
        rig.bridge.clock.advance_secs(wait);
    }

    assert_eq!(
        retry_delay(&rig.run(&s, OutboxStage::Verify).await),
        REVERIFY_SECS
    );
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, VerifyResult::Missing);
    assert_eq!((rows[0].articles_ok, rows[0].articles_total), (2, 3));
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Verify);
    assert_eq!(outbox.cursor, 0);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.server().posted_count().await, 3);

    rig.server().unhide(&plan[1].message_id).await;
    rig.bridge.clock.advance_secs(REVERIFY_SECS);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.rows(&s).last().unwrap().result, VerifyResult::Ok);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
}

#[tokio::test]
async fn late_article_passes_without_a_missing_row() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(3).await;
    rig.server().hide(&plan[2].message_id).await;

    assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), 120);
    rig.bridge.clock.advance_secs(120);
    assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), 600);
    rig.server().unhide(&plan[2].message_id).await;
    rig.bridge.clock.advance_secs(600);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);

    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, VerifyResult::Ok);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert_eq!(rig.outbox(&s).cursor, 0);
}

#[tokio::test]
async fn corrupt_article_is_recorded_as_corrupt() {
    let rig = simple_rig().await;
    let s = rig.seed(4, &marked_plaintext(PLAIN_LEN)).await;
    rig.post_with_planted_article(&s, 1).await;

    assert_eq!(
        retry_delay(&rig.run(&s, OutboxStage::Verify).await),
        REVERIFY_SECS
    );
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, VerifyResult::Corrupt);
    assert_eq!((rows[0].articles_ok, rows[0].articles_total), (2, 3));
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Verify);
    assert_eq!(outbox.last_error, Some(FailClass::Corrupt));
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn transport_failure_records_nothing() {
    let rig = simple_rig().await;
    let (s, _) = rig.posted(5).await;

    rig.server().drop_next_bodies(3).await;
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, backoff(rig.outbox(&s).attempts));
    assert!(rig.rows(&s).is_empty());
    assert_eq!(rig.outbox(&s).last_error, Some(FailClass::NntpError));
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.server().drop_next_bodies(1).await;
    rig.bridge.clock.advance_secs(delay);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.rows(&s).len(), 1);
    assert_eq!(rig.rows(&s)[0].result, VerifyResult::Ok);
}

#[tokio::test]
async fn stat_transport_failure_records_nothing() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(31).await;
    rig.propagate(&s, 0, 1).await;

    rig.servers[1].drop_next_stats(3).await;
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, backoff(rig.outbox(&s).attempts));
    assert_eq!(checks(&rig, &s), [ok("bb0", VerifyKind::Body)]);
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Verify);
    assert_eq!(outbox.last_error, Some(FailClass::NntpError));
    assert_eq!(outbox.cursor, 8);
    assert!(rig.safety_held(&s));

    rig.servers[1].drop_next_stats(1).await;
    rig.bridge.clock.advance_secs(delay);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(reads(&rig).0, 0);
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
}

#[tokio::test]
async fn verify_reads_every_backbone_in_one_job() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(6).await;
    rig.propagate(&s, 0, 1).await;
    let attempts = rig.outbox(&s).attempts;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0].backbone.as_str(), rows[0].provider_id.as_str()),
        ("bb0", "p0")
    );
    assert_eq!(
        (rows[1].backbone.as_str(), rows[1].provider_id.as_str()),
        ("bb1", "p1")
    );
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Release);
    assert_eq!(outbox.cursor, 0);
    assert_eq!(outbox.attempts, attempts + 1);
    assert_eq!(rig.sent_stages(), [(OutboxStage::Release, 0)]);
}

#[tokio::test]
async fn verify_resumes_at_the_backbone_the_row_names() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(6).await;
    rig.propagate(&s, 0, 1).await;
    let lease = rig.claim(&s, OutboxStage::Verify).await;
    let now = rig.bridge.clock.now();
    let pass = VerificationRow {
        extent_id: s.extent.clone(),
        backbone: "bb0".into(),
        provider_id: "p0".into(),
        verified_at: now,
        plan_rev: 1,
        articles_ok: 3,
        articles_total: 3,
        result: VerifyResult::Ok,
        kind: VerifyKind::Body,
    };
    let catalog = &rig.bridge.catalog;
    assert!(catalog
        .record_verification(&lease, &pass)
        .await
        .unwrap()
        .held());
    assert!(catalog.defer_at(&lease, 8, now, now).await.unwrap());
    assert_eq!(rig.outbox(&s).cursor, 8);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
    assert_eq!(reads(&rig), (0, 3));
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Release, 0));
}

#[tokio::test]
async fn unverified_second_backbone_blocks_release() {
    let mut rig = two_backbone_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, _) = rig.posted(7).await;

    for wait in MISSING_BACKOFF_SECS {
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        rig.bridge.clock.advance_secs(wait);
    }
    assert_eq!(
        retry_delay(&rig.run(&s, OutboxStage::Verify).await),
        REVERIFY_SECS
    );
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[1].backbone.as_str(), rows[1].result),
        ("bb1", VerifyResult::Missing)
    );
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn too_few_backbones_keep_the_safety_copy() {
    let mut rig = simple_rig().await;
    rig.bridge.cfg.required_backbones = 2;
    let (s, _) = rig.posted(8).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.rows(&s)[0].result, VerifyResult::Ok);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    assert!(rig.sent_stages().is_empty());
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn release_waits_for_the_minimum_age() {
    let mut rig = simple_rig().await;
    let week = 7 * 24 * 3600;
    rig.bridge.cfg.safety_min_age_secs = week;
    let (s, _) = rig.posted(9).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Release);
    assert_eq!(outbox.next_at, T0.plus_secs(week));
    assert_eq!(
        rig.sent_wakes(),
        [(
            OutboxStage::Release,
            MAX_QUEUE_DELAY_SECS,
            T0.plus_secs(week)
        )]
    );

    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.outbox.next_at = T0);
    let connects = rig.bridge.nntp.connects();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).next_at, T0.plus_secs(week));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert!(rig.safety_held(&s));

    rig.bridge.clock.set(T0.plus_secs(week));
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn the_minimum_age_counts_from_the_post_not_from_the_upload() {
    let mut rig = simple_rig().await;
    let day = 24 * 3600;
    rig.bridge.cfg.safety_min_age_secs = day;
    let s = rig.seed(40, &marked_plaintext(PLAIN_LEN)).await;
    assert_eq!(rig.bridge.catalog.extent(&s.extent).created_at, T0);
    rig.bridge.clock.advance_secs(2 * day);
    let plan = rig.post(&s).await;
    let posted = plan.iter().filter_map(|a| a.posted_at).max().unwrap();
    assert!(posted >= T0.plus_secs(2 * day));
    let ready = posted.plus_secs(day);

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Release);
    assert_eq!(outbox.next_at, ready);
    assert_eq!(
        rig.sent_wakes(),
        [(OutboxStage::Release, MAX_QUEUE_DELAY_SECS, ready)]
    );

    for early in [rig.bridge.clock.now(), UnixMs(ready.0 - 1)] {
        rig.bridge.clock.set(early);
        rig.bridge
            .catalog
            .edit(&s.extent, |e| e.outbox.next_at = early);
        let connects = rig.bridge.nntp.connects();
        assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
        assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
        assert_eq!(rig.outbox(&s).next_at, ready);
        assert_eq!(rig.bridge.nntp.connects(), connects);
        assert!(rig.safety_held(&s));
    }

    rig.bridge.clock.set(ready);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn the_minimum_age_never_ends_before_it_would_from_the_upload() {
    let mut rig = simple_rig().await;
    let day = 24 * 3600;
    rig.bridge.cfg.safety_min_age_secs = day;
    let (s, _) = rig.posted(41).await;
    let later = rig.bridge.clock.now().plus_secs(3600);
    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.job.extent.created_at = later);

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).next_at, later.plus_secs(day));
}

#[tokio::test]
async fn without_a_minimum_age_the_release_follows_verify_and_asks_again() {
    let rig = two_backbone_rig().await;
    assert_eq!(rig.bridge.cfg.safety_min_age_secs, 0);
    let (s, _) = rig.posted(12).await;
    rig.propagate(&s, 0, 1).await;
    let verified = rig.bridge.clock.now();

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.stage, outbox.next_at),
        (OutboxStage::Release, verified)
    );
    assert_eq!(rig.sent_stages(), [(OutboxStage::Release, 0)]);
    assert!(rig.safety_held(&s));
    let at_verify = rig.rows(&s).len();
    assert_eq!(at_verify, 2);

    rig.bridge.clock.advance_secs(1);
    let now = rig.bridge.clock.now();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(extent.safety_state, SafetyState::Released);
    assert_eq!(extent.released_at, Some(now));
    let fresh: Vec<_> = rig.rows(&s)[at_verify..]
        .iter()
        .map(|r| (r.backbone.clone(), r.kind, r.result, r.verified_at))
        .collect();
    assert_eq!(
        fresh,
        [
            ("bb0".to_string(), VerifyKind::Stat, VerifyResult::Ok, now),
            ("bb1".to_string(), VerifyKind::Stat, VerifyResult::Ok, now),
        ]
    );
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test]
async fn release_unpins_the_safety_copy_on_fresh_evidence() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(10).await;
    rig.bridge.clock.advance_secs(3600);
    let now = rig.bridge.clock.now();

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);

    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(extent.safety_state, SafetyState::Released);
    assert_eq!(extent.released_at, Some(now));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 4);
    let evidence: serde_json::Value =
        serde_json::from_str(extent.release_evidence.as_deref().unwrap()).unwrap();
    let evidence = evidence.as_array().unwrap();
    assert_eq!(evidence.len(), 3);
    let expected = [
        ("bb0", "stat", now),
        ("bb1", "stat", now),
        ("bb0", "body", rows[0].verified_at),
    ];
    assert!(rows[0].verified_at < now);
    for (entry, (backbone, kind, at)) in evidence.iter().zip(expected) {
        assert_eq!(entry["backbone"], backbone);
        assert_eq!(entry["kind"], kind);
        assert_eq!(entry["verified_at"], at.0);
        assert_eq!(
            (entry["ok"].as_u64(), entry["total"].as_u64()),
            (Some(3), Some(3))
        );
        assert_eq!(entry["plan_rev"], 1);
    }
    let cold = rig.bridge.fetch_cold(&extent).await.unwrap();
    assert_eq!(cold, fetch::ColdFetch::Filled(s.cipher.clone()));
}

#[tokio::test]
async fn release_needs_fresh_evidence() {
    let mut rig = two_backbone_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, plan) = rig.verified_on_two(11).await;
    rig.servers[1].hide(&plan[0].message_id).await;
    let now = rig.bridge.clock.now();

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    let wait = rig.bridge.cfg.verify_delay_secs;
    assert!(wait > 0);
    assert_eq!(outbox.next_at, now.plus_secs(wait));
    assert_eq!(rig.sent_stages(), [(OutboxStage::Verify, wait)]);
    rig.bridge.clock.advance_secs(wait);

    rig.bridge.clock.advance_secs(1);
    for wait in MISSING_BACKOFF_SECS {
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        rig.bridge.clock.advance_secs(wait);
    }
    let last = rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(retry_delay(&last), REVERIFY_SECS);
    let status = rig.bridge.catalog.backbone_status(&s.extent).await.unwrap();
    let bb1 = status.iter().find(|b| b.backbone == "bb1").unwrap();
    assert_eq!((bb1.result, bb1.counts), (VerifyResult::Missing, false));
    assert!(rig.safety_held(&s));

    rig.servers[1].unhide(&plan[0].message_id).await;
    rig.bridge.clock.advance_secs(REVERIFY_SECS);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn newer_failure_cancels_pass() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(12).await;
    let failed_at = rig.bridge.clock.now();
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.verifications.push(VerificationRow {
            extent_id: s.extent.clone(),
            backbone: "bb0".into(),
            provider_id: "p0".into(),
            verified_at: failed_at,
            plan_rev: 1,
            articles_ok: 2,
            articles_total: 3,
            result: VerifyResult::Corrupt,
            kind: VerifyKind::Body,
        });
    });
    let last = rig.bridge.catalog.body_checks(&s.extent).await.unwrap();
    assert!(last.iter().all(|b| !b.counts), "{last:?}");
    rig.bridge.clock.advance_secs(1);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);

    let now = rig.bridge.clock.now();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    assert_eq!(outbox.next_at, now);
    assert_eq!(rig.sent_stages(), [(OutboxStage::Verify, 0)]);
    assert!(rig.bridge.nntp.calls().is_empty());
    assert_eq!(rig.rows(&s).len(), 3);

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(checks(&rig, &s)[3], ok("bb0", VerifyKind::Body));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn too_few_counting_backbones_release_nothing() {
    let mut rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(34).await;
    rig.bridge.cfg.providers[1].release = false;
    assert!(rig.bridge.cfg.release_paused().is_some());
    let before = checks(&rig, &s);
    let connects = rig.bridge.nntp.connects();
    let attempts = rig.outbox(&s).attempts;

    for _ in 0..3 {
        let now = rig.bridge.clock.now();
        assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
        assert!(rig.safety_held(&s));
        assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
        let outbox = rig.outbox(&s);
        assert_eq!(
            (outbox.stage, outbox.attempts, outbox.next_at),
            (OutboxStage::Release, attempts, now.plus_secs(REVERIFY_SECS))
        );
        assert_eq!(checks(&rig, &s), before);
        assert_eq!(rig.bridge.nntp.connects(), connects);
        rig.bridge.clock.advance_secs(REVERIFY_SECS);
    }

    rig.bridge.cfg.providers[1].release = true;
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(!rig.safety_held(&s));
    assert!(rig
        .bridge
        .catalog
        .extent(&s.extent)
        .release_evidence
        .is_some());
}

#[tokio::test]
async fn no_counting_backbone_holds_the_copy_without_retries() {
    let mut rig = two_backbone_rig().await;
    let (s, _) = rig.posted(35).await;
    rig.propagate(&s, 0, 1).await;
    for p in &mut rig.bridge.cfg.providers {
        p.release = false;
    }
    let connects = rig.bridge.nntp.connects();

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert!(rig.rows(&s).is_empty());
    assert!(rig.safety_held(&s));
}

fn checks(rig: &Rig, s: &Seeded) -> Vec<(String, VerifyKind, VerifyResult)> {
    let rows = rig.rows(s);
    rows.iter()
        .map(|r| (r.backbone.clone(), r.kind, r.result))
        .collect()
}

fn ok(backbone: &str, kind: VerifyKind) -> (String, VerifyKind, VerifyResult) {
    (backbone.to_string(), kind, VerifyResult::Ok)
}

async fn three_backbone_rig() -> Rig {
    let spec = |backbone, post| Spec {
        backbone,
        post,
        max_conns: 2,
    };
    let specs = [spec("bb0", true), spec("bb1", false), spec("bb2", false)];
    let mut rig = rig(&specs).await;
    rig.bridge.cfg.required_backbones = 2;
    rig
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test]
async fn verify_reads_one_backbone_in_full_and_stats_the_next() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(30).await;
    rig.propagate(&s, 0, 1).await;
    rig.servers[1].set_body_gone(true).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
    let rows = rig.rows(&s);
    assert_eq!((rows[1].articles_ok, rows[1].articles_total), (3, 3));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);

    rig.bridge.jobs.take();
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s)[2..],
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)]
    );
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(extent.safety_state, SafetyState::Released);
    let evidence: serde_json::Value =
        serde_json::from_str(extent.release_evidence.as_deref().unwrap()).unwrap();
    let kinds: Vec<_> = evidence
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["backbone"].as_str().unwrap(), e["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(kinds, [("bb0", "stat"), ("bb1", "stat"), ("bb0", "body")]);
}

fn reads(rig: &Rig) -> (usize, usize) {
    let calls = rig.bridge.nntp.calls();
    let of = |what| calls.iter().filter(|c| c.0 == what).count();
    (of("body"), of("stat"))
}

#[tokio::test]
async fn release_reads_no_body_and_stats_every_backbone() {
    let rig = two_backbone_rig().await;
    let (s, plan) = rig.posted(40).await;
    rig.propagate(&s, 0, 1).await;
    let n = plan.len();
    assert_eq!(n, 3);

    rig.bridge.nntp.slow(&rig.bridge.clock, 1);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert_eq!(reads(&rig), (n, n));

    rig.bridge.clock.advance_secs(1);
    rig.bridge.nntp.slow(&rig.bridge.clock, 1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (0, 2 * n));
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn a_changed_plan_is_read_in_full_before_any_release() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(41).await;
    assert_eq!(rig.rows(&s)[0].plan_rev, 1);
    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.job.extent.plan_rev = 2);
    let on_record = rig.bridge.catalog.body_checks(&s.extent).await.unwrap();
    assert!(on_record.is_empty(), "{on_record:?}");

    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let now = rig.bridge.clock.now();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    assert_eq!(outbox.next_at, now);
    assert_eq!(rig.sent_stages(), [(OutboxStage::Verify, 0)]);
    assert!(rig.bridge.nntp.calls().is_empty());
    assert_eq!(rig.rows(&s).len(), 2);

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    assert_eq!((rows[2].plan_rev, rows[2].kind), (2, VerifyKind::Body));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert_eq!(reads(&rig), (3, 3));
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (3, 9));
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(extent.safety_state, SafetyState::Released);
    let evidence = extent.release_evidence.unwrap();
    assert!(!evidence.contains("\"plan_rev\":1"), "{evidence}");
}

#[tokio::test]
async fn stat_passes_do_not_release_without_the_backbone_read_in_full() {
    let mut rig = three_backbone_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, plan) = rig.posted(42).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate(&s, 0, 2).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.rows(&s).len(), 3);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.jobs.take();
    rig.bridge.clock.advance_secs(1);
    rig.servers[0].hide(&plan[1].message_id).await;

    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (0, 10));
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    let wait = rig.bridge.cfg.verify_delay_secs;
    assert_eq!(rig.sent_stages(), [(OutboxStage::Verify, wait)]);
    assert_eq!(rig.rows(&s).len(), 3);
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test]
async fn a_stat_answer_does_not_count_where_the_full_read_failed() {
    let mut rig = three_backbone_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, plan) = rig.posted(44).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate(&s, 0, 2).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.rows(&s).len(), 3);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.jobs.take();
    let (first, second) = {
        let rows = rig.rows(&s);
        (rows[0].backbone.clone(), rows[1].backbone.clone())
    };
    rig.bridge.catalog.edit(&s.extent, |e| {
        for v in &mut e.verifications {
            if v.backbone == first {
                assert_eq!(v.kind, VerifyKind::Body);
                v.result = VerifyResult::Corrupt;
                v.articles_ok -= 1;
            } else if v.backbone == second {
                v.kind = VerifyKind::Body;
            }
        }
    });
    rig.bridge.clock.advance_secs(1);
    rig.servers[2].hide(&plan[1].message_id).await;

    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (0, 10));
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
    let wait = rig.bridge.cfg.verify_delay_secs;
    assert!(wait > 0);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    assert_eq!(outbox.next_at, rig.bridge.clock.now().plus_secs(wait));
    assert_eq!(rig.sent_stages(), [(OutboxStage::Verify, wait)]);
    assert_eq!(rig.rows(&s).len(), 3);

    rig.servers[2].unhide(&plan[1].message_id).await;
    rig.bridge.clock.advance_secs(wait);
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.stage = OutboxStage::Release;
    });
    rig.bridge.jobs.take();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(!rig.safety_held(&s));
    let evidence = rig.bridge.catalog.extent(&s.extent).release_evidence;
    let evidence: serde_json::Value = serde_json::from_str(&evidence.unwrap()).unwrap();
    let backbones: Vec<&str> = evidence
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["backbone"].as_str().unwrap())
        .collect();
    assert!(!backbones.contains(&first.as_str()), "{backbones:?}");
    assert_eq!(backbones.len(), 3, "{backbones:?}");
}

#[tokio::test]
async fn verify_reads_in_full_again_where_the_full_read_failed() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(45).await;
    let stat = rig.rows(&s)[1].clone();
    assert_eq!(
        (stat.backbone.as_str(), stat.kind),
        ("bb1", VerifyKind::Stat)
    );
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.verifications.push(VerificationRow {
            verified_at: UnixMs(stat.verified_at.0 - 1),
            articles_ok: 0,
            result: VerifyResult::Missing,
            kind: VerifyKind::Body,
            ..stat.clone()
        });
    });

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    rig.bridge
        .clock
        .advance_secs(rig.bridge.cfg.verify_delay_secs);

    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (6, 0));
    let all = checks(&rig, &s);
    assert_eq!(all[all.len() - 1], ok("bb1", VerifyKind::Body));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
    assert_eq!(reads(&rig), (6, 6));
}

#[tokio::test]
async fn an_article_missing_at_release_is_reposted_by_verify() {
    let mut rig = two_posting_backbones().await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    let (s, plan) = rig.verified_on_two(43).await;
    rig.servers[1].hide(&plan[2].message_id).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let posts = || {
        let calls = rig.bridge.nntp.calls();
        calls.iter().filter(|c| c.0 == "post").count()
    };

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (0, 7));
    assert!(rig.safety_held(&s));
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    let wait = rig.bridge.cfg.verify_delay_secs;
    assert_eq!(rig.sent_stages(), [(OutboxStage::Verify, wait)]);
    assert_eq!(posts(), 0);

    rig.bridge.clock.advance_secs(wait);
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    assert_eq!(reads(&rig).0, 3);
    assert_eq!(posts(), 1);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn stat_true_body_missing_is_missing_at_verify() {
    let mut rig = two_backbone_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, _) = rig.posted(31).await;
    rig.propagate(&s, 0, 1).await;
    rig.servers[0].set_body_gone(true).await;

    for wait in MISSING_BACKOFF_SECS {
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        assert!(rig.rows(&s).is_empty());
        rig.bridge.clock.advance_secs(wait);
    }
    assert_eq!(
        retry_delay(&rig.run(&s, OutboxStage::Verify).await),
        REVERIFY_SECS
    );
    let missing = ("bb0".to_string(), VerifyKind::Body, VerifyResult::Missing);
    assert_eq!(rig.rows(&s)[0].articles_ok, 0);
    assert_eq!(checks(&rig, &s), [missing, ok("bb1", VerifyKind::Body)]);
    assert_eq!(rig.outbox(&s).cursor, 0);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn a_body_gone_after_verify_is_not_seen_by_the_release() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(32).await;
    rig.servers[0].set_body_gone(true).await;

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
}

#[tokio::test]
async fn stat_passes_alone_never_release() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(33).await;
    rig.bridge.catalog.edit(&s.extent, |e| {
        for row in &mut e.verifications {
            row.kind = VerifyKind::Stat;
        }
    });
    let lease = rig.claim(&s, OutboxStage::Release).await;
    let now = rig.bridge.clock.now();
    for backbone in ["bb0", "bb1"] {
        let row = VerificationRow {
            extent_id: s.extent.clone(),
            backbone: backbone.into(),
            provider_id: "p".into(),
            verified_at: now,
            plan_rev: 1,
            articles_ok: 3,
            articles_total: 3,
            result: VerifyResult::Ok,
            kind: VerifyKind::Stat,
        };
        assert!(rig
            .bridge
            .catalog
            .record_verification(&lease, &row)
            .await
            .unwrap()
            .held());
    }
    let counting = ["bb0".to_string(), "bb1".to_string()];
    let guard = rig
        .bridge
        .catalog
        .begin_release(&lease, 2, &counting, "[]", now)
        .await
        .unwrap();
    assert_eq!(guard, Guard::Lost);
    assert!(rig.safety_held(&s));

    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.outbox.lease_until = None);
    rig.bridge.clock.advance_secs(1);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.bridge.nntp.calls().is_empty());
    assert!(rig.safety_held(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
}

#[tokio::test]
async fn the_guard_takes_fresh_stat_passes_with_the_full_check_on_record() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(39).await;
    let lease = rig.claim(&s, OutboxStage::Release).await;
    let now = rig.bridge.clock.now();
    let counting = ["bb0".to_string(), "bb1".to_string()];
    let begin = || async {
        let catalog = &rig.bridge.catalog;
        let guard = catalog.begin_release(&lease, 2, &counting, "[]", now);
        guard.await.unwrap()
    };
    assert_eq!(begin().await, Guard::Lost, "nothing asked under the claim");
    for (backbone, expected) in [("bb1", Guard::Lost), ("bb0", Guard::Applied(()))] {
        let row = VerificationRow {
            extent_id: s.extent.clone(),
            backbone: backbone.into(),
            provider_id: "p".into(),
            verified_at: now,
            plan_rev: 1,
            articles_ok: 3,
            articles_total: 3,
            result: VerifyResult::Ok,
            kind: VerifyKind::Stat,
        };
        let catalog = &rig.bridge.catalog;
        assert!(catalog
            .record_verification(&lease, &row)
            .await
            .unwrap()
            .held());
        assert_eq!(begin().await, expected, "after {backbone}");
    }
}

#[tokio::test]
async fn verify_with_only_stat_passes_reads_again() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(37).await;
    rig.propagate(&s, 0, 1).await;
    let now = rig.bridge.clock.now();
    rig.bridge.catalog.edit(&s.extent, |e| {
        for backbone in ["bb0", "bb1"] {
            e.verifications.push(VerificationRow {
                extent_id: s.extent.clone(),
                backbone: backbone.into(),
                provider_id: "p".into(),
                verified_at: now,
                plan_rev: 1,
                articles_ok: 3,
                articles_total: 3,
                result: VerifyResult::Ok,
                kind: VerifyKind::Stat,
            });
        }
        e.outbox.cursor = 16;
    });

    let outcome = rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(retry_delay(&outcome), REVERIFY_SECS);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    assert_eq!(outbox.last_error, Some(FailClass::Internal));
    assert!(rig.sent_stages().is_empty());
    assert!(rig.safety_held(&s));

    rig.bridge.clock.advance_secs(REVERIFY_SECS);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(checks(&rig, &s)[2], ok("bb0", VerifyKind::Body));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
}

#[tokio::test]
async fn a_stat_pass_before_it_does_not_spare_a_backbone_the_full_check() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(38).await;
    rig.propagate(&s, 0, 1).await;
    let now = rig.bridge.clock.now();
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.verifications.push(VerificationRow {
            extent_id: s.extent.clone(),
            backbone: "bb0".into(),
            provider_id: "p0".into(),
            verified_at: now,
            plan_rev: 1,
            articles_ok: 3,
            articles_total: 3,
            result: VerifyResult::Ok,
            kind: VerifyKind::Stat,
        });
        e.outbox.cursor = 8;
    });

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Body)]
    );
}

#[test]
fn release_rule() {
    use VerifyKind::{Body, Stat};
    let counting = ["a".to_string(), "b".to_string(), "c".to_string()];
    let rule = |passes: &[(&str, VerifyKind)], required| {
        verify::releasable(passes.iter().copied(), &counting, required)
    };
    assert!(rule(&[("a", Body), ("b", Stat)], 2));
    assert!(rule(&[("b", Stat), ("c", Body)], 2));
    assert!(rule(&[("a", Body), ("b", Body)], 2));
    assert!(rule(&[("a", Body)], 1));
    assert!(!rule(&[("a", Stat), ("b", Stat), ("c", Stat)], 2));
    assert!(!rule(&[("a", Stat)], 1));
    assert!(!rule(&[("a", Body), ("a", Stat)], 2));
    assert!(!rule(&[("a", Body), ("A ", Stat), (" a", Body)], 2));
    assert!(!rule(&[("x", Body), ("a", Stat), ("b", Stat)], 2));
    assert!(!rule(&[("x", Body)], 1));
    assert!(!rule(&[("a", Body), ("x", Stat)], 2));
    assert!(!rule(&[("a", Body), ("x", Body)], 2));
    assert!(!rule(&[("a", Body), ("b", Stat)], 3));
    assert!(!rule(&[], 1));
    assert!(!rule(&[("a", Body), ("b", Stat)], 0));
    assert!(rule(&[(" A", Body), ("B ", Stat)], 2));
    assert!(!verify::releasable([("a", Body), ("b", Stat)], &[], 2));
}

#[tokio::test]
async fn a_backbone_that_does_not_count_is_not_checked() {
    let mut rig = three_backbone_rig().await;
    rig.bridge.cfg.providers[0].release = false;
    let (s, _) = rig.posted(34).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate(&s, 0, 2).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let both = [ok("bb1", VerifyKind::Body), ok("bb2", VerifyKind::Stat)];
    assert_eq!(checks(&rig, &s), both);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);

    rig.bridge.jobs.take();
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s)[2..],
        [ok("bb1", VerifyKind::Stat), ok("bb2", VerifyKind::Stat)]
    );
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(extent.safety_state, SafetyState::Released);
    assert!(!extent.release_evidence.unwrap().contains("bb0"));
}

#[tokio::test]
async fn one_counting_backbone_is_not_two() {
    for marked in [0, 1] {
        let mut rig = two_backbone_rig().await;
        rig.bridge.cfg.providers[marked].release = false;
        let (s, _) = rig.posted(35).await;
        rig.propagate(&s, 0, 1).await;
        let counted = format!("bb{}", 1 - marked);

        assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        assert_eq!(checks(&rig, &s), [ok(&counted, VerifyKind::Body)]);
        assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
        assert!(rig.sent_stages().is_empty());
        assert!(rig.safety_held(&s));

        let to_release = |e: &mut Entry| e.outbox.stage = OutboxStage::Release;
        rig.bridge.catalog.edit(&s.extent, to_release);
        rig.bridge.clock.advance_secs(1);
        assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
        assert_eq!(
            rig.outbox(&s).stage,
            OutboxStage::Release,
            "marked = {marked}"
        );
        assert_eq!(checks(&rig, &s), [ok(&counted, VerifyKind::Body)]);
        assert!(rig.safety_held(&s));
        assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
    }
}

#[tokio::test]
async fn every_backbone_after_the_full_check_is_stat() {
    let rig = three_backbone_rig().await;
    let (s, _) = rig.posted(36).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate(&s, 0, 2).await;
    for _ in 0..3 {
        if rig.outbox(&s).stage == OutboxStage::Verify {
            assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        }
    }
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    let seen = checks(&rig, &s);
    assert_eq!(seen[0], ok("bb0", VerifyKind::Body));
    assert!(seen[1..].iter().all(|c| c.1 == VerifyKind::Stat));

    rig.bridge.jobs.take();
    rig.bridge.clock.advance_secs(1);
    let before = seen.len();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s)[before..],
        [
            ok("bb0", VerifyKind::Stat),
            ok("bb1", VerifyKind::Stat),
            ok("bb2", VerifyKind::Stat)
        ]
    );
}

#[tokio::test]
async fn same_backbone_counts_once() {
    let rig = shared_backbone_rig().await;
    let (s, _) = rig.posted(18).await;
    rig.propagate(&s, 0, 1).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.rows(&s).len(), 1);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    assert!(rig.sent_stages().is_empty());
    assert!(rig.safety_held(&s));

    let to_release = |e: &mut Entry| e.outbox.stage = OutboxStage::Release;
    rig.bridge.catalog.edit(&s.extent, to_release);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert_eq!(rig.rows(&s).len(), 1);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.catalog.extent(&s.extent).release_evidence, None);
}

#[tokio::test]
async fn verify_reads_a_backbone_through_its_next_account_when_one_is_refused() {
    let mut rig = shared_backbone_rig().await;
    rig.bridge.cfg.providers[0].priority = 0;
    rig.bridge.cfg.providers[1].priority = 1;
    let (s, _) = rig.posted(19).await;
    rig.propagate(&s, 0, 1).await;
    let mut held = Vec::new();
    for i in [0, 1] {
        let addr = rig.servers[i].addr();
        let cfg = nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
        held.push([dial(&cfg).await.unwrap(), dial(&cfg).await.unwrap()]);
    }
    let refuse = Some("502 Account suspended");
    rig.servers[0].set_limit_reply(refuse).await;
    rig.servers[1].set_limit_reply(refuse).await;

    let attempts = rig.outbox(&s).attempts;
    let outcome = rig.run(&s, OutboxStage::Verify).await;
    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.attempts, outbox.stage),
        (attempts, OutboxStage::Verify)
    );
    assert!(rig.rows(&s).is_empty());

    for client in held.pop().unwrap() {
        client.quit().await;
    }
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.next_at = UnixMs(0);
        e.outbox.lease_until = None;
    });
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].provider_id.as_str(), rows[0].result),
        ("p1", VerifyResult::Ok)
    );
    let now = rig.bridge.clock.now();
    let load = rig.bridge.catalog.provider_load(now).await.unwrap();
    let p0 = load.iter().find(|l| l.provider_id == "p0").unwrap();
    assert_eq!(
        (p0.failures, p0.fault),
        (2, Some(ProviderFault::LoginRefused))
    );
    for client in held.pop().unwrap() {
        client.quit().await;
    }
}

#[tokio::test]
async fn backbone_labels_ignore_case_and_spaces() {
    let mut rig = two_backbone_rig().await;
    rig.bridge.cfg.providers[0].backbone = "Shared".into();
    rig.bridge.cfg.providers[1].backbone = " shared ".into();
    let (s, _) = rig.posted(20).await;
    rig.propagate(&s, 0, 1).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].backbone, "shared");
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn removed_backbone_does_not_count() {
    let mut rig = two_backbone_rig().await;
    let (s, _) = rig.posted(19).await;
    rig.propagate(&s, 0, 1).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);

    rig.bridge.cfg.providers.truncate(1);
    let to_verify = |e: &mut Entry| e.outbox.stage = OutboxStage::Verify;
    rig.bridge.catalog.edit(&s.extent, to_verify);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn interrupted_release_is_decided_again_and_finished() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(13).await;
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.job.extent.safety_state = SafetyState::Releasing;
    });
    let connects = rig.bridge.nntp.connects();

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.bridge.nntp.connects() > connects);
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
}

#[tokio::test]
async fn single_backbone_never_releases_outside_dev() {
    let mut rig = simple_rig().await;
    rig.bridge.cfg.environment = Environment::Prod;
    let (s, _) = rig.posted(14).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn deleted_generation_cancels_the_release() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(15).await;
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.job.generation_state = GenerationState::Deleted;
    });

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Cancelled);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn stale_lease_records_nothing() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.verified_on_two(16).await;
    let rows = rig.rows(&s).len();
    let job = rig.job(&s).await;

    let stale = rig.claim(&s, OutboxStage::Release).await;
    rig.bridge.clock.advance_secs(LEASE_SECS + 1);
    let _current = rig.claim(&s, OutboxStage::Release).await;

    assert_eq!(
        rig.bridge.release_stage(&stale, &job).await,
        JobOutcome::Ack
    );
    assert_eq!(rig.rows(&s).len(), rows);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn verify_renews_nothing_for_a_quick_pass() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(40).await;
    assert!(plan.len() > 1);
    let clock = rig.bridge.clock.clone();
    rig.bridge.nntp.slow(&clock, 1_000);
    rig.bridge.catalog.permit_renewed_at.borrow_mut().clear();
    rig.bridge.catalog.lease_renewed_at.borrow_mut().clear();
    let start = clock.now();

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);

    let calls = rig.bridge.nntp.calls();
    assert_eq!(calls.len(), 1 + plan.len());
    assert!(calls.iter().all(|(_, at)| at.0 - start.0 < 20_000));
    assert_eq!(*rig.bridge.catalog.permit_renewed_at.borrow(), []);
    assert_eq!(*rig.bridge.catalog.lease_renewed_at.borrow(), []);
    assert_eq!(rig.rows(&s)[0].result, VerifyResult::Ok);
}

#[tokio::test]
async fn verify_renews_when_the_claim_or_the_last_renewal_is_old() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(41).await;
    assert_eq!(plan.len(), 3);
    let clock = rig.bridge.clock.clone();
    let call_ms = 8_000;
    rig.bridge.nntp.slow(&clock, call_ms);
    rig.bridge.catalog.permit_renewed_at.borrow_mut().clear();
    rig.bridge.catalog.lease_renewed_at.borrow_mut().clear();
    let start = clock.now();

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);

    let renewed = rig.bridge.catalog.permit_renewed_at.borrow().clone();
    assert_eq!(renewed, [start.plus_ms(3 * call_ms)]);
    assert_eq!(*rig.bridge.catalog.lease_renewed_at.borrow(), renewed);
    let calls = rig.bridge.nntp.calls();
    assert_eq!(calls.len(), 1 + plan.len());
    let held: Vec<UnixMs> = [start].into_iter().chain(renewed).collect();
    for (what, at) in &calls {
        let age = held.iter().filter(|r| r.0 <= at.0).map(|r| at.0 - r.0);
        let age = age.min().expect("held before the call");
        assert!(age < 20_000, "{what} on a renewal {age} ms old");
    }
}

#[tokio::test]
async fn verify_renews_first_on_a_claim_that_is_old() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(44).await;
    let clock = rig.bridge.clock.clone();
    rig.bridge.nntp.slow(&clock, 1_000);
    rig.bridge.catalog.permit_renewed_at.borrow_mut().clear();
    rig.bridge.catalog.lease_renewed_at.borrow_mut().clear();

    let job = rig.job(&s).await;
    let lease = rig.claim(&s, OutboxStage::Verify).await;
    clock.advance_secs(20);
    let start = clock.now();
    assert_eq!(rig.bridge.verify_stage(&lease, &job).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.calls().len(), 1 + plan.len());
    assert_eq!(*rig.bridge.catalog.lease_renewed_at.borrow(), [start]);
    assert_eq!(*rig.bridge.catalog.permit_renewed_at.borrow(), [start]);

    let (s, _) = rig.posted(45).await;
    rig.bridge.nntp.slow(&clock, 1_000);
    rig.bridge.catalog.lease_renewed_at.borrow_mut().clear();
    let job = rig.job(&s).await;
    let lease = rig.claim(&s, OutboxStage::Verify).await;
    clock.advance_secs(20);
    rig.bridge.catalog.take_over(&s.extent);
    let at = clock.now();
    rig.bridge.verify_stage(&lease, &job).await;
    assert!(rig.bridge.nntp.calls().is_empty());
    assert_eq!(*rig.bridge.catalog.lease_renewed_at.borrow(), [at]);
    assert!(rig.rows(&s).is_empty());
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

impl Rig {
    async fn verify_interrupted(
        &self,
        s: &Seeded,
        after: usize,
        then: impl FnOnce(),
    ) -> JobOutcome {
        let job = self.job(s).await;
        let lease = self.claim(s, OutboxStage::Verify).await;
        self.verify_on(&lease, &job, after, then).await
    }

    async fn verify_on(
        &self,
        lease: &Lease,
        job: &JobExtent,
        after: usize,
        then: impl FnOnce(),
    ) -> JobOutcome {
        let done = std::cell::Cell::new(false);
        let stage = async {
            let outcome = self.bridge.verify_stage(lease, job).await;
            done.set(true);
            outcome
        };
        let interrupt = async {
            let deadline = std::time::Instant::now() + WAIT_TIMEOUT;
            while self.bridge.nntp.calls().len() < after {
                assert!(!done.get(), "the stage ended before call {after}");
                assert!(
                    std::time::Instant::now() < deadline,
                    "the stage did not reach call {after} before the deadline"
                );
                tokio::task::yield_now().await;
            }
            then();
        };
        tokio::join!(stage, interrupt).0
    }

    async fn verify_taken_over(&self, s: &Seeded, after: usize) -> JobOutcome {
        self.verify_interrupted(s, after, || self.bridge.catalog.take_over(&s.extent))
            .await
    }
}

#[tokio::test]
async fn verify_stops_at_the_renewal_that_finds_its_lease_gone() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(42).await;
    assert_eq!(plan.len(), 3);
    let clock = rig.bridge.clock.clone();
    rig.bridge.nntp.slow(&clock, 8_000);
    rig.bridge.catalog.lease_renewed_at.borrow_mut().clear();
    let start = clock.now();

    rig.verify_taken_over(&s, 2).await;

    let calls: Vec<&str> = rig.bridge.nntp.calls().iter().map(|c| c.0).collect();
    assert_eq!(calls, ["connect", "body", "body"]);
    assert_eq!(
        *rig.bridge.catalog.lease_renewed_at.borrow(),
        [start.plus_ms(24_000)]
    );
    assert!(rig.rows(&s).is_empty());
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn verify_renews_before_the_next_read_when_the_clock_goes_back() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(46).await;
    assert_eq!(plan.len(), 3);
    let clock = rig.bridge.clock.clone();
    rig.bridge.nntp.slow(&clock, 0);
    let job = rig.job(&s).await;
    let lease = rig.claim(&s, OutboxStage::Verify).await;
    clock.advance_secs(20);

    rig.verify_on(&lease, &job, 2, || {
        rig.bridge.catalog.take_over(&s.extent);
        clock.advance_ms(-5_000);
    })
    .await;

    let calls: Vec<&str> = rig.bridge.nntp.calls().iter().map(|c| c.0).collect();
    assert_eq!(calls, ["connect", "body"]);
    assert!(rig.rows(&s).is_empty());
}

#[tokio::test]
async fn a_pass_read_on_a_lease_lost_meanwhile_records_nothing() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(43).await;
    let clock = rig.bridge.clock.clone();
    rig.bridge.nntp.slow(&clock, 1_000);
    rig.bridge.catalog.lease_renewed_at.borrow_mut().clear();

    rig.verify_taken_over(&s, 2).await;

    assert_eq!(rig.bridge.nntp.calls().len(), 1 + plan.len());
    assert_eq!(rig.bridge.catalog.lease_renewed_at.borrow().len(), 0);
    assert!(rig.rows(&s).is_empty());
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn verify_stops_at_the_renewal_that_finds_its_slot_gone() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted(44).await;
    assert_eq!(plan.len(), 3);
    let clock = rig.bridge.clock.clone();
    rig.bridge.nntp.slow(&clock, 8_000);
    let lose_slot = || rig.bridge.catalog.drop_permits();

    let outcome = rig.verify_interrupted(&s, 2, lose_slot).await;

    assert!(matches!(outcome, JobOutcome::Retry { .. }), "{outcome:?}");
    let calls: Vec<&str> = rig.bridge.nntp.calls().iter().map(|c| c.0).collect();
    assert_eq!(calls, ["connect", "body", "body"]);
    assert!(rig.rows(&s).is_empty());
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn verify_without_a_slot_is_deferred() {
    let rig = simple_rig().await;
    let (s, _) = rig.posted(17).await;
    let provider = rig.bridge.cfg.providers[0].clone();
    let now = rig.bridge.clock.now();
    let class = PermitClass::Background;
    let held = rig
        .bridge
        .catalog
        .acquire_permit(&provider, class, "t", now);
    let held = held.await.unwrap().expect("free slot");
    let attempts = rig.outbox(&s).attempts;
    let connects = rig.bridge.nntp.connects();

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert!((15..=60).contains(&delay), "delay {delay}");
    assert_eq!(rig.outbox(&s).attempts, attempts);
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert!(rig.rows(&s).is_empty());

    rig.bridge.catalog.release_permit(&held).await.unwrap();
    rig.bridge.clock.advance_secs(60);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
}

#[tokio::test]
async fn a_put_off_job_resumes_at_the_backbone_it_reached() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.posted(46).await;
    rig.propagate(&s, 0, 1).await;
    let now = rig.bridge.clock.now();
    let class = PermitClass::Background;
    let mut held = Vec::new();
    let second = &rig.bridge.cfg.providers[1];
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(second, class, "t", now)
        .await
        .unwrap()
    {
        held.push(permit);
    }
    assert!(!held.is_empty());
    let attempts = rig.outbox(&s).attempts;

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert!((15..=60).contains(&delay), "delay {delay}");
    assert_eq!(checks(&rig, &s), [ok("bb0", VerifyKind::Body)]);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.stage, outbox.cursor, outbox.attempts),
        (OutboxStage::Verify, 8, attempts)
    );
    assert_eq!(outbox.next_at, now.plus_secs(delay));

    for permit in held {
        rig.bridge.catalog.release_permit(&permit).await.unwrap();
    }
    rig.bridge.clock.advance_secs(60);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(reads(&rig), (0, 3));
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Release, 0));
}

#[tokio::test]
async fn a_job_waits_under_its_claim_for_a_slot_that_comes_free() {
    let mut rig = two_backbone_rig().await;
    rig.with_timer();
    let (s, _) = rig.posted(48).await;
    rig.propagate(&s, 0, 1).await;
    let now = rig.bridge.clock.now();
    let half = i64::from(PERMIT_SECS) * 500;
    rig.take_slots(1, now.plus_ms(-half)).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);

    let waited = rig.bridge.clock.now().0 - now.0;
    assert!(
        (half..=jobs::SLOT_WAIT_MS - 1).contains(&waited),
        "{waited}"
    );
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Release, 0));
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_job_that_waited_in_vain_is_put_off_without_an_attempt() {
    let mut rig = two_backbone_rig().await;
    rig.with_timer();
    let (s, _) = rig.posted(49).await;
    rig.propagate(&s, 0, 1).await;
    let now = rig.bridge.clock.now();
    let held = rig.take_slots(1, now.plus_secs(30)).await;
    let attempts = rig.outbox(&s).attempts;

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);

    assert!((15..=60).contains(&delay), "delay {delay}");
    let ended = rig.bridge.clock.now();
    let poll = i64::from(jobs::SLOT_POLL_MS);
    let waited = ended.0 - now.0;
    assert!(
        (jobs::SLOT_WAIT_MS..=jobs::SLOT_WAIT_MS + poll - 1).contains(&waited),
        "{waited}"
    );
    assert_eq!(checks(&rig, &s), [ok("bb0", VerifyKind::Body)]);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.stage, outbox.cursor, outbox.attempts),
        (OutboxStage::Verify, 8, attempts)
    );
    assert_eq!(outbox.next_at, ended.plus_secs(delay));
    assert_eq!(rig.bridge.nntp.live(), 0);

    for permit in held {
        rig.bridge.catalog.release_permit(&permit).await.unwrap();
    }
    rig.bridge.clock.advance_secs(60);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(
        checks(&rig, &s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
}

#[tokio::test]
async fn a_catalogue_error_at_a_later_ask_ends_the_wait_as_a_put_off() {
    for acquire in [false, true] {
        let mut rig = two_backbone_rig().await;
        rig.with_timer();
        let (s, _) = rig.posted(49).await;
        rig.propagate(&s, 0, 1).await;
        let now = rig.bridge.clock.now();
        rig.take_slots(1, now.plus_secs(30)).await;
        let attempts = rig.outbox(&s).attempts;

        rig.bridge
            .catalog
            .fail_slot_asks(rig.bridge.catalog.slot_asks().0 + 4, acquire);
        let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);

        assert!((15..=60).contains(&delay), "{acquire}: delay {delay}");
        let ended = rig.bridge.clock.now();
        assert_eq!(ended.0 - now.0, 2 * i64::from(jobs::SLOT_POLL_MS));
        assert_eq!(checks(&rig, &s), [ok("bb0", VerifyKind::Body)]);
        let outbox = rig.outbox(&s);
        assert_eq!(
            (outbox.stage, outbox.cursor, outbox.attempts, outbox.next_at),
            (OutboxStage::Verify, 8, attempts, ended.plus_secs(delay))
        );
    }
}

#[tokio::test]
async fn a_lease_lost_on_a_later_backbone_writes_nothing_more() {
    let rig = two_backbone_rig().await;
    let (s, plan) = rig.posted(47).await;
    rig.propagate(&s, 0, 1).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 1_000);

    let after = 1 + plan.len() + 2;
    assert_eq!(rig.verify_taken_over(&s, after).await, JobOutcome::Ack);

    assert_eq!(checks(&rig, &s), [ok("bb0", VerifyKind::Body)]);
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
    assert!(rig.sent_stages().is_empty());
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.nntp.live(), 0);
}

async fn two_posting_backbones() -> Rig {
    let both = |backbone| Spec {
        backbone,
        post: true,
        max_conns: 3,
    };
    let mut rig = rig(&[both("bb0"), both("bb1")]).await;
    rig.bridge.cfg.providers[1].priority = 1;
    rig.bridge.cfg.required_backbones = 2;
    rig
}

impl Rig {
    async fn waited_out_the_grace(&self, n: u8) -> (Seeded, Vec<ArticleRow>) {
        let (s, plan) = self.posted(n).await;
        let posted_at = plan.iter().filter_map(|a| a.posted_at).max().unwrap();
        let grace_ends = posted_at.plus_secs(self.bridge.cfg.propagation_grace_secs);
        for wait in MISSING_BACKOFF_SECS {
            let left = (grace_ends.0 - self.bridge.clock.now().0) / 1000;
            if left <= 0 {
                break;
            }
            let wait = wait.min(u32::try_from(left).unwrap());
            assert_eq!(retry_delay(&self.run(&s, OutboxStage::Verify).await), wait);
            self.bridge.clock.advance_secs(wait);
        }
        assert_eq!(self.bridge.clock.now(), grace_ends);
        assert_eq!(self.servers[1].posted_count().await, 0);
        assert_eq!(self.rows(&s).len(), 1);
        (s, plan)
    }

    async fn propagate_one(&self, row: &ArticleRow) {
        let mut src = self.raw_client(0).await;
        let mut dst = self.raw_client(1).await;
        let mut article = Vec::new();
        src.article_to(&row.message_id, &mut article).await.unwrap();
        dst.post_article(&row.message_id, &article).await.unwrap();
        src.quit().await;
        dst.quit().await;
    }
}

#[tokio::test]
async fn missing_after_the_grace_is_posted_to_the_backbone_that_lacks_it() {
    let rig = two_posting_backbones().await;
    let (s, plan) = rig.waited_out_the_grace(30).await;
    rig.propagate_one(&plan[0]).await;

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.stage, outbox.cursor),
        (OutboxStage::Verify, SECOND_REPOSTED)
    );
    assert_eq!(rig.rows(&s).len(), 1);
    let ids = rig.servers[1].posted_ids().await;
    assert_eq!(ids.len(), 3);
    for row in &plan {
        assert!(ids.contains(&format!("<{}>", row.message_id)));
    }
    assert_eq!(without_repost_stamps(rig.plan(&s).await), plan);
    assert_eq!(rig.servers[0].posted_count().await, 3);
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.bridge.clock.advance_secs(delay);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    assert_eq!(
        (rows[1].backbone.as_str(), rows[1].result),
        ("bb1", VerifyResult::Ok)
    );
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn a_repost_moves_the_release_later() {
    let mut rig = two_posting_backbones().await;
    let day = 24 * 3600;
    rig.bridge.cfg.safety_min_age_secs = day;
    let (s, plan) = rig.waited_out_the_grace(36).await;
    let posted = plan.iter().filter_map(|a| a.posted_at).max().unwrap();
    assert!(plan.iter().all(|a| a.reposted_at.is_none()));
    rig.propagate_one(&plan[0]).await;

    let reposted = rig.bridge.clock.now();
    assert_eq!(
        reposted,
        posted.plus_secs(rig.bridge.cfg.propagation_grace_secs)
    );
    assert!(reposted > T0.plus_secs(3600));
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    let now = rig.plan(&s).await;
    let stamps: Vec<_> = now.iter().map(|a| a.reposted_at).collect();
    assert_eq!(stamps, [None, Some(reposted), Some(reposted)]);
    assert_eq!(without_repost_stamps(now), plan);

    rig.bridge.clock.advance_secs(delay);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let ready = reposted.plus_secs(day);
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Release);
    assert_eq!(outbox.next_at, ready);

    rig.bridge.clock.set(UnixMs(ready.0 - 1));
    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.outbox.next_at = T0);
    let connects = rig.bridge.nntp.connects();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).next_at, ready);
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert!(rig.safety_held(&s));

    rig.bridge.clock.set(ready);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge.catalog.extent(&s.extent).safety_state,
        SafetyState::Released
    );
}

#[tokio::test]
async fn a_repost_is_stamped_when_the_provider_has_taken_it() {
    let mut rig = two_posting_backbones().await;
    let day = 24 * 3600;
    rig.bridge.cfg.safety_min_age_secs = day;
    let (s, _) = rig.waited_out_the_grace(38).await;
    rig.bridge.nntp.slow(&rig.bridge.clock, 2000);

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    let calls = rig.bridge.nntp.calls();
    let posts = calls.iter().filter(|c| c.0 == "post").map(|c| c.1);
    let answered = posts.max().expect("a POST").plus_ms(2000);
    let plan = rig.plan(&s).await;
    for row in &plan {
        assert!(row.reposted_at >= Some(answered), "{:?}", row.reposted_at);
    }
    let newest = plan.iter().filter_map(|a| a.reposted_at).max().unwrap();

    rig.bridge.clock.advance_secs(delay);
    while rig.outbox(&s).stage == OutboxStage::Verify {
        assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    }
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.stage, OutboxStage::Release);
    assert_eq!(outbox.next_at, newest.plus_secs(day));
}

#[tokio::test]
async fn nothing_is_reposted_without_its_stamp() {
    let rig = two_posting_backbones().await;
    let (s, plan) = rig.waited_out_the_grace(37).await;
    rig.bridge.catalog.fail_mark_reposted.set(1);

    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.servers[1].posted_count().await, 0);
    assert_eq!(rig.plan(&s).await, plan);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_ne!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_repost_larger_than_the_budget_still_runs() {
    let mut rig = two_posting_backbones().await;
    rig.bridge.budget = ByteBudget::new(4 * 1024 * 1024);
    let (s, plan) = rig.waited_out_the_grace(31).await;
    let stage = rig.bridge.budget.try_charge(2 * 1024 * 1024).unwrap();

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    drop(stage);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test]
async fn verify_and_its_repost_are_one_address() {
    let mut rig = two_posting_backbones().await;
    for p in &mut rig.bridge.cfg.providers {
        p.max_ips = Some(1);
    }
    let (s, plan) = rig.waited_out_the_grace(36).await;
    rig.bridge.catalog.granted.borrow_mut().clear();
    rig.bridge.catalog.holder_peak.borrow_mut().clear();

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);

    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    let granted = rig.bridge.catalog.granted.borrow();
    let on_second = granted.iter().filter(|(p, _)| p == "p1").count();
    assert!(on_second >= 2, "{granted:?}");
    let names: std::collections::BTreeSet<&str> =
        granted.iter().map(|(_, holder)| holder.as_str()).collect();
    assert_eq!(names.len(), 1, "{granted:?}");
    assert!(names.iter().all(|name| name.starts_with("job:")));
}

#[tokio::test]
async fn an_accepted_repost_that_stays_missing_is_not_posted_again() {
    let rig = two_posting_backbones().await;
    let (s, plan) = rig.waited_out_the_grace(34).await;

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    assert_eq!(rig.rows(&s).len(), 1);

    let ids = plan.iter().map(|a| a.message_id.clone());
    rig.servers[1].set_hidden(ids).await;
    rig.bridge.clock.advance_secs(delay);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let last = rig.run(&s, OutboxStage::Verify).await;

    assert_eq!(retry_delay(&last), REVERIFY_SECS);
    let calls = rig.bridge.nntp.calls();
    assert!(!calls.is_empty());
    assert!(
        calls.iter().all(|c| c.0 != "post"),
        "posted a second time: {calls:?}"
    );
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[1].backbone.as_str(), rows[1].result),
        ("bb1", VerifyResult::Missing)
    );
    assert_eq!(rig.outbox(&s).cursor, 0);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn an_article_the_posting_provider_lost_is_posted_there_again() {
    let mut rig = rig(&[Spec {
        backbone: "bb0",
        post: true,
        max_conns: 3,
    }])
    .await;
    rig.bridge.cfg.required_backbones = 1;
    let s = rig.seed(35, &marked_plaintext(PLAIN_LEN)).await;
    rig.servers[0].discard_next_posts(1).await;
    let plan = rig.post(&s).await;
    assert!(plan.iter().all(|a| a.state == ArticleState::Posted));
    assert_eq!(plan.len(), 3);
    assert_eq!(rig.servers[0].posted_count().await, 2);

    let posted_at = plan.iter().filter_map(|a| a.posted_at).max().unwrap();
    let grace_ends = posted_at.plus_secs(rig.bridge.cfg.propagation_grace_secs);
    while rig.bridge.clock.now() < grace_ends {
        let wait = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
        rig.bridge.clock.advance_secs(wait);
    }
    assert_eq!(rig.servers[0].posted_count().await, 2);
    assert!(rig.rows(&s).is_empty());

    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let posts = || {
        let calls = rig.bridge.nntp.calls();
        calls.iter().filter(|c| c.0 == "post").count()
    };
    rig.servers[0].discard_next_posts(1).await;
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    assert_eq!(posts(), 1);
    rig.bridge.clock.advance_secs(delay);
    let last = rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(retry_delay(&last), REVERIFY_SECS);
    assert_eq!(posts(), 1, "posted twice in one round");
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].backbone.as_str(), rows[0].result),
        ("bb0", VerifyResult::Missing)
    );
    assert_eq!(rig.outbox(&s).cursor, 0);
    assert!(rig.safety_held(&s));

    rig.bridge.clock.advance_secs(REVERIFY_SECS);
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(posts(), 2);
    assert_eq!(rig.servers[0].posted_count().await, 3);
    rig.bridge.clock.advance_secs(delay);
    rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(posts(), 2);
    let rows = rig.rows(&s);
    assert_eq!(rows.last().unwrap().result, VerifyResult::Ok);
    assert_eq!(without_repost_stamps(rig.plan(&s).await), plan);
    let ids = rig.servers[0].posted_ids().await;
    for row in &plan {
        assert!(ids.contains(&format!("<{}>", row.message_id)));
    }
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn a_revived_extent_is_not_posted_again() {
    let rig = two_posting_backbones().await;
    let (s, plan) = rig.waited_out_the_grace(36).await;
    retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
    assert_eq!(rig.servers[1].posted_count().await, plan.len());

    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.stage = OutboxStage::Post;
        e.outbox.cursor = 0;
        e.outbox.attempts = 0;
    });
    rig.bridge.clock.advance_secs(3600);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    let now = rig.bridge.clock.now();
    let mut held = Vec::new();
    for provider in &rig.bridge.cfg.providers {
        while let Some(permit) = rig
            .bridge
            .catalog
            .acquire_permit(provider, PermitClass::Background, "other", now)
            .await
            .unwrap()
        {
            held.push(permit);
        }
    }
    assert!(held.len() >= 2);
    assert_eq!(rig.run(&s, OutboxStage::Post).await, JobOutcome::Ack);
    assert!(rig.bridge.nntp.calls().is_empty());
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    for permit in held {
        rig.bridge.catalog.release_permit(&permit).await.unwrap();
    }
    rig.bridge.clock.advance_secs(3600);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    assert!(rig.bridge.nntp.calls().iter().all(|c| c.0 != "post"));
    assert_eq!(without_repost_stamps(rig.plan(&s).await), plan);
    assert_eq!(rig.servers[0].posted_count().await, plan.len());
    assert_eq!(rig.servers[1].posted_count().await, plan.len());
}

#[tokio::test]
async fn no_grace_reposts_at_once() {
    let mut rig = two_posting_backbones().await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    let (s, _) = rig.posted(31).await;

    assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), 30);
    assert_eq!(rig.rows(&s).len(), 1);
    assert_eq!(rig.servers[1].posted_count().await, 3);
    assert_eq!(rig.outbox(&s).cursor, SECOND_REPOSTED);
}

#[tokio::test]
async fn refused_repost_is_recorded_as_missing_and_tried_next_round() {
    let rig = two_posting_backbones().await;
    let (s, _) = rig.waited_out_the_grace(32).await;
    rig.servers[1].set_posting_allowed(false).await;

    let last = rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(retry_delay(&last), REVERIFY_SECS);
    let rows = rig.rows(&s);
    assert_eq!(
        (rows[1].backbone.as_str(), rows[1].result),
        ("bb1", VerifyResult::Missing)
    );
    assert_eq!(rig.servers[1].posted_count().await, 0);
    assert_eq!(rig.outbox(&s).cursor, 0);
    assert!(rig.safety_held(&s));
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.servers[1].set_posting_allowed(true).await;
    rig.bridge.clock.advance_secs(REVERIFY_SECS);
    assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), 30);
    assert_eq!(rig.servers[1].posted_count().await, 3);
    rig.bridge.clock.advance_secs(30);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
}

#[tokio::test]
async fn repost_needs_the_safety_copy() {
    let rig = two_posting_backbones().await;
    let (s, _) = rig.waited_out_the_grace(33).await;
    rig.bridge
        .safety
        .delete(&s.extent.safety_key())
        .await
        .unwrap();

    let last = rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(retry_delay(&last), REVERIFY_SECS);
    assert_eq!(rig.rows(&s)[1].result, VerifyResult::Missing);
    assert_eq!(rig.servers[1].posted_count().await, 0);
}

#[tokio::test]
async fn read_only_backbone_is_not_reposted() {
    let rig = two_backbone_rig().await;
    let (s, _) = rig.waited_out_the_grace(34).await;

    let last = rig.run(&s, OutboxStage::Verify).await;
    assert_eq!(retry_delay(&last), REVERIFY_SECS);
    assert_eq!(rig.rows(&s)[1].result, VerifyResult::Missing);
    assert_eq!(rig.servers[1].posted_count().await, 0);
}

#[tokio::test]
async fn stale_lease_reposts_nothing() {
    let rig = two_posting_backbones().await;
    let (s, _) = rig.waited_out_the_grace(35).await;

    let stale = rig.claim(&s, OutboxStage::Verify).await;
    rig.bridge.clock.advance_secs(LEASE_SECS + 1);
    let holder = rig.claim(&s, OutboxStage::Verify).await;
    let job = rig.job(&s).await;
    assert_eq!(rig.bridge.verify_stage(&stale, &job).await, JobOutcome::Ack);

    assert_eq!(rig.servers[1].posted_count().await, 0);
    let outbox = rig.outbox(&s);
    assert_eq!(outbox.token, holder.token);
    assert_eq!(outbox.cursor, holder.cursor);
    assert_eq!(rig.rows(&s).len(), 1);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test]
async fn repost_waits_for_memory() {
    let rig = two_posting_backbones().await;
    let (s, _) = rig.waited_out_the_grace(36).await;
    let before = rig.outbox(&s);
    let room = rig.bridge.budget.capacity();
    let held = rig.bridge.budget.charge(room).await.unwrap();

    let outcome = rig.run(&s, OutboxStage::Verify).await;
    assert!(matches!(outcome, JobOutcome::Retry { delay_secs } if (15..=60).contains(&delay_secs)));
    assert_eq!(rig.servers[1].posted_count().await, 0);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.cursor, outbox.attempts),
        (before.cursor, before.attempts)
    );
    drop(held);
}
