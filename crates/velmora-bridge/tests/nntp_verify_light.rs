mod nntp_support;

use nntp_support::*;
use velmora_bridge::config::{VerifyConfig, VerifyMode};
use velmora_bridge::fetch::size_bounds;
use velmora_bridge::post::{stored_size, stored_sizes};
use velmora_bridge::verify::{in_sample, sample_backbone, MISSING_BACKOFF_SECS, REVERIFY_SECS};
use velmora_bridge::*;

const PLAIN_LEN: usize = 1_500_000;
const LONG_GRACE_SECS: u32 = 86_400;
const ALL: u32 = 1_000_000;
const ESCALATE_SECS: u32 = 3_600;

fn retry_delay(outcome: &JobOutcome) -> u32 {
    match outcome {
        JobOutcome::Retry { delay_secs } => *delay_secs,
        JobOutcome::Ack => panic!("expected a retry, got an ack"),
    }
}

async fn light_rig(ppm: u32, sizes: &[(&str, SizeCommand)]) -> Rig {
    let mut rig = two_backbone_rig().await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    rig.bridge.cfg.verify = VerifyConfig {
        mode: VerifyMode::Light,
        sample_ppm: ppm,
        escalate_secs: ESCALATE_SECS,
        size_commands: sizes.iter().map(|(p, c)| (p.to_string(), *c)).collect(),
        overlap: false,
    };
    rig
}

#[tokio::test]
async fn light_verify_and_release_job_metrics_time_pipelined_commands() {
    use velmora_bridge::{metrics::job_point, trace::observe_job};

    let rig = light_rig(0, &[("p1", SizeCommand::Head)]).await;
    let (s, _) = rig.on_two(1).await;
    let b = &rig.bridge;
    for stage in [OutboxStage::Verify, OutboxStage::Release] {
        if stage == OutboxStage::Release {
            b.clock.advance_secs(1);
        }
        b.nntp.slow(&b.clock, 7);
        let job = Job::Extent {
            v: JOB_VERSION,
            extent: s.extent.clone(),
            generation: s.generation.clone(),
            stage,
        };
        let (outcome, trace) = observe_job(&b.clock, b.run_job(&job)).await;
        assert_eq!(outcome, JobOutcome::Ack);
        let point = job_point(&trace, "velmora-verify", 1).expect("sampled stage");
        let (body, stat, size) = rig.calls();
        if stage == OutboxStage::Verify {
            assert!(size > 0, "light verify did not use its size command");
        } else {
            assert!(stat > 0, "release did not use STAT");
        }
        assert_eq!(point.doubles[7], (7 * (body + stat + size)) as f64);
    }
}

impl Rig {
    async fn on_two(&self, n: u8) -> (Seeded, Vec<ArticleRow>) {
        let s = self.seed(n, &marked_plaintext(PLAIN_LEN)).await;
        let plan = self.post(&s).await;
        self.propagate(&s, 0, 1).await;
        assert_eq!(plan.len(), 3);
        (s, plan)
    }

    fn stage(&self, s: &Seeded) -> OutboxStage {
        self.bridge.catalog.outbox(&s.extent).stage
    }

    fn state(&self, s: &Seeded) -> SafetyState {
        self.bridge.catalog.extent(&s.extent).safety_state
    }

    fn checks(&self, s: &Seeded) -> Vec<(String, VerifyKind, VerifyResult)> {
        let rows = self.bridge.catalog.verifications(&s.extent);
        rows.iter()
            .map(|r| (r.backbone.clone(), r.kind, r.result))
            .collect()
    }

    fn evidence(&self, s: &Seeded) -> Vec<(String, String, Option<String>)> {
        let extent = self.bridge.catalog.extent(&s.extent);
        let json: serde_json::Value =
            serde_json::from_str(extent.release_evidence.as_deref().unwrap()).unwrap();
        let text = |v: &serde_json::Value| v.as_str().map(str::to_string);
        json.as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    text(&e["backbone"]).unwrap(),
                    text(&e["kind"]).unwrap(),
                    text(&e["size_command"]),
                )
            })
            .collect()
    }

    fn calls(&self) -> (usize, usize, usize) {
        let calls = self.bridge.nntp.calls();
        let of = |what| calls.iter().filter(|c| c.0 == what).count();
        (of("body"), of("stat"), of("size"))
    }

    async fn logged(&self, s: &Seeded, stage: OutboxStage) -> JobOutcome {
        self.bridge.nntp.slow(&self.bridge.clock, 1);
        self.run(s, stage).await
    }

    async fn verify_and_release(&self, s: &Seeded) {
        assert_eq!(self.run(s, OutboxStage::Verify).await, JobOutcome::Ack);
        assert_eq!(self.stage(s), OutboxStage::Release);
        self.bridge.clock.advance_secs(1);
        assert_eq!(self.run(s, OutboxStage::Release).await, JobOutcome::Ack);
    }

    fn wait_until_due(&self, s: &Seeded) {
        let due = self.bridge.catalog.outbox(&s.extent).next_at;
        let ahead_ms = (due.0 - self.bridge.clock.now().0).max(0);
        self.bridge
            .clock
            .advance_secs((ahead_ms as u32).div_ceil(1000));
    }

    async fn verify_until_ack(&self, s: &Seeded) -> JobOutcome {
        let mut outcome = self.run(s, OutboxStage::Verify).await;
        for _ in 0..32 {
            if outcome == JobOutcome::Ack {
                return outcome;
            }
            self.wait_until_due(s);
            outcome = self.run(s, OutboxStage::Verify).await;
        }
        let row = self.bridge.catalog.outbox(&s.extent);
        assert_eq!(outcome, JobOutcome::Ack, "stage {:?}", row.stage);
        outcome
    }

    fn sample_index(&self, s: &Seeded) -> usize {
        sample_backbone(self.bridge.kek.active().1, &s.extent, 2)
    }
}

fn row(
    backbone: &str,
    kind: VerifyKind,
    result: VerifyResult,
) -> (String, VerifyKind, VerifyResult) {
    (backbone.to_string(), kind, result)
}

fn ok(backbone: &str, kind: VerifyKind) -> (String, VerifyKind, VerifyResult) {
    row(backbone, kind, VerifyResult::Ok)
}

fn entry(backbone: &str, kind: &str, command: Option<&str>) -> (String, String, Option<String>) {
    (
        backbone.to_string(),
        kind.to_string(),
        command.map(str::to_string),
    )
}

#[tokio::test]
async fn an_extent_outside_the_sample_is_released_on_size_and_presence() {
    let sizes = [("p0", SizeCommand::Head), ("p1", SizeCommand::Hdr)];
    let rig = light_rig(0, &sizes).await;
    for server in &rig.servers {
        server.set_reported_size(Some(0)).await;
    }
    let (s, plan) = rig.on_two(1).await;
    let n = plan.len();

    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (0, 0, 2 * n));
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Size), ok("bb1", VerifyKind::Size)]
    );
    assert_eq!(rig.stage(&s), OutboxStage::Release);
    assert_eq!(rig.state(&s), SafetyState::Held);

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.logged(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (0, 2 * n, 0));
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert_eq!(
        rig.evidence(&s),
        [
            entry("bb0", "stat", None),
            entry("bb1", "stat", None),
            entry("bb0", "size", Some("head")),
            entry("bb1", "size", Some("hdr")),
        ]
    );
    let extent = rig.bridge.catalog.extent(&s.extent);
    let cold = rig.bridge.fetch_cold(&extent).await.unwrap();
    assert_eq!(cold, fetch::ColdFetch::Filled(s.cipher.clone()));
}

#[tokio::test]
async fn a_pass_without_a_size_is_recorded_as_stat() {
    let rig = light_rig(0, &[("p1", SizeCommand::Head)]).await;
    let (s, plan) = rig.on_two(2).await;
    let n = plan.len();

    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (0, n, n));
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)]
    );
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert_eq!(
        rig.evidence(&s),
        [entry("bb0", "stat", None), entry("bb1", "stat", None)]
    );
}

#[tokio::test]
async fn a_size_that_does_not_fit_blocks_the_release() {
    let sizes = [("p0", SizeCommand::Head), ("p1", SizeCommand::Head)];
    let rig = light_rig(0, &sizes).await;
    rig.servers[0].set_reported_size(Some(0)).await;
    rig.servers[1].set_reported_size(Some(-200_000)).await;
    let (s, plan) = rig.on_two(3).await;
    let n = plan.len();

    let wait = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(wait, REVERIFY_SECS);
    assert_eq!(
        rig.checks(&s),
        [
            ok("bb0", VerifyKind::Size),
            row("bb1", VerifyKind::Size, VerifyResult::Corrupt),
        ]
    );
    let outbox = rig.bridge.catalog.outbox(&s.extent);
    assert_eq!(outbox.stage, OutboxStage::Verify);
    assert_eq!(outbox.last_error, Some(FailClass::Corrupt));
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());

    rig.servers[1].set_reported_size(Some(0)).await;
    rig.bridge.clock.advance_secs(wait);
    let now = rig.bridge.clock.now();
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.stage = OutboxStage::Release;
        e.outbox.next_at = now;
    });
    rig.run(&s, OutboxStage::Release).await;
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.stage = OutboxStage::Verify;
        e.outbox.next_at = now;
    });

    rig.bridge.clock.advance_secs(REVERIFY_SECS);
    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (n, 0, n));
    assert_eq!(
        rig.checks(&s)[2..],
        [ok("bb0", VerifyKind::Size), ok("bb1", VerifyKind::Body)]
    );
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
}

#[tokio::test]
async fn a_size_that_is_too_large_does_not_fit_either() {
    let sizes = [("p0", SizeCommand::Hdr), ("p1", SizeCommand::Hdr)];
    let rig = light_rig(0, &sizes).await;
    rig.servers[0].set_reported_size(Some(200_000)).await;
    rig.servers[1].set_reported_size(Some(0)).await;
    let (s, _) = rig.on_two(4).await;

    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(
        rig.checks(&s),
        [
            row("bb0", VerifyKind::Size, VerifyResult::Corrupt),
            ok("bb1", VerifyKind::Size),
        ]
    );
    assert_eq!(rig.state(&s), SafetyState::Held);
}

#[tokio::test]
async fn an_article_missing_on_one_backbone_blocks_the_release() {
    let rig = light_rig(0, &[]).await;

    let (early, plan) = rig.on_two(5).await;
    rig.servers[1].hide(&plan[1].message_id).await;
    assert_eq!(
        retry_delay(&rig.run(&early, OutboxStage::Verify).await),
        MISSING_BACKOFF_SECS[0]
    );
    assert_eq!(rig.stage(&early), OutboxStage::Verify);
    assert_eq!(rig.state(&early), SafetyState::Held);

    let (late, plan) = rig.on_two(6).await;
    assert_eq!(rig.run(&late, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.stage(&late), OutboxStage::Release);
    rig.servers[1].hide(&plan[2].message_id).await;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(
        rig.logged(&late, OutboxStage::Release).await,
        JobOutcome::Ack
    );
    assert_eq!(rig.calls().0, 0);
    assert_eq!(rig.stage(&late), OutboxStage::Verify);
    assert_eq!(rig.state(&late), SafetyState::Held);
    assert!(rig.bridge.safety.contains(&late.extent.safety_key()));
    rig.wait_until_due(&late);
    assert_eq!(
        retry_delay(&rig.run(&late, OutboxStage::Verify).await),
        MISSING_BACKOFF_SECS[0]
    );
    assert_eq!(rig.state(&late), SafetyState::Held);
}

#[tokio::test]
async fn a_backbone_verify_did_not_pass_does_not_count_at_release() {
    let spec = |backbone, post| Spec {
        backbone,
        post,
        max_conns: 2,
    };
    let mut rig = rig(&[spec("bb0", true), spec("bb1", false), spec("bb2", false)]).await;
    rig.bridge.cfg.required_backbones = 2;
    rig.bridge.cfg.propagation_grace_secs = 0;
    rig.bridge.cfg.verify = VerifyConfig {
        mode: VerifyMode::Light,
        sample_ppm: 0,
        escalate_secs: ESCALATE_SECS,
        size_commands: Vec::new(),
        overlap: false,
    };
    let (s, plan) = rig.on_two(20).await;
    rig.verify_until_ack(&s).await;
    assert_eq!(rig.stage(&s), OutboxStage::Release);
    let on_record = rig.checks(&s);
    assert_eq!(
        on_record.last().unwrap(),
        &row("bb2", VerifyKind::Stat, VerifyResult::Missing)
    );

    rig.propagate(&s, 0, 2).await;
    rig.servers[1].hide(&plan[1].message_id).await;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.logged(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
}

async fn three_backbone_rig(specs: [(&'static str, bool); 3]) -> Rig {
    let spec = |(backbone, post)| Spec {
        backbone,
        post,
        max_conns: 2,
    };
    let mut rig = rig(&specs.map(spec)).await;
    rig.bridge.cfg.required_backbones = 2;
    rig.bridge.cfg.propagation_grace_secs = 0;
    rig.bridge.cfg.verify = VerifyConfig {
        mode: VerifyMode::Light,
        sample_ppm: 0,
        escalate_secs: ESCALATE_SECS,
        size_commands: Vec::new(),
        overlap: false,
    };
    rig
}

async fn raise(rig: &Rig, backbone: &str) -> VerifyEscalation {
    let now = rig.bridge.clock.now();
    let raised = VerifyEscalation {
        backbone: backbone.to_string(),
        until: now.plus_secs(ESCALATE_SECS),
        raised_at: now,
        extent_id: ExtentId::mint([0xee; 13]),
        result: VerifyResult::Corrupt,
    };
    rig.bridge
        .catalog
        .escalate_verify(&raised, 1)
        .await
        .unwrap();
    raised
}

#[tokio::test]
async fn the_release_records_nothing_for_a_backbone_verify_did_not_pass() {
    let rig = three_backbone_rig([("bb0", true), ("bb1", false), ("bb2", false)]).await;
    let (s, _) = rig.on_two(21).await;
    rig.verify_until_ack(&s).await;
    assert_eq!(rig.stage(&s), OutboxStage::Release);
    let missing = row("bb2", VerifyKind::Stat, VerifyResult::Missing);
    assert_eq!(rig.checks(&s).last().unwrap(), &missing);

    rig.propagate(&s, 0, 2).await;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    let rows = rig.checks(&s);
    let of_third: Vec<_> = rows.iter().filter(|r| r.0 == "bb2").collect();
    assert_eq!(of_third, [&missing]);
    assert!(rig.evidence(&s).iter().all(|e| e.0 != "bb2"));
}

#[tokio::test]
async fn another_backbone_is_read_in_full_when_the_one_named_lacks_the_extent() {
    let rig = three_backbone_rig([("bb0", true), ("bb1", false), ("bb2", false)]).await;
    raise(&rig, "bb2").await;
    rig.bridge.clock.advance_secs(1);
    let (s, plan) = rig.on_two(22).await;
    for _ in 0..12 {
        rig.logged(&s, OutboxStage::Verify).await;
        if rig.stage(&s) == OutboxStage::Release {
            break;
        }
        rig.wait_until_due(&s);
    }
    assert_eq!(rig.stage(&s), OutboxStage::Release);
    let rows = rig.checks(&s);
    assert!(rows.contains(&ok("bb0", VerifyKind::Sampled)));
    assert!(rows.contains(&row("bb2", VerifyKind::Sampled, VerifyResult::Missing)));
    assert!(!rows.contains(&ok("bb1", VerifyKind::Sampled)));
    assert_eq!(rig.calls().0, 2 * plan.len());

    rig.servers[1].hide(&plan[0].message_id).await;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
    rig.servers[1].unhide(&plan[0].message_id).await;
    for _ in 0..12 {
        rig.wait_until_due(&s);
        rig.logged(&s, OutboxStage::Verify).await;
        if rig.stage(&s) == OutboxStage::Release {
            break;
        }
    }
    assert_eq!(rig.stage(&s), OutboxStage::Release);
    let rows = rig.checks(&s);
    let full = |r: &&(String, VerifyKind, VerifyResult)| r.0 == "bb0" && r.1.is_full();
    assert_eq!(rows.iter().filter(full).count(), 1);
    let last = rows.iter().rev().find(|r| r.0 == "bb0").unwrap();
    assert_eq!(last, &ok("bb0", VerifyKind::Stat));

    rig.wait_until_due(&s);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    let evidence = rig.evidence(&s);
    assert!(evidence.contains(&entry("bb0", "sampled", None)));
    assert!(evidence.iter().all(|e| e.0 != "bb2"));
}

#[tokio::test]
async fn a_failed_full_read_is_held_against_the_stat_of_the_same_provider() {
    let rig = three_backbone_rig([("bb0", true), ("bb1", false), ("bb1", false)]).await;
    let raised = raise(&rig, "bb1").await;
    rig.bridge.clock.advance_secs(1);
    let (s, plan) = rig.on_two(23).await;
    rig.propagate(&s, 0, 2).await;
    rig.servers[1].hide(&plan[0].message_id).await;
    rig.servers[2].set_body_gone(true).await;

    let missing = |rig: &Rig| {
        let rows = rig.bridge.catalog.verifications(&s.extent);
        let row = rows.into_iter().find(|r| r.result == VerifyResult::Missing);
        row.map(|r| (r.backbone, r.provider_id))
    };
    for _ in 0..12 {
        assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        if missing(&rig).is_some() {
            break;
        }
        rig.wait_until_due(&s);
    }
    let (backbone, _) = missing(&rig).expect("a missing row");
    assert_eq!(backbone, "bb1");
    let now = rig.bridge.catalog.escalations.borrow().clone();
    match rig.bridge.nntp.connects_to("p2") {
        0 => assert_eq!(now, [raised]),
        _ => assert_eq!(
            (&now[0].extent_id, now[0].result),
            (&s.extent, VerifyResult::Missing)
        ),
    }
}

#[tokio::test]
async fn one_backbone_releases_nothing_under_the_light_check() {
    let rig = light_rig(0, &[]).await;
    let s = rig.seed(7, &marked_plaintext(PLAIN_LEN)).await;
    rig.post(&s).await;

    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
    assert_eq!(rig.state(&s), SafetyState::Held);
}

#[tokio::test]
async fn the_minimum_age_holds_under_the_light_check() {
    let mut rig = light_rig(0, &[]).await;
    rig.bridge.cfg.safety_min_age_secs = 7_200;
    let (s, _) = rig.on_two(8).await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.stage(&s), OutboxStage::Release);
    let due = rig.bridge.catalog.outbox(&s.extent).next_at;
    assert!(due >= rig.bridge.clock.now().plus_secs(7_000));
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.outbox.next_at = rig.bridge.clock.now();
    });
    rig.run(&s, OutboxStage::Release).await;
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert_eq!(rig.stage(&s), OutboxStage::Release);

    rig.bridge.clock.advance_secs(7_300);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
}

#[tokio::test]
async fn a_sampled_extent_is_read_in_full_on_one_backbone() {
    let rig = light_rig(ALL, &[]).await;
    let (s, plan) = rig.on_two(9).await;
    let n = plan.len();
    let drawn = rig.sample_index(&s);
    let other = 1 - drawn;
    rig.servers[other].set_body_gone(true).await;

    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (n, n, 0));
    let names = ["bb0", "bb1"];
    let mut want = [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)];
    want[drawn].1 = VerifyKind::Sampled;
    assert_eq!(rig.checks(&s), want);

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert_eq!(
        rig.evidence(&s),
        [
            entry("bb0", "stat", None),
            entry("bb1", "stat", None),
            entry(names[drawn], "sampled", None),
        ]
    );
}

#[tokio::test]
async fn a_corrupt_sample_raises_the_backbone_to_full_reads() {
    let mut rig = light_rig(ALL, &[]).await;
    let bad = rig.seed(10, &marked_plaintext(PLAIN_LEN)).await;
    rig.post_with_planted_article(&bad, 1).await;
    rig.propagate(&bad, 0, 1).await;
    let drawn = rig.sample_index(&bad);
    let name = ["bb0", "bb1"][drawn];
    let now = rig.bridge.clock.now();

    assert_eq!(
        retry_delay(&rig.run(&bad, OutboxStage::Verify).await),
        REVERIFY_SECS
    );
    assert_eq!(
        rig.checks(&bad)[drawn],
        row(name, VerifyKind::Sampled, VerifyResult::Corrupt)
    );
    assert_eq!(rig.state(&bad), SafetyState::Held);
    let raised = rig.bridge.catalog.escalations.borrow().clone();
    let expected = VerifyEscalation {
        backbone: name.to_string(),
        until: now.plus_secs(ESCALATE_SECS),
        raised_at: now,
        extent_id: bad.extent.clone(),
        result: VerifyResult::Corrupt,
    };
    assert!(raised.contains(&expected));
    rig.wait_until_due(&bad);
    rig.run(&bad, OutboxStage::Verify).await;
    let mut names: Vec<String> = Vec::new();
    for e in rig.bridge.catalog.escalations.borrow().iter() {
        assert_eq!(
            (&e.extent_id, e.result),
            (&bad.extent, VerifyResult::Corrupt)
        );
        names.push(e.backbone.clone());
    }
    names.sort();
    assert_eq!(names, ["bb0", "bb1"]);
    let raised = rig.bridge.catalog.escalations.borrow().clone();
    for _ in 0..6 {
        rig.bridge.clock.advance_secs(ESCALATE_SECS / 4);
        rig.wait_until_due(&bad);
        assert_ne!(rig.run(&bad, OutboxStage::Verify).await, JobOutcome::Ack);
        assert_eq!(*rig.bridge.catalog.escalations.borrow(), raised);
    }
    assert_eq!(rig.state(&bad), SafetyState::Held);
    *rig.bridge.catalog.escalations.borrow_mut() = vec![expected];

    rig.bridge.cfg.verify.sample_ppm = 0;
    let (s, plan) = rig.on_two(11).await;
    let n = plan.len();
    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls().0, n);
    let mut want = [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)];
    want[drawn].1 = VerifyKind::Sampled;
    assert_eq!(rig.checks(&s), want);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert!(rig.evidence(&s).contains(&entry(name, "sampled", None)));

    rig.bridge.clock.advance_secs(ESCALATE_SECS);
    let (late, plan) = rig.on_two(14).await;
    assert_eq!(
        rig.logged(&late, OutboxStage::Verify).await,
        JobOutcome::Ack
    );
    assert_eq!(rig.calls().0, plan.len());
    assert_eq!(rig.checks(&late), want);

    let (after, _) = rig.on_two(12).await;
    let now = rig.bridge.clock.now();
    let catalog = &rig.bridge.catalog;
    catalog.edit(&after.extent, |e| e.job.extent.created_at = now);
    assert_eq!(
        rig.logged(&after, OutboxStage::Verify).await,
        JobOutcome::Ack
    );
    assert_eq!(rig.calls().0, 0);
    assert_eq!(
        rig.checks(&after),
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)]
    );
}

#[tokio::test]
async fn a_sample_that_cannot_be_read_where_stat_passes_escalates() {
    let rig = light_rig(ALL, &[]).await;
    let (s, _) = rig.on_two(13).await;
    let drawn = rig.sample_index(&s);
    let name = ["bb0", "bb1"][drawn];
    rig.servers[drawn].set_body_gone(true).await;

    let now = rig.bridge.clock.now();
    let expected = VerifyEscalation {
        backbone: name.to_string(),
        until: now.plus_secs(ESCALATE_SECS),
        raised_at: now,
        extent_id: s.extent.clone(),
        result: VerifyResult::Missing,
    };
    let want = vec![expected];
    for wait in MISSING_BACKOFF_SECS {
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        assert_eq!(*rig.bridge.catalog.escalations.borrow(), want);
        assert!(rig.checks(&s).iter().all(|r| r.0 != name));
        rig.bridge.clock.advance_secs(wait);
    }
    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert!(rig
        .checks(&s)
        .contains(&row(name, VerifyKind::Sampled, VerifyResult::Missing)));
    assert_eq!(*rig.bridge.catalog.escalations.borrow(), want);
    rig.bridge.clock.advance_secs(ESCALATE_SECS);
    rig.wait_until_due(&s);
    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(*rig.bridge.catalog.escalations.borrow(), want);
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
}

#[tokio::test]
async fn an_article_that_arrives_after_the_read_does_not_escalate() {
    let mut rig = light_rig(ALL, &[]).await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    let (s, plan) = rig.on_two(16).await;
    let drawn = rig.sample_index(&s);
    let name = ["bb0", "bb1"][drawn];
    let posted: Vec<_> = plan.iter().map(|a| (a.posted_at, a.reposted_at)).collect();
    rig.bridge.clock.advance_secs(1);
    rig.servers[drawn]
        .late_for_next_bodies(2 * plan.len())
        .await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert!(rig.checks(&s).contains(&ok(name, VerifyKind::Sampled)));
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());
    assert!(rig.bridge.catalog.raises.borrow().is_empty());
    let after = rig.plan(&s).await;
    let after: Vec<_> = after.iter().map(|a| (a.posted_at, a.reposted_at)).collect();
    assert_eq!(after, posted);
    assert_eq!(rig.stage(&s), OutboxStage::Release);
}

#[tokio::test]
async fn the_two_reads_of_a_round_are_counted_together() {
    let mut rig = light_rig(ALL, &[]).await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    let (s, plan) = rig.on_two(20).await;
    let drawn = rig.sample_index(&s);
    let name = ["bb0", "bb1"][drawn];
    rig.bridge.clock.advance_secs(1);
    rig.servers[drawn]
        .late_for_next_bodies(plan.len() + 1)
        .await;

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.bridge.catalog.verifications(&s.extent);
    let read = rows.iter().find(|r| r.backbone == name).expect("a row");
    assert_eq!(
        (
            read.kind,
            read.result,
            read.articles_ok,
            read.articles_total
        ),
        (VerifyKind::Sampled, VerifyResult::Ok, 3, 3)
    );
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());
}

#[tokio::test]
async fn a_late_article_with_other_bytes_is_corrupt() {
    let mut rig = light_rig(ALL, &[]).await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    let bad = rig.seed(21, &marked_plaintext(PLAIN_LEN)).await;
    rig.post_with_planted_article(&bad, 1).await;
    rig.propagate(&bad, 0, 1).await;
    let drawn = rig.sample_index(&bad);
    let name = ["bb0", "bb1"][drawn];
    rig.bridge.clock.advance_secs(1);
    rig.servers[drawn].late_for_next_bodies(2 * 3).await;

    assert_ne!(rig.run(&bad, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.bridge.catalog.verifications(&bad.extent);
    let read = rows.iter().find(|r| r.backbone == name).expect("a row");
    assert_eq!(
        (
            read.kind,
            read.result,
            read.articles_ok,
            read.articles_total
        ),
        (VerifyKind::Sampled, VerifyResult::Corrupt, 2, 3)
    );
    let raised = rig.bridge.catalog.escalations.borrow().clone();
    assert!(raised
        .iter()
        .any(|e| e.backbone == name && e.result == VerifyResult::Corrupt));
    assert_eq!(rig.state(&bad), SafetyState::Held);
    assert_eq!(rig.stage(&bad), OutboxStage::Verify);
}

#[tokio::test]
async fn two_extents_in_turns_raise_a_backbone_once_each() {
    let rig = light_rig(ALL, &[]).await;
    let mut seeded = Vec::new();
    for n in [30, 31, 32] {
        seeded.push(rig.on_two(n).await.0);
    }
    let on = |i: usize| -> Vec<&Seeded> {
        let drawn = |s: &&Seeded| rig.sample_index(s) == i;
        seeded.iter().filter(drawn).collect()
    };
    let (drawn, pair) = match on(0) {
        pair if pair.len() >= 2 => (0, pair),
        _ => (1, on(1)),
    };
    let (a, b) = (pair[0], pair[1]);
    rig.servers[drawn].set_body_gone(true).await;

    assert_ne!(rig.run(a, OutboxStage::Verify).await, JobOutcome::Ack);
    rig.bridge.clock.advance_secs(10);
    let now = rig.bridge.clock.now();
    assert_ne!(rig.run(b, OutboxStage::Verify).await, JobOutcome::Ack);
    let want = vec![VerifyEscalation {
        backbone: ["bb0", "bb1"][drawn].to_string(),
        until: now.plus_secs(ESCALATE_SECS),
        raised_at: now,
        extent_id: b.extent.clone(),
        result: VerifyResult::Missing,
    }];
    assert_eq!(*rig.bridge.catalog.escalations.borrow(), want);
    for _ in 0..3 {
        for s in [a, b] {
            rig.wait_until_due(s);
            assert_ne!(rig.run(s, OutboxStage::Verify).await, JobOutcome::Ack);
            assert_eq!(*rig.bridge.catalog.escalations.borrow(), want);
        }
    }
    assert_eq!(rig.bridge.catalog.raises.borrow().len(), 2);
}

#[tokio::test]
async fn a_raise_that_was_not_stored_is_made_by_the_next_job() {
    let rig = light_rig(ALL, &[]).await;
    let bad = rig.seed(17, &marked_plaintext(PLAIN_LEN)).await;
    rig.post_with_planted_article(&bad, 1).await;
    rig.propagate(&bad, 0, 1).await;
    let drawn = rig.sample_index(&bad);
    let name = ["bb0", "bb1"][drawn];
    rig.bridge.catalog.fail_escalations.set(1);

    assert_ne!(rig.run(&bad, OutboxStage::Verify).await, JobOutcome::Ack);
    assert!(rig
        .checks(&bad)
        .contains(&row(name, VerifyKind::Sampled, VerifyResult::Corrupt)));
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());

    let held = rig.bridge.catalog.outbox(&bad.extent).lease_until;
    let ahead_ms = held.expect("a claim").0 - rig.bridge.clock.now().0;
    rig.bridge.clock.advance_secs(ahead_ms as u32 / 1000 + 1);
    assert_ne!(rig.run(&bad, OutboxStage::Verify).await, JobOutcome::Ack);
    let raised = rig.bridge.catalog.escalations.borrow().clone();
    assert!(raised
        .iter()
        .any(|e| e.backbone == name && e.result == VerifyResult::Corrupt));
}

#[tokio::test]
async fn a_failure_on_record_from_the_body_mode_raises_under_light() {
    let mut rig = light_rig(0, &[]).await;
    rig.bridge.cfg.verify.mode = VerifyMode::Body;
    let bad = rig.seed(18, &marked_plaintext(PLAIN_LEN)).await;
    rig.post_with_planted_article(&bad, 1).await;
    rig.propagate(&bad, 0, 1).await;
    assert_ne!(rig.run(&bad, OutboxStage::Verify).await, JobOutcome::Ack);
    assert!(rig
        .checks(&bad)
        .contains(&row("bb0", VerifyKind::Body, VerifyResult::Corrupt)));
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());

    rig.bridge.cfg.verify.mode = VerifyMode::Light;
    rig.wait_until_due(&bad);
    assert_ne!(rig.run(&bad, OutboxStage::Verify).await, JobOutcome::Ack);
    let raised = rig.bridge.catalog.escalations.borrow().clone();
    assert!(raised
        .iter()
        .any(|e| e.backbone == "bb0" && e.extent_id == bad.extent));
}

#[tokio::test]
async fn a_missing_article_on_record_does_not_clear_a_later_lie() {
    let rig = light_rig(ALL, &[]).await;
    let (s, plan) = rig.on_two(19).await;
    let drawn = rig.sample_index(&s);
    let name = ["bb0", "bb1"][drawn];
    rig.servers[drawn].hide(&plan[0].message_id).await;
    for wait in MISSING_BACKOFF_SECS {
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        rig.bridge.clock.advance_secs(wait);
    }
    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert!(rig
        .checks(&s)
        .contains(&row(name, VerifyKind::Sampled, VerifyResult::Missing)));
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());

    rig.servers[drawn].unhide(&plan[0].message_id).await;
    rig.servers[drawn].set_body_gone(true).await;
    rig.wait_until_due(&s);
    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let raised = rig.bridge.catalog.escalations.borrow().clone();
    assert_eq!(raised.len(), 1);
    assert_eq!(
        (raised[0].backbone.as_str(), raised[0].result),
        (name, VerifyResult::Missing)
    );
}

#[tokio::test]
async fn a_sample_missing_for_stat_too_does_not_escalate() {
    let rig = light_rig(ALL, &[]).await;
    let (s, plan) = rig.on_two(14).await;
    let drawn = rig.sample_index(&s);
    rig.servers[drawn].hide(&plan[0].message_id).await;

    for wait in MISSING_BACKOFF_SECS {
        assert_eq!(retry_delay(&rig.run(&s, OutboxStage::Verify).await), wait);
        rig.bridge.clock.advance_secs(wait);
    }
    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let missing = rig.checks(&s);
    assert!(missing.iter().any(|r| r.2 == VerifyResult::Missing));
    assert!(rig.bridge.catalog.escalations.borrow().is_empty());
    assert_eq!(rig.state(&s), SafetyState::Held);
}

#[tokio::test]
async fn an_escalation_reaches_extents_that_wait_for_their_release() {
    let rig = light_rig(0, &[]).await;
    let (s, plan) = rig.on_two(15).await;
    let n = plan.len();
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.stage(&s), OutboxStage::Release);

    let now = rig.bridge.clock.now();
    let raised = VerifyEscalation {
        backbone: "bb1".to_string(),
        until: now.plus_secs(ESCALATE_SECS),
        raised_at: now,
        extent_id: ExtentId::mint([0xee; 13]),
        result: VerifyResult::Corrupt,
    };
    rig.bridge
        .catalog
        .escalate_verify(&raised, 1)
        .await
        .unwrap();
    let shorter = VerifyEscalation {
        until: now.plus_secs(60),
        ..raised.clone()
    };
    rig.bridge
        .catalog
        .escalate_verify(&shorter, 1)
        .await
        .unwrap();
    assert_eq!(*rig.bridge.catalog.escalations.borrow(), [raised]);

    rig.bridge.clock.advance_secs(ESCALATE_SECS + 60);
    assert_eq!(rig.logged(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (0, 0, 0));
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
    assert_eq!(rig.state(&s), SafetyState::Held);

    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls().0, n);
    assert_eq!(
        rig.checks(&s)[2..],
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Sampled)]
    );
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
}

#[tokio::test]
async fn a_backbone_under_full_reads_needs_its_own_full_read() {
    let mut rig = light_rig(0, &[]).await;
    rig.bridge.cfg.verify.mode = VerifyMode::Body;
    let (s, _) = rig.on_two(16).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );

    rig.bridge.cfg.verify.mode = VerifyMode::Light;
    let now = rig.bridge.clock.now();
    let raised = VerifyEscalation {
        backbone: "bb1".to_string(),
        until: now.plus_secs(ESCALATE_SECS),
        raised_at: now,
        extent_id: ExtentId::mint([0xee; 13]),
        result: VerifyResult::Corrupt,
    };
    rig.bridge
        .catalog
        .escalate_verify(&raised, 1)
        .await
        .unwrap();
    rig.bridge.clock.advance_secs(1);
    rig.run(&s, OutboxStage::Release).await;
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert!(rig.bridge.safety.contains(&s.extent.safety_key()));
    assert_eq!(rig.stage(&s), OutboxStage::Verify);

    rig.wait_until_due(&s);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.checks(&s);
    assert_eq!(rows[rows.len() - 1], ok("bb1", VerifyKind::Sampled));
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
}

#[tokio::test]
async fn the_two_modes_side_by_side() {
    let mut rig = light_rig(0, &[]).await;

    let (s, plan) = rig.on_two(20).await;
    let n = plan.len();
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    rig.bridge.cfg.verify.mode = VerifyMode::Body;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.logged(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (0, 0, 0));
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
    assert_eq!(rig.state(&s), SafetyState::Held);
    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls().0, n);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert_eq!(
        rig.evidence(&s),
        [
            entry("bb0", "stat", None),
            entry("bb1", "stat", None),
            entry("bb0", "body", None),
        ]
    );

    for (seed, ppm) in [(21, 0), (22, ALL)] {
        rig.bridge.cfg.verify.mode = VerifyMode::Body;
        let (s, _) = rig.on_two(seed).await;
        assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        rig.bridge.cfg.verify.mode = VerifyMode::Light;
        rig.bridge.cfg.verify.sample_ppm = ppm;
        rig.bridge.clock.advance_secs(1);
        assert_eq!(rig.logged(&s, OutboxStage::Release).await, JobOutcome::Ack);
        assert_eq!(rig.calls(), (0, 2 * n, 0));
        assert_eq!(rig.state(&s), SafetyState::Released, "ppm = {ppm}");
        assert!(rig.evidence(&s).contains(&entry("bb0", "body", None)));
    }

    rig.bridge.cfg.verify.sample_ppm = ALL;
    let (s, _) = rig.on_two(23).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    rig.bridge.cfg.verify.mode = VerifyMode::Body;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    let sampled = rig.evidence(&s);
    assert_eq!(sampled.iter().filter(|e| e.1 == "sampled").count(), 1);

    rig.bridge.cfg.verify.mode = VerifyMode::Body;
    rig.bridge.cfg.verify.sample_ppm = 0;
    let (s, plan) = rig.on_two(24).await;
    rig.servers[1].hide(&plan[0].message_id).await;
    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.checks(&s), [ok("bb0", VerifyKind::Body)]);
    rig.servers[1].unhide(&plan[0].message_id).await;
    rig.bridge.cfg.verify.mode = VerifyMode::Light;
    rig.bridge.clock.advance_secs(MISSING_BACKOFF_SECS[0]);
    rig.verify_and_release(&s).await;
    assert_eq!(rig.state(&s), SafetyState::Released);
}

#[tokio::test]
async fn the_default_is_the_full_read_of_every_extent() {
    let mut rig = two_backbone_rig().await;
    assert_eq!(rig.bridge.cfg.verify, VerifyConfig::default());
    assert_eq!(VerifyConfig::default().mode, VerifyMode::Body);
    rig.bridge.cfg.verify.size_commands = vec![("p0".to_string(), SizeCommand::Head)];
    rig.bridge.cfg.verify.sample_ppm = 0;
    let (s, plan) = rig.on_two(30).await;
    let n = plan.len();

    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (n, n, 0));
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Body), ok("bb1", VerifyKind::Stat)]
    );
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert!(!events().contains(&"ask_many"));
}

#[tokio::test]
async fn the_light_check_asks_for_an_extent_together() {
    let rig = light_rig(0, &[("p0", SizeCommand::Head)]).await;
    rig.servers[0].set_reported_size(Some(0)).await;
    let together = || events().iter().filter(|e| **e == "ask_many").count();
    let (s, plan) = rig.on_two(41).await;
    let n = plan.len();

    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.calls(), (0, n, n));
    assert_eq!(together(), 2);
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Size), ok("bb1", VerifyKind::Stat)]
    );
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.state(&s), SafetyState::Released);
    assert_eq!(together(), 4);

    let (s, plan) = rig.on_two(42).await;
    let n = plan.len();
    rig.servers[1].drop_next_stats(1).await;
    assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(together(), 6);
    assert_eq!(rig.calls(), (0, 2 * n, n));
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Size), ok("bb1", VerifyKind::Stat)]
    );

    let (s, plan) = rig.on_two(43).await;
    rig.servers[1].hide(&plan[1].message_id).await;
    let wait = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(wait, MISSING_BACKOFF_SECS[0]);
    assert_eq!(rig.checks(&s), [ok("bb0", VerifyKind::Size)]);
    assert_eq!(rig.stage(&s), OutboxStage::Verify);
    assert_eq!(rig.state(&s), SafetyState::Held);
}

fn extent_id(n: u32) -> ExtentId {
    let mut rand = [0u8; 13];
    rand[..4].copy_from_slice(&n.to_be_bytes());
    rand[4..8].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_be_bytes());
    ExtentId::mint(rand)
}

#[test]
fn the_sample_is_deterministic_and_at_the_configured_rate() {
    let kek = KekBytes::new([0x11; 32]);
    let other = KekBytes::new([0x22; 32]);
    const N: u32 = 100_000;
    let ids: Vec<ExtentId> = (0..N).map(extent_id).collect();
    let drawn = |kek: &KekBytes, ppm: u32| -> Vec<bool> {
        ids.iter().map(|id| in_sample(kek, id, ppm)).collect()
    };
    let count = |v: &[bool]| v.iter().filter(|b| **b).count();

    let two = drawn(&kek, 20_000);
    assert!((1_750..=2_250).contains(&count(&two)), "{}", count(&two));
    assert_eq!(drawn(&kek, 20_000), two);
    assert_eq!(count(&drawn(&kek, 0)), 0);
    assert_eq!(count(&drawn(&kek, ALL)), N as usize);
    let five = drawn(&kek, 50_000);
    assert!((4_600..=5_400).contains(&count(&five)), "{}", count(&five));
    assert!(two.iter().zip(&five).all(|(a, b)| !*a || *b));
    let foreign = drawn(&other, 20_000);
    assert!((1_750..=2_250).contains(&count(&foreign)));
    let both = two.iter().zip(&foreign).filter(|(a, b)| **a && **b).count();
    assert!(both < 120, "{both} extents in both samples");

    let on: Vec<usize> = ids.iter().map(|id| sample_backbone(&kek, id, 2)).collect();
    let again: Vec<usize> = ids.iter().map(|id| sample_backbone(&kek, id, 2)).collect();
    assert_eq!(on, again);
    let second = on.iter().filter(|i| **i == 1).count();
    assert!(on.iter().all(|i| *i < 2));
    assert!((49_000..=51_000).contains(&second), "{second}");
    assert!(ids.iter().all(|id| sample_backbone(&kek, id, 1) == 0));
    assert!(ids.iter().all(|id| sample_backbone(&kek, id, 3) < 3));
    let sampled_on_second = two.iter().zip(&on).filter(|(s, i)| **s && **i == 1).count();
    assert!((800..=1_200).contains(&sampled_on_second));
}

#[test]
fn size_bounds_cover_real_articles_and_little_else() {
    let article = |cipher_len: u64| ArticleRow {
        extent_id: ExtentId::mint([1; 13]),
        idx: 0,
        message_id: "m@example.invalid".to_string(),
        newsgroup: "alt.binaries.test".to_string(),
        headers: vec![b'h'; 300],
        cipher_offset: 0,
        cipher_len,
        payload_sha256: [0; 32],
        state: ArticleState::Posted,
        provider_id: Some("p0".to_string()),
        posted_at: None,
        reposted_at: None,
        yenc_name: None,
    };
    // Measured on two providers: the payload length, the bytes of the
    // `BODY` answer, and the size the injecting server stamped.
    for (cipher_len, body, stamped) in [
        (1_064, 1_172, 1_883),
        (100_080, 103_269, 103_988),
        (721_120, 744_175, 744_918),
    ] {
        let (least, most) = size_bounds(&article(cipher_len));
        assert!(least <= body && body <= most, "{cipher_len}: body");
        assert!(least <= stamped && stamped <= most, "{cipher_len}: stamped");
        if cipher_len > 50_000 {
            assert!(cipher_len < least);
            assert!(body - body / 100 < least);
        }
        if cipher_len > 50_000 {
            assert!(2 * body > most);
        }
        assert!(most - body < 8_192 + 300 + 256 + cipher_len / 20);
    }
    let (least, most) = size_bounds(&article(0));
    assert!(least == 0 && most >= 8_192);
}

#[tokio::test]
async fn size_commands_against_a_server() {
    let rig = simple_rig().await;
    let s = rig.seed(40, &marked_plaintext(PLAIN_LEN)).await;
    let plan = rig.post(&s).await;
    let id = plan[0].message_id.as_str();
    let (least, most) = size_bounds(&plan[0]);
    let mut client = rig.raw_client(0).await;
    let commands = [SizeCommand::Head, SizeCommand::Hdr, SizeCommand::Over];

    for how in commands {
        let found = stored_size(&mut client, id, how).await.unwrap();
        assert_eq!(found, SizeOutcome::Present(None), "{how:?}");
        let gone = stored_size(&mut client, "gone@example.invalid", how).await;
        assert_eq!(gone.unwrap(), SizeOutcome::Missing, "{how:?}");
    }

    rig.server().set_reported_size(Some(0)).await;
    let mut sizes = Vec::new();
    for how in commands {
        match stored_size(&mut client, id, how).await.unwrap() {
            SizeOutcome::Present(Some(size)) => sizes.push(size),
            other => panic!("{how:?}: {other:?}"),
        }
        let gone = stored_size(&mut client, "gone@example.invalid", how).await;
        assert_eq!(gone.unwrap(), SizeOutcome::Missing, "{how:?}");
    }
    assert_eq!(sizes, [sizes[0]; 3]);
    assert!(least <= sizes[0] && sizes[0] <= most, "{sizes:?}");

    rig.server().set_size_carried(true).await;
    let carried = stored_size(&mut client, id, SizeCommand::Head).await;
    assert_eq!(carried.unwrap(), SizeOutcome::Carried(sizes[0]));
    rig.server().set_size_carried(false).await;

    rig.server().set_over_empty(true).await;
    let found = stored_size(&mut client, id, SizeCommand::Over).await;
    assert_eq!(found.unwrap(), SizeOutcome::Present(None));
    let gone = stored_size(&mut client, "gone@example.invalid", SizeCommand::Over).await;
    assert_eq!(gone.unwrap(), SizeOutcome::Missing);
    rig.server().set_over_empty(false).await;
    assert!(NntpSession::stat(&mut client, id).await.unwrap());

    let ids = [id, "gone@example.invalid", id, plan[1].message_id.as_str()];
    for setting in 0..4 {
        rig.server()
            .set_reported_size((setting > 0).then_some(0))
            .await;
        rig.server().set_size_carried(setting == 2).await;
        rig.server().set_over_empty(setting == 3).await;
        for how in [None, Some(SizeCommand::Head), Some(SizeCommand::Hdr)]
            .into_iter()
            .chain([Some(SizeCommand::Over)])
        {
            let mut one_by_one = Vec::new();
            for id in ids {
                one_by_one.push(match how {
                    Some(how) => stored_size(&mut client, id, how).await.unwrap(),
                    None => match NntpSession::stat(&mut client, id).await.unwrap() {
                        true => SizeOutcome::Present(None),
                        false => SizeOutcome::Missing,
                    },
                });
            }
            let together = stored_sizes(&mut client, &ids, how).await.unwrap();
            assert_eq!(together, one_by_one, "{setting} {how:?}");
            assert_eq!(together[1], SizeOutcome::Missing);
            assert_ne!(together[0], SizeOutcome::Missing);
        }
    }
    assert!(stored_sizes(&mut client, &[], None)
        .await
        .unwrap()
        .is_empty());
    assert!(!NntpSession::stat(&mut client, "absent@x").await.unwrap());
    assert!(NntpSession::stat(&mut client, id).await.unwrap());

    let absent = stored_size(&mut client, "a@x", SizeCommand::Head).await;
    assert_eq!(absent.unwrap(), SizeOutcome::Missing);
    for (how, size) in [(None, None), (Some(SizeCommand::Head), Some(sizes[0]))] {
        let pair = stored_sizes(&mut client, &[id, "a@x"], how).await.unwrap();
        assert_eq!(pair, [SizeOutcome::Present(size), SizeOutcome::Missing]);
    }

    for bad in ["", "a b@x", "a>\r\nQUIT", "<a@x>"] {
        let refused = stored_size(&mut client, bad, SizeCommand::Head).await;
        assert!(
            matches!(refused, Err(BridgeError::Invalid(_))),
            "{bad:?}: {refused:?}"
        );
        for how in [None, Some(SizeCommand::Head)] {
            let refused = stored_sizes(&mut client, &[id, bad], how).await;
            assert!(
                matches!(refused, Err(BridgeError::Invalid(_))),
                "{how:?} {bad:?}: {refused:?}"
            );
        }
    }
    assert!(!NntpSession::stat(&mut client, "absent@x").await.unwrap());
    assert!(NntpSession::stat(&mut client, id).await.unwrap());
    client.quit().await;
}

async fn overlap_rig(ppm: u32, overlap: bool) -> Rig {
    let mut rig = light_rig(ppm, &[]).await;
    rig.bridge.cfg.verify.overlap = overlap;
    rig
}

#[tokio::test]
async fn overlap_asks_both_backbones_at_once() {
    for overlap in [false, true] {
        let rig = overlap_rig(0, overlap).await;
        let (s, plan) = rig.on_two(30).await;
        let n = plan.len();
        rig.bridge.nntp.reset_peak();
        assert_eq!(rig.logged(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        assert_eq!(rig.bridge.nntp.peak(), if overlap { 2 } else { 1 });
        assert_eq!(rig.calls(), (0, 2 * n, 0));
        assert_eq!(
            rig.checks(&s),
            [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)]
        );
        assert_eq!(rig.stage(&s), OutboxStage::Release);
        rig.bridge.clock.advance_secs(1);
        assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
        assert_eq!(rig.state(&s), SafetyState::Released);
    }
}

#[tokio::test]
async fn overlap_leaves_a_sampled_round_in_order() {
    let rig = overlap_rig(ALL, true).await;
    let (s, _) = rig.on_two(31).await;
    rig.bridge.nntp.reset_peak();
    assert_eq!(rig.verify_until_ack(&s).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.peak(), 1);
    let full = rig.checks(&s).iter().filter(|c| c.1.is_full()).count();
    assert_eq!(full, 1);
    assert_eq!(rig.stage(&s), OutboxStage::Release);
}

#[tokio::test]
async fn overlap_records_nothing_past_a_missing_article() {
    let mut seen = Vec::new();
    for overlap in [false, true] {
        let rig = overlap_rig(0, overlap).await;
        let (s, plan) = rig.on_two(32).await;
        rig.servers[0].hide(&plan[1].message_id).await;
        assert_eq!(
            retry_delay(&rig.run(&s, OutboxStage::Verify).await),
            MISSING_BACKOFF_SECS[0]
        );
        assert_eq!(rig.stage(&s), OutboxStage::Verify);
        assert_eq!(rig.state(&s), SafetyState::Held);
        seen.push((rig.checks(&s), rig.bridge.catalog.outbox(&s.extent).cursor));
    }
    assert_eq!(seen[0], seen[1]);
}

#[tokio::test]
async fn overlap_records_the_first_backbone_when_the_second_misses() {
    let mut seen = Vec::new();
    for overlap in [false, true] {
        let rig = overlap_rig(0, overlap).await;
        let (s, plan) = rig.on_two(33).await;
        rig.servers[1].hide(&plan[2].message_id).await;
        assert_eq!(
            retry_delay(&rig.run(&s, OutboxStage::Verify).await),
            MISSING_BACKOFF_SECS[0]
        );
        assert_eq!(rig.state(&s), SafetyState::Held);
        seen.push((rig.checks(&s), rig.bridge.catalog.outbox(&s.extent).cursor));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[1].0, [ok("bb0", VerifyKind::Stat)]);
}

#[tokio::test]
async fn overlap_leaves_backbones_of_one_pool_in_order() {
    let mut rig = overlap_rig(0, true).await;
    for p in rig.bridge.cfg.providers.iter_mut().filter(|p| p.read) {
        p.pool = Some("bundle".into());
        p.pool_max_conns = Some(8);
    }
    let (s, _) = rig.on_two(34).await;
    rig.bridge.nntp.reset_peak();
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.peak(), 1);
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)]
    );
}

#[tokio::test]
async fn overlap_leaves_a_round_with_a_struck_provider_in_order() {
    let rig = overlap_rig(0, true).await;
    let (s, _) = rig.on_two(35).await;
    let now = rig.bridge.clock.now();
    velmora_bridge::ports::Catalog::provider_failed(
        &rig.bridge.catalog,
        "p1",
        ProviderFault::SessionFailed,
        now,
    )
    .await
    .unwrap();
    rig.bridge.nntp.reset_peak();
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.peak(), 1);
    assert_eq!(
        rig.checks(&s),
        [ok("bb0", VerifyKind::Stat), ok("bb1", VerifyKind::Stat)]
    );
}

#[tokio::test]
async fn overlap_does_not_wait_for_a_busy_later_backbone() {
    use velmora_bridge::ports::{Catalog, PermitClass};
    let rig = overlap_rig(0, true).await;
    let (s, plan) = rig.on_two(36).await;
    rig.servers[0].hide(&plan[1].message_id).await;
    let now = rig.bridge.clock.now();
    let p1 = rig
        .bridge
        .cfg
        .providers
        .iter()
        .find(|p| p.id == "p1")
        .unwrap()
        .clone();
    let mut held = Vec::new();
    for n in 0..p1.max_conns {
        let holder = format!("busy:{n}");
        if let Some(permit) = rig
            .bridge
            .catalog
            .acquire_permit(&p1, PermitClass::Background, &holder, now)
            .await
            .unwrap()
        {
            held.push(permit);
        }
    }
    assert!(!held.is_empty());
    let dialed = rig.bridge.nntp.connects_to("p1");
    let started = rig.bridge.clock.now();
    assert_eq!(
        retry_delay(&rig.run(&s, OutboxStage::Verify).await),
        MISSING_BACKOFF_SECS[0]
    );
    assert_eq!(rig.bridge.nntp.connects_to("p1"), dialed);
    assert!(rig.bridge.clock.now().0 - started.0 < 2_000);
    assert!(rig.checks(&s).is_empty());
}

#[tokio::test]
async fn overlap_reports_no_health_for_a_read_the_round_does_not_take() {
    let rig = overlap_rig(0, true).await;
    let (s, plan) = rig.on_two(37).await;
    rig.servers[0].hide(&plan[1].message_id).await;
    rig.servers[1].drop_next_logins(8).await;
    let dialed = rig.bridge.nntp.dials_to("p1");
    let reported = rig.bridge.catalog.failures_reported.get();
    assert_eq!(
        retry_delay(&rig.run(&s, OutboxStage::Verify).await),
        MISSING_BACKOFF_SECS[0]
    );
    assert!(rig.bridge.nntp.dials_to("p1") > dialed);
    assert_eq!(rig.bridge.catalog.failures_reported.get(), reported);
    assert!(rig.checks(&s).is_empty());
}
