mod nntp_support;

use nntp_support::*;
use velmora::rng::SystemRng;
use velmora::yenc::decode_part_to;
use velmora_bridge::parity::{self, ParityPlan};
use velmora_bridge::verify::MISSING_BACKOFF_SECS;
use velmora_bridge::*;

const TEN: usize = 6_500_000;
const DATA: u32 = 10;
const PARITY: u32 = 2;
const ALL: u32 = DATA + PARITY;
const LONG_GRACE_SECS: u32 = 86_400;
const SECOND_REPOSTED: u32 = 15;

fn retry_delay(outcome: &JobOutcome) -> u32 {
    match outcome {
        JobOutcome::Retry { delay_secs } => *delay_secs,
        JobOutcome::Ack => panic!("expected a retry, got an ack"),
    }
}

async fn parity_rig(second_posts: bool) -> Rig {
    let spec = |backbone, post| Spec {
        backbone,
        post,
        max_conns: 4,
    };
    let mut rig = rig(&[spec("bb0", true), spec("bb1", second_posts)]).await;
    rig.bridge.cfg.providers[1].priority = 1;
    rig.bridge.cfg.required_backbones = 2;
    rig.bridge.cfg.packed_plans = true;
    rig.bridge.cfg.parity = true;
    rig
}

impl Rig {
    async fn posted(&self, n: u8) -> (Seeded, ParityPlan) {
        let s = self.seed(n, &marked_plaintext(TEN)).await;
        let plan = self.post(&s).await;
        assert_eq!(plan.len(), DATA as usize);
        let parity = self.parity_of(&s).await;
        assert_eq!(parity.articles.len(), PARITY as usize);
        assert_eq!(self.servers[0].posted_count().await, ALL as usize);
        assert_eq!(self.servers[1].posted_count().await, 0);
        (s, parity)
    }

    async fn parity_of(&self, s: &Seeded) -> ParityPlan {
        let stored = self.bridge.catalog.stored_plan(&s.extent).await.unwrap();
        stored
            .parity_plan(&s.extent, s.cipher.len() as u64)
            .unwrap()
            .expect("the extent has parity")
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

    async fn verified_on_two(&self, n: u8) -> (Seeded, ParityPlan) {
        let (s, parity) = self.posted(n).await;
        self.propagate(&s, 0, 1).await;
        for row in &parity.articles {
            self.propagate_one(row).await;
        }
        assert_eq!(self.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        assert_eq!(self.outbox(&s).stage, OutboxStage::Release);
        self.bridge.jobs.take();
        self.bridge.clock.advance_secs(1);
        (s, parity)
    }

    fn outbox(&self, s: &Seeded) -> OutboxRow {
        self.bridge.catalog.outbox(&s.extent)
    }

    fn rows(&self, s: &Seeded) -> Vec<VerificationRow> {
        self.bridge.catalog.verifications(&s.extent)
    }

    fn safety_held(&self, s: &Seeded) -> bool {
        let extent = self.bridge.catalog.extent(&s.extent);
        self.bridge.safety.contains(&s.extent.safety_key())
            && extent.safety_state == SafetyState::Held
            && extent.release_evidence.is_none()
    }

    fn released(&self, s: &Seeded) -> bool {
        self.bridge.catalog.extent(&s.extent).safety_state == SafetyState::Released
    }
}

fn summary(v: &VerificationRow) -> (&str, VerifyKind, VerifyResult, u32, u32) {
    (
        v.backbone.as_str(),
        v.kind,
        v.result,
        v.articles_ok,
        v.articles_total,
    )
}

#[tokio::test]
async fn release_waits_for_every_parity_article_on_the_second_backbone() {
    let mut rig = parity_rig(false).await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, parity) = rig.posted(1).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate_one(&parity.articles[0]).await;
    let late = &parity.articles[1];

    let wait = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(wait, MISSING_BACKOFF_SECS[0]);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    let ok = VerifyResult::Ok;
    assert_eq!(summary(&rows[0]), ("bb0", VerifyKind::Body, ok, ALL, ALL));
    assert!(rig.safety_held(&s));

    rig.propagate_one(late).await;
    rig.bridge.clock.advance_secs(wait);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 2);
    assert_eq!(summary(&rows[1]), ("bb1", VerifyKind::Stat, ok, ALL, ALL));

    rig.servers[1].hide(&late.message_id).await;
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_eq!(rig.rows(&s).len(), 2);
    assert!(rig.safety_held(&s));

    rig.servers[1].unhide(&late.message_id).await;
    rig.bridge
        .clock
        .advance_secs(rig.bridge.cfg.verify_delay_secs);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Release);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.released(&s));

    let extent = rig.bridge.catalog.extent(&s.extent);
    let evidence: serde_json::Value =
        serde_json::from_str(extent.release_evidence.as_deref().unwrap()).unwrap();
    let evidence = evidence.as_array().unwrap();
    let kinds: Vec<_> = evidence
        .iter()
        .map(|e| (e["backbone"].as_str().unwrap(), e["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(kinds, [("bb0", "stat"), ("bb1", "stat"), ("bb0", "body")]);
    for entry in evidence {
        assert_eq!(entry["ok"], ALL);
        assert_eq!(entry["total"], ALL);
        assert_eq!(entry["parity"], PARITY);
        assert_eq!(entry["plan_rev"], 1);
    }
}

#[tokio::test]
async fn verify_release_records_presence_of_every_parity_article() {
    let mut rig = parity_rig(false).await;
    rig.bridge.cfg.release_at_verify = true;
    rig.bridge.cfg.providers[1].id = "mirror".into();
    let (s, parity) = rig.posted(7).await;
    rig.propagate(&s, 0, 1).await;
    for row in &parity.articles {
        rig.propagate_one(row).await;
    }

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert!(rig.released(&s));
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 2);
    assert_eq!(
        summary(&rows[0]),
        ("bb0", VerifyKind::Body, VerifyResult::Ok, ALL, ALL)
    );
    assert_eq!(
        summary(&rows[1]),
        ("bb1", VerifyKind::Stat, VerifyResult::Ok, ALL, ALL)
    );

    let extent = rig.bridge.catalog.extent(&s.extent);
    let evidence: serde_json::Value =
        serde_json::from_str(extent.release_evidence.as_deref().unwrap()).unwrap();
    let evidence = evidence.as_array().unwrap();
    let mut checks: Vec<_> = evidence
        .iter()
        .map(|entry| {
            (
                entry["backbone"].as_str().unwrap(),
                entry["provider"].as_str().unwrap(),
                entry["kind"].as_str().unwrap(),
            )
        })
        .collect();
    checks.sort_unstable();
    assert_eq!(checks, [("bb0", "p0", "body"), ("bb1", "mirror", "stat")]);
    assert!(evidence
        .iter()
        .all(|entry| entry["total"] == ALL && entry["parity"] == PARITY));
}

#[tokio::test]
async fn a_resumed_release_asks_the_earlier_backbone_for_its_parity() {
    let mut rig = parity_rig(false).await;
    rig.bridge.cfg.release_at_verify = true;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, parity) = rig.posted(9).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate_one(&parity.articles[0]).await;
    let wait = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(rig.rows(&s).len(), 1);
    rig.propagate_one(&parity.articles[1]).await;
    rig.servers[0].hide(&parity.articles[0].message_id).await;
    rig.bridge.clock.advance_secs(wait);
    rig.bridge.nntp.slow(&rig.bridge.clock, 0);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let calls = rig.bridge.nntp.calls();
    assert!(calls.iter().any(|c| c.0 == "stat") && !calls.iter().any(|c| c.0 == "body"));

    assert!(rig.safety_held(&s));
    let ok = VerifyResult::Ok;
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 2);
    assert_eq!(summary(&rows[0]), ("bb0", VerifyKind::Body, ok, ALL, ALL));
    assert_eq!(summary(&rows[1]), ("bb1", VerifyKind::Stat, ok, ALL, ALL));
    let outbox = rig.outbox(&s);
    assert_eq!((outbox.stage, outbox.cursor), (OutboxStage::Verify, 0));
}

#[tokio::test]
async fn evidence_without_parity_has_no_parity_count() {
    let mut rig = parity_rig(false).await;
    rig.bridge.cfg.parity = false;
    let s = rig.seed(2, &marked_plaintext(1_500_000)).await;
    let plan = rig.post(&s).await;
    rig.propagate(&s, 0, 1).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.released(&s));

    let total = plan.len() as u32;
    assert!(rig.rows(&s).iter().all(|v| v.articles_total == total));
    let extent = rig.bridge.catalog.extent(&s.extent);
    let evidence: serde_json::Value =
        serde_json::from_str(extent.release_evidence.as_deref().unwrap()).unwrap();
    let evidence = evidence.as_array().unwrap();
    assert_eq!(evidence.len(), 3);
    for entry in evidence {
        let fields: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let mut expected = [
            "backbone",
            "provider",
            "verified_at",
            "kind",
            "ok",
            "total",
            "plan_rev",
        ];
        expected.sort_unstable();
        assert_eq!(fields, expected);
        assert_eq!(entry["total"], total);
    }
}

#[tokio::test]
async fn passes_without_the_parity_articles_release_nothing() {
    let rig = parity_rig(false).await;
    let (s, _) = rig.verified_on_two(3).await;
    rig.bridge.catalog.edit(&s.extent, |e| {
        for v in &mut e.verifications {
            v.articles_ok = DATA;
            v.articles_total = DATA;
        }
    });

    let connects = rig.bridge.nntp.connects();
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert_eq!(rig.bridge.nntp.connects(), connects);
    assert!(rig.safety_held(&s));

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    let ok = VerifyResult::Ok;
    assert_eq!(summary(&rows[2]), ("bb0", VerifyKind::Body, ok, ALL, ALL));
    assert_eq!(summary(&rows[3]), ("bb1", VerifyKind::Stat, ok, ALL, ALL));
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.released(&s));
}

#[tokio::test]
async fn a_missing_parity_article_is_posted_to_the_backbone_that_lacks_it() {
    let mut rig = parity_rig(true).await;
    let day = 24 * 3600;
    rig.bridge.cfg.safety_min_age_secs = day;
    let (s, parity) = rig.posted(5).await;
    rig.propagate(&s, 0, 1).await;
    rig.propagate_one(&parity.articles[0]).await;
    let lost = &parity.articles[1];
    assert_eq!(lost.idx, ALL - 1);
    let grace_ends = lost
        .posted_at
        .unwrap()
        .plus_secs(rig.bridge.cfg.propagation_grace_secs);

    while rig.bridge.clock.now() < grace_ends {
        let wait = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
        rig.bridge.clock.advance_secs(wait);
        assert_eq!(rig.servers[1].posted_count().await, ALL as usize - 1);
    }
    assert_eq!(rig.bridge.clock.now(), grace_ends);
    assert_eq!(rig.rows(&s).len(), 1);

    let reposted = rig.bridge.clock.now();
    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.stage, outbox.cursor),
        (OutboxStage::Verify, SECOND_REPOSTED)
    );
    assert_eq!(rig.servers[1].posted_count().await, ALL as usize);
    assert_eq!(rig.servers[0].posted_count().await, ALL as usize);
    let mut client = rig.raw_client(1).await;
    let mut article = Vec::new();
    client
        .article_to(&lost.message_id, &mut article)
        .await
        .unwrap();
    client.quit().await;
    let mut payload = vec![0u8; lost.cipher_len as usize];
    decode_part_to(&lost.message_id, &article, &mut payload).unwrap();
    assert_eq!(sha256(&payload), lost.payload_sha256);
    {
        let entries = rig.bridge.catalog.entries.borrow();
        let stamped = &entries[&s.extent].parity_reposted;
        assert!(!stamped.is_empty() && stamped.iter().all(|idx| *idx == lost.idx));
    }
    assert_eq!(rig.parity_of(&s).await.rows, parity.rows);
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.bridge.clock.advance_secs(delay);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    let ok = VerifyResult::Ok;
    assert_eq!(summary(&rows[1]), ("bb1", VerifyKind::Stat, ok, ALL, ALL));
    let ready = reposted.plus_secs(day);
    let outbox = rig.outbox(&s);
    assert_eq!(
        (outbox.stage, outbox.next_at),
        (OutboxStage::Release, ready)
    );

    rig.bridge.clock.set(UnixMs(ready.0 - 1));
    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.outbox.next_at = T0);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.safety_held(&s));
    rig.bridge.clock.set(ready);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.released(&s));
}

#[tokio::test]
async fn parity_that_was_never_posted_is_posted_at_verify() {
    let mut rig = parity_rig(true).await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    rig.bridge.cfg.required_backbones = 1;
    rig.bridge.cfg.providers.truncate(1);
    let (s, parity) = rig.posted(6).await;
    for row in &parity.articles {
        rig.servers[0].hide(&row.message_id).await;
    }

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    assert!(rig.rows(&s).is_empty());
    for row in &parity.articles {
        assert!(!rig.servers[0].is_hidden(&row.message_id).await);
    }
    assert_eq!(rig.servers[0].posted_count().await, ALL as usize);

    rig.bridge.clock.advance_secs(delay);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    let ok = VerifyResult::Ok;
    assert_eq!(rows.len(), 1);
    assert_eq!(summary(&rows[0]), ("bb0", VerifyKind::Body, ok, ALL, ALL));
}

#[tokio::test]
async fn a_corrupt_parity_article_is_recorded_as_corrupt() {
    let mut rig = parity_rig(false).await;
    rig.bridge.cfg.required_backbones = 1;
    rig.bridge.cfg.providers.truncate(1);
    let s = rig.seed(7, &marked_plaintext(TEN)).await;
    rig.server().set_posting_allowed(false).await;
    assert_ne!(rig.run_post(&s).await, JobOutcome::Ack);
    rig.server().set_posting_allowed(true).await;
    let parity = rig.parity_of(&s).await;
    let row = &parity.articles[0];
    let other = vec![0x5a; row.cipher_len as usize];
    let mut planted = row.clone();
    planted.cipher_offset = 0;
    let article = render(&[planted.clone()], &planted, &other, false);
    let mut client = rig.raw_client(0).await;
    client
        .post_article(&row.message_id, &article)
        .await
        .unwrap();
    client.quit().await;
    rig.bridge.clock.advance_secs(60);
    rig.post(&s).await;

    assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    assert_eq!(rows.len(), 1);
    let corrupt = VerifyResult::Corrupt;
    assert_eq!(
        summary(&rows[0]),
        ("bb0", VerifyKind::Body, corrupt, ALL - 1, ALL)
    );
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn an_unreadable_addendum_fails_verify_and_release() {
    let damage: [fn(&mut Entry); 3] = [
        |e| e.parity.as_mut().unwrap()[30] ^= 0x01,
        |e| e.parity.as_mut().unwrap().truncate(40),
        |e| e.parity = None,
    ];
    for (n, damage) in damage.into_iter().enumerate() {
        let rig = parity_rig(false).await;

        let (s, _) = rig.posted(10 + n as u8).await;
        rig.bridge.catalog.edit(&s.extent, damage);
        let connects = rig.bridge.nntp.connects();
        assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        let outbox = rig.outbox(&s);
        assert_eq!(outbox.stage, OutboxStage::Verify);
        assert_eq!(outbox.last_error, Some(FailClass::Corrupt));
        assert!(rig.rows(&s).is_empty());
        assert_eq!(rig.bridge.nntp.connects(), connects);
        assert!(rig.safety_held(&s));

        let rig = parity_rig(false).await;
        let (s, _) = rig.verified_on_two(20 + n as u8).await;
        rig.bridge.catalog.edit(&s.extent, damage);
        let connects = rig.bridge.nntp.connects();
        assert_ne!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
        let outbox = rig.outbox(&s);
        assert_eq!(outbox.stage, OutboxStage::Release);
        assert_eq!(outbox.last_error, Some(FailClass::Corrupt));
        assert_eq!(rig.rows(&s).len(), 2);
        assert_eq!(rig.bridge.nntp.connects(), connects);
        assert!(rig.safety_held(&s));
    }
}

async fn one_provider_rig() -> Rig {
    let mut rig = parity_rig(true).await;
    rig.bridge.cfg.propagation_grace_secs = 0;
    rig.bridge.cfg.required_backbones = 1;
    rig.bridge.cfg.providers.truncate(1);
    rig
}

#[tokio::test]
async fn data_and_parity_missing_together_are_posted_together() {
    let rig = one_provider_rig().await;
    let (s, parity) = rig.posted(8).await;
    let plan = rig.plan(&s).await;
    let lost = [&plan[3], &parity.articles[1]];
    for row in lost {
        rig.servers[0].hide(&row.message_id).await;
    }

    let delay = retry_delay(&rig.run(&s, OutboxStage::Verify).await);
    assert_eq!(delay, rig.bridge.cfg.verify_delay_secs);
    for row in lost {
        assert!(!rig.servers[0].is_hidden(&row.message_id).await);
    }
    assert_eq!(rig.servers[0].posted_count().await, ALL as usize);

    rig.bridge.clock.advance_secs(delay);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    let ok = VerifyResult::Ok;
    assert_eq!(rows.len(), 1);
    assert_eq!(summary(&rows[0]), ("bb0", VerifyKind::Body, ok, ALL, ALL));
}

#[tokio::test]
async fn data_is_posted_again_before_an_addendum_of_other_shards_fails_the_job() {
    let rig = one_provider_rig().await;
    let (s, good) = rig.posted(9).await;
    let plan = rig.plan(&s).await;
    let mut hashes: Vec<(u16, [u8; 32])> = good
        .rows
        .iter()
        .zip(&good.articles)
        .map(|(row, a)| (*row, a.payload_sha256))
        .collect();
    hashes[0].1[5] ^= 0x10;
    rig.bridge.catalog.edit(&s.extent, |e| {
        let packed = e.packed.clone().unwrap();
        let other = parity::build(
            &mut SystemRng,
            T0.secs().0,
            &["alt.binaries.test"],
            &s.extent,
            s.cipher.len() as u64,
            &packed,
            &hashes,
        );
        e.parity = Some(other.unwrap());
    });
    rig.servers[0].hide(&plan[3].message_id).await;

    for _ in 0..2 {
        assert_ne!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
        let outbox = rig.outbox(&s);
        assert_eq!(outbox.stage, OutboxStage::Verify);
        assert_eq!(outbox.last_error, Some(FailClass::Corrupt));
        assert!(!rig.servers[0].is_hidden(&plan[3].message_id).await);
        assert_eq!(rig.servers[0].posted_count().await, ALL as usize);
        assert!(rig.rows(&s).is_empty());
        assert!(rig.safety_held(&s));
        rig.bridge.clock.advance_secs(3600);
    }
}

#[tokio::test]
async fn a_full_read_of_the_data_alone_is_read_in_full_again() {
    let rig = parity_rig(false).await;
    let (s, parity) = rig.posted(10).await;
    rig.propagate(&s, 0, 1).await;
    for row in &parity.articles {
        rig.propagate_one(row).await;
    }
    let plan_rev = rig.bridge.catalog.extent(&s.extent).plan_rev;
    rig.bridge.catalog.edit(&s.extent, |e| {
        e.verifications.push(VerificationRow {
            extent_id: s.extent.clone(),
            backbone: "bb1".into(),
            provider_id: "old".into(),
            verified_at: UnixMs(T0.0 - 1000),
            plan_rev,
            articles_ok: DATA,
            articles_total: DATA,
            result: VerifyResult::Ok,
            kind: VerifyKind::Body,
        });
    });

    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.rows(&s);
    let last = rows.iter().rfind(|v| v.backbone == "bb1").unwrap();
    let ok = VerifyResult::Ok;
    assert_eq!(summary(last), ("bb1", VerifyKind::Body, ok, ALL, ALL));
}

impl Rig {
    fn left_releasing(&self, s: &Seeded) {
        self.bridge.catalog.edit(&s.extent, |e| {
            e.job.extent.safety_state = SafetyState::Releasing;
            e.job.extent.release_evidence = Some("[]".into());
        });
    }
}

#[tokio::test]
async fn a_release_left_half_done_without_the_parity_checks_is_not_finished() {
    let rig = parity_rig(false).await;
    let (s, _) = rig.verified_on_two(31).await;
    rig.bridge.catalog.edit(&s.extent, |e| {
        for v in &mut e.verifications {
            v.articles_ok = DATA;
            v.articles_total = DATA;
        }
    });
    rig.left_releasing(&s);

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(!rig.released(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert!(rig.safety_held(&s));

    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    rig.bridge.clock.advance_secs(1);
    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.released(&s));
}

#[tokio::test]
async fn a_release_left_half_done_without_its_passes_is_not_finished() {
    let rig = parity_rig(false).await;
    let (s, _) = rig.verified_on_two(32).await;
    rig.bridge
        .catalog
        .edit(&s.extent, |e| e.verifications.clear());
    rig.left_releasing(&s);

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(!rig.released(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn a_release_left_half_done_asks_for_the_parity_articles_again() {
    let mut rig = parity_rig(false).await;
    rig.bridge.cfg.propagation_grace_secs = LONG_GRACE_SECS;
    let (s, parity) = rig.verified_on_two(33).await;
    rig.left_releasing(&s);
    rig.servers[1].hide(&parity.articles[1].message_id).await;

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(!rig.released(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Verify);
    assert!(rig.safety_held(&s));
}

#[tokio::test]
async fn a_release_left_half_done_is_decided_again_and_finished() {
    let rig = parity_rig(false).await;
    let (s, _) = rig.verified_on_two(34).await;
    rig.left_releasing(&s);
    let connects = rig.bridge.nntp.connects();

    assert_eq!(rig.run(&s, OutboxStage::Release).await, JobOutcome::Ack);
    assert!(rig.bridge.nntp.connects() > connects);
    assert!(rig.released(&s));
    assert_eq!(rig.outbox(&s).stage, OutboxStage::Done);
    let evidence = rig.bridge.catalog.extent(&s.extent).release_evidence;
    let evidence: serde_json::Value = serde_json::from_str(&evidence.unwrap()).unwrap();
    let entries = evidence.as_array().unwrap();
    assert!(!entries.is_empty());
    for e in entries {
        assert_eq!(e["total"], ALL);
        assert_eq!(e["parity"], PARITY);
    }
}
