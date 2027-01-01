mod nntp_support;

use nntp_support::*;
use velmora_bridge::fetch::ColdFetch;
use velmora_bridge::*;

const PLAIN_LEN: usize = 1_500_000;

async fn post_only_and_read_only() -> Rig {
    let mut rig = rig(&[
        Spec {
            backbone: "bb0",
            post: true,
            max_conns: 2,
        },
        Spec {
            backbone: "bb1",
            post: false,
            max_conns: 2,
        },
    ])
    .await;
    rig.bridge.cfg.providers[0].read = false;
    rig
}

#[tokio::test]
async fn a_post_only_provider_is_posted_to_and_never_read() {
    fn assert_reader(rig: &Rig, s: &Seeded, backbone: &str) {
        let rows = rig.bridge.catalog.verifications(&s.extent);
        let readers: Vec<_> = rows
            .iter()
            .map(|r| (r.backbone.as_str(), r.provider_id.as_str(), r.result))
            .collect();
        assert_eq!(readers, [(backbone, "p1", VerifyResult::Ok)]);
    }

    let mut rig = post_only_and_read_only().await;
    let s = rig.seed(1, &marked_plaintext(PLAIN_LEN)).await;

    let plan = rig.post(&s).await;
    assert!(rig.bridge.nntp.connects_to("p0") >= 1);
    assert_eq!(rig.bridge.nntp.connects_to("p1"), 0);
    assert_eq!(rig.servers[0].posted_count().await, plan.len());
    assert_eq!(rig.servers[1].posted_count().await, 0);
    let posted = rig.bridge.nntp.connects_to("p0");

    rig.propagate(&s, 0, 1).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_eq!(rig.bridge.nntp.connects_to("p0"), posted);
    assert_reader(&rig, &s, "bb1");
    assert_eq!(
        rig.bridge.catalog.outbox(&s.extent).stage,
        OutboxStage::Release
    );

    rig.bridge
        .safety
        .delete(&s.extent.safety_key())
        .await
        .unwrap();
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(
        rig.bridge.fetch_cold(&extent).await.unwrap(),
        ColdFetch::Filled(s.cipher.clone())
    );
    assert_eq!(rig.bridge.nntp.connects_to("p0"), posted);
    assert!(rig.bridge.nntp.connects_to("p1") >= 2);
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.bridge.cfg.providers[1].backbone = "bb0".into();
    rig.bridge.cfg.providers[1].priority = 1;
    let shared = rig.seed(2, b"shared backbone").await;
    rig.post(&shared).await;
    let posted = rig.bridge.nntp.connects_to("p0");
    rig.propagate(&shared, 0, 1).await;
    assert_eq!(rig.run(&shared, OutboxStage::Verify).await, JobOutcome::Ack);
    assert_reader(&rig, &shared, "bb0");
    assert_eq!(rig.bridge.nntp.connects_to("p0"), posted);
}

#[tokio::test]
async fn a_cold_read_never_falls_back_to_a_post_only_provider() {
    let rig = post_only_and_read_only().await;
    let s = rig.seed(2, &marked_plaintext(PLAIN_LEN)).await;
    rig.post(&s).await;
    let posted = rig.bridge.nntp.connects_to("p0");
    rig.bridge
        .safety
        .delete(&s.extent.safety_key())
        .await
        .unwrap();

    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(
        rig.bridge.fetch_cold(&extent).await.unwrap(),
        ColdFetch::Unavailable
    );
    assert_eq!(rig.bridge.nntp.connects_to("p0"), posted);
}
