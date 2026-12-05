//! The opt-in `Server-Timing` of a PutObject, through the real S3 router
//! and SQL catalogue (the SQLite twin, or PostgreSQL with
//! `VELMORA_TEST_PG_URL`).

mod service_support;

use service_support::*;
use velmora_bridge::*;

const BUCKET: &str = "timing";

fn hops(resp: &Resp) -> Vec<String> {
    resp.header("server-timing")
        .expect("server-timing")
        .split(", ")
        .map(|hop| {
            let (name, dur) = hop.split_once(";dur=").expect("name;dur=n");
            dur.parse::<u64>().expect("whole milliseconds");
            name.to_owned()
        })
        .collect()
}

#[tokio::test]
async fn a_put_that_asks_gets_its_hops() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    let resp = rig
        .call(
            &signer,
            Method::Put,
            &path(BUCKET, "doc"),
            &[],
            &[("x-kofra-timing", "1")],
            b"hello",
        )
        .await;
    resp.expect(200);
    assert_eq!(
        hops(&resp),
        ["auth", "gate", "blob", "floor", "record", "commit", "jobs", "total"]
    );
}

#[tokio::test]
async fn a_put_that_does_not_ask_gets_nothing() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    let resp = rig.put(&signer, BUCKET, "doc", b"hello").await;
    resp.expect(200);
    assert!(resp.header("server-timing").is_none());
}

#[tokio::test]
async fn only_a_put_answers_with_hops() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "doc", b"hello").await.expect(200);
    let resp = rig
        .call(
            &signer,
            Method::Get,
            &path(BUCKET, "doc"),
            &[],
            &[("x-kofra-timing", "1")],
            b"",
        )
        .await;
    resp.expect(200);
    assert!(resp.header("server-timing").is_none());
}

#[tokio::test]
async fn a_refused_put_names_no_hops() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    let resp = rig
        .call(
            &signer,
            Method::Put,
            &path("no-such-bucket", "doc"),
            &[],
            &[("x-kofra-timing", "1")],
            b"hello",
        )
        .await;
    assert!(resp.status >= 400);
    assert!(resp.header("server-timing").is_none());
}
