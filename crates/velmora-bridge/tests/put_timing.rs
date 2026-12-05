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
        ["auth", "gate", "budget", "blob", "hold", "floor", "record", "commit", "jobs", "total"]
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

#[tokio::test]
async fn only_the_value_one_asks() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    for value in ["0", "", "yes"] {
        let resp = rig
            .call(
                &signer,
                Method::Put,
                &path(BUCKET, "doc"),
                &[],
                &[("x-kofra-timing", value)],
                b"hello",
            )
            .await;
        resp.expect(200);
        assert!(resp.header("server-timing").is_none(), "{value:?}");
    }
}

#[tokio::test]
async fn the_header_need_not_be_signed() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    let mut req = signer.sign(
        rig.now(),
        Method::Put,
        &path(BUCKET, "doc"),
        &[],
        &[],
        b"hello".to_vec(),
    );
    req.set_header("x-kofra-timing", "1");
    let resp = rig.send(req).await;
    resp.expect(200);
    assert_eq!(hops(&resp).last().map(String::as_str), Some("total"));
}

#[tokio::test]
async fn a_put_that_fails_after_its_hops_names_none() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "doc", b"one").await.expect(200);
    // The key exists, so `If-None-Match: *` is refused before the body.
    let resp = rig
        .call(
            &signer,
            Method::Put,
            &path(BUCKET, "doc"),
            &[],
            &[("x-kofra-timing", "1"), ("if-none-match", "*")],
            b"two",
        )
        .await;
    resp.expect(412);
    assert!(resp.header("server-timing").is_none());
}

#[tokio::test]
async fn a_copy_names_no_hops() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "doc", b"one").await.expect(200);
    let source = format!("/{BUCKET}/doc");
    let resp = rig
        .call(
            &signer,
            Method::Put,
            &path(BUCKET, "copy"),
            &[],
            &[("x-kofra-timing", "1"), ("x-amz-copy-source", &source)],
            b"",
        )
        .await;
    resp.expect(200);
    assert!(resp.header("server-timing").is_none());
}

/// A commit refused because the key carries a newer id is its own hop,
/// and the attempt that follows names its hops again.
#[tokio::test]
async fn a_refused_commit_is_not_billed_to_the_floor() {
    let rig = rig_selected();
    let (_bucket, signer) = rig.standard(BUCKET).await;
    let now = rig.now();
    // A write stamped an hour ahead leaves the key with a newer id.
    rig.bridge.clock.set(now.plus_secs(3600));
    rig.put(&signer, BUCKET, "doc", b"ahead").await.expect(200);
    rig.bridge.clock.set(now);
    let resp = rig
        .call(
            &signer,
            Method::Put,
            &path(BUCKET, "doc"),
            &[],
            &[("x-kofra-timing", "1")],
            b"behind",
        )
        .await;
    resp.expect(200);
    assert_eq!(
        hops(&resp),
        [
            "auth", "gate", "budget", "blob", "hold", "floor", "record", "refused", "retry",
            "hold", "floor", "record", "commit", "jobs", "total"
        ]
    );
}
