//! `SAFETY_READ_ONLY`: the store refuses every change, and the restore
//! route neither writes a record nor opens the catalogue.

mod intent_support;
mod service_support;

use std::rc::Rc;

use base64::Engine as _;
use futures_util::StreamExt as _;
use intent_support::*;
use serde_json::{json, Value};
use service_support::*;
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::ports::StreamMeta;
use velmora_bridge::read_only::{Guarded, ERR_READ_ONLY};
use velmora_bridge::testkit::MemBlobStore;
use velmora_bridge::*;

#[tokio::test(flavor = "current_thread")]
async fn a_read_only_store_refuses_every_change_and_serves_every_read() {
    let bucket = BucketId::new("b_0123456789abcdef");
    let extent = ExtentId::new("e_00112233445566778899aabbccddeeff");
    let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let (old, new) = (digest(b"old"), digest(b"new"));
    let meta = |cipher_sha256| BlobMeta {
        bucket: &bucket,
        extent: &extent,
        cipher_sha256,
    };
    let stream = StreamMeta {
        bucket: &bucket,
        extent: &extent,
    };
    for read_only in [true, false] {
        let mem = MemBlobStore::new();
        mem.put("x/a", b"old".to_vec(), &meta(&old)).await.unwrap();
        let store = Guarded::new(mem.same_bucket(), read_only);
        let tag = store.tag("x/a").await.unwrap().unwrap();
        let body = futures_util::stream::iter([Ok(b"new".to_vec())]).boxed_local();
        let answers = [
            store.put("x/b", b"new".to_vec(), &meta(&new)).await,
            store
                .put_new("x/c", b"new".to_vec(), &meta(&new))
                .await
                .map(drop),
            store
                .put_over("x/a", b"new".to_vec(), &meta(&new), &tag)
                .await
                .map(drop),
            store.put_stream("x/d", 3, body, &stream).await.map(drop),
            store.delete("x/b").await,
        ];
        for (n, answer) in answers.iter().enumerate() {
            assert_eq!(answer.is_err(), read_only, "change {n}: {answer:?}");
            if let Err(error) = answer {
                assert_eq!(error.to_string(), ERR_READ_ONLY.to_string());
            }
        }
        let (keys, held): (&[&str], _) = if read_only {
            (&["x/a"], b"old")
        } else {
            (&["x/a", "x/c", "x/d"], b"new")
        };
        assert_eq!(mem.keys(), keys);
        assert_eq!(store.list("x/", "", 9).await.unwrap(), keys);
        assert_eq!(store.get("x/a", None).await.unwrap().unwrap(), held);
        assert_eq!(store.head("x/a").await.unwrap(), Some(3));
        assert!(store.head_identity("x/a").await.unwrap().is_some());
        let entries = store.list_entries("x/", "", 9).await.unwrap();
        assert_eq!(entries.len(), keys.len());
    }
}

async fn replay(rig: &Rig, read_only: bool) -> (u16, u64, Value) {
    let ask = |mut body: Value| {
        if read_only {
            body["read_only"] = true.into();
        }
        body
    };
    let (mut body, mut undecided) = (ask(json!({ "since_ms": 0 })), 0);
    loop {
        let sent = body.to_string().into_bytes();
        let answer = admin(rig, Method::Post, "/restore", &sent).await;
        let report: Value = serde_json::from_slice(&answer.body).unwrap();
        undecided += report["undecided_deletes"].as_u64().unwrap_or(0);
        if answer.status != 200 || report["next"].is_null() {
            return (answer.status, undecided, report);
        }
        assert_eq!(report["read_only"].as_bool(), read_only.then_some(true));
        body = ask(json!({ "cursor": report["next"] }));
    }
}

fn restore_state(rig: &Rig) -> Vec<String> {
    column(rig, "SELECT state FROM restore_state")
}

/// The drill's catalogue can only be opened by a replay that settles the
/// delete it left, and that one then holds against the request.
#[tokio::test(flavor = "current_thread")]
async fn a_read_only_replay_leaves_the_catalogue_closed_until_a_restore_ends() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
    let head = rig.head(&signer, BUCKET, "a").await;
    let id = head.header("x-kofra-generation").unwrap().to_owned();
    let document =
        format!("<Delete><Object><Key>a</Key><Generation>{id}</Generation></Object></Delete>");
    let md5 = md5::compute(document.as_bytes()).0;
    let md5 = base64::engine::general_purpose::STANDARD.encode(md5);
    let delete = || {
        let headers = [("content-md5", md5.as_str())];
        let (target, query) = (format!("/{BUCKET}"), [("delete", "")]);
        let body = document.clone().into_bytes();
        signer.sign(rig.now(), Method::Post, &target, &query, &headers, body)
    };
    let mut paused = None;
    for n in 0..40 {
        let Ran::Stalled(request) = run_until(&rig, start(&rig, delete()), n, Trip::Stall).await
        else {
            break;
        };
        if keys_under(&rig, "m/del/").len() == 1 {
            paused = Some(request);
            break;
        }
        rig.trip().disarm();
        drop(request);
    }
    let paused = paused.expect("the delete holds its record before it ends");

    let mut cfg = config(Vec::new());
    cfg.maintenance = Maintenance::Restore;
    let mut drill = rig_with_selected(NoNntp, cfg);
    let bucket = rig.bridge.safety.inner.same_bucket();
    let set = |drill: &mut Rig, read_only: bool, maintenance: Maintenance| {
        let bridge = Rc::get_mut(&mut drill.bridge).expect("no request in flight");
        bridge.cfg.safety_read_only = read_only;
        bridge.cfg.maintenance = maintenance;
        bridge.safety.inner = bucket.same_bucket();
    };
    let blobs = || -> Vec<_> {
        let keys = bucket.keys().into_iter();
        keys.map(|key| bucket.stored(&key)).collect()
    };
    let before = blobs();

    set(&mut drill, true, Maintenance::Restore);
    let (status, _, report) = replay(&drill, false).await;
    assert_eq!(status, 409, "{report}");
    assert!(restore_state(&drill).is_empty(), "a refused replay began");
    let (status, undecided, report) = replay(&drill, true).await;
    assert_eq!((status, undecided), (200, 1), "{report}");
    assert_eq!(report["read_only"], true);
    assert_eq!(restore_state(&drill), ["replaying"]);
    assert!(drill.bridge.safety.puts.borrow().is_empty());
    assert!(blobs() == before, "a drill changed the bucket");

    set(&mut drill, false, Maintenance::Off);
    drill.key(AKID, secret(), KeyStatus::Active).await;
    let catalog = &drill.bridge.catalog;
    let to = catalog.bucket_by_name(BUCKET).await.unwrap().unwrap();
    drill.grant(AKID, &to, Perm::Rw).await;
    let put = drill.put(&signer, BUCKET, "b", b"two").await;
    assert_eq!(put.status, 503, "{}", put.text());

    set(&mut drill, false, Maintenance::Restore);
    let (status, _, report) = replay(&drill, true).await;
    assert_eq!(status, 409, "{report}");
    let (status, undecided, report) = replay(&drill, false).await;
    assert_eq!((status, undecided), (200, 0), "{report}");
    assert_eq!(restore_state(&drill), ["complete"]);
    assert!(blobs() != before, "the restore settled nothing");
    drop(paused);
}
