mod intent_support;
mod service_support;

use std::rc::Rc;

use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::config::Maintenance;
use velmora_bridge::recovery::{delete_blob, TENANT_KEY_PREFIX};
use velmora_bridge::stamp::{stamp_key, StampRow, ERR_ROLLED_BACK, STAMP_PREFIX};
use velmora_bridge::*;

const BUCKET: &str = "vault";

const TABLES: [&str; 16] = [
    "buckets",
    "access_keys",
    "grants",
    "generations",
    "extents",
    "objects",
    "gc",
    "uploads",
    "upload_parts",
    "articles",
    "verifications",
    "key_floors",
    "outbox",
    "generation_extents",
    "restore_state",
    "rollback_stamp",
];

fn sql(rig: &Rig, script: &str) {
    rig.bridge.catalog.sql.inner.fixture_script(script).unwrap();
}

fn snapshot(rig: &Rig) {
    if rig.bridge.catalog.sql.dialect() == Dialect::Postgres {
        intent_support::snapshot(rig);
        return;
    }
    for t in TABLES {
        sql(
            rig,
            &format!("DROP TABLE IF EXISTS snap_{t}; CREATE TABLE snap_{t} AS SELECT * FROM {t};"),
        );
    }
}

fn rollback(rig: &Rig) {
    if rig.bridge.catalog.sql.dialect() == Dialect::Postgres {
        intent_support::rollback(rig);
        return;
    }
    sql(rig, "PRAGMA foreign_keys = OFF;");
    for t in TABLES {
        sql(
            rig,
            &format!("DELETE FROM {t}; INSERT INTO {t} SELECT * FROM snap_{t};"),
        );
    }
    sql(rig, "PRAGMA foreign_keys = ON;");
}

fn stamps(rig: &Rig) -> Vec<String> {
    let mut keys: Vec<String> = rig
        .bridge
        .safety
        .keys()
        .into_iter()
        .filter(|k| k.starts_with(STAMP_PREFIX))
        .collect();
    keys.sort();
    keys
}

async fn row(rig: &Rig) -> StampRow {
    rig.bridge.catalog.stamp("main").await.unwrap()
}

fn refused(raised: Result<()>) -> bool {
    matches!(raised, Err(BridgeError::Invalid(why)) if ERR_ROLLED_BACK.to_string().contains(why))
}

fn behind(counter: u64) -> StampRow {
    StampRow {
        counter: Some(counter),
        rolled_back: true,
    }
}

async fn put_stamp(rig: &Rig, counter: u64) {
    let bucket = BucketId::new("-");
    let body = rig.now().0.to_string().into_bytes();
    let meta = BlobMeta {
        bucket: &bucket,
        extent: &ExtentId::new("rollback-stamp"),
        cipher_sha256: &sha256(&body),
    };
    let key = stamp_key("main", counter);
    rig.bridge.safety.put(&key, body, &meta).await.unwrap();
}

fn level(counter: u64) -> StampRow {
    StampRow {
        counter: Some(counter),
        rolled_back: false,
    }
}

async fn get(rig: &Rig, signer: &Signer, key: &str) -> Resp {
    rig.call(signer, Method::Get, &path(BUCKET, key), &[], &[], b"")
        .await
}

async fn delete(rig: &Rig, signer: &Signer, key: &str) -> Resp {
    rig.call(signer, Method::Delete, &path(BUCKET, key), &[], &[], b"")
        .await
}

async fn admin(rig: &Rig, method: Method, path: &str, body: &[u8]) -> Resp {
    let mut req = Req {
        method,
        target: format!("/_admin{path}"),
        headers: Vec::new(),
        body: body.to_vec(),
    };
    req.set_header("host", HOST);
    req.set_header("content-length", &req.body.len().to_string());
    req.set_header(
        "authorization",
        &format!("Bearer {}", rig.bridge.cfg.admin_token.expose()),
    );
    rig.send(req).await
}

#[expect(clippy::disallowed_types)]
async fn status(rig: &Rig) -> Value {
    let r = admin(rig, Method::Get, "/status", b"").await;
    r.expect(200);
    serde_json::from_slice(&r.body).unwrap()
}

fn maintenance(rig: &mut Rig, mode: Maintenance) {
    Rc::get_mut(&mut rig.bridge).unwrap().cfg.maintenance = mode;
}

#[expect(clippy::disallowed_types)]
async fn restore(rig: &Rig) -> Value {
    restore_with(rig, || ()).await
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
async fn restore_with(rig: &Rig, before_step: impl Fn()) -> Value {
    let mut body = json!({ "since_ms": 0 });
    loop {
        if body.get("cursor").is_some() {
            before_step();
        }
        let r = admin(rig, Method::Post, "/restore", body.to_string().as_bytes()).await;
        r.expect(200);
        let report: Value = serde_json::from_slice(&r.body).unwrap();
        if report["next"].is_null() {
            return body;
        }
        body = json!({ "cursor": report["next"] });
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_fresh_catalogue_is_not_locked_out() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());
    assert_eq!(row(&rig).await.counter, None);
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);

    let report = rig.bridge.dispatch().await.unwrap();
    assert!(!report.rolled_back && !report.stamp_failed && report.permits_seeded);
    assert_eq!(row(&rig).await, level(1));
    assert_eq!(stamps(&rig), [stamp_key("main", 1)]);
    assert_eq!(stamp_key("main", 1), "rs/main/00000000000000000001");

    rig.bridge.raise_stamp().await.unwrap();
    rig.bridge.dispatch().await.unwrap();
    assert_eq!(row(&rig).await, level(3));
    assert_eq!(
        stamps(&rig),
        [1, 2, 3].map(|n| stamp_key("main", n)).to_vec()
    );
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());
    rig.put(&signer, BUCKET, "b", b"b").await.expect(200);
    assert_eq!(status(&rig).await["catalogue_rolled_back"], false);
}

#[tokio::test(flavor = "current_thread")]
async fn the_bucket_is_never_ahead_of_the_catalogue() {
    let rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();

    *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some(STAMP_PREFIX.to_string());
    assert!(rig.bridge.raise_stamp().await.is_err());
    assert_eq!(row(&rig).await, level(2));
    assert_eq!(stamps(&rig), [stamp_key("main", 1)]);
    let report = rig.bridge.dispatch().await.unwrap();
    assert!(report.stamp_failed && !report.rolled_back && report.permits_seeded);
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());

    *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    rig.bridge.raise_stamp().await.unwrap();
    assert_eq!(row(&rig).await, level(4));
    assert_eq!(stamps(&rig), [stamp_key("main", 1), stamp_key("main", 4)]);
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());

    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("UPDATE rollback_stamp", 0));
    assert!(rig.bridge.raise_stamp().await.is_err());
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    assert_eq!(row(&rig).await, level(4));
    assert_eq!(stamps(&rig).len(), 2);

    assert!(!rig
        .bridge
        .catalog
        .stamp_advance(Some(3), "main")
        .await
        .unwrap());
    assert!(!rig
        .bridge
        .catalog
        .stamp_advance(None, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(4));

    let other = BucketId::new("-");
    let meta = BlobMeta {
        bucket: &other,
        extent: &ExtentId::new("rollback-stamp"),
        cipher_sha256: &sha256(b""),
    };
    let key = stamp_key("other", 99);
    rig.bridge
        .safety
        .put(&key, Vec::new(), &meta)
        .await
        .unwrap();
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_rollback_closes_writes_and_stops_jobs_until_a_replay_ends() {
    let mut rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    rig.bridge.dispatch().await.unwrap();
    rig.bridge.clock.advance_ms(1000);
    snapshot(&rig);

    rig.put(&signer, BUCKET, "b", b"b").await.expect(200);
    rig.bridge.raise_stamp().await.unwrap();
    assert_eq!(row(&rig).await, level(2));

    rollback(&rig);
    rig.bridge.jobs.inner.take();
    assert_eq!(row(&rig).await, level(1));
    get(&rig, &signer, "b").await.expect(404);

    let report = rig.bridge.dispatch().await.unwrap();
    assert!(report.rolled_back && !report.permits_seeded);
    assert_eq!(report.enqueued, 0);
    assert!(rig.bridge.jobs.inner.sent().is_empty());
    assert_eq!(
        row(&rig).await,
        StampRow {
            counter: Some(1),
            rolled_back: true
        }
    );
    assert_eq!(stamps(&rig).len(), 2);

    assert!(rig.bridge.catalogue_rolled_back().await.unwrap());
    rig.put(&signer, BUCKET, "c", b"c")
        .await
        .expect_writes_refused();
    let delete_c_if_present = async |rig: &Rig| {
        rig.call(
            &signer,
            Method::Delete,
            &path(BUCKET, "c"),
            &[],
            &[("if-match", "*")],
            b"",
        )
        .await
    };
    delete_c_if_present(&rig).await.expect_writes_refused();
    delete(&rig, &signer, "a").await.expect_writes_refused();
    get(&rig, &signer, "a").await.expect(200);
    assert_eq!(
        rig.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert!(refused(rig.bridge.raise_stamp().await));
    assert_eq!(stamps(&rig).len(), 2);
    let s = status(&rig).await;
    assert_eq!(s["catalogue_rolled_back"], true);
    assert_eq!(s["replay_unfinished"], true);
    assert!(rig.bridge.dispatch().await.unwrap().rolled_back);
    assert_eq!(row(&rig).await.counter, Some(1));

    maintenance(&mut rig, Maintenance::Restore);
    restore(&rig).await;
    maintenance(&mut rig, Maintenance::Off);
    assert_eq!(row(&rig).await, level(2));
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());
    assert_eq!(get(&rig, &signer, "b").await.expect(200).body, b"b");
    delete_c_if_present(&rig)
        .await
        .expect_error(404, "NoSuchKey");
    rig.put(&signer, BUCKET, "c", b"c").await.expect(200);
    let report = rig.bridge.dispatch().await.unwrap();
    assert!(!report.rolled_back && report.permits_seeded);
    assert_eq!(row(&rig).await, level(3));
    assert_eq!(status(&rig).await["catalogue_rolled_back"], false);
}

async fn interleave<A, B>(rig: &Rig, checked: A, between: B) -> A::Output
where
    A: std::future::Future,
    B: std::future::Future,
{
    let safety = &rig.bridge.safety;
    safety.hold_list.set(true);
    let between = async {
        safety.list_is_held().await;
        between.await;
        safety.release_list();
    };
    tokio::join!(checked, between).0
}

#[tokio::test(flavor = "current_thread")]
async fn a_raise_beside_another_raise_is_not_a_rollback() {
    let rig = rig_selected();
    let bridge = &rig.bridge;
    bridge.raise_stamp().await.unwrap();

    let other = async { bridge.raise_stamp().await.unwrap() };
    interleave(&rig, bridge.raise_stamp(), other).await.unwrap();
    assert_eq!(row(&rig).await, level(3));
    assert_eq!(stamps(&rig).len(), 3);

    let other = async { bridge.raise_stamp().await.unwrap() };
    assert!(!interleave(&rig, bridge.catalogue_rolled_back(), other)
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(4));

    let other = async { bridge.raise_stamp().await.unwrap() };
    let report = interleave(&rig, bridge.dispatch(), other).await.unwrap();
    assert!(!report.rolled_back && !report.stamp_failed && report.permits_seeded);
    assert_eq!(row(&rig).await, level(6));
    assert_eq!(stamps(&rig).len(), 6);
}

#[tokio::test(flavor = "current_thread")]
async fn the_first_raise_beside_a_check_is_not_a_rollback() {
    let rig = rig_selected();
    let bridge = &rig.bridge;
    let other = async { bridge.raise_stamp().await.unwrap() };
    assert!(!interleave(&rig, bridge.catalogue_rolled_back(), other)
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(1));

    let rig = self::rig_selected();
    let bridge = &rig.bridge;
    let other = async { bridge.raise_stamp().await.unwrap() };
    interleave(&rig, bridge.raise_stamp(), other).await.unwrap();
    assert_eq!(row(&rig).await, level(2));
}

#[tokio::test(flavor = "current_thread")]
async fn a_rollback_beside_a_check_is_found() {
    let rig = rig_selected();
    let bridge = &rig.bridge;
    bridge.raise_stamp().await.unwrap();
    snapshot(&rig);
    let lost = async {
        bridge.raise_stamp().await.unwrap();
        rollback(&rig);
    };
    assert!(interleave(&rig, bridge.catalogue_rolled_back(), lost)
        .await
        .unwrap());
    assert!(row(&rig).await.rolled_back);
}

#[tokio::test(flavor = "current_thread")]
async fn a_rollback_beside_a_slow_check_is_found() {
    let rig = rig_selected();
    let bridge = &rig.bridge;
    bridge.raise_stamp().await.unwrap();
    snapshot(&rig);
    let lost = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        bridge.raise_stamp().await.unwrap();
        rollback(&rig);
    };
    assert!(interleave(&rig, bridge.catalogue_rolled_back(), lost)
        .await
        .unwrap());
    assert!(row(&rig).await.rolled_back);
}

#[tokio::test(flavor = "current_thread")]
async fn a_raise_on_a_rolled_back_catalogue_does_not_hide_it() {
    let rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();
    snapshot(&rig);
    rig.bridge.raise_stamp().await.unwrap();
    rollback(&rig);

    assert!(refused(rig.bridge.raise_stamp().await));
    assert_eq!(
        row(&rig).await,
        StampRow {
            counter: Some(1),
            rolled_back: true
        }
    );
    assert_eq!(stamps(&rig), [stamp_key("main", 1), stamp_key("main", 2)]);
    assert!(rig.bridge.dispatch().await.unwrap().rolled_back);
    assert!(rig.bridge.catalogue_rolled_back().await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_catalogue_without_its_counter_is_behind_any_stamp() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.bridge.raise_stamp().await.unwrap();
    sql(&rig, "DELETE FROM rollback_stamp;");

    assert!(rig.bridge.catalogue_rolled_back().await.unwrap());
    assert_eq!(
        row(&rig).await,
        StampRow {
            counter: Some(0),
            rolled_back: true
        }
    );
    rig.put(&signer, BUCKET, "a", b"a").await.expect(503);
    assert!(refused(rig.bridge.raise_stamp().await));
    assert_eq!(stamps(&rig).len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_check_that_cannot_be_made_ends_the_tick() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    rig.bridge.jobs.inner.take();

    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM rollback_stamp", 0));
    assert!(rig.bridge.dispatch().await.is_err());
    assert!(rig.bridge.catalogue_rolled_back().await.is_err());
    assert!(rig.bridge.jobs.inner.sent().is_empty());
    assert!(stamps(&rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_did_not_end_leaves_the_catalogue_closed() {
    let mut rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    rig.bridge.raise_stamp().await.unwrap();
    snapshot(&rig);
    rig.bridge.raise_stamp().await.unwrap();
    rollback(&rig);
    assert!(rig.bridge.catalogue_rolled_back().await.unwrap());

    let catalog = &rig.bridge.catalog;
    let old = catalog
        .restore_begin(UnixMs(0), rig.now())
        .await
        .unwrap()
        .unwrap();
    let run = catalog
        .restore_begin(UnixMs(0), rig.now())
        .await
        .unwrap()
        .unwrap();
    assert!(!catalog
        .restore_finish(old, rig.now(), 2, row(&rig).await.counter, "main")
        .await
        .unwrap());
    assert!(row(&rig).await.rolled_back);
    assert_eq!(row(&rig).await.counter, Some(1));
    rig.put(&signer, BUCKET, "b", b"b").await.expect(503);

    assert!(catalog
        .restore_finish(run, rig.now(), 2, row(&rig).await.counter, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(2));
    assert!(catalog
        .restore_finish(run, rig.now(), 1, row(&rig).await.counter, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(2));
    rig.put(&signer, BUCKET, "b", b"b").await.expect(200);

    rig.bridge.raise_stamp().await.unwrap();
    rig.bridge.raise_stamp().await.unwrap();
    sql(&rig, "DELETE FROM rollback_stamp;");
    maintenance(&mut rig, Maintenance::Restore);
    restore(&rig).await;
    assert_eq!(row(&rig).await, level(4));
}

#[expect(clippy::disallowed_methods)]
#[tokio::test(flavor = "current_thread")]
async fn the_last_call_of_an_ended_replay_does_not_clear_a_later_rollback() {
    let mut rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    maintenance(&mut rig, Maintenance::Restore);
    let last = restore(&rig).await;
    assert!(last.get("cursor").is_some(), "{last}");
    admin(&rig, Method::Post, "/restore", last.to_string().as_bytes())
        .await
        .expect(200);
    maintenance(&mut rig, Maintenance::Off);
    rig.bridge.dispatch().await.unwrap();
    let before = row(&rig).await;

    snapshot(&rig);
    rig.put(&signer, BUCKET, "b", b"b").await.expect(200);
    rig.bridge.dispatch().await.unwrap();
    rollback(&rig);
    assert!(rig.bridge.dispatch().await.unwrap().rolled_back);

    maintenance(&mut rig, Maintenance::Restore);
    let refused = admin(&rig, Method::Post, "/restore", last.to_string().as_bytes()).await;
    refused.expect(409);
    assert!(refused.text().contains("rolled back"), "{}", refused.text());
    assert_eq!(
        row(&rig).await,
        StampRow {
            rolled_back: true,
            ..before
        }
    );
    assert_eq!(status(&rig).await["catalogue_rolled_back"], true);
    get(&rig, &signer, "b").await.expect(404);

    restore(&rig).await;
    assert!(!row(&rig).await.rolled_back);
    assert_eq!(get(&rig, &signer, "b").await.expect(200).body, b"b");
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn a_rollback_into_a_replay_is_not_cleared_by_that_replay() {
    let mut rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    rig.bridge.dispatch().await.unwrap();
    rig.bridge.clock.advance_ms(1000);

    maintenance(&mut rig, Maintenance::Restore);
    let last = restore_with(&rig, || snapshot(&rig)).await;
    assert!(last.get("cursor").is_some(), "{last}");
    maintenance(&mut rig, Maintenance::Off);

    rig.bridge.clock.advance_ms(1000);
    rig.put(&signer, BUCKET, "b", b"b").await.expect(200);
    rig.bridge.dispatch().await.unwrap();
    rig.bridge.dispatch().await.unwrap();
    assert_eq!(row(&rig).await, level(3));

    let last = last.to_string();
    for tick_first in [true, false] {
        rollback(&rig);
        rig.bridge.jobs.inner.take();
        assert_eq!(row(&rig).await, level(1));
        get(&rig, &signer, "b").await.expect(404);
        if tick_first {
            let report = rig.bridge.dispatch().await.unwrap();
            assert!(report.rolled_back && !report.permits_seeded);
            assert!(rig.bridge.jobs.inner.sent().is_empty());
            assert_eq!(row(&rig).await, behind(1));
        }
        maintenance(&mut rig, Maintenance::Restore);
        let refused = admin(&rig, Method::Post, "/restore", last.as_bytes()).await;
        refused.expect(409);
        assert!(refused.text().contains("rolled back"), "{}", refused.text());
        assert_eq!(row(&rig).await, behind(1), "tick first: {tick_first}");
        maintenance(&mut rig, Maintenance::Off);
        rig.put(&signer, BUCKET, "c", b"c").await.expect(503);
        get(&rig, &signer, "b").await.expect(404);
    }
    maintenance(&mut rig, Maintenance::Restore);

    let later = json!({ "since_ms": 5000, "margin_ms": 0 }).to_string();
    let refused = admin(&rig, Method::Post, "/restore", later.as_bytes()).await;
    refused.expect(409);
    let said: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(said["unfinished_since_ms"], 0, "{said}");
    admin(&rig, Method::Post, "/restore", last.as_bytes())
        .await
        .expect(409);

    restore(&rig).await;
    maintenance(&mut rig, Maintenance::Off);
    assert_eq!(row(&rig).await, level(3));
    assert_eq!(get(&rig, &signer, "b").await.expect(200).body, b"b");
    rig.put(&signer, BUCKET, "c", b"c").await.expect(200);
    assert!(!rig.bridge.dispatch().await.unwrap().rolled_back);
    maintenance(&mut rig, Maintenance::Restore);
    admin(&rig, Method::Post, "/restore", later.as_bytes())
        .await
        .expect(200);
}

#[expect(clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn a_replay_starts_at_its_restore_point_after_the_runbook_statement() {
    let mut rig = rig_selected();
    maintenance(&mut rig, Maintenance::Restore);
    let rig = &rig;
    let begin = |since_ms: i64| async move {
        let body = json!({ "since_ms": since_ms, "margin_ms": 0 }).to_string();
        admin(rig, Method::Post, "/restore", body.as_bytes()).await
    };

    arm_restore_fixture(rig);
    arm_restore_fixture(rig);
    begin(5000).await.expect(200);
    restore(rig).await;
    arm_restore_fixture(rig);
    arm_restore_fixture(rig);
    begin(5000).await.expect(200);
    arm_restore_fixture(rig);
    let refused = begin(5001).await;
    refused.expect(409);
    let said: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(said["unfinished_since_ms"], 5000, "{said}");
    begin(5000).await.expect(200);
    begin(4000).await.expect(200);
    begin(4001).await.expect(409);
}

#[tokio::test(flavor = "current_thread")]
async fn the_end_of_a_replay_holds_the_catalogue_to_the_counter_it_read() {
    let rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();
    let catalog = &rig.bridge.catalog;
    let run = catalog
        .restore_begin(UnixMs(0), rig.now())
        .await
        .unwrap()
        .unwrap();
    snapshot(&rig);
    assert!(catalog
        .restore_finish(run, rig.now(), 2, Some(1), "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(2));
    assert!(!catalog.restore_pending().await.unwrap());

    let seen = row(&rig).await.counter;
    rollback(&rig);
    assert!(!catalog
        .restore_finish(run, rig.now(), 2, seen, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(1));
    assert!(catalog.restore_pending().await.unwrap());
    sql(&rig, "DELETE FROM rollback_stamp;");
    assert!(!catalog
        .restore_finish(run, rig.now(), 2, seen, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await.counter, None);
    assert!(catalog.restore_pending().await.unwrap());
    rollback(&rig);
    assert!(!catalog
        .restore_finish(run, rig.now(), 2, None, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(1));
    assert!(catalog.restore_pending().await.unwrap());
    sql(
        &rig,
        "UPDATE rollback_stamp SET counter = 2, rolled_back_at = 1;",
    );
    assert!(!catalog
        .restore_finish(run, rig.now(), 2, Some(1), "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, behind(2));
    assert!(catalog.restore_pending().await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn the_end_of_a_replay_never_moves_the_counter_down() {
    let mut rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();
    rig.bridge.raise_stamp().await.unwrap();
    *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some(STAMP_PREFIX.to_string());
    assert!(rig.bridge.raise_stamp().await.is_err());
    assert!(rig.bridge.raise_stamp().await.is_err());
    *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    assert_eq!(row(&rig).await, level(4));
    assert_eq!(stamps(&rig).len(), 2);

    maintenance(&mut rig, Maintenance::Restore);
    restore(&rig).await;
    assert_eq!(row(&rig).await, level(4));

    let catalog = &rig.bridge.catalog;
    let run = catalog
        .restore_begin(UnixMs(0), rig.now())
        .await
        .unwrap()
        .unwrap();
    assert!(catalog
        .restore_finish(run, rig.now(), 1, row(&rig).await.counter, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, level(4));

    sql(&rig, "UPDATE rollback_stamp SET rolled_back_at = 1;");
    assert!(catalog
        .restore_finish(run, rig.now(), 9, row(&rig).await.counter, "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, behind(4));
}

#[tokio::test(flavor = "current_thread")]
async fn the_newest_stamp_is_found_over_many_list_pages() {
    let mut rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();
    snapshot(&rig);
    for counter in 2..=1101 {
        put_stamp(&rig, counter).await;
    }
    rollback(&rig);
    assert!(rig.bridge.catalogue_rolled_back().await.unwrap());

    maintenance(&mut rig, Maintenance::Restore);
    restore(&rig).await;
    assert_eq!(row(&rig).await, level(1101));
    assert!(!rig.bridge.catalogue_rolled_back().await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_tick_whose_check_fails_sends_no_job() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    rig.bridge.raise_stamp().await.unwrap();
    rig.bridge.jobs.inner.take();
    sql(&rig, "UPDATE outbox SET next_at = 0, sent_at = NULL;");

    rig.bridge.safety.fail_list.set(true);
    assert!(rig.bridge.dispatch().await.is_err());
    rig.bridge.safety.fail_list.set(false);
    assert!(rig.bridge.jobs.inner.sent().is_empty());

    let only_the_row = Some(("SELECT counter, rolled_back_at", 0));
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = only_the_row;
    assert!(!rig.bridge.catalog.restore_pending().await.unwrap());
    assert!(rig.bridge.dispatch().await.is_err());
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    assert!(rig.bridge.jobs.inner.sent().is_empty());
    assert_eq!(row(&rig).await, level(1));

    let report = rig.bridge.dispatch().await.unwrap();
    assert!(report.enqueued > 0, "the tick had nothing to send");
    assert!(!rig.bridge.jobs.inner.sent().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_rollback_recorded_after_the_gate_refuses_the_commit() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.bridge.raise_stamp().await.unwrap();

    let bridge = rig.bridge.clone();
    let hook = move |_: &str| {
        bridge
            .catalog
            .sql
            .inner
            .fixture_script("UPDATE rollback_stamp SET rolled_back_at = 1")
            .unwrap();
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    rig.put(&signer, BUCKET, "a", b"a").await.expect(503);
    assert_eq!(row(&rig).await, behind(1), "the hook ran");

    sql(&rig, "UPDATE rollback_stamp SET rolled_back_at = NULL;");
    get(&rig, &signer, "a").await.expect(404);
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn a_recorded_rollback_stops_the_counter() {
    let rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();
    sql(&rig, "UPDATE rollback_stamp SET rolled_back_at = 1;");
    assert!(!rig
        .bridge
        .catalog
        .stamp_advance(Some(1), "main")
        .await
        .unwrap());
    assert_eq!(row(&rig).await, behind(1));
}

#[tokio::test(flavor = "current_thread")]
async fn a_tick_that_loses_its_raise_to_a_write_goes_on() {
    let rig = rig_selected();
    let bridge = &rig.bridge;
    bridge.raise_stamp().await.unwrap();

    bridge.safety.list_first.set(true);
    let other = async { bridge.raise_stamp().await.unwrap() };
    let report = interleave(&rig, bridge.dispatch(), other).await.unwrap();
    assert!(!report.rolled_back && !report.stamp_failed && report.permits_seeded);
    assert_eq!(row(&rig).await, level(2));
    assert_eq!(stamps(&rig).len(), 2);

    bridge.safety.list_first.set(true);
    let other = async { bridge.raise_stamp().await.unwrap() };
    interleave(&rig, bridge.raise_stamp(), other).await.unwrap();
    assert_eq!(row(&rig).await, level(4));
    assert_eq!(stamps(&rig).len(), 4);

    bridge.jobs.inner.take();
    snapshot(&rig);
    bridge.raise_stamp().await.unwrap();
    bridge.safety.list_first.set(true);
    let restored = async { rollback(&rig) };
    let report = interleave(&rig, bridge.dispatch(), restored).await.unwrap();
    assert!(report.rolled_back && !report.permits_seeded);
    assert!(bridge.jobs.inner.sent().is_empty());
    assert_eq!(row(&rig).await, behind(4));
    assert_eq!(stamps(&rig).len(), 5);

    sql(
        &rig,
        "UPDATE rollback_stamp SET counter = 5, rolled_back_at = NULL;",
    );
    bridge.safety.list_first.set(true);
    let found = async {
        let both = "UPDATE rollback_stamp SET counter = 6, rolled_back_at = 1;";
        sql(&rig, both)
    };
    let report = interleave(&rig, bridge.dispatch(), found).await.unwrap();
    assert!(report.rolled_back && !report.permits_seeded);
    assert!(bridge.jobs.inner.sent().is_empty());
    assert_eq!(row(&rig).await, behind(6));
}

#[tokio::test(flavor = "current_thread")]
async fn gc_and_eviction_check_the_stamp_before_they_delete() {
    let rig = rig_selected();
    let bridge = &rig.bridge;
    bridge.raise_stamp().await.unwrap();
    snapshot(&rig);
    bridge.raise_stamp().await.unwrap();
    let gc = Job::Gc { v: JOB_VERSION };

    rollback(&rig);
    assert_eq!(bridge.run_job(&gc).await, JobOutcome::Ack);
    assert_eq!(row(&rig).await, behind(1));
    rollback(&rig);
    assert_eq!(bridge.evict_batch(0).await.unwrap(), 0);
    assert_eq!(row(&rig).await, behind(1));

    rollback(&rig);
    bridge.safety.fail_list.set(true);
    assert_ne!(bridge.run_job(&gc).await, JobOutcome::Ack);
    assert!(bridge.evict_batch(0).await.is_err());
    assert_eq!(row(&rig).await, level(1));
}

#[expect(clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn a_stamp_of_another_catalogue_id_is_not_used() {
    let mut rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a").await.expect(200);
    rig.bridge.raise_stamp().await.unwrap();
    rig.bridge.jobs.inner.take();
    sql(&rig, "UPDATE outbox SET next_at = 0, sent_at = NULL;");

    let set_id = |rig: &mut Rig, id: &str| {
        Rc::get_mut(&mut rig.bridge).unwrap().cfg.catalogue_id = id.to_string();
    };
    set_id(&mut rig, "other");
    let wrong_id = |e: BridgeError| velmora_bridge::stamp::is_catalogue_id_error(&e);
    assert!(wrong_id(rig.bridge.raise_stamp().await.unwrap_err()));
    assert!(wrong_id(
        rig.bridge.catalogue_rolled_back().await.unwrap_err()
    ));
    assert!(wrong_id(rig.bridge.dispatch().await.unwrap_err()));
    assert!(rig.bridge.jobs.inner.sent().is_empty());
    assert_ne!(
        rig.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert!(rig.bridge.evict_batch(0).await.is_err());
    assert_eq!(stamps(&rig), [stamp_key("main", 1)]);
    let s = status(&rig).await;
    assert_eq!(s["catalogue_id_mismatch"], true);
    assert!(s["catalogue_rolled_back"].is_null(), "{s}");
    maintenance(&mut rig, Maintenance::Restore);
    let mut body = json!({ "since_ms": 0 }).to_string();
    loop {
        let r = admin(&rig, Method::Post, "/restore", body.as_bytes()).await;
        if r.status != 200 {
            r.expect(500);
            break;
        }
        let report: Value = serde_json::from_slice(&r.body).unwrap();
        assert!(
            !report["next"].is_null(),
            "the replay ended under another id"
        );
        body = json!({ "cursor": report["next"] }).to_string();
    }
    sql(&rig, "DELETE FROM restore_state;");
    maintenance(&mut rig, Maintenance::Off);

    set_id(&mut rig, "main");
    rig.bridge.raise_stamp().await.unwrap();
    assert_eq!(row(&rig).await, level(2));
    let s = status(&rig).await;
    assert_eq!(s["catalogue_id_mismatch"], false);
    assert_eq!(s["catalogue_rolled_back"], false);
}

#[tokio::test(flavor = "current_thread")]
async fn no_delete_removes_a_stamp_or_a_tenant_key() {
    let rig = rig_selected();
    rig.bridge.raise_stamp().await.unwrap();
    let stamp = stamp_key("main", 1);
    let tenant_key = format!("{TENANT_KEY_PREFIX}t_0000000000000000/1");
    let bucket = BucketId::new("-");
    let meta = BlobMeta {
        bucket: &bucket,
        extent: &ExtentId::new("tenant-key"),
        cipher_sha256: &sha256(b"k"),
    };
    rig.bridge
        .safety
        .put(&tenant_key, b"k".to_vec(), &meta)
        .await
        .unwrap();

    for key in [&stamp, &tenant_key] {
        assert!(rig.bridge.safety.delete(key).await.is_err(), "{key}");
        assert!(delete_blob(&rig.bridge.safety, key).await.is_err(), "{key}");
        assert!(rig.bridge.safety.contains(key), "{key}");
    }
}
