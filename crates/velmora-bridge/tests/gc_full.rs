mod service_support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use service_support::*;
use velmora_bridge::config::{GcMode, FULL_GC_GRACE_MS};
use velmora_bridge::recovery::Layout;
use velmora_bridge::*;

const RUN: Job = Job::Gc { v: JOB_VERSION };
const BUCKET: &str = "vault";
const REPORT: &str = "/_admin/gc-dry-run";

async fn setup(mode: GcMode, layout: Layout) -> (Rig, Bucket, Signer) {
    let mut cfg = config(Vec::new());
    cfg.gc_mode = mode;
    cfg.records = layout;
    cfg.admin_read_token = Some(Secret::new("read-only-fixture-token".into()));
    let rig = rig_with_selected(NoNntp, cfg);
    let bucket = rig.bucket(BUCKET, false).await;
    let signer = rig.key(AKID, secret(), KeyStatus::Active).await;
    rig.grant(AKID, &bucket, Perm::Rw).await;
    (rig, bucket, signer)
}

async fn admin(rig: &Rig, target: &str, token: &str) -> Resp {
    rig.send(Req {
        method: Method::Get,
        target: target.into(),
        headers: vec![("authorization".into(), format!("Bearer {token}"))],
        body: Vec::new(),
    })
    .await
}

async fn report(rig: &Rig, target: &str, status: u16) -> Value {
    let response = admin(rig, target, rig.bridge.cfg.admin_token.expose()).await;
    response.expect(status);
    assert_eq!(response.header("cache-control"), Some("no-store"));
    serde_json::from_slice(&response.body).unwrap()
}

async fn remove(rig: &Rig, signer: &Signer, key: &str) -> UnixMs {
    let at = rig.now();
    rig.call(signer, Method::Delete, &path(BUCKET, key), &[], &[], b"")
        .await
        .expect(204);
    at
}

async fn put(rig: &Rig, bucket: &Bucket, signer: &Signer, key: &str) -> ExtentRow {
    rig.put(signer, BUCKET, key, b"fixture data")
        .await
        .expect(200);
    rig.live(bucket, key).await.unwrap().1.remove(0)
}

#[tokio::test]
async fn dry_run_works_with_gc_off_and_never_mutates() {
    let (rig, bucket, signer) = setup(GcMode::Off, Layout::flat()).await;
    let extent = put(&rig, &bucket, &signer, "deleted").await;
    let retired = remove(&rig, &signer, "deleted").await;
    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS - 1);
    let too_soon = report(&rig, REPORT, 200).await;
    assert_eq!(too_soon["scanned"], 0);
    assert_eq!(too_soon["candidates"], serde_json::json!([]));
    rig.bridge.clock.advance_ms(1);

    rig.bridge.catalog.sql.frozen.set(true);
    rig.bridge.safety.frozen.set(true);
    rig.bridge.cache.frozen.set(true);
    let read = admin(&rig, REPORT, "read-only-fixture-token").await;
    read.expect(403);
    let result = report(&rig, REPORT, 200).await;
    let candidates = result["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0]["key"], extent.id.cache_key());
    assert_eq!(candidates[0]["present"], false);
    assert_eq!(candidates[1]["key"], extent.id.safety_key());
    assert_eq!(candidates[1]["present"], true);
    for candidate in candidates {
        let proof = &candidate["tombstones"][0];
        assert_eq!(proof["tombstone_at_ms"], retired.0);
        assert_eq!(proof["retired_at_ms"], retired.0);
        assert_eq!(candidate["queued_at_ms"], retired.0);
        assert_eq!(result["cutoff_ms"], retired.0);
    }
    assert!(result["next"].is_null());
    assert_eq!(rig.bridge.safety.frozen_write_attempts.get(), 0);
    assert_eq!(rig.bridge.cache.frozen_write_attempts.get(), 0);
    assert_eq!(rig.bridge.catalog.sql.frozen_write_attempts.get(), 0);
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(rig.bridge.safety.contains(&extent.id.safety_key()));
}

#[tokio::test]
async fn full_collects_only_proven_ciphertext_and_does_not_shred() {
    let layout = Layout::default_tenant();
    let (rig, bucket, signer) = setup(GcMode::Full, layout.clone()).await;
    let older = put(&rig, &bucket, &signer, "aged").await;
    let replaced = put(&rig, &bucket, &signer, "replaced").await;
    put(&rig, &bucket, &signer, "replaced").await;
    let retired = remove(&rig, &signer, "aged").await;
    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS);
    let recent = put(&rig, &bucket, &signer, "young").await;
    remove(&rig, &signer, "young").await;
    let candidate = report(&rig, REPORT, 200).await;
    assert_eq!(candidate["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(candidate["held"].as_array().unwrap().len(), 2);
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(!rig.bridge.safety.contains(&older.id.safety_key()));
    assert!(rig.bridge.safety.contains(&recent.id.safety_key()));
    assert!(rig.bridge.safety.contains(&replaced.id.safety_key()));
    let tombstone: &Value = &candidate["candidates"][1]["tombstones"][0];
    assert_eq!(tombstone["tombstone_at_ms"], retired.0);
    assert!(rig
        .bridge
        .safety
        .contains(&layout.tombstone_key(&GenerationId::new(
            tombstone["tombstone_id"].as_str().unwrap()
        ))));
    let db = &rig.bridge.catalog.sql;
    let wraps = db
        .inner
        .fixture_query_now(
            "SELECT id FROM extents WHERE id = ?1 AND wrapped_file_key IS NOT NULL",
            &[SqlValue::Text(older.id.as_str().into())],
        )
        .unwrap();
    assert_eq!(wraps.len(), 1);
    rig.bridge.clock.advance_ms(86_400_000);
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
}

#[tokio::test]
async fn an_unsettled_recovery_record_blocks_the_entire_page() {
    let (rig, bucket, signer) = setup(GcMode::Full, Layout::flat()).await;
    let extent = put(&rig, &bucket, &signer, "deleted").await;
    remove(&rig, &signer, "deleted").await;
    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS);
    let unresolved = GenerationId::mint(rig.now(), [1; 8]);
    rig.bridge
        .catalog
        .raise_floor(&bucket.id, "interrupted-copy", &unresolved, true)
        .await
        .unwrap();

    let blocked = report(&rig, REPORT, 409).await;
    assert_eq!(blocked["blocked"], "unsettled_recovery_records");
    assert_eq!(blocked["candidates"], serde_json::json!([]));
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(rig.bridge.catalog.gc_full_cursor().await.unwrap().is_none());
    assert!(rig.bridge.safety.contains(&extent.id.safety_key()));

    rig.bridge
        .catalog
        .settle_floor(&bucket.id, "interrupted-copy", &unresolved)
        .await
        .unwrap();
    let proof = report(&rig, REPORT, 200).await;
    let name = proof["candidates"][0]["tombstones"][0]["tombstone_id"]
        .as_str()
        .unwrap();
    assert!(rig
        .bridge
        .safety
        .lose(&Layout::flat().tombstone_key(&GenerationId::new(name))));
    let missing = report(&rig, REPORT, 200).await;
    assert_eq!(missing["candidates"], serde_json::json!([]));
    assert_eq!(missing["held"][0]["reason"], "owner_tombstone_unproven");
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(rig.bridge.safety.contains(&extent.id.safety_key()));
}

#[tokio::test]
async fn every_copy_alias_needs_its_own_aged_tombstone() {
    let (rig, bucket, signer) = setup(GcMode::Full, Layout::flat()).await;
    let extent = put(&rig, &bucket, &signer, "source").await;
    rig.call(
        &signer,
        Method::Put,
        &path(BUCKET, "alias"),
        &[],
        &[("x-amz-copy-source", "/vault/source")],
        b"",
    )
    .await
    .expect(200);
    let source_at = remove(&rig, &signer, "source").await;
    rig.bridge.clock.advance_ms(1000);
    let alias_at = remove(&rig, &signer, "alias").await;
    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS - 1);
    let young = report(&rig, REPORT, 200).await;
    assert_eq!(young["candidates"], serde_json::json!([]));
    rig.bridge.clock.advance_ms(1);
    let aged = report(&rig, REPORT, 200).await;
    assert_eq!(aged["candidates"].as_array().unwrap().len(), 2);
    let mut ages: Vec<_> = aged["candidates"][0]["tombstones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|proof| proof["tombstone_at_ms"].as_i64().unwrap())
        .collect();
    ages.sort_unstable();
    assert_eq!(ages, [source_at.0, alias_at.0]);

    let db = &rig.bridge.catalog.sql;
    db.before_matching.replace(Some((
        "SELECT counter, rolled_back_at",
        1,
        format!(
            "UPDATE gc SET due_at = {} WHERE action = 'delete_safety'",
            alias_at.0 + 1
        ),
    )));
    assert_ne!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(db.before_matching.borrow().is_none());
    assert!(rig.bridge.safety.contains(&extent.id.safety_key()));
    assert_eq!(
        db.inner
            .fixture_query_now("SELECT id FROM gc WHERE done_at IS NOT NULL", &[])
            .unwrap()
            .len(),
        0
    );
}

#[tokio::test]
async fn full_final_window_reaches_the_resting_cursor() {
    check_final_window(1, 8).await;
    check_final_window(8, 1).await;
}

async fn check_final_window(keys: usize, overwrites_per_key: usize) {
    let (rig, bucket, signer) = setup(GcMode::Full, Layout::flat()).await;
    for n in 0..keys {
        let key = format!("overwritten-{n}");
        put(&rig, &bucket, &signer, &key).await;
        for _ in 0..overwrites_per_key {
            put(&rig, &bucket, &signer, &key).await;
        }
    }
    let due = rig
        .bridge
        .catalog
        .gc_due(rig.now(), 16, false)
        .await
        .unwrap();
    let mut expected: Vec<_> = due.iter().map(|row| row.id).collect();
    expected.sort_unstable();

    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS);
    put(&rig, &bucket, &signer, "overwritten-0").await;
    let page = report(&rig, REPORT, 200).await;
    assert_eq!(page["scanned"], 16);
    let held = page["held"].as_array().unwrap();
    assert_eq!(held.len(), 16);
    let mut ids: Vec<_> = held
        .iter()
        .map(|row| row["row_id"].as_i64().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, expected);
    let next = page["next"].as_str().unwrap();
    let end = report(&rig, &format!("{REPORT}?after={next}"), 200).await;
    assert_eq!(end["scanned"], 0);
    assert!(end["next"].is_null());

    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert_eq!(
        rig.bridge
            .catalog
            .gc_full_cursor()
            .await
            .unwrap()
            .as_deref(),
        Some(next)
    );
    assert!(rig.bridge.dispatch().await.unwrap().gc_enqueued);
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(!rig.bridge.dispatch().await.unwrap().gc_enqueued);
}

#[tokio::test]
async fn versioning_on_another_bucket_blocks_collection() {
    let (rig, bucket, signer) = setup(GcMode::Full, Layout::flat()).await;
    let extent = put(&rig, &bucket, &signer, "deleted").await;
    remove(&rig, &signer, "deleted").await;
    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS);
    let other = rig.bucket("versions", false).await;
    assert_eq!(
        rig.bridge
            .catalog
            .set_bucket_versioning(&other, VersioningStatus::Enabled, rig.now())
            .await
            .unwrap(),
        Guard::Applied(()),
    );
    let blocked = report(&rig, REPORT, 409).await;
    assert_eq!(blocked["blocked"], "versioning_configured");
    assert_eq!(blocked["candidates"], serde_json::json!([]));
    assert_eq!(rig.bridge.run_job(&RUN).await, JobOutcome::Ack);
    assert!(rig.bridge.safety.contains(&extent.id.safety_key()));
}

#[tokio::test]
async fn bulk_delete_keeps_the_exact_postgres_tombstone_ids() {
    let (rig, bucket, signer) = setup(GcMode::Off, Layout::flat()).await;
    let mut xml = String::from("<Delete>");
    for n in 0..6 {
        let key = format!("bulk-{n}");
        put(&rig, &bucket, &signer, &key).await;
        xml.push_str(&format!("<Object><Key>{key}</Key></Object>"));
    }
    xml.push_str("</Delete>");
    let md5 = STANDARD.encode(md5::compute(xml.as_bytes()).0);
    let deleted = rig
        .call(
            &signer,
            Method::Post,
            &format!("/{BUCKET}"),
            &[("delete", "")],
            &[("content-md5", &md5)],
            xml.as_bytes(),
        )
        .await;
    deleted.expect(200);
    assert_eq!(deleted.values("Deleted").len(), 6);
    rig.bridge.clock.advance_ms(FULL_GC_GRACE_MS);

    let db = &rig.bridge.catalog.sql;
    if db.dialect() == Dialect::Postgres {
        let proven = report(&rig, REPORT, 200).await;
        assert_eq!(proven["candidates"].as_array().unwrap().len(), 12);
        assert!(proven["held"].as_array().unwrap().is_empty());
        db.inner
            .fixture_script("UPDATE generations SET deleted_by = NULL")
            .unwrap();
    }
    let historical = report(&rig, REPORT, 200).await;
    assert!(historical["candidates"].as_array().unwrap().is_empty());
    assert_eq!(historical["held"].as_array().unwrap().len(), 12);
}
