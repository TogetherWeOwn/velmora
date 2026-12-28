mod service_support;

use serde_json::{json, Value};
use service_support::*;
use sha2::Digest as _;
use velmora_bridge::config::Maintenance;
use velmora_bridge::recovery::{
    delete_blob, tombstone_id, write_tombstone, Layout, GENERATION_PREFIX, TOMBSTONE_PREFIX,
};
use velmora_bridge::replay::{RecordRef, ReplayCursor, ReplayLimits, ReplayReport, STORE_READS};
use velmora_bridge::*;

const BUCKET: &str = "vault";
const TABLES: [&str; 14] = [
    "generation_extents",
    "outbox",
    "key_floors",
    "verifications",
    "articles",
    "upload_parts",
    "uploads",
    "gc",
    "objects",
    "extents",
    "generations",
    "grants",
    "access_keys",
    "buckets",
];

fn sql(rig: &Rig, script: &str) {
    rig.bridge.catalog.sql.inner.fixture_script(script).unwrap();
}

fn fixture_rows(db: &FailSql, sql: &str, params: &[SqlValue]) -> Vec<Row> {
    db.inner.fixture_query_now(sql, params).unwrap()
}

fn fixture_row(db: &FailSql, sql: &str, params: &[SqlValue]) -> Row {
    fixture_rows(db, sql, params).remove(0)
}

fn fixture_text(value: &SqlValue) -> String {
    match value {
        SqlValue::Text(value) => value.clone(),
        _ => panic!("expected fixture text"),
    }
}

fn fixture_int(value: &SqlValue) -> i64 {
    match value {
        SqlValue::Int(value) => *value,
        _ => panic!("expected fixture integer"),
    }
}

fn fixture_texts(rig: &Rig, sql: &str) -> Vec<String> {
    fixture_rows(&rig.bridge.catalog.sql, sql, &[])
        .iter()
        .map(|row| fixture_text(&row[0]))
        .collect()
}

fn export(rig: &Rig) {
    for t in TABLES {
        sql(
            rig,
            &format!("DROP TABLE IF EXISTS bak_{t}; CREATE TABLE bak_{t} AS SELECT * FROM {t};"),
        );
    }
}

fn wipe(rig: &Rig) {
    for t in TABLES {
        sql(rig, &format!("DELETE FROM {t};"));
    }
    for t in TABLES {
        assert_eq!(rig.count(t), 0, "{t} is empty after the wipe");
    }
}

fn import(rig: &Rig) {
    for t in TABLES.iter().rev() {
        let sqlite = format!("INSERT OR IGNORE INTO {t} SELECT * FROM bak_{t};");
        let pg = format!("INSERT INTO {t} SELECT * FROM bak_{t} ON CONFLICT DO NOTHING;");
        sql(rig, rig.bridge.catalog.sql.inner.fixture(&sqlite, &pg));
    }
}

fn dump(rig: &Rig) -> String {
    dump_rows(rig, false)
}

fn dump_rows(rig: &Rig, rebuilt: bool) -> String {
    let mut out = String::new();
    for t in TABLES {
        let columns = match (rebuilt, t) {
            (true, "outbox") => {
                "extent_id, generation_id, stage, attempts, next_at, lease_token, lease_owner, \
                 lease_until, cursor, last_error, updated_at, sent_at"
            }
            (true, "gc") => "extent_id, action, due_at, done_at",
            _ => "*",
        };
        for row in fixture_rows(
            &rig.bridge.catalog.sql,
            &format!("SELECT {columns} FROM {t} ORDER BY 1, 2"),
            &[],
        ) {
            out.push_str(&format!("{t}|{row:?}\n"));
        }
    }
    out
}

fn add(total: &mut ReplayReport, step: ReplayReport) {
    total.manifests += step.manifests;
    total.published += step.published;
    total.present += step.present;
    total.superseded += step.superseded;
    total.extents += step.extents;
    total.article_plans += step.article_plans;
    total.safety_missing += step.safety_missing;
    total.tombstones += step.tombstones;
    total.deleted += step.deleted;
    total.duplicate += step.duplicate;
    total.other_bucket_total += step.other_bucket_total;
    total.held_dropped_total += step.held_dropped_total;
    total.other_bucket.extend(step.other_bucket);
    total.held_checked += step.held_checked;
    total.held_missing_total += step.held_missing_total;
    total.held_missing.extend(step.held_missing);
    total.unpublishable.extend(step.unpublishable);
    total.damaged_unpublished.extend(step.damaged_unpublished);
    total.unreadable.extend(step.unreadable);
    total.twins.extend(step.twins);
    total.damaged_total = step.damaged_total;
    total.damaged = step.damaged;
    total.unchecked_total = step.unchecked_total;
}

async fn replay(rig: &Rig, since: UnixMs, limits: ReplayLimits) -> (ReplayReport, u32) {
    let mut total = ReplayReport::default();
    let mut cursor = Some(ReplayCursor::start(since));
    let mut calls = 0;
    while let Some(at) = cursor {
        calls += 1;
        assert!(calls < 10_000, "the replay does not end");
        let mut step = rig
            .in_replay(rig.bridge.replay_step_within(at, limits))
            .await
            .unwrap();
        cursor = step.next.take();
        add(&mut total, step);
    }
    (total, calls)
}

async fn get(rig: &Rig, signer: &Signer, key: &str) -> Resp {
    rig.call(signer, Method::Get, &path(BUCKET, key), &[], &[], b"")
        .await
}

async fn delete(rig: &Rig, signer: &Signer, key: &str) -> Resp {
    rig.call(signer, Method::Delete, &path(BUCKET, key), &[], &[], b"")
        .await
}

async fn create_upload(rig: &Rig, signer: &Signer, key: &str) -> String {
    let r = rig
        .call(
            signer,
            Method::Post,
            &path(BUCKET, key),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    r.expect(200);
    r.values("UploadId").remove(0)
}

async fn upload_part(
    rig: &Rig,
    signer: &Signer,
    key: &str,
    id: &str,
    n: u16,
    body: &[u8],
) -> String {
    let r = rig
        .call(
            signer,
            Method::Put,
            &path(BUCKET, key),
            &[("partNumber", &n.to_string()), ("uploadId", id)],
            &[],
            body,
        )
        .await;
    r.expect(200);
    r.header("etag").unwrap().to_string()
}

async fn complete(rig: &Rig, signer: &Signer, key: &str, id: &str, etags: &[String]) -> Resp {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (i, etag) in etags.iter().enumerate() {
        xml.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
            i + 1,
            etag.replace('"', "&quot;")
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    rig.call(
        signer,
        Method::Post,
        &path(BUCKET, key),
        &[("uploadId", id)],
        &[],
        xml.as_bytes(),
    )
    .await
}

async fn multipart(rig: &Rig, signer: &Signer, key: &str, seed: u8) -> Vec<u8> {
    let first = pattern(seed, 5 * MIB);
    let last = pattern(seed.wrapping_add(1), 1024);
    let id = create_upload(rig, signer, key).await;
    let etags = vec![
        upload_part(rig, signer, key, &id, 1, &first).await,
        upload_part(rig, signer, key, &id, 2, &last).await,
    ];
    complete(rig, signer, key, &id, &etags).await.expect(200);
    [first, last].concat()
}

fn records(rig: &Rig) -> Vec<String> {
    rig.bridge
        .safety
        .keys()
        .into_iter()
        .filter(|k| k.starts_with("m/"))
        .collect()
}

async fn reissue_key(rig: &Rig) -> Signer {
    let bucket = rig
        .bridge
        .catalog
        .bucket_by_name(BUCKET)
        .await
        .unwrap()
        .expect("the replay restored the bucket");
    let signer = rig.key(AKID, secret(), KeyStatus::Active).await;
    rig.grant(AKID, &bucket, Perm::Rw).await;
    signer
}

fn tick(rig: &Rig) {
    rig.bridge.clock.advance_ms(1000);
}

#[tokio::test(flavor = "current_thread")]
async fn manifest_write_failure_commits_nothing() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "kept", b"kept").await.expect(200);
    tick(&rig);
    let upload = create_upload(&rig, &signer, "mp").await;
    let etag = upload_part(&rig, &signer, "mp", &upload, 1, b"part one").await;
    assert_eq!(get(&rig, &signer, "kept").await.expect(200).body, b"kept");
    let before = dump(&rig);
    let records_before = records(&rig);

    *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("m/".to_string());

    let put = rig.put(&signer, BUCKET, "k", b"payload").await;
    put.expect_error(500, "InternalError");
    assert_eq!(put.header("etag"), None);
    assert!(rig.live(&bucket, "k").await.is_none());
    rig.head(&signer, BUCKET, "k").await.expect(404);

    rig.put(&signer, BUCKET, "kept", b"newer")
        .await
        .expect_error(500, "InternalError");
    assert_eq!(get(&rig, &signer, "kept").await.expect(200).body, b"kept");

    complete(&rig, &signer, "mp", &upload, std::slice::from_ref(&etag))
        .await
        .expect_error(500, "InternalError");
    assert!(rig.live(&bucket, "mp").await.is_none());

    delete(&rig, &signer, "kept")
        .await
        .expect_error(500, "InternalError");
    assert_eq!(get(&rig, &signer, "kept").await.expect(200).body, b"kept");

    let rows = |dump: String| -> Vec<String> {
        let rows = dump.lines().filter(|l| !l.starts_with("key_floors|"));
        rows.map(str::to_owned).collect()
    };
    assert_eq!(rows(dump(&rig)), rows(before), "no catalogue row changed");
    assert_eq!(rig.count("key_floors"), 3, "k, kept and mp");
    assert_eq!(records(&rig), records_before, "no record was written");
    assert_eq!(rig.bridge.budget.in_use(), 0);

    *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    tick(&rig);
    rig.put(&signer, BUCKET, "k", b"payload").await.expect(200);
    complete(&rig, &signer, "mp", &upload, std::slice::from_ref(&etag))
        .await
        .expect(200);
    delete(&rig, &signer, "kept").await.expect(204);
    get(&rig, &signer, "kept").await.expect(404);
    assert_eq!(records(&rig).len(), records_before.len() + 3);
}

#[tokio::test(flavor = "current_thread")]
async fn delete_of_a_missing_key_writes_no_record() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    delete(&rig, &signer, "never").await.expect(204);
    assert!(records(&rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn recovery_records_survive_gc_and_eviction() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"one").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "k", b"two").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "gone", b"gone").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "gone").await.expect(204);
    let kept = records(&rig);
    assert_eq!(
        kept.iter()
            .filter(|k| k.starts_with(GENERATION_PREFIX))
            .count(),
        3
    );
    assert_eq!(
        kept.iter()
            .filter(|k| k.starts_with(TOMBSTONE_PREFIX))
            .count(),
        1
    );
    let extents_before = rig
        .bridge
        .safety
        .keys()
        .iter()
        .filter(|k| k.starts_with("x/"))
        .count();
    assert_eq!(extents_before, 3);

    rig.bridge.clock.advance_secs(3 * 24 * 60 * 60);
    for _ in 0..4 {
        assert_eq!(
            rig.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
            JobOutcome::Ack
        );
    }
    let extents_after = rig
        .bridge
        .safety
        .keys()
        .iter()
        .filter(|k| k.starts_with("x/"))
        .count();
    assert_eq!(extents_after, 1, "GC deleted the retired extents");
    assert_eq!(records(&rig), kept, "GC deleted no record");

    let mut evict = Req {
        method: Method::Post,
        target: format!("/_admin/evict/{BUCKET}/k?include_safety=1"),
        headers: Vec::new(),
        body: Vec::new(),
    };
    evict.set_header("host", HOST);
    evict.set_header(
        "authorization",
        &format!("Bearer {}", rig.bridge.cfg.admin_token.expose()),
    );
    rig.send(evict).await.expect(200);
    assert_eq!(records(&rig), kept, "eviction deleted no record");

    for key in kept.iter().map(String::as_str).chain(["m/", "m/art/x"]) {
        for store in [&rig.bridge.safety, &rig.bridge.cache] {
            assert!(matches!(
                delete_blob(store, key).await,
                Err(BridgeError::Invalid(_))
            ));
            assert!(matches!(
                store.delete(key).await,
                Err(BridgeError::Invalid(_))
            ));
        }
    }
    assert_eq!(records(&rig), kept);
}

#[tokio::test(flavor = "current_thread")]
async fn only_a_refused_publication_gives_its_record_up() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    let (live, extents) = rig
        .bridge
        .catalog
        .live_object(&bucket.id, "k")
        .await
        .unwrap()
        .unwrap();
    let kept = records(&rig);

    let mut older = live.clone();
    older.id = GenerationId::mint(UnixMs(rig.now().0 - 1000), [1; 8]);
    let mut rows = extents.clone();
    for (i, row) in rows.iter_mut().enumerate() {
        row.id = ExtentId::mint([i as u8; 13]);
        row.generation_id = Some(older.id.clone());
    }
    let commit = CommitGeneration {
        generation: older,
        extents: rows,
        now: rig.now(),
    };
    let write = || {
        velmora_bridge::recovery::write_generation(
            &rig.bridge.catalog,
            &rig.bridge.safety,
            &rig.bridge.kek,
            &rig.bridge.cfg.records,
            &bucket,
            &commit.generation,
            &commit.extents,
        )
    };

    let mut other = commit.clone();
    other.generation.id = GenerationId::mint(UnixMs(rig.now().0 + 1000), [2; 8]);
    for row in &mut other.extents {
        row.generation_id = Some(other.generation.id.clone());
    }
    let proof = write().await.unwrap();
    assert!(matches!(
        rig.bridge
            .catalog
            .commit_generation(&other, None, proof)
            .await,
        Err(BridgeError::Invalid(_))
    ));
    assert_eq!(rig.count("generations"), 1);

    let proof = write().await.unwrap();
    assert_eq!(records(&rig).len(), kept.len() + 1);
    let PublishOutcome::Refused(refused) = rig
        .bridge
        .catalog
        .commit_generation(&commit, None, proof)
        .await
        .unwrap()
    else {
        panic!("an id older than the live one was published");
    };
    assert_eq!(refused.generation(), &commit.generation.id);
    velmora_bridge::recovery::discard_generation(&rig.bridge.safety, &refused)
        .await
        .unwrap();
    assert_eq!(records(&rig), kept);
    assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"v1");
}

#[tokio::test(flavor = "current_thread")]
async fn export_plus_replay_restores_later_writes() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a-old").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "b", b"b").await.expect(200);
    tick(&rig);
    let big = multipart(&rig, &signer, "big", 1).await;
    tick(&rig);

    export(&rig);
    let exported_at = rig.now();
    tick(&rig);

    rig.put(&signer, BUCKET, "a", b"a-new").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "c", b"c").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "b").await.expect(204);
    tick(&rig);
    let late = multipart(&rig, &signer, "late", 7).await;
    tick(&rig);
    let truth = dump(&rig);

    wipe(&rig);
    import(&rig);
    assert_eq!(get(&rig, &signer, "a").await.expect(200).body, b"a-old");
    get(&rig, &signer, "b").await.expect(200);
    get(&rig, &signer, "c").await.expect(404);

    let (report, _) = replay(&rig, exported_at, ReplayLimits::default()).await;
    assert_eq!(report.published, 3, "a-new, c and late: {report:?}");
    assert_eq!((report.tombstones, report.deleted), (1, 1), "{report:?}");
    assert_eq!(report.damaged_total, 0);
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());

    assert_eq!(get(&rig, &signer, "a").await.expect(200).body, b"a-new");
    get(&rig, &signer, "b").await.expect(404);
    assert_eq!(get(&rig, &signer, "c").await.expect(200).body, b"c");
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, big);
    assert_eq!(get(&rig, &signer, "late").await.expect(200).body, late);
    for t in ["buckets", "objects", "access_keys", "grants", "articles"] {
        let rows = |d: &str| -> Vec<String> {
            d.lines()
                .filter(|l| l.starts_with(&format!("{t}|")))
                .map(str::to_string)
                .collect()
        };
        assert_eq!(rows(&dump(&rig)), rows(&truth), "{t}");
    }
    for t in ["generations", "extents", "outbox"] {
        let was = truth.lines().filter(|l| l.starts_with(&format!("{t}|")));
        assert_eq!(rig.count(t), was.count() as i64, "{t}");
    }

    let settled = dump(&rig);
    let (again, _) = replay(&rig, exported_at, ReplayLimits::default()).await;
    assert_eq!((again.published, again.deleted), (0, 0), "{again:?}");
    assert_eq!(again.present, 3);
    assert_eq!(dump(&rig), settled);
}

fn read_ahead_config() -> velmora_bridge::config::BridgeConfig {
    let mut cfg = config(Vec::new());
    cfg.replay_read_ahead = true;
    cfg
}

#[tokio::test(flavor = "current_thread")]
async fn a_call_reads_each_record_once_and_changes_nothing_of_the_result() {
    let rig = rig_with_selected(NoNntp, read_ahead_config());
    let (_, signer) = rig.standard(BUCKET).await;
    for i in 0..40 {
        let key = format!("k{i:02}");
        rig.put(&signer, BUCKET, &key, key.as_bytes())
            .await
            .expect(200);
        tick(&rig);
    }
    for i in 0..10 {
        rig.put(&signer, BUCKET, &format!("k{i:02}"), b"again")
            .await
            .expect(200);
        tick(&rig);
    }
    for i in 5..15 {
        delete(&rig, &signer, &format!("k{i:02}")).await.expect(204);
        tick(&rig);
    }
    multipart(&rig, &signer, "big", 3).await;

    wipe(&rig);
    let one = ReplayLimits {
        records: 1,
        extents: 1,
    };
    let (slow, calls) = replay(&rig, UnixMs(0), one).await;
    assert!(calls > 60, "{calls} calls");
    let by_one = dump_rows(&rig, true);

    wipe(&rig);
    let store = &rig.bridge.safety;
    let records: Vec<String> = store
        .keys()
        .into_iter()
        .filter(|k| k.starts_with("m/"))
        .collect();
    assert!(records.len() >= 61, "{} records", records.len());
    let before: Vec<u64> = records.iter().map(|k| store.gets_under(k)).collect();
    let limits = ReplayLimits {
        records: 100,
        extents: 1000,
    };
    store.slow_reads.set(true);
    let (fast, calls) = replay(&rig, UnixMs(0), limits).await;
    assert_eq!(calls, 3, "manifests, tombstones, pinned copies");
    for (key, before) in records.iter().zip(before) {
        assert_eq!(store.gets_under(key) - before, 1, "{key} is read once");
    }
    let together = store.most_reading.get();
    assert!(
        (STORE_READS as u32..=4 * STORE_READS as u32).contains(&together),
        "{together} reads at the same time"
    );
    assert_eq!(format!("{fast:?}"), format!("{slow:?}"));
    assert_eq!(fast.manifests, 51, "{fast:?}");
    assert_eq!((fast.tombstones, fast.deleted), (10, 10), "{fast:?}");
    assert_eq!(dump_rows(&rig, true), by_one);

    for (records, extents) in [(100, 7), (5, 1000), (3, 2)] {
        wipe(&rig);
        let limits = ReplayLimits { records, extents };
        let (cut, _) = replay(&rig, UnixMs(0), limits).await;
        assert_eq!(format!("{cut:?}"), format!("{slow:?}"), "{limits:?}");
        assert_eq!(dump_rows(&rig, true), by_one, "{limits:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_that_fails_ahead_is_asked_again_by_the_step() {
    let rig = rig_with(NoNntp, read_ahead_config());
    let (bucket, signer) = rig.standard(BUCKET).await;
    for i in 0..20 {
        let key = format!("k{i:02}");
        rig.put(&signer, BUCKET, &key, key.as_bytes())
            .await
            .expect(200);
        tick(&rig);
    }
    let (generation, _) = rig.live(&bucket, "k07").await.unwrap();
    let record = format!("m/{}", generation.id.as_str());
    wipe(&rig);
    let (whole, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    let reference = dump(&rig);

    wipe(&rig);
    let store = &rig.bridge.safety;
    store.slow_reads.set(true);
    let before = store.gets_under(&record);
    *store.fail_gets.borrow_mut() = Some((record.clone(), 1));
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(store.gets_under(&record) - before, 1, "asked again, once");
    assert_eq!(store.fail_gets.borrow().as_ref().unwrap().1, 0);
    assert_eq!(format!("{report:?}"), format!("{whole:?}"));
    assert_eq!(dump(&rig), reference);

    wipe(&rig);
    *store.fail_gets.borrow_mut() = Some((record, 2));
    let failed = rig
        .in_replay(
            rig.bridge
                .replay_step_within(ReplayCursor::start(UnixMs(0)), ReplayLimits::default()),
        )
        .await;
    assert!(matches!(failed, Err(BridgeError::Blob(_))), "{failed:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_removed_after_it_was_read_is_not_published() {
    let rig = rig_with(NoNntp, read_ahead_config());
    let (bucket, signer) = rig.standard(BUCKET).await;
    for i in 0..20 {
        let key = format!("k{i:02}");
        rig.put(&signer, BUCKET, &key, key.as_bytes())
            .await
            .expect(200);
        tick(&rig);
    }
    let (generation, _) = rig.live(&bucket, "k07").await.unwrap();
    let record = format!("m/{}", generation.id.as_str());
    wipe(&rig);
    let store = &rig.bridge.safety;
    *store.lose_after_get.borrow_mut() = Some(record.clone());
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert!(store.stored(&record).is_none());
    assert_eq!(report.published, 19, "{report:?}");
    assert_eq!(report.manifests, 19, "{report:?}");
    assert!(report.unreadable.is_empty(), "{report:?}");
    assert!(rig.live(&bucket, "k07").await.is_none());
    assert_eq!(rig.count("extents"), 19);
    assert_eq!(rig.count("generations"), 19);
    assert!(rig.live(&bucket, "k08").await.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_presence_head_fails_the_step_only_when_it_is_needed() {
    let rig = rig_with(NoNntp, read_ahead_config());
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "one", b"x").await.expect(200);
    let (generation, _) = rig.live(&bucket, "one").await.unwrap();
    let name = Layout::flat().generation_key(&generation.id);
    *rig.bridge.safety.fail_head.borrow_mut() = Some(name);
    let report = rig
        .in_replay(rig.bridge.replay_step(ReplayCursor::start(UnixMs(0))))
        .await
        .unwrap();
    assert_eq!((report.manifests, report.published), (1, 0), "{report:?}");
    wipe(&rig);
    let error = rig
        .in_replay(rig.bridge.replay_step(ReplayCursor::start(UnixMs(0))))
        .await
        .unwrap_err();
    assert!(matches!(error, BridgeError::Blob(_)), "{error:?}");
    assert!(rig.live(&bucket, "one").await.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_pinned_head_does_not_wait_for_a_plan_read() {
    let rig = rig_with(NoNntp, read_ahead_config());
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "one", b"x").await.expect(200);
    let (_, extents) = rig.live(&bucket, "one").await.unwrap();
    let extent = &extents[0].id;
    let plan_key = Layout::flat().article_key(extent);
    let before = rig.bridge.safety.gets_under(&plan_key);
    *rig.bridge.safety.fail_head.borrow_mut() = Some(extent.safety_key());
    wipe(&rig);
    let error = rig
        .in_replay(rig.bridge.replay_step(ReplayCursor::start(UnixMs(0))))
        .await
        .unwrap_err();
    assert!(matches!(error, BridgeError::Blob(_)));
    assert_eq!(
        rig.bridge.safety.gets_under(&plan_key) - before,
        0,
        "a plan read ran after the pinned-copy HEAD already failed"
    );
}

#[derive(Clone, Copy, Debug)]
enum Removed {
    Unpublished,
    Superseded,
    OtherBucket,
    Present,
    ProbeFails,
}

async fn removal_during_the_prior_record(case: Removed) {
    let mut rig = rig();
    let (vault, signer) = rig.standard(BUCKET).await;
    let prior_bucket = match case {
        Removed::OtherBucket => {
            let keep = rig.bucket("keep", true).await;
            rig.grant(AKID, &keep, Perm::Rw).await;
            keep
        }
        _ => vault.clone(),
    };
    rig.put(&signer, &prior_bucket.name, "prior", b"keep")
        .await
        .expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "refused", b"remove")
        .await
        .expect(200);
    let (refused, _) = rig.live(&vault, "refused").await.unwrap();
    if let Removed::Superseded = case {
        tick(&rig);
        rig.put(&signer, BUCKET, "refused", b"newer")
            .await
            .expect(200);
    }
    let (_, extents) = rig.live(&prior_bucket, "prior").await.unwrap();
    let prior_extent: &'static str = Box::leak(extents[0].id.as_str().to_owned().into_boxed_str());
    let name = Layout::flat().generation_key(&refused.id);
    let sealed = rig.bridge.safety.get(&name, None).await.unwrap().unwrap();
    let record_id = ExtentId::new(refused.id.as_str().to_owned());
    let digest = sha2::Sha256::digest(&sealed).into();
    match case {
        Removed::Unpublished | Removed::ProbeFails => wipe(&rig),
        Removed::OtherBucket => {
            wipe(&rig);
            let again = rig.bucket("vault-again", true).await;
            assert_ne!(again.id, vault.id);
            sql(
                &rig,
                "UPDATE buckets SET name = 'vault' WHERE name = 'vault-again'",
            );
        }
        Removed::Superseded => {
            let g = refused.id.as_str();
            let of = format!("(SELECT id FROM extents WHERE generation_id = '{g}')");
            sql(
                &rig,
                &format!(
                    "DELETE FROM generation_extents WHERE generation_id = '{g}'; \
                     DELETE FROM outbox WHERE generation_id = '{g}' OR extent_id IN {of}; \
                     DELETE FROM verifications WHERE extent_id IN {of}; \
                     DELETE FROM articles WHERE extent_id IN {of}; \
                     DELETE FROM gc WHERE extent_id IN {of}; \
                     DELETE FROM extents WHERE generation_id = '{g}'; \
                     DELETE FROM generations WHERE id = '{g}';"
                ),
            );
        }
        Removed::Present => {}
    }
    export(&rig);

    let mut reports = Vec::new();
    let mut catalogues = Vec::new();
    for enabled in [false, true] {
        wipe(&rig);
        import(&rig);
        std::rc::Rc::get_mut(&mut rig.bridge)
            .unwrap()
            .cfg
            .replay_read_ahead = enabled;
        let store = &rig.bridge.safety;
        store
            .put(
                &name,
                sealed.clone(),
                &BlobMeta {
                    bucket: &vault.id,
                    extent: &record_id,
                    cipher_sha256: &digest,
                },
            )
            .await
            .unwrap();
        store.slow_reads.set(true);
        let sql = &rig.bridge.catalog.sql;
        if let Removed::ProbeFails = case {
            *sql.fail_read_for.borrow_mut() = Some((
                "FROM generations WHERE id = ?1), ",
                refused.id.as_str().to_owned(),
            ));
        }
        sql.stall_batch_key.set(Some(prior_extent));
        let remove = async {
            let deadline = std::time::Instant::now() + HOLD_TIMEOUT;
            while sql.stall_batch_key.get().is_some() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the prior record never reached its staging batch"
                );
                tokio::task::yield_now().await;
            }
            store.inner.lose(&name);
            sql.selected_batch.release();
            tokio::task::yield_now().await;
        };
        let (step, ()) = futures_util::future::join(
            rig.in_replay(rig.bridge.replay_step(ReplayCursor::start(UnixMs(0)))),
            remove,
        )
        .await;
        let report = step.unwrap_or_else(|e| panic!("{case:?} read-ahead={enabled}: {e:?}"));
        store.slow_reads.set(false);
        *sql.fail_read_for.borrow_mut() = None;
        assert!(store.stored(&name).is_none());
        if let Removed::Unpublished | Removed::OtherBucket | Removed::ProbeFails = case {
            assert_eq!(report.published, 1, "read-ahead={enabled}: {report:?}");
            assert!(rig.live(&vault, "refused").await.is_none());
        }
        assert!(rig.live(&prior_bucket, "prior").await.is_some());
        reports.push(format!("{report:?}"));
        catalogues.push(dump_rows(&rig, true));
    }
    assert_eq!(reports[0], reports[1], "{case:?}: off, then on");
    assert!(
        catalogues[0] == catalogues[1],
        "{case:?}: the catalogue rows differ"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn removal_during_the_prior_record_matches_the_sequential_path() {
    removal_during_the_prior_record(Removed::Unpublished).await;
}

#[tokio::test(flavor = "current_thread")]
async fn removal_of_a_superseded_record_matches_the_sequential_path() {
    removal_during_the_prior_record(Removed::Superseded).await;
}

#[tokio::test(flavor = "current_thread")]
async fn removal_of_a_record_of_a_bucket_made_again_matches_the_sequential_path() {
    removal_during_the_prior_record(Removed::OtherBucket).await;
}

#[tokio::test(flavor = "current_thread")]
async fn removal_of_a_published_record_matches_the_sequential_path() {
    removal_during_the_prior_record(Removed::Present).await;
}

#[tokio::test(flavor = "current_thread")]
async fn removal_of_a_record_whose_probe_fails_matches_the_sequential_path() {
    removal_during_the_prior_record(Removed::ProbeFails).await;
}

#[tokio::test(flavor = "current_thread")]
async fn nothing_is_asked_ahead_about_the_extents_of_a_superseded_record() {
    let rig = rig_with(NoNntp, read_ahead_config());
    let (_, signer) = rig.standard(BUCKET).await;
    for round in 0..6 {
        for i in 0..10 {
            let body = format!("{round}-{i}");
            rig.put(&signer, BUCKET, &format!("k{i:02}"), body.as_bytes())
                .await
                .expect(200);
            tick(&rig);
        }
    }
    wipe(&rig);
    let (first, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(first.published, 60, "{first:?}");
    let store = &rig.bridge.safety;
    let plans = store.gets_under("m/art/");
    assert!(plans >= 60, "{plans} reads of article plans");
    let live = "(SELECT generation_id FROM objects)";
    let old = format!("(SELECT id FROM extents WHERE generation_id NOT IN {live})");
    for table in ["outbox", "articles", "verifications", "generation_extents"] {
        sql(
            &rig,
            &format!("DELETE FROM {table} WHERE extent_id IN {old};"),
        );
    }
    sql(
        &rig,
        &format!(
            "DELETE FROM extents WHERE generation_id NOT IN {live}; \
             DELETE FROM generations WHERE id NOT IN {live};"
        ),
    );
    let (again, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((again.superseded, again.present), (50, 10), "{again:?}");
    let asked = store.gets_under("m/art/") - plans;
    assert!(
        asked * 6 <= plans,
        "{asked} reads of article plans, {plans} before"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn records_alone_rebuild_the_catalogue() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"a-old").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "a", b"a-new").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "gone", b"gone").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "gone").await.expect(204);
    tick(&rig);
    rig.put(&signer, BUCKET, "back", b"first").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "back").await.expect(204);
    tick(&rig);
    rig.put(&signer, BUCKET, "back", b"second")
        .await
        .expect(200);
    tick(&rig);
    let big = multipart(&rig, &signer, "dir/big", 3).await;
    let head = rig.head(&signer, BUCKET, "dir/big").await;
    let live_before = rig.live(&bucket, "dir/big").await.unwrap();

    wipe(&rig);
    let limits = ReplayLimits {
        records: 1,
        extents: 1,
    };
    let (report, calls) = replay(&rig, UnixMs(0), limits).await;
    assert!(calls > 8, "{calls} calls");
    assert_eq!(report.manifests, 6, "{report:?}");
    assert_eq!(report.published, 6, "{report:?}");
    assert_eq!(report.extents, 7);
    assert_eq!((report.tombstones, report.deleted), (2, 1), "{report:?}");
    assert_eq!(report.damaged_total, 0);
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());

    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "a").await.expect(200).body, b"a-new");
    get(&rig, &signer, "gone").await.expect(404);
    assert_eq!(get(&rig, &signer, "back").await.expect(200).body, b"second");
    assert_eq!(get(&rig, &signer, "dir/big").await.expect(200).body, big);
    let head_after = rig.head(&signer, BUCKET, "dir/big").await;
    assert_eq!(head_after.header("etag"), head.header("etag"));
    assert_eq!(
        head_after.header("content-length"),
        head.header("content-length")
    );
    assert_eq!(rig.live(&bucket, "dir/big").await.unwrap(), live_before);
    let listed = rig
        .call(
            &signer,
            Method::Get,
            &format!("/{BUCKET}"),
            &[("list-type", "2")],
            &[],
            b"",
        )
        .await;
    assert_eq!(listed.expect(200).values("Key"), ["a", "back", "dir/big"]);

    assert_eq!(rig.count("generations"), 6);
    assert_eq!(rig.count("objects"), 3);
    assert!(rig.count("gc") > 0);
    let posting: i64 = fixture_int(
        &fixture_row(
            &rig.bridge.catalog.sql,
            "SELECT COUNT(*) FROM outbox o JOIN objects l ON l.generation_id = o.generation_id \
             WHERE o.stage = 'post'",
            &[],
        )[0],
    );
    assert_eq!(posting, 4);

    let settled = dump(&rig);
    let (again, calls) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(calls, 3);
    assert_eq!(
        (again.published, again.present, again.deleted),
        (0, 6, 0),
        "{again:?}"
    );
    assert_eq!(dump(&rig), settled);
}

#[tokio::test(flavor = "current_thread")]
async fn a_real_bucket_stays_real_through_a_replay() {
    const { assert!(REAL_DATA_READY) }
    let rig = rig_selected();
    let real = rig.bucket(BUCKET, false).await;
    let signer = rig.key(AKID, secret(), KeyStatus::Active).await;
    rig.grant(AKID, &real, Perm::Rw).await;
    rig.put(&signer, BUCKET, "k", b"before").await.expect(200);
    tick(&rig);

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.published, 1, "{report:?}");
    assert_eq!(report.damaged_total, 0, "{report:?}");
    let back = rig
        .bridge
        .catalog
        .bucket_by_name(BUCKET)
        .await
        .unwrap()
        .expect("the replay restored the bucket");
    assert_eq!(back.id, real.id);
    assert!(!back.disposable, "the replay made the bucket disposable");
    assert_eq!(count(&rig, "SELECT disposable FROM buckets"), 0);

    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"before");
    rig.put(&signer, BUCKET, "after", b"after")
        .await
        .expect(200);
    assert_eq!(get(&rig, &signer, "after").await.expect(200).body, b"after");

    let pinned = rig.bridge.safety.keys();
    let refused = admin(&rig, "/evict/vault/k?include_safety=1", json!({})).await;
    refused.expect(403);
    assert!(refused.text().contains("SafetyEvictRefused"));
    assert_eq!(rig.bridge.safety.keys(), pinned);
    assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"before");
}

async fn copy(rig: &Rig, signer: &Signer, from: &str, to: &str) -> Resp {
    let source = format!("/{BUCKET}/{from}");
    rig.call(
        signer,
        Method::Put,
        &path(BUCKET, to),
        &[],
        &[("x-amz-copy-source", source.as_str())],
        b"",
    )
    .await
}

fn count(rig: &Rig, query: &str) -> i64 {
    fixture_int(&fixture_row(&rig.bridge.catalog.sql, query, &[])[0])
}

const LIVE_IN_GC: &str = "SELECT COUNT(*) FROM gc WHERE done_at IS NULL AND extent_id IN \
     (SELECT ge.extent_id FROM generation_extents ge \
        JOIN objects o ON o.generation_id = ge.generation_id)";
const LIVE_POSTING: &str = "SELECT COUNT(DISTINCT ge.extent_id) FROM generation_extents ge \
     JOIN objects o ON o.generation_id = ge.generation_id \
     JOIN outbox x ON x.extent_id = ge.extent_id WHERE x.stage = 'post'";

#[tokio::test(flavor = "current_thread")]
async fn a_copy_outlives_its_source_through_a_replay() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "src", b"payload")
        .await
        .expect(200);
    tick(&rig);
    let big = multipart(&rig, &signer, "big", 5).await;
    tick(&rig);
    copy(&rig, &signer, "src", "dst").await.expect(200);
    tick(&rig);
    copy(&rig, &signer, "big", "big-copy").await.expect(200);
    tick(&rig);
    copy(&rig, &signer, "dst", "dst-2").await.expect(200);
    tick(&rig);
    copy(&rig, &signer, "src", "short-lived").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "short-lived").await.expect(204);
    tick(&rig);
    delete(&rig, &signer, "src").await.expect(204);
    tick(&rig);
    rig.put(&signer, BUCKET, "big", b"replaced")
        .await
        .expect(200);
    tick(&rig);
    let live_before = rig.live(&bucket, "big-copy").await.unwrap();
    let head = rig.head(&signer, BUCKET, "big-copy").await;
    assert_eq!(rig.count("extents"), 4);

    wipe(&rig);
    let limits = ReplayLimits {
        records: 1,
        extents: 1,
    };
    let (report, _) = replay(&rig, UnixMs(0), limits).await;
    assert_eq!(report.manifests, 7, "{report:?}");
    assert_eq!(report.published, 7, "{report:?}");
    assert_eq!((report.tombstones, report.deleted), (2, 2), "{report:?}");
    assert_eq!(report.damaged_total, 0);
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());

    let signer = reissue_key(&rig).await;
    get(&rig, &signer, "src").await.expect(404);
    get(&rig, &signer, "short-lived").await.expect(404);
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");
    assert_eq!(
        get(&rig, &signer, "dst-2").await.expect(200).body,
        b"payload"
    );
    assert_eq!(
        get(&rig, &signer, "big").await.expect(200).body,
        b"replaced"
    );
    assert_eq!(get(&rig, &signer, "big-copy").await.expect(200).body, big);
    assert_eq!(rig.live(&bucket, "big-copy").await.unwrap(), live_before);
    let head_after = rig.head(&signer, BUCKET, "big-copy").await;
    assert_eq!(head_after.header("etag"), head.header("etag"));

    assert_eq!(rig.count("extents"), 4);
    assert_eq!(rig.count("generations"), 7);
    assert_eq!(rig.count("objects"), 4);
    assert_eq!(count(&rig, LIVE_IN_GC), 0);
    assert_eq!(count(&rig, LIVE_POSTING), 4);
    assert_eq!(rig.count("gc"), 0);

    let settled = dump(&rig);
    let (again, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(
        (again.published, again.present, again.deleted),
        (0, 7, 0),
        "{again:?}"
    );
    assert_eq!(dump(&rig), settled);

    delete(&rig, &signer, "dst").await.expect(204);
    assert_eq!(rig.count("gc"), 0);
    assert_eq!(
        get(&rig, &signer, "dst-2").await.expect(200).body,
        b"payload"
    );
    delete(&rig, &signer, "dst-2").await.expect(204);
    assert_eq!(rig.count("gc"), 3);
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_is_rebuilt_without_the_record_of_its_source() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "src", b"payload")
        .await
        .expect(200);
    let (source, _) = rig.live(&bucket, "src").await.unwrap();
    tick(&rig);
    copy(&rig, &signer, "src", "dst").await.expect(200);
    let live_before = rig.live(&bucket, "dst").await.unwrap();
    assert!(rig
        .bridge
        .safety
        .lose(&recovery::generation_key(&source.id)));

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.manifests, report.published), (1, 1), "{report:?}");
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());

    let signer = reissue_key(&rig).await;
    get(&rig, &signer, "src").await.expect(404);
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");
    let (generation, extents) = rig.live(&bucket, "dst").await.unwrap();
    assert_eq!(generation, live_before.0);
    assert_eq!(extents[0].id, live_before.1[0].id);
    assert_eq!(count(&rig, LIVE_POSTING), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_made_after_the_export_is_replayed_onto_it() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "src", b"payload")
        .await
        .expect(200);
    tick(&rig);
    export(&rig);
    let since = rig.now();
    tick(&rig);
    copy(&rig, &signer, "src", "dst").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "src").await.expect(204);

    wipe(&rig);
    import(&rig);
    let (report, _) = replay(&rig, since, ReplayLimits::default()).await;
    assert_eq!((report.manifests, report.published), (1, 1), "{report:?}");
    assert_eq!((report.tombstones, report.deleted), (1, 1), "{report:?}");
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());

    get(&rig, &signer, "src").await.expect(404);
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");
    assert_eq!(rig.count("extents"), 1);
    assert_eq!(rig.count("gc"), 0);
    assert_eq!(count(&rig, LIVE_POSTING), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_is_replayed_after_the_record_that_retired_its_source() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let start = rig.now();
    rig.put(&signer, BUCKET, "src", b"payload")
        .await
        .expect(200);
    rig.bridge.clock.advance_secs(60);
    copy(&rig, &signer, "src", "dst").await.expect(200);
    rig.bridge.clock.set(UnixMs(start.0 + 1000));
    rig.put(&signer, BUCKET, "src", b"newer").await.expect(200);
    rig.bridge.clock.advance_secs(120);
    assert_eq!(rig.count("gc"), 0);

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.manifests, report.published), (3, 3), "{report:?}");
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());
    assert_eq!(report.damaged_total, 0);

    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "src").await.expect(200).body, b"newer");
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");
    assert_eq!(count(&rig, LIVE_POSTING), 2);

    assert_eq!(count(&rig, LIVE_IN_GC), 0);
    assert_eq!(rig.count("gc WHERE done_at IS NULL"), 0);
    assert_eq!(rig.count("gc"), 3);
    rig.bridge.clock.advance_secs(8 * 86_400);
    let due = rig.bridge.catalog.gc_due(rig.now(), 100, false);
    assert!(due.await.unwrap().is_empty());
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");

    delete(&rig, &signer, "dst").await.expect(204);
    assert_eq!(rig.count("gc WHERE done_at IS NULL"), 3);
    assert_eq!(rig.count("gc"), 6);
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_takes_up_the_unfinished_release_of_its_extent() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let start = rig.now();
    rig.put(&signer, BUCKET, "src", b"payload")
        .await
        .expect(200);
    sql(
        &rig,
        "UPDATE extents SET safety_state = 'releasing', evict_seq = evict_seq + 1; \
         UPDATE outbox SET stage = 'release', cursor = 2, attempts = 3, last_error = 'x', \
           lease_owner = 'gone', lease_until = 1;",
    );
    export(&rig);
    rig.bridge.clock.advance_secs(60);
    copy(&rig, &signer, "src", "dst").await.expect(200);
    rig.bridge.clock.set(UnixMs(start.0 + 1000));
    rig.put(&signer, BUCKET, "src", b"newer").await.expect(200);
    rig.bridge.clock.advance_secs(120);

    wipe(&rig);
    import(&rig);
    let token = count(&rig, "SELECT lease_token FROM outbox");
    let (report, _) = replay(&rig, start, ReplayLimits::default()).await;
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());
    assert_eq!(get(&rig, &signer, "src").await.expect(200).body, b"newer");
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");

    const SHARED: &str = "FROM outbox o JOIN extents e ON e.id = o.extent_id \
         WHERE e.safety_state = 'releasing'";
    assert_eq!(
        count(
            &rig,
            &format!(
                "SELECT COUNT(*) {SHARED} AND o.stage = 'release' AND o.cursor = 0 \
                   AND o.attempts = 0 AND o.last_error IS NULL AND o.lease_owner IS NULL \
                   AND o.lease_until IS NULL"
            )
        ),
        1
    );
    assert!(count(&rig, &format!("SELECT o.lease_token {SHARED}")) > token);
    assert_eq!(count(&rig, LIVE_IN_GC), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_stays_over_the_object_it_replaced() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let start = rig.now();
    rig.put(&signer, BUCKET, "src", b"payload")
        .await
        .expect(200);
    rig.bridge.clock.advance_secs(60);
    rig.put(&signer, BUCKET, "dst", b"replaced")
        .await
        .expect(200);
    let (replaced, _) = rig.live(&bucket, "dst").await.unwrap();
    rig.bridge.clock.set(UnixMs(start.0 + 1000));
    copy(&rig, &signer, "src", "dst").await.expect(200);
    let (copied, _) = rig.live(&bucket, "dst").await.unwrap();
    assert!(copied.id > replaced.id, "{copied:?} {replaced:?}");
    rig.bridge.clock.advance_secs(120);

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.manifests, report.published), (3, 3), "{report:?}");
    assert!(report.unpublishable.is_empty() && report.unreadable.is_empty());
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "dst").await.expect(200).body, b"payload");
    assert_eq!(rig.live(&bucket, "dst").await.unwrap().0, copied);
}

#[tokio::test(flavor = "current_thread")]
async fn an_older_record_never_replaces_a_newer_object() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"old").await.expect(200);
    tick(&rig);
    wipe(&rig);
    let (first, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(first.published, 1);
    let signer2 = reissue_key(&rig).await;
    rig.put(&signer2, BUCKET, "k", b"new").await.expect(200);
    sql(
        &rig,
        "DELETE FROM outbox; DELETE FROM gc; DELETE FROM generation_extents WHERE generation_id IN \
               (SELECT id FROM generations WHERE state <> 'live'); \
               DELETE FROM extents WHERE generation_id IN \
               (SELECT id FROM generations WHERE state <> 'live'); \
               DELETE FROM generations WHERE state <> 'live';",
    );
    assert_eq!(rig.count("generations"), 1);

    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(
        (report.published, report.present, report.superseded),
        (0, 1, 1),
        "{report:?}"
    );
    assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"new");
    assert_eq!(rig.count("generations"), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_lost_extent_and_a_broken_record_are_reported() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "fine", b"fine").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "lost", b"lost").await.expect(200);
    let (lost_generation, lost_extents) = rig.live(&bucket, "lost").await.unwrap();
    tick(&rig);
    rig.put(&signer, BUCKET, "torn", b"torn").await.expect(200);
    let (torn_generation, _) = rig.live(&bucket, "torn").await.unwrap();

    for x in &lost_extents {
        rig.bridge
            .safety
            .inner
            .delete(&x.id.safety_key())
            .await
            .unwrap();
        rig.bridge
            .cache
            .inner
            .delete(&x.id.cache_key())
            .await
            .unwrap();
    }
    let torn_record = format!("m/{}", torn_generation.id.as_str());
    assert!(rig.bridge.safety.corrupt(&torn_record, |b| {
        let last = b.len() - 1;
        b[last] ^= 1;
    }));

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.published, 2, "{report:?}");
    assert_eq!(report.unreadable, [torn_record]);
    assert_eq!(report.safety_missing, 1);
    assert_eq!(report.damaged_total, 1);
    assert_eq!(report.damaged, [lost_generation.id.as_str()]);

    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "fine").await.expect(200).body, b"fine");
    let lost = get(&rig, &signer, "lost").await;
    assert!(
        lost.status >= 500 || lost.stream_error.is_some(),
        "{}",
        lost.status
    );
    rig.head(&signer, BUCKET, "lost").await.expect(200);
    get(&rig, &signer, "torn").await.expect(404);
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_without_its_extents_does_not_replace_a_good_object() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "big", b"good").await.expect(200);
    let (good, _) = rig.live(&bucket, "big").await.unwrap();
    tick(&rig);
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    tick(&rig);

    rig.bridge.safety.fail_record_deletes.set(3);
    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::NotApplied));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    let lingering = records(&rig).into_iter().max().unwrap()["m/".len()..].to_owned();
    assert!(lingering.as_str() > good.id.as_str());

    let parts: Vec<String> =
        fixture_texts(&rig, "SELECT id FROM extents WHERE generation_id IS NULL");
    assert_eq!(parts.len(), 2);
    for part in &parts {
        let id = velmora_bridge::ExtentId::new(part.clone());
        assert!(rig.bridge.safety.lose(&id.safety_key()));
        assert!(!rig
            .bridge
            .safety
            .contains(&velmora_bridge::recovery::article_key(&id)));
    }

    wipe(&rig);
    for _ in 0..2 {
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(
            report.damaged_unpublished,
            [RecordRef {
                id: lingering.clone(),
                bucket: BUCKET.to_owned(),
                key: "big".to_owned(),
            }],
            "{report:?}"
        );
        assert!(report.unpublishable.is_empty(), "{report:?}");
        assert_eq!(report.damaged_total, 0, "{report:?}");
        assert_eq!(live_ids(&rig), [good.id.as_str()]);
    }
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, b"good");

    wipe(&rig);
    assert!(rig.bridge.safety.lose(&format!("m/{}", good.id.as_str())));
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert!(report.damaged_unpublished.is_empty(), "{report:?}");
    assert_eq!(report.damaged, [lingering.as_str()], "{report:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_record_stays_refused_after_the_tombstone_before_it() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"good").await.expect(200);
    rig.put(&signer, BUCKET, "j", b"good").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "k").await.expect(204);
    tick(&rig);
    let mut lost = Vec::new();
    for key in ["j", "k"] {
        rig.put(&signer, BUCKET, key, b"lost").await.expect(200);
        let (generation, extents) = rig.live(&bucket, key).await.unwrap();
        for x in &extents {
            assert!(rig.bridge.safety.lose(&x.id.safety_key()));
            let plan = velmora_bridge::recovery::article_key(&x.id);
            rig.bridge.safety.lose(&plan);
        }
        lost.push(RecordRef {
            id: generation.id.as_str().to_owned(),
            bucket: BUCKET.to_owned(),
            key: key.to_owned(),
        });
    }
    lost.sort();

    wipe(&rig);
    for _ in 0..3 {
        let (mut report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        report.damaged_unpublished.sort();
        assert_eq!(report.damaged_unpublished, lost, "{report:?}");
        assert_eq!(report.damaged_total, 0, "{report:?}");
        assert_eq!(live_ids(&rig).len(), 1, "only `j` is live");
    }
    let signer = reissue_key(&rig).await;
    get(&rig, &signer, "k").await.expect(404);
    assert_eq!(get(&rig, &signer, "j").await.expect(200).body, b"good");

    tick(&rig);
    rig.put(&signer, BUCKET, "k", b"again").await.expect(200);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    let on = |key: &str| lost.iter().find(|r| r.key == key).cloned().unwrap();
    assert_eq!(report.damaged_unpublished, [on("j")], "only `j` is left");
    wipe(&rig);
    let (mut report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    report.damaged_unpublished.sort();
    assert_eq!(report.damaged_unpublished, lost, "{report:?}");
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"again");
    let (again, _) = rig.live(&bucket, "k").await.unwrap();
    assert!(again.id.as_str() > on("k").id.as_str());
    tick(&rig);
    delete(&rig, &signer, "k").await.expect(204);
    let (mut report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    report.damaged_unpublished.sort();
    assert_eq!(report.damaged_unpublished, lost, "`k` is listed again");
    get(&rig, &signer, "k").await.expect(404);

    rig.bridge.clock.advance_ms(-1500);
    for key in ["j", "k"] {
        rig.put(&signer, BUCKET, key, b"new").await.expect(200);
        let (new, _) = rig.live(&bucket, key).await.unwrap();
        assert!(
            new.id.as_str() > lost[1].id.as_str(),
            "{new:?} after {lost:?}"
        );
        delete(&rig, &signer, key).await.expect(204);
        let newest = tombstones(&rig).into_iter().max().unwrap();
        assert!(&newest["m/del/".len()..] > new.id.as_str(), "{newest}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_packed_plan_does_not_replace_a_good_object() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "big", b"good").await.expect(200);
    let (good, _) = rig.live(&bucket, "big").await.unwrap();
    tick(&rig);
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    tick(&rig);

    rig.bridge.safety.fail_record_deletes.set(3);
    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::NotApplied));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    let lingering = records(&rig).into_iter().max().unwrap()["m/".len()..].to_owned();
    assert!(lingering.as_str() > good.id.as_str());
    let parts: Vec<String> = fixture_texts(
        &rig,
        "SELECT id FROM extents WHERE generation_id IS NULL ORDER BY id",
    );
    assert_eq!(parts.len(), 2);
    for part in &parts {
        let id = velmora_bridge::ExtentId::new(part.clone());
        assert!(rig.bridge.safety.lose(&id.safety_key()));
    }

    wipe(&rig);
    replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    let db = &rig.bridge.catalog.sql.inner;
    sql(&rig, db.fixture(
        "UPDATE extents SET plan = x'ff', article_count = 1 WHERE generation_id IS NULL",
        "UPDATE extents SET plan = decode('ff','hex'), article_count = 1 WHERE generation_id IS NULL",
    ));
    let stored = db.fixture(
        "extents WHERE hex(plan) = 'FF' AND safety_state = 'deleted'",
        "extents WHERE encode(plan,'hex') = 'ff' AND safety_state = 'deleted'",
    );
    assert_eq!(rig.count(stored), 2);
    let names: Vec<String> = parts.iter().map(|id| format!("m/art/{id}")).collect();

    for _ in 0..2 {
        let (mut report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(
            report.damaged_unpublished,
            [RecordRef {
                id: lingering.clone(),
                bucket: BUCKET.to_owned(),
                key: "big".to_owned(),
            }],
            "{report:?}"
        );
        report.unreadable.sort();
        assert_eq!(report.unreadable, names, "{report:?}");
        assert_eq!(live_ids(&rig), [good.id.as_str()]);
        assert_eq!(rig.count(stored), 2, "the values stay as they are");
    }
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, b"good");
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_packed_plan_alone_keeps_no_object_from_its_key() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "big", b"good").await.expect(200);
    let (good, _) = rig.live(&bucket, "big").await.unwrap();
    tick(&rig);
    let (id, etags, body) = two_parts(&rig, &signer, "big").await;
    tick(&rig);
    rig.bridge.safety.fail_record_deletes.set(3);
    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::NotApplied));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    let lingering = records(&rig).into_iter().max().unwrap()["m/".len()..].to_owned();
    assert!(lingering.as_str() > good.id.as_str());
    let mut damaged: Vec<String> = fixture_texts(
        &rig,
        "SELECT id FROM extents WHERE generation_id IS NULL ORDER BY id",
    );
    assert_eq!(damaged.len(), 2);
    tick(&rig);
    rig.put(&signer, BUCKET, "solo", b"solo").await.expect(200);
    let (solo, lost) = rig.live(&bucket, "solo").await.unwrap();
    assert!(rig.bridge.safety.lose(&lost[0].id.safety_key()));
    let lost = lost[0].id.as_str().to_owned();
    damaged.push(lost.clone());

    wipe(&rig);
    let ids = damaged
        .iter()
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let sqlite = format!("CREATE TRIGGER damage AFTER INSERT ON extents WHEN NEW.id IN ({ids}) BEGIN \
                          UPDATE extents SET plan = x'ff', article_count = 1 WHERE id = NEW.id; END;");
    let postgres = format!("CREATE FUNCTION damage_plan() RETURNS trigger LANGUAGE plpgsql AS $$ \
                            BEGIN NEW.plan := decode('ff','hex'); NEW.article_count := 1; RETURN NEW; END $$; \
                            CREATE TRIGGER damage BEFORE INSERT ON extents FOR EACH ROW \
                            WHEN (NEW.id IN ({ids})) EXECUTE FUNCTION damage_plan();");
    sql(
        &rig,
        rig.bridge.catalog.sql.inner.fixture(&sqlite, &postgres),
    );
    let mut names: Vec<String> = damaged.iter().map(|id| format!("m/art/{id}")).collect();
    names.sort();

    for pass in 0..2 {
        let (mut report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert!(report.damaged_unpublished.is_empty(), "{report:?}");
        if pass == 1 {
            report.unreadable.sort();
            assert_eq!(report.unreadable, names, "{report:?}");
        }
        assert_eq!(live_ids(&rig), [lingering.as_str(), solo.id.as_str()]);
        let bad_plan = rig
            .bridge
            .catalog
            .sql
            .inner
            .fixture("hex(plan) = 'FF'", "encode(plan, 'hex') = 'ff'");
        assert_eq!(rig.count(&format!("extents WHERE {bad_plan}")), 3);
        assert_eq!(
            rig.count(&format!(
                "extents WHERE {bad_plan} AND safety_state = 'deleted'"
            )),
            1
        );
        assert_eq!(
            rig.count(&format!(
                "extents WHERE id = '{lost}' AND safety_state = 'deleted'"
            )),
            1
        );
    }
    let signer = reissue_key(&rig).await;
    assert!(get(&rig, &signer, "big").await.expect(200).body == body);
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_article_plan_does_not_stop_the_replay() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "one", b"one").await.expect(200);
    let (_, extents) = rig.live(&bucket, "one").await.unwrap();
    tick(&rig);
    rig.put(&signer, BUCKET, "two", b"two").await.expect(200);

    let torn = format!("m/art/{}", extents[0].id.as_str());
    let garbage = b"not a sealed record".to_vec();
    let digest = sha256(&garbage);
    let meta = BlobMeta {
        bucket: &bucket.id,
        extent: &extents[0].id,
        cipher_sha256: &digest,
    };
    rig.bridge
        .safety
        .inner
        .put(&torn, garbage, &meta)
        .await
        .unwrap();

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.published, 2, "{report:?}");
    assert_eq!(report.unreadable, [torn]);
    assert_eq!(report.article_plans, 0);
    assert_eq!(report.damaged_total, 0);

    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "one").await.expect(200).body, b"one");
    assert_eq!(get(&rig, &signer, "two").await.expect(200).body, b"two");
}

#[tokio::test(flavor = "current_thread")]
async fn a_packed_plan_that_nothing_replaces_is_named() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "one", b"one").await.expect(200);
    let (_, extents) = rig.live(&bucket, "one").await.unwrap();
    tick(&rig);
    rig.put(&signer, BUCKET, "two", b"two").await.expect(200);
    let id = extents[0].id.as_str();
    let record = format!("m/art/{id}");
    assert!(!rig.bridge.safety.inner.contains(&record));
    let db = &rig.bridge.catalog.sql.inner;
    let plan = db.fixture("x'ff'", "decode('ff','hex')");
    let is_bad = db.fixture("hex(plan) = 'FF'", "encode(plan,'hex') = 'ff'");
    sql(
        &rig,
        &format!("UPDATE extents SET plan = {plan}, article_count = 1 WHERE id = '{id}';"),
    );
    let stored = format!("extents WHERE id = '{id}' AND {is_bad}");
    assert_eq!(rig.count(&stored), 1);
    for _ in 0..2 {
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(report.unreadable, [record.as_str()], "{report:?}");
        assert_eq!(rig.count(&stored), 1, "the value stays as it is");
    }

    let garbage = b"not a sealed record".to_vec();
    let digest = sha256(&garbage);
    let meta = BlobMeta {
        bucket: &bucket.id,
        extent: &extents[0].id,
        cipher_sha256: &digest,
    };
    rig.bridge
        .safety
        .inner
        .put(&record, garbage, &meta)
        .await
        .unwrap();
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.unreadable, [record.as_str()], "{report:?}");
    assert_eq!(rig.count(&stored), 1, "the value stays as it is");
}

#[tokio::test(flavor = "current_thread")]
async fn a_live_generation_with_an_unreadable_packed_plan_is_not_listed_as_kept_back() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "one", b"old").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "one", b"new").await.expect(200);
    let (live, extents) = rig.live(&bucket, "one").await.unwrap();
    let id = extents[0].id.as_str();
    let record = format!("m/art/{id}");
    let db = &rig.bridge.catalog.sql.inner;
    let plan = db.fixture("x'ff'", "decode('ff','hex')");
    let is_bad = db.fixture("hex(plan) = 'FF'", "encode(plan,'hex') = 'ff'");
    sql(
        &rig,
        &format!(
            "UPDATE extents SET plan = {plan}, article_count = 1, safety_state = 'deleted' \
             WHERE id = '{id}';"
        ),
    );
    let stored = format!("extents WHERE id = '{id}' AND {is_bad} AND safety_state = 'deleted'");
    assert_eq!(rig.count("generations WHERE key = 'one'"), 2);
    for _ in 0..2 {
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(report.unreadable, [record.as_str()], "{report:?}");
        assert!(report.damaged_unpublished.is_empty(), "{report:?}");
        assert!(report.unpublishable.is_empty(), "{report:?}");
        assert_eq!(rig.count(&stored), 1, "the extent is as it was");
        assert_eq!(rig.live(&bucket, "one").await.unwrap().0.id, live.id);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_is_bound_to_its_name() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "one", b"one").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "two", b"two").await.expect(200);
    let (one, _) = rig.live(&bucket, "one").await.unwrap();
    let (two, _) = rig.live(&bucket, "two").await.unwrap();
    let (name_one, name_two) = (
        format!("m/{}", one.id.as_str()),
        format!("m/{}", two.id.as_str()),
    );
    let a = rig.bridge.safety.stored(&name_one).unwrap().bytes;
    let b = rig.bridge.safety.stored(&name_two).unwrap().bytes;
    assert!(rig.bridge.safety.corrupt(&name_one, |x| *x = b));
    assert!(rig.bridge.safety.corrupt(&name_two, |x| *x = a));
    let sealed = rig.bridge.safety.stored(&name_one).unwrap().bytes;
    for word in [&b"vault"[..], b"one", b"two", b"bdk_wrapped"] {
        assert!(!sealed.windows(word.len()).any(|w| w == word));
    }

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.published, 0);
    assert_eq!(report.unreadable, [name_one, name_two]);
    assert_eq!(rig.count("generations"), 0);
}

async fn admin(rig: &Rig, path: &str, body: Value) -> Resp {
    let mut req = Req {
        method: Method::Post,
        target: format!("/_admin{path}"),
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    };
    req.set_header("host", HOST);
    req.set_header("content-length", &req.body.len().to_string());
    req.set_header(
        "authorization",
        &format!("Bearer {}", rig.bridge.cfg.admin_token.expose()),
    );
    rig.send(req).await
}

#[tokio::test(flavor = "current_thread")]
async fn restore_route_refuses_to_replay_an_incomplete_import() {
    let mut cfg = config(Vec::new());
    cfg.maintenance = Maintenance::Restore;
    let restoring = rig_with_selected(NoNntp, cfg);
    sql(&restoring, "CREATE TABLE _velmora_import_incomplete (phase TEXT NOT NULL); INSERT INTO _velmora_import_incomplete VALUES ('loading')");
    let before = restore_state(&restoring);
    let body = json!({ "since_ms": 0 });
    for phase in ["loading", "verify", "mismatch"] {
        fixture_rows(
            &restoring.bridge.catalog.sql,
            "UPDATE _velmora_import_incomplete SET phase = ?1",
            &[SqlValue::Text(phase.into())],
        );
        let refused = admin(&restoring, "/restore", body.clone()).await;
        refused.expect(409);
        assert!(refused.text().contains("CatalogueImportIncomplete"));
        assert_eq!(restore_state(&restoring), before);
    }

    sql(&restoring, "DROP TABLE _velmora_import_incomplete");
    admin(&restoring, "/restore", body).await.expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn restore_route_runs_only_in_maintenance() {
    let serving = rig_selected();
    let (_, signer) = serving.standard(BUCKET).await;
    serving.put(&signer, BUCKET, "a", b"a").await.expect(200);
    tick(&serving);
    serving.put(&signer, BUCKET, "b", b"b").await.expect(200);
    tick(&serving);
    delete(&serving, &signer, "b").await.expect(204);

    let refused = admin(&serving, "/restore", json!({ "since_ms": 0 })).await;
    refused.expect(409);
    assert!(refused.text().contains("NotInMaintenance"));

    let mut cfg = config(Vec::new());
    cfg.maintenance = Maintenance::Restore;
    let restoring = rig_with_selected(NoNntp, cfg);
    for key in serving.bridge.safety.keys() {
        let blob = serving.bridge.safety.stored(&key).unwrap();
        let meta = BlobMeta {
            bucket: &blob.bucket,
            extent: &blob.extent,
            cipher_sha256: &blob.cipher_sha256,
        };
        restoring
            .bridge
            .safety
            .put(&key, blob.bytes.clone(), &meta)
            .await
            .unwrap();
    }

    let mut req = Req {
        method: Method::Post,
        target: "/_admin/restore".to_string(),
        headers: Vec::new(),
        body: b"{\"since_ms\":0}".to_vec(),
    };
    req.set_header("host", HOST);
    req.set_header("content-length", "14");
    restoring.send(req).await.expect(401);
    for bad in [
        json!({}),
        json!({ "since_ms": -1 }),
        json!({ "since_ms": 0, "margin_ms": -1 }),
        json!({ "since_ms": 0, "cursor": { "since_ms": 0, "phase": "manifests", "after": "", "extent": 0 } }),
        json!({ "since_ms": 0, "other": 1 }),
    ] {
        let r = admin(&restoring, "/restore", bad.clone()).await;
        assert_eq!(r.status, 400, "{bad}: {}", r.text());
    }

    let mut body = json!({ "since_ms": 0 });
    let mut passed = Value::Null;
    let (mut published, mut deleted, mut calls) = (0, 0, 0);
    loop {
        calls += 1;
        let r = admin(&restoring, "/restore", body).await;
        r.expect(200);
        let report: Value = serde_json::from_slice(&r.body).unwrap();
        published += report["published"].as_u64().unwrap();
        deleted += report["deleted"].as_u64().unwrap();
        assert!(!r.text().contains("\"key\""));
        if report["next"].is_null() {
            assert_eq!(report["damaged_total"], 0);
            assert_eq!(report["unchecked_total"], 0);
            break;
        }
        assert_eq!(report.get("unchecked_total"), None);
        assert_eq!(restore_state(&restoring), ["replaying"]);
        body = json!({ "cursor": report["next"] });
        if passed.is_null() {
            passed = body.clone();
        }
    }
    assert_eq!(restore_state(&restoring), ["complete"]);
    assert_eq!((published, deleted, calls), (2, 1, 3));

    let late = admin(&restoring, "/restore", passed).await;
    let late: Value = serde_json::from_slice(&late.expect(200).body).unwrap();
    assert_eq!(late["next"], Value::Null);
    assert_eq!(late.get("unchecked_total"), None, "it counted nothing");

    let first = admin(&restoring, "/restore", json!({ "since_ms": 0 })).await;
    first.expect(200);
    let first: Value = serde_json::from_slice(&first.body).unwrap();
    let second = admin(&restoring, "/restore", json!({ "since_ms": 0 })).await;
    second.expect(200);
    let second: Value = serde_json::from_slice(&second.body).unwrap();
    assert_ne!(first["next"]["run_ms"], second["next"]["run_ms"]);
    let finish = |mut body: Value| {
        let restoring = &restoring;
        async move {
            loop {
                let r = admin(restoring, "/restore", body).await;
                if r.status != 200 {
                    return r.status;
                }
                let report: Value = serde_json::from_slice(&r.body).unwrap();
                if report["next"].is_null() {
                    return 200;
                }
                body = json!({ "cursor": report["next"] });
            }
        }
    };
    assert_eq!(finish(json!({ "cursor": first["next"] })).await, 409);
    assert_eq!(restore_state(&restoring), ["replaying"]);
    assert_eq!(finish(json!({ "cursor": second["next"] })).await, 200);
    assert_eq!(restore_state(&restoring), ["complete"]);
    assert_eq!(restoring.count("objects"), 1);
    assert_eq!(restoring.count("generations"), 2);

    let signer = reissue_key(&restoring).await;
    let put = restoring.put(&signer, BUCKET, "c", b"c").await;
    assert_eq!(put.status, 503, "{}", put.text());
}

async fn replay_answers_the_same(rig: &Rig, signer: &Signer, keys: &[&str]) {
    let mut before = Vec::new();
    for key in keys {
        let got = get(rig, signer, key).await;
        before.push((got.status, got.body.clone()));
    }
    wipe(rig);
    let (report, _) = replay(rig, UnixMs(0), ReplayLimits::default()).await;
    assert!(
        report.unpublishable.is_empty() && report.unreadable.is_empty(),
        "{report:?}"
    );
    let signer = reissue_key(rig).await;
    for (key, (status, body)) in keys.iter().zip(before) {
        let got = get(rig, &signer, key).await;
        assert_eq!(got.status, status, "{key} after the replay");
        if status == 200 {
            assert_eq!(got.body, body, "{key} after the replay");
        }
    }
}

fn live_ids(rig: &Rig) -> Vec<String> {
    fixture_texts(rig, "SELECT generation_id FROM objects ORDER BY key")
}

#[tokio::test(flavor = "current_thread")]
async fn an_overwrite_from_a_slow_clock_stays_on_top_in_a_replay() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    let v1 = live_ids(&rig).remove(0);
    rig.bridge.clock.advance_ms(-500);
    rig.put(&signer, BUCKET, "k", b"v2").await.expect(200);
    let v2 = live_ids(&rig).remove(0);
    assert!(v2 > v1, "{v2} sorts after {v1}");
    assert_eq!(
        records(&rig)
            .iter()
            .filter(|r| r.starts_with(GENERATION_PREFIX))
            .count(),
        2
    );
    rig.bridge.clock.advance_ms(2000);
    assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"v2");
    replay_answers_the_same(&rig, &signer, &["k"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_after_a_delete_sorts_after_the_tombstone() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    rig.bridge.clock.advance_ms(-500);
    delete(&rig, &signer, "k").await.expect(204);
    let tombstone = records(&rig)
        .into_iter()
        .find_map(|r| r.strip_prefix(TOMBSTONE_PREFIX).map(str::to_owned))
        .unwrap();
    rig.bridge.clock.advance_ms(100);
    rig.put(&signer, BUCKET, "k", b"v2").await.expect(200);
    let v2 = live_ids(&rig).remove(0);
    assert!(v2 > tombstone, "{v2} sorts after {tombstone}");
    assert_eq!(rig.count("key_floors"), 0);
    rig.bridge.clock.advance_ms(2000);
    replay_answers_the_same(&rig, &signer, &["k"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn writes_in_one_millisecond_replay_in_commit_order() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let keys: Vec<String> = (0..12).map(|i| format!("k{i}")).collect();
    for key in &keys {
        rig.put(&signer, BUCKET, key, b"v1").await.expect(200);
        rig.put(&signer, BUCKET, key, b"v2").await.expect(200);
        rig.put(&signer, BUCKET, key, b"v3").await.expect(200);
    }
    rig.put(&signer, BUCKET, "gone", b"v1").await.expect(200);
    delete(&rig, &signer, "gone").await.expect(204);
    rig.put(&signer, BUCKET, "back", b"v1").await.expect(200);
    delete(&rig, &signer, "back").await.expect(204);
    rig.put(&signer, BUCKET, "back", b"v2").await.expect(200);
    delete(&rig, &signer, "back").await.expect(204);
    rig.put(&signer, BUCKET, "back", b"v3").await.expect(200);
    assert_eq!(get(&rig, &signer, "gone").await.status, 404);
    assert_eq!(get(&rig, &signer, "back").await.expect(200).body, b"v3");
    assert_eq!(rig.count("key_floors"), 1, "only the deleted key has one");

    let mut all: Vec<&str> = keys.iter().map(String::as_str).collect();
    all.extend(["gone", "back"]);
    for key in &keys {
        assert_eq!(get(&rig, &signer, key).await.expect(200).body, b"v3");
    }
    tick(&rig);
    replay_answers_the_same(&rig, &signer, &all).await;
    assert_eq!(rig.count("key_floors"), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn a_complete_from_a_slow_clock_stays_on_top_in_a_replay() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "big").await;
    let first = pattern(3, 5 * MIB);
    let last = pattern(4, 1024);
    let etags = vec![
        upload_part(&rig, &signer, "big", &id, 1, &first).await,
        upload_part(&rig, &signer, "big", &id, 2, &last).await,
    ];
    tick(&rig);
    rig.put(&signer, BUCKET, "big", b"small").await.expect(200);
    let put = live_ids(&rig).remove(0);
    rig.bridge.clock.advance_ms(-500);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    let completed = live_ids(&rig).remove(0);
    assert!(completed > put, "{completed} sorts after {put}");
    rig.bridge.clock.advance_ms(2000);
    assert_eq!(
        get(&rig, &signer, "big").await.expect(200).body,
        [first, last].concat()
    );
    replay_answers_the_same(&rig, &signer, &["big"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_abort_after_the_replay_of_its_complete_harms_nothing() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "big").await;
    let first = pattern(3, 5 * MIB);
    let last = pattern(4, 1024);
    let etags = vec![
        upload_part(&rig, &signer, "big", &id, 1, &first).await,
        upload_part(&rig, &signer, "big", &id, 2, &last).await,
    ];
    tick(&rig);
    export(&rig);
    let exported_at = rig.now();
    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    tick(&rig);
    wipe(&rig);
    import(&rig);
    let (report, _) = replay(&rig, exported_at, ReplayLimits::default()).await;
    assert_eq!(report.published, 1, "{report:?}");
    assert!(report.unpublishable.is_empty(), "{report:?}");
    let whole = [first, last].concat();
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);

    rig.call(
        &signer,
        Method::Delete,
        &path(BUCKET, "big"),
        &[("uploadId", id.as_str())],
        &[],
        b"",
    )
    .await;
    let collected: i64 = fixture_int(
        &fixture_row(
            &rig.bridge.catalog.sql,
            "SELECT COUNT(*) FROM gc WHERE extent_id IN (SELECT e.id FROM extents e \
               JOIN objects o ON o.generation_id = e.generation_id)",
            &[],
        )[0],
    );
    assert_eq!(collected, 0);
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
}

async fn abort(rig: &Rig, signer: &Signer, key: &str, id: &str) -> Resp {
    rig.call(
        signer,
        Method::Delete,
        &path(BUCKET, key),
        &[("uploadId", id)],
        &[],
        b"",
    )
    .await
}

async fn two_parts(rig: &Rig, signer: &Signer, key: &str) -> (String, Vec<String>, Vec<u8>) {
    let id = create_upload(rig, signer, key).await;
    let first = pattern(5, 5 * MIB);
    let last = pattern(6, 1024);
    let etags = vec![
        upload_part(rig, signer, key, &id, 1, &first).await,
        upload_part(rig, signer, key, &id, 2, &last).await,
    ];
    (id, etags, [first, last].concat())
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_complete_that_is_then_aborted_does_not_come_back() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig);
    tick(&rig);

    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::NotApplied));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    assert_eq!(records(&rig), before);
    get(&rig, &signer, "big").await.expect(404);

    tick(&rig);
    abort(&rig, &signer, "big", &id).await.expect(204);
    tick(&rig);
    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.published, 0, "{report:?}");
    let generations: i64 = fixture_int(
        &fixture_row(
            &rig.bridge.catalog.sql,
            "SELECT COUNT(*) FROM generations",
            &[],
        )[0],
    );
    assert_eq!(generations, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn the_record_of_a_failed_complete_is_deleted_again_when_the_store_fails() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig);
    tick(&rig);

    let fail = |deletes: u32| {
        rig.bridge.safety.fail_record_deletes.set(deletes);
        rig.bridge
            .catalog
            .sql
            .fail_publish
            .set(Some(PublishFault::NotApplied));
    };
    fail(2);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    assert_eq!(records(&rig), before);
    assert_eq!(rig.bridge.safety.fail_record_deletes.get(), 0);

    tick(&rig);
    fail(3);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    assert_eq!(records(&rig).len(), before.len() + 1);
    assert_eq!(rig.bridge.safety.fail_record_deletes.get(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_complete_can_be_sent_again() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, whole) = two_parts(&rig, &signer, "big").await;
    tick(&rig);
    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::NotApplied));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
    tick(&rig);
    replay_answers_the_same(&rig, &signer, &["big"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_complete_that_applied_without_an_answer_keeps_its_record() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, whole) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig).len();
    tick(&rig);

    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::Applied));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    assert_eq!(records(&rig).len(), before + 1);
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
    tick(&rig);
    replay_answers_the_same(&rig, &signer, &["big"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn two_records_of_one_object_are_not_reported_as_a_loss() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, whole) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig).len();
    tick(&rig);

    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::Down));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    assert_eq!(records(&rig).len(), before + 2);
    tick(&rig);

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.published, report.duplicate), (2, 0), "{report:?}");
    assert!(report.unpublishable.is_empty(), "{report:?}");
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
}

/// D1 charges a batch that did not commit in full, and can answer the
/// statements after a large one with "overloaded" for some seconds. The
/// fence of Complete is the first of them: it settles nothing then, so
/// the record of the attempt stays and the upload stays open.
#[tokio::test(flavor = "current_thread")]
async fn an_overloaded_catalogue_after_a_failed_complete_keeps_the_record() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, whole) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig).len();
    tick(&rig);

    let sql = &rig.bridge.catalog.sql;
    sql.fail_publish.set(Some(PublishFault::Overloaded(1_000)));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    assert!(sql.overloaded.get() < 1_000, "the fence was sent");
    sql.overloaded.set(0);
    assert_eq!(records(&rig).len(), before + 1);
    get(&rig, &signer, "big").await.expect(404);
    let row = fixture_row(sql, "SELECT state, revision FROM uploads", &[]);
    let (state, revision) = (fixture_text(&row[0]), fixture_int(&row[1]));
    assert_eq!((state.as_str(), revision), ("open", 2));

    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    assert_eq!(records(&rig).len(), before + 2);
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
    tick(&rig);

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.published, report.duplicate), (2, 0), "{report:?}");
    assert!(report.unpublishable.is_empty(), "{report:?}");
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
}

#[tokio::test(flavor = "current_thread")]
async fn an_overloaded_catalogue_after_a_refused_complete_keeps_the_record() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, whole) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig).len();
    tick(&rig);

    let sql = &rig.bridge.catalog.sql;
    sql.fail_publish
        .set(Some(PublishFault::RefusedOverloaded(1_000)));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    assert!(sql.overloaded.get() < 999);
    sql.overloaded.set(0);
    assert_eq!(records(&rig).len(), before + 1);
    get(&rig, &signer, "big").await.expect(404);
    let staged: i64 = fixture_int(
        &fixture_row(
            sql,
            "SELECT COUNT(*) FROM extents WHERE state = 'staged' AND generation_id IS NULL",
            &[],
        )[0],
    );
    assert_eq!(staged, 2);

    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    assert_eq!(records(&rig).len(), before + 2);
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
    tick(&rig);
    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.published, report.duplicate), (2, 0), "{report:?}");
    assert!(report.unpublishable.is_empty(), "{report:?}");
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_complete_drops_its_record_once_the_catalogue_answers() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig).len();
    tick(&rig);

    let sql = &rig.bridge.catalog.sql;
    sql.fail_publish
        .set(Some(PublishFault::RefusedOverloaded(1)));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(400);
    assert_eq!(sql.overloaded.get(), 0);
    assert_eq!(records(&rig).len(), before);
    get(&rig, &signer, "big").await.expect(404);

    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    assert_eq!(records(&rig).len(), before + 1);
    tick(&rig);
    replay_answers_the_same(&rig, &signer, &["big"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_delete_between_two_records_of_one_object_does_not_remove_it() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "big", b"first").await.expect(200);
    tick(&rig);
    let (id, etags, whole) = two_parts(&rig, &signer, "big").await;
    tick(&rig);
    rig.bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::Down));
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(500);
    tick(&rig);
    delete(&rig, &signer, "big").await.expect(204);
    tick(&rig);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    tick(&rig);
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
    let live = fixture_text(
        &fixture_row(
            &rig.bridge.catalog.sql,
            "SELECT generation_id FROM objects",
            &[],
        )[0],
    );

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.published, report.duplicate), (3, 0), "{report:?}");
    assert_eq!((report.tombstones, report.deleted), (1, 0), "{report:?}");
    assert!(report.unpublishable.is_empty(), "{report:?}");
    let signer = reissue_key(&rig).await;
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
    let row = fixture_row(&rig.bridge.catalog.sql, "SELECT (SELECT generation_id FROM objects), (SELECT COUNT(*) FROM generations WHERE state = 'live')", &[]);
    let (restored, generations) = (fixture_text(&row[0]), fixture_int(&row[1]));
    assert_eq!((restored, generations), (live, 1));

    let (again, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((again.published, again.deleted), (0, 0), "{again:?}");
    assert_eq!(get(&rig, &signer, "big").await.expect(200).body, whole);
}

#[tokio::test(flavor = "current_thread")]
async fn records_of_a_bucket_whose_name_is_taken_are_reported_and_skipped() {
    let rig = rig_selected();
    let (old, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "b", b"two").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "b").await.expect(204);
    tick(&rig);
    wipe(&rig);

    let mut new = rig.bucket("vault-again", true).await;
    assert_ne!(new.id, old.id);
    sql(
        &rig,
        "UPDATE buckets SET name = 'vault' WHERE name = 'vault-again'",
    );
    new.name = BUCKET.to_string();
    let signer = rig.key(AKID, secret(), KeyStatus::Active).await;
    rig.grant(AKID, &new, Perm::Rw).await;
    rig.put(&signer, BUCKET, "c", b"three").await.expect(200);
    tick(&rig);

    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.other_bucket_total, 2, "{report:?}");
    assert_eq!(report.other_bucket.len(), 2, "{report:?}");
    assert_eq!((report.published, report.present), (0, 1), "{report:?}");
    assert!(report.unpublishable.is_empty(), "{report:?}");
    get(&rig, &signer, "a").await.expect(404);
    assert_eq!(get(&rig, &signer, "c").await.expect(200).body, b"three");
}

fn restore_state(rig: &Rig) -> Vec<String> {
    fixture_texts(rig, "SELECT state FROM restore_state")
}

#[tokio::test(flavor = "current_thread")]
async fn an_unfinished_replay_refuses_writes_without_maintenance() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig);

    let run = rig
        .bridge
        .catalog
        .restore_begin(UnixMs(0), rig.now())
        .await
        .unwrap()
        .unwrap();
    rig.put(&signer, BUCKET, "a", b"two").await.expect(503);
    rig.put(&signer, BUCKET, "new", b"new").await.expect(503);
    delete(&rig, &signer, "a").await.expect(503);
    copy(&rig, &signer, "a", "copy").await.expect(503);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(503);
    let r = rig
        .call(
            &signer,
            Method::Post,
            &path(BUCKET, "other"),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    assert_eq!(r.status, 503, "{}", r.text());
    assert_eq!(records(&rig), before);
    assert_eq!(get(&rig, &signer, "a").await.expect(200).body, b"one");

    admin(&rig, "/buckets", json!({ "name": "second" }))
        .await
        .expect(503);
    admin(&rig, "/evict/vault/a?include_safety=1", json!({}))
        .await
        .expect(503);
    let outbox = || -> (String, String, String, i64) {
        let row = fixture_row(&rig.bridge.catalog.sql, "SELECT extent_id, generation_id, stage, attempts FROM outbox ORDER BY extent_id LIMIT 1", &[]);
        (
            fixture_text(&row[0]),
            fixture_text(&row[1]),
            fixture_text(&row[2]),
            fixture_int(&row[3]),
        )
    };
    let row = outbox();
    assert_eq!(row.2, "post");
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: ExtentId::new(row.0.clone()),
        generation: GenerationId::new(row.1.clone()),
        stage: OutboxStage::Post,
    };
    assert_eq!(rig.bridge.run_job(&job).await, JobOutcome::Ack);
    assert_eq!(outbox(), row);
    assert_eq!(
        rig.bridge.dispatch().await.unwrap(),
        DispatchReport::default()
    );
    assert_eq!(rig.count("buckets"), 1);

    assert!(!rig
        .bridge
        .catalog
        .restore_finish(
            UnixMs(run.0 - 1),
            rig.now(),
            0,
            stamp_seen(&rig).await,
            "main"
        )
        .await
        .unwrap());
    assert_eq!(restore_state(&rig), ["replaying"]);
    assert!(rig
        .bridge
        .catalog
        .restore_finish(run, rig.now(), 0, stamp_seen(&rig).await, "main")
        .await
        .unwrap());
    assert_eq!(restore_state(&rig), ["complete"]);
    assert!(rig.bridge.dispatch().await.unwrap().permits_seeded);
    rig.put(&signer, BUCKET, "a", b"two").await.expect(200);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);

    let second = rig
        .bridge
        .catalog
        .restore_begin(UnixMs(5), rig.now())
        .await
        .unwrap()
        .unwrap();
    assert!(second > run);
    assert_eq!(restore_state(&rig), ["replaying"]);
    rig.put(&signer, BUCKET, "a", b"three").await.expect(503);
}

#[tokio::test(flavor = "current_thread")]
async fn the_runbook_statement_closes_a_restored_catalogue() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
    let arm = || arm_restore_fixture(&rig);
    let catalog = &rig.bridge.catalog;

    arm();
    assert_eq!(restore_state(&rig), ["replaying"]);
    rig.put(&signer, BUCKET, "a", b"two").await.expect(503);
    delete(&rig, &signer, "a").await.expect(503);
    assert_eq!(get(&rig, &signer, "a").await.expect(200).body, b"one");
    arm();
    rig.put(&signer, BUCKET, "a", b"two").await.expect(503);

    let run = catalog
        .restore_begin(UnixMs(0), rig.now())
        .await
        .unwrap()
        .unwrap();
    let mut next = Some(ReplayCursor {
        run_ms: run.0,
        ..ReplayCursor::start(UnixMs(0))
    });
    while let Some(at) = next {
        next = rig.bridge.replay_step(at).await.unwrap().next;
    }
    assert!(catalog
        .restore_finish(run, rig.now(), 0, stamp_seen(&rig).await, "main")
        .await
        .unwrap());
    rig.put(&signer, BUCKET, "a", b"two").await.expect(200);

    arm();
    assert_eq!(restore_state(&rig), ["replaying"]);
    rig.put(&signer, BUCKET, "a", b"three").await.expect(503);
    assert_eq!(catalog.restore_progress(run).await.unwrap(), None);
    assert!(!catalog
        .restore_finish(run, rig.now(), 0, stamp_seen(&rig).await, "main")
        .await
        .unwrap());
    assert_eq!(restore_state(&rig), ["replaying"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_starts_after_the_gate_refuses_the_commit() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    let before = records(&rig);
    let live = live_ids(&rig);

    let arm = || {
        let bridge = rig.bridge.clone();
        let hook = move |_: &str| {
            bridge.catalog.sql.inner.fixture_script("INSERT INTO restore_state(id,state,since_ms,started_at) VALUES (1,'replaying',0,1)").unwrap();
        };
        rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    };
    let disarm = || {
        assert_eq!(restore_state(&rig), ["replaying"], "the hook ran");
        sql(&rig, "DELETE FROM restore_state");
    };

    arm();
    rig.put(&signer, BUCKET, "a", b"two")
        .await
        .expect_writes_refused();
    disarm();
    arm();
    rig.put(&signer, BUCKET, "new", b"new")
        .await
        .expect_writes_refused();
    disarm();
    arm();
    copy(&rig, &signer, "a", "copy")
        .await
        .expect_writes_refused();
    disarm();
    arm();
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(503);
    disarm();
    assert_eq!(live_ids(&rig), live);
    assert_eq!(records(&rig), before);

    arm();
    delete(&rig, &signer, "a").await.expect_writes_refused();
    disarm();
    assert_eq!(live_ids(&rig), live);
    assert_eq!(get(&rig, &signer, "a").await.expect(200).body, b"one");

    rig.put(&signer, BUCKET, "a", b"two").await.expect(200);
    copy(&rig, &signer, "a", "copy").await.expect(200);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect(200);
    delete(&rig, &signer, "a").await.expect(204);
    get(&rig, &signer, "a").await.expect(404);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cursor_ahead_of_the_replay_is_refused() {
    let serving = rig_selected();
    let (_, signer) = serving.standard(BUCKET).await;
    serving.put(&signer, BUCKET, "a", b"a").await.expect(200);
    tick(&serving);
    serving.put(&signer, BUCKET, "b", b"b").await.expect(200);
    tick(&serving);
    delete(&serving, &signer, "b").await.expect(204);

    let mut cfg = config(Vec::new());
    cfg.maintenance = Maintenance::Restore;
    let restoring = rig_with_selected(NoNntp, cfg);
    for key in serving.bridge.safety.keys() {
        let blob = serving.bridge.safety.stored(&key).unwrap();
        let meta = BlobMeta {
            bucket: &blob.bucket,
            extent: &blob.extent,
            cipher_sha256: &blob.cipher_sha256,
        };
        restoring
            .bridge
            .safety
            .put(&key, blob.bytes.clone(), &meta)
            .await
            .unwrap();
    }
    let step = |body: Value| {
        let restoring = &restoring;
        async move {
            let r = admin(restoring, "/restore", body).await;
            let report: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
            (r.status, report)
        }
    };

    let (status, first) = step(json!({ "since_ms": 0, "margin_ms": 0 })).await;
    assert_eq!(status, 200);
    let next = first["next"].clone();
    assert_eq!(next["phase"], "tombstones");
    let with = |field: &str, value: Value| {
        let mut cursor = next.clone();
        cursor[field] = value;
        json!({ "cursor": cursor })
    };
    for ahead in [
        with("phase", json!("held")),
        with("after", json!("m/del/zzzz")),
        with("extent", json!(1)),
        with("since_ms", json!(1)),
    ] {
        let (status, _) = step(ahead.clone()).await;
        assert_eq!(status, 400, "{ahead}");
        assert_eq!(restore_state(&restoring), ["replaying"]);
    }
    assert_eq!(restoring.count("objects"), 2);
    let (status, _) = step(with("run_ms", json!(1))).await;
    assert_eq!(status, 409);

    let behind = json!({ "cursor": {
        "since_ms": 0, "phase": "manifests", "after": "", "extent": 0,
        "run_ms": next["run_ms"],
    }});
    let (status, again) = step(behind).await;
    assert_eq!(status, 200);
    assert_eq!(again["next"], next);
    assert_eq!(again["published"], 0);
    assert_eq!(again["present"], 2);

    let run = UnixMs(next["run_ms"].as_i64().unwrap());
    let catalog = &restoring.bridge.catalog;
    let reached = catalog.restore_progress(run).await.unwrap().unwrap();
    assert_eq!(reached.reached.as_ref().map(|m| m.phase), Some(1));
    let back = velmora_bridge::replay::ReplayMark {
        phase: 0,
        after: "m/gen/zzzz".into(),
        extent: 9,
    };
    catalog.restore_advance(run, &back, false).await.unwrap();
    assert_eq!(catalog.restore_progress(run).await.unwrap(), Some(reached));

    let mut body = json!({ "cursor": next });
    loop {
        let (status, report) = step(body).await;
        assert_eq!(status, 200);
        if report["next"].is_null() {
            break;
        }
        body = json!({ "cursor": report["next"] });
    }
    assert_eq!(restore_state(&restoring), ["complete"]);
    assert_eq!(restoring.count("objects"), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_pinned_copy_released_after_the_export_is_found() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "old", b"old").await.expect(200);
    let (_, extents) = rig.live(&bucket, "old").await.unwrap();
    tick(&rig);
    rig.put(&signer, BUCKET, "kept", b"kept").await.expect(200);
    tick(&rig);
    export(&rig);
    let exported_at = rig.now();
    tick(&rig);

    for x in &extents {
        rig.bridge
            .safety
            .inner
            .delete(&x.id.safety_key())
            .await
            .unwrap();
    }
    wipe(&rig);
    import(&rig);

    let (report, _) = replay(&rig, exported_at, ReplayLimits::default()).await;
    assert_eq!(report.held_checked, 2, "{report:?}");
    assert_eq!(report.held_missing_total, 1, "{report:?}");
    assert_eq!(report.held_missing, [extents[0].id.as_str()]);
    assert_eq!(report.unchecked_total, Some(1), "{report:?}");

    let (report, _) = replay(
        &rig,
        UnixMs(0),
        ReplayLimits {
            records: 1,
            extents: 1,
        },
    )
    .await;
    assert_eq!(report.held_checked, 1, "{report:?}");
    assert_eq!(report.held_missing_total, 0, "{report:?}");
    assert_eq!(report.safety_missing, 1, "{report:?}");
    assert_eq!(report.unchecked_total, Some(1), "{report:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_held_listing_falls_back_to_point_heads() {
    use velmora_bridge::replay::ReplayPhase;
    let rig = rig_with(NoNntp, read_ahead_config());
    let (bucket, signer) = rig.standard(BUCKET).await;
    for key in ["available", "missing"] {
        rig.put(&signer, BUCKET, key, key.as_bytes())
            .await
            .expect(200);
    }
    let (_, extents) = rig.live(&bucket, "missing").await.unwrap();
    let missing = &extents[0].id;
    rig.bridge.safety.inner.lose(&missing.safety_key());
    rig.bridge.safety.fail_list.set(true);
    let mut cursor = ReplayCursor::start(UnixMs(0));
    cursor.phase = ReplayPhase::Held;
    cursor.after.clear();
    let report = rig.in_replay(rig.bridge.replay_step(cursor)).await.unwrap();
    assert_eq!(report.held_checked, 2);
    assert_eq!(report.held_missing, [missing.as_str()]);
}

#[tokio::test(flavor = "current_thread")]
async fn copies_the_catalogue_does_not_hold_hide_no_missing_one() {
    let rig = rig_with(NoNntp, read_ahead_config());
    let (bucket, signer) = rig.standard(BUCKET).await;
    let mut held = Vec::new();
    for i in 0..12 {
        let key = format!("k{i:02}");
        rig.put(&signer, BUCKET, &key, key.as_bytes())
            .await
            .expect(200);
        let (_, extents) = rig.live(&bucket, &key).await.unwrap();
        held.extend(extents.into_iter().map(|x| x.id));
        tick(&rig);
    }
    held.sort();
    export(&rig);
    let exported_at = rig.now();
    tick(&rig);
    let store = &rig.bridge.safety.inner;
    let sha: [u8; 32] = sha2::Sha256::digest(b"").into();
    let mut strays: Vec<String> = (0..8500).map(|i| format!("x/x_{i:026}")).collect();
    strays.extend(
        held.iter()
            .take(6)
            .map(|id| format!("{}-", id.safety_key())),
    );
    for key in strays.iter().skip(8500) {
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &held[0],
            cipher_sha256: &sha,
        };
        store.put(key, Vec::new(), &meta).await.unwrap();
    }
    let lost = &held[7];
    assert!(store.lose(&lost.safety_key()));
    wipe(&rig);
    import(&rig);

    let (report, _) = replay(&rig, exported_at, ReplayLimits::default()).await;
    assert_eq!(report.held_checked, 12, "{report:?}");
    assert_eq!(report.held_missing, [lost.as_str()]);
    let between: Vec<String> = (0..1500)
        .map(|i| format!("{}-{i:04}", held[5].safety_key()))
        .collect();
    for key in &between {
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &held[0],
            cipher_sha256: &sha,
        };
        store.put(key, Vec::new(), &meta).await.unwrap();
    }
    let copies = |rig: &Rig| {
        let listed = rig.bridge.safety.listed.borrow();
        listed.iter().filter(|p| p.starts_with("x/")).count()
    };
    let lists = copies(&rig);
    let (report, _) = replay(&rig, exported_at, ReplayLimits::default()).await;
    assert_eq!(report.held_checked, 12, "{report:?}");
    assert_eq!(report.held_missing, [lost.as_str()]);
    assert_eq!(copies(&rig) - lists, 2, "two listings");
    for key in strays.iter().take(8500) {
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &held[0],
            cipher_sha256: &sha,
        };
        store.put(key, Vec::new(), &meta).await.unwrap();
    }
    for extents in [1000, 5, 1] {
        let limits = ReplayLimits {
            records: 100,
            extents,
        };
        let (report, _) = replay(&rig, exported_at, limits).await;
        assert_eq!(report.held_checked, 12, "{extents}: {report:?}");
        assert_eq!(report.held_missing_total, 1, "{extents}: {report:?}");
        assert_eq!(report.held_missing, [lost.as_str()], "{extents}");
        assert_eq!(report.unchecked_total, Some(1), "{extents}: {report:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn missing_held_copies_count_live_extents_only_across_pages() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    for key in ["deleted-unpinned", "live-a", "live-b", "retired", "intact"] {
        rig.put(&signer, BUCKET, key, key.as_bytes())
            .await
            .expect(200);
        tick(&rig);
    }
    let ext = |key: &'static str| {
        let rig = &rig;
        let bucket = &bucket;
        async move { rig.live(bucket, key).await.unwrap().1[0].id.clone() }
    };
    let deleted_unpinned = ext("deleted-unpinned").await;
    let live_a = ext("live-a").await;
    let live_b = ext("live-b").await;
    let retired = ext("retired").await;
    // Retire one object before losing its copy: held_missing counts it, unchecked_total does not.
    delete(&rig, &signer, "retired").await.expect(204);
    tick(&rig);
    rig.bridge
        .safety
        .inner
        .delete(&deleted_unpinned.safety_key())
        .await
        .unwrap();
    // Replay from 0 marks deleted-unpinned as safety_state='deleted'.
    let (before, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(before.unchecked_total, Some(1), "{before:?}");

    tick(&rig);
    let point = rig.now();
    tick(&rig);
    for id in [&live_a, &live_b, &retired] {
        rig.bridge
            .safety
            .inner
            .delete(&id.safety_key())
            .await
            .unwrap();
    }
    let limits = ReplayLimits {
        records: 10,
        extents: 1,
    };
    let (report, _) = replay(&rig, point, limits).await;
    assert_eq!(report.held_checked, 4, "{report:?}");
    assert_eq!(report.held_missing_total, 3, "{report:?}");
    assert_eq!(report.unchecked_total, Some(3), "{report:?}");
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % sides
    }
}

const DICE_KEYS: [&str; 4] = ["k0", "k1", "k2", "k3"];

async fn random_write(
    rig: &Rig,
    signer: &Signer,
    dice: &mut Dice,
    n: usize,
    log: &mut Vec<String>,
) {
    match dice.roll(8) {
        0 => rig.bridge.clock.advance_ms(1),
        1 => rig.bridge.clock.advance_ms(-2),
        _ => {}
    }
    let key = DICE_KEYS[dice.roll(4) as usize];
    let body = format!("body {n}");
    let status = match dice.roll(6) {
        0 | 1 => {
            log.push(format!("put {key}"));
            rig.put(signer, BUCKET, key, body.as_bytes()).await.status
        }
        2 => {
            let from = DICE_KEYS[dice.roll(4) as usize];
            log.push(format!("copy {from} -> {key}"));
            let source = format!("/{BUCKET}/{from}");
            let tag = n.to_string();
            let mut headers = vec![("x-amz-copy-source", source.as_str())];
            if from == key || dice.roll(2) == 0 {
                headers.push(("x-amz-metadata-directive", "REPLACE"));
                headers.push(("x-amz-meta-n", tag.as_str()));
            }
            rig.call(signer, Method::Put, &path(BUCKET, key), &[], &headers, b"")
                .await
                .status
        }
        3 | 4 => {
            log.push(format!("delete {key}"));
            delete(rig, signer, key).await.status
        }
        _ => {
            log.push(format!("complete {key}"));
            let id = create_upload(rig, signer, key).await;
            let etag = upload_part(rig, signer, key, &id, 1, body.as_bytes()).await;
            complete(rig, signer, key, &id, &[etag]).await.status
        }
    };
    assert!(matches!(status, 200 | 204 | 404), "{status}: {log:?}");
}

async fn answers(
    rig: &Rig,
    signer: &Signer,
) -> Vec<(u16, Vec<u8>, Option<String>, Option<String>)> {
    let mut all = Vec::new();
    for key in DICE_KEYS {
        let got = get(rig, signer, key).await;
        let live = got.status == 200;
        all.push((
            got.status,
            if live { got.body.clone() } else { Vec::new() },
            got.header("x-amz-meta-n")
                .filter(|_| live)
                .map(str::to_owned),
            got.header("etag").filter(|_| live).map(str::to_owned),
        ));
    }
    all
}

fn recovery_seeds(start: u64, end: u64) -> std::ops::Range<u64> {
    if velmora_bridge::testkit::TestSql::postgres_selected() {
        start..start + 8
    } else {
        start..end
    }
}

#[tokio::test(flavor = "current_thread")]
async fn random_histories_in_one_millisecond_replay_to_the_same_answers() {
    for seed in recovery_seeds(0, 150) {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        let mut dice = Dice(seed);
        let mut log = Vec::new();
        for n in 0..40 {
            random_write(&rig, &signer, &mut dice, n, &mut log).await;
        }
        let before = answers(&rig, &signer).await;
        wipe(&rig);
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert!(
            report.unpublishable.is_empty() && report.unreadable.is_empty(),
            "seed {seed}: {report:?}"
        );
        let signer = reissue_key(&rig).await;
        assert_eq!(answers(&rig, &signer).await, before, "seed {seed}: {log:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn random_histories_across_an_export_replay_to_the_same_answers() {
    for seed in recovery_seeds(1000, 1300) {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        let mut dice = Dice(seed);
        let mut log = Vec::new();
        let cut = 5 + dice.roll(30) as usize;
        for n in 0..cut {
            random_write(&rig, &signer, &mut dice, n, &mut log).await;
        }
        export(&rig);
        let since = rig.now().plus_ms(-1000);
        log.push("export".into());
        for n in cut..40 {
            random_write(&rig, &signer, &mut dice, n, &mut log).await;
        }
        let before = answers(&rig, &signer).await;
        wipe(&rig);
        import(&rig);
        let (report, _) = replay(&rig, since, ReplayLimits::default()).await;
        assert!(
            report.unpublishable.is_empty() && report.unreadable.is_empty(),
            "seed {seed}: {report:?}"
        );
        assert_eq!(answers(&rig, &signer).await, before, "seed {seed}: {log:?}");
    }
}

async fn disarm(rig: &Rig) {
    let sql = &rig.bridge.catalog.sql;
    sql.fail_publish.set(None);
    sql.fail_batches.set(0);
    rig.bridge.safety.fail_record_deletes.set(0);
    let _ = sql.batch(Vec::new()).await;
}

async fn begin_delete(
    rig: &Rig,
    bucket: &BucketId,
    key: &str,
    dice: &mut Dice,
) -> Option<GenerationId> {
    let catalog = &rig.bridge.catalog;
    let seen = match catalog.live_object(bucket, key).await.unwrap() {
        Some((live, _)) => live.id,
        None => catalog.unpublished_floor(bucket, key).await.unwrap()?,
    };
    let newest = catalog.newest_id(bucket, key).await.unwrap();
    let newest = newest.map_or(seen.clone(), |n| n.max(seen));
    let now = rig.now();
    let id = tombstone_id(now, &newest, dice.roll(u64::MAX).to_be_bytes());
    let (safety, kek) = (&rig.bridge.safety, &rig.bridge.kek);
    write_tombstone(catalog, safety, kek, &Layout::flat(), bucket, key, &id, now)
        .await
        .unwrap();
    Some(id)
}

async fn random_faulty_write(
    rig: &Rig,
    signer: &Signer,
    bucket: &BucketId,
    dice: &mut Dice,
    n: usize,
    begun: &mut Vec<(&'static str, GenerationId)>,
    log: &mut Vec<String>,
) {
    disarm(rig).await;
    match dice.roll(8) {
        0 => rig.bridge.clock.advance_ms(1),
        1 => rig.bridge.clock.advance_ms(-2),
        2 => rig.bridge.clock.advance_ms(-40),
        _ => {}
    }
    let key = DICE_KEYS[dice.roll(4) as usize];
    let body = format!("body {n}");
    let op = dice.roll(8);
    let upload = match op {
        7 => {
            let id = create_upload(rig, signer, key).await;
            let etag = upload_part(rig, signer, key, &id, 1, body.as_bytes()).await;
            Some((id, etag))
        }
        _ => None,
    };
    let sql = &rig.bridge.catalog.sql;
    let fault = match dice.roll(10) {
        0 => {
            sql.fail_publish.set(Some(PublishFault::NotApplied));
            "not applied"
        }
        1 => {
            sql.fail_publish.set(Some(PublishFault::Applied));
            "applied"
        }
        2 => {
            sql.fail_publish.set(Some(PublishFault::Down));
            "down"
        }
        3 => {
            sql.fail_publish.set(Some(PublishFault::NotApplied));
            rig.bridge.safety.fail_record_deletes.set(3);
            "not applied, record stays"
        }
        4 => {
            rig.bridge.safety.fail_record_deletes.set(3);
            "record stays"
        }
        5 => {
            sql.fail_batches.set(1 + dice.roll(2) as u32);
            "batch fails"
        }
        _ => "",
    };
    match (op, upload) {
        (0..=2, _) => {
            log.push(format!("put {key} [{fault}]"));
            rig.put(signer, BUCKET, key, body.as_bytes()).await;
        }
        (3, _) => {
            let from = DICE_KEYS[dice.roll(4) as usize];
            log.push(format!("copy {from} -> {key} [{fault}]"));
            let source = format!("/{BUCKET}/{from}");
            let tag = n.to_string();
            let mut headers = vec![("x-amz-copy-source", source.as_str())];
            if from == key || dice.roll(2) == 0 {
                headers.push(("x-amz-metadata-directive", "REPLACE"));
                headers.push(("x-amz-meta-n", tag.as_str()));
            }
            rig.call(signer, Method::Put, &path(BUCKET, key), &[], &headers, b"")
                .await;
        }
        (4, _) => {
            log.push(format!("delete {key} [{fault}]"));
            delete(rig, signer, key).await;
        }
        (5, _) => {
            disarm(rig).await;
            if let Some(id) = begin_delete(rig, bucket, key, dice).await {
                log.push(format!("delete {key} begins"));
                begun.push((key, id));
            }
        }
        (6, _) if !begun.is_empty() => {
            let (key, id) = begun.swap_remove(dice.roll(begun.len() as u64) as usize);
            log.push(format!("delete {key} finishes [{fault}]"));
            let _ = rig
                .bridge
                .catalog
                .delete_object_before(bucket, key, &id, rig.now())
                .await;
        }
        (_, Some((id, etag))) => {
            log.push(format!("complete {key} [{fault}]"));
            complete(rig, signer, key, &id, &[etag]).await;
        }
        _ => {}
    }
}

#[tokio::test(flavor = "current_thread")]
async fn random_histories_with_faults_replay_to_the_same_answers() {
    for seed in recovery_seeds(2000, 2200) {
        let rig = rig_selected();
        let (bucket, signer) = rig.standard(BUCKET).await;
        let mut dice = Dice(seed);
        let mut log = Vec::new();
        let mut begun = Vec::new();
        for n in 0..40 {
            random_faulty_write(
                &rig, &signer, &bucket.id, &mut dice, n, &mut begun, &mut log,
            )
            .await;
        }
        disarm(&rig).await;
        for key in DICE_KEYS {
            let status = if dice.roll(2) == 0 {
                log.push(format!("last: put {key}"));
                rig.put(&signer, BUCKET, key, b"last").await.status
            } else {
                log.push(format!("last: delete {key}"));
                delete(&rig, &signer, key).await.status
            };
            assert!(matches!(status, 200 | 204), "seed {seed}: {status} {log:?}");
        }
        let before = answers(&rig, &signer).await;
        wipe(&rig);
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert!(
            report.unpublishable.is_empty() && report.unreadable.is_empty(),
            "seed {seed}: {report:?} {log:?}"
        );
        let signer = reissue_key(&rig).await;
        assert_eq!(answers(&rig, &signer).await, before, "seed {seed}: {log:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_sorts_after_a_tombstone_whose_delete_found_nothing() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let bucket = bucket.id;
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    let v1 = GenerationId::new(live_ids(&rig).remove(0));
    rig.bridge.clock.advance_ms(10);
    let now_b = UnixMs(rig.bridge.clock.now().0 + 1);
    let t_b = recovery::tombstone_id(now_b, &v1, [0xff; 8]);
    recovery::write_tombstone(
        &rig.bridge.catalog,
        &rig.bridge.safety,
        &rig.bridge.kek,
        &Layout::flat(),
        &bucket,
        "k",
        &t_b,
        now_b,
    )
    .await
    .unwrap();
    delete(&rig, &signer, "k").await.expect(204);
    let cat = &rig.bridge.catalog;
    assert!(!cat
        .delete_object_before(&bucket, "k", &t_b, now_b)
        .await
        .unwrap());
    rig.bridge.clock.advance_ms(1);
    rig.put(&signer, BUCKET, "k", b"v2").await.expect(200);
    replay_answers_the_same(&rig, &signer, &["k"]).await;
}

fn newest_record(rig: &Rig) -> (String, usize) {
    let all = records(rig);
    let ids = all
        .iter()
        .filter(|r| !r[GENERATION_PREFIX.len()..].contains('/'));
    let ids: Vec<&String> = ids.collect();
    let newest = ids.iter().max().unwrap();
    (newest[GENERATION_PREFIX.len()..].to_owned(), ids.len())
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_sorts_after_the_record_of_a_put_whose_commit_failed() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "over", b"v1").await.expect(200);
    rig.bridge.clock.advance_ms(10);
    for key in ["new", "over"] {
        let (_, before) = newest_record(&rig);
        rig.bridge.catalog.sql.fail_batches.set(1);
        rig.put(&signer, BUCKET, key, b"failed")
            .await
            .expect_error(500, "InternalError");
        let (failed, after) = newest_record(&rig);
        assert_eq!(after, before + 1, "the record of the failed PUT stays");

        rig.bridge.clock.advance_ms(-500);
        rig.put(&signer, BUCKET, key, b"v2").await.expect(200);
        let live = fixture_text(
            &fixture_row(
                &rig.bridge.catalog.sql,
                "SELECT generation_id FROM objects WHERE key = ?1",
                &[SqlValue::Text(key.into())],
            )[0],
        );
        assert!(live > failed, "{key}: {live} sorts after {failed}");
        rig.bridge.clock.advance_ms(1000);
    }
    replay_answers_the_same(&rig, &signer, &["new", "over"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_sorts_after_the_record_of_a_copy_whose_commit_failed() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "src", b"source").await.expect(200);
    rig.bridge.clock.advance_ms(10);
    rig.bridge.catalog.sql.fail_batches.set(1);
    copy(&rig, &signer, "src", "dst")
        .await
        .expect_error(500, "InternalError");
    let (failed, _) = newest_record(&rig);
    rig.bridge.clock.advance_ms(-500);
    rig.put(&signer, BUCKET, "dst", b"put").await.expect(200);
    let ids = live_ids(&rig);
    assert!(ids[0] > failed, "{} sorts after {failed}", ids[0]);
    rig.bridge.clock.advance_ms(1000);
    replay_answers_the_same(&rig, &signer, &["src", "dst"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_sorts_after_the_record_a_refused_copy_could_not_remove() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "src", b"source").await.expect(200);
    rig.bridge.clock.advance_ms(10);
    let (_, before) = newest_record(&rig);

    let etag = |rig: &Rig, etag: &str| {
        fixture_rows(
            &rig.bridge.catalog.sql,
            "UPDATE generations SET etag = ?1 WHERE key = 'src'",
            &[SqlValue::Text(etag.into())],
        );
    };
    let source = rig.live(&bucket, "src").await.unwrap().0.etag;
    let bridge = rig.bridge.clone();
    let hook = move |key: &str| {
        bridge
            .catalog
            .sql
            .inner
            .fixture_script(r#"UPDATE generations SET etag = '"changed"' WHERE key = 'src'"#)
            .unwrap();
        *bridge.safety.fail_delete.borrow_mut() = Some(key.to_owned());
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    copy(&rig, &signer, "src", "dst")
        .await
        .expect_error(500, "InternalError");
    let (orphan, after) = newest_record(&rig);
    assert_eq!(after, before + 1, "the record of the refused copy stays");
    *rig.bridge.safety.fail_delete.borrow_mut() = None;
    etag(&rig, &source);

    rig.bridge.clock.advance_ms(-500);
    rig.put(&signer, BUCKET, "dst", b"put").await.expect(200);
    let ids = live_ids(&rig);
    assert!(ids[0] > orphan, "{} sorts after {orphan}", ids[0]);
    rig.bridge.clock.advance_ms(1000);
    replay_answers_the_same(&rig, &signer, &["src", "dst"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_sorts_after_the_record_a_refused_complete_could_not_remove() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "big").await;
    let etag = upload_part(&rig, &signer, "big", &id, 1, b"part one").await;
    rig.bridge.clock.advance_ms(10);

    let bridge = rig.bridge.clone();
    let hook = move |key: &str| {
        bridge
            .catalog
            .sql
            .inner
            .fixture_script("UPDATE uploads SET revision = revision + 1")
            .unwrap();
        *bridge.safety.fail_delete.borrow_mut() = Some(key.to_owned());
        let sql = &bridge.catalog.sql;
        sql.fail_matching.replace(Some(("FROM uploads", 0)));
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    complete(&rig, &signer, "big", &id, std::slice::from_ref(&etag))
        .await
        .expect_error(500, "InternalError");
    rig.bridge.catalog.sql.fail_matching.replace(None);
    *rig.bridge.safety.fail_delete.borrow_mut() = None;
    let (orphan, records) = newest_record(&rig);
    assert_eq!(records, 1, "the record of the refused Complete stays");
    get(&rig, &signer, "big").await.expect(404);

    rig.bridge.clock.advance_ms(-500);
    rig.put(&signer, BUCKET, "big", b"put").await.expect(200);
    let ids = live_ids(&rig);
    assert!(ids[0] > orphan, "{} sorts after {orphan}", ids[0]);
    rig.bridge.clock.advance_ms(1000);
    replay_answers_the_same(&rig, &signer, &["big"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_delete_sorts_after_the_record_of_a_put_whose_commit_failed() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    rig.bridge.clock.advance_ms(10);
    rig.bridge.catalog.sql.fail_batches.set(1);
    rig.put(&signer, BUCKET, "k", b"failed")
        .await
        .expect_error(500, "InternalError");
    let (failed, _) = newest_record(&rig);
    rig.bridge.clock.advance_ms(-500);
    delete(&rig, &signer, "k").await.expect(204);
    let tombstone = records(&rig)
        .into_iter()
        .find_map(|r| r.strip_prefix(TOMBSTONE_PREFIX).map(str::to_owned))
        .unwrap();
    assert!(tombstone > failed, "{tombstone} sorts after {failed}");
    rig.bridge.clock.advance_ms(1000);
    replay_answers_the_same(&rig, &signer, &["k"]).await;
}

fn tombstones(rig: &Rig) -> Vec<String> {
    records(rig)
        .into_iter()
        .filter(|r| r.starts_with(TOMBSTONE_PREFIX))
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn a_delete_of_nothing_live_covers_the_record_of_a_failed_put() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    delete(&rig, &signer, "k").await.expect(204);
    assert!(tombstones(&rig).is_empty());

    rig.bridge.catalog.sql.fail_batches.set(1);
    rig.put(&signer, BUCKET, "k", b"failed")
        .await
        .expect_error(500, "InternalError");
    let (failed, _) = newest_record(&rig);
    rig.bridge.clock.advance_ms(-500);
    delete(&rig, &signer, "k").await.expect(204);
    let written = tombstones(&rig);
    assert_eq!(written.len(), 1);
    let tombstone = written[0].strip_prefix(TOMBSTONE_PREFIX).unwrap();
    assert!(
        tombstone > failed.as_str(),
        "{tombstone} sorts after {failed}"
    );
    delete(&rig, &signer, "k").await.expect(204);
    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig), written, "nothing more to cover");
    rig.bridge.clock.advance_ms(1000);
    replay_answers_the_same(&rig, &signer, &["k"]).await;

    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig), written);
}

#[tokio::test(flavor = "current_thread")]
async fn each_failed_write_on_a_deleted_key_is_covered_by_the_next_delete() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "src", b"source").await.expect(200);
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig).len(), 1);

    rig.bridge.catalog.sql.fail_batches.set(1);
    copy(&rig, &signer, "src", "k")
        .await
        .expect_error(500, "InternalError");
    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig).len(), 2);

    rig.bridge.catalog.sql.fail_batches.set(1);
    rig.put(&signer, BUCKET, "k", b"failed")
        .await
        .expect_error(500, "InternalError");
    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig).len(), 3);
    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig).len(), 3);
    replay_answers_the_same(&rig, &signer, &["src", "k"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_delete_does_not_settle_a_record_stored_above_its_tombstone() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"good").await.expect(200);
    tick(&rig);

    let safety = &rig.bridge.safety;
    safety
        .hold_put_prefix
        .replace(Some(TOMBSTONE_PREFIX.to_owned()));
    let first = delete(&rig, &signer, "k");
    let failed_put = async {
        let deadline = std::time::Instant::now() + HOLD_TIMEOUT;
        while !safety.held.get() {
            assert!(
                std::time::Instant::now() < deadline,
                "the delete never reached the held tombstone put"
            );
            tokio::task::yield_now().await;
        }
        assert!(tombstones(&rig).is_empty(), "the tombstone is not stored");
        tick(&rig);
        rig.bridge.catalog.sql.fail_batches.set(1);
        rig.put(&signer, BUCKET, "k", b"failed")
            .await
            .expect_error(500, "InternalError");
        safety.hold_put_prefix.replace(None);
        newest_record(&rig).0
    };
    let (first, failed) = tokio::join!(first, failed_put);
    first.expect(204);
    let mut stored = tombstones(&rig);
    stored.sort();
    assert_eq!(stored.len(), 2, "the one it held, and one above the write");
    assert!(
        failed.as_str() > &stored[0][TOMBSTONE_PREFIX.len()..],
        "the record of the failed write sorts above the first tombstone"
    );
    assert!(
        &stored[1][TOMBSTONE_PREFIX.len()..] > failed.as_str(),
        "and below the second"
    );
    assert!(live_ids(&rig).is_empty());

    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(tombstones(&rig).len(), 2, "and only one above the write");

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert!(report.damaged_unpublished.is_empty(), "{report:?}");
    assert!(live_ids(&rig).is_empty(), "{report:?}");
    let signer = reissue_key(&rig).await;
    get(&rig, &signer, "k").await.expect(404);
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_published_under_the_tombstone_of_such_a_delete_is_deleted() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.bridge.catalog.sql.fail_batches.set(1);
    rig.put(&signer, BUCKET, "k", b"failed")
        .await
        .expect_error(500, "InternalError");
    let (failed, _) = newest_record(&rig);
    let between = format!("{}ffffffffffffffff", &failed[..15]);
    let bridge = rig.bridge.clone();
    let hook = move |_: &str| {
        fixture_rows(&bridge.catalog.sql,
            "INSERT INTO generations(id,bucket_id,key,state,size,etag,checksum_json,content_json,user_meta_json,extent_count,created_at) \
             SELECT ?1,bucket_id,key,'live',0,'x','{}','{}','{}',0,0 FROM key_floors WHERE key = 'k'",
            &[SqlValue::Text(between.clone())]);
        fixture_rows(&bridge.catalog.sql, "INSERT INTO objects(bucket_id,key,generation_id) SELECT bucket_id,key,id FROM generations WHERE key = 'k'", &[]);
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    delete(&rig, &signer, "k").await.expect(204);
    assert_eq!(rig.count("generations"), 1, "the hook ran");
    assert!(live_ids(&rig).is_empty(), "deleted with the batch");
    get(&rig, &signer, "k").await.expect(404);
}

#[tokio::test(flavor = "current_thread")]
async fn a_put_after_a_replay_sorts_after_every_tombstone_on_record() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let bucket = bucket.id;
    rig.put(&signer, BUCKET, "k", b"v1").await.expect(200);
    let v1 = GenerationId::new(live_ids(&rig).remove(0));
    rig.bridge.clock.advance_ms(10);
    let now_b = UnixMs(rig.bridge.clock.now().0 + 1);
    let t_b = recovery::tombstone_id(now_b, &v1, [0xff; 8]);
    let (cat, safety) = (&rig.bridge.catalog, &rig.bridge.safety);
    recovery::write_tombstone(
        cat,
        safety,
        &rig.bridge.kek,
        &Layout::flat(),
        &bucket,
        "k",
        &t_b,
        now_b,
    )
    .await
    .unwrap();
    delete(&rig, &signer, "k").await.expect(204);
    assert!(!cat
        .delete_object_before(&bucket, "k", &t_b, now_b)
        .await
        .unwrap());

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.tombstones, report.deleted), (2, 1), "{report:?}");
    let signer = reissue_key(&rig).await;
    rig.bridge.clock.set(now_b);
    rig.put(&signer, BUCKET, "k", b"v2").await.expect(200);
    let v2 = live_ids(&rig).remove(0);
    assert!(v2.as_str() > t_b.as_str(), "{v2} sorts after {t_b:?}");
    replay_answers_the_same(&rig, &signer, &["k"]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_complete_refused_for_its_parts_is_not_taken_for_an_id_race() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "big").await;
    let etag = upload_part(&rig, &signer, "big", &id, 1, b"part one").await;
    let bridge = rig.bridge.clone();
    let hook = move |_: &str| {
        bridge
            .catalog
            .sql
            .inner
            .fixture_script("UPDATE extents SET plain_size = plain_size + 1")
            .unwrap();
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    complete(&rig, &signer, "big", &id, std::slice::from_ref(&etag))
        .await
        .expect_error(400, "InvalidPart");
    assert!(records(&rig).is_empty(), "the refused record is removed");
}

async fn plan_record(
    rig: &Rig,
    bucket: &Bucket,
    key: &str,
    names: &[Option<&str>],
) -> (ExtentRow, Vec<ArticleRow>) {
    let (_, extents) = rig.live(bucket, key).await.unwrap();
    let extent = extents[0].clone();
    let spans = velmora_bridge::articles::article_spans(extent.cipher_size);
    assert_eq!(spans.len(), names.len());
    let plan: Vec<ArticleRow> = (0u32..)
        .zip(spans.iter().zip(names))
        .map(|(idx, (span, name))| ArticleRow {
            extent_id: extent.id.clone(),
            idx,
            message_id: format!("{idx}k7q2m9x4v1z8c3b6n5j0h2g4f6d8s1a3@example.invalid"),
            newsgroup: "alt.binaries.test".into(),
            headers: format!("Subject: s{idx}\r\n").into_bytes(),
            cipher_offset: span.start,
            cipher_len: span.len,
            payload_sha256: [idx as u8; 32],
            yenc_name: name.map(str::to_owned),
            state: ArticleState::Planned,
            provider_id: None,
            posted_at: None,
            reposted_at: None,
        })
        .collect();
    let written = velmora_bridge::recovery::write_article_plan(
        &rig.bridge.safety,
        &rig.bridge.kek,
        &Layout::flat(),
        &extent,
        &plan,
        None,
    )
    .await
    .unwrap();
    assert!(written);
    (extent, plan)
}

#[tokio::test(flavor = "current_thread")]
async fn opt_in_replay_restores_packed_plan_and_its_parity_addendum() {
    let mut cfg = read_ahead_config();
    cfg.packed_plans = true;
    let rig = rig_with_selected(NoNntp, cfg);
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = vec![12; 12 * velmora::media::PLAIN_CHUNK_SIZE as usize];
    rig.put(&signer, BUCKET, "with-parity", &body)
        .await
        .expect(200);
    let layout = Layout::flat();
    let (extent, rows) = plan_record(&rig, &bucket, "with-parity", &[None, None]).await;
    let packed =
        velmora_bridge::plan::pack_explicit(&extent.id, extent.cipher_size, &rows).unwrap();
    let parity_rows: Vec<_> = velmora_bridge::parity::new_rows(2)
        .into_iter()
        .map(|row| (row, [41; 32]))
        .collect();
    let parity = velmora_bridge::parity::build(
        &mut velmora::rng::SystemRng,
        rig.now().0 / 1000,
        &["alt.binaries.test"],
        &extent.id,
        extent.cipher_size,
        &packed,
        &parity_rows,
    )
    .unwrap();
    rig.bridge
        .safety
        .inner
        .lose(&layout.article_key(&extent.id));
    let written = velmora_bridge::recovery::write_stored_plan(
        &rig.bridge.safety,
        &rig.bridge.kek,
        &layout,
        &extent,
        &velmora_bridge::plan::StoredPlan {
            rows,
            packed: Some(packed.clone()),
            parity: Some(parity.clone()),
        },
        None,
    )
    .await
    .unwrap();
    assert!(written);
    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!((report.published, report.article_plans), (1, 1));
    let rebuilt = rig.bridge.catalog.stored_plan(&extent.id).await.unwrap();
    assert_eq!(rebuilt.packed, Some(packed));
    assert_eq!(rebuilt.parity, Some(parity));
}

#[tokio::test(flavor = "current_thread")]
async fn a_replayed_plan_keeps_each_rows_yenc_form() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = vec![7u8; 1_000_000];
    rig.put(&signer, BUCKET, "two-articles", &body)
        .await
        .expect(200);
    let (extent, plan) =
        plan_record(&rig, &bucket, "two-articles", &[Some("k3v9q0zx7m2a"), None]).await;

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.article_plans, 1, "{report:?}");
    assert!(report.unreadable.is_empty(), "{report:?}");

    let rows = rig.bridge.catalog.articles(&extent.id).await.unwrap();
    let names: Vec<_> = rows.iter().map(|a| a.yenc_name.clone()).collect();
    assert_eq!(names, [Some("k3v9q0zx7m2a".to_string()), None]);
    let ids: Vec<_> = rows.iter().map(|a| a.message_id.clone()).collect();
    let want: Vec<_> = plan.iter().map(|a| a.message_id.clone()).collect();
    assert_eq!(ids, want);
}

#[tokio::test(flavor = "current_thread")]
async fn a_plan_record_with_a_bad_yenc_name_is_unreadable() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = vec![7u8; 1_000_000];
    rig.put(&signer, BUCKET, "two-articles", &body)
        .await
        .expect(200);
    let (extent, _) = plan_record(&rig, &bucket, "two-articles", &[None, Some("Not Valid")]).await;

    wipe(&rig);
    let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
    assert_eq!(report.published, 1, "{report:?}");
    assert_eq!(report.article_plans, 0, "{report:?}");
    assert_eq!(report.unreadable, [format!("m/art/{}", extent.id.as_str())]);
    assert!(rig
        .bridge
        .catalog
        .articles(&extent.id)
        .await
        .unwrap()
        .is_empty());
}

async fn stamp_seen(rig: &Rig) -> Option<u64> {
    rig.bridge.catalog.stamp("main").await.unwrap().counter
}

#[tokio::test(flavor = "current_thread")]
async fn a_generation_record_names_the_article_plans_of_its_extents() {
    use velmora_bridge::crypto::open_manifest;
    use velmora_bridge::recovery::{article_key, generation_key, plan_keys};

    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"some bytes")
        .await
        .expect(200);
    let (generation, extents) = rig.live(&bucket, "k").await.unwrap();
    assert!(!extents.is_empty());
    let name = generation_key(&generation.id);
    let sealed = rig.bridge.safety.stored(&name).unwrap().bytes;
    let plain = open_manifest(&rig.bridge.kek, &name, &sealed).unwrap();
    let plans: Vec<String> = extents.iter().map(|x| article_key(&x.id)).collect();
    assert_eq!(plan_keys(&plain, &Layout::flat()), Some(plans));

    assert_eq!(
        plan_keys(br#"{"extents":[]}"#, &Layout::flat()),
        Some(Vec::new())
    );
    let long = format!(r#"{{"extents":[{{"id":"x_{}"}}]}}"#, "a".repeat(65));
    for bad in [
        r#"{}"#,
        r#"not json"#,
        r#"{"extents":[{"id":"x_"}]}"#,
        r#"{"extents":[{"id":"y_1"}]}"#,
        r#"{"extents":[{"id":"x_1/../../x"}]}"#,
        r#"{"extents":[{"id":"x_1"},{"id":"x_ 2"}]}"#,
        r#"{"extents":[{"id":"x_é"}]}"#,
        r#"{"extents":[{"seq":0}]}"#,
        long.as_str(),
    ] {
        assert_eq!(plan_keys(bad.as_bytes(), &Layout::flat()), None, "{bad}");
    }
    let most = format!(r#"{{"extents":[{{"id":"x_{}"}}]}}"#, "a".repeat(64));
    assert_eq!(
        plan_keys(most.as_bytes(), &Layout::flat()).map(|k| k.len()),
        Some(1)
    );
}

const TENANT: &str = "m/x/t_0000000000000000/";

fn write_in(rig: &mut Rig, layout: Layout) {
    std::rc::Rc::get_mut(&mut rig.bridge)
        .expect("no request is under way")
        .cfg
        .records = layout;
}

fn by_layout(rig: &Rig) -> (Vec<String>, Vec<String>) {
    records(rig)
        .into_iter()
        .partition(|k| !k.starts_with("m/x/"))
}

#[tokio::test(flavor = "current_thread")]
async fn the_tenant_layout_puts_every_new_record_under_the_tenant() {
    use velmora_bridge::recovery::{is_protected_key, record_name, RecordKind};

    let mut rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    assert_eq!(rig.bridge.cfg.records, Layout::flat());
    rig.put(&signer, BUCKET, "old", b"old").await.expect(200);
    delete(&rig, &signer, "old").await.expect(204);
    let (flat, tenant) = by_layout(&rig);
    assert_eq!((flat.len(), tenant.len()), (2, 0), "{flat:?} {tenant:?}");

    write_in(&mut rig, Layout::default_tenant());
    tick(&rig);
    rig.put(&signer, BUCKET, "put", b"put").await.expect(200);
    multipart(&rig, &signer, "parts", 3).await;
    copy(&rig, &signer, "put", "copy").await.expect(200);
    delete(&rig, &signer, "put").await.expect(204);
    let (plan_of, _) = plan_record_in(&rig, &bucket, "copy", &Layout::default_tenant()).await;

    let (still, tenant) = by_layout(&rig);
    assert_eq!(still, flat, "the flat layout got nothing new");
    let mut kinds = Vec::new();
    for key in &tenant {
        assert!(key.starts_with(TENANT), "{key}");
        assert!(is_protected_key(key) && key.starts_with("m/"), "{key}");
        assert!(matches!(
            delete_blob(&rig.bridge.safety, key).await,
            Err(BridgeError::Invalid(_))
        ));
        let name = record_name(key).expect("a record name");
        assert_eq!(name.layout, Layout::default_tenant());
        assert_eq!(key[TENANT.len()..], name.flat()["m/".len()..]);
        kinds.push(name.kind);
    }
    let of = |kind| kinds.iter().filter(|k| **k == kind).count();
    assert_eq!(
        (
            of(RecordKind::Generation),
            of(RecordKind::Tombstone),
            of(RecordKind::ArticlePlan)
        ),
        (3, 1, 1),
        "{tenant:?}"
    );
    assert!(tenant.contains(&format!("{TENANT}art/{}", plan_of.id.as_str())));

    for key in &tenant {
        assert!(
            !key.starts_with(GENERATION_PREFIX) && !key.starts_with(TOMBSTONE_PREFIX),
            "{key}"
        );
    }
}

async fn plan_record_in(
    rig: &Rig,
    bucket: &Bucket,
    key: &str,
    layout: &Layout,
) -> (ExtentRow, Vec<ArticleRow>) {
    let (_, extents) = rig.live(bucket, key).await.unwrap();
    let extent = extents[0].clone();
    let plan: Vec<ArticleRow> = (0u32..)
        .zip(velmora_bridge::articles::article_spans(extent.cipher_size))
        .map(|(idx, span)| ArticleRow {
            extent_id: extent.id.clone(),
            idx,
            message_id: format!("{idx}k7q2m9x4v1z8c3b6n5j0h2g4f6d8s1a3@example.invalid"),
            newsgroup: "alt.binaries.test".into(),
            headers: format!("Subject: s{idx}\r\n").into_bytes(),
            cipher_offset: span.start,
            cipher_len: span.len,
            payload_sha256: [idx as u8; 32],
            yenc_name: None,
            state: ArticleState::Planned,
            provider_id: None,
            posted_at: None,
            reposted_at: None,
        })
        .collect();
    let written = velmora_bridge::recovery::write_article_plan(
        &rig.bridge.safety,
        &rig.bridge.kek,
        layout,
        &extent,
        &plan,
        None,
    )
    .await
    .unwrap();
    assert!(written);
    (extent, plan)
}

async fn answers_of_a_replay(
    rig: &Rig,
    page: Option<u32>,
) -> Vec<(u16, Vec<u8>, Option<String>, Option<String>)> {
    wipe(rig);
    let limits = match page {
        Some(records) => ReplayLimits {
            records,
            ..ReplayLimits::default()
        },
        None => ReplayLimits::default(),
    };
    let mut total = ReplayReport::default();
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut calls = 0;
    while let Some(at) = cursor {
        calls += 1;
        assert!(calls < 10_000, "the replay does not end");
        let mut step = rig
            .in_replay(rig.bridge.replay_step_within(at, limits))
            .await
            .unwrap();
        cursor = step.next.take();
        if let Some(next) = &cursor {
            let text = serde_json::to_string(next).unwrap();
            assert!(!text.contains("m/x/"), "{text}");
        }
        assert!(step.twins.is_empty(), "{:?}", step.twins);
        add(&mut total, step);
    }
    assert!(
        total.unpublishable.is_empty() && total.unreadable.is_empty(),
        "{total:?}"
    );
    let signer = reissue_key(rig).await;
    answers(rig, &signer).await
}

#[tokio::test(flavor = "current_thread")]
async fn random_histories_in_both_layouts_replay_to_the_same_objects() {
    let (mut in_flat, mut in_tenant) = (0, 0);
    for seed in recovery_seeds(5000, 5120) {
        let mut had = Vec::new();
        for mixed in [false, true] {
            let mut rig = rig_selected();
            let (_, signer) = rig.standard(BUCKET).await;
            let mut dice = Dice(seed);
            let mut turn = Dice(seed ^ 0x7e4a);
            let mut tenant = false;
            let mut log = Vec::new();
            for n in 0..40 {
                if mixed && turn.roll(6) == 0 {
                    tenant = !tenant;
                    let layout = if tenant {
                        Layout::default_tenant()
                    } else {
                        Layout::flat()
                    };
                    write_in(&mut rig, layout);
                    log.push(format!("layout: tenant={tenant}"));
                }
                random_write(&rig, &signer, &mut dice, n, &mut log).await;
            }
            let before = answers(&rig, &signer).await;
            let (flat, tenant) = by_layout(&rig);
            if mixed {
                in_flat += flat.len();
                in_tenant += tenant.len();
            } else {
                assert!(tenant.is_empty());
            }
            let pages = [None, Some(1), Some(2 + turn.roll(5) as u32)];
            for page in pages {
                let after = answers_of_a_replay(&rig, page).await;
                assert_eq!(after, before, "seed {seed}, page {page:?}: {log:?}");
            }
            assert_eq!(by_layout(&rig), (flat, tenant));
            had.push(before);
        }
        assert_eq!(had[0], had[1], "seed {seed}");
    }
    let minimum = if velmora_bridge::testkit::TestSql::postgres_selected() {
        8
    } else {
        500
    };
    assert!(
        in_flat > minimum && in_tenant > minimum,
        "{in_flat} {in_tenant}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_deleted_key_stays_deleted_across_the_layouts() {
    let flat = Layout::flat;
    let tenant = Layout::default_tenant;
    let cases: [(&str, Layout, Layout, Option<Layout>); 4] = [
        ("k0", flat(), tenant(), None),
        ("k1", tenant(), flat(), None),
        ("k2", flat(), tenant(), Some(flat())),
        ("k3", tenant(), flat(), Some(tenant())),
    ];
    let mut rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    for (key, written, deleted, again) in &cases {
        write_in(&mut rig, written.clone());
        rig.put(&signer, BUCKET, key, b"first").await.expect(200);
        let (first, _) = rig.live(&bucket, key).await.unwrap();
        assert!(rig
            .bridge
            .safety
            .stored(&written.generation_key(&first.id))
            .is_some());
        tick(&rig);

        write_in(&mut rig, deleted.clone());
        let stored = records(&rig);
        delete(&rig, &signer, key).await.expect(204);
        let new: Vec<String> = records(&rig)
            .into_iter()
            .filter(|k| !stored.contains(k))
            .collect();
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(new[0].starts_with(&deleted.tombstone_prefix()), "{new:?}");
        tick(&rig);

        if let Some(layout) = again {
            write_in(&mut rig, layout.clone());
            rig.put(&signer, BUCKET, key, b"second").await.expect(200);
            tick(&rig);
        }
    }
    let before = answers(&rig, &signer).await;
    let statuses: Vec<u16> = before.iter().map(|a| a.0).collect();
    assert_eq!(statuses, [404, 404, 200, 200]);
    assert_eq!(
        (&before[2].1[..], &before[3].1[..]),
        (&b"second"[..], &b"second"[..])
    );

    for page in [None, Some(1), Some(3)] {
        assert_eq!(answers_of_a_replay(&rig, page).await, before, "{page:?}");
        assert_eq!(rig.count("objects"), 2);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_article_plan_is_found_in_the_other_layout_than_its_record() {
    for (record, plan) in [
        (Layout::flat(), Layout::default_tenant()),
        (Layout::default_tenant(), Layout::flat()),
    ] {
        let mut rig = rig_selected();
        write_in(&mut rig, record.clone());
        let (bucket, signer) = rig.standard(BUCKET).await;
        rig.put(&signer, BUCKET, "k", &vec![7u8; 1_000_000])
            .await
            .expect(200);
        let (extent, rows) = plan_record_in(&rig, &bucket, "k", &plan).await;
        assert!(rig
            .bridge
            .safety
            .stored(&plan.article_key(&extent.id))
            .is_some());
        assert!(rig
            .bridge
            .safety
            .stored(&record.article_key(&extent.id))
            .is_none());

        wipe(&rig);
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(report.article_plans, 1, "{report:?}");
        assert!(report.unreadable.is_empty(), "{report:?}");
        let stored = rig.bridge.catalog.articles(&extent.id).await.unwrap();
        let ids = |rows: &[ArticleRow]| -> Vec<String> {
            rows.iter().map(|a| a.message_id.clone()).collect()
        };
        assert_eq!(ids(&stored), ids(&rows));

        let broken = record.article_key(&extent.id);
        let garbage = b"not a sealed record".to_vec();
        let digest = sha256(&garbage);
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &extent.id,
            cipher_sha256: &digest,
        };
        rig.bridge
            .safety
            .inner
            .put(&broken, garbage, &meta)
            .await
            .unwrap();
        wipe(&rig);
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(report.article_plans, 1, "{report:?}");
        // The flat record is read first, and the other one only after it.
        let read = plan != Layout::flat();
        assert_eq!(report.unreadable == [broken], read, "{report:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_moved_to_the_other_layout_does_not_open() {
    for (from, to) in [
        (Layout::flat(), Layout::default_tenant()),
        (Layout::default_tenant(), Layout::flat()),
    ] {
        let mut rig = rig_selected();
        write_in(&mut rig, from.clone());
        let (bucket, signer) = rig.standard(BUCKET).await;
        rig.put(&signer, BUCKET, "k", b"body").await.expect(200);
        let (live, extents) = rig.live(&bucket, "k").await.unwrap();
        let (was, moved) = (from.generation_key(&live.id), to.generation_key(&live.id));
        let sealed = rig.bridge.safety.stored(&was).unwrap().bytes;
        let digest = sha256(&sealed);
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &extents[0].id,
            cipher_sha256: &digest,
        };
        rig.bridge
            .safety
            .inner
            .put(&moved, sealed, &meta)
            .await
            .unwrap();
        assert!(rig.bridge.safety.inner.lose(&was));

        wipe(&rig);
        let (report, _) = replay(&rig, UnixMs(0), ReplayLimits::default()).await;
        assert_eq!(report.published, 0, "{report:?}");
        assert_eq!(report.unreadable, [moved]);
        assert_eq!(rig.count("generations"), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn one_id_in_both_layouts_is_replayed_once_and_reported() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"body").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "other", b"other")
        .await
        .expect(200);
    let (live, extents) = rig.live(&bucket, "k").await.unwrap();
    let tenant = Layout::default_tenant();
    velmora_bridge::recovery::write_generation(
        &rig.bridge.catalog,
        &rig.bridge.safety,
        &rig.bridge.kek,
        &tenant,
        &bucket,
        &live,
        &extents,
    )
    .await
    .unwrap();
    let twin = tenant.generation_key(&live.id);
    assert!(rig.bridge.safety.stored(&twin).is_some());

    for records in [1, 1000] {
        wipe(&rig);
        let limits = ReplayLimits {
            records,
            ..ReplayLimits::default()
        };
        let (report, _) = replay(&rig, UnixMs(0), limits).await;
        assert_eq!(report.twins, std::slice::from_ref(&twin), "{report:?}");
        assert_eq!((report.manifests, report.published), (2, 2), "{report:?}");
        assert!(report.unreadable.is_empty(), "{report:?}");
        let signer = reissue_key(&rig).await;
        assert_eq!(get(&rig, &signer, "k").await.expect(200).body, b"body");
        assert_eq!(get(&rig, &signer, "other").await.expect(200).body, b"other");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_flat_name_that_does_not_open_does_not_hide_the_tenant_record() {
    let mut rig = rig_selected();
    write_in(&mut rig, Layout::default_tenant());
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "kept", b"body").await.expect(200);
    tick(&rig);
    rig.put(&signer, BUCKET, "gone", b"gone").await.expect(200);
    tick(&rig);
    delete(&rig, &signer, "gone").await.expect(204);
    let (flat, tenant) = by_layout(&rig);
    assert!(flat.is_empty(), "{flat:?}");
    let root = Layout::default_tenant().root().to_owned();
    let mut real: Vec<String> = tenant
        .into_iter()
        .filter(|k| !k.contains("/art/"))
        .collect();
    real.sort();
    assert_eq!(real.len(), 3, "{real:?}");
    let extent = ExtentId::new("x_none");
    let mut shadows = Vec::new();
    for name in &real {
        let shadow = format!("m/{}", &name[root.len()..]);
        let sealed = rig.bridge.safety.stored(name).unwrap().bytes;
        let digest = sha256(&sealed);
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &extent,
            cipher_sha256: &digest,
        };
        rig.bridge
            .safety
            .inner
            .put(&shadow, sealed, &meta)
            .await
            .unwrap();
        shadows.push(shadow);
    }
    shadows.sort();

    for records in [1, 1000] {
        wipe(&rig);
        let limits = ReplayLimits {
            records,
            ..ReplayLimits::default()
        };
        let (mut report, _) = replay(&rig, UnixMs(0), limits).await;
        report.twins.sort();
        report.unreadable.sort();
        assert_eq!(report.twins, real, "{report:?}");
        assert_eq!(report.unreadable, shadows, "{report:?}");
        assert_eq!(
            (report.manifests, report.tombstones, report.deleted),
            (2, 1, 1),
            "{report:?}"
        );
        let signer = reissue_key(&rig).await;
        assert_eq!(get(&rig, &signer, "kept").await.expect(200).body, b"body");
        get(&rig, &signer, "gone").await.expect(404);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_record_of_the_tenant_layout_is_removed_under_its_name() {
    let mut rig = rig_selected();
    write_in(&mut rig, Layout::default_tenant());
    let (_, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "big").await;
    let etag = upload_part(&rig, &signer, "big", &id, 1, b"part one").await;
    let bridge = rig.bridge.clone();
    let written = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen = written.clone();
    let hook = move |key: &str| {
        seen.borrow_mut().push(key.to_owned());
        bridge
            .catalog
            .sql
            .inner
            .fixture_script("UPDATE extents SET plain_size = plain_size + 1")
            .unwrap();
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    complete(&rig, &signer, "big", &id, std::slice::from_ref(&etag))
        .await
        .expect_error(400, "InvalidPart");
    let written = written.borrow();
    assert_eq!(written.len(), 1, "{written:?}");
    assert!(
        written[0].starts_with(&format!("{TENANT}g_")),
        "{written:?}"
    );
    assert!(records(&rig).is_empty(), "the refused record is removed");
}

#[tokio::test(flavor = "current_thread")]
async fn plan_keys_are_named_in_the_layout_asked_for() {
    use velmora_bridge::recovery::{other_plan_key, plan_keys};

    let plain = br#"{"extents":[{"id":"x_1"},{"id":"x_2"}]}"#;
    let tenant = Layout::default_tenant();
    assert_eq!(
        plan_keys(plain, &Layout::flat()).unwrap(),
        ["m/art/x_1", "m/art/x_2"]
    );
    let keys = plan_keys(plain, &tenant).unwrap();
    assert_eq!(
        keys,
        [format!("{TENANT}art/x_1"), format!("{TENANT}art/x_2")]
    );
    assert_eq!(other_plan_key("m/art/x_1"), Some(keys[0].clone()));
    assert_eq!(other_plan_key(&keys[1]).as_deref(), Some("m/art/x_2"));
    for none in [
        "m/g_1",
        "m/del/g_1",
        "m/art/",
        "m/rk/AK1",
        "m/tk/t_1",
        "m/x/art/x_1",
    ] {
        assert_eq!(other_plan_key(none), None, "{none}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_unconditional_refused_complete_fails_closed_when_record_delete_fails() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "big").await;
    let etag = upload_part(&rig, &signer, "big", &id, 1, b"part one").await;
    tick(&rig);

    let bridge = rig.bridge.clone();
    let upload = id.clone();
    let hook = move |key: &str| {
        bridge
            .catalog
            .sql
            .inner
            .fixture_script(&format!(
                "UPDATE uploads SET state = 'aborted', revision = revision + 1 WHERE id = '{upload}'"
            ))
            .unwrap();
        *bridge.safety.fail_delete.borrow_mut() = Some(key.to_owned());
    };
    rig.bridge.safety.before_put.replace(Some(Box::new(hook)));
    complete(&rig, &signer, "big", &id, std::slice::from_ref(&etag))
        .await
        .expect_error(500, "InternalError");
    *rig.bridge.safety.fail_delete.borrow_mut() = None;
    assert_eq!(records(&rig).len(), 1);
    get(&rig, &signer, "big").await.expect(404);
}

#[tokio::test(flavor = "current_thread")]
async fn a_complete_settles_after_final_attempt_when_aborted_concurrently() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (id, etags, _) = two_parts(&rig, &signer, "big").await;
    tick(&rig);

    fn arm<N: 'static + velmora_bridge::NntpConnector>(
        bridge: std::rc::Rc<TestBridge<N>>,
        upload: String,
        step: u8,
    ) {
        let next = std::rc::Rc::clone(&bridge);
        bridge
            .safety
            .before_put
            .replace(Some(Box::new(move |_: &str| {
                let sql = if step < 3 {
                    format!("UPDATE uploads SET revision = revision + 1 WHERE id = '{upload}'")
                } else {
                    format!(
                        "UPDATE uploads SET state = 'aborted', revision = revision + 1 WHERE id = '{upload}'"
                    )
                };
                next.catalog.sql.inner.fixture_script(&sql).unwrap();
                if step < 3 {
                    arm(next, upload, step + 1);
                }
            })));
    }
    arm(rig.bridge.clone(), id.clone(), 1);
    complete(&rig, &signer, "big", &id, &etags)
        .await
        .expect_error(404, "NoSuchUpload");
    assert!(records(&rig).is_empty());
}
