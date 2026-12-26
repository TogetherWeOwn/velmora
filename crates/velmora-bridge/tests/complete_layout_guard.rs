use std::cell::RefCell;

use velmora_bridge::recovery::Recorded;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{
    BridgeError, BucketId, Catalog, CompleteUpload, Dialect, ExtentId, ExtentPlacement,
    GenerationId, GenerationRow, GenerationState, PublishOutcome, Result, Row, Sql, SqlLimits,
    SqlValue, UnixMs, UploadId, UploadTarget,
};

const T0: UnixMs = UnixMs(1_762_992_000_123);
const DIGEST: [u8; 32] = [0xc3; 32];

const OLD_GUARD_LAYOUT_SQL: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
     (SELECT COUNT(*) FROM generation_extents WHERE generation_id = ?1) <> ?2 \
     OR (SELECT MAX(seq) FROM generation_extents WHERE generation_id = ?1) <> ?2 - 1 \
     OR (SELECT COUNT(*) FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 AND e.generation_id = ?1 AND e.seq = ge.seq) <> ?2 \
     OR (SELECT COALESCE(SUM(e.plain_size), 0) FROM generation_extents ge \
          JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 AND e.generation_id = ?1 AND e.seq = ge.seq) <> ?3 \
     OR EXISTS (SELECT 1 FROM (SELECT e.plain_offset AS plain_offset, \
          SUM(e.plain_size) OVER (ORDER BY ge.seq \
          ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS expected \
          FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 AND e.generation_id = ?1 AND e.seq = ge.seq) t \
        WHERE plain_offset <> COALESCE(expected, 0))";

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

type Stmt = (&'static str, Vec<SqlValue>);

struct CaptureSql {
    db: TestSql,
    batches: RefCell<Vec<Vec<Stmt>>>,
}

impl Sql for CaptureSql {
    fn dialect(&self) -> Dialect {
        self.db.dialect()
    }

    fn limits(&self) -> SqlLimits {
        self.db.limits()
    }

    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.db.query(sql, params).await
    }

    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.db.exec(sql, params).await
    }

    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.batches.borrow_mut().push(stmts.clone());
        self.db.batch(stmts).await
    }
}

async fn insert_bucket(db: &TestSql, bucket: &BucketId, name: &str) {
    db.fixture_exec(
        "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, created_at) \
         VALUES (?1, ?2, 'owner', ?3, 1, 1, 0)",
        &[text(bucket.as_str()), text(name), SqlValue::Blob(vec![7])],
    )
    .await
    .unwrap();
}

async fn insert_staged_upload(
    db: &TestSql,
    bucket: &BucketId,
    upload_id: &UploadId,
    key: &str,
    prefix: &str,
    sizes: &[u64],
) -> Vec<ExtentId> {
    let mut stmts: Vec<(&'static str, Vec<SqlValue>)> = Vec::with_capacity(1 + 2 * sizes.len());
    stmts.push((
        "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, \
           revision, initiated_at, sha256_composite) \
         VALUES (?1, ?2, ?3, '{}', '{}', 'open', ?4, ?5, 0)",
        vec![
            text(upload_id.as_str()),
            text(bucket.as_str()),
            text(key),
            SqlValue::Int(sizes.len() as i64),
            SqlValue::Int(T0.0),
        ],
    ));
    let mut ids = Vec::with_capacity(sizes.len());
    for (idx, &size) in sizes.iter().enumerate() {
        let part_num = (idx + 1) as i64;
        let id = ExtentId::new(format!("x_{prefix}_{part_num:03}"));
        let sz = size as i64;
        stmts.push((
            "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
               plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
               plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
             VALUES (?1, ?2, NULL, 'staged', NULL, NULL, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, \
               'held', NULL, 0, ?10)",
            vec![
                text(id.as_str()),
                text(bucket.as_str()),
                SqlValue::Int(sz),
                SqlValue::Int(sz + 64),
                SqlValue::Blob(vec![0xaa; 48]),
                SqlValue::Blob(vec![0xbb; 73]),
                SqlValue::Blob(vec![0xcc; 16]),
                SqlValue::Blob(vec![0xdd; 32]),
                SqlValue::Blob(vec![0xee; 32]),
                SqlValue::Int(T0.0),
            ],
        ));
        stmts.push((
            "INSERT INTO upload_parts(upload_id, part_number, extent_id, size, etag, uploaded_at, \
               sha256_evidence) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            vec![
                text(upload_id.as_str()),
                SqlValue::Int(part_num),
                text(id.as_str()),
                SqlValue::Int(sz),
                text(&format!("\"etag-{part_num}\"")),
                SqlValue::Int(T0.0),
            ],
        ));
        ids.push(id);
    }
    db.fixture_batch(stmts).await.unwrap();
    ids
}

fn make_commit(
    bucket: &BucketId,
    key: &str,
    seed: u8,
    size: u64,
    placements: Vec<ExtentPlacement>,
) -> CompleteUpload {
    let gen_id = GenerationId::mint(T0.plus_ms(i64::from(seed) * 10), [seed; 8]);
    let extent_count = placements.len() as u32;
    CompleteUpload {
        headers_sent: false,
        generation: GenerationRow {
            id: gen_id,
            bucket_id: bucket.clone(),
            key: key.to_owned(),
            state: GenerationState::Live,
            size,
            etag: format!("\"etag-{extent_count}\""),
            checksum_json: None,
            content_json: "{}".into(),
            user_meta_json: "{}".into(),
            extent_count,
            created_at: T0.plus_ms(i64::from(seed) * 10),
            retired_at: None,
        },
        placements,
        now: T0.plus_ms(i64::from(seed) * 10 + 5),
    }
}

fn placed_with_offsets(ids: &[ExtentId], offsets: &[u64]) -> Vec<ExtentPlacement> {
    ids.iter()
        .zip(offsets)
        .enumerate()
        .map(|(i, (id, &off))| ExtentPlacement {
            extent_id: id.clone(),
            seq: i as u32,
            plain_offset: off,
        })
        .collect()
}

async fn count(db: &TestSql, sql: &str) -> i64 {
    match db.fixture_query(sql, &[]).await.unwrap()[0][0] {
        SqlValue::Int(n) => n,
        ref other => panic!("expected integer count, got {other:?}"),
    }
}

#[tokio::test]
async fn complete_upload_refuses_bad_extent_count_size_and_offsets() {
    let db = TestSql::with_schema().unwrap();
    let bucket = BucketId::mint([0xb1; 8]);
    insert_bucket(&db, &bucket, "guard").await;

    let upload_id = UploadId::mint([0x11; 16]);
    let foreign_upload = UploadId::mint([0x22; 16]);
    let sizes = [100, 200, 0, 150, 50];
    let ids = insert_staged_upload(&db, &bucket, &upload_id, "obj", "main", &sizes).await;
    let foreign = insert_staged_upload(&db, &bucket, &foreign_upload, "other", "for", &[150]).await;

    let cat = SqlCatalog::new(db);
    let target = UploadTarget {
        bucket: &bucket,
        key: "obj",
        id: &upload_id,
    };
    let good_ids = &ids[..4];
    let good_offsets = [0, 100, 300, 300];
    let good_size = 450;

    let bad_cases: Vec<(&str, u64, Vec<ExtentPlacement>)> = vec![
        (
            "wrong extent count: foreign extent not adopted",
            good_size,
            placed_with_offsets(
                &[
                    ids[0].clone(),
                    ids[1].clone(),
                    ids[2].clone(),
                    foreign[0].clone(),
                ],
                &good_offsets,
            ),
        ),
        (
            "wrong extent count: duplicate extent id",
            good_size,
            placed_with_offsets(
                &[
                    ids[0].clone(),
                    ids[1].clone(),
                    ids[1].clone(),
                    ids[3].clone(),
                ],
                &good_offsets,
            ),
        ),
        (
            "wrong extent count: unknown extent id",
            good_size,
            placed_with_offsets(
                &[
                    ids[0].clone(),
                    ids[1].clone(),
                    ids[2].clone(),
                    ExtentId::new("x_missing_000"),
                ],
                &good_offsets,
            ),
        ),
        (
            "wrong total size: too small",
            good_size - 1,
            placed_with_offsets(good_ids, &good_offsets),
        ),
        (
            "wrong total size: too large",
            good_size + 1,
            placed_with_offsets(good_ids, &good_offsets),
        ),
        (
            "wrong total size: zero",
            0,
            placed_with_offsets(good_ids, &good_offsets),
        ),
        (
            "offset gap: non-zero initial offset",
            good_size,
            placed_with_offsets(good_ids, &[1, 101, 301, 301]),
        ),
        (
            "offset gap: middle gap",
            good_size,
            placed_with_offsets(good_ids, &[0, 101, 301, 301]),
        ),
        (
            "offset gap: gap after zero-byte extent",
            good_size,
            placed_with_offsets(good_ids, &[0, 100, 300, 301]),
        ),
        (
            "offset overlap: adjacent overlap",
            good_size,
            placed_with_offsets(good_ids, &[0, 99, 299, 299]),
        ),
        (
            "offset overlap: reversed offsets",
            good_size,
            placed_with_offsets(good_ids, &[100, 0, 300, 300]),
        ),
        (
            "offset overlap: duplicate start offset",
            good_size,
            placed_with_offsets(good_ids, &[0, 0, 200, 200]),
        ),
    ];

    for (i, (label, size, placements)) in bad_cases.into_iter().enumerate() {
        let commit = make_commit(&bucket, "obj", (i + 1) as u8, size, placements);
        let record = Recorded::for_test(&commit.generation.id);
        let outcome = cat
            .complete_upload(&target, 5, &DIGEST, &commit, None, record)
            .await
            .unwrap();
        assert!(
            matches!(outcome, PublishOutcome::Refused(_)),
            "{label}: expected Refused, got {outcome:?}"
        );
        assert_eq!(
            count(&cat.sql, "SELECT COUNT(*) FROM generations").await,
            0,
            "{label}"
        );
        assert_eq!(
            count(&cat.sql, "SELECT COUNT(*) FROM generation_extents").await,
            0,
            "{label}"
        );
        assert_eq!(
            count(&cat.sql, "SELECT COUNT(*) FROM outbox").await,
            0,
            "{label}"
        );
        assert_eq!(
            count(&cat.sql, "SELECT COUNT(*) FROM objects").await,
            0,
            "{label}"
        );
        assert_eq!(
            count(
                &cat.sql,
                "SELECT COUNT(*) FROM extents WHERE state = 'staged' AND generation_id IS NULL",
            )
            .await,
            6,
            "{label}"
        );
    }

    let valid = make_commit(
        &bucket,
        "obj",
        99,
        good_size,
        placed_with_offsets(good_ids, &good_offsets),
    );
    let record = Recorded::for_test(&valid.generation.id);
    let outcome = cat
        .complete_upload(&target, 5, &DIGEST, &valid, None, record)
        .await
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Applied));
    assert_eq!(count(&cat.sql, "SELECT COUNT(*) FROM generations").await, 1);
    assert_eq!(
        count(&cat.sql, "SELECT COUNT(*) FROM generation_extents").await,
        4
    );
    assert_eq!(count(&cat.sql, "SELECT COUNT(*) FROM outbox").await, 4);
    assert_eq!(count(&cat.sql, "SELECT COUNT(*) FROM objects").await, 1);

    let zero_upload = UploadId::mint([0x33; 16]);
    let zero_ids = insert_staged_upload(&cat.sql, &bucket, &zero_upload, "zero", "z", &[0]).await;
    let zero_target = UploadTarget {
        bucket: &bucket,
        key: "zero",
        id: &zero_upload,
    };
    let zero_commit = make_commit(
        &bucket,
        "zero",
        100,
        0,
        placed_with_offsets(&zero_ids, &[0]),
    );
    let zero_record = Recorded::for_test(&zero_commit.generation.id);
    let outcome = cat
        .complete_upload(&zero_target, 1, &DIGEST, &zero_commit, None, zero_record)
        .await
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Applied));
}

#[derive(Clone, Debug)]
struct LayoutRow {
    ge_seq: i64,
    e_gen_matches: bool,
    e_gen_is_null: bool,
    e_seq: Option<i64>,
    plain_size: i64,
    plain_offset: i64,
}

fn model_accepts(expected_count: i64, expected_size: i64, rows: &[LayoutRow]) -> bool {
    if rows.len() as i64 != expected_count {
        return false;
    }
    let mut sorted = rows.to_vec();
    sorted.sort_by_key(|r| r.ge_seq);
    let mut running = 0i64;
    for (idx, row) in sorted.iter().enumerate() {
        if row.ge_seq != idx as i64 {
            return false;
        }
        if !row.e_gen_matches || row.e_gen_is_null {
            return false;
        }
        if row.e_seq != Some(row.ge_seq) {
            return false;
        }
        if row.plain_offset != running {
            return false;
        }
        running += row.plain_size;
    }
    running == expected_size
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

async fn capture_production_guard_sql() -> &'static str {
    let db = TestSql::with_schema_unrecorded().unwrap();
    let bucket = BucketId::mint([0xb2; 8]);
    insert_bucket(&db, &bucket, "cap").await;
    let upload_id = UploadId::mint([0x44; 16]);
    let ids = insert_staged_upload(&db, &bucket, &upload_id, "cap", "cap", &[100]).await;
    let cat = SqlCatalog::new(CaptureSql {
        db,
        batches: RefCell::new(Vec::new()),
    });
    let target = UploadTarget {
        bucket: &bucket,
        key: "cap",
        id: &upload_id,
    };
    let commit = make_commit(&bucket, "cap", 1, 100, placed_with_offsets(&ids, &[0]));
    let record = Recorded::for_test(&commit.generation.id);
    let outcome = cat
        .complete_upload(&target, 1, &DIGEST, &commit, None, record)
        .await
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Applied));
    let batches = cat.sql.batches.borrow();
    batches[0]
        .iter()
        .map(|(sql, _)| *sql)
        .find(|sql| {
            sql.starts_with("INSERT INTO tx_guard(ok)")
                && sql.contains("generation_extents")
                && sql.contains("plain_offset")
        })
        .expect("GUARD_ADOPTED_LAYOUT statement not found in complete_upload batch")
}

async fn probe_guard(
    db: &TestSql,
    sql: &str,
    gen_id: &str,
    expected_count: i64,
    expected_size: i64,
) -> bool {
    let params = [
        text(gen_id),
        SqlValue::Int(expected_count),
        SqlValue::Int(expected_size),
    ];
    match db.fixture_exec(sql, &params).await {
        Ok(0) => true,
        Err(BridgeError::GuardFailed) => false,
        other => panic!("unexpected guard result for {gen_id}: {other:?}"),
    }
}

#[tokio::test]
async fn guard_adopted_layout_matches_model_and_old_query_on_random_layouts() {
    let prod_sql = capture_production_guard_sql().await;
    let db = TestSql::with_schema_unrecorded().unwrap();
    let bucket = BucketId::mint([0xb3; 8]);
    insert_bucket(&db, &bucket, "model").await;

    let other_gen = "g_other_0000";
    db.fixture_batch(vec![
        (
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
               user_meta_json, extent_count, created_at) \
             VALUES (?1, ?2, 'noise', 'live', 77, '\"e\"', '{}', '{}', 1, 0)",
            vec![text(other_gen), text(bucket.as_str())],
        ),
        (
            "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
               plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
               plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
             VALUES ('x_noise_0', ?1, ?2, 'committed', 0, 0, 77, 141, ?3, 1, ?4, ?5, ?6, ?7, \
               'held', NULL, 0, 0)",
            vec![
                text(bucket.as_str()),
                text(other_gen),
                SqlValue::Blob(vec![0xaa; 48]),
                SqlValue::Blob(vec![0xbb; 73]),
                SqlValue::Blob(vec![0xcc; 16]),
                SqlValue::Blob(vec![0xdd; 32]),
                SqlValue::Blob(vec![0xee; 32]),
            ],
        ),
    ])
    .await
    .unwrap();

    let mut cases: Vec<(String, i64, i64, Vec<LayoutRow>)> = vec![
        ("empty expecting 0/0".into(), 0, 0, vec![]),
        ("empty expecting 1/0".into(), 1, 0, vec![]),
        ("empty expecting 0/1".into(), 0, 1, vec![]),
        (
            "single valid 0-byte".into(),
            1,
            0,
            vec![LayoutRow {
                ge_seq: 0,
                e_gen_matches: true,
                e_gen_is_null: false,
                e_seq: Some(0),
                plain_size: 0,
                plain_offset: 0,
            }],
        ),
        (
            "single valid 100-byte".into(),
            1,
            100,
            vec![LayoutRow {
                ge_seq: 0,
                e_gen_matches: true,
                e_gen_is_null: false,
                e_seq: Some(0),
                plain_size: 100,
                plain_offset: 0,
            }],
        ),
        (
            "single non-zero offset".into(),
            1,
            100,
            vec![LayoutRow {
                ge_seq: 0,
                e_gen_matches: true,
                e_gen_is_null: false,
                e_seq: Some(0),
                plain_size: 100,
                plain_offset: 1,
            }],
        ),
        (
            "single seq starts at 1".into(),
            1,
            100,
            vec![LayoutRow {
                ge_seq: 1,
                e_gen_matches: true,
                e_gen_is_null: false,
                e_seq: Some(1),
                plain_size: 100,
                plain_offset: 0,
            }],
        ),
        (
            "seq gap 0 and 2".into(),
            2,
            200,
            vec![
                LayoutRow {
                    ge_seq: 0,
                    e_gen_matches: true,
                    e_gen_is_null: false,
                    e_seq: Some(0),
                    plain_size: 100,
                    plain_offset: 0,
                },
                LayoutRow {
                    ge_seq: 2,
                    e_gen_matches: true,
                    e_gen_is_null: false,
                    e_seq: Some(2),
                    plain_size: 100,
                    plain_offset: 100,
                },
            ],
        ),
        (
            "foreign generation_id".into(),
            2,
            200,
            vec![
                LayoutRow {
                    ge_seq: 0,
                    e_gen_matches: true,
                    e_gen_is_null: false,
                    e_seq: Some(0),
                    plain_size: 100,
                    plain_offset: 0,
                },
                LayoutRow {
                    ge_seq: 1,
                    e_gen_matches: false,
                    e_gen_is_null: false,
                    e_seq: Some(1),
                    plain_size: 100,
                    plain_offset: 100,
                },
            ],
        ),
        (
            "null generation_id".into(),
            2,
            200,
            vec![
                LayoutRow {
                    ge_seq: 0,
                    e_gen_matches: true,
                    e_gen_is_null: false,
                    e_seq: Some(0),
                    plain_size: 100,
                    plain_offset: 0,
                },
                LayoutRow {
                    ge_seq: 1,
                    e_gen_matches: false,
                    e_gen_is_null: true,
                    e_seq: Some(1),
                    plain_size: 100,
                    plain_offset: 100,
                },
            ],
        ),
        (
            "e.seq mismatches ge.seq".into(),
            2,
            200,
            vec![
                LayoutRow {
                    ge_seq: 0,
                    e_gen_matches: true,
                    e_gen_is_null: false,
                    e_seq: Some(0),
                    plain_size: 100,
                    plain_offset: 0,
                },
                LayoutRow {
                    ge_seq: 1,
                    e_gen_matches: true,
                    e_gen_is_null: false,
                    e_seq: Some(2),
                    plain_size: 100,
                    plain_offset: 100,
                },
            ],
        ),
    ];

    let mut rng = Rng(0x651_0000_0001);
    for i in 0..120usize {
        let len = (rng.range(10) + 1) as usize;
        let mut rows = Vec::with_capacity(len);
        let mut offset = 0i64;
        for seq in 0..len {
            let size = match rng.range(5) {
                0 => 0,
                _ => (rng.range(500) + 1) as i64,
            };
            rows.push(LayoutRow {
                ge_seq: seq as i64,
                e_gen_matches: true,
                e_gen_is_null: false,
                e_seq: Some(seq as i64),
                plain_size: size,
                plain_offset: offset,
            });
            offset += size;
        }
        let mut expected_count = len as i64;
        let mut expected_size = offset;
        let kind = rng.range(9);
        let pick = rng.range(len as u64) as usize;
        match kind {
            0 | 1 => {}
            2 => expected_count += if rng.range(2) == 0 { 1 } else { -1 },
            3 => expected_size += if rng.range(2) == 0 { 1 } else { -1 },
            4 => rows[pick].plain_offset += (rng.range(5) + 1) as i64,
            5 => rows[pick].plain_offset -= (rng.range(5) + 1) as i64,
            6 => {
                rows[pick].ge_seq += (len + 1) as i64;
                rows[pick].e_seq = Some(rows[pick].ge_seq);
            }
            7 => {
                rows[pick].e_gen_matches = false;
                rows[pick].e_gen_is_null = rng.range(2) == 0;
            }
            _ => rows[pick].e_seq = Some(rows[pick].ge_seq + 1),
        }
        cases.push((
            format!("random #{i} kind={kind}"),
            expected_count,
            expected_size,
            rows,
        ));
    }

    let mut valid_seen = 0usize;
    let mut invalid_seen = 0usize;
    for (case_idx, (label, expected_count, expected_size, rows)) in cases.into_iter().enumerate() {
        let gen_id = format!("g_case_{case_idx:04}");
        let mut stmts: Vec<(&'static str, Vec<SqlValue>)> = Vec::with_capacity(2 + 2 * rows.len());
        stmts.push((
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
               user_meta_json, extent_count, created_at) \
             VALUES (?1, ?2, ?3, 'live', ?4, '\"e\"', '{}', '{}', ?5, 0)",
            vec![
                text(&gen_id),
                text(bucket.as_str()),
                text(&format!("k_{case_idx}")),
                SqlValue::Int(expected_size.max(0)),
                SqlValue::Int(expected_count.max(0)),
            ],
        ));
        for (row_idx, row) in rows.iter().enumerate() {
            let eid = format!("x_c{case_idx:04}_{row_idx:02}");
            let (e_gen, state) = if row.e_gen_is_null {
                (SqlValue::Null, "staged")
            } else if row.e_gen_matches {
                (text(&gen_id), "committed")
            } else {
                (text(other_gen), "committed")
            };
            let e_seq = row.e_seq.map_or(SqlValue::Null, SqlValue::Int);
            stmts.push((
                "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
                   plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
                   plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?12, ?13, \
                   'held', NULL, 0, 0)",
                vec![
                    text(&eid),
                    text(bucket.as_str()),
                    e_gen,
                    text(state),
                    e_seq,
                    SqlValue::Int(row.plain_offset),
                    SqlValue::Int(row.plain_size),
                    SqlValue::Int(row.plain_size + 64),
                    SqlValue::Blob(vec![0xaa; 48]),
                    SqlValue::Blob(vec![0xbb; 73]),
                    SqlValue::Blob(vec![0xcc; 16]),
                    SqlValue::Blob(vec![0xdd; 32]),
                    SqlValue::Blob(vec![0xee; 32]),
                ],
            ));
        }
        stmts.push((
            "DELETE FROM generation_extents WHERE generation_id = ?1",
            vec![text(&gen_id)],
        ));
        for (row_idx, row) in rows.iter().enumerate() {
            let eid = format!("x_c{case_idx:04}_{row_idx:02}");
            stmts.push((
                "INSERT INTO generation_extents(generation_id, seq, extent_id, plain_offset) \
                 VALUES (?1, ?2, ?3, ?4)",
                vec![
                    text(&gen_id),
                    SqlValue::Int(row.ge_seq),
                    text(&eid),
                    SqlValue::Int(row.plain_offset),
                ],
            ));
        }
        db.fixture_batch(stmts).await.unwrap();

        let want = model_accepts(expected_count, expected_size, &rows);
        let got_prod = probe_guard(&db, prod_sql, &gen_id, expected_count, expected_size).await;
        let got_old = probe_guard(
            &db,
            OLD_GUARD_LAYOUT_SQL,
            &gen_id,
            expected_count,
            expected_size,
        )
        .await;
        assert_eq!(
            got_prod, want,
            "{label}: prod={got_prod} model={want} old={got_old} rows={rows:?}"
        );
        assert_eq!(
            got_prod, got_old,
            "{label}: prod={got_prod} old={got_old} model={want} rows={rows:?}"
        );
        if want {
            valid_seen += 1;
        } else {
            invalid_seen += 1;
        }
    }
    assert!(
        valid_seen >= 20,
        "expected >=20 valid layouts, saw {valid_seen}"
    );
    assert!(
        invalid_seen >= 80,
        "expected >=80 invalid layouts, saw {invalid_seen}"
    );
}

#[tokio::test]
async fn guard_adopted_layout_refuses_negative_seq_null_offset_and_offset_drift() {
    let prod_sql = capture_production_guard_sql().await;
    let db = TestSql::with_schema_unrecorded().unwrap();
    let bucket = BucketId::mint([0xb4; 8]);
    insert_bucket(&db, &bucket, "strict").await;

    let blob_row = |eid: &str, gen_id: &str, seq: i64, e_off: SqlValue| -> Stmt {
        (
            "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
               plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
               plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
             VALUES (?1, ?2, ?3, 'committed', ?4, ?5, 100, 164, ?6, 1, ?7, ?8, ?9, ?10, \
               'held', NULL, 0, 0)",
            vec![
                text(eid),
                text(bucket.as_str()),
                text(gen_id),
                SqlValue::Int(seq),
                e_off,
                SqlValue::Blob(vec![0xaa; 48]),
                SqlValue::Blob(vec![0xbb; 73]),
                SqlValue::Blob(vec![0xcc; 16]),
                SqlValue::Blob(vec![0xdd; 32]),
                SqlValue::Blob(vec![0xee; 32]),
            ],
        )
    };
    let gen_row = |gen_id: &str, key: &str, size: i64, cnt: i64| -> Stmt {
        (
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
               user_meta_json, extent_count, created_at) \
             VALUES (?1, ?2, ?3, 'live', ?4, '\"e\"', '{}', '{}', ?5, 0)",
            vec![
                text(gen_id),
                text(bucket.as_str()),
                text(key),
                SqlValue::Int(size),
                SqlValue::Int(cnt),
            ],
        )
    };
    let ge_row = |gen_id: &str, seq: i64, eid: &str, off: i64| -> Stmt {
        (
            "INSERT INTO generation_extents(generation_id, seq, extent_id, plain_offset) \
             VALUES (?1, ?2, ?3, ?4)",
            vec![
                text(gen_id),
                SqlValue::Int(seq),
                text(eid),
                SqlValue::Int(off),
            ],
        )
    };

    db.fixture_batch(vec![
        gen_row("g_neg", "neg", 200, 2),
        blob_row("x_neg_0", "g_neg", -1, SqlValue::Int(0)),
        blob_row("x_neg_1", "g_neg", 1, SqlValue::Int(100)),
        gen_row("g_null", "null", 100, 1),
        blob_row("x_null_0", "g_null", 0, SqlValue::Null),
        ge_row("g_null", 0, "x_null_0", 0),
        gen_row("g_drift", "drift", 100, 1),
        blob_row("x_drift_0", "g_drift", 0, SqlValue::Int(0)),
        (
            "DELETE FROM generation_extents WHERE generation_id = 'g_drift'",
            vec![],
        ),
        ge_row("g_drift", 0, "x_drift_0", 5),
    ])
    .await
    .unwrap();

    assert!(!probe_guard(&db, prod_sql, "g_neg", 2, 200).await);
    assert!(!probe_guard(&db, prod_sql, "g_null", 1, 100).await);
    assert!(!probe_guard(&db, prod_sql, "g_drift", 1, 100).await);
}
