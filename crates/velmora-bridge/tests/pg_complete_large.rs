#![cfg(feature = "testkit-pg")]

use std::cell::{Cell, RefCell};

use bytes::BytesMut;
#[expect(clippy::disallowed_types)]
use serde_json::Value;
use tokio_postgres::types::{FromSql, IsNull, ToSql, Type};
use tokio_postgres::Client;
use velmora_bridge::pg::normalize_statement;
use velmora_bridge::recovery::Recorded;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{
    BucketId, Catalog, CompleteUpload, CompleteUploadParts, Dialect, ExtentId, ExtentPlacement,
    GenerationId, GenerationRow, GenerationState, PartPlacement, PublishOutcome, Result, Row, Sql,
    SqlLimits, SqlValue, UnixMs, UploadId, UploadTarget,
};

const T0: i64 = 1_762_992_000_123;
const BUCKET: &str = "b_0123456789abcdef";
const DIGEST: [u8; 32] = [0xd1; 32];
const PARTS: u32 = 10_000;
const PART_SIZE: u64 = 100;
const UPLOADS: u32 = 7;

#[derive(Debug)]
struct NullBind;

static NULL_BIND: NullBind = NullBind;

impl ToSql for NullBind {
    fn to_sql(
        &self,
        _ty: &Type,
        _out: &mut BytesMut,
    ) -> std::result::Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        Ok(IsNull::Yes)
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    tokio_postgres::types::to_sql_checked!();
}

struct RawJson(String);

impl FromSql<'_> for RawJson {
    fn from_sql(
        _ty: &Type,
        raw: &[u8],
    ) -> std::result::Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self(std::str::from_utf8(raw)?.to_owned()))
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::JSON || *ty == Type::TEXT
    }
}

fn typed_params(params: &[SqlValue]) -> Vec<(&(dyn ToSql + Sync), Type)> {
    params
        .iter()
        .map(|value| match value {
            SqlValue::Null => (&NULL_BIND as &(dyn ToSql + Sync), Type::UNKNOWN),
            SqlValue::Int(v) => (v as &(dyn ToSql + Sync), Type::INT8),
            SqlValue::Text(v) => (v as &(dyn ToSql + Sync), Type::TEXT),
            SqlValue::Blob(v) => (v as &(dyn ToSql + Sync), Type::BYTEA),
        })
        .collect()
}

#[derive(Clone, Debug, Default)]
struct PlanMetrics {
    shared_buffers: u64,
    scan_rows: u64,
    rows_removed: u64,
    exec_ms: f64,
    nodes: Vec<String>,
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
fn walk_plan(node: &Value, scan_rows: &mut u64, rows_removed: &mut u64, nodes: &mut Vec<String>) {
    let loops = node
        .get("Actual Loops")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let kind = node.get("Node Type").and_then(Value::as_str).unwrap_or("");
    if matches!(
        kind,
        "Seq Scan"
            | "Index Scan"
            | "Index Only Scan"
            | "Bitmap Heap Scan"
            | "Tid Scan"
            | "Function Scan"
            | "CTE Scan"
    ) {
        let rows = node
            .get("Actual Rows")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let total = (rows * loops as f64).round() as u64;
        *scan_rows = scan_rows.saturating_add(total);
        let target = node
            .get("Index Name")
            .or_else(|| node.get("Relation Name"))
            .or_else(|| node.get("CTE Name"))
            .or_else(|| node.get("Function Name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        nodes.push(format!("{kind}({target})={total}"));
    }
    for key in [
        "Rows Removed by Filter",
        "Rows Removed by Join Filter",
        "Rows Removed by Index Recheck",
    ] {
        if let Some(removed) = node.get(key).and_then(Value::as_f64) {
            *rows_removed = rows_removed.saturating_add((removed * loops as f64).round() as u64);
        }
    }
    if let Some(children) = node.get("Plans").and_then(Value::as_array) {
        for child in children {
            walk_plan(child, scan_rows, rows_removed, nodes);
        }
    }
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
async fn explain_metrics(
    client: &Client,
    sql: &str,
    params: &[SqlValue],
) -> std::result::Result<PlanMetrics, String> {
    let pg_sql = normalize_statement(sql).map_err(|e| format!("normalize: {e}"))?;
    let explain_sql = format!("EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) {pg_sql}");
    let bound = typed_params(params);
    let rows = client
        .query_typed(&explain_sql, &bound)
        .await
        .map_err(|e| format!("{:?}: {e}", e.code().map(|c| c.code())))?;
    let RawJson(raw) = rows[0].get(0);
    let parsed: Value = serde_json::from_str(&raw).map_err(|e| format!("json: {e}"))?;
    let top = &parsed[0];
    let plan = &top["Plan"];
    let hit = plan
        .get("Shared Hit Blocks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let read = plan
        .get("Shared Read Blocks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let exec_ms = top
        .get("Execution Time")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let mut scan_rows = 0;
    let mut rows_removed = 0;
    let mut nodes = Vec::new();
    walk_plan(plan, &mut scan_rows, &mut rows_removed, &mut nodes);
    Ok(PlanMetrics {
        shared_buffers: hit.saturating_add(read),
        scan_rows,
        rows_removed,
        exec_ms,
        nodes,
    })
}

#[derive(Debug, Default)]
struct BatchProbe {
    adopt: Vec<PlanMetrics>,
    references: Option<PlanMetrics>,
    guard: Option<PlanMetrics>,
    guard_modes: Vec<(&'static str, PlanMetrics)>,
    post: Option<PlanMetrics>,
}

async fn probe_batch(
    client: &Client,
    stmts: &[(&'static str, Vec<SqlValue>)],
) -> std::result::Result<BatchProbe, String> {
    client
        .batch_execute(
            "BEGIN READ WRITE, ISOLATION LEVEL READ COMMITTED; \
             SET LOCAL statement_timeout = '20s';",
        )
        .await
        .map_err(|e| format!("begin: {e}"))?;
    let mut probe = BatchProbe::default();
    for (sql, params) in stmts {
        let is_adopt = (sql.starts_with("WITH m(extent_id")
            || sql.starts_with("WITH selected(number"))
            && sql.contains("UPDATE extents");
        let is_refs = sql.starts_with("INSERT INTO generation_extents");
        let is_guard = sql.starts_with("INSERT INTO tx_guard(ok)")
            && sql.contains("generation_extents")
            && sql.contains("plain_offset");
        let is_post = sql.starts_with("INSERT INTO outbox");

        if is_adopt || is_refs || is_guard || is_post {
            let label = if is_adopt {
                "adopt"
            } else if is_refs {
                "references"
            } else if is_guard {
                "guard"
            } else {
                "post"
            };
            let metrics = match explain_metrics(client, sql, params).await {
                Ok(m) => m,
                Err(e) => {
                    let _ = client.batch_execute("ROLLBACK").await;
                    return Err(format!("{label}: {e}"));
                }
            };
            if is_adopt {
                probe.adopt.push(metrics);
            } else if is_refs {
                probe.references = Some(metrics);
            } else if is_guard {
                probe.guard = Some(metrics);
                for (mode, setting) in [
                    ("enable_nestloop=off", "SET LOCAL enable_nestloop = off"),
                    ("enable_hashjoin=off", "SET LOCAL enable_hashjoin = off"),
                    ("enable_mergejoin=off", "SET LOCAL enable_mergejoin = off"),
                ] {
                    let save = format!("SAVEPOINT sp; {setting};");
                    if let Err(e) = client.batch_execute(&save).await {
                        let _ = client.batch_execute("ROLLBACK").await;
                        return Err(format!("guard[{mode}] setup: {e}"));
                    }
                    let mode_metrics = explain_metrics(client, sql, params).await;
                    let _ = client
                        .batch_execute("ROLLBACK TO SAVEPOINT sp; RELEASE SAVEPOINT sp;")
                        .await;
                    match mode_metrics {
                        Ok(m) => probe.guard_modes.push((mode, m)),
                        Err(e) => {
                            let _ = client.batch_execute("ROLLBACK").await;
                            return Err(format!("guard[{mode}]: {e}"));
                        }
                    }
                }
            } else {
                probe.post = Some(metrics);
            }
        } else {
            let pg_sql = normalize_statement(sql).map_err(|e| format!("normalize: {e}"))?;
            let bound = typed_params(params);
            if let Err(e) = client.execute_typed(&pg_sql, &bound).await {
                let _ = client.batch_execute("ROLLBACK").await;
                return Err(format!("exec {sql}: {e}"));
            }
        }
    }
    let _ = client.batch_execute("ROLLBACK").await;
    Ok(probe)
}

struct ProbingSql {
    db: TestSql,
    probe_next: Cell<bool>,
    probes: RefCell<Vec<std::result::Result<BatchProbe, String>>>,
}

impl Sql for ProbingSql {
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
        if self.probe_next.replace(false) {
            let client = self.db.postgres().unwrap().client().await.unwrap();
            let probed = probe_batch(&client, &stmts).await;
            self.probes.borrow_mut().push(probed);
        }
        self.db.batch(stmts).await
    }
}

struct StagedUpload {
    bucket: BucketId,
    upload_id: UploadId,
    key: String,
    gen_id: GenerationId,
    parts: u32,
    created: UnixMs,
    placements: Vec<ExtentPlacement>,
    part_placements: Vec<PartPlacement>,
}

async fn init_bucket(client: &Client) {
    client
        .batch_execute(
            "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, \
               created_at) \
             VALUES ('b_0123456789abcdef', 'large', 'owner', decode('07', 'hex'), 1, 1, 0)",
        )
        .await
        .unwrap();
}

async fn stage_upload(client: &Client, idx: u32, parts: u32) -> StagedUpload {
    let tag = format!("u{idx:03}");
    let upload_id = UploadId::new(format!("u_{idx:032x}"));
    let key = format!("k_{idx:03}");
    let created = UnixMs(T0 + i64::from(idx) * 1000);
    let mut rand = [0u8; 8];
    rand[4..8].copy_from_slice(&idx.to_be_bytes());
    let gen_id = GenerationId::mint(created, rand);
    let n = i64::from(parts);
    let part_size = PART_SIZE as i64;
    let cipher_size = part_size + 64;
    let u_str = upload_id.as_str();
    let k_str = key.as_str();
    let b_str = BUCKET;
    let t_str = tag.as_str();

    client
        .execute_typed(
            "INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, \
               revision, initiated_at, sha256_composite) \
             VALUES ($1, $2, $3, '{}', '{}', 'open', $4, $5, 0)",
            &[
                (&u_str as &(dyn ToSql + Sync), Type::TEXT),
                (&b_str, Type::TEXT),
                (&k_str, Type::TEXT),
                (&n, Type::INT8),
                (&T0, Type::INT8),
            ],
        )
        .await
        .unwrap();

    client
        .execute_typed(
            "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
               plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
               plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
             SELECT 'x_' || $1 || '_' || lpad(i::text, 5, '0'), $2, NULL, 'staged', NULL, NULL, \
                    $3, $4, decode(repeat('aa', 48), 'hex'), 1, \
                    decode(repeat('bb', 73), 'hex'), decode(repeat('cc', 16), 'hex'), \
                    decode(repeat('dd', 32), 'hex'), decode(repeat('ee', 32), 'hex'), \
                    'held', NULL, 0, $5 \
               FROM generate_series(1, $6::bigint) AS i",
            &[
                (&t_str as &(dyn ToSql + Sync), Type::TEXT),
                (&b_str, Type::TEXT),
                (&part_size, Type::INT8),
                (&cipher_size, Type::INT8),
                (&T0, Type::INT8),
                (&n, Type::INT8),
            ],
        )
        .await
        .unwrap();

    client
        .execute_typed(
            "INSERT INTO upload_parts(upload_id, part_number, extent_id, size, etag, uploaded_at, \
               sha256_evidence) \
             SELECT $1, i, 'x_' || $2 || '_' || lpad(i::text, 5, '0'), $3, \
                    '\"etag-' || i::text || '\"', $4, NULL \
               FROM generate_series(1, $5::bigint) AS i",
            &[
                (&u_str as &(dyn ToSql + Sync), Type::TEXT),
                (&t_str, Type::TEXT),
                (&part_size, Type::INT8),
                (&T0, Type::INT8),
                (&n, Type::INT8),
            ],
        )
        .await
        .unwrap();

    let mut placements = Vec::with_capacity(parts as usize);
    let mut part_placements = Vec::with_capacity(parts as usize);
    for i in 1..=parts {
        let seq = i - 1;
        let off = u64::from(seq) * PART_SIZE;
        let extent_id = ExtentId::new(format!("x_{tag}_{i:05}"));
        placements.push(ExtentPlacement {
            extent_id: extent_id.clone(),
            seq,
            plain_offset: off,
        });
        part_placements.push(PartPlacement {
            number: i as u16,
            first: extent_id,
            seq,
            plain_offset: off,
        });
    }

    StagedUpload {
        bucket: BucketId::new(BUCKET),
        upload_id,
        key,
        gen_id,
        parts,
        created,
        placements,
        part_placements,
    }
}

fn generation_row(u: &StagedUpload) -> GenerationRow {
    GenerationRow {
        id: u.gen_id.clone(),
        bucket_id: u.bucket.clone(),
        key: u.key.clone(),
        state: GenerationState::Live,
        size: u64::from(u.parts) * PART_SIZE,
        etag: format!("\"etag-{}\"", u.parts),
        checksum_json: None,
        content_json: "{}".into(),
        user_meta_json: "{}".into(),
        extent_count: u.parts,
        created_at: u.created,
        retired_at: None,
    }
}

fn assert_no_generation_index(label: &str, m: &PlanMetrics) {
    assert!(
        !m.nodes.iter().any(|s| s.contains("extents_by_generation")),
        "{label}: used extents_by_generation ({m:?})"
    );
}

fn assert_guard_linear(label: &str, m: &PlanMetrics, n: u64) {
    assert_no_generation_index(label, m);
    assert!(
        m.scan_rows <= 3 * n,
        "{label}: guard scanned {} rows (limit {}, {m:?})",
        m.scan_rows,
        3 * n
    );
    assert!(
        m.rows_removed <= 10,
        "{label}: guard rejected {} rows (limit 10, {m:?})",
        m.rows_removed
    );
    assert!(
        m.shared_buffers <= 15 * n,
        "{label}: guard read {} shared buffers (limit {}, {m:?})",
        m.shared_buffers,
        15 * n
    );
}

#[tokio::test]
async fn seven_ten_thousand_part_completes_succeed_with_linear_plans() {
    if !TestSql::postgres_selected() {
        return;
    }
    let db = TestSql::with_schema().unwrap();
    let client = db.postgres().unwrap().client().await.unwrap();
    init_bucket(&client).await;

    let cat = SqlCatalog::new(ProbingSql {
        db,
        probe_next: Cell::new(false),
        probes: RefCell::new(Vec::new()),
    });

    for idx in 1..=UPLOADS {
        let u = stage_upload(&client, idx, PARTS).await;
        let target = UploadTarget {
            bucket: &u.bucket,
            key: &u.key,
            id: &u.upload_id,
        };
        let commit = CompleteUpload {
            headers_sent: false,
            generation: generation_row(&u),
            placements: u.placements,
            now: u.created.plus_ms(5),
        };
        let record = Recorded::for_test(&u.gen_id);
        if idx == 1 || idx == UPLOADS {
            cat.sql.probe_next.set(true);
        }
        let outcome = cat
            .complete_upload(&target, u64::from(PARTS), &DIGEST, &commit, None, record)
            .await
            .unwrap();
        assert!(
            matches!(outcome, PublishOutcome::Applied),
            "upload {idx}/{UPLOADS} failed: {outcome:?}; probes={:?}",
            cat.sql.probes.borrow()
        );

        let g_str = u.gen_id.as_str();
        let row = client
            .query_one(
                "SELECT g.extent_count, g.size, \
                        (SELECT COUNT(*) FROM generation_extents WHERE generation_id = $1), \
                        (SELECT COUNT(*) FROM outbox WHERE generation_id = $1) \
                   FROM generations g WHERE g.id = $1",
                &[&g_str],
            )
            .await
            .unwrap();
        let got: (i64, i64, i64, i64) = (row.get(0), row.get(1), row.get(2), row.get(3));
        let want_n = i64::from(PARTS);
        assert_eq!(got, (want_n, want_n * PART_SIZE as i64, want_n, want_n));

        if idx == 2 || idx == UPLOADS - 1 {
            client
                .batch_execute(
                    "ANALYZE extents, generation_extents, upload_parts, \
                     upload_part_extents, uploads;",
                )
                .await
                .unwrap();
        }
    }

    let probes = cat.sql.probes.borrow();
    assert_eq!(
        probes.len(),
        2,
        "expected probes for upload 1 and {UPLOADS}"
    );
    let first = probes[0]
        .as_ref()
        .unwrap_or_else(|e| panic!("upload 1 probe failed: {e}"));
    let last = probes[1]
        .as_ref()
        .unwrap_or_else(|e| panic!("upload {UPLOADS} probe failed: {e}"));

    let n = u64::from(PARTS);
    for (tag, probe) in [("upload 1", first), ("upload 7", last)] {
        assert_eq!(probe.adopt.len(), 1, "{tag}: expected 1 adopt statement");
        let adopt = &probe.adopt[0];
        assert_no_generation_index(tag, adopt);
        assert!(
            adopt.scan_rows <= 8 * n,
            "{tag}: adopt scanned {} rows ({adopt:?})",
            adopt.scan_rows
        );
        assert!(
            adopt.rows_removed <= n,
            "{tag}: adopt rejected {} rows ({adopt:?})",
            adopt.rows_removed
        );
        assert!(
            adopt.shared_buffers <= 60 * n,
            "{tag}: adopt read {} buffers ({adopt:?})",
            adopt.shared_buffers
        );

        let refs = probe
            .references
            .as_ref()
            .expect("ADOPTED_REFERENCES_PG not probed");
        assert_no_generation_index(tag, refs);
        assert!(
            refs.scan_rows <= 4 * n,
            "{tag}: references scanned {} rows ({refs:?})",
            refs.scan_rows
        );
        assert!(
            refs.rows_removed <= n,
            "{tag}: references rejected {} rows ({refs:?})",
            refs.rows_removed
        );
        assert!(
            refs.shared_buffers <= 15 * n,
            "{tag}: references read {} buffers ({refs:?})",
            refs.shared_buffers
        );

        let guard = probe
            .guard
            .as_ref()
            .expect("GUARD_ADOPTED_LAYOUT_PG not probed");
        assert_guard_linear(tag, guard, n);

        let post = probe.post.as_ref().expect("POST_ADOPTED not probed");
        assert_no_generation_index(tag, post);
        assert!(
            post.scan_rows <= 2 * n,
            "{tag}: post scanned {} rows ({post:?})",
            post.scan_rows
        );
        assert_eq!(
            post.rows_removed, 0,
            "{tag}: post rejected {} rows ({post:?})",
            post.rows_removed
        );
        assert!(
            post.shared_buffers <= 20 * n,
            "{tag}: post read {} buffers ({post:?})",
            post.shared_buffers
        );
    }

    assert_eq!(last.guard_modes.len(), 3);
    for (mode, metrics) in &last.guard_modes {
        assert_guard_linear(&format!("upload 7 [{mode}]"), metrics, n);
    }

    let g1 = first.guard.as_ref().unwrap();
    let g7 = last.guard.as_ref().unwrap();
    assert!(
        g7.scan_rows <= g1.scan_rows + n / 10,
        "upload 7 guard scanned {} rows vs upload 1 {} ({g1:?} vs {g7:?})",
        g7.scan_rows,
        g1.scan_rows
    );
    assert!(
        g7.shared_buffers <= g1.shared_buffers.saturating_mul(3).max(8 * n),
        "upload 7 guard read {} buffers vs upload 1 {} ({g1:?} vs {g7:?})",
        g7.shared_buffers,
        g1.shared_buffers
    );
    assert!(g1.exec_ms >= 0.0 && g7.exec_ms >= 0.0);
    drop(probes);

    client
        .batch_execute(
            "ANALYZE extents, generation_extents, upload_parts, upload_part_extents, uploads;",
        )
        .await
        .unwrap();

    let parts_n = 1_000u32;
    let u8 = stage_upload(&client, UPLOADS + 1, parts_n).await;
    let target = UploadTarget {
        bucket: &u8.bucket,
        key: &u8.key,
        id: &u8.upload_id,
    };
    let commit = CompleteUploadParts {
        headers_sent: false,
        generation: generation_row(&u8),
        parts: u8.part_placements,
        now: u8.created.plus_ms(5),
    };
    let record = Recorded::for_test(&u8.gen_id);
    cat.sql.probe_next.set(true);
    let outcome = cat
        .complete_upload_parts(&target, u64::from(parts_n), &DIGEST, &commit, None, record)
        .await
        .unwrap();
    assert!(matches!(outcome, PublishOutcome::Applied));

    let probes = cat.sql.probes.borrow();
    let probe = probes[2]
        .as_ref()
        .unwrap_or_else(|e| panic!("complete_upload_parts probe failed: {e}"));
    assert_eq!(
        probe.adopt.len(),
        4,
        "1000 parts split into 4 chunks of 256"
    );
    for (chunk_idx, adopt) in probe.adopt.iter().enumerate() {
        assert_no_generation_index("complete_upload_parts", adopt);
        assert!(
            adopt.scan_rows <= 12 * 256,
            "chunk {chunk_idx}: scanned {} rows ({adopt:?})",
            adopt.scan_rows
        );
        assert!(
            adopt.rows_removed <= 256,
            "chunk {chunk_idx}: rejected {} rows ({adopt:?})",
            adopt.rows_removed
        );
        assert!(
            adopt.shared_buffers <= 60 * 256,
            "chunk {chunk_idx}: read {} buffers ({adopt:?})",
            adopt.shared_buffers
        );
    }
    let guard = probe
        .guard
        .as_ref()
        .expect("GUARD_ADOPTED_LAYOUT_PG not probed");
    assert_guard_linear("complete_upload_parts", guard, u64::from(parts_n));
}
