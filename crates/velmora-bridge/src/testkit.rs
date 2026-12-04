//! Native test doubles for the ports (feature `testkit`; frozen with the
//! contract). Single-threaded by design, like the Worker: use them on a
//! current-thread runtime.
//!
//! - [`RusqliteSql`]: `Sql` over an in-memory SQLite with the D1 schema;
//!   `batch` is one transaction that rolls back entirely on any failure.
//! - [`MemBlobStore`]: `BlobStore` in memory, with stored metadata; `put`
//!   refuses bytes whose SHA-256 differs from `cipher_sha256`, as R2 does.
//! - [`FixedClock`]: settable `Clock`.
//! - [`FakeJobs`]: records sends; `drop_next(n)` loses the next `n`.
//! - [`TestKek`]: fixed, non-secret KEKs.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use rusqlite::types::{Value, ValueRef};
use rusqlite::{params_from_iter, Connection, StatementStatus};
use sha2::{Digest, Sha256};

use crate::meter::Meter;
pub use crate::meter::{Tally, WriteOp, WriteReport};
use crate::ports::{
    BlobMeta, BlobStore, Catalog, Clock, Guard, JobSink, Kek, PublishOutcome, ReadAheadBlob, Row,
    Sql, SqlValue, UploadTarget, MAX_QUEUE_DELAY_SECS, MAX_SQL_INT, MAX_SQL_PARAMS,
    MAX_SQL_VALUE_BYTES,
};
use crate::recovery::{is_protected_key, tombstone_id, Recorded, Unpublished, ERR_RECORD_DELETE};
use crate::types::{
    BridgeError, BucketId, ByteSpan, CommitGeneration, CompleteUpload, CopyGeneration, ExtentId,
    Job, KekBytes, Precondition, Result, UnixMs,
};

#[cfg(feature = "testkit-pg")]
#[path = "testkit_pg.rs"]
mod postgres;
#[cfg(all(
    test,
    feature = "testkit-pg",
    feature = "pg-test-record",
    not(target_arch = "wasm32")
))]
pub(crate) use postgres::connect as connect_test_postgres;
#[cfg(feature = "testkit-pg")]
pub use postgres::{
    session_connects as pg_session_connects, session_resets as pg_session_resets,
    write_tx as pg_write_tx, TestPostgres,
};

/// Selects the catalogue fixture explicitly requested by the test environment.
/// A configured PostgreSQL connection that fails never falls back to SQLite.
pub enum TestSql {
    Sqlite(Box<RusqliteSql>),
    #[cfg(feature = "testkit-pg")]
    Postgres(Box<TestPostgres>),
}

impl TestSql {
    pub fn postgres_selected() -> bool {
        std::env::var_os("VELMORA_TEST_PG_URL").is_some()
    }

    pub fn with_schema() -> Result<Self> {
        Self::open(true, true)
    }

    pub fn with_schema_unarmed() -> Result<Self> {
        Self::open(false, true)
    }

    /// For port tests that execute synthetic statements, not catalogue paths.
    pub fn with_schema_unrecorded() -> Result<Self> {
        Self::open(true, false)
    }

    /// The cost bench: unarmed like the replay's start, and kept out of the
    /// statement-coverage recording (it runs a bench-only setup statement,
    /// `ARM_USAGE`, through the catalogue so the trace replays it).
    pub fn with_schema_unarmed_unrecorded() -> Result<Self> {
        Self::open(false, false)
    }

    fn open(armed: bool, _record: bool) -> Result<Self> {
        if Self::postgres_selected() {
            #[cfg(feature = "testkit-pg")]
            return Ok(Self::Postgres(Box::new(TestPostgres::new(armed, _record)?)));
            #[cfg(not(feature = "testkit-pg"))]
            return Err(BridgeError::Sql(
                "pg testkit: VELMORA_TEST_PG_URL requires --features testkit-pg".into(),
            ));
        }
        if armed {
            RusqliteSql::with_schema().map(Box::new).map(Self::Sqlite)
        } else {
            RusqliteSql::with_schema_unarmed()
                .map(Box::new)
                .map(Self::Sqlite)
        }
    }

    #[cfg(feature = "testkit-pg")]
    pub fn postgres(&self) -> Option<&TestPostgres> {
        match self {
            Self::Sqlite(_) => None,
            Self::Postgres(pg) => Some(pg),
        }
    }

    #[cfg(feature = "testkit-pg")]
    pub fn postgres_lock_key(&self) -> Option<i64> {
        self.postgres().map(TestPostgres::lock_key)
    }

    /// Picks fixture-only SQL without putting either dialect in catalogue metrics.
    pub fn fixture<'a>(&self, sqlite: &'a str, _postgres: &'a str) -> &'a str {
        match self {
            Self::Sqlite(_) => sqlite,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(_) => _postgres,
        }
    }

    /// Execute an assertion or fixture query without counting it as production
    /// catalogue statement coverage.
    pub async fn fixture_query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(db) => db.query(sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_sql.query(sql, params).await,
        }
    }

    pub async fn fixture_exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        match self {
            Self::Sqlite(db) => db.exec(sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_sql.exec(sql, params).await,
        }
    }

    pub async fn fixture_batch(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> Result<Vec<u64>> {
        match self {
            Self::Sqlite(db) => db.batch(stmts).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_sql.batch(stmts).await,
        }
    }

    /// PostgreSQL: finish the test pool's pending session resets on this
    /// runtime (a no-op on SQLite). A caller comparing its own count with the
    /// server's settles first.
    pub async fn settle(&self) {
        #[cfg(feature = "testkit-pg")]
        if let Self::Postgres(db) = self {
            db.settle().await;
        }
    }

    /// Fixture query for a synchronous assertion or test hook.
    pub fn fixture_query_now(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(db) => db.query_now(sql, params),
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_query_now(sql, params),
        }
    }

    /// Run fixture-only DDL or data setup in the isolated test schema.
    pub fn fixture_script(&self, script: &str) -> Result<()> {
        match self {
            Self::Sqlite(db) => db.apply(script),
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_script(script),
        }
    }

    /// Explicit access for SQLite-only VDBE, metering and migration tests.
    pub fn sqlite(&self) -> &RusqliteSql {
        match self {
            Self::Sqlite(db) => db,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(_) => panic!("SQLite-only fixture used on PostgreSQL"),
        }
    }
}

impl Sql for TestSql {
    #[cfg(feature = "testkit-pg")]
    fn dialect(&self) -> crate::ports::Dialect {
        match self {
            Self::Sqlite(db) => db.dialect(),
            Self::Postgres(db) => db.sql.dialect(),
        }
    }

    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(db) => db.query(sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                if !crate::pg::is_postgres_read_only(sql) {
                    Box::pin(db.differential(&[(sql, params.to_vec())], true)).await;
                }
                db.sql.query(sql, params).await
            }
        }
    }

    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        match self {
            Self::Sqlite(db) => db.exec(sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                Box::pin(db.differential(&[(sql, params.to_vec())], false)).await;
                db.sql.exec(sql, params).await
            }
        }
    }

    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        match self {
            Self::Sqlite(db) => db.batch(stmts).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                if !stmts.is_empty() {
                    let probe: Vec<(&str, Vec<SqlValue>)> = stmts
                        .iter()
                        .map(|(sql, args)| (*sql, args.clone()))
                        .collect();
                    Box::pin(db.differential(&probe, false)).await;
                }
                db.sql.batch(stmts).await
            }
        }
    }
}

/// The D1 schema, applied by [`RusqliteSql::with_schema`].
pub const MIGRATION_0001: &str =
    include_str!("../../../workers/s3-bridge/migrations/0001_init.sql");

/// Provider health and pool-shared connection limits.
pub const MIGRATION_0002: &str =
    include_str!("../../../workers/s3-bridge/migrations/0002_provider_health.sql");

/// The index behind the re-drive of under-verified extents.
pub const MIGRATION_0003: &str =
    include_str!("../../../workers/s3-bridge/migrations/0003_extents_held.sql");

/// Hot-tier accounting: evictable bytes, last read, eviction fence.
pub const MIGRATION_0004: &str =
    include_str!("../../../workers/s3-bridge/migrations/0004_hot_tier.sql");
/// Extent references per generation (copies share extents).
pub const MIGRATION_0005: &str =
    include_str!("../../../workers/s3-bridge/migrations/0005_generation_extents.sql");
/// The class of a held permit (background job or read).
pub const MIGRATION_0006: &str =
    include_str!("../../../workers/s3-bridge/migrations/0006_permit_class.sql");

/// The floor of each key: the newest id a recovery record was stored
/// under.
pub const MIGRATION_0007: &str =
    include_str!("../../../workers/s3-bridge/migrations/0007_key_floors.sql");

/// The mark of an unfinished catalogue replay.
pub const MIGRATION_0008: &str =
    include_str!("../../../workers/s3-bridge/migrations/0008_restore_state.sql");
/// Each article's own yEnc name (standalone single-part articles).
pub const MIGRATION_0009: &str =
    include_str!("../../../workers/s3-bridge/migrations/0009_article_yenc_name.sql");

/// The rollback stamp counter.
pub const MIGRATION_0010: &str =
    include_str!("../../../workers/s3-bridge/migrations/0010_rollback_stamp.sql");
/// The slices of a multi-extent write, recorded before they are stored.
pub const MIGRATION_0011: &str =
    include_str!("../../../workers/s3-bridge/migrations/0011_write_intents.sql");

/// Why a provider's last failed session failed.
pub const MIGRATION_0012: &str =
    include_str!("../../../workers/s3-bridge/migrations/0012_provider_health_reason.sql");
/// How a verification row checked the articles (`body` or `stat`).
pub const MIGRATION_0013: &str =
    include_str!("../../../workers/s3-bridge/migrations/0013_verification_kind.sql");
/// When an article was last posted again (`articles.reposted_at`).
pub const MIGRATION_0014: &str =
    include_str!("../../../workers/s3-bridge/migrations/0014_article_reposted_at.sql");
/// The dispatcher's mark of a sent outbox row (`outbox.sent_at`).
pub const MIGRATION_0015: &str =
    include_str!("../../../workers/s3-bridge/migrations/0015_outbox_sent_at.sql");
/// The article plan packed on the extent's row (`extents.plan`).
pub const MIGRATION_0016: &str =
    include_str!("../../../workers/s3-bridge/migrations/0016_packed_plan.sql");
/// Article rows of a packed plan may be deleted while in service.
pub const MIGRATION_0017: &str =
    include_str!("../../../workers/s3-bridge/migrations/0017_packed_plan_rows.sql");
/// The slices of a multipart part stored as several extents
/// (`upload_part_extents`).
pub const MIGRATION_0018: &str =
    include_str!("../../../workers/s3-bridge/migrations/0018_upload_part_extents.sql");
/// The light check of the verify stage (`verifications.mode`,
/// `verify_escalations`).
pub const MIGRATION_0019: &str =
    include_str!("../../../workers/s3-bridge/migrations/0019_verify_mode.sql");
/// Usage counters: the tables and the triggers that move them.
pub const MIGRATION_0020: &str =
    include_str!("../../../workers/s3-bridge/migrations/0020_usage_counters.sql");
/// Indexes for periodic ingest work: the exhausted outbox rows, and one
/// index of the pinned set in place of two.
pub const MIGRATION_0021: &str =
    include_str!("../../../workers/s3-bridge/migrations/0021_ingest_indexes.sql");
/// Not a migration yet: the drops that follow [`MIGRATION_0021`] in the
/// next release. [`RusqliteSql::with_contracted_schema`] applies them.
pub const NEXT_DROP_SUPERSEDED_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-next/0023_drop_superseded_indexes.sql");
/// The parity addendum of an extent (`extents.parity`, `parity_count`).
pub const MIGRATION_0022: &str =
    include_str!("../../../workers/s3-bridge/migrations/0022_parity.sql");
/// The usage trigger that counts a release by a verify job as one.
pub const MIGRATION_0025: &str =
    include_str!("../../../workers/s3-bridge/migrations/0025_usage_release_at_verify.sql");
/// The claim a verification row was recorded under
/// (`verifications.lease_token`).
pub const MIGRATION_0026: &str =
    include_str!("../../../workers/s3-bridge/migrations/0026_verification_claim.sql");
/// The scrub's schema in the local SQLite catalogue: the twin of
/// PostgreSQL stage 0005, which the frozen D1 never takes.
pub const MIGRATION_SCRUB: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0005_scrub.sql");
/// The scrub's extents indexes: the twin of PostgreSQL stage 0006.
pub const MIGRATION_SCRUB_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0006_scrub_indexes.sql");
const MIGRATION_TENANTS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0007_tenants.sql");
const MIGRATION_TENANT_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0008_tenant_indexes.sql");
/// The bucket-reference indexes: the SQLite twin of PostgreSQL stage 0009.
pub const MIGRATION_BUCKET_REF_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0009_bucket_ref_indexes.sql");
/// The scrub age sample's index: the twin of PostgreSQL stage 0010.
pub const MIGRATION_SCRUB_AGE_INDEX: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0010_scrub_age_index.sql");
const MIGRATION_MGMT_IDEMPOTENCY: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0011_mgmt_idempotency.sql");
/// The management plane's key names, revisions and revocations: the
/// twin of PostgreSQL stage 0012.
const MIGRATION_MGMT_KEYS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0012_mgmt_keys.sql");
/// The isolated smoke tenant catalogue: the twin of PostgreSQL stage 0013.
const MIGRATION_SMOKE_TENANTS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0013_smoke_tenants.sql");
/// The additive checksum stage required by the current multipart catalogue.
pub const MIGRATION_MULTIPART_SHA256: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0014_multipart_sha256.sql");
/// Opt-in S3 bucket versioning: the twin of PostgreSQL stage 0015.
pub const MIGRATION_BUCKET_VERSIONING: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0015_bucket_versioning.sql");
/// The listed-versions index: the twin of PostgreSQL stage 0016.
pub const MIGRATION_GENERATIONS_VERSIONS_INDEX: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0016_generations_versions_index.sql");
/// The quota guard table: the twin of PostgreSQL stage 0017.
pub const MIGRATION_CUSTOMER_QUOTAS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0017_customer_quotas.sql");

/// Per-bucket S3 CORS configuration in the local SQLite schema.
pub const MIGRATION_BUCKET_CORS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0004_bucket_cors.sql");

/// Switches the usage counters on over an empty catalogue: zero is the
/// right count of nothing, so no recount is needed first.
pub const ARM_USAGE: &str = "UPDATE usage_global SET all_x = 1, all_o = 1, all_g = 1 WHERE id = 1";

// ---------------------------------------------------------------------------
// RusqliteSql
// ---------------------------------------------------------------------------

/// `Sql` over SQLite. Foreign keys are enforced, as on D1.
pub struct RusqliteSql {
    conn: RefCell<Connection>,
    /// Counts rows written the way D1 bills them, once switched on.
    meter: RefCell<Option<Meter>>,
    /// What [`Sql::query`] has cost since the last reset.
    reads: Cell<ReadStats>,
    /// The virtual-machine steps of the statements run through
    /// [`Sql::exec`] and [`Sql::batch`] since the last reset, those of a
    /// refused batch included.
    write_steps: Cell<u64>,
}

/// The cost of the statements run through [`Sql::query`]: how many (one
/// round trip to the database each), the rows they returned, and the
/// virtual-machine steps SQLite spent on them, which grow with the rows
/// a statement has to visit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadStats {
    pub queries: u64,
    pub rows: u64,
    pub vm_steps: u64,
}

fn to_value(v: &SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Int(i) => Value::Integer(*i),
        SqlValue::Text(s) => Value::Text(s.clone()),
        SqlValue::Blob(b) => Value::Blob(b.clone()),
    }
}

/// The largest whole number a JS number carries exactly: 2^53 - 1.
const MAX_SAFE_INT: u64 = (1 << 53) - 1;

fn from_ref(v: ValueRef<'_>) -> Result<SqlValue> {
    Ok(match v {
        ValueRef::Null => SqlValue::Null,
        // As the D1 adapter: a row comes back as JS numbers, and one
        // beyond what a JS number carries exactly is an error.
        ValueRef::Integer(i) if i.unsigned_abs() > MAX_SAFE_INT => {
            return Err(BridgeError::Sql("integer outside JS safe range".into()))
        }
        ValueRef::Integer(i) => SqlValue::Int(i),
        ValueRef::Text(t) => SqlValue::Text(
            String::from_utf8(t.to_vec()).map_err(|_| BridgeError::Sql("non-utf8 text".into()))?,
        ),
        ValueRef::Blob(b) => SqlValue::Blob(b.to_vec()),
        // The schema has no REAL columns; D1 would return a JS number.
        ValueRef::Real(_) => return Err(BridgeError::Sql("unexpected REAL column".into())),
    })
}

/// Maps a SQLite error the way the D1 adapter must: the `tx_guard` CHECK
/// is `GuardFailed`, the `tx_closed` CHECK (management catalogue only,
/// which D1 never serves) is `CatalogueClosed`, everything else is `Sql`.
fn map_err(e: rusqlite::Error) -> BridgeError {
    let msg = e.to_string();
    if crate::ports::is_tx_guard_violation(&msg) {
        BridgeError::GuardFailed
    } else if msg.contains("CHECK constraint failed: tx_closed_ok") {
        BridgeError::CatalogueClosed
    } else {
        BridgeError::Sql(msg)
    }
}

/// D1 rejects statements with more than `MAX_SQL_PARAMS` bound values.
fn check_params(params: &[SqlValue]) -> Result<()> {
    if params.len() > MAX_SQL_PARAMS {
        return Err(BridgeError::Sql(format!(
            "too many bound parameters: {} > {MAX_SQL_PARAMS}",
            params.len()
        )));
    }
    // D1 refuses a bound value above `MAX_SQL_VALUE_BYTES` as well.
    let size = |v: &SqlValue| match v {
        SqlValue::Text(t) => t.len(),
        SqlValue::Blob(b) => b.len(),
        SqlValue::Null | SqlValue::Int(_) => 0,
    };
    if let Some(n) = params.iter().map(size).find(|n| *n > MAX_SQL_VALUE_BYTES) {
        return Err(BridgeError::Sql(format!(
            "bound value too large: {n} > {MAX_SQL_VALUE_BYTES}"
        )));
    }
    // And an integer that a JS number does not hold exactly.
    let unsafe_int =
        |v: &SqlValue| matches!(v, SqlValue::Int(i) if !(-MAX_SQL_INT..=MAX_SQL_INT).contains(i));
    if params.iter().any(unsafe_int) {
        return Err(BridgeError::Sql("integer outside JS safe range".into()));
    }
    Ok(())
}

/// Steps one statement to completion like D1 `run()`: `RETURNING` and
/// `SELECT` are accepted and their rows discarded. Returns rows changed.
fn run_to_completion(
    conn: &Connection,
    sql: &str,
    params: &[SqlValue],
    steps: &Cell<u64>,
) -> Result<u64> {
    check_params(params)?;
    let before = conn.total_changes();
    let mut stmt = conn.prepare(sql).map_err(map_err)?;
    let mut rows = stmt
        .query(params_from_iter(params.iter().map(to_value)))
        .map_err(map_err)?;
    let mut done = Ok(());
    while done.is_ok() {
        match rows.next() {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => done = Err(map_err(e)),
        }
    }
    drop(rows);
    // A statement that failed spent its steps too.
    let spent = u64::try_from(stmt.get_status(StatementStatus::VmStep)).unwrap_or(0);
    steps.set(steps.get() + spent);
    done?;
    Ok(conn.total_changes().saturating_sub(before))
}

impl RusqliteSql {
    /// Empty in-memory database with foreign keys on.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_err)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(map_err)?;
        Ok(RusqliteSql {
            conn: RefCell::new(conn),
            meter: RefCell::new(None),
            reads: Cell::new(ReadStats::default()),
            write_steps: Cell::new(0),
        })
    }

    /// What `query` has cost since the last [`Self::reset_read_stats`].
    pub fn read_stats(&self) -> ReadStats {
        self.reads.get()
    }

    pub fn reset_read_stats(&self) {
        self.reads.set(ReadStats::default());
    }

    /// The virtual-machine steps `exec` and `batch` have spent since the
    /// last [`Self::reset_write_steps`]. They grow with the rows a
    /// statement has to visit, a guard that only reads included.
    pub fn write_steps(&self) -> u64 {
        self.write_steps.get()
    }

    pub fn reset_write_steps(&self) {
        self.write_steps.set(0);
    }

    /// Starts counting rows written as D1 bills them (see
    /// [`crate::meter`]). Switch it on after the schema is applied.
    pub fn meter_writes(&self) -> Result<()> {
        let meter = Meter::install(&mut self.conn.borrow_mut()).map_err(map_err)?;
        *self.meter.borrow_mut() = Some(meter);
        Ok(())
    }

    /// Rows written since the meter was switched on or last reset. Empty
    /// when the meter is off.
    pub fn writes(&self) -> WriteReport {
        self.meter
            .borrow()
            .as_ref()
            .map(Meter::report)
            .unwrap_or_default()
    }

    /// Zeroes the meter (and re-reads the schema at the next write).
    pub fn reset_writes(&self) {
        if let Some(m) = self.meter.borrow_mut().as_mut() {
            m.reset();
        }
    }

    /// In-memory database with every migration applied, in order, and
    /// the usage counters switched on: every test then runs with the
    /// counter triggers writing, as production does once it is counted.
    pub fn with_schema() -> Result<Self> {
        let db = Self::with_schema_unarmed()?;
        db.apply(ARM_USAGE)?;
        Ok(db)
    }

    /// As [`Self::with_schema`], with the usage counters as the migration
    /// leaves them: off, until a recount has run.
    pub fn with_schema_unarmed() -> Result<Self> {
        let db = Self::with_frozen_schema()?;
        db.apply_local_migrations()?;
        Ok(db)
    }

    /// Only the migrations applied to the legacy D1 catalogue.
    pub fn with_frozen_schema() -> Result<Self> {
        let db = Self::open_in_memory()?;
        db.apply(MIGRATION_0001)?;
        db.apply(MIGRATION_0002)?;
        db.apply(MIGRATION_0003)?;
        db.apply(MIGRATION_0004)?;
        db.apply(MIGRATION_0005)?;
        db.apply(MIGRATION_0006)?;
        db.apply(MIGRATION_0007)?;
        db.apply(MIGRATION_0008)?;
        db.apply(MIGRATION_0009)?;
        db.apply(MIGRATION_0010)?;
        db.apply(MIGRATION_0011)?;
        db.apply(MIGRATION_0012)?;
        db.apply(MIGRATION_0013)?;
        db.apply(MIGRATION_0014)?;
        db.apply(MIGRATION_0015)?;
        db.apply(MIGRATION_0016)?;
        db.apply(MIGRATION_0017)?;
        db.apply(MIGRATION_0018)?;
        db.apply(MIGRATION_0019)?;
        db.apply(MIGRATION_0020)?;
        db.apply(MIGRATION_0021)?;
        db.apply(MIGRATION_0022)?;
        db.apply(MIGRATION_0025)?;
        db.apply(MIGRATION_0026)?;
        Ok(db)
    }

    /// Apply the post-cutover SQLite test twins in order.
    pub fn apply_local_migrations(&self) -> Result<()> {
        self.apply(MIGRATION_BUCKET_CORS)?;
        self.apply(MIGRATION_SCRUB)?;
        self.apply(MIGRATION_SCRUB_INDEXES)?;
        self.apply(MIGRATION_TENANTS)?;
        self.apply(MIGRATION_TENANT_INDEXES)?;
        self.apply(MIGRATION_BUCKET_REF_INDEXES)?;
        self.apply(MIGRATION_SCRUB_AGE_INDEX)?;
        self.apply(MIGRATION_MGMT_IDEMPOTENCY)?;
        self.apply(MIGRATION_MGMT_KEYS)?;
        self.apply(MIGRATION_SMOKE_TENANTS)?;
        self.apply(MIGRATION_MULTIPART_SHA256)?;
        self.apply(MIGRATION_BUCKET_VERSIONING)?;
        self.apply(MIGRATION_GENERATIONS_VERSIONS_INDEX)?;
        self.apply(MIGRATION_CUSTOMER_QUOTAS)
    }

    /// [`Self::with_schema`] after the next release's index drops: the
    /// schema the code must already run on.
    pub fn with_contracted_schema() -> Result<Self> {
        let db = Self::with_schema()?;
        db.apply(NEXT_DROP_SUPERSEDED_INDEXES)?;
        Ok(db)
    }

    /// Runs a multi-statement script (a migration).
    pub fn apply(&self, script: &str) -> Result<()> {
        self.conn.borrow().execute_batch(script).map_err(map_err)
    }

    /// Direct access for assertions.
    pub fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> R) -> R {
        f(&self.conn.borrow())
    }
}

impl RusqliteSql {
    fn query_now(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        check_params(params)?;
        let conn = self.conn.borrow();
        // Whatever a failed statement left behind was rolled back.
        if let Some(m) = self.meter.borrow_mut().as_mut() {
            m.discard();
        }
        let mut stmt = conn.prepare(sql).map_err(map_err)?;
        let cols = stmt.column_count();
        let mut rows = stmt
            .query(params_from_iter(params.iter().map(to_value)))
            .map_err(map_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_err)? {
            let mut r = Vec::with_capacity(cols);
            for i in 0..cols {
                r.push(from_ref(row.get_ref(i).map_err(map_err)?)?);
            }
            out.push(r);
        }
        drop(rows);
        let mut reads = self.reads.get();
        reads.queries += 1;
        reads.rows += out.len() as u64;
        reads.vm_steps += u64::try_from(stmt.get_status(StatementStatus::VmStep)).unwrap_or(0);
        self.reads.set(reads);
        drop(stmt);
        // A statement with RETURNING writes too.
        if let Some(m) = self.meter.borrow_mut().as_mut() {
            let priced = m.price(&conn).map_err(map_err)?;
            m.commit(sql, priced);
        }
        Ok(out)
    }
}

impl Sql for RusqliteSql {
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.query_now(sql, params)
    }

    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        let conn = self.conn.borrow();
        let mut meter = self.meter.borrow_mut();
        // What a failed query left behind was rolled back.
        if let Some(m) = meter.as_mut() {
            m.discard();
        }
        let changed = match run_to_completion(&conn, sql, params, &self.write_steps) {
            Ok(n) => n,
            Err(e) => {
                if let Some(m) = meter.as_mut() {
                    m.discard();
                }
                return Err(e);
            }
        };
        if let Some(m) = meter.as_mut() {
            let priced = m.price(&conn).map_err(map_err)?;
            m.commit(sql, priced);
        }
        Ok(changed)
    }

    /// One transaction: the first failing statement (a guard CHECK or any
    /// other error) rolls back every statement of the batch.
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        let mut conn = self.conn.borrow_mut();
        let mut meter = self.meter.borrow_mut();
        // What a failed query left behind was rolled back.
        if let Some(m) = meter.as_mut() {
            m.discard();
        }
        let tx = conn.transaction().map_err(map_err)?;
        let mut changed = Vec::with_capacity(stmts.len());
        let mut priced = Vec::new();
        for (sql, params) in &stmts {
            // On error `tx` drops here, which rolls back; nothing of the
            // batch was written, so nothing of it is metered.
            match run_to_completion(&tx, sql, params, &self.write_steps) {
                Ok(n) => changed.push(n),
                Err(e) => {
                    if let Some(m) = meter.as_mut() {
                        m.discard();
                    }
                    return Err(e);
                }
            }
            if let Some(m) = meter.as_mut() {
                priced.push((*sql, m.price(&tx).map_err(map_err)?));
            }
        }
        tx.commit().map_err(map_err)?;
        if let Some(m) = meter.as_mut() {
            for (sql, p) in priced {
                m.commit(sql, p);
            }
        }
        Ok(changed)
    }
}

// ---------------------------------------------------------------------------
// MemBlobStore
// ---------------------------------------------------------------------------

/// One stored blob and its custom metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlob {
    pub bytes: Vec<u8>,
    pub bucket: BucketId,
    pub extent: ExtentId,
    pub cipher_sha256: [u8; 32],
}

/// In-memory `BlobStore`. A span past the end is an error (callers always
/// derive spans from catalogue sizes).
///
/// `put` checks the bytes against `meta.cipher_sha256` the way the R2
/// adapter asks R2 to: on a mismatch it fails with `BridgeError::Blob` and
/// stores nothing (an existing blob under the key is left untouched).
#[derive(Default)]
pub struct MemBlobStore {
    blobs: RefCell<BTreeMap<String, StoredBlob>>,
    gets: Cell<u64>,
    got: RefCell<Vec<String>>,
    refuse_puts: Cell<bool>,
    read_time: RefCell<Option<(FixedClock, i64)>>,
    unchecked: RefCell<std::collections::BTreeSet<String>>,
}

impl MemBlobStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, key: &str) -> bool {
        self.blobs.borrow().contains_key(key)
    }

    /// While set, every `put` fails and stores nothing.
    pub fn refuse_puts(&self, refuse: bool) {
        self.refuse_puts.set(refuse);
    }

    /// Advance the fake clock on each read, to model an R2 wait.
    pub fn advance_reads_on(&self, clock: &FixedClock, ms: i64) {
        self.read_time.replace(Some((clock.clone(), ms)));
    }

    /// `get` calls so far.
    pub fn gets(&self) -> u64 {
        self.gets.get()
    }

    /// `get` calls so far for keys that begin with `prefix`.
    pub fn gets_under(&self, prefix: &str) -> u64 {
        let got = self.got.borrow();
        got.iter().filter(|k| k.starts_with(prefix)).count() as u64
    }

    pub fn keys(&self) -> Vec<String> {
        self.blobs.borrow().keys().cloned().collect()
    }

    pub fn stored(&self, key: &str) -> Option<StoredBlob> {
        self.blobs.borrow().get(key).cloned()
    }

    /// Loses a blob behind the store's back, a recovery record as well:
    /// the store itself never deletes one. `false` = it was not there.
    pub fn lose(&self, key: &str) -> bool {
        self.blobs.borrow_mut().remove(key).is_some()
    }

    /// The store keeps no checked digest for the blob, as R2 for one
    /// written by a streamed put: [`BlobStore::head_identity`] gives its
    /// size only.
    pub fn forget_digest(&self, key: &str) -> bool {
        self.contains(key) && self.unchecked.borrow_mut().insert(key.to_owned())
    }

    /// Overwrites stored bytes (tamper tests). The store's checked digest
    /// is gone with them: R2 cannot hold bytes other than the ones it
    /// checked, so a blob with other bytes is one it never checked.
    pub fn corrupt(&self, key: &str, f: impl FnOnce(&mut Vec<u8>)) -> bool {
        self.unchecked.borrow_mut().insert(key.to_owned());
        match self.blobs.borrow_mut().get_mut(key) {
            Some(b) => {
                f(&mut b.bytes);
                true
            }
            None => false,
        }
    }
}

impl BlobStore for MemBlobStore {
    async fn put_new(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<bool> {
        // Nothing is awaited between the check and the store.
        if self.blobs.borrow().contains_key(key) {
            return Ok(false);
        }
        self.put(key, bytes, meta).await?;
        Ok(true)
    }

    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != *meta.cipher_sha256 {
            return Err(BridgeError::Blob("mem: put digest mismatch".into()));
        }
        if self.refuse_puts.get() {
            return Err(BridgeError::Blob("mem: put refused".into()));
        }
        self.unchecked.borrow_mut().remove(key);
        self.blobs.borrow_mut().insert(
            key.to_string(),
            StoredBlob {
                bytes,
                bucket: meta.bucket.clone(),
                extent: meta.extent.clone(),
                cipher_sha256: *meta.cipher_sha256,
            },
        );
        Ok(())
    }

    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        if let Some((clock, ms)) = self.read_time.borrow().as_ref() {
            clock.advance_ms(*ms);
        }
        self.gets.set(self.gets.get() + 1);
        self.got.borrow_mut().push(key.to_owned());
        let blobs = self.blobs.borrow();
        let Some(blob) = blobs.get(key) else {
            return Ok(None);
        };
        match span {
            None => Ok(Some(blob.bytes.clone())),
            Some(s) => {
                let len = blob.bytes.len() as u64;
                if s.start > len || s.end() > len {
                    return Err(BridgeError::Blob("range past end".into()));
                }
                // Both bounds are <= len, which is a usize.
                Ok(Some(
                    blob.bytes[s.start as usize..s.end() as usize].to_vec(),
                ))
            }
        }
    }

    async fn get_for_read_ahead(
        &self,
        key: &str,
        reserve: impl FnOnce(u64) -> bool,
    ) -> Result<ReadAheadBlob> {
        if let Some((clock, ms)) = self.read_time.borrow().as_ref() {
            clock.advance_ms(*ms);
        }
        self.gets.set(self.gets.get() + 1);
        self.got.borrow_mut().push(key.to_owned());
        Ok(match self.blobs.borrow().get(key) {
            Some(blob) if reserve(blob.bytes.len() as u64) => {
                ReadAheadBlob::Body(blob.bytes.clone())
            }
            Some(_) => ReadAheadBlob::Skipped,
            None => ReadAheadBlob::Missing,
        })
    }

    async fn head(&self, key: &str) -> Result<Option<u64>> {
        Ok(self.blobs.borrow().get(key).map(|b| b.bytes.len() as u64))
    }

    async fn head_identity(&self, key: &str) -> Result<Option<crate::ports::BlobIdentity>> {
        let checked = !self.unchecked.borrow().contains(key);
        Ok(self
            .blobs
            .borrow()
            .get(key)
            .map(|b| crate::ports::BlobIdentity {
                size: b.bytes.len() as u64,
                sha256: checked.then_some(b.cipher_sha256),
            }))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        if is_protected_key(key) {
            return Err(ERR_RECORD_DELETE);
        }
        self.blobs.borrow_mut().remove(key);
        self.unchecked.borrow_mut().remove(key);
        Ok(())
    }

    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.blobs.borrow_mut().remove(&refused.key());
        Ok(())
    }

    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        let mut keys: Vec<String> = self
            .blobs
            .borrow()
            .keys()
            .filter(|k| k.starts_with(prefix) && k.as_str() > start_after)
            .cloned()
            .collect();
        keys.sort();
        keys.truncate(limit as usize);
        Ok(keys)
    }
}

// ---------------------------------------------------------------------------
// FixedClock
// ---------------------------------------------------------------------------

/// A clock that moves only when told to. A clone shows the same time.
#[derive(Clone)]
pub struct FixedClock {
    now: Rc<Cell<UnixMs>>,
}

impl FixedClock {
    pub fn new(now: UnixMs) -> Self {
        FixedClock {
            now: Rc::new(Cell::new(now)),
        }
    }

    pub fn set(&self, now: UnixMs) {
        self.now.set(now);
    }

    pub fn advance_ms(&self, ms: i64) {
        self.now.set(self.now.get().plus_ms(ms));
    }

    pub fn advance_secs(&self, secs: u32) {
        self.now.set(self.now.get().plus_secs(secs));
    }
}

impl Clock for FixedClock {
    fn now(&self) -> UnixMs {
        self.now.get()
    }
}

// ---------------------------------------------------------------------------
// FakeJobs
// ---------------------------------------------------------------------------

/// One recorded send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentJob {
    pub job: Job,
    pub delay_secs: u32,
}

/// Records every job sent. `drop_next(n)` makes the next `n` jobs vanish
/// while reporting success (a lost notification).
#[derive(Default)]
pub struct FakeJobs {
    sent: RefCell<Vec<SentJob>>,
    drop_next: Cell<u32>,
    dropped: Cell<u32>,
    calls: Cell<u32>,
    fail_after: Cell<Option<u32>>,
    backlog: Cell<crate::types::Backlog>,
}

/// `send_many` bound (Queues `sendBatch`).
pub const MAX_SEND_MANY: usize = 100;

impl FakeJobs {
    pub fn new() -> Self {
        Self::default()
    }

    /// What [`JobSink::backlog`] answers from now on. Unknown until set.
    pub fn set_backlog(&self, backlog: crate::types::Backlog) {
        self.backlog.set(backlog);
    }

    pub fn drop_next(&self, n: u32) {
        self.drop_next.set(n);
    }

    /// Jobs lost by `drop_next` so far.
    pub fn dropped(&self) -> u32 {
        self.dropped.get()
    }

    /// The next `n` calls succeed and every call after them fails, until
    /// `None` is set.
    pub fn fail_after(&self, n: Option<u32>) {
        self.fail_after.set(n);
    }

    fn refused(&self) -> Result<()> {
        match self.fail_after.get() {
            None => Ok(()),
            Some(0) => Err(BridgeError::Queue("send refused".into())),
            Some(n) => {
                self.fail_after.set(Some(n - 1));
                Ok(())
            }
        }
    }

    /// Calls of `send` and `send_many` so far, lost ones included.
    pub fn calls(&self) -> u32 {
        self.calls.get()
    }

    pub fn sent(&self) -> Vec<SentJob> {
        self.sent.borrow().clone()
    }

    /// Returns and clears the recorded sends.
    pub fn take(&self) -> Vec<SentJob> {
        std::mem::take(&mut *self.sent.borrow_mut())
    }

    fn record(&self, job: &Job, delay_secs: u32) {
        if self.drop_next.get() > 0 {
            self.drop_next.set(self.drop_next.get() - 1);
            self.dropped.set(self.dropped.get() + 1);
            return;
        }
        self.sent.borrow_mut().push(SentJob {
            job: job.clone(),
            delay_secs,
        });
    }
}

impl JobSink for FakeJobs {
    async fn send(&self, job: &Job, delay_secs: u32) -> Result<()> {
        self.calls.set(self.calls.get() + 1);
        self.refused()?;
        if delay_secs > MAX_QUEUE_DELAY_SECS {
            return Err(BridgeError::Queue("delay over 12 hours".into()));
        }
        self.record(job, delay_secs);
        Ok(())
    }

    async fn send_many(&self, jobs: &[Job]) -> Result<()> {
        self.calls.set(self.calls.get() + 1);
        self.refused()?;
        if jobs.len() > MAX_SEND_MANY {
            return Err(BridgeError::Queue("send_many over 100 jobs".into()));
        }
        for job in jobs {
            self.record(job, 0);
        }
        Ok(())
    }

    async fn backlog(&self) -> crate::types::Backlog {
        self.backlog.get()
    }
}

// ---------------------------------------------------------------------------
// TestKek
// ---------------------------------------------------------------------------

/// Fixed test KEKs. Never use outside tests.
pub struct TestKek {
    active: u32,
    keys: BTreeMap<u32, KekBytes>,
}

impl TestKek {
    /// Version 1 = `[0x11; 32]`, active.
    pub fn new() -> Self {
        Self::with_versions(1, &[(1, [0x11; 32])])
    }

    /// Panics if `active` is not among `versions` (test setup error).
    pub fn with_versions(active: u32, versions: &[(u32, [u8; 32])]) -> Self {
        let keys: BTreeMap<u32, KekBytes> = versions
            .iter()
            .map(|(v, k)| (*v, KekBytes::new(*k)))
            .collect();
        assert!(keys.contains_key(&active), "active KEK version missing");
        TestKek { active, keys }
    }
}

impl Default for TestKek {
    fn default() -> Self {
        Self::new()
    }
}

impl Kek for TestKek {
    fn active(&self) -> (u32, &KekBytes) {
        (self.active, &self.keys[&self.active])
    }

    fn version(&self, v: u32) -> Option<&KekBytes> {
        self.keys.get(&v)
    }
}

// ---------------------------------------------------------------------------
// Publishing without a record
// ---------------------------------------------------------------------------

/// Catalogue tests publish rows that no request recorded. These
/// make the proof the catalogue asks for ([`Recorded::for_test`]) and
/// answer as a guarded batch does. No job is sent for what they publish:
/// like a caller whose send failed, they take the marks of the new outbox
/// rows back, so the next dispatcher run sends the jobs.
#[allow(async_fn_in_trait)]
pub trait PublishUnrecorded: Catalog {
    async fn publish(&self, c: &CommitGeneration) -> Result<Guard<()>> {
        self.publish_if(c, None).await
    }

    /// The publication alone, as a caller whose send succeeded leaves
    /// it: the new outbox rows stay marked as sent.
    async fn publish_sent(&self, c: &CommitGeneration) -> Result<Guard<()>> {
        let record = Recorded::for_test(&c.generation.id);
        Ok(match self.commit_generation(c, None, record).await? {
            PublishOutcome::Applied => Guard::Applied(()),
            PublishOutcome::Refused(_) | PublishOutcome::Fenced(_) => Guard::Lost,
            PublishOutcome::QuotaRefused(_, reason) => {
                return Err(BridgeError::CustomerQuota(reason))
            }
            PublishOutcome::FencedOverloaded(_) => {
                return Err(BridgeError::Sql("pg: overloaded".into()))
            }
        })
    }

    /// [`Self::publish`] under the condition of a conditional write.
    async fn publish_if(
        &self,
        c: &CommitGeneration,
        condition: Option<&Precondition>,
    ) -> Result<Guard<()>> {
        let record = Recorded::for_test(&c.generation.id);
        Ok(match self.commit_generation(c, condition, record).await? {
            PublishOutcome::Applied => {
                let ids = c.extents.iter().map(|e| e.id.clone());
                self.unmark_sent(&post_jobs(ids, &c.generation.id), c.now)
                    .await?;
                Guard::Applied(())
            }
            PublishOutcome::Refused(_) | PublishOutcome::Fenced(_) => Guard::Lost,
            PublishOutcome::QuotaRefused(_, reason) => {
                return Err(BridgeError::CustomerQuota(reason))
            }
            PublishOutcome::FencedOverloaded(_) => {
                return Err(BridgeError::Sql("pg: overloaded".into()))
            }
        })
    }

    async fn publish_copy(&self, c: &CopyGeneration) -> Result<Guard<()>> {
        self.publish_copy_if(c, None).await
    }

    async fn publish_copy_if(
        &self,
        c: &CopyGeneration,
        condition: Option<&Precondition>,
    ) -> Result<Guard<()>> {
        let record = Recorded::for_test(&c.generation.id);
        Ok(match self.copy_generation(c, condition, record).await? {
            PublishOutcome::Applied => Guard::Applied(()),
            PublishOutcome::Refused(_) | PublishOutcome::Fenced(_) => Guard::Lost,
            PublishOutcome::QuotaRefused(_, reason) => {
                return Err(BridgeError::CustomerQuota(reason))
            }
            PublishOutcome::FencedOverloaded(_) => {
                return Err(BridgeError::Sql("pg: overloaded".into()))
            }
        })
    }

    async fn publish_upload(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
    ) -> Result<Guard<()>> {
        self.publish_upload_if(t, revision, digest, c, None).await
    }

    async fn publish_upload_if(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
        condition: Option<&Precondition>,
    ) -> Result<Guard<()>> {
        let record = Recorded::for_test(&c.generation.id);
        Ok(
            match self
                .complete_upload(t, revision, digest, c, condition, record)
                .await?
            {
                PublishOutcome::Applied => {
                    let ids = c.placements.iter().map(|p| p.extent_id.clone());
                    self.unmark_sent(&post_jobs(ids, &c.generation.id), c.now)
                        .await?;
                    Guard::Applied(())
                }
                PublishOutcome::Refused(_) | PublishOutcome::Fenced(_) => Guard::Lost,
                PublishOutcome::QuotaRefused(_, reason) => {
                    return Err(BridgeError::CustomerQuota(reason))
                }
                PublishOutcome::FencedOverloaded(_) => {
                    return Err(BridgeError::Sql("pg: overloaded".into()))
                }
            },
        )
    }

    /// DeleteObject without its tombstone record: retires what is live
    /// under an id minted after the newest one on the key.
    /// `false` = nothing was retired.
    async fn delete_now(&self, bucket: &BucketId, key: &str, now: UnixMs) -> Result<bool> {
        let Some(newest) = self.newest_id(bucket, key).await? else {
            return Ok(false);
        };
        let tombstone = tombstone_id(now, &newest, [0xff; 8]);
        self.delete_object_before(bucket, key, &tombstone, now)
            .await
    }
}

impl<C: Catalog> PublishUnrecorded for C {}

/// The post job of each of `extents` of `generation`.
pub fn post_jobs(
    extents: impl IntoIterator<Item = ExtentId>,
    generation: &crate::types::GenerationId,
) -> Vec<Job> {
    extents
        .into_iter()
        .map(|extent| Job::Extent {
            v: crate::types::JOB_VERSION,
            extent,
            generation: generation.clone(),
            stage: crate::types::OutboxStage::Post,
        })
        .collect()
}
