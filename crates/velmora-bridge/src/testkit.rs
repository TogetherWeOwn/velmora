use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::config::DbConfig;
use rusqlite::types::{Value, ValueRef};
use rusqlite::{params_from_iter, Connection, Statement, StatementStatus};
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
    BridgeError, BucketId, ByteSpan, ByteStream, CommitGeneration, CompleteUpload, CopyGeneration,
    ExtentId, Job, KekBytes, Precondition, Result, UnixMs,
};

#[cfg(feature = "testkit-pg")]
#[path = "testkit_pg.rs"]
mod postgres;

/// Takes what this isolate's GETs counted for the hot-tier controller and
/// have not yet sent with their hits.
pub fn take_hot_counters() -> crate::hotctl::Counters {
    crate::service::take_hot_counters()
}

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

    /// Whether each write first runs over both transports and is rolled back.
    /// Beside another caller that compares two states of a table and changes
    /// who comes first, so a test with callers at once has to step aside.
    pub fn compares_transports() -> bool {
        std::env::var_os("VELMORA_TEST_PG_DIFFERENTIAL").is_some()
    }

    pub fn with_schema() -> Result<Self> {
        Self::open(true, true)
    }

    pub fn with_schema_unarmed() -> Result<Self> {
        Self::open(false, true)
    }

    pub fn with_schema_unrecorded() -> Result<Self> {
        Self::open(true, false)
    }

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
    pub fn postgres_mut(&mut self) -> Option<&mut TestPostgres> {
        match self {
            Self::Sqlite(_) => None,
            Self::Postgres(pg) => Some(pg),
        }
    }

    #[cfg(feature = "testkit-pg")]
    pub fn postgres_lock_key(&self) -> Option<i64> {
        self.postgres().map(TestPostgres::lock_key)
    }

    pub fn fixture<'a>(&self, sqlite: &'a str, _postgres: &'a str) -> &'a str {
        match self {
            Self::Sqlite(_) => sqlite,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(_) => _postgres,
        }
    }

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

    pub async fn settle(&self) {
        #[cfg(feature = "testkit-pg")]
        if let Self::Postgres(db) = self {
            db.settle().await;
        }
    }

    pub fn fixture_query_now(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(db) => db.query_now(sql, params),
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_query_now(sql, params),
        }
    }

    pub fn fixture_script(&self, script: &str) -> Result<()> {
        match self {
            Self::Sqlite(db) => db.apply(script),
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => db.fixture_script(script),
        }
    }

    /// See [`RusqliteSql::in_replay`]. A replay with the mark 0 that the
    /// test has put on record itself stays there.
    pub async fn in_replay<V>(&self, step: impl std::future::Future<Output = V>) -> V {
        let armed = "SELECT 1 FROM restore_state WHERE state = 'replaying' AND started_at = 0";
        if !self
            .fixture_query_now(armed, &[])
            .expect("the state is read")
            .is_empty()
        {
            return step.await;
        }
        self.fixture_script(REPLAY_BEGINS)
            .expect("no replay before");
        let answer = step.await;
        self.fixture_script(REPLAY_IS_GONE)
            .expect("the replay ends");
        answer
    }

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
                Box::pin(db.differential(&stmts, false)).await;
                db.sql.batch(stmts).await
            }
        }
    }

    async fn batch_unserialized(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> Result<Vec<u64>> {
        match self {
            Self::Sqlite(db) => db.batch_unserialized(stmts).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                Box::pin(db.differential(&stmts, false)).await;
                db.sql.batch_unserialized(stmts).await
            }
        }
    }

    async fn exec_unserialized(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        match self {
            Self::Sqlite(db) => db.exec_unserialized(sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                Box::pin(db.differential(&[(sql, params.to_vec())], false)).await;
                db.sql.exec_unserialized(sql, params).await
            }
        }
    }

    async fn exec_locking(
        &self,
        table: &'static str,
        names: &[&str],
        sql: &str,
        params: &[SqlValue],
    ) -> Result<u64> {
        match self {
            Self::Sqlite(db) => db.exec_locking(table, names, sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                Box::pin(db.differential(&[(sql, params.to_vec())], false)).await;
                db.sql.exec_locking(table, names, sql, params).await
            }
        }
    }

    async fn query_locking(
        &self,
        table: &'static str,
        names: &[&str],
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(db) => db.query_locking(table, names, sql, params).await,
            #[cfg(feature = "testkit-pg")]
            Self::Postgres(db) => {
                Box::pin(db.differential(&[(sql, params.to_vec())], true)).await;
                db.sql.query_locking(table, names, sql, params).await
            }
        }
    }
}

pub const MIGRATION_0001: &str =
    include_str!("../../../workers/s3-bridge/migrations/0001_init.sql");

pub const MIGRATION_0002: &str =
    include_str!("../../../workers/s3-bridge/migrations/0002_provider_health.sql");

pub const MIGRATION_0003: &str =
    include_str!("../../../workers/s3-bridge/migrations/0003_extents_held.sql");

pub const MIGRATION_0004: &str =
    include_str!("../../../workers/s3-bridge/migrations/0004_hot_tier.sql");
pub const MIGRATION_0005: &str =
    include_str!("../../../workers/s3-bridge/migrations/0005_generation_extents.sql");
pub const MIGRATION_0006: &str =
    include_str!("../../../workers/s3-bridge/migrations/0006_permit_class.sql");

pub const MIGRATION_0007: &str =
    include_str!("../../../workers/s3-bridge/migrations/0007_key_floors.sql");

pub const MIGRATION_0008: &str =
    include_str!("../../../workers/s3-bridge/migrations/0008_restore_state.sql");
pub const MIGRATION_0009: &str =
    include_str!("../../../workers/s3-bridge/migrations/0009_article_yenc_name.sql");

pub const MIGRATION_0010: &str =
    include_str!("../../../workers/s3-bridge/migrations/0010_rollback_stamp.sql");
pub const MIGRATION_0011: &str =
    include_str!("../../../workers/s3-bridge/migrations/0011_write_intents.sql");

pub const MIGRATION_0012: &str =
    include_str!("../../../workers/s3-bridge/migrations/0012_provider_health_reason.sql");
pub const MIGRATION_0013: &str =
    include_str!("../../../workers/s3-bridge/migrations/0013_verification_kind.sql");
pub const MIGRATION_0014: &str =
    include_str!("../../../workers/s3-bridge/migrations/0014_article_reposted_at.sql");
pub const MIGRATION_0015: &str =
    include_str!("../../../workers/s3-bridge/migrations/0015_outbox_sent_at.sql");
pub const MIGRATION_0016: &str =
    include_str!("../../../workers/s3-bridge/migrations/0016_packed_plan.sql");
pub const MIGRATION_0017: &str =
    include_str!("../../../workers/s3-bridge/migrations/0017_packed_plan_rows.sql");
pub const MIGRATION_0018: &str =
    include_str!("../../../workers/s3-bridge/migrations/0018_upload_part_extents.sql");
pub const MIGRATION_0019: &str =
    include_str!("../../../workers/s3-bridge/migrations/0019_verify_mode.sql");
pub const MIGRATION_0020: &str =
    include_str!("../../../workers/s3-bridge/migrations/0020_usage_counters.sql");
pub const MIGRATION_0021: &str =
    include_str!("../../../workers/s3-bridge/migrations/0021_ingest_indexes.sql");
pub const NEXT_DROP_SUPERSEDED_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-next/0023_drop_superseded_indexes.sql");
pub const MIGRATION_0022: &str =
    include_str!("../../../workers/s3-bridge/migrations/0022_parity.sql");
pub const MIGRATION_0025: &str =
    include_str!("../../../workers/s3-bridge/migrations/0025_usage_release_at_verify.sql");
pub const MIGRATION_0026: &str =
    include_str!("../../../workers/s3-bridge/migrations/0026_verification_claim.sql");
pub const MIGRATION_SCRUB: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0005_scrub.sql");
pub const MIGRATION_SCRUB_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0006_scrub_indexes.sql");
const MIGRATION_TENANTS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0007_tenants.sql");
const MIGRATION_TENANT_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0008_tenant_indexes.sql");
pub const MIGRATION_BUCKET_REF_INDEXES: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0009_bucket_ref_indexes.sql");
pub const MIGRATION_SCRUB_AGE_INDEX: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0010_scrub_age_index.sql");
const MIGRATION_MGMT_IDEMPOTENCY: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0011_mgmt_idempotency.sql");
const MIGRATION_MGMT_KEYS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0012_mgmt_keys.sql");
const MIGRATION_SMOKE_TENANTS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0013_smoke_tenants.sql");
pub const MIGRATION_MULTIPART_SHA256: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0014_multipart_sha256.sql");
pub const MIGRATION_BUCKET_VERSIONING: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0015_bucket_versioning.sql");
pub const MIGRATION_GENERATIONS_VERSIONS_INDEX: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0016_generations_versions_index.sql");
const MIGRATION_GC_TOMBSTONE_PROOF: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0017_gc_tombstone_proof.sql");
const MIGRATION_SCRUB_LOSS_DUE_INDEX: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0020_scrub_loss_due_index.sql");
/// The quota guard table: the twin of PostgreSQL stage 0019.
pub const MIGRATION_CUSTOMER_QUOTAS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0019_customer_quotas.sql");

pub const MIGRATION_BUCKET_CORS: &str =
    include_str!("../../../workers/s3-bridge/migrations-local/0004_bucket_cors.sql");

pub const ARM_USAGE: &str = "UPDATE usage_global SET all_x = 1, all_o = 1, all_g = 1 WHERE id = 1";

const REPLAY_BEGINS: &str =
    "INSERT INTO restore_state(id, state, since_ms, started_at) VALUES (1, 'replaying', 0, 0)";
const REPLAY_IS_GONE: &str = "DELETE FROM restore_state WHERE id = 1 AND started_at = 0";

/// `Sql` over SQLite. Foreign keys are enforced, as on D1.
pub struct RusqliteSql {
    conn: RefCell<Connection>,
    meter: RefCell<Option<Meter>>,
    reads: Cell<ReadStats>,
    write_steps: Cell<u64>,
}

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

const MAX_SAFE_INT: u64 = (1 << 53) - 1;

fn from_ref(v: ValueRef<'_>) -> Result<SqlValue> {
    Ok(match v {
        ValueRef::Null => SqlValue::Null,
        ValueRef::Integer(i) if i.unsigned_abs() > MAX_SAFE_INT => {
            return Err(BridgeError::Sql("integer outside JS safe range".into()))
        }
        ValueRef::Integer(i) => SqlValue::Int(i),
        ValueRef::Text(t) => SqlValue::Text(
            String::from_utf8(t.to_vec()).map_err(|_| BridgeError::Sql("non-utf8 text".into()))?,
        ),
        ValueRef::Blob(b) => SqlValue::Blob(b.to_vec()),
        ValueRef::Real(_) => return Err(BridgeError::Sql("unexpected REAL column".into())),
    })
}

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

fn check_params(params: &[SqlValue]) -> Result<()> {
    if params.len() > MAX_SQL_PARAMS {
        return Err(BridgeError::Sql(format!(
            "too many bound parameters: {} > {MAX_SQL_PARAMS}",
            params.len()
        )));
    }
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
    let unsafe_int =
        |v: &SqlValue| matches!(v, SqlValue::Int(i) if !(-MAX_SQL_INT..=MAX_SQL_INT).contains(i));
    if params.iter().any(unsafe_int) {
        return Err(BridgeError::Sql("integer outside JS safe range".into()));
    }
    Ok(())
}

/// More statements than the catalogue has, so no test evicts one it runs again.
const CACHED_STATEMENTS: usize = 1024;

/// Runs `f` on `sql`, prepared once per connection. A metered connection
/// prepares it each time: the meter reads what the authorizer reports then.
fn with_statement<R>(
    conn: &Connection,
    metered: bool,
    sql: &str,
    f: impl FnOnce(&mut Statement<'_>) -> Result<R>,
) -> Result<R> {
    if metered {
        return f(&mut conn.prepare(sql).map_err(map_err)?);
    }
    let mut stmt = conn.prepare_cached(sql).map_err(map_err)?;
    // A cached statement still has the count of its last run.
    stmt.reset_status(StatementStatus::VmStep);
    f(&mut stmt)
}

fn steps_of(stmt: &Statement<'_>) -> u64 {
    u64::try_from(stmt.get_status(StatementStatus::VmStep)).unwrap_or(0)
}

fn run_to_completion(
    conn: &Connection,
    metered: bool,
    sql: &str,
    params: &[SqlValue],
    steps: &Cell<u64>,
) -> Result<u64> {
    check_params(params)?;
    let before = conn.total_changes();
    with_statement(conn, metered, sql, |stmt| {
        run_statement(stmt, params, steps)
    })?;
    Ok(conn.total_changes().saturating_sub(before))
}

fn run_statement(stmt: &mut Statement<'_>, params: &[SqlValue], steps: &Cell<u64>) -> Result<()> {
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
    steps.set(steps.get() + steps_of(stmt));
    done
}

impl RusqliteSql {
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(map_err)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(map_err)?;
        // Without this, a cached statement is prepared again for each new value.
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_QPSG, true)
            .map_err(map_err)?;
        conn.set_prepared_statement_cache_capacity(CACHED_STATEMENTS);
        Ok(RusqliteSql {
            conn: RefCell::new(conn),
            meter: RefCell::new(None),
            reads: Cell::new(ReadStats::default()),
            write_steps: Cell::new(0),
        })
    }

    pub fn read_stats(&self) -> ReadStats {
        self.reads.get()
    }

    pub fn reset_read_stats(&self) {
        self.reads.set(ReadStats::default());
    }

    pub fn write_steps(&self) -> u64 {
        self.write_steps.get()
    }

    pub fn reset_write_steps(&self) {
        self.write_steps.set(0);
    }

    pub fn meter_writes(&self) -> Result<()> {
        let meter = Meter::install(&mut self.conn.borrow_mut()).map_err(map_err)?;
        *self.meter.borrow_mut() = Some(meter);
        Ok(())
    }

    pub fn writes(&self) -> WriteReport {
        self.meter
            .borrow()
            .as_ref()
            .map(Meter::report)
            .unwrap_or_default()
    }

    pub fn reset_writes(&self) {
        if let Some(m) = self.meter.borrow_mut().as_mut() {
            m.reset();
        }
    }

    pub fn with_schema() -> Result<Self> {
        let db = Self::with_schema_unarmed()?;
        db.apply(ARM_USAGE)?;
        Ok(db)
    }

    /// A copy of a database that ran every migration once on this thread.
    pub fn with_schema_unarmed() -> Result<Self> {
        thread_local! {
            static MIGRATED: OnceCell<RusqliteSql> = const { OnceCell::new() };
        }
        MIGRATED.with(|cell| {
            if cell.get().is_none() {
                let db = Self::with_frozen_schema()?;
                db.apply_local_migrations()?;
                let _ = cell.set(db);
            }
            let from = cell.get().expect("just set").conn.borrow();
            let db = Self::open_in_memory()?;
            let copied = Backup::new(&from, &mut db.conn.borrow_mut())
                .and_then(|copy| copy.step(-1))
                .map_err(map_err)?;
            assert_eq!(copied, StepResult::Done);
            Ok(db)
        })
    }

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
        self.apply(MIGRATION_GC_TOMBSTONE_PROOF)?;
        self.apply(MIGRATION_CUSTOMER_QUOTAS)?;
        self.apply(MIGRATION_SCRUB_LOSS_DUE_INDEX)
    }

    pub fn with_contracted_schema() -> Result<Self> {
        let db = Self::with_schema()?;
        db.apply(NEXT_DROP_SUPERSEDED_INDEXES)?;
        Ok(db)
    }

    pub fn apply(&self, script: &str) -> Result<()> {
        self.conn.borrow().execute_batch(script).map_err(map_err)
    }

    /// Runs `step` with the replay of the mark 0 on record as under way,
    /// and leaves none on record. A write of a replay is refused without
    /// one. The mark is that of [`crate::replay::ReplayCursor::start`].
    pub async fn in_replay<V>(&self, step: impl std::future::Future<Output = V>) -> V {
        self.apply(REPLAY_BEGINS).expect("no replay before");
        let answer = step.await;
        self.apply(REPLAY_IS_GONE).expect("the replay ends");
        answer
    }

    pub fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> R) -> R {
        f(&self.conn.borrow())
    }
}

impl RusqliteSql {
    fn query_now(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        check_params(params)?;
        let conn = self.conn.borrow();
        if let Some(m) = self.meter.borrow_mut().as_mut() {
            m.discard();
        }
        let metered = self.meter.borrow().is_some();
        let (out, steps) = with_statement(&conn, metered, sql, |stmt| {
            let mut rows = stmt
                .query(params_from_iter(params.iter().map(to_value)))
                .map_err(map_err)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(map_err)? {
                let cols = row.as_ref().column_count();
                let mut r = Vec::with_capacity(cols);
                for i in 0..cols {
                    r.push(from_ref(row.get_ref(i).map_err(map_err)?)?);
                }
                out.push(r);
            }
            drop(rows);
            Ok((out, steps_of(stmt)))
        })?;
        let mut reads = self.reads.get();
        reads.queries += 1;
        reads.rows += out.len() as u64;
        reads.vm_steps += steps;
        self.reads.set(reads);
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
        if let Some(m) = meter.as_mut() {
            m.discard();
        }
        let changed =
            match run_to_completion(&conn, meter.is_some(), sql, params, &self.write_steps) {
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

    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        let mut conn = self.conn.borrow_mut();
        let mut meter = self.meter.borrow_mut();
        if let Some(m) = meter.as_mut() {
            m.discard();
        }
        let tx = conn.transaction().map_err(map_err)?;
        let mut changed = Vec::with_capacity(stmts.len());
        let mut priced = Vec::new();
        for (sql, params) in &stmts {
            match run_to_completion(&tx, meter.is_some(), sql, params, &self.write_steps) {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlob {
    pub bytes: Vec<u8>,
    pub bucket: BucketId,
    pub extent: ExtentId,
    pub cipher_sha256: [u8; 32],
}

/// `put` checks the bytes against `meta.cipher_sha256` the way the R2
/// adapter asks R2 to: on a mismatch it fails with `BridgeError::Blob` and
/// stores nothing (an existing blob under the key is left untouched).
#[derive(Default)]
pub struct MemBlobStore {
    blobs: Rc<RefCell<BTreeMap<String, StoredBlob>>>,
    gets: Cell<u64>,
    got: RefCell<Vec<String>>,
    refuse_puts: Cell<bool>,
    read_time: RefCell<Option<(FixedClock, i64)>>,
    unchecked: Rc<RefCell<std::collections::BTreeSet<String>>>,
    put_pace: RefCell<Option<(FixedClock, BTreeMap<String, i64>)>>,
}

impl MemBlobStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Another handle on the same blobs: one bucket that two Workers bind.
    pub fn same_bucket(&self) -> Self {
        MemBlobStore {
            blobs: Rc::clone(&self.blobs),
            unchecked: Rc::clone(&self.unchecked),
            ..Self::default()
        }
    }

    pub fn contains(&self, key: &str) -> bool {
        self.blobs.borrow().contains_key(key)
    }

    pub fn refuse_puts(&self, refuse: bool) {
        self.refuse_puts.set(refuse);
    }

    pub fn advance_reads_on(&self, clock: &FixedClock, ms: i64) {
        self.read_time.replace(Some((clock.clone(), ms)));
    }

    /// Refuses a second put of a name within a second on `clock`, as R2 may.
    pub fn pace_puts_on(&self, clock: &FixedClock) {
        let paced = (clock.clone(), BTreeMap::new());
        self.put_pace.replace(Some(paced));
    }

    pub fn gets(&self) -> u64 {
        self.gets.get()
    }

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

    pub fn lose(&self, key: &str) -> bool {
        self.unchecked.borrow_mut().remove(key);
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

/// A stored blob as a store streams it, in items that are not whole
/// media chunks.
pub fn streamed_blob(bytes: Vec<u8>) -> ByteStream {
    let items: Vec<_> = bytes.chunks(65_536).map(|c| Ok(c.to_vec())).collect();
    Box::pin(futures_util::stream::iter(items))
}

impl BlobStore for MemBlobStore {
    async fn put_new(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<bool> {
        if self.blobs.borrow().contains_key(key) {
            return Ok(false);
        }
        self.put(key, bytes, meta).await?;
        Ok(true)
    }

    async fn tag(&self, key: &str) -> Result<Option<String>> {
        let md5 = |b: &StoredBlob| format!("{:x}", md5::compute(&b.bytes));
        Ok(self.blobs.borrow().get(key).map(md5))
    }

    async fn put_over(
        &self,
        key: &str,
        bytes: Vec<u8>,
        meta: &BlobMeta<'_>,
        seen: &str,
    ) -> Result<bool> {
        if self.tag(key).await?.as_deref() != Some(seen) {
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
        if let Some((clock, last)) = self.put_pace.borrow_mut().as_mut() {
            let now = clock.now().0;
            if last.get(key).is_some_and(|at| now - at < 1000) {
                return Err(BridgeError::Blob("r2: put failed (10058)".into()));
            }
            last.insert(key.to_owned(), now);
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
                Ok(Some(
                    blob.bytes[usize::try_from(s.start).expect("checked against blob length")
                        ..usize::try_from(s.end()).expect("checked against blob length")]
                        .to_vec(),
                ))
            }
        }
    }

    async fn get_stream(&self, key: &str, span: ByteSpan) -> Result<Option<ByteStream>> {
        let bytes = self.get(key, Some(span)).await?;
        Ok(bytes.map(streamed_blob))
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
        let key = refused.key();
        self.blobs.borrow_mut().remove(&key);
        self.unchecked.borrow_mut().remove(&key);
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

/// Virtual waiting time of outside calls, on a [`FixedClock`]. Calls that
/// overlap wait together: the clock moves only once every open call waits.
pub struct Delays {
    clock: FixedClock,
    pub catalogue_ms: i64,
    pub network_ms: i64,
    open: Cell<usize>,
    waiting: RefCell<Vec<UnixMs>>,
}

impl Delays {
    pub fn new(clock: &FixedClock, catalogue_ms: i64, network_ms: i64) -> Rc<Self> {
        Rc::new(Delays {
            clock: clock.clone(),
            catalogue_ms,
            network_ms,
            open: Cell::new(0),
            waiting: RefCell::default(),
        })
    }

    pub async fn spend<T>(&self, ms: i64, call: impl core::future::Future<Output = T>) -> T {
        let wake = self.clock.now().plus_ms(ms);
        self.open.set(self.open.get() + 1);
        let out = call.await;
        self.waiting.borrow_mut().push(wake);
        loop {
            let mut yielded = false;
            core::future::poll_fn(|cx| {
                if core::mem::replace(&mut yielded, true) {
                    return core::task::Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            })
            .await;
            if self.clock.now() >= wake {
                break;
            }
            let waiting = self.waiting.borrow();
            if waiting.len() == self.open.get() && waiting.iter().min() == Some(&wake) {
                self.clock.set(wake);
            }
        }
        let mut waiting = self.waiting.borrow_mut();
        let at = waiting.iter().position(|at| *at == wake);
        waiting.swap_remove(at.expect("this call waits"));
        self.open.set(self.open.get() - 1);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentJob {
    pub job: Job,
    pub delay_secs: u32,
}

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

    pub fn set_backlog(&self, backlog: crate::types::Backlog) {
        self.backlog.set(backlog);
    }

    pub fn drop_next(&self, n: u32) {
        self.drop_next.set(n);
    }

    pub fn dropped(&self) -> u32 {
        self.dropped.get()
    }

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

    pub fn calls(&self) -> u32 {
        self.calls.get()
    }

    pub fn sent(&self) -> Vec<SentJob> {
        self.sent.borrow().clone()
    }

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

/// Fixed test KEKs. Never use outside tests.
pub struct TestKek {
    active: u32,
    keys: BTreeMap<u32, KekBytes>,
}

impl TestKek {
    pub fn new() -> Self {
        Self::with_versions(1, &[(1, [0x11; 32])])
    }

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

#[allow(async_fn_in_trait)]
pub trait PublishUnrecorded: Catalog {
    async fn publish(&self, c: &CommitGeneration) -> Result<Guard<()>> {
        self.publish_if(c, None).await
    }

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

#[cfg(test)]
mod tests {
    use super::{RusqliteSql, Sql, SqlValue};

    #[test]
    fn the_worker_build_never_enables_the_testkit() {
        let manifest = include_str!("../../../workers/s3-bridge/Cargo.toml");
        let build = manifest
            .split_once("[dev-dependencies]")
            .map_or(manifest, |(build, _)| build);
        assert!(!build.contains("testkit"));
    }

    #[tokio::test]
    async fn repeated_select_star_reflects_columns_after_schema_change() {
        let db = RusqliteSql::with_frozen_schema().unwrap();
        db.apply(
            "INSERT INTO buckets VALUES (1, 2, 3, zeroblob(73), 1, 0, 0);
             INSERT INTO generations(
                 id, bucket_id, key, state, size, etag,
                 content_json, user_meta_json, extent_count, created_at
             ) VALUES (4, 1, 5, 'live', 4, 6, 7, 8, 0, 0);",
        )
        .unwrap();

        let q = "SELECT * FROM generations";
        let before = db.query(q, &[]).await.unwrap();
        db.apply_local_migrations().unwrap();
        let after = db.query(q, &[]).await.unwrap();
        let fresh = db
            .query("SELECT * FROM generations AS g", &[])
            .await
            .unwrap();

        assert!(after[0].len() > before[0].len());
        assert_eq!(after, fresh);

        let scratch = RusqliteSql::open_in_memory().unwrap();
        scratch
            .apply("CREATE TABLE items (a INTEGER NOT NULL); INSERT INTO items VALUES (1);")
            .unwrap();
        let select_all = "SELECT * FROM items";
        assert_eq!(
            scratch.query(select_all, &[]).await.unwrap(),
            vec![vec![SqlValue::Int(1)]]
        );

        scratch
            .apply("ALTER TABLE items ADD COLUMN b INTEGER NOT NULL DEFAULT 2;")
            .unwrap();
        assert_eq!(
            scratch.query(select_all, &[]).await.unwrap(),
            vec![vec![SqlValue::Int(1), SqlValue::Int(2)]]
        );

        scratch.apply("ALTER TABLE items DROP COLUMN b;").unwrap();
        assert_eq!(
            scratch.query(select_all, &[]).await.unwrap(),
            vec![vec![SqlValue::Int(1)]]
        );
    }
}
