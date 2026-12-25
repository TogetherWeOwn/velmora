use std::cell::{Cell, RefCell};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use native_tls::TlsConnector;
use postgres_native_tls::MakeTlsConnector;
use sha2::{Digest, Sha256};
use tokio::runtime::{Builder, Handle, Id, Runtime};
use tokio::task::JoinHandle;
use tokio_postgres::{
    config::{Host, SslMode},
    Client, Config, NoTls,
};

use crate::pg::{PgConfig, PgConnect, PgConnection, PgSql, ProbeOutcome, WriteTx};
use crate::ports::{Row, Sql, SqlValue};
use crate::types::{BridgeError, Result};

use super::ARM_USAGE;

pub(crate) const STAGES: &[(&str, &str)] = &[
    (
        "0001_baseline_pre.sql",
        include_str!("../../../workers/s3-bridge/pg/0001_baseline_pre.sql"),
    ),
    (
        "0002_baseline_post.sql",
        include_str!("../../../workers/s3-bridge/pg/0002_baseline_post.sql"),
    ),
    (
        "0003_usage_statement_triggers.sql",
        include_str!("../../../workers/s3-bridge/pg/0003_usage_statement_triggers.sql"),
    ),
    (
        "0004_bucket_cors.sql",
        include_str!("../../../workers/s3-bridge/pg/0004_bucket_cors.sql"),
    ),
    (
        "0005_scrub.sql",
        include_str!("../../../workers/s3-bridge/pg/0005_scrub.sql"),
    ),
    (
        "0006_scrub_indexes.sql",
        include_str!("../../../workers/s3-bridge/pg/0006_scrub_indexes.sql"),
    ),
    (
        "0007_tenants.sql",
        include_str!("../../../workers/s3-bridge/pg/0007_tenants.sql"),
    ),
    (
        "0008_tenant_indexes.sql",
        include_str!("../../../workers/s3-bridge/pg/0008_tenant_indexes.sql"),
    ),
    (
        "0009_bucket_ref_indexes.sql",
        include_str!("../../../workers/s3-bridge/pg/0009_bucket_ref_indexes.sql"),
    ),
    (
        "0010_scrub_age_index.sql",
        include_str!("../../../workers/s3-bridge/pg/0010_scrub_age_index.sql"),
    ),
    (
        "0011_mgmt_idempotency.sql",
        include_str!("../../../workers/s3-bridge/pg/0011_mgmt_idempotency.sql"),
    ),
    (
        "0012_mgmt_keys.sql",
        include_str!("../../../workers/s3-bridge/pg/0012_mgmt_keys.sql"),
    ),
    (
        "0013_smoke_tenants.sql",
        include_str!("../../../workers/s3-bridge/pg/0013_smoke_tenants.sql"),
    ),
    (
        "0014_multipart_sha256.sql",
        include_str!("../../../workers/s3-bridge/pg/0014_multipart_sha256.sql"),
    ),
    (
        "0015_bucket_versioning.sql",
        include_str!("../../../workers/s3-bridge/pg/0015_bucket_versioning.sql"),
    ),
    (
        "0016_generations_versions_index.sql",
        include_str!("../../../workers/s3-bridge/pg/0016_generations_versions_index.sql"),
    ),
    (
        "0017_gc_tombstone_proof.sql",
        include_str!("../../../workers/s3-bridge/pg/0017_gc_tombstone_proof.sql"),
    ),
    (
        "0018_gc_indexes.sql",
        include_str!("../../../workers/s3-bridge/pg/0018_gc_indexes.sql"),
    ),
    (
        "0019_customer_quotas.sql",
        include_str!("../../../workers/s3-bridge/pg/0019_customer_quotas.sql"),
    ),
    (
        "0020_scrub_loss_due_index.sql",
        include_str!("../../../workers/s3-bridge/pg/0020_scrub_loss_due_index.sql"),
    ),
];
const SEED: &str = "INSERT INTO usage_global(id) VALUES (1),(2)";

fn schema_script(last: &str) -> Result<String> {
    if !STAGES.iter().any(|(name, _)| name.starts_with(last)) || last.len() != 4 {
        return Err(BridgeError::Sql(format!(
            "pg testkit: unknown stage {last}"
        )));
    }
    let mut script = String::new();
    for (index, (name, sql)) in STAGES.iter().enumerate() {
        if name[..4] > *last {
            break;
        }
        // The testkit applies every stage in one transaction, where a
        // concurrent index build is not allowed.
        if sql.starts_with("-- velmora: no-transaction\n") {
            script.push_str(&sql.replace("INDEX CONCURRENTLY", "INDEX"));
        } else {
            script.push_str(sql);
        }
        script.push('\n');
        if index == 0 {
            script.push_str(SEED);
            script.push_str(";\n");
        }
    }
    Ok(script)
}

static NEXT_SCHEMA: AtomicU64 = AtomicU64::new(0);

pub const URL_VAR: &str = "VELMORA_TEST_PG_URL";

/// Optional: the server of [`URL_VAR`] by its Unix socket, which answers sooner.
pub const SOCKET_URL_VAR: &str = "VELMORA_TEST_PG_SOCKET_URL";

pub const WRITE_TX_VAR: &str = "VELMORA_TEST_PG_WRITE_TX";

pub const DIFFERENTIAL_VAR: &str = "VELMORA_TEST_PG_DIFFERENTIAL";

pub fn write_tx() -> WriteTx {
    let value = std::env::var(WRITE_TX_VAR).ok();
    WriteTx::parse(value.as_deref()).unwrap_or_else(|e| panic!("{WRITE_TX_VAR}: {e}"))
}

fn pg_error(context: &str, error: tokio_postgres::Error) -> BridgeError {
    // Never print a connection URL, server message, or bound parameter.
    use std::error::Error as _;
    if let Some(code) = error.code() {
        return BridgeError::Sql(format!("pg testkit: {context} ({})", code.code()));
    }
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return BridgeError::Sql(format!("pg testkit: {context} (I/O {:?})", io.kind()));
        }
        source = cause.source();
    }
    BridgeError::Sql(format!("pg testkit: {context} (no SQLSTATE)"))
}

fn prepare_config(config: &Config) -> Result<Config> {
    let mut config = config.clone();
    if config.get_ssl_mode() == SslMode::Disable {
        let local = match config.get_hosts() {
            [Host::Tcp(host)] => host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()),
            [Host::Unix(_)] => true,
            _ => false,
        };
        if !local || !config.get_hostaddrs().is_empty() {
            return Err(BridgeError::Sql(
                "pg testkit: cleartext requires a single numeric loopback host or socket directory \
                 without hostaddr"
                    .into(),
            ));
        }
    } else {
        // Prefer can silently negotiate cleartext. Always require verified TLS.
        config.ssl_mode(SslMode::Require);
    }
    Ok(config)
}

pub(crate) async fn connect(config: &Config) -> Result<(Client, JoinHandle<()>)> {
    let config = prepare_config(config)?;
    SESSION_CONNECTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if config.get_ssl_mode() == SslMode::Disable {
        let (client, connection) = config
            .connect(NoTls)
            .await
            .map_err(|error| pg_error("connect", error))?;
        Ok((
            client,
            tokio::spawn(async move {
                let _ = connection.await;
            }),
        ))
    } else {
        let tls = TlsConnector::new()
            .map(MakeTlsConnector::new)
            .map_err(|_| BridgeError::Sql("pg testkit: initialize TLS".into()))?;
        let (client, connection) = config
            .connect(tls)
            .await
            .map_err(|error| pg_error("connect with TLS", error))?;
        Ok((
            client,
            tokio::spawn(async move {
                let _ = connection.await;
            }),
        ))
    }
}

const MAX_IDLE_SESSIONS: usize = 4;

// Unlike DISCARD ALL, this preserves the driver's internal type-lookup
// prepared statements. Catalogue operations do not change authorization.
const RESET_SESSION: &str = "CLOSE ALL; RESET ALL; UNLISTEN *; \
    SELECT pg_advisory_unlock_all(); DISCARD PLANS; DISCARD TEMP; DISCARD SEQUENCES";

static SESSION_RESETS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

static SESSION_CONNECTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn session_connects() -> u64 {
    SESSION_CONNECTS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn session_resets() -> u64 {
    SESSION_RESETS.load(std::sync::atomic::Ordering::Relaxed)
}

struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type Session = (Client, AbortOnDrop<()>);

struct PendingSession {
    runtime: Id,
    reset: AbortOnDrop<Option<Session>>,
}

#[derive(Default)]
struct SessionPool(Mutex<Vec<PendingSession>>);

impl SessionPool {
    async fn settle(&self, runtime: Id) {
        while let Some(mut pending) = self.take_pending(runtime) {
            let _ = (&mut pending.reset.0).await;
        }
    }

    fn take_pending(&self, runtime: Id) -> Option<PendingSession> {
        let mut pending = self.0.lock().unwrap();
        // Only the originating runtime can drive the socket and reset task.
        let index = pending
            .iter()
            .rposition(|session| session.runtime == runtime)?;
        Some(pending.swap_remove(index))
    }

    async fn checkout(&self, config: &Config, runtime: Id) -> Result<Session> {
        while let Some(mut pending) = self.take_pending(runtime) {
            if let Ok(Some(session)) = (&mut pending.reset.0).await {
                if !session.0.is_closed() {
                    return Ok(session);
                }
            }
        }
        let (client, driver) = connect(config).await?;
        Ok((client, AbortOnDrop(driver)))
    }

    fn checkin(&self, runtime: Id, session: Session) {
        let mut pending = self.0.lock().unwrap();
        if pending.len() < MAX_IDLE_SESSIONS {
            let reset = tokio::spawn(async move {
                let reset = session.0.batch_execute(RESET_SESSION).await;
                SESSION_RESETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                reset.ok()?;
                Some(session)
            });
            pending.push(PendingSession {
                runtime,
                reset: AbortOnDrop(reset),
            });
        }
    }
}

#[derive(Clone)]
pub struct NativePgConnect {
    config: Config,
    pool: Option<Arc<SessionPool>>,
}

impl PgConnect for NativePgConnect {
    async fn connect(&self) -> Result<PgConnection> {
        let Some(pool) = &self.pool else {
            let (client, driver) = connect(&self.config).await?;
            return Ok(PgConnection::new(client, move || driver.abort()));
        };
        let runtime = Handle::current().id();
        let (client, driver) = pool.checkout(&self.config, runtime).await?;
        let pool = Arc::clone(pool);
        Ok(PgConnection::recyclable(client, move |client| {
            pool.checkin(runtime, (client, driver));
        }))
    }
}

/// Owns a unique schema and its advisory lock key. The startup search path
/// has no fallback to `public`, and teardown cannot target any other schema.
/// The configured role needs CREATE on the disposable test database.
#[doc(hidden)]
pub struct TestPostgres {
    base: Config,
    schema: String,
    connector: NativePgConnect,
    catalog_pool: Arc<SessionPool>,
    lock_key: i64,
    pub(super) sql: PgSql<NativePgConnect>,
    fixture_sql: PgSql<NativePgConnect>,
    pooled: NativePgConnect,
    pooled_fixture_sql: PgSql<NativePgConnect>,
    /// The test may have functions of its own: no fixture shares a session.
    own_functions: Cell<bool>,
}

/// Whether `sql` is a plain read or write that sets nothing by name.
/// [`RESET_SESSION`] undoes the rest of what one leaves in its session.
fn resets_cleanly(sql: &str) -> bool {
    let sql = sql.trim_start().to_ascii_lowercase();
    ["select ", "insert ", "update ", "delete ", "with "]
        .iter()
        .any(|verb| sql.starts_with(verb))
        && !sql.contains("set_config")
}

/// Whether `sql` can define a function, which can set anything out of sight
/// of [`resets_cleanly`].
fn may_define_function(sql: &str) -> bool {
    let sql = sql.to_ascii_lowercase();
    sql.contains("function") || sql.contains("procedure")
}

impl TestPostgres {
    pub(super) fn new(armed: bool, _record: bool) -> Result<Self> {
        let last = &STAGES[STAGES.len() - 1].0[..4];
        Self::through(last, armed, _record, write_tx())
    }

    pub fn through_stage(last: &str, armed: bool) -> Result<Self> {
        Self::through(last, armed, false, write_tx())
    }

    pub fn with_typed_writes() -> Result<Self> {
        let last = &STAGES[STAGES.len() - 1].0[..4];
        Self::through(last, true, false, WriteTx::Pipeline)
    }

    fn through(last: &str, armed: bool, _record: bool, catalog_write_tx: WriteTx) -> Result<Self> {
        let script = schema_script(last)?;
        let fixture_write_tx = write_tx();
        let var = match std::env::var_os(SOCKET_URL_VAR) {
            Some(_) => SOCKET_URL_VAR,
            None => URL_VAR,
        };
        let url = std::env::var(var)
            .map_err(|_| BridgeError::Sql(format!("pg testkit: {var} must be UTF-8")))?;
        let base: Config = url
            .parse()
            .map_err(|_| BridgeError::Sql(format!("pg testkit: invalid {var}")))?;
        let serial = NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let schema = format!("velmora_wp4_{:x}_{time:x}_{serial:x}", std::process::id());
        let hash = Sha256::digest(schema.as_bytes());
        let lock_key = i64::from_be_bytes(hash[..8].try_into().unwrap());
        let mut scoped = base.clone();
        scoped.options(format!("-c search_path={schema},pg_temp"));
        // Arbitrary fixture SQL can leave session state that RESET cannot
        // erase (for example, a custom GUC placeholder). Never pool it.
        let connector = NativePgConnect {
            config: scoped,
            pool: None,
        };
        let pooled = NativePgConnect {
            config: connector.config.clone(),
            pool: Some(Arc::default()),
        };
        let sql = |connector: NativePgConnect, write_tx| {
            PgSql::new(
                connector.clone(),
                connector,
                PgConfig {
                    lock_key,
                    write_tx,
                    ..PgConfig::default()
                },
            )
        };
        let catalog_pool = Arc::new(SessionPool::default());
        let catalog = sql(
            NativePgConnect {
                config: connector.config.clone(),
                pool: Some(Arc::clone(&catalog_pool)),
            },
            catalog_write_tx,
        );
        #[cfg(feature = "pg-test-record")]
        let catalog = if _record {
            catalog.with_statement_recording()
        } else {
            catalog
        };
        let setup_config = base.clone();
        let setup_schema = schema.clone();
        management(move || async move {
            let arm = if armed { ARM_USAGE } else { "" };
            run_script(&setup_config, "apply baseline", &format!(
                "BEGIN; CREATE SCHEMA {setup_schema}; SET LOCAL search_path = {setup_schema}, pg_temp; \
                 {script}{arm}; COMMIT;"
            )).await
        })?;
        Ok(Self {
            base,
            schema,
            lock_key,
            sql: catalog,
            fixture_sql: sql(connector.clone(), fixture_write_tx),
            pooled_fixture_sql: sql(pooled.clone(), fixture_write_tx),
            pooled,
            own_functions: Cell::new(false),
            connector,
            catalog_pool,
        })
    }

    pub fn lock_key(&self) -> i64 {
        self.lock_key
    }

    fn may_share_session(&self, sql: &str) -> bool {
        if may_define_function(sql) {
            self.own_functions.set(true);
        }
        !self.own_functions.get() && resets_cleanly(sql)
    }

    pub(super) fn fixture<'a>(
        &self,
        mut stmts: impl Iterator<Item = &'a str>,
    ) -> &PgSql<NativePgConnect> {
        if stmts.all(|sql| self.may_share_session(sql)) {
            &self.pooled_fixture_sql
        } else {
            &self.fixture_sql
        }
    }

    pub async fn compare_transports(
        &self,
        stmts: &[(&str, Vec<SqlValue>)],
        collect_rows: bool,
    ) -> (ProbeOutcome, Option<ProbeOutcome>) {
        let pipelined = self
            .sql
            .rolled_back(WriteTx::Pipeline, stmts, collect_rows)
            .await;
        let before = crate::pg::oversize_fallbacks();
        let single_sync = self
            .sql
            .rolled_back(WriteTx::SingleSync, stmts, collect_rows)
            .await;
        let compared = crate::pg::oversize_fallbacks() == before;
        (pipelined, compared.then_some(single_sync))
    }

    pub(super) async fn differential(&self, stmts: &[(&str, Vec<SqlValue>)], collect_rows: bool) {
        if stmts.is_empty() || std::env::var_os(DIFFERENTIAL_VAR).is_none() {
            return;
        }
        let nulls: Vec<(&str, Vec<SqlValue>)> = stmts
            .iter()
            .map(|(sql, args)| (*sql, vec![SqlValue::Null; args.len()]))
            .collect();
        for (variant, stmts) in [("values", stmts), ("nulls", &nulls[..])] {
            let (typed, message) = self.compare_transports(stmts, collect_rows).await;
            let Some(message) = message else { continue };
            let same = match (&typed, &message) {
                (Ok(a), Ok(b)) => a == b,
                (Err(a), Err(b)) => format!("{a:?}") == format!("{b:?}"),
                _ => false,
            };
            if !same {
                let texts: Vec<&str> = stmts.iter().map(|(sql, _)| *sql).collect();
                let class = |o: &ProbeOutcome| match o {
                    Ok((counts, tags, rows)) => {
                        format!(
                            "Ok(counts {counts:?}, tags {tags:?}, {} row sets)",
                            rows.len()
                        )
                    }
                    Err(e) => format!("Err({e:?})"),
                };
                panic!(
                    "transport difference ({variant}): pipelined {}, single Sync {}: {texts:?}",
                    class(&typed),
                    class(&message)
                );
            }
        }
    }

    pub async fn client(&self) -> Result<Client> {
        self.own_functions.set(true);
        connect(&self.connector.config)
            .await
            .map(|(client, _)| client)
    }

    pub(super) fn fixture_query_now(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        let connector = if self.may_share_session(sql) {
            self.pooled.clone()
        } else {
            self.connector.clone()
        };
        let lock_key = self.lock_key;
        let sql = sql.to_owned();
        let params = params.to_vec();
        management(move || async move {
            let db = PgSql::new(
                connector.clone(),
                connector,
                PgConfig {
                    lock_key,
                    write_tx: write_tx(),
                    ..PgConfig::default()
                },
            );
            db.query(&sql, &params).await
        })
    }

    pub(super) async fn settle(&self) {
        self.catalog_pool.settle(Handle::current().id()).await;
    }

    pub(super) fn fixture_script(&self, script: &str) -> Result<()> {
        if may_define_function(script) {
            self.own_functions.set(true);
        }
        let config = self.connector.config.clone();
        let script = script.to_owned();
        management(move || async move {
            let script =
                format!("SET lock_timeout = '3s'; SET statement_timeout = '20s'; {script}");
            run_script(&config, "run fixture script", &script).await
        })
    }
}

impl Drop for TestPostgres {
    fn drop(&mut self) {
        let config = self.base.clone();
        let schema = self.schema.clone();
        let result = management(move || async move {
            let script = format!("SET lock_timeout = '3s'; DROP SCHEMA {schema} CASCADE");
            run_script(&config, "drop isolated schema", &script).await
        });
        if let Err(error) = result {
            if std::thread::panicking() {
                eprintln!("could not clean up test schema {}: {error}", self.schema);
            } else {
                panic!("could not clean up test schema {}: {error}", self.schema);
            }
        }
    }
}

/// Runs `script` in a session of its own, which has ended when this returns.
async fn run_script(config: &Config, context: &str, script: &str) -> Result<()> {
    let (client, driver) = connect(config).await?;
    let ran = client.batch_execute(script).await;
    drop(client);
    let _ = driver.await;
    ran.map_err(|error| pg_error(context, error))
}

type ManagementJob = Box<dyn FnOnce(&Runtime) + Send>;

/// A thread with a runtime of its own, for as long as the sender lives.
fn management_thread() -> mpsc::Sender<ManagementJob> {
    let (jobs, queue) = mpsc::channel::<ManagementJob>();
    std::thread::spawn(move || {
        let rt = Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("pg testkit: initialize management runtime");
        for job in queue {
            job(&rt);
        }
    });
    jobs
}

// Existing native test constructors and destructors are synchronous and run
// inside current-thread runtimes. Keep schema I/O off that runtime rather
// than attempting to run a nested Tokio executor. One thread serves all the
// calls of a test thread, so that a pooled session outlives a call.
fn management<F, Fut, T>(f: F) -> Result<T>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<T>>,
    T: Send + 'static,
{
    thread_local! {
        static THREAD: RefCell<mpsc::Sender<ManagementJob>> = RefCell::new(management_thread());
    }
    let (done, result) = mpsc::channel();
    let job: ManagementJob = Box::new(move |rt| {
        let _ = done.send(rt.block_on(f()));
    });
    THREAD.with_borrow_mut(|jobs| {
        // A panic in an earlier call ended that thread.
        if let Err(mpsc::SendError(job)) = jobs.send(job) {
            *jobs = management_thread();
            let _ = jobs.send(job);
        }
    });
    result
        .recv()
        .map_err(|_| BridgeError::Sql("pg testkit: management thread panicked".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cleartext_fixture() -> Option<Config> {
        let url = std::env::var(URL_VAR).ok()?;
        let config: Config = url
            .parse()
            .unwrap_or_else(|_| panic!("invalid PostgreSQL test configuration"));
        (config.get_ssl_mode() == SslMode::Disable).then_some(config)
    }

    #[test]
    fn only_a_plain_read_or_write_resets_cleanly() {
        for sql in [
            "SELECT 1",
            " \n WITH a AS (SELECT 1) UPDATE t SET x = 1",
            "insert into t values (1)",
        ] {
            assert!(resets_cleanly(sql), "{sql}");
        }
        for sql in [
            "SET velmora.x = 'y'",
            "SELECT set_config('velmora.x', 'y', false)",
            "DO $$ BEGIN PERFORM Set_Config('velmora.x', 'y', false); END $$",
            "CREATE TABLE t (x int)",
            "BEGIN",
        ] {
            assert!(!resets_cleanly(sql), "{sql}");
        }
        assert!(may_define_function(
            "create or replace function f() RETURNS void"
        ));
        assert!(!may_define_function("CREATE TABLE t (x int)"));
    }

    #[test]
    fn stages_are_every_shipped_postgres_stage_in_order() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../workers/s3-bridge/pg");
        let mut shipped: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| {
                name.len() > 9
                    && name.as_bytes()[..4].iter().all(u8::is_ascii_digit)
                    && name.as_bytes()[4] == b'_'
                    && name.ends_with(".sql")
            })
            .collect();
        shipped.sort();
        let listed: Vec<&str> = STAGES.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            listed, shipped,
            "testkit_pg::STAGES must list every pg/NNNN_*.sql stage"
        );
        let fresh = schema_script("0003").unwrap();
        let seed = fresh.find(SEED).unwrap();
        assert!(seed > fresh.find(STAGES[0].1).unwrap() && seed < fresh.find(STAGES[1].1).unwrap());
        assert!(fresh.contains(STAGES[2].1));
        assert!(!schema_script("0002").unwrap().contains(STAGES[2].1));
        assert!(schema_script("9999").is_err());
    }

    #[test]
    fn cleartext_requires_a_single_local_host_without_hostaddr() {
        for input in [
            "host=192.0.2.1 sslmode=disable",
            "host=localhost sslmode=disable",
            "host=127.0.0.1,127.0.0.2 sslmode=disable",
            "host=127.0.0.1 hostaddr=127.0.0.1 sslmode=disable",
            "host=/run/postgresql,192.0.2.1 sslmode=disable",
        ] {
            let config = input.parse::<Config>().unwrap();
            assert!(prepare_config(&config).is_err(), "accepted {input}");
        }
        for input in [
            "host=127.0.0.1 sslmode=disable",
            "host=/run/postgresql sslmode=disable",
        ] {
            let config = input.parse::<Config>().unwrap();
            assert!(prepare_config(&config).is_ok(), "refused {input}");
        }
    }

    #[tokio::test]
    async fn implicit_tls_mode_does_not_fall_back_on_a_tls_off_server() {
        let Some(mut config) = cleartext_fixture() else {
            return;
        };
        let (db, driver) = connect(&config).await.unwrap();
        let server_ssl: String = db.query_one("SHOW ssl", &[]).await.unwrap().get(0);
        drop(db);
        driver.abort();
        if server_ssl != "off" {
            return;
        }
        config.ssl_mode(Config::new().get_ssl_mode());
        assert!(
            connect(&config).await.is_err(),
            "implicit sslmode accepted a TLS-off PostgreSQL server"
        );
    }

    #[tokio::test]
    async fn explicit_cleartext_connects_to_the_loopback_fixture() {
        let Some(config) = cleartext_fixture() else {
            return;
        };
        let (db, driver) = connect(&config).await.unwrap();
        assert_eq!(
            db.query_one("SELECT 1", &[])
                .await
                .unwrap()
                .get::<_, i32>(0),
            1
        );
        drop(db);
        driver.abort();
    }
}
