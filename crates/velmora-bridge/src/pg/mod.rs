mod batch;
mod error;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod finish_tests;
mod params;
#[cfg(feature = "pg-test-record")]
mod registry;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod single_sync_tests;
#[cfg(test)]
mod tests;
mod value;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod wire_tests;

use crate::{Dialect, Result, Row, Sql, SqlValue};
use batch::{Lock, LockTimeout, Prepared};
use params::Kind;
use std::cell::Cell;

pub use batch::{oversize_fallbacks, queue_key, ErrorPosition, MAX_SINGLE_SYNC_BYTES};

#[doc(hidden)]
pub const TEST_UNLOCKED: bool = cfg!(feature = "pg-test-unlocked");

pub fn is_read_only(sql: &str) -> bool {
    params::is_read_only(sql)
}

pub fn is_postgres_read_only(sql: &str) -> bool {
    params::statement(sql).is_ok_and(|s| s.kind == Kind::Read)
}

#[cfg(feature = "testkit-pg")]
#[doc(hidden)]
pub fn single_sync_request_bytes(
    lock_key: Option<i64>,
    stmts: &[(&str, Vec<SqlValue>)],
) -> Result<usize> {
    let prepared = stmts
        .iter()
        .map(|(sql, args)| Prepared::new(sql, args))
        .collect::<Result<Vec<_>>>()?;
    let lock = lock_key.map(Lock::Writer);
    Ok(batch::single_sync_bytes(
        lock.as_ref(),
        LockTimeout::Default,
        &prepared,
        batch::COMMIT,
    ))
}

/// Redact connection failures before they leave a runtime connector.
pub fn classify_connect_error(error: tokio_postgres::Error) -> crate::BridgeError {
    error::before_catalogue(error)
}

pub fn normalize_statement(sql: &str) -> Result<String> {
    params::statement(sql).map(|s| s.text)
}
pub struct PgConnection {
    client: Option<tokio_postgres::Client>,
    close: Option<Box<dyn FnOnce()>>,
    #[cfg(all(feature = "testkit-pg", not(target_arch = "wasm32")))]
    recycle: Option<Box<dyn FnOnce(tokio_postgres::Client)>>,
}
impl PgConnection {
    pub fn new(client: tokio_postgres::Client, close: impl FnOnce() + 'static) -> Self {
        Self {
            client: Some(client),
            close: Some(Box::new(close)),
            #[cfg(all(feature = "testkit-pg", not(target_arch = "wasm32")))]
            recycle: None,
        }
    }
    pub fn client(&self) -> &tokio_postgres::Client {
        self.client.as_ref().expect("connection still open")
    }

    fn finish(mut self) {
        drop(self.client.take());
    }
}

impl Drop for PgConnection {
    fn drop(&mut self) {
        if let Some(close) = self.close.take() {
            close();
        }
    }
}

#[allow(async_fn_in_trait)]
pub trait PgConnect {
    async fn connect(&self) -> Result<PgConnection>;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WriteTx {
    #[default]
    SingleSync,
    /// Typed parameters, one Sync per statement, every request enqueued
    /// before the first reply. A proxy that forwards one request at a time
    /// holds W1 across each request's wait.
    Pipeline,
}

impl WriteTx {
    pub fn parse(value: Option<&str>) -> core::result::Result<Self, &'static str> {
        match value {
            None | Some("single-sync") => Ok(Self::SingleSync),
            Some("pipeline") => Ok(Self::Pipeline),
            _ => Err("invalid PG_WRITE_TX"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PgConfig {
    pub lock_key: i64,
    pub write_tx: WriteTx,
    pub on_oversize: Option<fn(usize)>,
}

impl Default for PgConfig {
    fn default() -> Self {
        Self {
            lock_key: 7_413_000_001,
            write_tx: WriteTx::SingleSync,
            on_oversize: None,
        }
    }
}

/// The backend itself never owns a
/// connection, so it is safe to share across Worker I/O contexts.
pub struct PgSql<C: PgConnect> {
    writer: C,
    reader: C,
    config: PgConfig,
    #[cfg(feature = "pg-test-unlocked")]
    unlocked: bool,
    #[cfg(feature = "pg-test-record")]
    record: bool,
    lock_timeout: LockTimeout,
}

impl<C: PgConnect> PgSql<C> {
    pub async fn query_with_read_connection(
        &self,
        sql: &str,
        params: &[SqlValue],
        connection: Option<&Cell<Option<PgConnection>>>,
    ) -> Result<Vec<Row>> {
        Box::pin(async {
            let prepared = Prepared::new(sql, params)?;
            if prepared.statement.kind != Kind::Read {
                return self
                    .write(&[prepared], true)
                    .await?
                    .pop()
                    .ok_or_else(error::shape)?
                    .rows();
            }

            if let Some(conn) = connection.and_then(Cell::take) {
                if !conn.client().is_closed() {
                    let result = prepared.run(conn.client(), true, self.recording()).await;
                    if !conn.client().is_closed() || result.is_ok() {
                        return Self::finish_read(conn, result, connection);
                    }
                }
            }
            let conn = self.reader.connect().await.map_err(error::without_guard)?;
            let result = prepared.run(conn.client(), true, self.recording()).await;
            Self::finish_read(conn, result, connection)
        })
        .await
    }

    fn finish_read(
        conn: PgConnection,
        result: Result<batch::Reply>,
        connection: Option<&Cell<Option<PgConnection>>>,
    ) -> Result<Vec<Row>> {
        if let Some(slot) = connection {
            let rows = result.map_err(error::without_guard)?.rows()?;
            if !conn.client().is_closed() {
                slot.set(Some(conn));
            }
            return Ok(rows);
        }
        finish_connection!(read conn, result);
        result.map_err(error::without_guard)?.rows()
    }

    pub fn new(writer: C, reader: C, config: PgConfig) -> Self {
        Self {
            writer,
            reader,
            config,
            #[cfg(feature = "pg-test-unlocked")]
            unlocked: false,
            #[cfg(feature = "pg-test-record")]
            record: false,
            lock_timeout: LockTimeout::Default,
        }
    }

    #[cfg(feature = "testkit-pg")]
    pub(crate) fn disable_lock_timeout_for_test(&mut self) {
        self.lock_timeout = LockTimeout::Disabled;
    }

    #[cfg(feature = "pg-test-unlocked")]
    pub fn without_write_lock_for_test(mut self) -> Self {
        self.unlocked = true;
        self
    }

    #[cfg(feature = "pg-test-record")]
    pub fn with_statement_recording(mut self) -> Self {
        self.record = true;
        self
    }

    fn recording(&self) -> bool {
        #[cfg(feature = "pg-test-record")]
        {
            self.record
        }
        #[cfg(not(feature = "pg-test-record"))]
        {
            false
        }
    }

    fn writer_lock(&self) -> Option<Lock> {
        #[cfg(feature = "pg-test-unlocked")]
        let lock = (!self.unlocked).then_some(Lock::Writer(self.config.lock_key));
        #[cfg(not(feature = "pg-test-unlocked"))]
        let lock = Some(Lock::Writer(self.config.lock_key));
        lock
    }

    async fn write(&self, prepared: &[Prepared], collect_rows: bool) -> Result<Vec<batch::Reply>> {
        self.write_ending(
            self.writer_lock(),
            prepared,
            collect_rows,
            self.config.write_tx,
            batch::COMMIT,
        )
        .await
    }

    async fn write_ending(
        &self,
        lock: Option<Lock>,
        prepared: &[Prepared],
        collect_rows: bool,
        write_tx: WriteTx,
        end: &'static str,
    ) -> Result<Vec<batch::Reply>> {
        let conn = self.writer.connect().await.map_err(error::without_guard)?;
        let result = batch::transaction(
            conn.client(),
            lock.as_ref(),
            self.lock_timeout,
            write_tx,
            prepared,
            collect_rows,
            self.recording(),
            end,
            self.config.on_oversize,
        )
        .await;
        finish_connection!(write conn, result);
        result
    }

    async fn exec_under(&self, lock: Option<Lock>, sql: &str, params: &[SqlValue]) -> Result<u64> {
        Box::pin(async {
            let stmt = Prepared::new(sql, params)?;
            self.write_ending(lock, &[stmt], false, self.config.write_tx, batch::COMMIT)
                .await?
                .first()
                .ok_or_else(error::shape)?
                .changed()
        })
        .await
    }

    async fn batch_under(
        &self,
        lock: Option<Lock>,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> Result<Vec<u64>> {
        if stmts.is_empty() {
            return Ok(Vec::new());
        }
        Box::pin(async {
            let all = stmts
                .into_iter()
                .map(|(sql, args)| Prepared::new(sql, &args))
                .collect::<Result<Vec<_>>>()?;
            self.write_ending(lock, &all, false, self.config.write_tx, batch::COMMIT)
                .await?
                .iter()
                .map(batch::Reply::changed)
                .collect()
        })
        .await
    }
}

#[cfg(feature = "testkit-pg")]
#[doc(hidden)]
pub type ProbeOutcome = core::result::Result<
    (Vec<u64>, Vec<Option<String>>, Vec<Vec<Row>>),
    (Option<batch::ErrorPosition>, crate::BridgeError),
>;

#[cfg(feature = "testkit-pg")]
impl<C: PgConnect> PgSql<C> {
    #[doc(hidden)]
    pub async fn rolled_back(
        &self,
        write_tx: WriteTx,
        stmts: &[(&str, Vec<SqlValue>)],
        collect_rows: bool,
    ) -> ProbeOutcome {
        let prepared = stmts
            .iter()
            .map(|(sql, args)| Prepared::new(sql, args))
            .collect::<Result<Vec<_>>>()
            .map_err(|e| (None, e))?;
        batch::take_error_position();
        let replies = self
            .write_ending(
                self.writer_lock(),
                &prepared,
                collect_rows,
                write_tx,
                "ROLLBACK",
            )
            .await
            .map_err(|e| (batch::take_error_position(), e))?;
        let counts = replies
            .iter()
            .map(batch::Reply::changed)
            .collect::<Result<Vec<_>>>()
            .map_err(|e| (None, e))?;
        let tags = replies.iter().map(|r| r.tag().map(str::to_owned)).collect();
        let rows = if collect_rows {
            replies
                .into_iter()
                .map(batch::Reply::rows)
                .collect::<Result<Vec<_>>>()
                .map_err(|e| (None, e))?
        } else {
            Vec::new()
        };
        Ok((counts, tags, rows))
    }
}

impl<C: PgConnect> Sql for PgSql<C> {
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.query_with_read_connection(sql, params, None).await
    }

    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.exec_under(self.writer_lock(), sql, params).await
    }

    async fn exec_unserialized(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.exec_under(None, sql, params).await
    }

    async fn exec_locking(
        &self,
        table: &'static str,
        names: &[&str],
        sql: &str,
        params: &[SqlValue],
    ) -> Result<u64> {
        let lock = Lock::names(self.config.lock_key, table, names);
        self.exec_under(Some(lock), sql, params).await
    }

    async fn query_locking(
        &self,
        table: &'static str,
        names: &[&str],
        sql: &str,
        params: &[SqlValue],
    ) -> Result<Vec<Row>> {
        Box::pin(async {
            let stmt = Prepared::new(sql, params)?;
            let lock = Some(Lock::names(self.config.lock_key, table, names));
            self.write_ending(lock, &[stmt], true, self.config.write_tx, batch::COMMIT)
                .await?
                .pop()
                .ok_or_else(error::shape)?
                .rows()
        })
        .await
    }

    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.batch_under(self.writer_lock(), stmts).await
    }

    async fn batch_unserialized(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> Result<Vec<u64>> {
        self.batch_under(None, stmts).await
    }

    fn dialect(&self) -> Dialect {
        Dialect::Postgres
    }
}

macro_rules! finish_connection {
    (write $conn:ident, $result:ident) => {{
        #[cfg(all(feature = "testkit-pg", not(target_arch = "wasm32")))]
        let $conn = $conn.recycle_if_clean(|| {
            $result
                .as_ref()
                .is_ok_and(|replies| replies.iter().all(batch::Reply::can_recycle))
        });
        $conn.finish()
    }};
    (read $conn:ident, $result:ident) => {{
        #[cfg(all(feature = "testkit-pg", not(target_arch = "wasm32")))]
        let $conn =
            $conn.recycle_if_clean(|| $result.as_ref().is_ok_and(batch::Reply::can_recycle));
        $conn.finish()
    }};
}
use finish_connection;

#[cfg(all(feature = "testkit-pg", not(target_arch = "wasm32")))]
impl PgConnection {
    pub(crate) fn recyclable(
        client: tokio_postgres::Client,
        recycle: impl FnOnce(tokio_postgres::Client) + 'static,
    ) -> Self {
        Self {
            client: Some(client),
            close: None,
            recycle: Some(Box::new(recycle)),
        }
    }

    fn recycle_if_clean(mut self, clean: impl FnOnce() -> bool) -> Self {
        if let Some(recycle) = self.recycle.take() {
            if clean() {
                recycle(self.client.take().expect("connection still open"));
            }
        }
        self
    }
}
