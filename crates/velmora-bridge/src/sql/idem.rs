//! Idempotency rows of capped opening calls ([`crate::idem`]).
//!
//! Every statement is a point lookup or write on the primary key, or a
//! bounded range on `mgmt_idempotency_expires`.
//!
//! **One clock.** Every time this module writes or compares is the
//! database's, read in the statement that uses it: the stamp of an apply,
//! the expiry a lookup, a lost batch's re-read and a replacement test
//! against, and the sweep's cutoff. The caller's clock decides nothing.
//! On PostgreSQL it is `clock_timestamp()`, read when the statement runs,
//! which is after the batch's W1 lock wait (taken before any statement).
//! A comparison reads it in a scalar subquery: evaluated once, before the
//! scan, so the expiry index can bound the range (a bare volatile call
//! would only filter).

use super::auth::create_bucket_stmt;
use super::objects::{text, Cols};
use super::SqlCatalog;
use crate::idem::{
    unhex32, Effect, IdemRow, Once, OnceOutcome, Scope, StoredAnswer, MAX_SWEEP, RETENTION_MS,
};
use crate::ports::{Row, Sql, SqlValue};
use crate::types::{BridgeError, Bucket, Result};

const FIND: &str = "SELECT fingerprint, answer_status, answer_body FROM mgmt_idempotency \
                    WHERE scope_sha256 = ?1 \
                    AND expires_at_ms > CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";

const FIND_PG: &str = "SELECT fingerprint, answer_status, answer_body FROM mgmt_idempotency \
                       WHERE scope_sha256 = ?1 \
                       AND expires_at_ms > (SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS bigint))";

/// Inserts the row of this attempt, or replaces an expired row. A live
/// row of another attempt is left as it is (and, on PostgreSQL, locked
/// until this batch ends). The database's clock is read once, in the
/// subquery, for the stamp and the expiry; `?6` is the retention.
const RESERVE: &str = "INSERT INTO mgmt_idempotency(scope_sha256, fingerprint, rid, \
                       answer_status, answer_body, applied_at_ms, expires_at_ms) \
                       SELECT ?1, ?2, ?3, ?4, ?5, n.at, n.at + ?6 FROM \
                       (SELECT CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) AS at) AS n \
                       WHERE true \
                       ON CONFLICT(scope_sha256) DO UPDATE SET \
                       fingerprint = excluded.fingerprint, rid = excluded.rid, \
                       answer_status = excluded.answer_status, \
                       answer_body = excluded.answer_body, \
                       applied_at_ms = excluded.applied_at_ms, \
                       expires_at_ms = excluded.expires_at_ms \
                       WHERE mgmt_idempotency.expires_at_ms <= excluded.applied_at_ms";

/// [`RESERVE`] on PostgreSQL.
const RESERVE_PG: &str = "INSERT INTO mgmt_idempotency(scope_sha256, fingerprint, rid, \
                          answer_status, answer_body, applied_at_ms, expires_at_ms) \
                          SELECT ?1, ?2, ?3, ?4, ?5, n.at, n.at + ?6 FROM \
                          (SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS bigint) AS at) AS n \
                          WHERE true \
                          ON CONFLICT(scope_sha256) DO UPDATE SET \
                          fingerprint = excluded.fingerprint, rid = excluded.rid, \
                          answer_status = excluded.answer_status, \
                          answer_body = excluded.answer_body, \
                          applied_at_ms = excluded.applied_at_ms, \
                          expires_at_ms = excluded.expires_at_ms \
                          WHERE mgmt_idempotency.expires_at_ms <= excluded.applied_at_ms";

/// Refuses the batch unless the row is this attempt's. A separate
/// statement, so on PostgreSQL it sees a winner that committed while
/// [`RESERVE`] waited.
const GUARD_MINE: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
                          (SELECT 1 FROM mgmt_idempotency WHERE scope_sha256 = ?1 AND rid = ?2)";

/// Refuses the batch while a replay of the recovery records is under way
/// (the condition of `guard_no_replay`), through its own constraint: the
/// batch then fails as `CatalogueClosed`, which carries the reason past
/// the rollback, so no later read can see the replay already ended.
pub(super) const GUARD_OPEN: &str = "INSERT INTO tx_closed(ok) SELECT 0 WHERE EXISTS \
           (SELECT 1 FROM restore_state WHERE id = 1 AND state <> 'complete') \
           OR EXISTS (SELECT 1 FROM rollback_stamp WHERE id = 1 AND rolled_back_at IS NOT NULL)";

/// Refuses the batch unless the statement just before it, the bucket
/// insert, inserted its row. SQLite: `changes()` is the rows that
/// statement changed.
pub(super) const GUARD_INSERTED: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE changes() <> 1";

/// [`GUARD_INSERTED`] on PostgreSQL: the bucket row is there and this
/// transaction wrote it (its `xmin` is this transaction's id), so a row
/// that matched the id and name but was written by anyone else never
/// counts.
const GUARD_INSERTED_PG: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
                                 (SELECT 1 FROM buckets WHERE id = ?1 \
                                  AND xmin = pg_current_xact_id()::xid)";

const SWEEP: &str = "DELETE FROM mgmt_idempotency WHERE scope_sha256 IN \
                     (SELECT scope_sha256 FROM mgmt_idempotency \
                      WHERE expires_at_ms <= CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) \
                      ORDER BY expires_at_ms LIMIT ?1)";

/// [`SWEEP`] that skips rows another transaction holds with a row lock,
/// so it never waits on an apply or another sweep for a row. Like every
/// catalogue write it still takes the W1 advisory lock first, so it can
/// queue behind another write batch.
const SWEEP_PG: &str = "DELETE FROM mgmt_idempotency WHERE scope_sha256 IN \
                        (SELECT scope_sha256 FROM mgmt_idempotency \
                         WHERE expires_at_ms <= (SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS bigint)) \
                         ORDER BY expires_at_ms LIMIT ?1 FOR UPDATE SKIP LOCKED)";

fn stored_row(row: Row) -> Result<IdemRow> {
    let mut c = Cols::new(row);
    let fingerprint =
        unhex32(&c.text()?).ok_or_else(|| BridgeError::Sql("stored fingerprint".into()))?;
    let status: u16 = c.num()?;
    let answer = StoredAnswer::new(status, c.text()?)
        .map_err(|_| BridgeError::Sql("stored idempotency answer".into()))?;
    Ok(IdemRow {
        fingerprint,
        answer,
    })
}

async fn find_with<S: Sql>(
    c: &SqlCatalog<S>,
    scope: &Scope,
    after_refusal: bool,
) -> Result<Option<IdemRow>> {
    let sql = c.sql.dialect().pick(FIND, FIND_PG);
    let params = [text(&scope.hex())];
    let rows = if after_refusal {
        c.sql.query_after_refusal(sql, &params).await?
    } else {
        c.sql.query(sql, &params).await?
    };
    rows.into_iter().next().map(stored_row).transpose()
}

pub(super) async fn idem_find<S: Sql>(c: &SqlCatalog<S>, scope: &Scope) -> Result<Option<IdemRow>> {
    find_with(c, scope, false).await
}

pub(super) async fn create_once<S: Sql>(
    c: &SqlCatalog<S>,
    once: &Once,
    effect: Effect,
) -> Result<OnceOutcome> {
    let scope = once.scope.hex();
    let rid = once.rid.hex();
    let mut stmts = Vec::with_capacity(3 + effect.0.len());
    // Every create, whatever its effect, is refused while a replay of the
    // recovery records is under way.
    stmts.push((GUARD_OPEN, Vec::new()));
    stmts.push((
        c.sql.dialect().pick(RESERVE, RESERVE_PG),
        vec![
            text(&scope),
            text(&crate::idem::hex(&once.fingerprint)),
            text(&rid),
            SqlValue::Int(i64::from(once.answer.status())),
            text(once.answer.body()),
            SqlValue::Int(RETENTION_MS),
        ],
    ));
    stmts.push((GUARD_MINE, vec![text(&scope), text(&rid)]));
    stmts.extend(effect.0);
    // A lost batch that finds no row was refused by its effect, unless the
    // row that beat it expired (or was swept) in between. Running the same
    // batch once more tells the two apart: it applies over the expired row,
    // or its effect refuses it again. At most one more run, never a loop.
    if let Some(outcome) = run_once(c, once, stmts.clone()).await? {
        return Ok(outcome);
    }
    Ok(run_once(c, once, stmts)
        .await?
        .unwrap_or(OnceOutcome::Refused))
}

/// One run of the batch: its outcome, or `None` when it lost a guard and
/// the re-read finds no live row.
async fn run_once<S: Sql>(
    c: &SqlCatalog<S>,
    once: &Once,
    stmts: Vec<(&'static str, Vec<SqlValue>)>,
) -> Result<Option<OnceOutcome>> {
    match c.sql.batch(stmts).await {
        // The answer goes out at the commit. The sweep is the caller's,
        // after the answer (`Catalog::idem_sweep`).
        Ok(_) => Ok(Some(OnceOutcome::Applied)),
        Err(BridgeError::CatalogueClosed) => Ok(Some(OnceOutcome::Closed)),
        Err(BridgeError::GuardFailed) => Ok(match find_with(c, &once.scope, true).await? {
            Some(row) if row.fingerprint == once.fingerprint => {
                Some(OnceOutcome::Replay(row.answer))
            }
            Some(_) => Some(OnceOutcome::Reused),
            None => None,
        }),
        Err(e) => Err(e),
    }
}

/// The statements of [`crate::Catalog::create_bucket`], guarded so that a
/// taken name refuses the batch instead of changing nothing: the insert
/// must have inserted this very row.
pub(super) fn bucket_effect<S: Sql>(c: &SqlCatalog<S>, b: &Bucket) -> Effect {
    let inserted = match c.sql.dialect() {
        crate::ports::Dialect::Sqlite => (GUARD_INSERTED, Vec::new()),
        crate::ports::Dialect::Postgres => (GUARD_INSERTED_PG, vec![text(b.id.as_str())]),
    };
    let mut stmts = vec![create_bucket_stmt(b), inserted];
    stmts.extend(c.customer_quota_guard(&b.id, true));
    Effect(stmts)
}

pub(super) async fn idem_sweep<S: Sql>(c: &SqlCatalog<S>, limit: u32) -> Result<u64> {
    let limit = limit.min(MAX_SWEEP);
    if limit == 0 {
        return Ok(0);
    }
    c.sql
        .exec(
            c.sql.dialect().pick(SWEEP, SWEEP_PG),
            &[SqlValue::Int(i64::from(limit))],
        )
        .await
}

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (FIND_PG, "T"),
        (RESERVE_PG, "TTTITI"),
        (GUARD_OPEN, ""),
        (GUARD_MINE, "TT"),
        (GUARD_INSERTED_PG, "T"),
        (SWEEP_PG, "I"),
    ])
}

#[cfg(test)]
mod tests {
    use super::super::auth::guard_bucket_id;
    use super::*;
    use crate::idem::Rid;
    use crate::ports::Catalog;
    use crate::testkit::TestSql;
    use crate::types::{BucketId, UnixMs};

    fn two_buckets(seed: u8) -> Effect {
        // A generic effect of several statements, none of them the
        // replay guard: two buckets, each with its own guard.
        let mut stmts = Vec::new();
        for i in 0..2u8 {
            let b = Bucket {
                id: BucketId::mint([seed + i; 8]),
                name: format!("generic-{seed}-{i}"),
                owner: "t_1a2b3c4d5e6f7a8b".into(),
                bdk_wrapped: vec![1],
                kek_version: 1,
                disposable: false,
                created_at: UnixMs(1),
            };
            stmts.push(create_bucket_stmt(&b));
            stmts.push(guard_bucket_id(&b));
        }
        Effect(stmts)
    }

    fn once(key: u8) -> Once {
        Once {
            scope: Scope::new("t_1a2b3c4d5e6f7a8b", None, &[key; 32]),
            fingerprint: [9; 32],
            rid: Rid::from_bytes([key; 16]),
            answer: StoredAnswer::new(201, "{}").unwrap(),
        }
    }

    async fn generic_buckets(c: &SqlCatalog<TestSql>) -> i64 {
        match c
            .sql
            .fixture_query(
                "SELECT count(*) FROM buckets WHERE name LIKE 'generic-%'",
                &[],
            )
            .await
            .unwrap()
            .as_slice()
        {
            [row] => match row.as_slice() {
                [SqlValue::Int(n)] => *n,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn every_effect_rolls_back_once_a_replay_is_under_way() {
        let c = SqlCatalog::new(TestSql::with_schema().unwrap());
        c.sql
            .fixture_exec(
                "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
                 VALUES (1, 0, 'fixture', 1) \
                 ON CONFLICT(id) DO UPDATE SET rolled_back_at = excluded.rolled_back_at",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            create_once(&c, &once(1), two_buckets(10)).await.unwrap(),
            OnceOutcome::Closed
        );
        assert_eq!(generic_buckets(&c).await, 0);
        assert_eq!(idem_find(&c, &once(1).scope).await.unwrap(), None);

        // The replay ends: the same effect applies, whole.
        c.sql
            .fixture_exec(
                "UPDATE rollback_stamp SET rolled_back_at = NULL WHERE id = 1",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            create_once(&c, &once(1), two_buckets(10)).await.unwrap(),
            OnceOutcome::Applied
        );
        assert_eq!(generic_buckets(&c).await, 2);
        assert!(c.idem_find(&once(1).scope).await.unwrap().is_some());
    }

    /// Rows enough that a sequential scan is not simply cheaper.
    async fn filled(db: &TestSql) {
        for i in 0..200i64 {
            db.fixture_exec(
                "INSERT INTO mgmt_idempotency(scope_sha256,fingerprint,rid,answer_status,\
                 answer_body,applied_at_ms,expires_at_ms) VALUES (?1,?2,?3,201,'{}',?4,?5)",
                &[
                    text(&format!("{i:064x}")),
                    text(&"0".repeat(64)),
                    text(&"0".repeat(32)),
                    SqlValue::Int(i),
                    SqlValue::Int(i + RETENTION_MS),
                ],
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn the_lookup_and_the_sweep_use_their_indexes() {
        let db = TestSql::with_schema().unwrap();
        filled(&db).await;
        #[cfg(feature = "testkit-pg")]
        if let Some(pg) = db.postgres() {
            let client = pg.client().await.unwrap();
            // A realistic table: a day of creates at the planned global cap
            // is about 48,000 rows. On 200 rows a hash join over the whole
            // table is cheaper, and the planner rightly takes it.
            client
                .batch_execute(
                    "INSERT INTO mgmt_idempotency SELECT lpad(to_hex(g), 64, '0'), \
                     repeat('0', 64), repeat('0', 32), 201, '{}', g, g + 86400000 \
                     FROM generate_series(1000, 20999) AS g; ANALYZE mgmt_idempotency",
                )
                .await
                .unwrap();
            let explain = |sql: &str| {
                let sql = crate::pg::normalize_statement(sql).unwrap();
                format!("EXPLAIN (COSTS OFF) {sql}")
            };
            let plan: Vec<String> = client
                .query(&explain(FIND_PG), &[&"0".repeat(64)])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert!(
                plan.iter().any(|l| l.contains("mgmt_idempotency_pkey")),
                "{plan:?}"
            );
            assert!(!plan.iter().any(|l| l.contains("Seq Scan")), "{plan:?}");
            let plan: Vec<String> = client
                .query(&explain(SWEEP_PG), &[&16i64])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert!(
                plan.iter().any(|l| l.contains("mgmt_idempotency_expires")),
                "{plan:?}"
            );
            // A range the index bounds, not a filter over the whole index.
            assert!(
                plan.iter()
                    .any(|l| l.contains("Index Cond: (expires_at_ms <=")),
                "{plan:?}"
            );
            assert!(!plan.iter().any(|l| l.contains("Seq Scan")), "{plan:?}");
            return;
        }

        let plan = |sql: &str, params: Vec<SqlValue>| {
            let sql = format!("EXPLAIN QUERY PLAN {sql}");
            let db = &db;
            async move {
                db.fixture_query(&sql, &params)
                    .await
                    .unwrap()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| match v {
                        SqlValue::Text(s) => Some(s),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            }
        };
        let find = plan(FIND, vec![text(&"0".repeat(64))]).await;
        assert!(
            find.iter()
                .any(|s| s.starts_with("SEARCH mgmt_idempotency ")
                    && s.contains("sqlite_autoindex_mgmt_idempotency_1")),
            "{find:?}"
        );
        let sweep = plan(SWEEP, vec![SqlValue::Int(16)]).await;
        assert!(
            sweep
                .iter()
                .any(|s| s.contains("USING") && s.contains("mgmt_idempotency_expires")),
            "{sweep:?}"
        );
        assert!(
            !sweep.iter().any(|s| s.starts_with("SCAN mgmt_idempotency")),
            "{sweep:?}"
        );
    }
}
