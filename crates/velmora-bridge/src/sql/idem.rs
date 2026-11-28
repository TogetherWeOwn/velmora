//! Idempotency rows of capped opening calls ([`crate::idem`]).
//!
//! Every statement is a point lookup or write on the primary key, or a
//! bounded range on `mgmt_idempotency_expires`.

use super::auth::{create_bucket_stmt, guard_bucket_id};
use super::objects::{ms, text, Cols};
use super::replay::guard_no_replay;
use super::SqlCatalog;
use crate::idem::{
    unhex32, Effect, IdemRow, Once, OnceOutcome, Scope, StoredAnswer, MAX_SWEEP, RETENTION_MS,
    SWEEP_LIMIT,
};
use crate::ports::{Row, Sql, SqlValue};
use crate::types::{BridgeError, Bucket, Result, UnixMs};

const FIND: &str = "SELECT fingerprint, answer_status, answer_body FROM mgmt_idempotency \
                    WHERE scope_sha256 = ?1 AND expires_at_ms > ?2";

/// Inserts the row of this attempt, or replaces an expired row. A live
/// row of another attempt is left as it is (and, on PostgreSQL, locked
/// until this batch ends).
const RESERVE: &str = "INSERT INTO mgmt_idempotency(scope_sha256, fingerprint, rid, \
                       answer_status, answer_body, applied_at_ms, expires_at_ms) \
                       VALUES (?1,?2,?3,?4,?5,?6,?7) \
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

const SWEEP: &str = "DELETE FROM mgmt_idempotency WHERE scope_sha256 IN \
                     (SELECT scope_sha256 FROM mgmt_idempotency WHERE expires_at_ms <= ?1 \
                      ORDER BY expires_at_ms LIMIT ?2)";

/// [`SWEEP`] that skips rows another transaction holds, so two sweeps
/// never wait on each other or on an apply.
const SWEEP_PG: &str = "DELETE FROM mgmt_idempotency WHERE scope_sha256 IN \
                        (SELECT scope_sha256 FROM mgmt_idempotency WHERE expires_at_ms <= ?1 \
                         ORDER BY expires_at_ms LIMIT ?2 FOR UPDATE SKIP LOCKED)";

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
    now: UnixMs,
    after_refusal: bool,
) -> Result<Option<IdemRow>> {
    let params = [text(&scope.hex()), ms(now)];
    let rows = if after_refusal {
        c.sql.query_after_refusal(FIND, &params).await?
    } else {
        c.sql.query(FIND, &params).await?
    };
    rows.into_iter().next().map(stored_row).transpose()
}

pub(super) async fn idem_find<S: Sql>(
    c: &SqlCatalog<S>,
    scope: &Scope,
    now: UnixMs,
) -> Result<Option<IdemRow>> {
    find_with(c, scope, now, false).await
}

pub(super) async fn create_once<S: Sql>(
    c: &SqlCatalog<S>,
    once: &Once,
    effect: Effect,
) -> Result<OnceOutcome> {
    let expires = once
        .now
        .0
        .checked_add(RETENTION_MS)
        .ok_or(BridgeError::Invalid("time out of range"))?;
    let scope = once.scope.hex();
    let rid = once.rid.hex();
    let mut stmts = Vec::with_capacity(2 + effect.0.len());
    stmts.push((
        RESERVE,
        vec![
            text(&scope),
            text(&crate::idem::hex(&once.fingerprint)),
            text(&rid),
            SqlValue::Int(i64::from(once.answer.status())),
            text(once.answer.body()),
            ms(once.now),
            ms(UnixMs(expires)),
        ],
    ));
    stmts.push((GUARD_MINE, vec![text(&scope), text(&rid)]));
    stmts.extend(effect.0);
    match c.sql.batch(stmts).await {
        Ok(_) => {
            // Best effort: the next apply sweeps again, and a lookup never
            // serves an expired row.
            let _ = idem_sweep(c, once.now, SWEEP_LIMIT).await;
            Ok(OnceOutcome::Applied)
        }
        Err(BridgeError::GuardFailed) => {
            Ok(match find_with(c, &once.scope, once.now, true).await? {
                Some(row) if row.fingerprint == once.fingerprint => OnceOutcome::Replay(row.answer),
                Some(_) => OnceOutcome::Reused,
                None => OnceOutcome::Refused,
            })
        }
        Err(e) => Err(e),
    }
}

/// The statements of [`crate::Catalog::create_bucket`], guarded so that a
/// taken name refuses the batch instead of changing nothing.
pub(super) fn bucket_effect(b: &Bucket) -> Effect {
    Effect(vec![
        create_bucket_stmt(b),
        guard_bucket_id(b),
        guard_no_replay(),
    ])
}

pub(super) async fn idem_sweep<S: Sql>(c: &SqlCatalog<S>, now: UnixMs, limit: u32) -> Result<u64> {
    let limit = limit.min(MAX_SWEEP);
    if limit == 0 {
        return Ok(0);
    }
    c.sql
        .exec(
            c.sql.dialect().pick(SWEEP, SWEEP_PG),
            &[ms(now), SqlValue::Int(i64::from(limit))],
        )
        .await
}

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (FIND, "TI"),
        (RESERVE, "TTTITII"),
        (GUARD_MINE, "TT"),
        (SWEEP_PG, "II"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TestSql;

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
            client
                .batch_execute("ANALYZE mgmt_idempotency")
                .await
                .unwrap();
            let explain = |sql: &str| {
                let sql = crate::pg::normalize_statement(sql).unwrap();
                format!("EXPLAIN (COSTS OFF) {sql}")
            };
            let plan: Vec<String> = client
                .query(&explain(FIND), &[&"0".repeat(64), &0i64])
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
                .query(&explain(SWEEP_PG), &[&50i64, &16i64])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert!(
                plan.iter().any(|l| l.contains("mgmt_idempotency_expires")),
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
        let find = plan(FIND, vec![text(&"0".repeat(64)), SqlValue::Int(0)]).await;
        assert!(
            find.iter()
                .any(|s| s.starts_with("SEARCH mgmt_idempotency ")
                    && s.contains("sqlite_autoindex_mgmt_idempotency_1")),
            "{find:?}"
        );
        let sweep = plan(SWEEP, vec![SqlValue::Int(50), SqlValue::Int(16)]).await;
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
