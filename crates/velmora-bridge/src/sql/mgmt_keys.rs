//! The management plane's keys of a tenant (`/v1/tenants/{t}/keys`).
//! No S3 request uses these statements.
//!
//! A key is its `access_keys` row (the tenant is its `principal`), its
//! grants and, in `mgmt_keys`, its name, revision (`seq`) and creation
//! time. A key with no `mgmt_keys` row (one minted by `/_admin` and moved
//! to a tenant) has no name and revision 1. A revoke deletes the key row
//! and its grants and sets `revoked_at_ms` on the `mgmt_keys` row, written
//! under the revoking tenant, so a read of the revoked key and a repeated
//! revoke answer for that tenant and "not found" for any other. On a live
//! key `mgmt_keys.tenant` decides nothing: its owner is its `principal`.
//!
//! A tenant's internal key (id prefix
//! [`INTERNAL_KEY_PREFIX`](crate::entry::INTERNAL_KEY_PREFIX)) is never
//! listed or counted here.
//!
//! Every statement reads or writes rows of one key by primary key, of one
//! tenant by `access_keys_principal`, or of the buckets a request names
//! by primary key; none scans a table. No statement selects the wrapped
//! secret.

use crate::entry::{APP_PASSWORD_PREFIX, INTERNAL_KEY_PREFIX};
use crate::idem::{Effect, Once, OnceOutcome};
use crate::ports::{Dialect, Guard, Row, Sql, SqlValue};
use crate::types::{AccessKeyRow, BridgeError, KeyStatus, Perm, Result, UnixMs};

use super::auth::{create_key_stmt, delete_key_stmts, present_grant_stmt};
use super::idem::{GUARD_INSERTED, GUARD_OPEN};
use super::objects::{ms, text, Cols};
use super::SqlCatalog;

/// A key as the plane answers it: never its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MgmtKey {
    pub(crate) id: String,
    pub(crate) status: KeyStatus,
    /// Revoked through this plane: no key row and no grants are left.
    pub(crate) revoked: bool,
    pub(crate) created_at: UnixMs,
    pub(crate) name: Option<String>,
    pub(crate) seq: u64,
    /// In bucket id order.
    pub(crate) grants: Vec<MgmtGrant>,
}

/// A grant of a key. `bucket_name` is `None` for a bucket that is gone
/// or is no longer the key's tenant's (a grant that gives no access).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MgmtGrant {
    pub(crate) bucket_id: String,
    pub(crate) bucket_name: Option<String>,
    pub(crate) perm: Perm,
}

/// Which keys a list shows, by the kind their id carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KindFilter {
    All,
    S3,
    AppPassword,
}

/// A grant change of [`SqlCatalog::mgmt_key_update`]: the whole new
/// list, never a delta.
pub(crate) struct KeyChange<'a> {
    pub(crate) tenant: &'a str,
    pub(crate) key: &'a str,
    /// The revision the caller read; the write takes `seq + 1`.
    pub(crate) if_seq: u64,
    /// The name the key has after the change.
    pub(crate) name: Option<&'a str>,
    /// The new grant list, or `None` to keep the grants.
    pub(crate) grants: Option<&'a [(String, Perm)]>,
    /// The key's grants as the handler read them, which it classified the
    /// change against: the batch refuses unless they are still exactly
    /// these (an `/_admin` grant write does not move the revision).
    pub(crate) read_grants: &'a [(String, Perm)],
}

fn key_rows(rows: Vec<Row>) -> Result<Vec<MgmtKey>> {
    let mut keys: Vec<MgmtKey> = Vec::new();
    for row in rows {
        let mut c = Cols::new(row);
        let id = c.text()?;
        let status = c.parsed(KeyStatus::parse)?;
        let created_at = c.ms()?;
        let name = c.opt_text()?;
        let seq = c.opt_num::<u64>()?.unwrap_or(1);
        let bucket_id = c.opt_text()?;
        let bucket_name = c.opt_text()?;
        let perm = c.opt_text()?;
        if keys.last().is_none_or(|k| k.id != id) {
            keys.push(MgmtKey {
                id,
                status,
                revoked: false,
                created_at,
                name,
                seq,
                grants: Vec::new(),
            });
        }
        if let (Some(bucket_id), Some(perm), Some(key)) = (bucket_id, perm, keys.last_mut()) {
            let perm = Perm::parse(&perm)
                .ok_or_else(|| BridgeError::Sql("mgmt key: unknown perm".into()))?;
            key.grants.push(MgmtGrant {
                bucket_id,
                bucket_name,
                perm,
            });
        }
    }
    Ok(keys)
}

fn count(rows: Vec<Row>, what: &'static str) -> Result<u64> {
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => u64::try_from(*n).map_err(|_| BridgeError::Sql(what.into())),
        _ => Err(BridgeError::Sql(what.into())),
    }
}

fn int(n: u64) -> Result<SqlValue> {
    i64::try_from(n)
        .map(SqlValue::Int)
        .map_err(|_| BridgeError::Invalid("integer out of range"))
}

impl<S: Sql> SqlCatalog<S> {
    /// The keys of `tenant` that count against its key cap: every key
    /// row, active or disabled (a revoked key has none), but its
    /// internal key.
    pub(crate) async fn mgmt_key_count(&self, tenant: &str) -> Result<u64> {
        let rows = self
            .sql
            .query(COUNT_KEYS, &[text(tenant), text(INTERNAL_KEY_PREFIX)])
            .await?;
        count(rows, "mgmt key count")
    }

    /// Of the bucket ids `ids` (at most a grant list), those `tenant`
    /// owns, with their names, in id order.
    pub(crate) async fn mgmt_owned_buckets(
        &self,
        tenant: &str,
        ids: &[&str],
    ) -> Result<Vec<(String, String)>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = serde_json::to_string(ids)
            .map_err(|_| BridgeError::Sql("mgmt owned buckets: encode".into()))?;
        let rows = self
            .sql
            .query(
                self.sql.dialect().pick(OWNED_BUCKETS, OWNED_BUCKETS_PG),
                &[text(tenant), text(&ids)],
            )
            .await?;
        rows.into_iter()
            .map(|row| {
                let mut c = Cols::new(row);
                Ok((c.text()?, c.text()?))
            })
            .collect()
    }

    /// The key `akid` of `tenant`, or `None` when it is no live key of the
    /// tenant (missing, revoked, or another tenant's).
    pub(crate) async fn mgmt_key(&self, tenant: &str, akid: &str) -> Result<Option<MgmtKey>> {
        let rows = self.sql.query(KEY, &[text(akid), text(tenant)]).await?;
        Ok(key_rows(rows)?.into_iter().next())
    }

    /// One page of `tenant`'s keys in (`created_at`, id) order, after
    /// `after` (exclusive), at most `limit`; never its internal key.
    pub(crate) async fn mgmt_key_page(
        &self,
        tenant: &str,
        kind: KindFilter,
        after: Option<(u64, &str)>,
        limit: u32,
    ) -> Result<Vec<MgmtKey>> {
        let (after_ms, after_id) = match after {
            Some((ms, id)) => (int(ms)?, text(id)),
            // Below every stamp: every key's `created_at` is at least 0.
            None => (SqlValue::Int(-1), text("")),
        };
        let mode = match kind {
            KindFilter::All => 0,
            KindFilter::S3 => 1,
            KindFilter::AppPassword => 2,
        };
        let rows = self
            .sql
            .query(
                self.sql.dialect().pick(PAGE, PAGE_PG),
                &[
                    text(tenant),
                    after_ms,
                    after_id,
                    SqlValue::Int(mode),
                    text(APP_PASSWORD_PREFIX),
                    SqlValue::Int(i64::from(limit)),
                    text(INTERNAL_KEY_PREFIX),
                ],
            )
            .await?;
        key_rows(rows)
    }

    /// The key `akid` as `tenant` revoked it through this plane: its id,
    /// name, revision and creation time, `revoked`, with no grants.
    pub(crate) async fn mgmt_key_revoked(
        &self,
        tenant: &str,
        akid: &str,
    ) -> Result<Option<MgmtKey>> {
        if crate::entry::is_internal_key(akid) {
            return Ok(None);
        }
        let rows = self.sql.query(REVOKED, &[text(akid), text(tenant)]).await?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let mut c = Cols::new(row);
        Ok(Some(MgmtKey {
            id: akid.to_string(),
            status: KeyStatus::Disabled,
            revoked: true,
            name: c.opt_text()?,
            seq: c.num()?,
            created_at: c.ms()?,
            grants: Vec::new(),
        }))
    }

    /// Creates the key `row` with its name and grants under `once`
    /// (`Catalog::create_once`): one batch with the idempotency row, the
    /// key row, its `mgmt_keys` row, each grant through the owner-checked
    /// grant write (so a bucket that is not the tenant's gets no grant),
    /// a guard that the key has exactly as many grants as asked, and a
    /// guard that the tenant has at most `cap` keys with this one.
    /// `Refused` when a grant or the cap guard failed: nothing is written.
    pub(crate) async fn mgmt_key_create_once(
        &self,
        once: &Once,
        row: &AccessKeyRow,
        name: Option<&str>,
        grants: &[(String, Perm)],
        cap: u32,
    ) -> Result<OnceOutcome> {
        let akid = row.access_key_id.as_str();
        let mut stmts = vec![
            create_key_stmt(row),
            (
                INSERT_META,
                vec![
                    text(akid),
                    text(&row.principal),
                    name.map_or(SqlValue::Null, text),
                    ms(row.created_at),
                ],
            ),
        ];
        for (bucket, perm) in grants {
            stmts.push(present_grant_stmt(akid, bucket, *perm));
        }
        stmts.push((
            GUARD_GRANT_COUNT,
            vec![text(akid), int(grants.len() as u64)?],
        ));
        stmts.push((
            GUARD_KEY_CAP,
            vec![
                text(&row.principal),
                SqlValue::Int(i64::from(cap)),
                text(INTERNAL_KEY_PREFIX),
            ],
        ));
        crate::ports::Catalog::create_once(self, once, Effect(stmts)).await
    }

    /// Changes the name and grants of `change.key`, in one batch: a guard
    /// that the key is the tenant's, the revision written as `if_seq + 1`
    /// only while it is `if_seq`, with a guard that this batch wrote it,
    /// then, with a grant list, the key's grants replaced by the list
    /// through the owner-checked grant write and a guard on their number.
    ///
    /// With `once` (a widening, a capped opening call) the batch runs
    /// under `Catalog::create_once`; without (a rename or a narrowing, a
    /// closing call) on its own. `Refused` when a guard failed: nothing is
    /// written.
    pub(crate) async fn mgmt_key_update(
        &self,
        change: &KeyChange<'_>,
        once: Option<&Once>,
    ) -> Result<OnceOutcome> {
        let akid = change.key;
        let next = change
            .if_seq
            .checked_add(1)
            .ok_or(BridgeError::Invalid("seq out of range"))?;
        let mut stmts = vec![
            (GUARD_KEY_OWNED, vec![text(akid), text(change.tenant)]),
            (
                BUMP_SEQ,
                vec![
                    text(akid),
                    change.name.map_or(SqlValue::Null, text),
                    int(change.if_seq)?,
                    int(next)?,
                    text(change.tenant),
                ],
            ),
            match self.sql.dialect() {
                Dialect::Sqlite => (GUARD_INSERTED, Vec::new()),
                Dialect::Postgres => (GUARD_BUMPED_PG, vec![text(akid), int(next)?]),
            },
        ];
        if let Some(grants) = change.grants {
            let read: Vec<String> = change
                .read_grants
                .iter()
                .map(|(bucket, perm)| format!("{bucket} {}", perm.as_str()))
                .collect();
            let read = serde_json::to_string(&read)
                .map_err(|_| BridgeError::Sql("mgmt key grants: encode".into()))?;
            stmts.push((
                self.sql
                    .dialect()
                    .pick(GUARD_GRANTS_AS_READ, GUARD_GRANTS_AS_READ_PG),
                vec![
                    text(akid),
                    int(change.read_grants.len() as u64)?,
                    text(&read),
                ],
            ));
            stmts.push((DELETE_GRANTS, vec![text(akid)]));
            for (bucket, perm) in grants {
                stmts.push(present_grant_stmt(akid, bucket, *perm));
            }
            stmts.push((
                GUARD_GRANT_COUNT,
                vec![text(akid), int(grants.len() as u64)?],
            ));
        }
        match once {
            Some(once) => crate::ports::Catalog::create_once(self, once, Effect(stmts)).await,
            None => {
                // A closing change refuses while a replay of the recovery
                // records is under way, as `create_once` does for an
                // opening one.
                stmts.insert(0, (GUARD_OPEN, Vec::new()));
                match self.sql.batch(stmts).await {
                    Ok(_) => Ok(OnceOutcome::Applied),
                    Err(BridgeError::GuardFailed) => Ok(OnceOutcome::Refused),
                    Err(BridgeError::CatalogueClosed) => Ok(OnceOutcome::Closed),
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Deletes the key `akid` of `tenant` (its grants, then its row with
    /// the wrapped secret) and marks it revoked under `tenant`, in one
    /// batch guarded on the key being the tenant's. Run only after its
    /// revocation record is stored (`service::admin::record_revocation`).
    pub(crate) async fn mgmt_key_revoke(
        &self,
        tenant: &str,
        akid: &str,
        now: UnixMs,
    ) -> Result<Guard<()>> {
        let mut stmts = vec![
            (GUARD_KEY_OWNED, vec![text(akid), text(tenant)]),
            // Before the key row goes: it copies the creation time.
            (REVOKE_META, vec![text(akid), text(tenant), ms(now)]),
        ];
        stmts.extend(delete_key_stmts(self.sql.dialect(), akid)?);
        match self.sql.batch(stmts).await {
            Ok(_) => Ok(Guard::Applied(())),
            Err(BridgeError::GuardFailed) => Ok(Guard::Lost),
            Err(e) => Err(e),
        }
    }
}

/// Every key row of a tenant but its internal key (`?2`, the prefix): one
/// range of `access_keys_principal`.
const COUNT_KEYS: &str = "SELECT count(*) FROM access_keys WHERE principal = ?1 \
    AND substr(access_key_id, 1, 4) <> ?2";

/// Refuses the batch when the tenant has more than `?2` keys, the new one
/// counted, its internal key (`?3`) not. On PostgreSQL every write batch
/// holds the W1 lock, and the statement reads the committed keys of every
/// batch before it, so two creates cannot both pass on the same count.
const GUARD_KEY_CAP: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
    (SELECT count(*) FROM access_keys WHERE principal = ?1 \
     AND substr(access_key_id, 1, 4) <> ?3) > ?2";

/// Refuses the batch unless the key has exactly `?2` grants: each grant
/// write stores nothing for a bucket that is not the tenant's.
const GUARD_GRANT_COUNT: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
    (SELECT count(*) FROM grants WHERE access_key_id = ?1) <> ?2";

const OWNED_BUCKETS: &str = "SELECT id, name FROM buckets WHERE owner = ?1 \
    AND id IN (SELECT value FROM json_each(?2)) ORDER BY id";

/// [`OWNED_BUCKETS`] on PostgreSQL: the ids as one array, so the primary
/// key is probed for each id.
const OWNED_BUCKETS_PG: &str = "SELECT id, name FROM buckets \
    WHERE id = ANY (ARRAY(SELECT jsonb_array_elements_text(?2::jsonb))) AND owner = ?1 \
    ORDER BY id";

/// The key, its name and revision, and its grants with the names of the
/// buckets of the key's own tenant. Never `secret_wrapped`.
const KEY: &str = "SELECT k.access_key_id, k.status, k.created_at, m.name, m.seq, \
    g.bucket_id, b.name, g.perm \
    FROM access_keys k \
    LEFT JOIN mgmt_keys m ON m.access_key_id = k.access_key_id \
    LEFT JOIN grants g ON g.access_key_id = k.access_key_id \
    LEFT JOIN buckets b ON b.id = g.bucket_id AND b.owner = k.principal \
    WHERE k.access_key_id = ?1 AND k.principal = ?2 \
    ORDER BY g.bucket_id";

/// A page of a tenant's keys: the page is cut in the subquery (one range
/// of `access_keys_principal`, sorted), then each key's rows are joined by
/// primary key. `?4`: 0 every kind, 1 S3 keys only, 2 app passwords only,
/// by the id prefix `?5`. Never a key with the internal prefix `?7`.
const PAGE: &str = "SELECT k.access_key_id, k.status, k.created_at, m.name, m.seq, \
    g.bucket_id, b.name, g.perm \
    FROM (SELECT access_key_id, principal, status, created_at FROM access_keys \
          WHERE principal = ?1 \
            AND (created_at > ?2 OR (created_at = ?2 AND access_key_id > ?3)) \
            AND (?4 = 0 OR (?4 = 2) = (substr(access_key_id, 1, 4) = ?5)) \
            AND substr(access_key_id, 1, 4) <> ?7 \
          ORDER BY created_at, access_key_id LIMIT ?6) k \
    LEFT JOIN mgmt_keys m ON m.access_key_id = k.access_key_id \
    LEFT JOIN grants g ON g.access_key_id = k.access_key_id \
    LEFT JOIN buckets b ON b.id = g.bucket_id AND b.owner = k.principal \
    ORDER BY k.created_at, k.access_key_id, g.bucket_id";

/// [`PAGE`] on PostgreSQL. A plain join lets the planner hash the whole
/// of `grants` and `mgmt_keys` before the page is cut; here each key of
/// the page probes them by primary key: a scalar subquery for its name
/// and revision, a lateral join for its grants.
const PAGE_PG: &str = "SELECT k.access_key_id, k.status, k.created_at, \
    (SELECT m.name FROM mgmt_keys m WHERE m.access_key_id = k.access_key_id), \
    (SELECT m.seq FROM mgmt_keys m WHERE m.access_key_id = k.access_key_id), \
    g.bucket_id, g.bucket_name, g.perm \
    FROM (SELECT access_key_id, principal, status, created_at FROM access_keys \
          WHERE principal = ?1 \
            AND (created_at > ?2 OR (created_at = ?2 AND access_key_id > ?3)) \
            AND (?4 = 0 OR (?4 = 2) = (substr(access_key_id, 1, 4) = ?5)) \
            AND substr(access_key_id, 1, 4) <> ?7 \
          ORDER BY created_at, access_key_id LIMIT ?6) k \
    LEFT JOIN LATERAL (SELECT gr.bucket_id, b.name AS bucket_name, gr.perm FROM grants gr \
          LEFT JOIN buckets b ON b.id = gr.bucket_id AND b.owner = k.principal \
          WHERE gr.access_key_id = k.access_key_id) g ON true \
    ORDER BY k.created_at, k.access_key_id, g.bucket_id";

/// The key as the tenant revoked it.
const REVOKED: &str = "SELECT name, seq, created_at_ms FROM mgmt_keys \
    WHERE access_key_id = ?1 AND tenant = ?2 AND revoked_at_ms IS NOT NULL";

const INSERT_META: &str = "INSERT INTO mgmt_keys(access_key_id, tenant, name, seq, \
    created_at_ms) VALUES (?1, ?2, ?3, 1, ?4)";

/// Refuses the batch unless the key is the tenant's.
const GUARD_KEY_OWNED: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
    (SELECT 1 FROM access_keys WHERE access_key_id = ?1 AND principal = ?2)";

/// Writes revision `?4`, the name `?2` and the tenant `?5` while the
/// revision is `?3`. A key with no row yet is at revision 1 (the handler
/// checks `?3` against that before the batch); its row takes the key
/// row's creation time. Changes no row otherwise.
const BUMP_SEQ: &str = "INSERT INTO mgmt_keys(access_key_id, tenant, name, seq, created_at_ms) \
    SELECT ?1, ?5, ?2, ?4, created_at FROM access_keys WHERE access_key_id = ?1 \
    ON CONFLICT(access_key_id) DO UPDATE SET tenant = excluded.tenant, name = excluded.name, \
    seq = excluded.seq WHERE mgmt_keys.seq = ?3";

/// [`GUARD_INSERTED`] for [`BUMP_SEQ`] on PostgreSQL: the row has the new
/// revision and this transaction wrote it.
const GUARD_BUMPED_PG: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
    (SELECT 1 FROM mgmt_keys WHERE access_key_id = ?1 AND seq = ?2 \
     AND xmin = pg_current_xact_id()::xid)";

/// Refuses the batch unless the key's grants are exactly the `?2` grants
/// `?3` (a JSON list of `"<bucket id> <perm>"`) its update was classified
/// against. Two ranges of the grants primary key.
const GUARD_GRANTS_AS_READ: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
    (SELECT count(*) FROM grants WHERE access_key_id = ?1) <> ?2 \
    OR (SELECT count(*) FROM grants WHERE access_key_id = ?1 \
        AND (bucket_id || ' ' || perm) IN (SELECT value FROM json_each(?3))) <> ?2";

/// [`GUARD_GRANTS_AS_READ`] on PostgreSQL.
const GUARD_GRANTS_AS_READ_PG: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
    (SELECT count(*) FROM grants WHERE access_key_id = ?1) <> ?2 \
    OR (SELECT count(*) FROM grants WHERE access_key_id = ?1 \
        AND (bucket_id || ' ' || perm) = ANY (ARRAY(SELECT jsonb_array_elements_text(?3::jsonb)))) <> ?2";

/// Every grant of one key: one range of the grants primary key.
const DELETE_GRANTS: &str = "DELETE FROM grants WHERE access_key_id = ?1";

/// Marks the key revoked under the tenant `?2`, keeping its name and
/// revision; a key with no row yet takes the key row's creation time.
const REVOKE_META: &str = "INSERT INTO mgmt_keys(access_key_id, tenant, name, seq, \
    created_at_ms, revoked_at_ms) \
    SELECT ?1, ?2, NULL, 1, created_at, ?3 FROM access_keys WHERE access_key_id = ?1 \
    ON CONFLICT(access_key_id) DO UPDATE SET tenant = excluded.tenant, \
    revoked_at_ms = excluded.revoked_at_ms";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (COUNT_KEYS, "TT"),
        (GUARD_KEY_CAP, "TIT"),
        (GUARD_GRANT_COUNT, "TI"),
        (OWNED_BUCKETS_PG, "TT"),
        (KEY, "TT"),
        (PAGE_PG, "TITITIT"),
        (REVOKED, "TT"),
        (INSERT_META, "TTTI"),
        (GUARD_KEY_OWNED, "TT"),
        (BUMP_SEQ, "TTIIT"),
        (GUARD_BUMPED_PG, "TI"),
        (GUARD_GRANTS_AS_READ_PG, "TIT"),
        (DELETE_GRANTS, "T"),
        (REVOKE_META, "TTI"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TestSql;

    async fn plan(db: &TestSql, statement: &str, bind: &[SqlValue]) -> String {
        #[cfg(feature = "testkit-pg")]
        if let Some(pg) = db.postgres() {
            use tokio_postgres::types::{ToSql, Type};
            let types: Vec<Type> = bind
                .iter()
                .map(|value| match value {
                    SqlValue::Text(_) => Type::TEXT,
                    SqlValue::Int(_) => Type::INT8,
                    _ => unreachable!("the plan fixture binds only text and numbers"),
                })
                .collect();
            let params: Vec<&(dyn ToSql + Sync)> = bind
                .iter()
                .map(|value| match value {
                    SqlValue::Text(value) => value as &(dyn ToSql + Sync),
                    SqlValue::Int(value) => value as &(dyn ToSql + Sync),
                    _ => unreachable!(),
                })
                .collect();
            let statement = crate::pg::normalize_statement(statement).unwrap();
            let client = pg.client().await.unwrap();
            let prepared = client
                .prepare_typed(&format!("EXPLAIN (COSTS OFF) {statement}"), &types)
                .await
                .unwrap();
            return client
                .query(&prepared, &params)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>()
                .join("\n");
        }
        db.fixture_query(&format!("EXPLAIN QUERY PLAN {statement}"), bind)
            .await
            .unwrap()
            .into_iter()
            .flatten()
            .filter_map(|cell| match cell {
                SqlValue::Text(t) => Some(t),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every statement of the key routes reads by an index, on a
    /// catalogue of 32 tenants with 64 keys, a bucket and a grant each.
    #[tokio::test]
    async fn every_key_statement_uses_an_index() {
        let db = TestSql::with_schema().unwrap();
        db.fixture_exec(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2048) \
             INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             SELECT 'b_' || i, 'bucket-' || i, 't_' || (i % 32), ?1, 1, 1 FROM n",
            &[SqlValue::Blob(vec![0])],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, \
             status, created_at) SELECT 'AKVL' || id, owner, bdk_wrapped, 1, 'active', created_at \
             FROM buckets",
            &[],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO grants(access_key_id, bucket_id, perm) \
             SELECT 'AKVL' || id, id, 'ro' FROM buckets",
            &[],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "INSERT INTO mgmt_keys(access_key_id, tenant, name, seq, created_at_ms) \
             SELECT access_key_id, principal, 'n', 1, created_at FROM access_keys",
            &[],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1023) \
             INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
             SELECT 't_' || i, 'ref-' || i, 1, 1 FROM n",
            &[],
        )
        .await
        .unwrap();
        db.fixture_script(
            "ANALYZE buckets; ANALYZE access_keys; ANALYZE grants; ANALYZE mgmt_keys; \
             ANALYZE tenants;",
        )
        .unwrap();
        let pg = TestSql::postgres_selected();
        let tenants_pk = if pg {
            "tenants_pkey"
        } else {
            "sqlite_autoindex_tenants_1"
        };
        let (keys_pk, principal, grants_pk, buckets_pk, meta_pk) = if pg {
            (
                "access_keys_pkey",
                "access_keys_principal",
                "grants_pkey",
                "buckets_pkey",
                "mgmt_keys_pkey",
            )
        } else {
            (
                "sqlite_autoindex_access_keys_1",
                "access_keys_principal",
                // `grants` has a composite primary key, which SQLite names
                // as such in a plan.
                "USING PRIMARY KEY (access_key_id=?)",
                "sqlite_autoindex_buckets_1",
                "sqlite_autoindex_mgmt_keys_1",
            )
        };
        let t = || text("t_1");
        let k = || text("AKVLb_1");
        let ids = || text(r#"["b_1","b_33"]"#);
        let cases: Vec<(&str, &str, Vec<SqlValue>, Vec<&str>)> = vec![
            (
                "count",
                COUNT_KEYS,
                vec![t(), text(INTERNAL_KEY_PREFIX)],
                vec![principal],
            ),
            (
                "cap guard",
                GUARD_KEY_CAP,
                vec![t(), SqlValue::Int(20), text(INTERNAL_KEY_PREFIX)],
                vec![principal],
            ),
            (
                "grant count guard",
                GUARD_GRANT_COUNT,
                vec![k(), SqlValue::Int(1)],
                vec![grants_pk],
            ),
            (
                "owned buckets",
                if pg { OWNED_BUCKETS_PG } else { OWNED_BUCKETS },
                vec![t(), ids()],
                vec![buckets_pk],
            ),
            (
                "key",
                KEY,
                vec![k(), t()],
                vec![keys_pk, grants_pk, meta_pk],
            ),
            (
                "page",
                if pg { PAGE_PG } else { PAGE },
                vec![
                    t(),
                    SqlValue::Int(-1),
                    text(""),
                    SqlValue::Int(0),
                    text(APP_PASSWORD_PREFIX),
                    SqlValue::Int(101),
                    text(INTERNAL_KEY_PREFIX),
                ],
                vec![principal, grants_pk, meta_pk],
            ),
            ("revoked", REVOKED, vec![k(), t()], vec![meta_pk]),
            (
                "owned guard",
                GUARD_KEY_OWNED,
                vec![k(), t()],
                vec![keys_pk],
            ),
            ("delete grants", DELETE_GRANTS, vec![k()], vec![grants_pk]),
            (
                "grants as read",
                if pg {
                    GUARD_GRANTS_AS_READ_PG
                } else {
                    GUARD_GRANTS_AS_READ
                },
                vec![k(), SqlValue::Int(1), text(r#"["b_1 ro"]"#)],
                vec![grants_pk],
            ),
            (
                "revoked mark of a delete",
                if pg {
                    super::super::auth::MARK_REVOKED_PG
                } else {
                    super::super::auth::MARK_REVOKED
                },
                vec![text(r#"["AKVLb_1","AKVLb_33"]"#), SqlValue::Int(1)],
                vec![meta_pk, keys_pk],
            ),
            (
                "revoked row of a delete",
                if pg {
                    super::super::auth::INSERT_REVOKED_PG
                } else {
                    super::super::auth::INSERT_REVOKED
                },
                vec![text(r#"["AKVLb_1","AKVLb_33"]"#), SqlValue::Int(1)],
                vec![keys_pk, tenants_pk],
            ),
        ];
        let mut cases = cases;
        if pg {
            cases.push((
                "bumped guard",
                GUARD_BUMPED_PG,
                vec![k(), SqlValue::Int(2)],
                vec![meta_pk],
            ));
        }
        for (label, statement, bind, indexes) in cases {
            let plan = plan(&db, statement, &bind).await;
            println!("--- {label}\n{plan}");
            for index in indexes {
                assert!(plan.contains(index), "{label}: {index} not used\n{plan}");
            }
            for table in ["access_keys", "grants", "buckets", "mgmt_keys", "tenants"] {
                let scan = if pg {
                    format!("Seq Scan on {table}")
                } else {
                    format!("SCAN {table}")
                };
                // SQLite writes `SCAN t USING INDEX i` for an index walk;
                // only a bare scan is a full read.
                let full = plan.lines().any(|l| {
                    l.contains(&scan) && !l.contains("USING INDEX") && !l.contains("USING COVERING")
                });
                assert!(!full, "{label}: full scan of {table}\n{plan}");
            }
        }
    }
}
