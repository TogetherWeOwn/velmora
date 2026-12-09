//! Buckets, access keys and grants (catalogue lane A).
//!
//! Lookups fail closed: a disabled access key is indistinguishable from
//! one that does not exist. It has no row, no grant and no buckets.

use super::objects::{ms, text, Cols};
use super::replay::{guard_no_replay, replay_active};
use super::uploads::guarded;
use super::SqlCatalog;
use crate::ports::{Authority, GrantPut, Guard, Row, Sql, SqlValue};
use crate::types::{
    AccessKeyRow, AccessKeySummary, BridgeError, Bucket, BucketId, KeyStatus, Perm, Result, UnixMs,
    UploadId, UploadState,
};

pub(super) fn bucket_row(row: Row) -> Result<Bucket> {
    let mut c = Cols::new(row);
    Ok(Bucket {
        id: BucketId::new(c.text()?),
        name: c.text()?,
        owner: c.text()?,
        bdk_wrapped: c.blob()?,
        kek_version: c.num()?,
        disposable: c.num::<i64>()? != 0,
        created_at: c.ms()?,
    })
}

/// `Lost` = the name is taken (the row is left untouched).
pub(super) async fn create_bucket<S: Sql>(c: &SqlCatalog<S>, b: &Bucket) -> Result<Guard<()>> {
    let (sql, params) = create_bucket_stmt(b);
    let changed = c.sql.exec(sql, &params).await?;
    Ok(if changed == 1 {
        Guard::Applied(())
    } else {
        Guard::Lost
    })
}

pub(super) async fn create_access_key<S: Sql>(c: &SqlCatalog<S>, k: &AccessKeyRow) -> Result<()> {
    let (sql, params) = create_key_stmt(k);
    c.sql.exec(sql, &params).await.map(|_| ())
}

/// Sets the key's permission on the bucket, replacing an earlier grant.
pub(super) async fn put_grant<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &BucketId,
    perm: Perm,
) -> Result<()> {
    c.sql
        .exec(
            UPSERT_GRANT,
            &[text(akid), text(bucket.as_str()), text(perm.as_str())],
        )
        .await
        .map(|_| ())
}

/// See [`crate::ports::Catalog::put_grant_if_present`]. One statement:
/// the existence checks, the owner check, the no-narrowing check and the
/// write commit together. The `WHERE` of the `SELECT` also keeps SQLite
/// from reading `ON CONFLICT` as a join constraint. When the `WHERE` of
/// `DO UPDATE` fails, SQLite (and D1) count no change.
///
/// After no change, one read tells the cases apart: the key's principal
/// and the bucket's owner (either missing is `Lost`; two different ones
/// are `CrossOwner`), then the grant row, which exists only while the key
/// and the bucket do (their deletes take it along), so a row there means
/// the write was a narrowing.
pub(super) async fn put_grant_if_present<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &BucketId,
    perm: Perm,
) -> Result<GrantPut> {
    let (sql, params) = present_grant_stmt(akid, bucket.as_str(), perm);
    let changed = c.sql.exec(sql, &params).await?;
    if changed == 1 {
        return Ok(GrantPut::Applied);
    }
    let rows = c
        .sql
        .query(GRANT_STATE, &[text(akid), text(bucket.as_str())])
        .await?;
    let unexpected = || BridgeError::Sql("put_grant_if_present: unexpected row".into());
    let mut r = Cols::new(rows.into_iter().next().ok_or_else(unexpected)?);
    let principal = r.opt_text()?;
    let owner = r.opt_text()?;
    let granted = r.num::<i64>()? != 0;
    Ok(match (principal, owner) {
        (Some(principal), Some(owner)) if principal != owner => GrantPut::CrossOwner,
        (Some(_), Some(_)) if granted => GrantPut::Narrowing,
        _ => GrantPut::Lost,
    })
}

pub(super) async fn bucket_by_name<S: Sql>(
    c: &SqlCatalog<S>,
    name: &str,
) -> Result<Option<Bucket>> {
    let rows = c.sql.query(BUCKET_BY_NAME, &[text(name)]).await?;
    rows.into_iter().next().map(bucket_row).transpose()
}

/// `true` while a row of any table names the bucket, other than a grant.
/// `extents` and `uploads` have no index on the bucket: this reads them
/// through, which a rare call can afford.
pub(super) async fn bucket_in_use<S: Sql>(c: &SqlCatalog<S>, bucket: &BucketId) -> Result<bool> {
    let sql = if c.sql.supports_bucket_versioning() {
        BUCKET_IN_USE_VERSIONS
    } else {
        BUCKET_IN_USE
    };
    let rows = c.sql.query(sql, &[text(bucket.as_str())]).await?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => Ok(*n != 0),
        _ => Err(crate::types::BridgeError::Sql(
            "bucket_in_use: unexpected row".into(),
        )),
    }
}

/// See [`crate::ports::Catalog::delete_bucket`]. The guards and deletes
/// are one batch: a write commits before it (and this batch either cleans
/// up CORS or refuses a nonempty bucket) or after it (and finds no bucket).
pub(super) async fn delete_bucket<S: Sql>(c: &SqlCatalog<S>, b: &Bucket) -> Result<Guard<()>> {
    delete_bucket_guarded(c, &b.id, guard_bucket_id(b)).await
}

pub(super) async fn delete_bucket_guarded<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    identity_guard: (&'static str, Vec<SqlValue>),
) -> Result<Guard<()>> {
    let id = || vec![text(bucket.as_str())];
    let versions = c.sql.supports_bucket_versioning();
    let mut stmts = vec![
        identity_guard,
        guard_no_replay(),
        (
            if versions {
                GUARD_EMPTY_BUCKET_VERSIONS
            } else {
                GUARD_EMPTY_BUCKET
            },
            id(),
        ),
        (DELETE_BUCKET_GRANTS, id()),
    ];
    if versions {
        // What the guard lets through: removed delete markers of keys
        // that never held data, and the floors they raised.
        stmts.push((DELETE_BUCKET_FLOORS, id()));
        stmts.push((DELETE_BUCKET_MARKERS, id()));
    }
    if c.cors_enabled {
        stmts.push((super::cors::DELETE_BUCKET_CORS, id()));
    }
    if c.sql.supports_bucket_versioning() {
        stmts.push((super::versioning::DELETE_BUCKET_VERSIONING, id()));
    }
    stmts.push((DELETE_BUCKET, id()));
    guarded(c, stmts).await
}

/// The insert of a new bucket; it changes nothing when the name is taken.
pub(super) fn create_bucket_stmt(b: &Bucket) -> (&'static str, Vec<SqlValue>) {
    (
        CREATE_BUCKET,
        vec![
            text(b.id.as_str()),
            text(&b.name),
            text(&b.owner),
            SqlValue::Blob(b.bdk_wrapped.clone()),
            SqlValue::Int(i64::from(b.kek_version)),
            SqlValue::Int(i64::from(b.disposable)),
            ms(b.created_at),
        ],
    )
}

/// The insert of a new key row ([`create_access_key`]'s statement).
pub(super) fn create_key_stmt(k: &AccessKeyRow) -> (&'static str, Vec<SqlValue>) {
    (
        CREATE_KEY,
        vec![
            text(&k.access_key_id),
            text(&k.principal),
            SqlValue::Blob(k.secret_wrapped.clone()),
            SqlValue::Int(i64::from(k.kek_version)),
            text(k.status.as_str()),
            ms(k.created_at),
        ],
    )
}

/// The owner-checked grant write of [`put_grant_if_present`]: it stores
/// the grant only while the key and the bucket exist and the bucket's
/// owner is the key's principal, in the statement that writes it.
pub(super) fn present_grant_stmt(
    akid: &str,
    bucket: &str,
    perm: Perm,
) -> (&'static str, Vec<SqlValue>) {
    (
        UPSERT_PRESENT_GRANT,
        vec![text(akid), text(bucket), text(perm.as_str())],
    )
}

#[cfg(feature = "tenancy-catalogue")]
/// The two deletes of [`delete_access_keys`] for one key: its grants,
/// then its row (and with it the wrapped secret).
pub(super) fn delete_key_stmts(
    dialect: crate::ports::Dialect,
    akid: &str,
) -> Result<[(&'static str, Vec<SqlValue>); 2]> {
    let ids = serde_json::to_string(&[akid])
        .map_err(|_| BridgeError::Sql("delete_access_keys: encode".into()))?;
    Ok([
        (
            dialect.pick(DELETE_KEY_GRANTS, DELETE_KEY_GRANTS_PG),
            vec![text(&ids)],
        ),
        (dialect.pick(DELETE_KEYS, DELETE_KEYS_PG), vec![text(&ids)]),
    ])
}

pub(super) fn guard_bucket_id(b: &Bucket) -> (&'static str, Vec<SqlValue>) {
    (GUARD_BUCKET_ID, vec![text(b.id.as_str()), text(&b.name)])
}

/// Buckets the key holds a grant on and whose owner is the key's
/// principal, by name. Empty for a disabled key. A grant across owners
/// gives no access (`service::common::owned_by`), so it lists nothing.
pub(super) async fn buckets_for<S: Sql>(c: &SqlCatalog<S>, akid: &str) -> Result<Vec<Bucket>> {
    let rows = c.sql.query(BUCKETS_FOR, &[text(akid)]).await?;
    rows.into_iter().map(bucket_row).collect()
}

/// The key's row, only while it is active.
pub(super) async fn access_key<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
) -> Result<Option<AccessKeyRow>> {
    let rows = c.sql.query(ACTIVE_KEY, &[text(akid)]).await?;
    rows.into_iter().next().map(access_key_row).transpose()
}

pub(super) fn access_key_row(row: Row) -> Result<AccessKeyRow> {
    let mut r = Cols::new(row);
    Ok(AccessKeyRow {
        access_key_id: r.text()?,
        principal: r.text()?,
        secret_wrapped: r.blob()?,
        kek_version: r.num()?,
        status: r.parsed(KeyStatus::parse)?,
        created_at: r.ms()?,
    })
}

#[cfg(feature = "tenancy-catalogue")]
impl<S: Sql> SqlCatalog<S> {
    pub(crate) async fn internal_key(&self, tenant: &str) -> Result<Option<AccessKeyRow>> {
        let rows = self
            .sql
            .query(
                ACTIVE_INTERNAL_KEY,
                &[text(tenant), text(crate::entry::INTERNAL_KEY_PREFIX)],
            )
            .await?;
        rows.into_iter().next().map(access_key_row).transpose()
    }

    /// The PG writer lock serializes this batch with every other mint.
    pub(crate) async fn create_internal_key(&self, row: &AccessKeyRow) -> Result<Guard<()>> {
        guarded(
            self,
            vec![
                (GUARD_ACTIVE_TENANT, vec![text(&row.principal)]),
                (
                    GUARD_NO_ACTIVE_INTERNAL_KEY,
                    vec![
                        text(&row.principal),
                        text(crate::entry::INTERNAL_KEY_PREFIX),
                    ],
                ),
                create_key_stmt(row),
            ],
        )
        .await
    }
}

/// See [`crate::ports::Catalog::authority`]: one statement, so one round
/// trip and one snapshot for what a signed request is authorized by.
pub(super) async fn authority<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &str,
) -> Result<Authority> {
    let rows = c.sql.query(AUTHORITY, &[text(akid), text(bucket)]).await?;
    let mut rows = rows.into_iter();
    let (Some(row), None) = (rows.next(), rows.next()) else {
        return Err(BridgeError::Sql("authority: row count".into()));
    };
    authority_row(row)
}

/// See [`crate::ports::Catalog::write_authority`]: [`authority`] and the
/// replay flag of [`super::replay::restore_pending`] in one statement.
pub(super) async fn write_authority<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &str,
) -> Result<(Authority, bool)> {
    let rows = c
        .sql
        .query(WRITE_AUTHORITY, &[text(akid), text(bucket)])
        .await?;
    let mut rows = rows.into_iter();
    let (Some(mut row), None) = (rows.next(), rows.next()) else {
        return Err(BridgeError::Sql("write authority: row count".into()));
    };
    let replaying = match row.pop() {
        Some(SqlValue::Int(n)) if row.len() == AUTHORITY_WIDTH => n != 0,
        _ => return Err(BridgeError::Sql("write authority: width".into())),
    };
    Ok((authority_row(row)?, replaying))
}

/// See [`crate::ports::Catalog::part_authority`]: [`write_authority`] and
/// the upload's status ([`super::uploads::upload_status`]) in one statement.
pub(super) async fn part_authority<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &str,
    key: &str,
    id: &UploadId,
) -> Result<(Authority, bool, Option<(UploadState, bool)>)> {
    let stmt = if c.sql.supports_multipart_sha256() {
        PART_AUTHORITY
    } else {
        PART_AUTHORITY_D1
    };
    let params = [text(akid), text(bucket), text(id.as_str()), text(key)];
    let rows = c.sql.query(stmt, &params).await?;
    let mut rows = rows.into_iter();
    let (Some(mut row), None) = (rows.next(), rows.next()) else {
        return Err(BridgeError::Sql("part authority: row count".into()));
    };
    let (Some(composite), Some(state), Some(replaying)) = (row.pop(), row.pop(), row.pop()) else {
        return Err(BridgeError::Sql("part authority: width".into()));
    };
    let SqlValue::Int(replaying) = replaying else {
        return Err(BridgeError::Sql("part authority: replay flag".into()));
    };
    if row.len() != AUTHORITY_WIDTH {
        return Err(BridgeError::Sql("part authority: width".into()));
    }
    let status = match state {
        SqlValue::Null => None,
        state => {
            let mut r = Cols::new(vec![state, composite]);
            Some((r.parsed(UploadState::parse)?, r.num::<i64>()? != 0))
        }
    };
    Ok((authority_row(row)?, replaying != 0, status))
}

/// The columns of `authority_cols!`, decoded as the single lookups
/// decode them.
pub(super) fn authority_row(mut row: Row) -> Result<Authority> {
    if row.len() != AUTHORITY_WIDTH {
        return Err(BridgeError::Sql("authority: width".into()));
    }
    let perm = match row.pop() {
        Some(SqlValue::Null) | None => None,
        Some(value) => Some(Cols::new(vec![value]).parsed(Perm::parse)?),
    };
    let bucket = row.split_off(KEY_WIDTH);
    // A joined row is there when its NOT NULL column is: the key's id (the
    // join's own condition) and the bucket's name. Its columns are then
    // decoded as the single lookups decode them.
    let key = joined(row, 0).map(access_key_row).transpose()?;
    let bucket = joined(bucket, 1).map(bucket_row).transpose()?;
    // The statement reads a bucket only with the key and a permission only
    // with both; anything else is a statement that does not do what it
    // says, so nothing of it is used.
    if (bucket.is_some() && key.is_none()) || (perm.is_some() && bucket.is_none()) {
        return Err(BridgeError::Sql("authority: rows".into()));
    }
    Ok(Authority { key, bucket, perm })
}

/// The columns of a LEFT JOINed row, or `None` when the join found none:
/// its NOT NULL column `at` is NULL.
fn joined(cols: Row, at: usize) -> Option<Row> {
    (!matches!(cols.get(at), None | Some(SqlValue::Null))).then_some(cols)
}

/// The key's permission on exactly this bucket. `None` without a grant,
/// and for a disabled key.
pub(super) async fn grant<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &BucketId,
) -> Result<Option<Perm>> {
    let rows = c
        .sql
        .query(ACTIVE_GRANT, &[text(akid), text(bucket.as_str())])
        .await?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    Cols::new(row).parsed(Perm::parse).map(Some)
}

/// See [`crate::ports::Catalog::access_key_exists`].
pub(super) async fn access_key_exists<S: Sql>(c: &SqlCatalog<S>, akid: &str) -> Result<bool> {
    let rows = c.sql.query(KEY_EXISTS, &[text(akid)]).await?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => Ok(*n != 0),
        _ => Err(BridgeError::Sql("access_key_exists: unexpected row".into())),
    }
}

/// See [`crate::ports::Catalog::list_access_keys`]. One query: the page
/// of keys, each joined to its grants. `secret_wrapped` is not selected.
pub(super) async fn list_access_keys<S: Sql>(
    c: &SqlCatalog<S>,
    after: &str,
    limit: u32,
) -> Result<Vec<AccessKeySummary>> {
    let rows = c
        .sql
        .query(LIST_KEYS, &[text(after), SqlValue::Int(i64::from(limit))])
        .await?;
    let mut keys: Vec<AccessKeySummary> = Vec::new();
    for row in rows {
        let mut r = Cols::new(row);
        let akid = r.text()?;
        let status = r.parsed(KeyStatus::parse)?;
        let created_at = r.ms()?;
        let bucket = r.opt_text()?;
        let perm = r.opt_text()?;
        if keys.last().is_none_or(|k| k.access_key_id != akid) {
            keys.push(AccessKeySummary {
                access_key_id: akid,
                status,
                created_at,
                grants: Vec::new(),
            });
        }
        if let (Some(bucket), Some(perm), Some(key)) = (bucket, perm, keys.last_mut()) {
            let perm = Perm::parse(&perm)
                .ok_or_else(|| BridgeError::Sql("list_access_keys: unknown perm".into()))?;
            key.grants.push((bucket, perm));
        }
    }
    Ok(keys)
}

/// See [`crate::ports::Catalog::delete_access_keys`]. The ids travel as
/// one JSON array, so a page of any size is four statements: the revoked
/// mark of the keys the management plane has a row for, then a revoked
/// row for each tenant key it has none for (both read each key's owner
/// from its row), then the grants, then the rows. On a backend without
/// the key table (legacy D1) only the last two.
pub(super) async fn delete_access_keys<S: Sql>(
    c: &SqlCatalog<S>,
    akids: &[String],
    now: UnixMs,
) -> Result<u64> {
    if akids.is_empty() {
        return Ok(0);
    }
    let ids = serde_json::to_string(akids)
        .map_err(|_| BridgeError::Sql("delete_access_keys: encode".into()))?;
    let mut stmts = Vec::with_capacity(4);
    if c.sql.supports_mgmt_keys() {
        stmts.push((
            c.sql.dialect().pick(MARK_REVOKED, MARK_REVOKED_PG),
            vec![text(&ids), ms(now)],
        ));
        stmts.push((
            c.sql.dialect().pick(INSERT_REVOKED, INSERT_REVOKED_PG),
            vec![text(&ids), ms(now)],
        ));
    }
    let marks = stmts.len();
    stmts.extend([
        (
            c.sql
                .dialect()
                .pick(DELETE_KEY_GRANTS, DELETE_KEY_GRANTS_PG),
            vec![text(&ids)],
        ),
        (
            c.sql.dialect().pick(DELETE_KEYS, DELETE_KEYS_PG),
            vec![text(&ids)],
        ),
    ]);
    let changed = c.sql.batch(stmts).await?;
    Ok(changed.get(marks + 1).copied().unwrap_or(0))
}

const CREATE_BUCKET: &str =
    "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, created_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(name) DO NOTHING";

const CREATE_KEY: &str =
    "INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, \
               status, created_at) VALUES (?1,?2,?3,?4,?5,?6)";

const UPSERT_GRANT: &str = "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES (?1,?2,?3) \
             ON CONFLICT(access_key_id, bucket_id) DO UPDATE SET perm = excluded.perm";

const UPSERT_PRESENT_GRANT: &str =
    "INSERT INTO grants(access_key_id, bucket_id, perm) SELECT ?1, ?2, ?3 \
             WHERE EXISTS (SELECT 1 FROM access_keys k, buckets b \
                           WHERE k.access_key_id = ?1 AND b.id = ?2 \
                             AND b.owner = k.principal) \
             ON CONFLICT(access_key_id, bucket_id) DO UPDATE SET perm = excluded.perm \
             WHERE excluded.perm = 'rw' OR grants.perm = excluded.perm";

const GRANT_STATE: &str = "SELECT (SELECT principal FROM access_keys WHERE access_key_id = ?1), \
            (SELECT owner FROM buckets WHERE id = ?2), \
            EXISTS (SELECT 1 FROM grants WHERE access_key_id = ?1 AND bucket_id = ?2)";

const BUCKET_BY_NAME: &str =
    "SELECT id, name, owner, bdk_wrapped, kek_version, disposable, created_at \
             FROM buckets WHERE name = ?1";

pub(super) const BUCKET_IN_USE: &str =
    "SELECT EXISTS (SELECT 1 FROM generations WHERE bucket_id = ?1) \
                 OR EXISTS (SELECT 1 FROM objects WHERE bucket_id = ?1) \
                 OR EXISTS (SELECT 1 FROM key_floors WHERE bucket_id = ?1) \
                 OR EXISTS (SELECT 1 FROM uploads WHERE bucket_id = ?1) \
                 OR EXISTS (SELECT 1 FROM extents WHERE bucket_id = ?1)";

/// A delete marker removed by its version id: a `deleted` row without
/// extents, bytes or ETag (every object has one). Unlike a deleted
/// object, it never held data.
macro_rules! removed_marker {
    ($g:literal) => {
        concat!(
            $g,
            ".state = 'deleted' AND ",
            $g,
            ".delete_marker = 0 AND ",
            $g,
            ".extent_count = 0 AND ",
            $g,
            ".size = 0 AND ",
            $g,
            ".etag = ''"
        )
    };
}

/// What keeps a bucket where the catalogue has versioning: as
/// [`BUCKET_IN_USE`], except that removed delete markers, and the floors
/// they left (nothing written on the key after them), do not.
macro_rules! in_use_versions {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM generations g WHERE g.bucket_id = ?1 AND NOT (",
            removed_marker!("g"),
            ")) \
             OR EXISTS (SELECT 1 FROM objects WHERE bucket_id = ?1) \
             OR EXISTS (SELECT 1 FROM key_floors k WHERE k.bucket_id = ?1 \
                AND NOT (k.unpublished = 0 AND EXISTS (SELECT 1 FROM generations m \
                  WHERE m.id = k.floor_id AND m.bucket_id = ?1 AND m.key = k.key AND ",
            removed_marker!("m"),
            "))) \
             OR EXISTS (SELECT 1 FROM uploads WHERE bucket_id = ?1) \
             OR EXISTS (SELECT 1 FROM extents WHERE bucket_id = ?1)"
        )
    };
}

pub(super) const BUCKET_IN_USE_VERSIONS: &str = concat!("SELECT ", in_use_versions!());

pub(super) const GUARD_EMPTY_BUCKET_VERSIONS: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE ",
    in_use_versions!()
);

/// After [`GUARD_EMPTY_BUCKET_VERSIONS`]: only removed markers are left.
const DELETE_BUCKET_MARKERS: &str = "DELETE FROM generations WHERE bucket_id = ?1";
const DELETE_BUCKET_FLOORS: &str = "DELETE FROM key_floors WHERE bucket_id = ?1";

const GUARD_BUCKET_ID: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
                   (SELECT 1 FROM buckets WHERE id = ?1 AND name = ?2)";

pub(super) const GUARD_EMPTY_BUCKET: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
                   EXISTS (SELECT 1 FROM generations WHERE bucket_id = ?1) \
                   OR EXISTS (SELECT 1 FROM objects WHERE bucket_id = ?1) \
                   OR EXISTS (SELECT 1 FROM key_floors WHERE bucket_id = ?1) \
                   OR EXISTS (SELECT 1 FROM uploads WHERE bucket_id = ?1) \
                   OR EXISTS (SELECT 1 FROM extents WHERE bucket_id = ?1)";

pub(super) const DELETE_BUCKET_GRANTS: &str = "DELETE FROM grants WHERE bucket_id = ?1";

pub(super) const DELETE_BUCKET: &str = "DELETE FROM buckets WHERE id = ?1";

const BUCKETS_FOR: &str =
    "SELECT b.id, b.name, b.owner, b.bdk_wrapped, b.kek_version, b.disposable, \
               b.created_at \
             FROM grants g JOIN buckets b ON b.id = g.bucket_id \
             JOIN access_keys k ON k.access_key_id = g.access_key_id \
             WHERE g.access_key_id = ?1 AND k.status = 'active' AND b.owner = k.principal \
             ORDER BY b.name";

const ACTIVE_KEY: &str =
    "SELECT access_key_id, principal, secret_wrapped, kek_version, status, created_at \
             FROM access_keys WHERE access_key_id = ?1 AND status = 'active'";

#[cfg(feature = "tenancy-catalogue")]
const ACTIVE_INTERNAL_KEY: &str =
    "SELECT access_key_id, principal, secret_wrapped, kek_version, status, created_at \
     FROM access_keys WHERE principal = ?1 AND substr(access_key_id, 1, 4) = ?2 \
       AND status = 'active' ORDER BY access_key_id LIMIT 1";

#[cfg(feature = "tenancy-catalogue")]
const GUARD_ACTIVE_TENANT: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
    (SELECT 1 FROM tenants WHERE id = ?1 AND state = 'active')";

#[cfg(feature = "tenancy-catalogue")]
const GUARD_NO_ACTIVE_INTERNAL_KEY: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
    (SELECT 1 FROM access_keys WHERE principal = ?1 AND substr(access_key_id, 1, 4) = ?2 \
       AND status = 'active')";

/// [`ACTIVE_KEY`], then [`BUCKET_BY_NAME`] only with that key and a
/// nonempty name, then [`ACTIVE_GRANT`] only with both, joined. Each
/// later lookup key is NULL unless the earlier row was found, so no index
/// is searched for a row that the lookups in turn would not have read.
/// The columns of [`AUTHORITY`]: the key, the bucket and the permission.
macro_rules! authority_cols {
    () => {
        "k.access_key_id, k.principal, k.secret_wrapped, k.kek_version, \
               k.status, k.created_at, \
               b.id, b.name, b.owner, b.bdk_wrapped, b.kek_version, b.disposable, b.created_at, \
               (SELECT gr.perm FROM grants gr \
                 WHERE gr.access_key_id = CASE WHEN b.name IS NOT NULL THEN k.access_key_id END \
                   AND gr.bucket_id = b.id)"
    };
}
/// The one row [`AUTHORITY`] reads: `?1` key id, `?2` bucket name.
macro_rules! authority_from {
    () => {
        "(SELECT 1 AS one) q \
             LEFT JOIN access_keys k ON k.access_key_id = ?1 AND k.status = 'active' \
             LEFT JOIN buckets b \
               ON b.name = CASE WHEN k.access_key_id IS NOT NULL AND ?2 <> '' THEN ?2 END"
    };
}
pub(super) use authority_cols;
pub(super) use authority_from;
const AUTHORITY: &str = concat!("SELECT ", authority_cols!(), " FROM ", authority_from!());
/// [`AUTHORITY`] with the replay flag (`replay_active!`) as its last
/// column, for a request that writes.
const WRITE_AUTHORITY: &str = concat!(
    "SELECT ",
    authority_cols!(),
    ", ",
    replay_active!(),
    " FROM ",
    authority_from!()
);

/// [`WRITE_AUTHORITY`] with the state and SHA-256 negotiation of the
/// upload `?3` of the key `?4` in the bucket found, as `UPLOAD_STATE`
/// reads them: NULL without an upload.
macro_rules! part_authority_sql {
    ($negotiated:literal) => {
        concat!(
            "SELECT ",
            authority_cols!(),
            ", ",
            replay_active!(),
            ", (SELECT u.state FROM uploads u \
                 WHERE u.id = ?3 AND u.bucket_id = b.id AND u.key = ?4), \
               (SELECT ",
            $negotiated,
            " FROM uploads u WHERE u.id = ?3 AND u.bucket_id = b.id AND u.key = ?4) FROM ",
            authority_from!()
        )
    };
}
const PART_AUTHORITY: &str = part_authority_sql!("u.sha256_composite");
const PART_AUTHORITY_D1: &str = part_authority_sql!("0");

/// Columns of the key row, then of the key, bucket and permission.
const KEY_WIDTH: usize = 6;
pub(super) const AUTHORITY_WIDTH: usize = KEY_WIDTH + 7 + 1;

const ACTIVE_GRANT: &str = "SELECT g.perm FROM grants g \
             JOIN access_keys k ON k.access_key_id = g.access_key_id \
             WHERE g.access_key_id = ?1 AND g.bucket_id = ?2 AND k.status = 'active'";

const KEY_EXISTS: &str = "SELECT EXISTS (SELECT 1 FROM access_keys WHERE access_key_id = ?1)";

const LIST_KEYS: &str = "SELECT k.access_key_id, k.status, k.created_at, b.name, g.perm \
             FROM (SELECT access_key_id, status, created_at FROM access_keys \
                   WHERE access_key_id > ?1 ORDER BY access_key_id LIMIT ?2) k \
             LEFT JOIN grants g ON g.access_key_id = k.access_key_id \
             LEFT JOIN buckets b ON b.id = g.bucket_id \
             ORDER BY k.access_key_id, b.name";

/// Marks the management plane's row of each key revoked at `?2`, under
/// the key's owner as its row still says, unless it is marked already.
/// Runs before the rows go. A key the plane never saw has no row here.
pub(super) const MARK_REVOKED: &str = "UPDATE mgmt_keys SET revoked_at_ms = ?2, \
    tenant = COALESCE((SELECT k.principal FROM access_keys k \
                       WHERE k.access_key_id = mgmt_keys.access_key_id), tenant) \
    WHERE access_key_id IN (SELECT value FROM json_each(?1)) AND revoked_at_ms IS NULL";

/// [`MARK_REVOKED`] on PostgreSQL: the ids as one array, so the primary
/// key is probed for each id.
pub(super) const MARK_REVOKED_PG: &str = "UPDATE mgmt_keys SET revoked_at_ms = ?2, \
    tenant = COALESCE((SELECT k.principal FROM access_keys k \
                       WHERE k.access_key_id = mgmt_keys.access_key_id), tenant) \
    WHERE access_key_id = ANY (ARRAY(SELECT jsonb_array_elements_text(?1::jsonb))) \
    AND revoked_at_ms IS NULL";

/// A revoked row for each tenant key the management plane has no row for
/// (a key moved in by an assignment, or made outside the plane): so the
/// plane answers it as revoked too. An `admin` key, whose principal is no
/// tenant, gets none. Runs after [`MARK_REVOKED`] and before the rows go.
pub(super) const INSERT_REVOKED: &str = "INSERT INTO mgmt_keys(access_key_id, tenant, name, \
    seq, created_at_ms, revoked_at_ms) \
    SELECT k.access_key_id, k.principal, NULL, 1, k.created_at, ?2 FROM access_keys k \
    WHERE k.access_key_id IN (SELECT value FROM json_each(?1)) \
      AND (SELECT t.id FROM tenants t WHERE t.id = k.principal) IS NOT NULL \
    ON CONFLICT(access_key_id) DO NOTHING";

/// [`INSERT_REVOKED`] on PostgreSQL: the ids as one array, so the primary
/// key is probed for each id. The tenant test is a scalar subquery, so it
/// probes `tenants_pkey` per key; an `EXISTS` there is planned as a hash
/// join over all of `tenants`.
pub(super) const INSERT_REVOKED_PG: &str = "INSERT INTO mgmt_keys(access_key_id, tenant, name, \
    seq, created_at_ms, revoked_at_ms) \
    SELECT k.access_key_id, k.principal, NULL, 1, k.created_at, ?2 FROM access_keys k \
    WHERE k.access_key_id = ANY (ARRAY(SELECT jsonb_array_elements_text(?1::jsonb))) \
      AND (SELECT t.id FROM tenants t WHERE t.id = k.principal) IS NOT NULL \
    ON CONFLICT(access_key_id) DO NOTHING";

const DELETE_KEY_GRANTS_PG: &str = "DELETE FROM grants WHERE access_key_id IN (SELECT value FROM jsonb_array_elements_text(?1::jsonb) AS k(value))";

const DELETE_KEY_GRANTS: &str =
    "DELETE FROM grants WHERE access_key_id IN (SELECT value FROM json_each(?1))";

const DELETE_KEYS_PG: &str = "DELETE FROM access_keys WHERE access_key_id IN (SELECT value FROM jsonb_array_elements_text(?1::jsonb) AS k(value))";

const DELETE_KEYS: &str =
    "DELETE FROM access_keys WHERE access_key_id IN (SELECT value FROM json_each(?1))";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (CREATE_BUCKET, "TTTBIII"),
        (CREATE_KEY, "TTBITI"),
        (UPSERT_GRANT, "TTT"),
        (UPSERT_PRESENT_GRANT, "TTT"),
        (GRANT_STATE, "TT"),
        (BUCKET_BY_NAME, "T"),
        // `BUCKET_IN_USE` and `GUARD_EMPTY_BUCKET` are not here:
        // PostgreSQL always has versioning, and takes the variants below.
        (GUARD_BUCKET_ID, "TT"),
        (GUARD_EMPTY_BUCKET_VERSIONS, "T"),
        (BUCKET_IN_USE_VERSIONS, "T"),
        (DELETE_BUCKET_MARKERS, "T"),
        (DELETE_BUCKET_FLOORS, "T"),
        (DELETE_BUCKET_GRANTS, "T"),
        (DELETE_BUCKET, "T"),
        (BUCKETS_FOR, "T"),
        (ACTIVE_KEY, "T"),
        #[cfg(feature = "tenancy-catalogue")]
        (ACTIVE_INTERNAL_KEY, "TT"),
        #[cfg(feature = "tenancy-catalogue")]
        (GUARD_ACTIVE_TENANT, "T"),
        #[cfg(feature = "tenancy-catalogue")]
        (GUARD_NO_ACTIVE_INTERNAL_KEY, "TT"),
        (ACTIVE_GRANT, "TT"),
        (AUTHORITY, "TT"),
        (WRITE_AUTHORITY, "TT"),
        (PART_AUTHORITY, "TTTT"),
        (KEY_EXISTS, "T"),
        (LIST_KEYS, "TI"),
        (MARK_REVOKED_PG, "TI"),
        (INSERT_REVOKED_PG, "TI"),
        (DELETE_KEY_GRANTS_PG, "T"),
        (DELETE_KEYS_PG, "T"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::TestSql;

    #[cfg(feature = "testkit-pg")]
    #[tokio::test]
    async fn internal_key_queries_are_bounded_by_tenant() {
        use tokio_postgres::types::ToSql;

        let db = TestSql::with_schema_unarmed().unwrap();
        let Some(pg) = db.postgres() else { return };
        let client = pg.client().await.unwrap();
        client
            .batch_execute(
                "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
                   SELECT 'tenant-' || n, 'tenant-' || n, 0, 0 FROM generate_series(1,4096) n; \
                 INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, status, created_at) \
                   SELECT 'AIVL' || n, 'tenant-' || n, ''::bytea, 1, 'active', 0 FROM generate_series(1,4096) n; \
                 ANALYZE tenants; ANALYZE access_keys;",
            )
            .await
            .unwrap();
        let tenant = "tenant-4096";
        let prefix = crate::entry::INTERNAL_KEY_PREFIX;
        let tenant_param: &[&(dyn ToSql + Sync)] = &[&tenant];
        let key_params: &[&(dyn ToSql + Sync)] = &[&tenant, &prefix];
        for (sql, params, index) in [
            (ACTIVE_INTERNAL_KEY, key_params, "access_keys_principal"),
            (
                GUARD_NO_ACTIVE_INTERNAL_KEY,
                key_params,
                "access_keys_principal",
            ),
            (GUARD_ACTIVE_TENANT, tenant_param, "tenants_pkey"),
        ] {
            let sql = crate::pg::normalize_statement(sql).unwrap();
            let plan: Vec<String> = client
                .query(&format!("EXPLAIN (COSTS OFF) {sql}"), params)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.get(0))
                .collect();
            assert!(plan.iter().any(|line| line.contains(index)), "{plan:?}");
        }
    }

    const EMPTY_BUCKET: &str = "empty";
    const OBJECT_CHILDREN: &[&str] = &["extents", "uploads"];
    const CHILDREN: &[&str] = &["extents", "uploads", "grants"];
    const BUCKET_DELETE_STATEMENTS: [(&str, &str, &[&str]); 6] = [
        ("GUARD_EMPTY_BUCKET", GUARD_EMPTY_BUCKET, OBJECT_CHILDREN),
        ("BUCKET_IN_USE", BUCKET_IN_USE, OBJECT_CHILDREN),
        (
            "GUARD_EMPTY_BUCKET_VERSIONS",
            GUARD_EMPTY_BUCKET_VERSIONS,
            OBJECT_CHILDREN,
        ),
        (
            "BUCKET_IN_USE_VERSIONS",
            BUCKET_IN_USE_VERSIONS,
            OBJECT_CHILDREN,
        ),
        ("DELETE_BUCKET_GRANTS", DELETE_BUCKET_GRANTS, &["grants"]),
        ("DELETE_BUCKET", DELETE_BUCKET, CHILDREN),
    ];

    #[tokio::test]
    async fn empty_bucket_delete_uses_bucket_indexes_on_child_tables() {
        let db = TestSql::with_schema_unarmed().unwrap();
        // Spread unrelated rows across populated buckets so that the bucket key
        // is selective even for planners using average rather than literal stats.
        let blob = [SqlValue::Blob(vec![0])];
        for sql in [
            "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             VALUES ('empty', 'empty', 'owner', ?1, 1, 0)",
            "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 100) \
             INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
             SELECT 'other-' || i, 'other-' || i, 'owner', ?1, 1, 0 FROM n",
            "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 50000) \
             INSERT INTO extents(id, bucket_id, state, plain_size, cipher_size, media_header, \
                                 plain_md5, plain_sha256, cipher_sha256, safety_state, created_at) \
             SELECT 'extent-' || i, 'other-' || (1 + i % 100), 'staged', 1, 1, ?1, \
                    ?1, ?1, ?1, 'held', 0 FROM n",
            "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 2048) \
             INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, status, created_at) \
             SELECT 'key-' || i, 'owner', ?1, 1, 'active', 0 FROM n",
        ] {
            db.fixture_exec(sql, &blob).await.unwrap();
        }
        db.fixture_exec(
            "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 20000) \
             INSERT INTO uploads(id, bucket_id, key, content_json, user_meta_json, state, initiated_at) \
             SELECT 'upload-' || i, 'other-' || (1 + i % 100), 'key', '{}', '{}', 'completed', 0 FROM n",
            &[],
        )
        .await
        .unwrap();
        db.fixture_exec(
            "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM n WHERE i < 2048) \
             INSERT INTO grants(access_key_id, bucket_id, perm) \
             SELECT 'key-' || i, 'other-' || (1 + i % 100), 'ro' FROM n",
            &[],
        )
        .await
        .unwrap();

        #[cfg(feature = "testkit-pg")]
        if let Some(pg) = db.postgres() {
            assert_postgres_bucket_delete_plans(pg).await;
            return;
        }

        let mut failures = Vec::new();
        for &child in CHILDREN {
            db.fixture_exec(&format!("ANALYZE {child}"), &[])
                .await
                .unwrap();
        }
        for (name, sql, children) in BUCKET_DELETE_STATEMENTS {
            let plan = db
                .fixture_query(&format!("EXPLAIN QUERY PLAN {sql}"), &[text(EMPTY_BUCKET)])
                .await
                .unwrap();
            for &child in children {
                // SQLite includes the foreign-key lookups in the DELETE plan.
                let indexed = plan.iter().any(|row| {
                    matches!(row.last(), Some(SqlValue::Text(line))
                        if line.starts_with(&format!("SEARCH {child} "))
                            && line.contains(&format!("{child}_by_bucket (bucket_id=?)")))
                });
                let scanned = plan.iter().any(|row| {
                    matches!(row.last(), Some(SqlValue::Text(line))
                        if line == &format!("SCAN {child}")
                            || line.starts_with(&format!("SCAN {child} ")))
                });
                if !indexed || scanned {
                    failures.push(format!("{name}: no bounded {child} lookup in {plan:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[cfg(feature = "testkit-pg")]
    async fn assert_postgres_bucket_delete_plans(pg: &crate::testkit::TestPostgres) {
        let mut client = pg.client().await.unwrap();
        client
            .batch_execute("ANALYZE extents, uploads, grants")
            .await
            .unwrap();
        let mut failures = Vec::new();
        for (name, sql, children) in BUCKET_DELETE_STATEMENTS {
            let sql = crate::pg::normalize_statement(sql).unwrap();
            // PostgreSQL's DELETE plan does not show the queries inside the
            // foreign-key triggers. Run the real DELETE in an isolated
            // transaction and inspect its per-transaction child scan counts.
            let tx = client.transaction().await.unwrap();
            let options = if name == "DELETE_BUCKET" {
                "ANALYZE, COSTS OFF, TIMING OFF"
            } else {
                "COSTS OFF"
            };
            let plan: Vec<String> = tx
                .query(&format!("EXPLAIN ({options}) {sql}"), &[&EMPTY_BUCKET])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            for &child in children {
                let scanned = plan
                    .iter()
                    .any(|line| line.contains(&format!("Seq Scan on {child}")));
                let indexed = plan.windows(2).any(|lines| {
                    lines[0].contains(&format!("{child}_by_bucket"))
                        && lines[1]
                            .trim_start()
                            .starts_with("Index Cond: (bucket_id = ")
                });
                if scanned || (name != "DELETE_BUCKET" && !indexed) {
                    failures.push(format!("{name}: no bounded {child} lookup in {plan:?}"));
                }
            }
            if name == "DELETE_BUCKET" {
                for &child in children {
                    let row = tx
                        .query_one(
                            "SELECT seq_scan, idx_scan FROM pg_stat_xact_user_tables \
                             WHERE schemaname = current_schema() AND relname::text = $1",
                            &[&child],
                        )
                        .await
                        .unwrap();
                    let seq: i64 = row.get(0);
                    let index: i64 = row.get(1);
                    if seq != 0 || index == 0 {
                        failures.push(format!(
                            "{name}: {child} foreign-key check: seq_scan={seq}, idx_scan={index}"
                        ));
                    }
                }
            }
            tx.rollback().await.unwrap();
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
