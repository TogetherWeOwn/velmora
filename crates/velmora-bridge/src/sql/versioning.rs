//! Opt-in S3 bucket versioning (PostgreSQL stage 0015, with its SQLite
//! twin). Never used on the frozen D1 schema: every caller checks
//! [`Sql::supports_bucket_versioning`] first.
//!
//! A version is a generation. In a bucket with versioning `Enabled`, a
//! write leaves the generation it replaces `live`: it stays readable by
//! its id, and everything that keeps a live generation's extents in
//! service (GC, posting, verification, scrub, the triggers) keeps its
//! extents too. The `objects` pointer names the current version. A delete
//! marker is a `deleted` generation row with `delete_marker = 1`, without
//! extents. `versioned` is 1 for a version of its own id; otherwise the
//! generation is a "null" version: 2 when it was published while the
//! bucket had versioning configured (`Suspended`), 0 when not. More than
//! one live null version on a key (left by a Worker from before this
//! code) is tolerated: `null` names the newest, and a write or delete of
//! the null version retires all of them.
//!
//! Every statement decides from the bucket's `bucket_versioning` row
//! inside the batch that writes, never from a read before it. Write
//! batches are serialized (W1 on PostgreSQL), so a batch sees one status
//! from its first statement to its last, and a concurrent toggle applies
//! wholly before or wholly after it.
//!
//! Retiring a single version uses state `superseded`, never `deleted`:
//! the `deleted` transition raises the key's floor (`key_floors_on_delete`).
//!
//! Every read of a key's entries is bounded by an index (stage 0016):
//! `generations_versions` holds the listed entries (live generations and
//! delete markers) by `(bucket_id, key, id DESC)`, and
//! `generations_null_versions` the listed null entries alone, so a `null`
//! lookup never walks the numbered versions above it. A statement that
//! reads the null entries repeats that index's predicate,
//! `(state = 'live' OR delete_marker = 1) AND versioned <> 1`, word for
//! word, so that both PostgreSQL and SQLite match the partial index.

use super::objects::{
    bad, before_nul, generation_cols, generation_row, guard_newest, ms, skip_prefix_bound,
    successor, text, uint, Cols, Stmt, GENERATION_WIDTH, SHRED_GRACE_MS,
};
use super::recovery::{DELETE_POINTER, RAISE_TOMBSTONE, RAISE_TOMBSTONE_PG};
use super::replay::guard_no_replay;
use super::uploads::guarded;
use super::SqlCatalog;
use crate::ports::{Guard, Sql, SqlValue};
use crate::types::{
    BridgeError, Bucket, BucketId, GenerationId, ListedVersion, ObjectHead, ObjectVersion, Result,
    UnixMs, VersionDeleted, VersionQuery, VersionRef, VersionStamp, VersioningStatus,
};

const BUCKET_VERSIONING: &str = "SELECT status FROM bucket_versioning WHERE bucket_id = ?1";

const PUT_BUCKET_VERSIONING: &str =
    "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) VALUES (?1, ?2, ?3) \
     ON CONFLICT(bucket_id) DO UPDATE SET status = excluded.status, \
       updated_at_ms = excluded.updated_at_ms";

/// Bucket deletion removes the row in its guarded batch.
pub(super) const DELETE_BUCKET_VERSIONING: &str =
    "DELETE FROM bucket_versioning WHERE bucket_id = ?1";

/// The generations a new generation `$id` of `(?1, ?2)` replaces: the
/// current one while the bucket has no versioning configured, or the
/// key's null version, current or not, while versioning is `Suspended`.
/// With versioning `Enabled` nothing is replaced.
macro_rules! replaced {
    ($id:literal) => {
        concat!(
            "SELECT o.generation_id AS id FROM objects o \
              WHERE o.bucket_id = ?1 AND o.key = ?2 \
                AND NOT EXISTS (SELECT 1 FROM bucket_versioning bv WHERE bv.bucket_id = ?1) \
             UNION SELECT n.id FROM generations n \
              WHERE n.bucket_id = ?1 AND n.key = ?2 \
                AND (n.state = 'live' OR n.delete_marker = 1) AND n.versioned <> 1 \
                AND n.state = 'live' AND n.delete_marker = 0 AND n.id <> ",
            $id,
            " AND EXISTS (SELECT 1 FROM bucket_versioning bv \
                           WHERE bv.bucket_id = ?1 AND bv.status = 'Suspended')"
        )
    };
}

/// The live version of `(?1, ?2)` that `versionId` names: `id $v`, the
/// generation of that id written while versioning was enabled (by primary
/// key), or `null`, the key's live null versions (all of them: two can be
/// left by a Worker from before versioning).
macro_rules! named {
    (id $v:literal) => {
        concat!(
            "SELECT n.id FROM generations n \
              WHERE n.id = ",
            $v,
            " AND n.bucket_id = ?1 AND n.key = ?2 AND n.state = 'live' \
                AND n.delete_marker = 0 AND n.versioned = 1"
        )
    };
    (null) => {
        "SELECT n.id FROM generations n \
          WHERE n.bucket_id = ?1 AND n.key = ?2 \
            AND (n.state = 'live' OR n.delete_marker = 1) AND n.versioned <> 1 \
            AND n.state = 'live' AND n.delete_marker = 0"
    };
}

/// The extents that leave service with the generations of `$set` (a
/// query of `id`s): those no other live generation and no open upload
/// references. A set holds at most one generation, but for the older
/// null versions a Worker from before versioning can leave ([`older_nulls!`]):
/// those are retired first, each on its own, so that an extent two null
/// versions share leaves service with the second (the schema refuses
/// collection of an extent that another live generation still holds,
/// `gc_keep_shared_extents`).
macro_rules! retiring_from {
    ($($set:tt)+) => {
        concat!(
            "SELECT DISTINCT ge.extent_id FROM (",
            $($set)+,
            ") r JOIN generation_extents ge ON ge.generation_id = r.id WHERE NOT ",
            live_ref!("ge.extent_id", except "r.id"),
            " AND NOT ",
            part_ref!("ge.extent_id")
        )
    };
}

/// The live null versions of `(?1, ?2)` below its newest one, leaving out
/// `$id` (the new generation, not stamped yet). More than one live null
/// version is left only by a Worker from before versioning; a write or
/// delete of the null version retires these before the newest.
macro_rules! older_nulls {
    ($id:literal) => {
        concat!(
            "SELECT n.id FROM generations n \
              WHERE n.bucket_id = ?1 AND n.key = ?2 \
                AND (n.state = 'live' OR n.delete_marker = 1) AND n.versioned <> 1 \
                AND n.state = 'live' AND n.delete_marker = 0 AND n.id <> ",
            $id,
            " AND n.id < (SELECT max(m.id) FROM generations m \
                 WHERE m.bucket_id = ?1 AND m.key = ?2 \
                   AND (m.state = 'live' OR m.delete_marker = 1) AND m.versioned <> 1 \
                   AND m.state = 'live' AND m.delete_marker = 0 AND m.id <> ",
            $id,
            ")"
        )
    };
}

/// [`older_nulls!`] while versioning is `Suspended`.
macro_rules! older_replaced {
    ($id:literal) => {
        concat!(
            older_nulls!($id),
            " AND EXISTS (SELECT 1 FROM bucket_versioning bv \
                           WHERE bv.bucket_id = ?1 AND bv.status = 'Suspended')"
        )
    };
}

macro_rules! retire_gc {
    ($($set:tt)+) => {
        concat!(
            "INSERT INTO gc(extent_id, action, due_at) \
             SELECT x.extent_id, a.action, a.due_at FROM (",
            retiring_from!($($set)+),
            ") x CROSS JOIN (SELECT 'delete_cache' AS action, ?3 AS due_at \
                 UNION ALL SELECT 'delete_safety', ?3 \
                 UNION ALL SELECT 'shred_key', ?4) a"
        )
    };
}

macro_rules! retire_outbox {
    ($($set:tt)+) => {
        concat!(
            "UPDATE outbox SET stage = 'cancelled', sent_at = NULL, updated_at = ?3 \
              WHERE stage NOT IN ('done', 'cancelled') AND extent_id IN (",
            retiring_from!($($set)+),
            ")"
        )
    };
}

// `?1` bucket, `?2` key, `?3` now, `?4` shred due, `?5` new id.
const RETIRE_OLDER_GC: &str = retire_gc!(older_replaced!("?5"));
// `?1` bucket, `?2` key, `?3` now, `?4` new id.
const RETIRE_OLDER_OUTBOX: &str = retire_outbox!(older_replaced!("?4"));
const RETIRE_OLDER_GENERATION: &str = concat!(
    "UPDATE generations SET state = 'superseded', retired_at = ?3 WHERE id IN (",
    older_replaced!("?4"),
    ")"
);

// `?1` bucket, `?2` key, `?3` now, `?4` shred due, `?5` new id.
const RETIRE_REPLACED_GC: &str = retire_gc!(replaced!("?5"));
// `?1` bucket, `?2` key, `?3` now, `?4` new id.
const RETIRE_REPLACED_OUTBOX: &str = retire_outbox!(replaced!("?4"));
/// Also clears a null delete marker of the key while `Suspended`: the
/// new null version takes its place.
const RETIRE_REPLACED_GENERATION: &str = concat!(
    "UPDATE generations SET \
       state = CASE WHEN state = 'live' THEN 'superseded' ELSE state END, \
       retired_at = CASE WHEN state = 'live' THEN ?3 ELSE retired_at END, \
       delete_marker = 0 \
     WHERE id IN (",
    replaced!("?4"),
    " UNION SELECT m.id FROM generations m \
       WHERE m.bucket_id = ?1 AND m.key = ?2 \
         AND (m.state = 'live' OR m.delete_marker = 1) AND m.versioned <> 1 \
         AND m.delete_marker = 1 \
         AND m.id <> ?4 AND EXISTS (SELECT 1 FROM bucket_versioning bv \
                                     WHERE bv.bucket_id = ?1 AND bv.status = 'Suspended'))"
);

// `?1` bucket, `?2` key, `?3` now, `?4` shred due, `?5` version id.
const RETIRE_NAMED_GC: &str = retire_gc!(named!(id "?5"));
// `?1` bucket, `?2` key, `?3` now, `?4` version id.
const RETIRE_NAMED_OUTBOX: &str = retire_outbox!(named!(id "?4"));
const RETIRE_NAMED_GENERATION: &str = concat!(
    "UPDATE generations SET state = 'superseded', retired_at = ?3 WHERE id IN (",
    named!(id "?4"),
    ")"
);
/// `?1` bucket, `?2` key, `?3` version id.
const DROP_NAMED_MARKER: &str = "UPDATE generations SET delete_marker = 0 \
     WHERE id = ?3 AND bucket_id = ?1 AND key = ?2 AND delete_marker = 1 AND versioned = 1";

// The same for `versionId=null`, older null versions first. `?1` bucket,
// `?2` key, `?3` now, `?4` shred due.
const RETIRE_OLDER_NULL_GC: &str = retire_gc!(older_nulls!("''"));
// `?1` bucket, `?2` key, `?3` now.
const RETIRE_OLDER_NULL_OUTBOX: &str = retire_outbox!(older_nulls!("''"));
const RETIRE_OLDER_NULL_GENERATION: &str = concat!(
    "UPDATE generations SET state = 'superseded', retired_at = ?3 WHERE id IN (",
    older_nulls!("''"),
    ")"
);
// `?1` bucket, `?2` key, `?3` now, `?4` shred due.
const RETIRE_NULL_GC: &str = retire_gc!(named!(null));
// `?1` bucket, `?2` key, `?3` now.
const RETIRE_NULL_OUTBOX: &str = retire_outbox!(named!(null));
const RETIRE_NULL_GENERATION: &str = concat!(
    "UPDATE generations SET state = 'superseded', retired_at = ?3 WHERE id IN (",
    named!(null),
    ")"
);
/// `?1` bucket, `?2` key.
const DROP_NULL_MARKER: &str = "UPDATE generations SET delete_marker = 0 \
     WHERE bucket_id = ?1 AND key = ?2 \
       AND (state = 'live' OR delete_marker = 1) AND versioned <> 1 AND delete_marker = 1";

/// Points `(?1, ?2)` at its newest listed entry when that is a live
/// version the pointer does not name already.
const REPOINT: &str = "INSERT INTO objects(bucket_id, key, generation_id) \
     SELECT ?1, ?2, t.id FROM (SELECT n.id, n.state FROM generations n \
        WHERE n.bucket_id = ?1 AND n.key = ?2 AND (n.state = 'live' OR n.delete_marker = 1) \
        ORDER BY n.id DESC LIMIT 1) t \
     WHERE t.state = 'live' AND NOT EXISTS (SELECT 1 FROM objects o \
        WHERE o.bucket_id = ?1 AND o.key = ?2 AND o.generation_id = t.id) \
     ON CONFLICT(bucket_id, key) DO UPDATE SET generation_id = excluded.generation_id";

/// Removes the pointer of `(?1, ?2)` unless it names the newest listed
/// entry and that is live: the key's newest entry is a delete marker, or
/// it has none.
const UNPOINT: &str = "DELETE FROM objects WHERE bucket_id = ?1 AND key = ?2 \
     AND NOT EXISTS (SELECT 1 FROM generations n WHERE n.id = objects.generation_id \
        AND n.state = 'live' AND NOT EXISTS (SELECT 1 FROM generations m \
          WHERE m.bucket_id = ?1 AND m.key = ?2 AND (m.state = 'live' OR m.delete_marker = 1) \
            AND m.id > n.id))";

/// `?1` bucket, `?2` new generation: changes 1 row when versioning is
/// `Enabled`, and then the generation is a version of its own id.
const MARK_VERSIONED: &str = "UPDATE generations SET versioned = 1 \
     WHERE id = ?2 AND bucket_id = ?1 AND EXISTS (SELECT 1 FROM bucket_versioning bv \
       WHERE bv.bucket_id = ?1 AND bv.status = 'Enabled')";

/// `?1` bucket, `?2` new generation: changes 1 row when versioning is
/// `Suspended`, and then the generation is the null version, published
/// with versioning configured.
const MARK_NULL: &str = "UPDATE generations SET versioned = 2 \
     WHERE id = ?2 AND bucket_id = ?1 AND EXISTS (SELECT 1 FROM bucket_versioning bv \
       WHERE bv.bucket_id = ?1 AND bv.status = 'Suspended')";

const GUARD_CONFIGURED: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
     (SELECT 1 FROM bucket_versioning WHERE bucket_id = ?1)";

/// `?1` id, `?2` bucket, `?3` key, `?4` now.
const INSERT_MARKER: &str =
    "INSERT INTO generations(id, bucket_id, key, state, size, etag, checksum_json, \
       content_json, user_meta_json, extent_count, created_at, retired_at, versioned, \
       delete_marker) \
     VALUES (?1, ?2, ?3, 'deleted', 0, '', NULL, '{}', '{}', 0, ?4, ?4, 0, 1)";

/// A copy whose source is a version named by id: it must be live.
const GUARD_COPY_VERSION: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS ( \
       SELECT 1 FROM generations s WHERE s.id = ?3 AND s.bucket_id = ?1 AND s.key = ?2 \
         AND s.state = 'live' AND s.size = ?4 AND s.etag = ?5 AND s.extent_count = ?6)";

const OBJECT_HEAD: &str = concat!(
    "SELECT ",
    generation_cols!(),
    ", g.versioned, v.status, \
       CASE WHEN o.key IS NULL AND v.status IS NOT NULL THEN \
         (SELECT CAST(n.delete_marker AS TEXT) || CAST(n.versioned AS TEXT) || n.id \
            FROM generations n WHERE n.bucket_id = ?1 AND n.key = ?2 \
            AND (n.state = 'live' OR n.delete_marker = 1) ORDER BY n.id DESC LIMIT 1) END \
     FROM (SELECT 1 AS one) q \
     LEFT JOIN bucket_versioning v ON v.bucket_id = ?1 \
     LEFT JOIN objects o ON o.bucket_id = ?1 AND o.key = ?2 \
     LEFT JOIN generations g ON g.id = o.generation_id AND g.bucket_id = o.bucket_id"
);

/// `?1` bucket, `?2` key, `?3` a version id: that version or marker.
const OBJECT_VERSION: &str = concat!(
    "SELECT ",
    generation_cols!(),
    ", g.versioned, g.delete_marker FROM generations g \
     WHERE g.id = ?3 AND g.bucket_id = ?1 AND g.key = ?2 \
       AND (g.state = 'live' OR g.delete_marker = 1) AND g.versioned = 1"
);

/// `?1` bucket, `?2` key: the newest null version or null marker.
const OBJECT_NULL_VERSION: &str = concat!(
    "SELECT ",
    generation_cols!(),
    ", g.versioned, g.delete_marker FROM generations g \
     WHERE g.bucket_id = ?1 AND g.key = ?2 \
       AND (g.state = 'live' OR g.delete_marker = 1) AND g.versioned <> 1 \
     ORDER BY g.id DESC LIMIT 1"
);

/// The newest version or delete marker of `(?1, ?2)`.
const NEWEST_LISTED: &str = "SELECT max(id) FROM generations \
     WHERE bucket_id = ?1 AND key = ?2 AND (state = 'live' OR delete_marker = 1)";

/// Refuses a replayed marker `?3` once `(?1, ?2)` lists a newer entry,
/// or once a generation has its id (a concurrent retry of the same
/// replay page put it first).
const GUARD_NEWER_LISTED: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
     (SELECT 1 FROM generations WHERE bucket_id = ?1 AND key = ?2 \
        AND (state = 'live' OR delete_marker = 1) AND id > ?3) \
     OR EXISTS (SELECT 1 FROM generations WHERE id = ?3)";

const GENERATION_STAMP: &str =
    "SELECT g.versioned FROM generations g WHERE g.id = ?2 AND g.bucket_id = ?1";

macro_rules! listed {
    ($where:literal) => {
        concat!(
            "SELECT key, id, versioned, delete_marker, size, etag, created_at FROM generations \
              WHERE bucket_id = ?1 AND (state = 'live' OR delete_marker = 1) AND ",
            $where
        )
    };
}

/// The older entries of one key: `?2` key, `?3` below this id, `?4` limit.
const VERSIONS_OF_KEY: &str = listed!("key = ?2 AND id < ?3 ORDER BY id DESC LIMIT ?4");
/// `?2` from (inclusive), `?3` after (exclusive), `?4` limit.
const VERSIONS_FROM: &str = listed!("key >= ?2 AND key > ?3 ORDER BY key, id DESC LIMIT ?4");
/// As [`VERSIONS_FROM`], below `?5` (exclusive).
const VERSIONS_FROM_BELOW: &str =
    listed!("key >= ?2 AND key > ?3 AND key < ?5 ORDER BY key, id DESC LIMIT ?4");

pub(super) fn status_text(status: Option<String>) -> Result<Option<VersioningStatus>> {
    status
        .map(|s| VersioningStatus::parse(&s).ok_or_else(|| bad("versioning status")))
        .transpose()
}

pub(super) async fn status<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
) -> Result<Option<VersioningStatus>> {
    if !c.sql.supports_bucket_versioning() {
        return Ok(None);
    }
    let rows = c
        .sql
        .query(BUCKET_VERSIONING, &[text(bucket.as_str())])
        .await?;
    match rows.into_iter().next() {
        Some(row) => status_text(Cols::new(row).opt_text()?),
        None => Ok(None),
    }
}

pub(super) async fn set_status<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &Bucket,
    status: VersioningStatus,
    now: UnixMs,
) -> Result<Guard<()>> {
    unsupported_unless(c)?;
    guarded(
        c,
        vec![
            super::auth::guard_bucket_id(bucket),
            guard_no_replay(),
            (
                PUT_BUCKET_VERSIONING,
                vec![text(bucket.id.as_str()), text(status.as_str()), ms(now)],
            ),
        ],
    )
    .await
}

fn unsupported_unless<S: Sql>(c: &SqlCatalog<S>) -> Result<()> {
    if c.sql.supports_bucket_versioning() {
        Ok(())
    } else {
        Err(BridgeError::Invalid(
            "bucket versioning requires the PostgreSQL catalogue",
        ))
    }
}

/// The statements a publication of `id` on `(bucket, key)` runs where it
/// otherwise retires the live generation (see [`replaced!`]). Before the
/// pointer is moved and after `id` has its references.
pub(super) fn replaced_in(
    bucket: &BucketId,
    key: &str,
    id: &GenerationId,
    now: UnixMs,
) -> Vec<Stmt> {
    let at = || vec![text(bucket.as_str()), text(key), ms(now)];
    let with = |mut v: Vec<SqlValue>, more: Vec<SqlValue>| {
        v.extend(more);
        v
    };
    let shred = || ms(now.plus_ms(SHRED_GRACE_MS));
    let new = || text(id.as_str());
    vec![
        (RETIRE_OLDER_GC, with(at(), vec![shred(), new()])),
        (RETIRE_OLDER_OUTBOX, with(at(), vec![new()])),
        (RETIRE_OLDER_GENERATION, with(at(), vec![new()])),
        (RETIRE_REPLACED_GC, with(at(), vec![shred(), new()])),
        (RETIRE_REPLACED_OUTBOX, with(at(), vec![new()])),
        (RETIRE_REPLACED_GENERATION, with(at(), vec![new()])),
    ]
}

/// The last two statements of a publication of `id`: they mark it as a
/// version of its own while versioning is `Enabled`, and tell the caller
/// ([`stamp`]) what it published.
pub(super) fn stamp_stmts(bucket: &BucketId, id: &GenerationId) -> [Stmt; 2] {
    [
        (
            MARK_VERSIONED,
            vec![text(bucket.as_str()), text(id.as_str())],
        ),
        (MARK_NULL, vec![text(bucket.as_str()), text(id.as_str())]),
    ]
}

/// What a batch that ends with [`stamp_stmts`] of `id` published.
pub(super) fn stamp(changed: &[u64], id: &GenerationId) -> Result<VersionStamp> {
    match changed {
        [.., numbered, null] => Ok(match (*numbered, *null) {
            (1, _) => VersionStamp::Id(id.clone()),
            (_, 1) => VersionStamp::Null,
            _ => VersionStamp::Unversioned,
        }),
        _ => Err(bad("publication stamp")),
    }
}

/// The source guard of a copy from a version named by id.
pub(super) fn guard_copy_version(
    bucket: &BucketId,
    key: &str,
    source: &GenerationId,
    size: u64,
    etag: &str,
    extent_count: u32,
) -> Result<Stmt> {
    Ok((
        GUARD_COPY_VERSION,
        vec![
            text(bucket.as_str()),
            text(key),
            text(source.as_str()),
            uint(size)?,
            text(etag),
            SqlValue::Int(i64::from(extent_count)),
        ],
    ))
}

/// Reads one row of [`OBJECT_VERSION`] or [`OBJECT_HEAD`]: the generation
/// columns, then `versioned`, then one more column.
fn versioned_generation(mut row: Vec<SqlValue>) -> Result<(ObjectVersion, SqlValue)> {
    if row.len() != GENERATION_WIDTH + 2 {
        return Err(bad("version width"));
    }
    let last = row.pop().ok_or_else(|| bad("version width"))?;
    let versioned = row.pop().ok_or_else(|| bad("version width"))?;
    let versioned = matches!(versioned, SqlValue::Int(1));
    Ok((
        ObjectVersion {
            generation: generation_row(row)?,
            versioned,
            delete_marker: false,
        },
        last,
    ))
}

pub(super) async fn object_version<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    key: &str,
    v: &VersionRef,
) -> Result<Option<ObjectVersion>> {
    if !c.sql.supports_bucket_versioning() {
        // Without versioning every object is the null version.
        return Ok(match v {
            VersionRef::Null => {
                super::objects::live_generation(c, bucket, key)
                    .await?
                    .map(|generation| ObjectVersion {
                        generation,
                        versioned: false,
                        delete_marker: false,
                    })
            }
            VersionRef::Id(_) => None,
        });
    }
    let rows = match v {
        VersionRef::Id(id) => {
            c.sql
                .query(
                    OBJECT_VERSION,
                    &[text(bucket.as_str()), text(key), text(id.as_str())],
                )
                .await?
        }
        VersionRef::Null => {
            c.sql
                .query(OBJECT_NULL_VERSION, &[text(bucket.as_str()), text(key)])
                .await?
        }
    };
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let (mut version, marker) = versioned_generation(row)?;
    version.delete_marker = matches!(marker, SqlValue::Int(1));
    Ok(Some(version))
}

pub(super) async fn object_head<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    key: &str,
) -> Result<ObjectHead> {
    if !c.sql.supports_bucket_versioning() {
        return Ok(ObjectHead {
            current: super::objects::live_generation(c, bucket, key).await?,
            ..ObjectHead::default()
        });
    }
    let rows = c
        .sql
        .query(OBJECT_HEAD, &[text(bucket.as_str()), text(key)])
        .await?;
    let mut row = rows.into_iter().next().ok_or_else(|| bad("object head"))?;
    if row.len() != GENERATION_WIDTH + 3 {
        return Err(bad("object head width"));
    }
    // The newest listed entry, without a current version: its
    // `delete_marker` and `versioned` digits, then its id.
    let newest = match row.pop() {
        Some(SqlValue::Text(n)) => Some(n),
        Some(SqlValue::Null) => None,
        _ => return Err(bad("object head newest")),
    };
    let status = match row.pop() {
        Some(SqlValue::Text(s)) => status_text(Some(s))?,
        Some(SqlValue::Null) => None,
        _ => return Err(bad("object head status")),
    };
    let mut head = ObjectHead {
        status,
        ..ObjectHead::default()
    };
    if row.first() != Some(&SqlValue::Null) {
        row.push(SqlValue::Null);
        let (version, _) = versioned_generation(row)?;
        head.current = Some(version.generation);
        head.current_versioned = version.versioned;
    } else if let Some(newest) = newest {
        head.marker = match newest.as_bytes() {
            [b'1', b'1', ..] => Some(VersionStamp::Id(GenerationId::new(&newest[2..]))),
            [b'1', b'0' | b'2', ..] => Some(VersionStamp::Null),
            [b'0', ..] => None,
            _ => return Err(bad("object head newest")),
        };
    }
    Ok(head)
}

/// The stamp a publication of a generation with this `versioned` value
/// answered with.
fn published_stamp(id: &GenerationId, versioned: i64) -> VersionStamp {
    match versioned {
        1 => VersionStamp::Id(id.clone()),
        2 => VersionStamp::Null,
        _ => VersionStamp::Unversioned,
    }
}

/// The stamp of a published generation (a completion retry).
pub(super) async fn generation_stamp<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    id: &GenerationId,
) -> Result<VersionStamp> {
    if !c.sql.supports_bucket_versioning() {
        return Ok(VersionStamp::Unversioned);
    }
    let rows = c
        .sql
        .query(
            GENERATION_STAMP,
            &[text(bucket.as_str()), text(id.as_str())],
        )
        .await?;
    match rows.first().map(Vec::as_slice) {
        // What the publication answered: the stamp is the generation's.
        Some([SqlValue::Int(versioned)]) => Ok(published_stamp(id, *versioned)),
        None => Ok(VersionStamp::Unversioned),
        Some(_) => Err(bad("generation stamp")),
    }
}

/// A tombstone record replayed into a catalogue where the bucket has
/// versioning configured (a restored branch): the delete marker it was
/// written for, under its id, as the key's current entry. Nothing when
/// the catalogue has a generation of that id already, or when the key
/// lists a newer entry: an older marker must never become current, and
/// under `Suspended` a null marker below a newer null entry would list
/// `null` twice. `true` when a marker was put.
pub(super) async fn replay_marker<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    key: &str,
    marker: &GenerationId,
    now: UnixMs,
) -> Result<bool> {
    unsupported_unless(c)?;
    let b = || text(bucket.as_str());
    let known = c
        .sql
        .query(GENERATION_STAMP, &[b(), text(marker.as_str())])
        .await?;
    if !known.is_empty() {
        return Ok(false);
    }
    let newest = c.sql.query(NEWEST_LISTED, &[b(), text(key)]).await?;
    let newer = match newest.first().map(Vec::as_slice) {
        Some([SqlValue::Text(id)]) => id.as_str() > marker.as_str(),
        Some([SqlValue::Null]) | None => false,
        Some(_) => return Err(bad("newest listed")),
    };
    if newer {
        return Ok(false);
    }
    let mut stmts = vec![(
        GUARD_NEWER_LISTED,
        vec![b(), text(key), text(marker.as_str())],
    )];
    stmts.extend(replaced_in(bucket, key, marker, now));
    stmts.push((
        INSERT_MARKER,
        vec![text(marker.as_str()), b(), text(key), ms(now)],
    ));
    stmts.push((DELETE_POINTER, vec![b(), text(key)]));
    stmts.extend(stamp_stmts(bucket, marker));
    match c.sql.batch(stmts).await {
        Ok(_) => Ok(true),
        Err(BridgeError::GuardFailed) => Ok(false),
        Err(e) => Err(e),
    }
}

/// DELETE without `versionId` in a bucket with versioning configured:
/// the delete marker `marker` becomes the key's newest entry and the
/// pointer goes. While `Enabled` the current version stays live; while
/// `Suspended` the key's null version (or null marker) is replaced.
/// `Lost`: a replay is under way, the bucket has no versioning
/// configured, or the key has an id at or above `marker` (take a newer
/// one).
pub(super) async fn put_marker<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    key: &str,
    marker: &GenerationId,
    now: UnixMs,
) -> Result<Guard<VersionStamp>> {
    unsupported_unless(c)?;
    let b = || text(bucket.as_str());
    let at = || vec![b(), text(key)];
    let mut stmts = vec![
        guard_no_replay(),
        (GUARD_CONFIGURED, vec![b()]),
        guard_newest(bucket, key, marker, true),
        // A later id on the key must sort after the marker: the floor
        // says so. It is not a tombstone (`unpublished` stays 0).
        (
            c.sql.dialect().pick(RAISE_TOMBSTONE, RAISE_TOMBSTONE_PG),
            vec![b(), text(key), text(marker.as_str())],
        ),
    ];
    stmts.extend(replaced_in(bucket, key, marker, now));
    stmts.push((
        INSERT_MARKER,
        vec![text(marker.as_str()), b(), text(key), ms(now)],
    ));
    stmts.push((DELETE_POINTER, at()));
    stmts.extend(stamp_stmts(bucket, marker));
    match c.sql.batch(stmts).await {
        Ok(changed) => stamp(&changed, marker).map(Guard::Applied),
        Err(BridgeError::GuardFailed) => Ok(Guard::Lost),
        Err(e) => Err(e),
    }
}

/// DELETE with `versionId`: removes that version for good. A live
/// version is retired (`superseded`, with GC of the extents nothing else
/// holds); a delete marker stops being listed. The pointer then names the
/// key's newest entry if that is live, and is removed otherwise. A
/// version that does not exist changes nothing. `Lost`: a replay is
/// under way.
pub(super) async fn delete_version<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    key: &str,
    v: &VersionRef,
    now: UnixMs,
) -> Result<Guard<VersionDeleted>> {
    unsupported_unless(c)?;
    let b = || text(bucket.as_str());
    let at = || vec![b(), text(key), ms(now)];
    let with = |mut v: Vec<SqlValue>, more: Vec<SqlValue>| {
        v.extend(more);
        v
    };
    let shred = || ms(now.plus_ms(SHRED_GRACE_MS));
    let mut stmts = vec![guard_no_replay()];
    match v {
        VersionRef::Id(id) => {
            let id = || text(id.as_str());
            stmts.extend([
                (RETIRE_NAMED_GC, with(at(), vec![shred(), id()])),
                (RETIRE_NAMED_OUTBOX, with(at(), vec![id()])),
                (RETIRE_NAMED_GENERATION, with(at(), vec![id()])),
                (DROP_NAMED_MARKER, vec![b(), text(key), id()]),
            ]);
        }
        VersionRef::Null => stmts.extend([
            (RETIRE_OLDER_NULL_GC, with(at(), vec![shred()])),
            (RETIRE_OLDER_NULL_OUTBOX, at()),
            (RETIRE_OLDER_NULL_GENERATION, at()),
            (RETIRE_NULL_GC, with(at(), vec![shred()])),
            (RETIRE_NULL_OUTBOX, at()),
            (RETIRE_NULL_GENERATION, at()),
            (DROP_NULL_MARKER, vec![b(), text(key)]),
        ]),
    }
    // What the statement that drops a marker changed says whether the
    // version was a marker.
    let dropped = stmts.len() - 1;
    stmts.extend([
        (REPOINT, vec![b(), text(key)]),
        (UNPOINT, vec![b(), text(key)]),
    ]);
    let changed = match c.sql.batch(stmts).await {
        Ok(changed) => changed,
        Err(BridgeError::GuardFailed) => return Ok(Guard::Lost),
        Err(e) => return Err(e),
    };
    let marker = changed.get(dropped).ok_or_else(|| bad("version delete"))? == &1;
    Ok(Guard::Applied(VersionDeleted {
        version: match v {
            VersionRef::Null => VersionStamp::Null,
            VersionRef::Id(id) => VersionStamp::Id(id.clone()),
        },
        delete_marker: marker,
    }))
}

/// One read of a ListObjectVersions page (see [`VersionQuery`]).
pub(super) async fn list_versions<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    q: &VersionQuery,
) -> Result<Vec<ListedVersion>> {
    unsupported_unless(c)?;
    if q.limit > 1001 {
        return Err(BridgeError::Invalid("version page above 1,001 rows"));
    }
    // No stored key contains NUL, and PostgreSQL text cannot carry one:
    // a prefix with it lists nothing, and so does the rest of a key with
    // it, as in ListObjects.
    if q.prefix.contains('\0') {
        return Ok(Vec::new());
    }
    let limit = SqlValue::Int(i64::from(q.limit));
    let b = || text(bucket.as_str());
    let rows = match &q.after {
        Some((key, Some(_))) if key.contains('\0') => return Ok(Vec::new()),
        Some((key, Some(below))) => {
            c.sql
                .query(
                    VERSIONS_OF_KEY,
                    &[b(), text(key), text(below.as_str()), limit],
                )
                .await?
        }
        after => {
            let after = before_nul(after.as_ref().map_or("", |(key, _)| key.as_str()));
            let mut from = q.prefix.clone();
            if let Some(next) = q.skip_prefix.as_deref().map(skip_prefix_bound) {
                // Nothing at all after a skipped group that no string follows.
                let Some(next) = next else {
                    return Ok(Vec::new());
                };
                from = from.max(next);
            }
            let mut params = vec![b(), text(&from), text(after), limit];
            let sql = if q.prefix.is_empty() {
                VERSIONS_FROM
            } else if let Some(upper) = successor(&q.prefix) {
                params.push(text(&upper));
                VERSIONS_FROM_BELOW
            } else {
                VERSIONS_FROM
            };
            c.sql.query(sql, &params).await?
        }
    };
    rows.into_iter()
        .map(|row| {
            let mut r = Cols::new(row);
            Ok(ListedVersion {
                key: r.text()?,
                id: GenerationId::new(r.text()?),
                versioned: r.num::<i64>()? == 1,
                delete_marker: r.num::<i64>()? == 1,
                size: r.num()?,
                etag: r.text()?,
                created_at: r.ms()?,
            })
        })
        .collect()
}

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<Stmt> {
    super::pg_manifest(&[
        (BUCKET_VERSIONING, "T"),
        (PUT_BUCKET_VERSIONING, "TTI"),
        (DELETE_BUCKET_VERSIONING, "T"),
        (RETIRE_OLDER_GC, "TTIIT"),
        (RETIRE_OLDER_OUTBOX, "TTIT"),
        (RETIRE_OLDER_GENERATION, "TTIT"),
        (RETIRE_REPLACED_GC, "TTIIT"),
        (RETIRE_REPLACED_OUTBOX, "TTIT"),
        (RETIRE_REPLACED_GENERATION, "TTIT"),
        (RETIRE_NAMED_GC, "TTIIT"),
        (RETIRE_NAMED_OUTBOX, "TTIT"),
        (RETIRE_NAMED_GENERATION, "TTIT"),
        (DROP_NAMED_MARKER, "TTT"),
        (RETIRE_OLDER_NULL_GC, "TTII"),
        (RETIRE_OLDER_NULL_OUTBOX, "TTI"),
        (RETIRE_OLDER_NULL_GENERATION, "TTI"),
        (RETIRE_NULL_GC, "TTII"),
        (RETIRE_NULL_OUTBOX, "TTI"),
        (RETIRE_NULL_GENERATION, "TTI"),
        (DROP_NULL_MARKER, "TT"),
        (REPOINT, "TT"),
        (UNPOINT, "TT"),
        (MARK_VERSIONED, "TT"),
        (MARK_NULL, "TT"),
        (GUARD_CONFIGURED, "T"),
        (INSERT_MARKER, "TTTI"),
        (GUARD_COPY_VERSION, "TTTITI"),
        (OBJECT_HEAD, "TT"),
        (OBJECT_VERSION, "TTT"),
        (OBJECT_NULL_VERSION, "TT"),
        (GENERATION_STAMP, "TT"),
        (NEWEST_LISTED, "TT"),
        (GUARD_NEWER_LISTED, "TTT"),
        (VERSIONS_OF_KEY, "TTTI"),
        (VERSIONS_FROM, "TTTI"),
        (VERSIONS_FROM_BELOW, "TTTIT"),
    ])
}
