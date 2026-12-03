//! What a read needs from the catalogue, as one statement.
//!
//! A GET read the authority of its key ([`super::auth`]), then the live
//! generation of its object, then the extents of its range: three round
//! trips to the database. [`read_lookup`] asks all three as one
//! statement: the row of the authority, joined with the live generation
//! and, one row each, the extents of the window the request names. The
//! generation and its extents are joined only for an active key with a
//! grant on the bucket. A fan-out sub-request reads its pinned generation
//! and extents the same way ([`pinned_read`]).
//!
//! The parts are the statements of the single reads (`AUTHORITY`,
//! `LIVE_GENERATION`, `GENERATION_BY_ID`, `EXTENTS_IN`), and each part of
//! a row is decoded as those decode it.

use super::auth::{authority_cols, authority_from, authority_row, AUTHORITY_WIDTH};
use super::objects::{
    bisect, generation_cols, generation_row, placed_extent, placed_extent_cols, text, Cols,
};
use super::SqlCatalog;
use crate::ports::{LiveRead, ReadExtent, ReadLookup, ReadQuery, ReadWindow, Row, Sql, SqlValue};
use crate::types::{
    BridgeError, Bucket, BucketId, GenerationId, GenerationRow, KeyStatus, Result, VersioningStatus,
};

/// Columns of a generation row.
const GENERATION_WIDTH: usize = 12;
/// Columns of a bucket row.
const BUCKET_WIDTH: usize = 7;
/// Columns after a generation: its `versioned` flag and the bucket's
/// versioning status.
const VERSIONING_WIDTH: usize = 2;
/// Columns of an extent of a read: the placed extent, its two hot-tier
/// counts and its read stamp.
const EXTENT_WIDTH: usize = 21 + 3;

/// The largest offset a statement is given: the largest integer a
/// database driver that counts in doubles (D1) takes as a parameter.
/// No object is that long.
const MAX_OFFSET: u64 = (1 << 53) - 1;

fn bad(what: &'static str) -> BridgeError {
    BridgeError::Sql(format!("read lookup: {what}"))
}

/// The live generation of `?3` in the bucket named `?2`, for an active
/// key `?1` with a grant on it and the same owner (the isolation rule,
/// `service::common::owned_by`), with the window `[ws, we)` the extents
/// are read for: `?4` its start (the length of a tail when `?6` is 1),
/// `?5` its end, both cut at the size of the object. `$versioned` is
/// the generation's `versioned` column where the catalogue has one.
macro_rules! live {
    ($greatest:literal, $least:literal, $versioned:literal) => {
        concat!(
            "live AS (SELECT ",
            generation_cols!(),
            ", ",
            $versioned,
            " AS versioned, CASE WHEN ?6 = 1 THEN ",
            $greatest,
            "(g.size - ?4, 0) ELSE ?4 END AS ws, ",
            $least,
            "(?5, g.size) AS we, \
             CASE WHEN ?8 = 1 AND ",
            $least,
            "(?5, g.size) - CASE WHEN ?6 = 1 THEN ",
            $greatest,
            "(g.size - ?4, 0) ELSE ?4 END BETWEEN 1 AND ?7 \
             THEN g.id END AS xid \
             FROM access_keys k \
               JOIN buckets b ON b.name = ?2 \
               JOIN grants gr ON gr.access_key_id = k.access_key_id AND gr.bucket_id = b.id \
               JOIN objects o ON o.bucket_id = b.id AND o.key = ?3 \
               JOIN generations g ON g.id = o.generation_id AND g.bucket_id = o.bucket_id \
             WHERE k.access_key_id = ?1 AND k.status = 'active' AND ?2 <> '' \
               AND b.owner = k.principal)"
        )
    };
}

/// The extents of generation `$gen` between the two bisections, as
/// `EXTENTS_IN` selects them.
macro_rules! extents_join {
    ($greatest:literal, $gen:literal) => {
        concat!(
            " LEFT JOIN generation_extents ge ON ge.generation_id = ",
            $gen,
            " AND ge.seq >= (SELECT ",
            $greatest,
            "(lo, 0) FROM first_ref WHERE hi - lo <= 1) \
               AND ge.seq <= (SELECT lo FROM last_ref WHERE hi - lo <= 1) \
             LEFT JOIN extents e ON e.id = ge.extent_id"
        )
    };
}

macro_rules! extent_cols_of_read {
    () => {
        concat!(
            placed_extent_cols!(),
            ", e.hot_cache_bytes, e.hot_safety_bytes, e.last_read_at"
        )
    };
}

/// `?1` key id, `?2` bucket name, `?3` object key, `?4`..`?6` the window
/// (see `live!`), `?7` the longest window that brings extents, `?8` 1
/// to ask for them. Both bisections and the extent join run on `xid`,
/// which is NULL unless extents are asked for and the window is within
/// `?7`: a window past the fan-out size reads no extent reference.
/// After the generation: its `versioned` flag and the bucket's
/// versioning status (`$status`), both constant where the catalogue has
/// no versioning.
macro_rules! lookup_sql {
    ($greatest:literal, $least:literal, $seed:literal, $versioned:literal, $status:expr) => {
        concat!(
            "WITH RECURSIVE ",
            live!($greatest, $least, $versioned),
            ", ",
            bisect!(
                "first_ref",
                "<=",
                "(SELECT ws FROM live)",
                $seed,
                "(SELECT xid FROM live)"
            ),
            ", ",
            bisect!(
                "last_ref",
                "<",
                "(SELECT we FROM live)",
                $seed,
                "(SELECT xid FROM live)"
            ),
            " SELECT ",
            authority_cols!(),
            ", ",
            generation_cols!(),
            ", g.versioned, ",
            $status,
            ", ",
            extent_cols_of_read!(),
            " FROM ",
            authority_from!(),
            " LEFT JOIN live g ON 1 = 1",
            extents_join!($greatest, "g.xid"),
            " ORDER BY ge.seq"
        )
    };
}

/// `?1` generation id, `?2` bucket id, `?3` start, `?4` end.
macro_rules! pinned_sql {
    ($greatest:literal, $seed:literal) => {
        concat!(
            "WITH RECURSIVE ",
            bisect!("first_ref", "<=", "?3", $seed),
            ", ",
            bisect!("last_ref", "<", "?4", $seed),
            " SELECT ",
            generation_cols!(),
            ", b.id, b.name, b.owner, b.bdk_wrapped, b.kek_version, b.disposable, \
               b.created_at, ",
            extent_cols_of_read!(),
            " FROM generations g JOIN buckets b ON b.id = g.bucket_id",
            extents_join!($greatest, "g.id"),
            " WHERE g.id = ?1 AND g.bucket_id = ?2 ORDER BY ge.seq"
        )
    };
}

/// The versioning status of the bucket named `?2`, read only under the
/// conditions `live!` joins the object under: an active key `?1` with a
/// grant on a bucket of its own principal. Nothing of a bucket the key
/// may not read is read.
macro_rules! versioning_status {
    () => {
        "(SELECT v.status FROM access_keys vk \
           JOIN buckets vb ON vb.name = ?2 \
           JOIN grants vg ON vg.access_key_id = vk.access_key_id AND vg.bucket_id = vb.id \
           JOIN bucket_versioning v ON v.bucket_id = vb.id \
           WHERE vk.access_key_id = ?1 AND vk.status = 'active' AND ?2 <> '' \
             AND vb.owner = vk.principal)"
    };
}

pub(super) const READ_LOOKUP: &str = lookup_sql!("MAX", "MIN", "-1", "0", "NULL");
pub(super) const READ_LOOKUP_PG: &str = lookup_sql!("GREATEST", "LEAST", "-1::bigint", "0", "NULL");
pub(super) const READ_LOOKUP_VERSIONED: &str =
    lookup_sql!("MAX", "MIN", "-1", "g.versioned", versioning_status!());
pub(super) const READ_LOOKUP_VERSIONED_PG: &str = lookup_sql!(
    "GREATEST",
    "LEAST",
    "-1::bigint",
    "g.versioned",
    versioning_status!()
);
pub(super) const PINNED_READ: &str = pinned_sql!("MAX", "-1");
pub(super) const PINNED_READ_PG: &str = pinned_sql!("GREATEST", "-1::bigint");

fn int(v: u64) -> SqlValue {
    SqlValue::Int(v.min(MAX_OFFSET) as i64)
}

/// Whether the joined row in `cols` is there: its NOT NULL column `at`
/// is not NULL.
fn present(cols: &[SqlValue], at: usize) -> bool {
    !matches!(cols.get(at), None | Some(SqlValue::Null))
}

/// One extent of a read from its columns.
fn read_extent(mut cols: Row) -> Result<ReadExtent> {
    let last_read_at = Cols::new(vec![cols.pop().ok_or_else(|| bad("stamp"))?]).opt_ms()?;
    let (row, copies) = placed_extent(cols)?;
    Ok(ReadExtent {
        row,
        copies: Some(copies),
        last_read_at,
    })
}

/// The extents of `rows`, each from the columns from `at` on; none for
/// a row whose extent is NULL (no extent was joined).
fn extents(rows: Vec<Row>, at: usize) -> Result<Vec<ReadExtent>> {
    let mut out = Vec::new();
    let mut seen_none = false;
    for mut row in rows {
        let cols = row.split_off(at);
        if !present(&cols, 0) {
            seen_none = true;
            continue;
        }
        out.push(read_extent(cols)?);
    }
    // A LEFT JOIN without a match is one row; with matches, none is NULL.
    if seen_none && !out.is_empty() {
        return Err(bad("rows"));
    }
    Ok(out)
}

/// See [`crate::ports::Catalog::read_lookup`].
pub(super) async fn read_lookup<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
    bucket: &str,
    q: &ReadQuery<'_>,
) -> Result<ReadLookup> {
    let (a, end, tail) = match q.window {
        ReadWindow::Nothing => (0, 0, false),
        ReadWindow::Span { start, end } => (start, end, false),
        ReadWindow::Tail { len } => (len, u64::MAX, true),
    };
    let want = q.window != ReadWindow::Nothing;
    let sql = match c.sql.supports_bucket_versioning() {
        true => c
            .sql
            .dialect()
            .pick(READ_LOOKUP_VERSIONED, READ_LOOKUP_VERSIONED_PG),
        false => c.sql.dialect().pick(READ_LOOKUP, READ_LOOKUP_PG),
    };
    let mut rows = c
        .sql
        .query(
            sql,
            &[
                text(akid),
                text(bucket),
                text(q.key),
                int(a),
                int(end),
                SqlValue::Int(i64::from(tail)),
                int(q.max_len),
                SqlValue::Int(i64::from(want)),
            ],
        )
        .await?;
    if rows.is_empty() {
        return Err(bad("row count"));
    }
    let width = AUTHORITY_WIDTH + GENERATION_WIDTH + VERSIONING_WIDTH + EXTENT_WIDTH;
    if rows.iter().any(|row| row.len() != width) {
        return Err(bad("width"));
    }
    // The authority is the same in every row: it is the one row the
    // others are joined to.
    let mut first = rows[0].clone();
    let rest = first.split_off(AUTHORITY_WIDTH);
    let authority = authority_row(first)?;
    // As the statement joins the object: an active key with a grant on a
    // bucket of its own principal.
    let granted = match (&authority.key, &authority.bucket) {
        (Some(key), Some(bucket)) => {
            key.status == KeyStatus::Active
                && authority.perm.is_some()
                && bucket.owner == key.principal
        }
        _ => false,
    };
    let generation = rest[..GENERATION_WIDTH].to_vec();
    let (versioned, status) = (&rest[GENERATION_WIDTH], rest[GENERATION_WIDTH + 1].clone());
    let extent_at = GENERATION_WIDTH + VERSIONING_WIDTH;
    if !granted {
        // Nothing of the object is joined otherwise; anything
        // else is a statement that does not do what it says.
        if rows.len() != 1 || present(&generation, 0) || present(&rest, extent_at) {
            return Err(bad("rows"));
        }
        return Ok(ReadLookup {
            authority,
            live: None,
        });
    }
    // What is wrong with the object is answered after the request was
    // judged, never in place of it.
    let live = (|| {
        let status = match status {
            SqlValue::Null => None,
            SqlValue::Text(s) => Some(VersioningStatus::parse(&s).ok_or_else(|| bad("status"))?),
            _ => return Err(bad("status")),
        };
        if !present(&generation, 0) {
            if rows.len() != 1 || present(&rest, extent_at) {
                return Err(bad("rows"));
            }
            return Ok(LiveRead {
                status,
                ..LiveRead::default()
            });
        }
        let generation = generation_row(generation)?;
        let versioned = matches!(versioned, SqlValue::Int(1));
        for row in &mut rows {
            row.drain(..AUTHORITY_WIDTH + extent_at);
        }
        // The extents are a guess at what the body needs: one that does
        // not decode is read again by the plan, after the conditions and
        // the range were judged, so it never answers in their place.
        Ok(LiveRead {
            generation: Some(generation),
            versioned,
            status,
            extents: extents(rows, 0).unwrap_or_default(),
        })
    })();
    Ok(ReadLookup {
        authority,
        live: Some(live),
    })
}

/// See [`crate::ports::Catalog::pinned_read`].
pub(super) async fn pinned_read<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &BucketId,
    generation: &GenerationId,
    start: u64,
    end: u64,
) -> Result<Option<(Bucket, GenerationRow, Vec<ReadExtent>)>> {
    let (Ok(start), Ok(end)) = (i64::try_from(start), i64::try_from(end)) else {
        return Err(bad("range offset"));
    };
    let sql = c.sql.dialect().pick(PINNED_READ, PINNED_READ_PG);
    let mut rows = c
        .sql
        .query(
            sql,
            &[
                text(generation.as_str()),
                text(bucket.as_str()),
                SqlValue::Int(start),
                SqlValue::Int(end),
            ],
        )
        .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let width = GENERATION_WIDTH + BUCKET_WIDTH + EXTENT_WIDTH;
    if rows.iter().any(|row| row.len() != width) {
        return Err(bad("width"));
    }
    let mut head = first[..GENERATION_WIDTH + BUCKET_WIDTH].to_vec();
    let bucket_cols = head.split_off(GENERATION_WIDTH);
    let generation = generation_row(head)?;
    let bucket = super::auth::bucket_row(bucket_cols)?;
    for row in &mut rows {
        row.drain(..GENERATION_WIDTH + BUCKET_WIDTH);
    }
    Ok(Some((bucket, generation, extents(rows, 0)?)))
}

/// The statements of this module with parameters of their wire types.
#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    let t = || text("x");
    let i = || SqlValue::Int(0);
    vec![
        (READ_LOOKUP_PG, vec![t(), t(), t(), i(), i(), i(), i(), i()]),
        (
            READ_LOOKUP_VERSIONED_PG,
            vec![t(), t(), t(), i(), i(), i(), i(), i()],
        ),
        (PINNED_READ_PG, vec![t(), t(), i(), i()]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dialects_differ_only_in_their_functions() {
        let pg = READ_LOOKUP_PG
            .replace("GREATEST", "MAX")
            .replace("LEAST", "MIN")
            .replace("-1::bigint", "-1");
        assert_eq!(pg, READ_LOOKUP);
        let pg = READ_LOOKUP_VERSIONED_PG
            .replace("GREATEST", "MAX")
            .replace("LEAST", "MIN")
            .replace("-1::bigint", "-1");
        assert_eq!(pg, READ_LOOKUP_VERSIONED);
        let pg = PINNED_READ_PG
            .replace("GREATEST", "MAX")
            .replace("-1::bigint", "-1");
        assert_eq!(pg, PINNED_READ);
    }

    #[test]
    fn a_window_is_never_past_what_d1_takes() {
        assert_eq!(int(u64::MAX), SqlValue::Int(MAX_OFFSET as i64));
    }
}
