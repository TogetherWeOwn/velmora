//! One statement for the bucket identity and its object page. The recursive
//! walk seeks one indexed key per returned object or common prefix.

use super::objects::{before_nul, skip_prefix_bound, successor, text, Cols};
use super::SqlCatalog;
use crate::ports::{Sql, SqlValue};
use crate::types::{ListCursor, ListEntry, ListPage, ListQuery, Result};
use velmora_mgmt_types::ids::MAX_OBJECT_KEY_BYTES;

const MAX_CHAR: char = '\u{10ffff}';

fn group<'a>(key: &'a str, prefix: &str, delimiter: &str) -> Option<&'a str> {
    if delimiter.is_empty() {
        return None;
    }
    let rest = key.strip_prefix(prefix)?;
    let end = prefix.len() + rest.find(delimiter)? + delimiter.len();
    Some(&key[..end])
}

pub(super) fn list_params(owner: &str, bucket: &str, q: &ListQuery) -> Vec<SqlValue> {
    // A finite exclusive upper bound greater than every valid object key.
    // PostgreSQL TEXT cannot store U+0000; an invalid NUL prefix selects an
    // empty range while still allowing the statement to check ownership.
    let high = || {
        MAX_CHAR
            .to_string()
            .repeat(MAX_OBJECT_KEY_BYTES / MAX_CHAR.len_utf8() + 1)
    };
    let nul = q.prefix.contains('\0');
    let upper = if nul {
        high()
    } else {
        successor(&q.prefix).unwrap_or_else(high)
    };
    let delimiter = q
        .delimiter
        .as_deref()
        .filter(|d| !d.contains('\0'))
        .unwrap_or_default();
    let lower = if nul {
        upper.clone()
    } else {
        let mut lower = q.prefix.clone();
        let skip = q.skip_prefix.as_deref().or_else(|| {
            q.after
                .as_deref()
                .and_then(|key| group(before_nul(key), &q.prefix, delimiter))
        });
        if let Some(skip) = skip {
            lower = lower.max(skip_prefix_bound(skip).unwrap_or_else(|| upper.clone()));
        }
        if q.skip_prefix.is_none() {
            if let Some(after) = &q.after {
                // Every non-NUL extension of a key starts at least at U+0001.
                // This transforms a strict lower bound into an indexed >=.
                lower = lower.max(format!("{}\u{1}", before_nul(after)));
            }
        }
        lower
    };
    vec![
        text(bucket),
        text(owner),
        text(&lower),
        text(&upper),
        SqlValue::Int(i64::from(q.max_keys) + 1),
        SqlValue::Int(q.prefix.chars().count() as i64),
        text(delimiter),
        text(&successor(delimiter).unwrap_or_default()),
        text("\u{1}"),
        text("\u{10ffff}"),
    ]
}

pub(super) async fn list<S: Sql>(
    catalog: &SqlCatalog<S>,
    owner: &str,
    bucket: &str,
    q: &ListQuery,
) -> Result<Option<ListPage>> {
    let statement = catalog.sql.dialect().pick(OBJECT_PAGE, OBJECT_PAGE_PG);
    let params = list_params(owner, bucket, q);
    let mut rows = catalog.sql.query(statement, &params).await?;
    if rows.is_empty() {
        return Ok(None);
    }
    let truncated = rows.len() > q.max_keys as usize;
    rows.truncate(q.max_keys as usize);
    let mut page = ListPage::default();
    let mut last = None;
    for row in rows {
        let mut cols = Cols::new(row);
        let Some(key) = cols.opt_text()? else { break };
        let prefix = group(&key, &q.prefix, q.delimiter.as_deref().unwrap_or_default());
        if let Some(prefix) = prefix {
            page.common_prefixes.push(prefix.to_owned());
        } else {
            page.entries.push(ListEntry {
                key: key.clone(),
                size: cols.num()?,
                etag: String::new(),
                last_modified: cols.ms()?,
            });
        }
        last = Some(ListCursor {
            skip_prefix: prefix.map(str::to_owned),
            after: key,
        });
    }
    if truncated {
        page.next = last;
    }
    Ok(Some(page))
}

// The walk only starts from the authorized bucket. Null in the final left
// join distinguishes an owned empty range from a foreign or absent bucket.
// For a folded group, seek to the successor of the group rather than reading
// its descendants. Usually this is the original head plus the delimiter's
// successor. If the delimiter is all U+10FFFF, trim those same trailing
// characters from the head and increment its last remaining code point.
macro_rules! object_page {
    ($position:literal, $chars:literal, $codepoint:literal, $character:literal, $walk_start:literal, $walk_end:literal, $metadata:literal) => {
        object_page!(@sql
            concat!("substr(w.key, 1, ", $chars, " + ", $position, "(substr(w.key, ", $chars, " + 1), ?7) - 1)"),
            concat!("rtrim(substr(w.key, 1, ", $chars, " + ", $position, "(substr(w.key, ", $chars, " + 1), ?7) - 1), ?10)"),
            concat!($position, "(substr(w.key, ", $chars, " + 1), ?7)"), $codepoint, $character, $walk_start, $walk_end, $metadata
        )
    };
    (@sql $head:expr, $trimmed:expr, $position:expr, $codepoint:literal, $character:literal, $walk_start:literal, $walk_end:literal, $metadata:literal) => {
        concat!(
            "WITH RECURSIVE owned(id) AS (SELECT id FROM buckets WHERE id = ?1 AND owner = ?2), \
             walk(n, key) AS (SELECT CAST(1 AS BIGINT), (SELECT o.key FROM objects o \
               WHERE o.bucket_id = owned.id AND o.key >= ?3 AND o.key < ?4 ORDER BY o.key LIMIT 1) FROM owned ",
               $walk_start, "(SELECT o.key FROM objects o WHERE o.bucket_id = ?1 AND o.key >= CASE \
                WHEN ?7 <> '' AND ", $position, " > 0 THEN CASE \
                  WHEN ?8 <> '' THEN ", $head, " || ?8 \
                  WHEN ", $trimmed, " = '' THEN NULL \
                  ELSE substr(", $trimmed, ", 1, length(", $trimmed, ") - 1) || ", $character,
                  "(CASE ", $codepoint, "(substr(", $trimmed, ", length(", $trimmed, "), 1)) \
                   WHEN 55295 THEN 57344 ELSE ", $codepoint, "(substr(", $trimmed, ", length(", $trimmed, "), 1)) + 1 END) END \
                ELSE w.key || ?9 END AND o.key < ?4 ORDER BY o.key LIMIT 1) ",
               $walk_end, "WHERE w.key IS NOT NULL AND w.n < ?5) \
             SELECT w.key, CASE WHEN g.bucket_id = b.id THEN g.size END, \
               CASE WHEN g.bucket_id = b.id THEN g.created_at END \
             FROM owned b LEFT JOIN walk w ON w.key IS NOT NULL ",
             $metadata, " ORDER BY w.n"
        )
    };
}

pub(super) const OBJECT_PAGE: &str = object_page!(
    "instr",
    "?6",
    "unicode",
    "char",
    "UNION ALL SELECT w.n + 1, ",
    "FROM walk w ",
    "LEFT JOIN objects o ON o.bucket_id = b.id AND o.key = w.key \
     LEFT JOIN generations g ON g.id = o.generation_id"
);
pub(super) const OBJECT_PAGE_PG: &str = object_page!("strpos", "(CAST(?6 AS BIGINT)::int)", "ascii", "chr",
    "UNION ALL SELECT w.n + 1, next_key.key FROM walk w LEFT JOIN LATERAL ",
    "next_key ON TRUE ",
    "LEFT JOIN LATERAL (SELECT generation_id FROM objects WHERE bucket_id = b.id AND key = w.key LIMIT 1) o ON TRUE \
     LEFT JOIN LATERAL (SELECT size, created_at, bucket_id FROM generations WHERE id = o.generation_id LIMIT 1) g ON TRUE");
