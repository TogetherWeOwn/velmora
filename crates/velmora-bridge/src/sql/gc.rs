//! What this cannot see: a restore that was undone before a replay ended
//! on it, or after one did and before the rollback stamp was next raised
//! (a cron run, minutes). The catalogue that is brought back holds no
//! trace of the history that was left, and no stamp is ahead of it, so
//! nothing tells it that it was away. Nor can it see a restore that was
//! never replayed where the stamp did not show it: a mark of point 7
//! raised after the restore point is gone with it, while its record
//! stays. The ops notes keep the rules for these cases (a replay after
//! every restore; the switch off for 31 days after any restore).
//!
//! What the mark does not cover: a record stored before the catalogue
//! had `key_floors` (migration 0007). Such a record names only parts
//! that were stored before it was, so the switch may be turned on in a
//! catalogue whose `staged` extents were all created after that
//! migration was applied (the ops notes give the query).

macro_rules! orphan {
    ($x:literal) => {
        concat!(
            "(EXISTS (SELECT 1 FROM extents oe WHERE oe.id = ",
            $x,
            " AND oe.state = 'staged' AND oe.generation_id IS NULL \
               AND oe.safety_state IN ('held', 'deleted')) \
             AND NOT EXISTS (SELECT 1 FROM generation_extents og WHERE og.extent_id = ",
            $x,
            ") AND NOT ",
            part_ref!($x),
            ")"
        )
    };
}

macro_rules! no_stale_record_of_upload {
    ($x:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM upload_parts sp \
               JOIN uploads su ON su.id = sp.upload_id \
               JOIN key_floors sf ON sf.bucket_id = su.bucket_id AND sf.key = su.key \
               WHERE sp.extent_id = ",
            $x,
            " AND sf.unpublished <> 0)"
        )
    };
}

macro_rules! dropped_parts {
    ($ids:literal) => {
        concat!(
            "SELECT x.value FROM ",
            $ids,
            " WHERE EXISTS (SELECT 1 FROM gc dg WHERE dg.extent_id = x.value \
               AND dg.action = 'delete_safety' AND dg.done_at IS NULL) AND ",
            orphan!("x.value"),
            " AND ((EXISTS (SELECT 1 FROM upload_parts dp WHERE dp.extent_id = x.value) AND ",
            no_stale_record_of_upload!("x.value"),
            ") OR (NOT EXISTS (SELECT 1 FROM upload_parts dp WHERE dp.extent_id = x.value) \
               AND NOT EXISTS (SELECT 1 FROM extents de JOIN uploads du ON du.bucket_id = de.bucket_id \
               JOIN key_floors df ON df.bucket_id = du.bucket_id AND df.key = du.key \
               WHERE de.id = x.value AND df.unpublished <> 0)))"
        )
    };
}
const DROPPED_PARTS: &str = dropped_parts!("json_each(?1) x");
const DROPPED_PARTS_PG: &str =
    dropped_parts!("jsonb_array_elements_text(CAST(?1 AS jsonb)) AS x(value)");

const BUCKET_VERDICT: &str = "INSERT INTO scan_cursors(k, v) VALUES (?1, CASE WHEN EXISTS \
       (SELECT 1 FROM uploads su WHERE su.bucket_id = ?2 AND EXISTS \
          (SELECT 1 FROM key_floors sf WHERE sf.bucket_id = su.bucket_id \
              AND sf.key = su.key AND sf.unpublished <> 0)) THEN ?3 ELSE ?4 END) \
     ON CONFLICT(k) DO UPDATE SET v = excluded.v";

const GUARD_BUCKET_FOUND_CLEAN: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
       (SELECT 1 FROM scan_cursors WHERE k = ?1 AND v GLOB 'clean:[0-9]*' \
          AND CAST(substr(v, 7) AS INTEGER) > ?2)";

const GUARD_NO_REPLAY_SINCE: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
       (SELECT 1 FROM restore_state WHERE id = 1 AND COALESCE(finished_at, started_at) > ?1)";

macro_rules! claim {
    ($upload:literal) => {
        concat!(
            "UPDATE extents SET safety_state = 'deleted', hot_safety_bytes = 0, \
               evict_seq = evict_seq + 1 \
             WHERE id = ?1 AND EXISTS \
               (SELECT 1 FROM gc WHERE id = ?2 AND extent_id = ?1 \
                  AND action = 'delete_safety' AND done_at IS NULL AND due_at <= ?3) AND ",
            orphan!("?1"),
            " AND ",
            no_stale_record_of_upload!("?1"),
            " AND ",
            $upload
        )
    };
}

const CLAIM_OF_UPLOAD: &str =
    claim!("EXISTS (SELECT 1 FROM upload_parts kp WHERE kp.extent_id = ?1)");

const CLAIM_IN_BUCKET: &str = claim!("extents.bucket_id = ?4");

use super::replay::guard_no_replay;
use super::uploads::{guarded, ms, text, Cols, Stmt};
use super::SqlCatalog;
use crate::ports::{Guard, Sql, SqlValue, MAX_SQL_INT};
use crate::types::{BlobStoreKind, BridgeError, ExtentId, GcAction, GcRow, GcStep, Result, UnixMs};
use std::collections::BTreeMap;

const SKIP_RETRY_MS: i64 = 60 * 60 * 1000;

const ORPHAN_REST_MS: i64 = 24 * 60 * 60 * 1000;

/// It must stay far below `ORPHAN_GRACE_MS` less the life of a request
/// (module doc, point 7).
const ORPHAN_VERDICT_MS: i64 = 24 * 60 * 60 * 1000;

macro_rules! in_use {
    () => {
        concat!(
            "(EXISTS (SELECT 1 FROM extents e JOIN generations g ON g.id = e.generation_id \
                      WHERE e.id = ?1 AND g.state = 'live') OR ",
            live_ref!("?1"),
            " OR ",
            part_ref!("?1"),
            ")"
        )
    };
}

macro_rules! open_row {
    () => {
        "EXISTS (SELECT 1 FROM gc WHERE id = ?2 AND extent_id = ?1 AND action = ?3 \
                 AND done_at IS NULL)"
    };
}

const ENQUEUE_SCRUB_SAFETY: &str = concat!(
    "INSERT INTO gc(extent_id, action, due_at) \
     SELECT e.id, 'delete_safety', ?2 FROM extents e \
     JOIN buckets b ON b.id = e.bucket_id \
     WHERE e.id = ?1 AND e.generation_id IS NOT NULL \
       AND b.disposable = 1 AND NOT ",
    in_use!()
);

pub(super) async fn gc_enqueue_scrub_safety<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    now: UnixMs,
) -> Result<()> {
    let params = [text(extent.as_str()), ms(now)];
    if c.sql.exec(ENQUEUE_SCRUB_SAFETY, &params).await.is_err() {
        c.sql.exec(ENQUEUE_SCRUB_SAFETY, &params).await?;
    }
    Ok(())
}

pub(super) async fn gc_due<S: Sql>(
    c: &SqlCatalog<S>,
    now: UnixMs,
    limit: u32,
    disposable_only: bool,
) -> Result<Vec<GcRow>> {
    let rows = c
        .sql
        .query(
            GC_DUE,
            &[
                ms(now),
                SqlValue::Int(i64::from(disposable_only)),
                SqlValue::Int(i64::from(limit)),
            ],
        )
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut r = Cols::new(row);
        out.push(GcRow {
            id: r.num()?,
            extent_id: ExtentId::new(r.text()?),
            action: r.parsed(GcAction::parse)?,
            due_at: UnixMs(r.num()?),
            done_at: None,
        });
    }
    Ok(out)
}

pub(super) async fn gc_begin<S: Sql>(
    c: &SqlCatalog<S>,
    row: &GcRow,
    now: UnixMs,
) -> Result<GcStep> {
    let ident = || {
        vec![
            text(row.extent_id.as_str()),
            SqlValue::Int(row.id),
            text(row.action.as_str()),
        ]
    };
    let close: Stmt = (MARK_KEY_GC_DONE, vec![SqlValue::Int(row.id), ms(now)]);
    let free = match row.action {
        GcAction::DeleteCache | GcAction::DeleteSafety => {
            let rows = c.sql.query(GC_OPEN_QUERY, &ident()).await?;
            let free = match rows.into_iter().next() {
                Some(r) => Cols::new(r).num::<i64>()? != 0,
                None => false,
            };
            if free && row.action == GcAction::DeleteCache {
                c.sql
                    .exec(CLEAR_DELETED_CACHE, &[text(row.extent_id.as_str())])
                    .await?;
            }
            free
        }
        GcAction::ShredKey | GcAction::DropArticlesMeta => {
            let apply = if row.action == GcAction::ShredKey {
                SHRED_KEY
            } else {
                DROP_ARTICLES
            };
            let stmts = vec![
                (GUARD_GC_OPEN, ident()),
                (apply, vec![text(row.extent_id.as_str())]),
                (
                    DROP_PLAN,
                    vec![text(row.extent_id.as_str()), text(row.action.as_str())],
                ),
                close,
            ];
            if guarded(c, stmts).await? == Guard::Applied(()) {
                return Ok(GcStep::Done);
            }
            false
        }
    };
    if !free {
        c.sql
            .exec(
                DEFER_GC,
                &[ident(), vec![ms(now.plus_ms(SKIP_RETRY_MS))]].concat(),
            )
            .await?;
        return Ok(GcStep::Skipped);
    }
    Ok(match row.action {
        GcAction::DeleteCache => GcStep::DeleteBlob {
            store: BlobStoreKind::Cache,
            key: row.extent_id.cache_key(),
        },
        _ => GcStep::DeleteBlob {
            store: BlobStoreKind::Safety,
            key: row.extent_id.safety_key(),
        },
    })
}

pub(super) async fn gc_done<S: Sql>(c: &SqlCatalog<S>, id: i64, now: UnixMs) -> Result<()> {
    c.sql
        .batch(vec![
            (DELETE_GC_SAFETY, vec![SqlValue::Int(id)]),
            (MARK_SAFETY_GC_DONE, vec![SqlValue::Int(id), ms(now)]),
        ])
        .await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrphanCursor {
    At(i64, i64),
    Rest(i64),
}

impl OrphanCursor {
    const START: OrphanCursor = OrphanCursor::At(-MAX_SQL_INT, 0);

    fn parse(v: &str) -> OrphanCursor {
        let num = |s: &str| {
            s.parse::<i64>()
                .ok()
                .filter(|n| (-MAX_SQL_INT..=MAX_SQL_INT).contains(n))
        };
        let parsed = match v.split(':').collect::<Vec<_>>().as_slice() {
            ["at", due, id] => num(due).zip(num(id)).map(|(d, i)| OrphanCursor::At(d, i)),
            ["rest", until] => num(until).map(OrphanCursor::Rest),
            _ => None,
        };
        parsed.unwrap_or(OrphanCursor::START)
    }

    fn encode(self) -> String {
        match self {
            OrphanCursor::At(due, id) => format!("at:{due}:{id}"),
            OrphanCursor::Rest(until) => format!("rest:{until}"),
        }
    }
}

async fn orphan_cursor<S: Sql>(c: &SqlCatalog<S>) -> Result<OrphanCursor> {
    let rows = c.sql.query(GC_ORPHAN_CURSOR, &[]).await?;
    Ok(match rows.into_iter().next() {
        Some(row) => OrphanCursor::parse(&Cols::new(row).text()?),
        None => OrphanCursor::START,
    })
}

pub(super) async fn dropped_parts<S: Sql>(
    c: &SqlCatalog<S>,
    ids: &[ExtentId],
) -> Result<Vec<ExtentId>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let list: Vec<&str> = ids.iter().map(ExtentId::as_str).collect();
    let json = serde_json::to_string(&list)
        .map_err(|e| BridgeError::Sql(format!("dropped parts: {e}")))?;
    let rows = c
        .sql
        .query(
            c.sql.dialect().pick(DROPPED_PARTS, DROPPED_PARTS_PG),
            &[SqlValue::Text(json)],
        )
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        match row.as_slice() {
            [SqlValue::Text(id)] => out.push(ExtentId::new(id.clone())),
            _ => return Err(BridgeError::Sql("row decode: dropped part".into())),
        }
    }
    Ok(out)
}

pub(super) async fn gc_orphans_due<S: Sql>(c: &SqlCatalog<S>, now: UnixMs) -> Result<bool> {
    Ok(!matches!(orphan_cursor(c).await?, OrphanCursor::Rest(until) if until > now.0))
}

pub(super) async fn gc_orphans<S: Sql>(
    c: &SqlCatalog<S>,
    now: UnixMs,
    cutoff: UnixMs,
    scan: u32,
    limit: u32,
) -> Result<Vec<GcRow>> {
    let (due, id) = match orphan_cursor(c).await? {
        OrphanCursor::Rest(until) if until > now.0 => return Ok(Vec::new()),
        OrphanCursor::Rest(_) => (-MAX_SQL_INT, 0),
        OrphanCursor::At(due, id) => (due, id),
    };
    let rows = c
        .sql
        .query(
            c.sql.dialect().pick(GC_ORPHAN_WINDOW, GC_ORPHAN_WINDOW_PG),
            &[
                ms(cutoff),
                SqlValue::Int(due),
                SqlValue::Int(id),
                SqlValue::Int(i64::from(scan)),
            ],
        )
        .await?;
    let read = rows.len();
    let mut out = Vec::new();
    let mut next = OrphanCursor::Rest(now.plus_ms(ORPHAN_REST_MS).0);
    for (i, row) in rows.into_iter().enumerate() {
        let mut r = Cols::new(row);
        let row = GcRow {
            id: r.num()?,
            extent_id: ExtentId::new(r.text()?),
            action: GcAction::DeleteSafety,
            due_at: UnixMs(r.num()?),
            done_at: None,
        };
        let orphan = r.num::<i64>()? != 0;
        let at = OrphanCursor::At(row.due_at.0, row.id);
        if orphan {
            out.push(row);
        }
        let full = out.len() >= limit as usize;
        if read >= scan as usize || (full && i + 1 < read) {
            next = at;
        }
        if full {
            break;
        }
    }
    c.sql
        .exec(SET_GC_ORPHAN_CURSOR, &[text(&next.encode())])
        .await?;
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Clean(i64),
    Marked(i64),
}

impl Verdict {
    fn key(bucket: &str) -> String {
        format!("orphans:bucket:{bucket}")
    }

    fn parse(v: &str) -> Option<Verdict> {
        let (what, at) = v.split_once(':')?;
        let at = at.parse::<i64>().ok()?;
        match what {
            "clean" => Some(Verdict::Clean(at)),
            "marked" => Some(Verdict::Marked(at)),
            _ => None,
        }
    }

    fn encode(self) -> String {
        match self {
            Verdict::Clean(at) => format!("clean:{at}"),
            Verdict::Marked(at) => format!("marked:{at}"),
        }
    }
}

pub(super) async fn gc_orphan_claim<S: Sql>(
    c: &SqlCatalog<S>,
    rows: &[GcRow],
    now: UnixMs,
    cutoff: UnixMs,
) -> (Vec<bool>, Result<()>) {
    let mut granted = vec![false; rows.len()];
    let claimed = orphan_claims(c, rows, now, cutoff, &mut granted).await;
    (granted, claimed)
}

async fn orphan_claims<S: Sql>(
    c: &SqlCatalog<S>,
    rows: &[GcRow],
    now: UnixMs,
    cutoff: UnixMs,
    granted: &mut [bool],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = rows.iter().map(|r| r.extent_id.as_str()).collect();
    let ids = serde_json::to_string(&ids)
        .map_err(|_| BridgeError::Sql("gc_orphan_claim: encode".into()))?;
    let found = c
        .sql
        .query(
            c.sql
                .dialect()
                .pick(ORPHAN_CLAIM_INPUTS, ORPHAN_CLAIM_INPUTS_PG),
            &[text(&ids)],
        )
        .await?;
    let mut hint: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut verdicts: BTreeMap<String, Verdict> = BTreeMap::new();
    for row in found {
        let mut r = Cols::new(row);
        let (id, bucket, known) = (r.text()?, r.text()?, r.num::<i64>()? != 0);
        if let Some(verdict) = r.opt_text()?.as_deref().and_then(Verdict::parse) {
            verdicts.insert(bucket.clone(), verdict);
        }
        hint.insert(id, (!known).then_some(bucket));
    }
    let mut groups: BTreeMap<Option<&str>, Vec<usize>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        if let Some(bucket) = hint.get(row.extent_id.as_str()) {
            groups.entry(bucket.as_deref()).or_default().push(i);
        }
    }
    let fresh = now.plus_ms(-ORPHAN_VERDICT_MS).0;
    let young = |at: i64| fresh < at && at <= now.0;
    let replay_guards = || vec![guard_no_replay(), (GUARD_NO_REPLAY_SINCE, vec![ms(cutoff)])];
    let mut failed: Option<BridgeError> = None;
    for (bucket, members) in groups {
        let mut stmts: Vec<Stmt> = replay_guards();
        if let Some(bucket) = bucket {
            let row = Verdict::key(bucket);
            match verdicts.get(bucket) {
                Some(Verdict::Marked(at)) if young(*at) => continue,
                Some(Verdict::Clean(at)) if young(*at) => {}
                _ => {
                    let mut ask = replay_guards();
                    ask.push((
                        BUCKET_VERDICT,
                        vec![
                            text(&row),
                            text(bucket),
                            text(&Verdict::Marked(now.0).encode()),
                            text(&Verdict::Clean(now.0).encode()),
                        ],
                    ));
                    match c.sql.batch(ask).await {
                        Ok(_) => {}
                        Err(BridgeError::GuardFailed) => continue,
                        Err(e) => {
                            failed.get_or_insert(e);
                            continue;
                        }
                    }
                }
            }
            stmts.push((
                c.sql
                    .dialect()
                    .pick(GUARD_BUCKET_FOUND_CLEAN, GUARD_BUCKET_FOUND_CLEAN_PG),
                vec![text(&row), SqlValue::Int(fresh)],
            ));
        }
        let guards = stmts.len();
        for i in &members {
            let row = &rows[*i];
            let mut params = vec![
                text(row.extent_id.as_str()),
                SqlValue::Int(row.id),
                ms(cutoff),
            ];
            stmts.push(match bucket {
                None => (CLAIM_OF_UPLOAD, params),
                Some(bucket) => {
                    params.push(text(bucket));
                    (CLAIM_IN_BUCKET, params)
                }
            });
        }
        let changed = match c.sql.batch(stmts).await {
            Ok(changed) => changed,
            Err(BridgeError::GuardFailed) => continue,
            Err(e) => {
                failed.get_or_insert(e);
                continue;
            }
        };
        for (i, n) in members.iter().zip(changed.iter().skip(guards)) {
            granted[*i] = *n != 0;
        }
    }
    failed.map_or(Ok(()), Err)
}

pub(super) async fn gc_orphan_done<S: Sql>(c: &SqlCatalog<S>, id: i64, now: UnixMs) -> Result<()> {
    c.sql
        .exec(MARK_ORPHAN_DONE, &[SqlValue::Int(id), ms(now)])
        .await?;
    Ok(())
}

// Match SQLite's integer cast: take the decimal prefix, discard leading
// zeroes before the overflow check, and saturate positive overflow.
const GUARD_BUCKET_FOUND_CLEAN_PG: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
       (SELECT 1 FROM scan_cursors \
          CROSS JOIN LATERAL (SELECT ltrim(substring(v from '^clean:([0-9]+)'), '0') AS digits) d \
          WHERE k = ?1 AND v ~ '^clean:[0-9]' AND CASE \
            WHEN d.digits = '' THEN 0 \
            WHEN length(d.digits) > 19 OR (length(d.digits) = 19 \
              AND d.digits COLLATE \"C\" > '9223372036854775807') THEN 9223372036854775807 \
            ELSE d.digits::bigint END > ?2)";

const GC_DUE: &str = "SELECT gc.id, gc.extent_id, gc.action, gc.due_at FROM gc \
             WHERE gc.done_at IS NULL AND gc.due_at <= ?1 \
               AND (?2 = 0 OR EXISTS (SELECT 1 FROM extents e JOIN buckets b ON b.id = e.bucket_id \
                    WHERE e.id = gc.extent_id AND b.disposable = 1)) \
             ORDER BY gc.due_at, gc.id LIMIT ?3";

const MARK_KEY_GC_DONE: &str = "UPDATE gc SET done_at = ?2 WHERE id = ?1 AND done_at IS NULL";

const GC_OPEN_QUERY: &str = concat!("SELECT ", open_row!(), " AND NOT ", in_use!());

pub(super) const CLEAR_DELETED_CACHE: &str =
    "UPDATE extents SET hot_cache_bytes = 0, evict_seq = evict_seq + 1 \
                         WHERE id = ?1 AND hot_cache_bytes > 0";

const SHRED_KEY: &str = "UPDATE extents SET wrapped_file_key = NULL WHERE id = ?1";

const DROP_ARTICLES: &str = "DELETE FROM articles WHERE extent_id = ?1";

const GUARD_GC_OPEN: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT ",
    open_row!(),
    " OR ",
    in_use!()
);

const DROP_PLAN: &str = "UPDATE extents SET plan = NULL, parity = NULL, parity_count = NULL \
                     WHERE id = ?1 AND ?2 = 'drop_articles_meta'";

const DEFER_GC: &str =
    "UPDATE gc SET due_at = ?4 WHERE id = ?2 AND extent_id = ?1 AND action = ?3 \
                   AND done_at IS NULL";

const DELETE_GC_SAFETY: &str =
    "UPDATE extents SET safety_state = 'deleted', hot_safety_bytes = 0, \
                   evict_seq = evict_seq + 1 \
                 WHERE id = (SELECT extent_id FROM gc \
                 WHERE id = ?1 AND action = 'delete_safety' AND done_at IS NULL)";

const MARK_SAFETY_GC_DONE: &str = "UPDATE gc SET done_at = ?2 WHERE id = ?1 AND done_at IS NULL";

const GC_ORPHAN_CURSOR: &str = "SELECT v FROM scan_cursors WHERE k = 'orphans'";

macro_rules! gc_orphan_window {
    ($orphan:expr) => {
        concat!(
            "SELECT w.id, w.extent_id, w.due_at, \
                   (w.action = 'delete_safety' AND ",
            $orphan,
            ") FROM (SELECT id, extent_id, action, due_at FROM \
                   (SELECT id, extent_id, action, due_at FROM gc \
                     WHERE done_at IS NULL AND due_at = ?2 AND id > ?3 AND due_at <= ?1 \
                     ORDER BY id LIMIT ?4) \
                  UNION ALL SELECT id, extent_id, action, due_at FROM \
                   (SELECT id, extent_id, action, due_at FROM gc \
                     WHERE done_at IS NULL AND due_at > ?2 AND due_at <= ?1 \
                     ORDER BY due_at, id LIMIT ?4) \
                  ORDER BY due_at, id LIMIT ?4) w \
                 ORDER BY w.due_at, w.id"
        )
    };
}

const GC_ORPHAN_WINDOW: &str = gc_orphan_window!(orphan!("w.extent_id"));

// Projected EXISTS checks can become hashed subplans over every reference
// in the catalogue. Scalar, correlated one-row probes only consult the
// current candidate. The claim batch still rechecks the original guards.
pub(super) const GC_ORPHAN_WINDOW_PG: &str = gc_orphan_window!(
    "((SELECT 1 FROM extents oe WHERE oe.id = w.extent_id \
      AND oe.state = 'staged' AND oe.generation_id IS NULL \
      AND oe.safety_state IN ('held', 'deleted')) IS NOT NULL \
      AND (SELECT 1 FROM generation_extents og WHERE og.extent_id = w.extent_id LIMIT 1) IS NULL \
      AND (SELECT 1 FROM upload_parts pr JOIN uploads pu ON pu.id = pr.upload_id \
           WHERE pr.extent_id = w.extent_id AND pu.state = 'open' LIMIT 1) IS NULL \
      AND (SELECT 1 FROM upload_part_extents px JOIN uploads pu ON pu.id = px.upload_id \
           WHERE px.extent_id = w.extent_id AND pu.state = 'open' LIMIT 1) IS NULL)"
);

const SET_GC_ORPHAN_CURSOR: &str = "INSERT INTO scan_cursors(k, v) VALUES ('orphans', ?1) \
             ON CONFLICT(k) DO UPDATE SET v = excluded.v";

const MARK_ORPHAN_DONE: &str =
    "UPDATE gc SET done_at = ?2 WHERE id = ?1 AND action = 'delete_safety' \
               AND done_at IS NULL AND EXISTS \
               (SELECT 1 FROM extents de WHERE de.id = gc.extent_id \
                  AND de.safety_state = 'deleted')";

const ORPHAN_CLAIM_INPUTS: &str = "SELECT e.id, e.bucket_id, \
               EXISTS (SELECT 1 FROM upload_parts kp WHERE kp.extent_id = e.id), \
               (SELECT v FROM scan_cursors WHERE k = 'orphans:bucket:' || e.bucket_id) \
             FROM extents e WHERE e.id IN (SELECT value FROM json_each(?1))";

const ORPHAN_CLAIM_INPUTS_PG: &str = "SELECT e.id, e.bucket_id, \
               EXISTS (SELECT 1 FROM upload_parts kp WHERE kp.extent_id = e.id), \
               (SELECT v FROM scan_cursors WHERE k = 'orphans:bucket:' || e.bucket_id) \
             FROM extents e WHERE e.id IN (SELECT value FROM jsonb_array_elements_text(?1::jsonb) AS j(value))";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    const I: SqlValue = SqlValue::Int(0);
    const T: SqlValue = SqlValue::Text(String::new());
    vec![
        (BUCKET_VERDICT.to_owned(), vec![T, T, T, T]),
        (GUARD_NO_REPLAY_SINCE.to_owned(), vec![I]),
        (CLAIM_OF_UPLOAD.to_owned(), vec![T, I, I]),
        (CLAIM_IN_BUCKET.to_owned(), vec![T, I, I, T]),
        (GUARD_BUCKET_FOUND_CLEAN_PG.to_owned(), vec![T, I]),
        (GC_DUE.to_owned(), vec![I, I, I]),
        (ENQUEUE_SCRUB_SAFETY.to_owned(), vec![T, I]),
        (MARK_KEY_GC_DONE.to_owned(), vec![I, I]),
        (GC_OPEN_QUERY.to_owned(), vec![T, I, T]),
        (CLEAR_DELETED_CACHE.to_owned(), vec![T]),
        (SHRED_KEY.to_owned(), vec![T]),
        (DROP_ARTICLES.to_owned(), vec![T]),
        (GUARD_GC_OPEN.to_owned(), vec![T, I, T]),
        (DROP_PLAN.to_owned(), vec![T, T]),
        (DEFER_GC.to_owned(), vec![T, I, T, I]),
        (DELETE_GC_SAFETY.to_owned(), vec![I]),
        (MARK_SAFETY_GC_DONE.to_owned(), vec![I, I]),
        (GC_ORPHAN_CURSOR.to_owned(), vec![]),
        (GC_ORPHAN_WINDOW_PG.to_owned(), vec![I, I, I, I]),
        (SET_GC_ORPHAN_CURSOR.to_owned(), vec![T]),
        (MARK_ORPHAN_DONE.to_owned(), vec![I, I]),
        (ORPHAN_CLAIM_INPUTS_PG.to_owned(), vec![T]),
        (DROPPED_PARTS_PG.to_owned(), vec![T]),
    ]
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::GUARD_BUCKET_FOUND_CLEAN;
    use rusqlite::{params, Connection};

    #[test]
    fn bucket_verdict_uses_strict_saturating_decimal_prefix() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE scan_cursors (k TEXT PRIMARY KEY, v TEXT NOT NULL);\
             CREATE TABLE tx_guard (ok INTEGER NOT NULL CHECK (ok = 1));",
        )
        .unwrap();
        for (value, cutoff, allowed) in verdict_cases() {
            db.execute(
                "INSERT OR REPLACE INTO scan_cursors VALUES ('bucket', ?1)",
                [value],
            )
            .unwrap();
            let result = db.execute(GUARD_BUCKET_FOUND_CLEAN, params!["bucket", cutoff]);
            if allowed {
                assert_eq!(result.unwrap(), 0, "{value} at {cutoff}");
            } else {
                assert_eq!(
                    result.unwrap_err().sqlite_error_code(),
                    Some(rusqlite::ErrorCode::ConstraintViolation),
                    "{value} at {cutoff}"
                );
            }
        }
    }

    fn verdict_cases() -> impl Iterator<Item = (&'static str, i64, bool)> {
        [
            ("clean:123", Some(123)),
            ("clean:123x", Some(123)),
            ("clean:", None),
            ("clean:0000000000000000001", Some(1)),
            ("clean:00000000000000000001", Some(1)),
            ("clean:000000000000000000000123", Some(123)),
            (
                "clean:00000000000000000000009223372036854775807",
                Some(i64::MAX),
            ),
            ("clean:9223372036854775808", Some(i64::MAX)),
            ("clean:99999999999999999999", Some(i64::MAX)),
            ("dirty", None),
            ("clean:0", Some(0)),
            ("clean:-5", None),
            ("clean: 5", None),
            ("clean:+5", None),
            ("clean:12.9", Some(12)),
            ("clean:1e5", Some(1)),
            ("CLEAN:5", None),
            ("clean:١", None),
            ("clean:0000x", Some(0)),
        ]
        .into_iter()
        .flat_map(|(value, parsed)| {
            [-1, 0, 1, 11, 122, 123, i64::MAX - 1, i64::MAX]
                .into_iter()
                .map(move |cutoff| (value, cutoff, parsed.is_some_and(|time| time > cutoff)))
        })
    }

    #[cfg(all(feature = "pg-test-record", feature = "testkit-pg"))]
    #[tokio::test]
    async fn postgres_bucket_verdict_matches_sqlite_cases() {
        use crate::gate::pg_background_fixture as pg;
        let Some(mut db) = pg::connect().await else {
            return;
        };
        let mut tx = pg::transaction(&mut db).await;
        let guard = pg::sql(super::GUARD_BUCKET_FOUND_CLEAN_PG);
        for (value, cutoff, allowed) in verdict_cases() {
            let case = tx.transaction().await.unwrap();
            case.execute("INSERT INTO scan_cursors VALUES ('bucket', $1)", &[&value])
                .await
                .unwrap();
            let result = case.execute(&guard, &[&"bucket", &cutoff]).await;
            if allowed {
                assert_eq!(result.unwrap(), 0, "{value} at {cutoff}");
            } else {
                let Err(error) = result else {
                    panic!("{value} at {cutoff} should be refused");
                };
                assert_eq!(
                    error.as_db_error().and_then(|e| e.constraint()),
                    Some("tx_guard_ok"),
                    "{value} at {cutoff}: {error:?}"
                );
            }
            case.rollback().await.unwrap();
        }
        tx.rollback().await.unwrap();
    }
}
