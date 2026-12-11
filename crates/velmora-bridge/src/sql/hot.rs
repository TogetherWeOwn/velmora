use super::uploads::{int, ms, text, Cols};
use super::SqlCatalog;
use crate::ports::{Sql, SqlValue};
use crate::types::{
    EvictCandidate, EvictCursor, EvictRule, EvictWindow, ExtentId, HotStats, Result, UnixMs,
};

macro_rules! pinned {
    () => {
        "safety_state IN ('held', 'releasing')"
    };
}

macro_rules! evictable {
    () => {
        "(hot_cache_bytes > 0 \
          OR (hot_safety_bytes > 0 AND safety_state NOT IN ('held', 'releasing')))"
    };
}

macro_rules! evictable_bytes {
    () => {
        "hot_cache_bytes + CASE WHEN safety_state IN ('held', 'releasing') \
                                THEN 0 ELSE hot_safety_bytes END"
    };
}

async fn total<S: Sql>(c: &SqlCatalog<S>, sql: &str) -> Result<(u64, u64)> {
    let rows = c.sql.query(sql, &[]).await?;
    match rows.into_iter().next() {
        Some(row) => {
            let mut r = Cols::new(row);
            Ok((r.num()?, r.num()?))
        }
        None => Ok((0, 0)),
    }
}

const EVICTABLE_TOTAL: &str = concat!(
    "SELECT COALESCE(SUM(",
    evictable_bytes!(),
    "), 0), COUNT(*) FROM extents WHERE ",
    evictable!()
);
const PINNED_TOTAL: &str = concat!(
    "SELECT COALESCE(SUM(cipher_size), 0), COUNT(*) FROM extents WHERE ",
    pinned!()
);
const CANDIDATES: &str = concat!(
    "SELECT id, hot_safety_bytes, hot_cache_bytes, evict_seq, ",
    pinned!(),
    " FROM extents WHERE ",
    evictable!(),
    " ORDER BY last_read_at, id LIMIT ?1"
);

// A scalar subquery with LIMIT 1, not EXISTS: PostgreSQL may turn an
// EXISTS into one hashed pass over all of `scrub_copies`; this stays one
// key lookup per row on both engines.
macro_rules! scrub_loss_on_record {
    ($x:literal, $labels:literal) => {
        concat!(
            "(SELECT 1 FROM scrub_copies s WHERE s.extent_id = ",
            $x,
            " AND s.backbone IN (SELECT ",
            $labels,
            ") AND (s.stat_loss_at IS NOT NULL OR s.full_loss_at IS NOT NULL) LIMIT 1) IS NOT NULL"
        )
    };
}

macro_rules! evict_window {
    ($loss:expr, $keyset:literal, $order:literal) => {
        concat!(
            "SELECT id, hot_safety_bytes, hot_cache_bytes, evict_seq, ",
            pinned!(),
            " AS pinned, last_read_at, release_evidence, plan_rev, safety_state, ",
            $loss,
            " FROM extents WHERE ",
            evictable!(),
            $keyset,
            " ORDER BY ",
            $order,
            " LIMIT ?1"
        )
    };
}
macro_rules! loss_flag {
    ($labels:literal) => {
        concat!(
            "CASE WHEN ",
            scrub_loss_on_record!("extents.id", $labels),
            " THEN 1 ELSE 0 END"
        )
    };
}
pub const EVICT_WINDOW: &str = evict_window!("0", "", "last_read_at, id");
pub const EVICT_WINDOW_AFTER: &str = evict_window!(
    "0",
    " AND (last_read_at, id) > (?2, ?3)",
    "last_read_at, id"
);
pub const EVICT_WINDOW_SCRUB: &str = evict_window!(
    loss_flag!("value FROM json_each(?2)"),
    "",
    "last_read_at, id"
);
pub const EVICT_WINDOW_SCRUB_AFTER: &str = evict_window!(
    loss_flag!("value FROM json_each(?4)"),
    " AND (last_read_at, id) > (?2, ?3)",
    "last_read_at, id"
);
pub const EVICT_WINDOW_PG: &str = evict_window!("0", "", "last_read_at ASC NULLS FIRST, id");
pub const EVICT_WINDOW_AFTER_PG: &str = evict_window!(
    "0",
    " AND (last_read_at, id) > (?2, ?3)",
    "last_read_at ASC NULLS FIRST, id"
);
pub const EVICT_WINDOW_SCRUB_PG: &str = evict_window!(
    loss_flag!("jsonb_array_elements_text(CAST(?2 AS jsonb))"),
    "",
    "last_read_at ASC NULLS FIRST, id"
);
pub const EVICT_WINDOW_SCRUB_AFTER_PG: &str = evict_window!(
    loss_flag!("jsonb_array_elements_text(CAST(?4 AS jsonb))"),
    " AND (last_read_at, id) > (?2, ?3)",
    "last_read_at ASC NULLS FIRST, id"
);

const WATCH_SOON: &str = "UPDATE extents SET scrub_next_at = ?2 \
    WHERE id = ?1 AND scrub_next_at IS NULL AND safety_state = 'released'";

const EXTENT_CIPHER: &str =
    "SELECT bucket_id, cipher_size, cipher_sha256, safety_state FROM extents WHERE id = ?1";

const EVICT_PROMOTED: &str = "UPDATE extents SET hot_safety_bytes = cipher_size, \
    evict_seq = evict_seq + 1 \
    WHERE id = ?1 AND evict_seq = ?2 AND safety_state = 'released' \
      AND hot_safety_bytes IN (0, cipher_size)";

const SAFETY_WRITTEN: &str = "UPDATE extents SET hot_safety_bytes = cipher_size, \
    evict_seq = evict_seq + 1 \
    WHERE id = ?1 AND safety_state = 'released' AND hot_safety_bytes IN (0, cipher_size)";

const EVICT_RULE_SEEN: &str = "SELECT v FROM scan_cursors WHERE k = 'evict-rule'";
const SET_EVICT_RULE_SEEN: &str =
    "INSERT OR REPLACE INTO scan_cursors(k, v) VALUES ('evict-rule', ?1)";
const SET_EVICT_RULE_SEEN_PG: &str = "INSERT INTO scan_cursors(k, v) VALUES ('evict-rule', ?1) \
    ON CONFLICT (k) DO UPDATE SET v = excluded.v";

macro_rules! evict_point {
    ($loss:expr) => {
        concat!(
            "SELECT evict_seq, ",
            pinned!(),
            " AS pinned, release_evidence, plan_rev, ",
            $loss,
            ", bucket_id, cipher_size, cipher_sha256 FROM extents WHERE id = ?1"
        )
    };
}
const EVICT_POINT: &str = evict_point!("0");
const EVICT_POINT_SCRUB: &str = evict_point!(loss_flag!("value FROM json_each(?2)"));
const EVICT_POINT_SCRUB_PG: &str =
    evict_point!(loss_flag!("jsonb_array_elements_text(CAST(?2 AS jsonb))"));

const EVICT_CURSOR: &str = "SELECT v FROM scan_cursors WHERE k = 'evict'";
const SET_EVICT_CURSOR: &str = "INSERT OR REPLACE INTO scan_cursors(k, v) VALUES ('evict', ?1)";
const SET_EVICT_CURSOR_PG: &str =
    "INSERT INTO scan_cursors(k, v) VALUES ('evict', ?1) ON CONFLICT (k) DO UPDATE SET v = excluded.v";

pub const INDEX_ONLY: [(&str, &str); 3] = [
    (EVICTABLE_TOTAL, "extents_evictable"),
    (CANDIDATES, "extents_evictable"),
    (PINNED_TOTAL, "extents_safety"),
];

async fn evictable<S: Sql>(c: &SqlCatalog<S>) -> Result<(u64, u64)> {
    total(c, EVICTABLE_TOTAL).await
}

pub(super) async fn evictable_bytes<S: Sql>(c: &SqlCatalog<S>) -> Result<u64> {
    Ok(evictable(c).await?.0)
}

pub(super) async fn hot_stats<S: Sql>(c: &SqlCatalog<S>) -> Result<HotStats> {
    let usage = super::usage::counters(c).await?;
    let (pinned_bytes, pinned_extents) = if usage.seeded {
        (
            u64::try_from(usage.unreleased_bytes).unwrap_or(0),
            u64::try_from(usage.extents_unreleased).unwrap_or(0),
        )
    } else {
        total(c, PINNED_TOTAL).await?
    };
    let (evictable_bytes, evictable_extents) = evictable(c).await?;
    Ok(HotStats {
        pinned_bytes,
        pinned_extents,
        evictable_bytes,
        evictable_extents,
    })
}

pub(super) async fn evict_candidates<S: Sql>(
    c: &SqlCatalog<S>,
    limit: u32,
) -> Result<Vec<EvictCandidate>> {
    let rows = c
        .sql
        .query(
            c.sql.dialect().pick(CANDIDATES, CANDIDATES_PG),
            &[SqlValue::Int(i64::from(limit))],
        )
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut r = Cols::new(row);
        out.push(EvictCandidate {
            extent: ExtentId::new(r.text()?),
            safety_bytes: r.num()?,
            cache_bytes: r.num()?,
            seq: r.num()?,
            pinned: r.num::<i64>()? != 0,
        });
    }
    Ok(out)
}

pub(super) async fn evict_window<S: Sql>(
    c: &SqlCatalog<S>,
    cursor: &EvictCursor,
    window: u32,
    take: u32,
    rule: &EvictRule,
) -> Result<EvictWindow> {
    let pg = c.sql.dialect() == crate::ports::Dialect::Postgres;
    let mut params = vec![SqlValue::Int(i64::from(window))];
    if let EvictCursor::After(read, id) = cursor {
        params.push(SqlValue::Int(*read));
        params.push(text(id));
    }
    if rule.scrub {
        params.push(labels(&rule.counting)?);
    }
    let after = matches!(cursor, EvictCursor::After(..));
    let sql = match (rule.scrub, after, pg) {
        (false, false, false) => EVICT_WINDOW,
        (false, true, false) => EVICT_WINDOW_AFTER,
        (true, false, false) => EVICT_WINDOW_SCRUB,
        (true, true, false) => EVICT_WINDOW_SCRUB_AFTER,
        (false, false, true) => EVICT_WINDOW_PG,
        (false, true, true) => EVICT_WINDOW_AFTER_PG,
        (true, false, true) => EVICT_WINDOW_SCRUB_PG,
        (true, true, true) => EVICT_WINDOW_SCRUB_AFTER_PG,
    };
    let rows = c.sql.query(sql, &params).await?;
    let full = rows.len() as u64 >= u64::from(window);
    let mut out = EvictWindow {
        rows: Vec::new(),
        next: EvictCursor::Start,
        more: full,
        unproven: Vec::new(),
    };
    let mut last = None;
    for row in rows {
        let mut r = Cols::new(row);
        let candidate = EvictCandidate {
            extent: ExtentId::new(r.text()?),
            safety_bytes: r.num()?,
            cache_bytes: r.num()?,
            seq: r.num()?,
            pinned: r.num::<i64>()? != 0,
        };
        let read: Option<i64> = r.opt_num()?;
        let evidence = r.opt_text()?;
        let plan_rev: u32 = r.num()?;
        let state = r.text()?;
        let loss = r.num::<i64>()? != 0;
        let resume = match read {
            None => EvictCursor::Start,
            Some(_) => last.clone().unwrap_or_else(|| cursor.clone()),
        };
        last = Some(EvictCursor::After(
            read.unwrap_or(i64::MIN),
            match read {
                Some(_) => candidate.extent.as_str().to_owned(),
                None => String::new(),
            },
        ));
        let may = candidate.pinned || releasable_now(evidence.as_deref(), plan_rev, loss, rule);
        if !may {
            if !candidate.pinned && !loss {
                out.unproven.push(crate::types::EvictKept {
                    row: candidate.clone(),
                    resume: resume.clone(),
                    promote: state == "released",
                });
            }
            continue;
        }
        out.rows.push(candidate);
        if out.rows.len() as u64 >= u64::from(take) {
            out.more = true;
            break;
        }
    }
    if out.more {
        out.next = last.unwrap_or(EvictCursor::Start);
    }
    Ok(out)
}

fn releasable_now(evidence: Option<&str>, plan_rev: u32, loss: bool, rule: &EvictRule) -> bool {
    !loss
        && crate::verify::evidence_releasable(
            evidence,
            plan_rev,
            &rule.counting,
            rule.required,
            rule.mode,
        )
}

pub(super) async fn evict_point<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    rule: &EvictRule,
) -> Result<Option<(u64, bool, crate::types::ExtentCipher)>> {
    let mut params = vec![text(extent.as_str())];
    let sql = if rule.scrub {
        params.push(labels(&rule.counting)?);
        c.sql
            .dialect()
            .pick(EVICT_POINT_SCRUB, EVICT_POINT_SCRUB_PG)
    } else {
        EVICT_POINT
    };
    let Some(row) = c.sql.query(sql, &params).await?.into_iter().next() else {
        return Ok(None);
    };
    let mut r = Cols::new(row);
    let seq: u64 = r.num()?;
    let pinned = r.num::<i64>()? != 0;
    let evidence = r.opt_text()?;
    let plan_rev: u32 = r.num()?;
    let loss = r.num::<i64>()? != 0;
    let may = !pinned && releasable_now(evidence.as_deref(), plan_rev, loss, rule);
    Ok(Some((seq, may, cipher_cols(&mut r)?)))
}

fn cipher_cols(r: &mut Cols) -> Result<crate::types::ExtentCipher> {
    let bucket = crate::types::BucketId::new(r.text()?);
    let size: u64 = r.num()?;
    let sha256: [u8; 32] = r.blob()?.try_into().map_err(|_| {
        crate::types::BridgeError::Sql("extent cipher_sha256 is not 32 bytes".into())
    })?;
    Ok(crate::types::ExtentCipher {
        bucket,
        size,
        sha256,
        released: false,
    })
}

pub(super) async fn extent_cipher<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
) -> Result<Option<crate::types::ExtentCipher>> {
    let Some(row) = c
        .sql
        .query(EXTENT_CIPHER, &[text(extent.as_str())])
        .await?
        .into_iter()
        .next()
    else {
        return Ok(None);
    };
    let mut r = Cols::new(row);
    let mut cipher = cipher_cols(&mut r)?;
    cipher.released = r.text()? == "released";
    Ok(Some(cipher))
}

pub(super) async fn evict_promoted<S: Sql>(c: &SqlCatalog<S>, x: &EvictCandidate) -> Result<bool> {
    let changed = c
        .sql
        .exec(EVICT_PROMOTED, &[text(x.extent.as_str()), int(x.seq)?])
        .await?;
    Ok(changed == 1)
}

pub(super) async fn scrub_watch_soon<S: Sql>(
    c: &SqlCatalog<S>,
    extents: &[ExtentId],
    at: UnixMs,
) -> Result<()> {
    for extent in extents {
        c.sql
            .exec(WATCH_SOON, &[text(extent.as_str()), ms(at)])
            .await?;
    }
    Ok(())
}

pub(super) async fn evict_cursor<S: Sql>(c: &SqlCatalog<S>) -> Result<EvictCursor> {
    let rows = c.sql.query(EVICT_CURSOR, &[]).await?;
    Ok(match rows.into_iter().next() {
        Some(row) => EvictCursor::parse(&Cols::new(row).text()?),
        None => EvictCursor::Start,
    })
}

pub(super) async fn safety_copy_written<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
) -> Result<()> {
    c.sql.exec(SAFETY_WRITTEN, &[text(extent.as_str())]).await?;
    Ok(())
}

pub(super) async fn evict_rule_seen<S: Sql>(c: &SqlCatalog<S>) -> Result<Option<String>> {
    let rows = c.sql.query(EVICT_RULE_SEEN, &[]).await?;
    match rows.into_iter().next() {
        Some(row) => Ok(Some(Cols::new(row).text()?)),
        None => Ok(None),
    }
}

pub(super) async fn set_evict_rule_seen<S: Sql>(
    c: &SqlCatalog<S>,
    fingerprint: &str,
) -> Result<()> {
    c.sql
        .exec(
            c.sql
                .dialect()
                .pick(SET_EVICT_RULE_SEEN, SET_EVICT_RULE_SEEN_PG),
            &[text(fingerprint)],
        )
        .await?;
    Ok(())
}

pub(super) async fn set_evict_cursor<S: Sql>(
    c: &SqlCatalog<S>,
    cursor: &EvictCursor,
) -> Result<()> {
    c.sql
        .exec(
            c.sql.dialect().pick(SET_EVICT_CURSOR, SET_EVICT_CURSOR_PG),
            &[text(&cursor.encode())],
        )
        .await?;
    Ok(())
}

pub(super) async fn begin_evict<S: Sql>(c: &SqlCatalog<S>, x: &EvictCandidate) -> Result<bool> {
    let sql = if x.pinned {
        BEGIN_EVICT_PINNED
    } else {
        BEGIN_EVICT_UNPINNED
    };
    let changed = c
        .sql
        .exec(
            sql,
            &[
                text(x.extent.as_str()),
                int(x.seq)?,
                int(x.safety_bytes)?,
                int(x.cache_bytes)?,
            ],
        )
        .await?;
    Ok(changed == 1)
}

const EVICT_SAFETY_STILL_OK: &str = concat!(
    "SELECT CASE WHEN ",
    pinned!(),
    " THEN 0 ELSE 1 END FROM extents WHERE id = ?1 AND evict_seq = ?2"
);
const EVICT_SAFETY_STILL_OK_SCRUB: &str = concat!(
    "SELECT CASE WHEN ",
    pinned!(),
    " OR ",
    scrub_loss_on_record!("?1", "value FROM json_each(?3)"),
    " THEN 0 ELSE 1 END FROM extents WHERE id = ?1 AND evict_seq = ?2"
);
const EVICT_SAFETY_STILL_OK_SCRUB_PG: &str = concat!(
    "SELECT CASE WHEN ",
    pinned!(),
    " OR ",
    scrub_loss_on_record!("?1", "jsonb_array_elements_text(CAST(?3 AS jsonb))"),
    " THEN 0 ELSE 1 END FROM extents WHERE id = ?1 AND evict_seq = ?2"
);

fn labels(backbones: &[String]) -> Result<SqlValue> {
    serde_json::to_string(backbones)
        .map(SqlValue::Text)
        .map_err(|_| crate::types::BridgeError::Invalid("backbone labels"))
}

pub(super) async fn evict_safety_still_ok<S: Sql>(
    c: &SqlCatalog<S>,
    x: &EvictCandidate,
    scrub: Option<&[String]>,
) -> Result<crate::types::EvictCheck> {
    use crate::types::EvictCheck;
    let mut params = vec![text(x.extent.as_str()), int(x.seq.saturating_add(1))?];
    let sql = match scrub {
        Some(backbones) => {
            params.push(labels(backbones)?);
            c.sql
                .dialect()
                .pick(EVICT_SAFETY_STILL_OK_SCRUB, EVICT_SAFETY_STILL_OK_SCRUB_PG)
        }
        None => EVICT_SAFETY_STILL_OK,
    };
    let rows = c.sql.query(sql, &params).await?;
    match rows.into_iter().next() {
        Some(row) => Ok(match Cols::new(row).num::<i64>()? {
            1 => EvictCheck::Delete,
            _ => EvictCheck::Keep,
        }),
        None => Ok(EvictCheck::Moved),
    }
}

pub(super) async fn finish_evict<S: Sql>(c: &SqlCatalog<S>, x: &EvictCandidate) -> Result<bool> {
    let sql = if x.pinned {
        FINISH_EVICT_PINNED
    } else {
        FINISH_EVICT_UNPINNED
    };
    let changed = c
        .sql
        .exec(
            sql,
            &[text(x.extent.as_str()), int(x.seq.saturating_add(1))?],
        )
        .await?;
    Ok(changed == 1)
}

pub(super) async fn record_cache_fill<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    now: UnixMs,
) -> Result<()> {
    c.sql
        .exec(RECORD_CACHE_FILL, &[text(extent.as_str()), ms(now)])
        .await?;
    Ok(())
}

pub(super) async fn touch_read<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    now: UnixMs,
    min_gap_ms: i64,
    from_cache: bool,
) -> Result<UnixMs> {
    let changed = c
        .sql
        .exec(
            TOUCH_READ,
            &[
                text(extent.as_str()),
                ms(now),
                SqlValue::Int(now.0.saturating_sub(min_gap_ms)),
                SqlValue::Int(i64::from(from_cache)),
            ],
        )
        .await?;
    if changed == 1 {
        return Ok(now);
    }
    Ok(last_read_at(c, extent).await?.unwrap_or(now))
}

pub(super) async fn last_read_at<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
) -> Result<Option<UnixMs>> {
    let rows = c.sql.query(LAST_READ_AT, &[text(extent.as_str())]).await?;
    match rows.into_iter().next() {
        Some(row) => Ok(Cols::new(row).opt_num()?.map(UnixMs)),
        None => Ok(None),
    }
}

pub(super) async fn hot_check_due<S: Sql>(
    c: &SqlCatalog<S>,
    now: UnixMs,
    every_ms: i64,
) -> Result<bool> {
    let rows = c
        .sql
        .query(
            RECENT_SWEEP,
            &[SqlValue::Int(now.0.saturating_sub(every_ms)), ms(now)],
        )
        .await?;
    Ok(rows.is_empty())
}

pub(super) async fn hot_checked<S: Sql>(c: &SqlCatalog<S>, now: UnixMs) -> Result<()> {
    c.sql
        .exec(
            c.sql.dialect().pick(RECORD_HOT_SWEEP, RECORD_HOT_SWEEP_PG),
            &[ms(now)],
        )
        .await?;
    Ok(())
}

pub(super) async fn hot_drain_set<S: Sql>(c: &SqlCatalog<S>, left: u64) -> Result<()> {
    c.sql
        .exec(
            c.sql.dialect().pick(SET_HOT_DRAIN, SET_HOT_DRAIN_PG),
            &[int(left)?],
        )
        .await?;
    Ok(())
}

pub(super) async fn hot_drain_claim<S: Sql>(c: &SqlCatalog<S>, left: u64) -> Result<bool> {
    if left == 0 {
        return Ok(false);
    }
    let changed = c.sql.exec(CLEAR_DRAIN, &[int(left)?]).await?;
    Ok(changed == 1)
}

pub(super) async fn hot_seq<S: Sql>(c: &SqlCatalog<S>, extent: &ExtentId) -> Result<u64> {
    let rows = c.sql.query(EVICTION_SEQ, &[text(extent.as_str())]).await?;
    match rows.into_iter().next() {
        Some(row) => Cols::new(row).num(),
        None => Ok(0),
    }
}

pub(super) async fn hot_forget<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    seq: u64,
    safety: bool,
    cache: bool,
) -> Result<bool> {
    let changed = c
        .sql
        .exec(
            CLEAR_HOT_IF_SEQ,
            &[
                text(extent.as_str()),
                SqlValue::Int(i64::from(safety)),
                SqlValue::Int(i64::from(cache)),
                int(seq)?,
            ],
        )
        .await?;
    Ok(changed == 1)
}

const CANDIDATES_PG: &str = concat!(
    "SELECT id, hot_safety_bytes, hot_cache_bytes, evict_seq, ",
    pinned!(),
    " FROM extents WHERE ",
    evictable!(),
    " ORDER BY last_read_at ASC NULLS FIRST, id LIMIT ?1"
);

const BEGIN_EVICT_PINNED: &str = concat!(
    "UPDATE extents SET evict_seq = evict_seq + 1 \
             WHERE id = ?1 AND evict_seq = ?2 \
               AND hot_safety_bytes = ?3 AND hot_cache_bytes = ?4 \
               AND hot_cache_bytes > 0 AND ",
    pinned!()
);

const BEGIN_EVICT_UNPINNED: &str = concat!(
    "UPDATE extents SET evict_seq = evict_seq + 1 \
             WHERE id = ?1 AND evict_seq = ?2 \
               AND hot_safety_bytes = ?3 AND hot_cache_bytes = ?4 \
               AND NOT ",
    pinned!(),
    " AND ",
    evictable!()
);

const FINISH_EVICT_PINNED: &str =
    "UPDATE extents SET hot_cache_bytes = 0, evict_seq = evict_seq + 1 \
         WHERE id = ?1 AND evict_seq = ?2";

const FINISH_EVICT_UNPINNED: &str =
    "UPDATE extents SET hot_safety_bytes = 0, hot_cache_bytes = 0, \
           evict_seq = evict_seq + 1 \
         WHERE id = ?1 AND evict_seq = ?2";

const RECORD_CACHE_FILL: &str =
    "UPDATE extents SET hot_cache_bytes = cipher_size, last_read_at = ?2, \
               evict_seq = evict_seq + 1 \
             WHERE id = ?1";

const TOUCH_READ: &str = "UPDATE extents SET last_read_at = ?2, \
               evict_seq = evict_seq + \
                 CASE WHEN ?4 = 1 AND hot_cache_bytes = 0 THEN 1 ELSE 0 END, \
               hot_cache_bytes = CASE WHEN ?4 = 1 THEN cipher_size ELSE hot_cache_bytes END \
             WHERE id = ?1 AND (last_read_at IS NULL OR last_read_at <= ?3 \
                                OR (?4 = 1 AND hot_cache_bytes = 0))";

const LAST_READ_AT: &str = "SELECT last_read_at FROM extents WHERE id = ?1";

const RECENT_SWEEP: &str = "SELECT 1 FROM meta WHERE k = 'hot_checked_at' AND v > ?1 AND v <= ?2";

const CLEAR_DRAIN: &str = "UPDATE meta SET v = 0 WHERE k = 'hot_drain_left' AND v = ?1";

const EVICTION_SEQ: &str = "SELECT evict_seq FROM extents WHERE id = ?1";

const CLEAR_HOT_IF_SEQ: &str = "UPDATE extents SET \
               hot_safety_bytes = CASE WHEN ?2 = 1 THEN 0 ELSE hot_safety_bytes END, \
               hot_cache_bytes = CASE WHEN ?3 = 1 THEN 0 ELSE hot_cache_bytes END, \
               evict_seq = evict_seq + 1 \
             WHERE id = ?1 AND evict_seq = ?4";

const RECORD_HOT_SWEEP: &str = "INSERT OR REPLACE INTO meta(k, v) VALUES ('hot_checked_at', ?1)";

const RECORD_HOT_SWEEP_PG: &str = "INSERT INTO meta(k, v) VALUES ('hot_checked_at', ?1) ON CONFLICT (k) DO UPDATE SET v = excluded.v";

const SET_HOT_DRAIN: &str = "INSERT OR REPLACE INTO meta(k, v) VALUES ('hot_drain_left', ?1)";

const SET_HOT_DRAIN_PG: &str = "INSERT INTO meta(k, v) VALUES ('hot_drain_left', ?1) ON CONFLICT (k) DO UPDATE SET v = excluded.v";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    const I: SqlValue = SqlValue::Int(0);
    const T: SqlValue = SqlValue::Text(String::new());
    vec![
        (EVICTABLE_TOTAL.to_owned(), vec![]),
        (PINNED_TOTAL.to_owned(), vec![]),
        (CANDIDATES_PG.to_owned(), vec![I]),
        (BEGIN_EVICT_PINNED.to_owned(), vec![T, I, I, I]),
        (BEGIN_EVICT_UNPINNED.to_owned(), vec![T, I, I, I]),
        (EVICT_SAFETY_STILL_OK.to_owned(), vec![T, I]),
        (EVICT_SAFETY_STILL_OK_SCRUB_PG.to_owned(), vec![T, I, T]),
        (EVICT_WINDOW_PG.to_owned(), vec![I]),
        (EVICT_WINDOW_AFTER_PG.to_owned(), vec![I, I, T]),
        (EVICT_WINDOW_SCRUB_PG.to_owned(), vec![I, T]),
        (EVICT_WINDOW_SCRUB_AFTER_PG.to_owned(), vec![I, I, T, T]),
        (WATCH_SOON.to_owned(), vec![T, I]),
        (EXTENT_CIPHER.to_owned(), vec![T]),
        (EVICT_PROMOTED.to_owned(), vec![T, I]),
        (EVICT_POINT.to_owned(), vec![T]),
        (EVICT_POINT_SCRUB_PG.to_owned(), vec![T, T]),
        (EVICT_CURSOR.to_owned(), vec![]),
        (SET_EVICT_CURSOR_PG.to_owned(), vec![T]),
        (SAFETY_WRITTEN.to_owned(), vec![T]),
        (EVICT_RULE_SEEN.to_owned(), vec![]),
        (SET_EVICT_RULE_SEEN_PG.to_owned(), vec![T]),
        (FINISH_EVICT_PINNED.to_owned(), vec![T, I]),
        (FINISH_EVICT_UNPINNED.to_owned(), vec![T, I]),
        (RECORD_CACHE_FILL.to_owned(), vec![T, I]),
        (TOUCH_READ.to_owned(), vec![T, I, I, I]),
        (LAST_READ_AT.to_owned(), vec![T]),
        (RECENT_SWEEP.to_owned(), vec![I, I]),
        (CLEAR_DRAIN.to_owned(), vec![I]),
        (EVICTION_SEQ.to_owned(), vec![T]),
        (CLEAR_HOT_IF_SEQ.to_owned(), vec![T, I, I, I]),
        (RECORD_HOT_SWEEP_PG.to_owned(), vec![I]),
        (SET_HOT_DRAIN_PG.to_owned(), vec![I]),
    ]
}
