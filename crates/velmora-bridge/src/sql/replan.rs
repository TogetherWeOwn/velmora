//! The catalogue of a replacement plan ([`crate::replan`]). Its record is a
//! row of `scan_cursors`, keyed by the extent and the revision it replaces.
//! Every write is a batch that finds the record as the caller read it, so
//! of two callers one writes.

use super::outbox::{held, unlease, ADVANCE};
use super::uploads::{guarded, int, ms, text, Cols, Stmt};
use super::SqlCatalog;
use crate::ports::{Guard, Lease, Sql, SqlValue};
use crate::replan::{PlanForm, ReplanCut, ReplanFacts, ReplanMove};
use crate::types::{BridgeError, ExtentId, GenerationId, OutboxStage, Result, SafetyState, UnixMs};

/// What a scrub's result is while the extent is pinned for its repair, as
/// the scrub's own watch of it takes them.
macro_rules! repairs {
    () => {
        "('repairing', 'stalled', 'unrecoverable')"
    };
}

const FACTS: &str = concat!(
    "SELECT o.generation_id, o.stage, o.attempts, o.last_error, o.lease_until, \
       CASE WHEN ",
    live_ref!("e.id"),
    " THEN 1 ELSE 0 END, e.safety_state, CASE WHEN e.scrub_result IN ",
    repairs!(),
    " THEN 1 ELSE 0 END, e.released_at, e.cipher_size, e.cipher_sha256, e.plan_rev, \
       e.article_count, e.plan, e.parity, e.parity_count, e.posted_at, e.reposted_at, \
       COALESCE((SELECT v FROM scan_cursors \
         WHERE k = 'replan:' || e.id || ':' || e.plan_rev), ''), \
       COALESCE((SELECT v FROM scan_cursors \
         WHERE k = 'replan:' || e.id || ':' || (e.plan_rev - 1)), '') \
       FROM extents e JOIN outbox o ON o.extent_id = e.id WHERE e.id = ?1"
);

macro_rules! passes {
    ($backbones:literal) => {
        concat!(
            "(SELECT COUNT(*) FROM verifications v WHERE v.extent_id = ?1 AND v.plan_rev = ?2 \
               AND v.kind = 'body' AND v.result = 'ok' \
               AND v.articles_ok = ?3 AND v.articles_total = ?3 \
               AND v.backbone IN (",
            $backbones,
            ") AND v.verified_at = (SELECT MAX(w.verified_at) FROM verifications w \
                 WHERE w.extent_id = v.extent_id AND w.backbone = v.backbone \
                   AND w.plan_rev = v.plan_rev))"
        )
    };
}
const PASSES: &str = concat!("SELECT ", passes!("SELECT value FROM json_each(?4)"));
const PASSES_PG: &str = concat!(
    "SELECT ",
    passes!("SELECT value FROM jsonb_array_elements_text(?4::jsonb) AS j(value)")
);
const GUARD_PASSES: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE ",
    passes!("SELECT value FROM json_each(?4)"),
    " < ?5"
);
const GUARD_PASSES_PG: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE ",
    passes!("SELECT value FROM jsonb_array_elements_text(?4::jsonb) AS j(value)"),
    " < ?5"
);

const GUARD_LEASE: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM outbox WHERE ",
    held!(),
    " AND lease_until >= ?5)"
);
const GUARD_IDLE: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM outbox \
    WHERE extent_id = ?1 AND generation_id = ?2 AND stage = ?3 \
      AND (lease_until IS NULL OR lease_until < ?4))";
const GUARD_RECORD: &str = "INSERT INTO tx_guard(ok) SELECT 0 \
    WHERE COALESCE((SELECT v FROM scan_cursors WHERE k = ?1), '') <> ?2";
const GUARD_PLAN: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM extents \
       WHERE id = ?1 AND safety_state = 'held' \
         AND plan_rev = ?2 AND plan = ?3 AND cipher_sha256 = ?4)";
const GUARD_REPAIR: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM extents \
       WHERE id = ?1 AND scrub_result IN ",
    repairs!(),
    ") OR NOT ",
    live_ref!("?1")
);

const SAVE: &str = "INSERT INTO scan_cursors(k, v) VALUES (?1, ?2) \
    ON CONFLICT(k) DO UPDATE SET v = excluded.v";
const SET_PLAN: &str = "UPDATE extents SET plan_rev = ?2, article_count = ?3, plan = ?4, \
    parity = ?5, parity_count = ?6, posted_at = ?7, reposted_at = ?8 WHERE id = ?1";
const MOVE_ROW: &str = concat!(
    "UPDATE outbox SET stage = ?3, next_at = ?4, updated_at = ?4, attempts = ?5, last_error = ?6, \
       cursor = 0, sent_at = NULL, ",
    unlease!(),
    " WHERE extent_id = ?1 AND generation_id = ?2"
);

fn key(extent: &ExtentId, rev: u32) -> SqlValue {
    text(&format!("replan:{}:{rev}", extent.as_str()))
}

fn num(v: u32) -> SqlValue {
    SqlValue::Int(i64::from(v))
}

fn labels(names: &[String]) -> Result<SqlValue> {
    let json = serde_json::to_string(names).map_err(|_| BridgeError::Invalid("backbone labels"))?;
    Ok(text(&json))
}

fn lease_and(l: &Lease, now: UnixMs) -> Result<Stmt> {
    let params = vec![
        text(l.extent.as_str()),
        text(l.generation.as_str()),
        text(l.stage.as_str()),
        int(l.token)?,
        ms(now),
    ];
    Ok((GUARD_LEASE, params))
}

fn plan_is(extent: &ExtentId, plan: &PlanForm, cipher_sha256: &[u8; 32]) -> Stmt {
    let params = vec![
        text(extent.as_str()),
        num(plan.rev),
        SqlValue::Blob(plan.packed.clone()),
        SqlValue::Blob(cipher_sha256.to_vec()),
    ];
    (GUARD_PLAN, params)
}

fn set_plan(extent: &ExtentId, plan: &PlanForm) -> Stmt {
    let time = |at: Option<i64>| at.map_or(SqlValue::Null, SqlValue::Int);
    let params = vec![
        text(extent.as_str()),
        num(plan.rev),
        num(plan.articles),
        SqlValue::Blob(plan.packed.clone()),
        plan.parity.clone().map_or(SqlValue::Null, SqlValue::Blob),
        plan.parity_articles.map_or(SqlValue::Null, num),
        time(plan.posted_at),
        time(plan.reposted_at),
    ];
    (SET_PLAN, params)
}

pub(super) async fn facts<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
) -> Result<Option<ReplanFacts>> {
    let rows = c.sql.query(FACTS, &[text(extent.as_str())]).await?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let mut r = Cols::new(row);
    let generation = GenerationId::new(r.text()?);
    let stage = r.parsed(OutboxStage::parse)?;
    let attempts = r.num()?;
    let last_error = r.opt_text()?;
    let lease_until = r.opt_num()?.map(UnixMs);
    let live = r.num::<i64>()? != 0;
    let safety_state = r.parsed(SafetyState::parse)?;
    let repairing = r.num::<i64>()? != 0;
    let released_at = r.opt_num()?.map(UnixMs);
    let cipher_size = r.num()?;
    let cipher_sha256 = r.array()?;
    let rev = r.num()?;
    let articles: Option<u32> = r.opt_num()?;
    let packed = r.opt_blob()?;
    let parity = r.opt_blob()?;
    let parity_articles = r.opt_num()?;
    let posted_at: Option<i64> = r.opt_num()?;
    let reposted_at = r.opt_num()?;
    let plan = match (articles, packed) {
        (Some(articles), Some(packed)) => Some(PlanForm {
            rev,
            articles,
            packed,
            parity,
            parity_articles,
            posted_at,
            reposted_at,
        }),
        _ => None,
    };
    Ok(Some(ReplanFacts {
        generation,
        stage,
        attempts,
        last_error,
        lease_until,
        live,
        safety_state,
        repairing,
        released_at,
        cipher_size,
        cipher_sha256,
        rev,
        plan,
        record: r.text()?,
        before: r.text()?,
    }))
}

pub(super) async fn save<S: Sql>(
    c: &SqlCatalog<S>,
    l: &Lease,
    rev: u32,
    (was, is): (&str, &str),
    now: UnixMs,
) -> Result<bool> {
    let k = key(&l.extent, rev);
    let stmts = vec![
        lease_and(l, now)?,
        (GUARD_RECORD, vec![k.clone(), text(was)]),
        (SAVE, vec![k, text(is)]),
    ];
    Ok(guarded(c, stmts).await? == Guard::Applied(()))
}

pub(super) async fn passes<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    plan: &PlanForm,
    counting: &[String],
) -> Result<u32> {
    let sql = c.sql.dialect().pick(PASSES, PASSES_PG);
    let params = [
        text(extent.as_str()),
        num(plan.rev),
        num(plan.total()),
        labels(counting)?,
    ];
    let rows = c.sql.query(sql, &params).await?;
    let row = rows.into_iter().next();
    Cols::new(row.ok_or(BridgeError::Sql("no count".into()))?).num()
}

pub(super) async fn cut_over<S: Sql>(
    c: &SqlCatalog<S>,
    l: &Lease,
    cut: &ReplanCut<'_>,
    now: UnixMs,
) -> Result<bool> {
    let k = key(&l.extent, cut.from.rev);
    let mut lease = lease_and(l, now)?.1;
    let guard = (GUARD_LEASE, lease.clone());
    lease.truncate(4);
    lease.extend([text(OutboxStage::Post.as_str()), ms(now), ms(now)]);
    let mut stmts = vec![
        guard,
        (GUARD_RECORD, vec![k.clone(), text(cut.was)]),
        plan_is(&l.extent, cut.from, cut.cipher_sha256),
    ];
    if let Some((counting, required)) = cut.proof {
        stmts.push((GUARD_REPAIR, vec![text(l.extent.as_str())]));
        stmts.push((
            c.sql.dialect().pick(GUARD_PASSES, GUARD_PASSES_PG),
            vec![
                text(l.extent.as_str()),
                num(cut.to.rev),
                num(cut.to.total()),
                labels(counting)?,
                num(required),
            ],
        ));
    }
    stmts.push(set_plan(&l.extent, cut.to));
    stmts.push((SAVE, vec![k, text(cut.is)]));
    stmts.push((ADVANCE, lease));
    Ok(guarded(c, stmts).await? == Guard::Applied(()))
}

pub(super) async fn move_row<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
    m: &ReplanMove<'_>,
    now: UnixMs,
) -> Result<bool> {
    let k = key(extent, m.rev);
    let row = || vec![text(extent.as_str()), text(m.generation.as_str())];
    let mut idle = row();
    idle.extend([text(m.from.as_str()), ms(now)]);
    let mut moved = row();
    moved.extend([
        text(m.to.as_str()),
        ms(now),
        num(m.attempts),
        m.last_error.map_or(SqlValue::Null, text),
    ]);
    let mut stmts = vec![
        (GUARD_IDLE, idle),
        (GUARD_RECORD, vec![k.clone(), text(m.was)]),
        plan_is(extent, m.plan, m.cipher_sha256),
        (GUARD_REPAIR, vec![text(extent.as_str())]),
    ];
    stmts.extend(m.restore.map(|plan| set_plan(extent, plan)));
    stmts.push((SAVE, vec![k, text(m.is)]));
    stmts.push((MOVE_ROW, moved));
    Ok(guarded(c, stmts).await? == Guard::Applied(()))
}

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (FACTS, "T"),
        (PASSES_PG, "TIIT"),
        (GUARD_PASSES_PG, "TIITI"),
        (GUARD_LEASE, "TTTII"),
        (GUARD_IDLE, "TTTI"),
        (GUARD_RECORD, "TT"),
        (GUARD_PLAN, "TIBB"),
        (GUARD_REPAIR, "T"),
        (SAVE, "TT"),
        (SET_PLAN, "TIIBBIII"),
        (MOVE_ROW, "TTTIIT"),
    ])
    .into_iter()
    .map(|(sql, params)| (sql.to_owned(), params))
    .collect()
}
