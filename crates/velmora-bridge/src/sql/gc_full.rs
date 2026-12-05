use crate::gc_full::{Claim, ExtentEvidence, Position, Reference, MAX_REFERENCES, WINDOW};
use crate::ports::{Sql, SqlValue};
use crate::types::{
    BridgeError, BucketId, ExtentId, GcAction, GcRow, GenerationId, GenerationState, Result, UnixMs,
};

use super::gc::CLEAR_DELETED_CACHE;
use super::objects::{ms, text, uint, Cols};
use super::SqlCatalog;

pub(super) async fn window<S: Sql>(
    c: &SqlCatalog<S>,
    (due_at, id): Position,
    cutoff: UnixMs,
    limit: u32,
) -> Result<Vec<GcRow>> {
    c.sql
        .query(
            WINDOW_SQL,
            &[
                SqlValue::Int(due_at),
                SqlValue::Int(id),
                ms(cutoff),
                SqlValue::Int(i64::from(limit.min(WINDOW))),
            ],
        )
        .await?
        .into_iter()
        .map(|row| {
            let mut r = Cols::new(row);
            Ok(GcRow {
                id: r.num()?,
                extent_id: ExtentId::new(r.text()?),
                action: r.parsed(GcAction::parse)?,
                due_at: r.ms()?,
                done_at: None,
            })
        })
        .collect()
}

pub(super) async fn references<S: Sql>(
    c: &SqlCatalog<S>,
    extent: &ExtentId,
) -> Result<Option<ExtentEvidence>> {
    let params = [text(extent.as_str())];
    let extent_rows = c.sql.query(EXTENT, &params).await?;
    let Some(row) = extent_rows.into_iter().next() else {
        return Ok(None);
    };
    let mut r = Cols::new(row);
    let origin = r.opt_text()?.map(GenerationId::new);
    let open_upload = r.num::<i64>()? != 0;
    let refs = c
        .sql
        .query(
            c.sql.dialect().pick(REFERENCES, REFERENCES_PG),
            &[params[0].clone(), ref_limit()],
        )
        .await?;
    let references = refs
        .into_iter()
        .map(|row| {
            let mut r = Cols::new(row);
            Ok(Reference {
                generation: GenerationId::new(r.text()?),
                bucket: BucketId::new(r.text()?),
                key: r.text()?,
                state: r.parsed(GenerationState::parse)?,
                created_at: r.ms()?,
                retired_at: r.opt_ms()?,
                deleted_by: r.opt_text()?.map(GenerationId::new),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Some(ExtentEvidence {
        origin,
        open_upload,
        references,
    }))
}

pub(super) async fn replay_blocks<S: Sql>(c: &SqlCatalog<S>, cutoff: UnixMs) -> Result<bool> {
    Ok(!c.sql.query(REPLAY_BLOCKS, &[ms(cutoff)]).await?.is_empty())
}

pub(super) async fn unpublished<S: Sql>(c: &SqlCatalog<S>) -> Result<bool> {
    Ok(!c.sql.query(UNPUBLISHED, &[]).await?.is_empty())
}

pub(super) async fn versioning<S: Sql>(c: &SqlCatalog<S>) -> Result<bool> {
    Ok(c.sql.supports_bucket_versioning() && !c.sql.query(VERSIONING, &[]).await?.is_empty())
}

pub(super) async fn cursor<S: Sql>(c: &SqlCatalog<S>) -> Result<Option<String>> {
    c.sql
        .query(CURSOR, &[])
        .await?
        .into_iter()
        .next()
        .map(|row| Cols::new(row).text())
        .transpose()
}

pub(super) async fn save_cursor<S: Sql>(
    c: &SqlCatalog<S>,
    previous: Option<&str>,
    next: &str,
) -> Result<bool> {
    // Duplicate deliveries can finish out of order. An older delivery
    // must not move the cursor back over the newer one's progress.
    let updated = match previous {
        Some(prev) => {
            c.sql
                .exec(ADVANCE_CURSOR, &[text(prev), text(next)])
                .await?
        }
        None => c.sql.exec(INSERT_CURSOR, &[text(next)]).await?,
    };
    Ok(updated != 0)
}

pub(super) async fn claim<S: Sql>(
    c: &SqlCatalog<S>,
    claims: &[Claim],
    cutoff: UnixMs,
    stamp: Option<u64>,
) -> Result<()> {
    let mut statements = vec![
        (GUARD_REPLAY, vec![ms(cutoff), uint(stamp.unwrap_or(0))?]),
        (GUARD_UNPUBLISHED, vec![]),
    ];
    if c.sql.supports_bucket_versioning() {
        statements.push((GUARD_VERSIONING, vec![]));
    }
    for Claim { row, references } in claims {
        if references.is_empty() || references.len() > MAX_REFERENCES as usize {
            return Err(BridgeError::GuardFailed);
        }
        let extent = || text(row.extent_id.as_str());
        statements.push((
            GUARD_CANDIDATE,
            vec![
                extent(),
                SqlValue::Int(row.id),
                text(row.action.as_str()),
                ms(row.due_at),
                ms(cutoff),
                ref_limit(),
                SqlValue::Int(references.len() as i64),
            ],
        ));
        for (generation, retired_at) in references {
            statements.push((
                GUARD_REFERENCE,
                vec![
                    extent(),
                    text(generation.as_str()),
                    ms(*retired_at),
                    ms(cutoff),
                ],
            ));
        }
        if row.action == GcAction::DeleteCache {
            statements.push((CLEAR_DELETED_CACHE, vec![extent()]));
        }
    }
    c.sql.batch(statements).await?;
    Ok(())
}

fn ref_limit() -> SqlValue {
    SqlValue::Int(i64::from(MAX_REFERENCES + 1))
}

const WINDOW_SQL: &str = "SELECT id, extent_id, action, due_at FROM gc \
    WHERE done_at IS NULL AND (due_at, id) > (?1, ?2) AND due_at <= ?3 \
      AND (action = 'delete_cache' OR action = 'delete_safety') \
    ORDER BY due_at, id LIMIT ?4";

const EXTENT: &str = concat!(
    "SELECT generation_id, ",
    part_ref!("?1"),
    " FROM extents WHERE id = ?1"
);

// Limit the number of extent references before joining generations, so
// a heavily copied extent never turns a report page into an open scan.
macro_rules! reference_rows {
    ($tombstone:literal) => {
        concat!(
            "SELECT g.id, g.bucket_id, g.key, g.state, g.created_at, \
        g.retired_at, ",
            $tombstone,
            " FROM (SELECT generation_id FROM generation_extents \
        WHERE extent_id = ?1 LIMIT ?2) AS refs JOIN generations g ON g.id = refs.generation_id"
        )
    };
}
const REFERENCES: &str = reference_rows!("NULL");
const REFERENCES_PG: &str = reference_rows!("g.deleted_by");

macro_rules! active_restore {
    () => {
        "SELECT 1 FROM restore_state WHERE id = 1 \
           AND (state <> 'complete' OR COALESCE(finished_at, started_at) > ?1)"
    };
}
const REPLAY_BLOCKS: &str = active_restore!();
const GUARD_REPLAY: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (",
    active_restore!(),
    ") \
      OR EXISTS (SELECT 1 FROM rollback_stamp WHERE id = 1 AND rolled_back_at IS NOT NULL) \
      OR COALESCE((SELECT counter FROM rollback_stamp WHERE id = 1), 0) < ?2"
);
macro_rules! unpublished_sql {
    () => {
        "SELECT 1 FROM key_floors WHERE unpublished <> 0 LIMIT 1"
    };
}
const UNPUBLISHED: &str = unpublished_sql!();
const GUARD_UNPUBLISHED: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (",
    unpublished_sql!(),
    ")"
);

macro_rules! versioning_sql {
    () => {
        "SELECT 1 FROM bucket_versioning LIMIT 1"
    };
}
const VERSIONING: &str = versioning_sql!();
const GUARD_VERSIONING: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (",
    versioning_sql!(),
    ")"
);

const GUARD_CANDIDATE: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS ( \
       SELECT 1 FROM gc WHERE id = ?2 AND extent_id = ?1 AND action = ?3 \
        AND action IN ('delete_cache', 'delete_safety') AND done_at IS NULL \
        AND due_at = ?4 AND due_at > 0 AND due_at <= ?5) OR ",
    part_ref!("?1"),
    " OR NOT EXISTS (SELECT 1 FROM extents e JOIN generation_extents ge \
          ON ge.generation_id = e.generation_id AND ge.extent_id = e.id WHERE e.id = ?1) \
      OR (SELECT COUNT(*) FROM (SELECT 1 FROM generation_extents WHERE extent_id = ?1 \
                                LIMIT ?6) AS refs) <> ?7"
);

const GUARD_REFERENCE: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS ( \
    SELECT 1 FROM generations g JOIN generation_extents ge ON ge.generation_id = g.id \
     WHERE g.id = ?2 AND ge.extent_id = ?1 AND g.state = 'deleted' \
        AND g.retired_at = ?3 AND g.retired_at >= g.created_at \
        AND g.retired_at > 0 AND g.retired_at <= ?4)";

const CURSOR: &str = "SELECT v FROM scan_cursors WHERE k = 'gc-full'";
const ADVANCE_CURSOR: &str = "UPDATE scan_cursors SET v = ?2 WHERE k = 'gc-full' AND v = ?1";
const INSERT_CURSOR: &str = "INSERT INTO scan_cursors(k, v) VALUES ('gc-full', ?1) \
    ON CONFLICT(k) DO NOTHING";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    const I: SqlValue = SqlValue::Int(0);
    const T: SqlValue = SqlValue::Text(String::new());
    [
        (WINDOW_SQL, vec![I, I, I, I]),
        (EXTENT, vec![T]),
        (REFERENCES_PG, vec![T, I]),
        (REPLAY_BLOCKS, vec![I]),
        (GUARD_REPLAY, vec![I, I]),
        (UNPUBLISHED, vec![]),
        (GUARD_UNPUBLISHED, vec![]),
        (VERSIONING, vec![]),
        (GUARD_VERSIONING, vec![]),
        (GUARD_CANDIDATE, vec![T, I, T, I, I, I, I]),
        (GUARD_REFERENCE, vec![T, T, I, I]),
        (CURSOR, vec![]),
        (ADVANCE_CURSOR, vec![T, T]),
        (INSERT_CURSOR, vec![T]),
    ]
    .into_iter()
    .map(|(sql, args)| (sql.to_owned(), args))
    .collect()
}
