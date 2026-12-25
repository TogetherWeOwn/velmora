//! The delete of one named generation, held for a move to the copy the
//! move made. Every condition is a guard of the batch that deletes. It
//! needs `generations.deleted_by` and the versioning table, which a frozen
//! D1 schema does not have.

use super::objects::{ms, retire_in, text, Cols, Stmt, RETIRE_GENERATION_DELETED_PG};
use super::recovery::{guard_unversioned, DELETE_POINTER, GUARD_DELETE_FLOOR};
use super::replay::guard_no_replay;
use super::SqlCatalog;
use crate::ports::Sql;
use crate::types::{
    BridgeError, CompletedCopy, GenerationDelete, GenerationDeleteState, GenerationId, Result,
    UnixMs,
};

pub(super) fn enabled<S: Sql>(c: &SqlCatalog<S>) -> bool {
    c.sql.supports_bucket_versioning()
}

fn required<S: Sql>(c: &SqlCatalog<S>) -> Result<()> {
    match enabled(c) {
        true => Ok(()),
        false => Err(BridgeError::NotImplemented("generation deletes")),
    }
}

/// One statement, so the source and the copy are of one moment.
pub(super) async fn state<S: Sql>(
    c: &SqlCatalog<S>,
    d: &GenerationDelete,
) -> Result<GenerationDeleteState> {
    required(c)?;
    let mut params = vec![
        text(d.bucket.as_str()),
        text(&d.key),
        text(d.generation.as_str()),
    ];
    let sql = match &d.copy {
        None => STATE,
        Some(copy) => {
            params.extend([
                text(copy.upload.as_str()),
                text(copy.bucket.as_str()),
                text(&copy.key),
            ]);
            STATE_COPIED
        }
    };
    let row = c.sql.query(sql, &params).await?.into_iter().next();
    let row = row.ok_or_else(|| BridgeError::Sql("generation delete: no row".into()))?;
    let mut r = Cols::new(row);
    let copied = r.num::<i64>()? != 0;
    let live = r.opt_text()?.map(GenerationId::new);
    let floor = r.opt_text()?.map(GenerationId::new);
    let unrecorded = r.num::<i64>()? != 0;
    let by = r.opt_text()?.map(GenerationId::new);
    let at = r.opt_ms()?;
    Ok(GenerationDeleteState {
        copied,
        newest: live.clone().max(floor),
        live,
        deleted: by.zip(at),
        unrecorded,
    })
}

pub(super) async fn delete<S: Sql>(
    c: &SqlCatalog<S>,
    d: &GenerationDelete,
    before: &GenerationId,
    now: UnixMs,
) -> Result<bool> {
    required(c)?;
    let dialect = c.sql.dialect();
    let at = |id: &GenerationId| vec![text(d.bucket.as_str()), text(&d.key), text(id.as_str())];
    let mut stmts = vec![guard_no_replay()];
    stmts.extend(guard_unversioned(c, &d.bucket));
    if let Some(copy) = &d.copy {
        stmts.extend(guard_unversioned(c, &copy.bucket));
        stmts.push(guard_copied(copy));
    }
    stmts.push((GUARD_GENERATION, at(&d.generation)));
    // As for every delete: nothing began on the key above the tombstone.
    stmts.push((GUARD_DELETE_FLOOR, at(before)));
    let retire = (
        RETIRE_GENERATION_DELETED_PG,
        vec![
            text(d.bucket.as_str()),
            text(&d.key),
            ms(now),
            text(before.as_str()),
        ],
    );
    stmts.extend(retire_in(dialect, &d.bucket, &d.key, now, retire));
    stmts.push((DELETE_POINTER, vec![text(d.bucket.as_str()), text(&d.key)]));
    // After the retirement, whose trigger raises the floor past `before`.
    // Nothing on the key is above `before`, so that is the exact floor, and
    // the stored tombstone settles it. The mark says it is still owed.
    stmts.push((OWE_TOMBSTONE, at(before)));
    match c.sql.batch(stmts).await {
        Ok(_) => Ok(true),
        Err(BridgeError::GuardFailed) => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) async fn owe<S: Sql>(
    c: &SqlCatalog<S>,
    d: &GenerationDelete,
    owed: &GenerationId,
    next: &GenerationId,
) -> Result<bool> {
    required(c)?;
    let at = |id: &GenerationId| vec![text(d.bucket.as_str()), text(&d.key), text(id.as_str())];
    let of = |by: &GenerationId| [at(&d.generation), vec![text(by.as_str())]].concat();
    let stmts = vec![
        guard_no_replay(),
        (GUARD_OWED, of(owed)),
        (GUARD_DELETE_FLOOR, at(next)),
        (DELETED_BY, of(next)),
        (OWE_TOMBSTONE, at(next)),
    ];
    match c.sql.batch(stmts).await {
        Ok(_) => Ok(true),
        Err(BridgeError::GuardFailed) => Ok(false),
        Err(e) => Err(e),
    }
}

fn guard_copied(copy: &CompletedCopy) -> Stmt {
    (
        GUARD_COPIED,
        vec![
            text(copy.upload.as_str()),
            text(copy.bucket.as_str()),
            text(&copy.key),
        ],
    )
}

// The upload of that very bucket and key, completed, and the generation
// it published still the live object there.
macro_rules! copied {
    ($upload:literal, $bucket:literal, $key:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM uploads u JOIN objects d ON d.bucket_id = u.bucket_id \
               AND d.key = u.key AND d.generation_id = u.completed_generation_id \
              WHERE u.id = ",
            $upload,
            " AND u.bucket_id = ",
            $bucket,
            " AND u.key = ",
            $key,
            " AND u.state = 'completed')"
        )
    };
}

macro_rules! state {
    ($($copied:tt)*) => {
        concat!(
            "SELECT CASE WHEN ",
            $($copied)*,
            " THEN 1 ELSE 0 END, o.generation_id, f.floor_id, COALESCE(f.unpublished, 0), \
               g.deleted_by, g.retired_at \
             FROM (SELECT 1 AS one) x \
             LEFT JOIN objects o ON o.bucket_id = ?1 AND o.key = ?2 \
             LEFT JOIN key_floors f ON f.bucket_id = ?1 AND f.key = ?2 \
             LEFT JOIN generations g ON g.id = ?3 AND g.bucket_id = ?1 AND g.key = ?2 \
               AND g.state = 'deleted'"
        )
    };
}

const STATE: &str = state!("1 = 1");
const STATE_COPIED: &str = state!(copied!("?4", "?5", "?6"));

const GUARD_COPIED: &str = concat!(
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT ",
    copied!("?1", "?2", "?3")
);

const GUARD_GENERATION: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM objects \
         WHERE bucket_id = ?1 AND key = ?2 AND generation_id = ?3)";

const GUARD_OWED: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
       (SELECT 1 FROM objects WHERE bucket_id = ?1 AND key = ?2) OR NOT EXISTS \
       (SELECT 1 FROM generations g JOIN key_floors f ON f.bucket_id = g.bucket_id AND f.key = g.key \
         WHERE g.id = ?3 AND g.bucket_id = ?1 AND g.key = ?2 AND g.state = 'deleted' \
           AND g.deleted_by = ?4 AND f.unpublished <> 0)";

const DELETED_BY: &str = "UPDATE generations SET deleted_by = ?4 \
     WHERE id = ?3 AND bucket_id = ?1 AND key = ?2 AND state = 'deleted'";

const OWE_TOMBSTONE: &str =
    "INSERT INTO key_floors(bucket_id, key, floor_id, unpublished) VALUES (?1, ?2, ?3, 1) \
         ON CONFLICT(bucket_id, key) DO UPDATE SET \
           floor_id = excluded.floor_id, unpublished = 1";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<Stmt> {
    super::pg_manifest(&[
        (STATE, "TTT"),
        (STATE_COPIED, "TTTTTT"),
        (GUARD_COPIED, "TTT"),
        (GUARD_GENERATION, "TTT"),
        (OWE_TOMBSTONE, "TTT"),
        (GUARD_OWED, "TTTT"),
        (DELETED_BY, "TTTT"),
    ])
}
