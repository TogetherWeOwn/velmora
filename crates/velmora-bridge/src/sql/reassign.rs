//! Reassignment of buckets and keys to another owner
//! ([`crate::reassign`]).
//!
//! Every statement is a point lookup or a short range on a primary key
//! or on `access_keys(principal)`: one bucket or key per statement, the
//! grants of one key by the prefix of the grants' primary key, the keys
//! of one principal by its index. None reads `grants` by bucket, which
//! has no index of its own.

use super::intents::guard_stamp;
use super::objects::{text, Cols};
use super::replay::guard_no_replay;
use super::uploads::guarded;
use super::SqlCatalog;
use crate::ports::{Guard, KeyOwnership, Sql, SqlValue};
use crate::reassign::{
    parse_record_name, void_key, void_record, OwnerChangeRecorded, SEQ_KEY, VOID_KEY_END,
    VOID_KEY_PREFIX,
};
use crate::types::{BridgeError, BucketId, Result, UnixMs};

type Stmt = (&'static str, Vec<SqlValue>);

pub(super) async fn access_key_owner<S: Sql>(
    c: &SqlCatalog<S>,
    akid: &str,
) -> Result<Option<KeyOwnership>> {
    let rows = c.sql.query(KEY_OWNERSHIP, &[text(akid)]).await?;
    let mut out: Option<KeyOwnership> = None;
    for row in rows {
        let mut r = Cols::new(row);
        let principal = r.text()?;
        let bucket = r.opt_text()?;
        let name = r.opt_text()?;
        let owner = r.opt_text()?;
        let key = out.get_or_insert_with(|| KeyOwnership {
            principal,
            grants: Vec::new(),
        });
        if let (Some(bucket), Some(name), Some(owner)) = (bucket, name, owner) {
            key.grants.push((BucketId::new(bucket), name, owner));
        }
    }
    Ok(out)
}

pub(super) async fn owner_change_seq<S: Sql>(c: &SqlCatalog<S>) -> Result<i64> {
    let rows = c.sql.query(SEQ_READ, &[text(SEQ_KEY)]).await?;
    match rows.first().map(Vec::as_slice) {
        None => Ok(0),
        Some([SqlValue::Int(v)]) => Ok(*v),
        _ => Err(BridgeError::Sql("owner_change_seq: unexpected row".into())),
    }
}

/// The writes of one owner change, in their order: the keys' principal
/// first, so that a moved key's grants on a moved bucket are not taken
/// for grants of the old owner; then, per bucket, the grants of the old
/// owner's keys that stay behind, and the owner; then the keys' grants
/// on buckets of other owners (removed, or a guard that refuses them).
fn writes(change: &OwnerChangeRecorded, drop_cross: bool) -> Vec<Stmt> {
    let owner = change.owner();
    let mut stmts = Vec::new();
    for akid in change.keys() {
        stmts.push((SET_PRINCIPAL, vec![text(akid), text(owner)]));
    }
    for bucket in change.buckets() {
        stmts.push((DROP_OLD_OWNER_GRANTS, vec![text(bucket), text(owner)]));
        stmts.push((SET_OWNER, vec![text(bucket), text(owner)]));
    }
    for akid in change.keys() {
        let stmt = if drop_cross {
            DROP_CROSS_GRANTS
        } else {
            GUARD_NO_CROSS_GRANT
        };
        stmts.push((stmt, vec![text(akid), text(owner)]));
    }
    stmts
}

fn raise_seq<S: Sql>(c: &SqlCatalog<S>, seq: i64) -> Stmt {
    (
        c.sql.dialect().pick(SEQ_RAISE, SEQ_RAISE_PG),
        vec![text(SEQ_KEY), SqlValue::Int(seq)],
    )
}

/// See [`crate::ports::Catalog::assign_owner`]. One guarded batch.
pub(super) async fn assign_owner<S: Sql>(
    c: &SqlCatalog<S>,
    change: &OwnerChangeRecorded,
    stamp: Option<u64>,
) -> Result<Guard<()>> {
    if change.withdrawn() {
        return Err(BridgeError::Invalid("owner change is withdrawn"));
    }
    let seq = SqlValue::Int(change.seq());
    let mut stmts = vec![
        (GUARD_SEQ, vec![text(SEQ_KEY), seq.clone()]),
        guard_no_replay(),
        guard_stamp(c.sql.dialect(), stamp)?,
    ];
    for bucket in change.buckets() {
        stmts.push((GUARD_BUCKET_PRESENT, vec![text(bucket)]));
    }
    for akid in change.keys() {
        stmts.push((GUARD_KEY_PRESENT, vec![text(akid)]));
    }
    stmts.extend(writes(change, change.drop_other_grants()));
    stmts.push((META_STORE, vec![text(SEQ_KEY), seq.clone()]));
    stmts.push((META_STORE, vec![text(&change.commit_key()), seq]));
    stmts.push((META_DELETE, vec![text(&change.void_key())]));
    guarded(c, stmts).await
}

/// See [`crate::ports::Catalog::owner_change_register`].
pub(super) async fn owner_change_register<S: Sql>(
    c: &SqlCatalog<S>,
    change: &OwnerChangeRecorded,
    now: UnixMs,
) -> Result<()> {
    c.sql
        .exec(VOID_UNLESS_LOGGED, &mark(change, now))
        .await
        .map(|_| ())
}

fn mark(change: &OwnerChangeRecorded, now: UnixMs) -> Vec<SqlValue> {
    vec![
        text(&change.void_key()),
        SqlValue::Int(now.0),
        text(&change.commit_key()),
    ]
}

/// See [`crate::ports::Catalog::owner_change_settle`]. One batch: the
/// raise and the mark commit together, so a replay or a transaction of
/// the change either committed before it (and its log is read after) or
/// is refused after it. While a replay is under way, or on a catalogue
/// below `stamp`, it writes nothing and answers `None`: a raise then
/// could put the sequence number past records the replay has still to
/// apply.
pub(super) async fn owner_change_settle<S: Sql>(
    c: &SqlCatalog<S>,
    change: &OwnerChangeRecorded,
    now: UnixMs,
    stamp: Option<u64>,
) -> Result<Option<bool>> {
    let settled = c
        .sql
        .batch(vec![
            guard_no_replay(),
            guard_stamp(c.sql.dialect(), stamp)?,
            raise_seq(c, change.seq()),
            (VOID_UNLESS_LOGGED, mark(change, now)),
        ])
        .await;
    match settled {
        Ok(_) => owner_change_logged(c, change).await.map(Some),
        Err(BridgeError::GuardFailed) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) async fn owner_change_logged<S: Sql>(
    c: &SqlCatalog<S>,
    change: &OwnerChangeRecorded,
) -> Result<bool> {
    let rows = c
        .sql
        .query(COMMIT_LOGGED, &[text(&change.commit_key())])
        .await?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => Ok(*n != 0),
        _ => Err(BridgeError::Sql(
            "owner_change_logged: unexpected row".into(),
        )),
    }
}

pub(super) async fn owner_change_voids<S: Sql>(
    c: &SqlCatalog<S>,
    after: &str,
    limit: u32,
) -> Result<Vec<(String, UnixMs)>> {
    let from = if after.is_empty() {
        VOID_KEY_PREFIX.to_owned()
    } else {
        void_key(after)
    };
    let rows = c
        .sql
        .query(
            VOIDS,
            &[
                text(&from),
                text(VOID_KEY_END),
                SqlValue::Int(i64::from(limit)),
            ],
        )
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut r = Cols::new(row);
        let key = r.text()?;
        let made = r.ms()?;
        // A key that names no record is no mark of one.
        if let Some(name) = void_record(&key) {
            out.push((name, made));
        }
    }
    Ok(out)
}

pub(super) async fn owner_change_void_done<S: Sql>(c: &SqlCatalog<S>, name: &str) -> Result<()> {
    c.sql
        .exec(META_DELETE, &[text(&void_key(name))])
        .await
        .map(|_| ())
}

/// See [`crate::ports::Catalog::owner_change_forget`].
pub(super) async fn owner_change_forget<S: Sql>(
    c: &SqlCatalog<S>,
    name: &str,
    stamp: Option<u64>,
) -> Result<()> {
    let (seq, _) =
        parse_record_name(name).ok_or(BridgeError::Invalid("owner change name is malformed"))?;
    match c
        .sql
        .batch(vec![
            guard_no_replay(),
            guard_stamp(c.sql.dialect(), stamp)?,
            raise_seq(c, seq),
            (META_DELETE, vec![text(&void_key(name))]),
        ])
        .await
    {
        // The next call looks again.
        Ok(_) | Err(BridgeError::GuardFailed) => Ok(()),
        Err(e) => Err(e),
    }
}

/// See [`crate::ports::Catalog::replay_owner_change`]. One batch,
/// guarded by the sequence number only: a replay runs while the
/// catalogue refuses other writes.
pub(super) async fn replay_owner_change<S: Sql>(
    c: &SqlCatalog<S>,
    change: &OwnerChangeRecorded,
) -> Result<bool> {
    if change.withdrawn() {
        return Ok(false);
    }
    let seq = SqlValue::Int(change.seq());
    let mut stmts = vec![(GUARD_SEQ, vec![text(SEQ_KEY), seq.clone()])];
    stmts.extend(writes(change, true));
    stmts.push((META_STORE, vec![text(SEQ_KEY), seq.clone()]));
    stmts.push((META_STORE, vec![text(&change.commit_key()), seq]));
    stmts.push((META_DELETE, vec![text(&change.void_key())]));
    Ok(matches!(guarded(c, stmts).await?, Guard::Applied(())))
}

const KEY_OWNERSHIP: &str = "SELECT k.principal, b.id, b.name, b.owner FROM access_keys k \
             LEFT JOIN grants g ON g.access_key_id = k.access_key_id \
             LEFT JOIN buckets b ON b.id = g.bucket_id \
             WHERE k.access_key_id = ?1 ORDER BY b.id";

const SEQ_READ: &str = "SELECT v FROM meta WHERE k = ?1";

const GUARD_SEQ: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
             (SELECT 1 FROM meta WHERE k = ?1 AND v >= ?2)";

const GUARD_BUCKET_PRESENT: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
             (SELECT 1 FROM buckets WHERE id = ?1)";

const GUARD_KEY_PRESENT: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE NOT EXISTS \
             (SELECT 1 FROM access_keys WHERE access_key_id = ?1)";

const SET_PRINCIPAL: &str =
    "UPDATE access_keys SET principal = ?2 WHERE access_key_id = ?1 AND principal <> ?2";

const SET_OWNER: &str = "UPDATE buckets SET owner = ?2 WHERE id = ?1 AND owner <> ?2";

/// The grants on the bucket of the keys of its present owner, unless
/// that owner is the new one. The keys that move were given the new
/// principal before, so theirs stay.
const DROP_OLD_OWNER_GRANTS: &str = "DELETE FROM grants WHERE bucket_id = ?1 \
             AND access_key_id IN (SELECT access_key_id FROM access_keys \
               WHERE principal = (SELECT owner FROM buckets WHERE id = ?1) \
                 AND principal <> ?2)";

/// The key's grants on buckets whose owner is not `?2`.
const DROP_CROSS_GRANTS: &str = "DELETE FROM grants WHERE access_key_id = ?1 \
             AND NOT EXISTS (SELECT 1 FROM buckets b \
               WHERE b.id = grants.bucket_id AND b.owner = ?2)";

const GUARD_NO_CROSS_GRANT: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
             (SELECT 1 FROM grants g JOIN buckets b ON b.id = g.bucket_id \
               WHERE g.access_key_id = ?1 AND b.owner <> ?2)";

const META_STORE: &str = "INSERT INTO meta(k, v) VALUES (?1, ?2) \
             ON CONFLICT(k) DO UPDATE SET v = excluded.v";

const SEQ_RAISE: &str = "INSERT INTO meta(k, v) VALUES (?1, ?2) \
             ON CONFLICT(k) DO UPDATE SET v = MAX(meta.v, excluded.v)";

const SEQ_RAISE_PG: &str = "INSERT INTO meta(k, v) VALUES (?1, ?2) \
             ON CONFLICT(k) DO UPDATE SET v = GREATEST(meta.v, excluded.v)";

const COMMIT_LOGGED: &str = "SELECT EXISTS (SELECT 1 FROM meta WHERE k = ?1)";

/// The withdrawal mark, unless the commit of the change is logged.
const VOID_UNLESS_LOGGED: &str = "INSERT INTO meta(k, v) SELECT ?1, ?2 \
             WHERE NOT EXISTS (SELECT 1 FROM meta WHERE k = ?3) \
             ON CONFLICT(k) DO NOTHING";

/// A range of the primary key: the unfinished withdrawals.
const VOIDS: &str = "SELECT k, v FROM meta WHERE k > ?1 AND k < ?2 ORDER BY k LIMIT ?3";

const META_DELETE: &str = "DELETE FROM meta WHERE k = ?1";

/// Every statement, for the planner checks of the tests.
#[doc(hidden)]
pub fn statements_for_plan_check() -> Vec<(&'static str, &'static str)> {
    vec![
        (KEY_OWNERSHIP, "T"),
        (SEQ_READ, "T"),
        (GUARD_SEQ, "TI"),
        (GUARD_BUCKET_PRESENT, "T"),
        (GUARD_KEY_PRESENT, "T"),
        (SET_PRINCIPAL, "TT"),
        (SET_OWNER, "TT"),
        (DROP_OLD_OWNER_GRANTS, "TT"),
        (DROP_CROSS_GRANTS, "TT"),
        (GUARD_NO_CROSS_GRANT, "TT"),
        (META_STORE, "TI"),
        (SEQ_RAISE, "TI"),
        (SEQ_RAISE_PG, "TI"),
        (COMMIT_LOGGED, "T"),
        (VOID_UNLESS_LOGGED, "TIT"),
        (VOIDS, "TTI"),
        (META_DELETE, "T"),
    ]
}

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    super::pg_manifest(&[
        (KEY_OWNERSHIP, "T"),
        (SEQ_READ, "T"),
        (GUARD_SEQ, "TI"),
        (GUARD_BUCKET_PRESENT, "T"),
        (GUARD_KEY_PRESENT, "T"),
        (SET_PRINCIPAL, "TT"),
        (SET_OWNER, "TT"),
        (DROP_OLD_OWNER_GRANTS, "TT"),
        (DROP_CROSS_GRANTS, "TT"),
        (GUARD_NO_CROSS_GRANT, "TT"),
        (META_STORE, "TI"),
        (SEQ_RAISE_PG, "TI"),
        (COMMIT_LOGGED, "T"),
        (VOID_UNLESS_LOGGED, "TIT"),
        (VOIDS, "TTI"),
        (META_DELETE, "T"),
    ])
}
