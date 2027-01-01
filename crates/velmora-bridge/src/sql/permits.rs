//! Provider connection permits: fenced D1 slots (catalogue lane B).
//!
//! One row per allowed connection. Acquiring a slot bumps its `token`;
//! renew and release name the slot **and** the token, so a holder whose
//! permit expired and was taken over can neither extend nor free it.
//!
//! # Source addresses (`max_ips`)
//!
//! Providers also limit the addresses an account is connected from at
//! once. All connections of one Worker invocation leave from one address,
//! so `holder` names the invocation (one job run, one cold read), and a
//! provider with `max_ips` hands slots to at most that many holders at a
//! time, each of which may take several.
//!
//! There is no holder row. A holder exists on a provider exactly while
//! one of its slots is live there (`lease_until >= now`), so:
//! - it cannot leak: when the last slot is released or expires, the
//!   address is free, with nothing else to clean up;
//! - it cannot come back: a renewal extends a live slot only, so a holder
//!   whose slots all expired has to acquire again, under the limit;
//! - the count and the take are one statement, like the pool count.
//!
//! Each slot records whether a background job or a read took it. Reads
//! may use every address. Background jobs use one fewer when the
//! provider allows two or more, counted over background holders only: a
//! read in flight does not take an address away from the jobs, and the
//! jobs never take the last one from the reads.
//!
//! Before a slot is taken on such a provider or in a pool, every slot
//! there that has expired is freed. A renewal carries the time read before
//! the round trip, so one that arrives late could otherwise extend a
//! slot that had expired by the time another holder was let in, and put
//! one too many there. A freed slot cannot be renewed.
//!
//! # Lifetimes
//!
//! A slot lives as long as its class says ([`PermitClass::permit_secs`]),
//! from the acquire and from every renewal: a background job's
//! [`PERMIT_SECS`](crate::ports::PERMIT_SECS), a read's much shorter
//! [`READ_PERMIT_SECS`](crate::ports::READ_PERMIT_SECS). The renewal
//! takes the class from the row.
//!
//! A holder that goes away without releasing keeps its slots and its
//! address until they expire. A crashed job is one case. A cold read
//! whose client hung up is the other: the first piece of a response is
//! read while the request is kept alive, so it finishes and releases,
//! but the later pieces are read as the body is pulled, and their
//! future is dropped where it waits and cannot release. That is why a
//! read's slot is short-lived: on a provider with one address a dropped
//! read keeps every other caller out for that long and no longer.

//!
//! # Drill slots
//!
//! A provider with `drill_conns` has that many slots more, for drills
//! only ([`PermitClass::Drill`]). They are rows of the same table under
//! another name ([`ProviderConfig::drill_key`]), so every count above
//! (a provider's slots, its holders, its pool) is a count without them:
//! a drill that holds all of them takes nothing from a read or a job,
//! and no read or job is ever handed one. They are fenced, renewed and
//! freed like any slot, with the lifetime of a read.

use super::uploads::{ms, text, Cols};
use super::SqlCatalog;
use crate::gate::{PermitGate, GATE_HOLDER_PREFIX, GATE_IDLE_PREFIX, SEIZED_UNTIL_MS};
use crate::ports::{Permit, PermitClass, Sql, SqlValue};
use crate::types::{ProviderConfig, Result, UnixMs};

/// An acquire names its provider and its pool, whose slots it counts. A renewal
/// names nothing: an acquire frees every expired slot of theirs, or takes one
/// whose row no other write has, so the slot's row orders the two. A count that
/// misses a release refuses, and never grants too much.
const PERMITS: &str = "provider_permits";

const fn ttl_ms(class: PermitClass) -> i64 {
    class.permit_secs() as i64 * 1000
}

fn read_reserve(max: u32) -> u32 {
    u32::from(max >= 2)
}

pub(super) async fn seed_permits<S: Sql>(
    c: &SqlCatalog<S>,
    providers: &[ProviderConfig],
) -> Result<()> {
    for p in providers {
        seed(c, p).await?;
    }
    Ok(())
}

async fn seed<S: Sql>(c: &SqlCatalog<S>, p: &ProviderConfig) -> Result<u64> {
    seed_slots(c, &p.id, SqlValue::Int(i64::from(p.max_conns))).await
}

async fn seed_slots<S: Sql>(c: &SqlCatalog<S>, key: &str, conns: SqlValue) -> Result<u64> {
    c.sql
        .exec_unserialized(
            c.sql.dialect().pick(SEED_SLOTS, SEED_SLOTS_PG),
            &[text(key), conns],
        )
        .await
}

pub(super) const NUDGE_EVERY_MS: i64 = 30_000;

pub(super) async fn sweep_gates<S: Sql>(
    c: &SqlCatalog<S>,
    gate: Option<&dyn PermitGate>,
) -> Result<()> {
    let Some(gate) = gate else {
        return Ok(());
    };
    let rows = c
        .sql
        .query(LIVE_GATES, &[SqlValue::Int(SEIZED_UNTIL_MS)])
        .await?;
    let mut seized_by = Vec::with_capacity(rows.len());
    for row in rows {
        let holder = Cols::new(row).text()?;
        let name = holder
            .strip_prefix(GATE_HOLDER_PREFIX)
            .or_else(|| holder.strip_prefix(GATE_IDLE_PREFIX));
        if let Some(name) = name {
            if !seized_by.iter().any(|n| n == name) {
                seized_by.push(name.to_string());
            }
        }
    }
    gate.sweep(&seized_by).await
}

// One statement, so the pool count and the take cannot interleave with
// another acquire. `?6` is the pool (NULL = none) and `?7` its limit: the
// slot is taken only while fewer than `?7` slots tagged with the pool are
// held. The tag is written on every acquire, so a held slot always counts
// against the pool it was taken under.
//
// `?8` is the address limit (NULL = none). A holder that has a live slot
// on the provider already takes more without a count: it adds no address.
// Any other holder needs fewer than `?8` holders with a live slot there,
// and a background job (`?9` = 1) also fewer than `?10` background
// holders. `?9` is written on the slot.
macro_rules! take_slot {
    ($order:literal, $lock:literal, $pool:literal, $ip_limit:literal) => {
        concat!(
            "UPDATE provider_permits SET token = token + 1, holder = ?2, lease_until = ?3, \
               pool = ?6, background = ?9 \
             WHERE provider_id = ?1 AND slot = (SELECT slot FROM provider_permits \
               WHERE provider_id = ?1 AND slot < ?4 AND lease_until < ?5 \
               ORDER BY slot ",
            $order,
            " LIMIT 1",
            $lock,
            ") \
               AND (", $pool, " IS NULL OR (SELECT COUNT(*) FROM provider_permits \
                 WHERE pool = ?6 AND lease_until >= ?5) < ?7) \
               AND (", $ip_limit, " IS NULL \
                 OR ((EXISTS (SELECT 1 FROM provider_permits \
                       WHERE provider_id = ?1 AND holder = ?2 AND lease_until >= ?5) \
                     OR (SELECT COUNT(DISTINCT holder) FROM provider_permits \
                       WHERE provider_id = ?1 AND lease_until >= ?5) < ?8) \
                   AND (?9 = 0 \
                     OR EXISTS (SELECT 1 FROM provider_permits \
                       WHERE provider_id = ?1 AND holder = ?2 AND lease_until >= ?5 \
                         AND background = 1) \
                     OR (SELECT COUNT(DISTINCT holder) FROM provider_permits \
                       WHERE provider_id = ?1 AND lease_until >= ?5 AND background = 1) < ?10))) \
             RETURNING slot, token"
        )
    };
}

pub(super) async fn acquire_permit<S: Sql>(
    c: &SqlCatalog<S>,
    p: &ProviderConfig,
    class: PermitClass,
    holder: &str,
    now: UnixMs,
) -> Result<Option<Permit>> {
    if class == PermitClass::Drill {
        return acquire_drill(c, p, holder, now).await;
    }
    let background = class == PermitClass::Background;
    let conns = match class {
        PermitClass::Read | PermitClass::Drill => p.max_conns,
        PermitClass::Background => p.background_conns(),
    };
    let (pool, pool_limit) = match (&p.pool, p.pool_max_conns) {
        (Some(pool), Some(max)) if background => (text(pool), max - read_reserve(max)),
        (Some(pool), Some(max)) => (text(pool), max),
        _ => (SqlValue::Null, 0),
    };
    let opt = |n: Option<u32>| n.map_or(SqlValue::Null, |n| SqlValue::Int(i64::from(n)));
    let pooled = p.pool.as_deref().filter(|_| pool != SqlValue::Null);
    let names: Vec<&str> = core::iter::once(p.id.as_str()).chain(pooled).collect();
    if p.max_ips.is_some() || pool != SqlValue::Null {
        let params = [text(&p.id), ms(now), pool.clone()];
        let reap = c.sql.dialect().pick(REAP_EXPIRED, REAP_EXPIRED_PG);
        c.sql.exec_locking(PERMITS, &names, reap, &params).await?;
    }
    let params = [
        text(&p.id),
        text(holder),
        ms(now.plus_ms(ttl_ms(class))),
        SqlValue::Int(i64::from(conns)),
        ms(now),
        pool,
        SqlValue::Int(i64::from(pool_limit)),
        opt(p.max_ips),
        SqlValue::Int(i64::from(background)),
        opt(p.background_ips()),
    ];
    let sql = match class {
        PermitClass::Read | PermitClass::Drill => c.sql.dialect().pick(TAKE_DESC, TAKE_DESC_PG),
        PermitClass::Background => c.sql.dialect().pick(TAKE_ASC, TAKE_ASC_PG),
    };
    for attempt in 0..2 {
        let rows = c.sql.query_locking(PERMITS, &names, sql, &params).await?;
        if let Some(row) = rows.into_iter().next() {
            let mut r = Cols::new(row);
            return Ok(Some(Permit {
                provider: p.id.clone(),
                slot: r.num()?,
                token: r.num()?,
                class,
            }));
        }
        if attempt == 1 || seed(c, p).await? == 0 {
            break;
        }
    }
    Ok(None)
}

/// Takes a free or expired drill slot of `p`, one of its `drill_conns`
/// (see the module docs). `None` = they are all held, or it has none.
///
/// No pool and no address count: the slots are outside the pool, and a
/// provider with an address limit has them only behind its proxies
/// (the configuration refuses it otherwise), where an invocation more
/// is not an address more.
async fn acquire_drill<S: Sql>(
    c: &SqlCatalog<S>,
    p: &ProviderConfig,
    holder: &str,
    now: UnixMs,
) -> Result<Option<Permit>> {
    if p.drill_conns == 0 {
        return Ok(None);
    }
    let key = p.drill_key();
    let conns = SqlValue::Int(i64::from(p.drill_conns));
    let params = [
        text(&key),
        text(holder),
        ms(now.plus_ms(ttl_ms(PermitClass::Drill))),
        conns.clone(),
        ms(now),
    ];
    let names = [key.as_str()];
    let sql = c.sql.dialect().pick(TAKE_DRILL, TAKE_DRILL_PG);
    for attempt in 0..2 {
        let taken = c.sql.query_locking(PERMITS, &names, sql, &params);
        let rows = taken.await?;
        if let Some(row) = rows.into_iter().next() {
            let mut r = Cols::new(row);
            return Ok(Some(Permit {
                provider: p.id.clone(),
                slot: r.num()?,
                token: r.num()?,
                class: PermitClass::Drill,
            }));
        }
        if attempt == 1 || seed_slots(c, &key, conns.clone()).await? == 0 {
            break;
        }
    }
    Ok(None)
}

fn slot_key(p: &Permit) -> SqlValue {
    match p.class {
        PermitClass::Drill => {
            SqlValue::Text(format!("{}{}", p.provider, crate::types::DRILL_KEY_SUFFIX))
        }
        PermitClass::Read | PermitClass::Background => text(&p.provider),
    }
}

fn permit_params(p: &Permit) -> Result<Vec<SqlValue>> {
    Ok(vec![
        slot_key(p),
        SqlValue::Int(i64::from(p.slot)),
        super::uploads::int(p.token)?,
    ])
}

/// Extends a permit that is still held and not yet expired. `false`: the
/// caller no longer owns a slot and must drop its connection.
pub(super) async fn renew_permit<S: Sql>(
    c: &SqlCatalog<S>,
    p: &Permit,
    now: UnixMs,
) -> Result<bool> {
    let (sql, params) = renew_stmt(p, now)?;
    Ok(c.sql.exec_locking(PERMITS, &[], sql, &params).await? > 0)
}

pub(super) fn renew_stmt(p: &Permit, now: UnixMs) -> Result<super::uploads::Stmt> {
    let mut params = permit_params(p)?;
    params.extend([
        SqlValue::Int(ttl_ms(PermitClass::Background)),
        ms(now),
        SqlValue::Int(ttl_ms(PermitClass::Read)),
        SqlValue::Int(SEIZED_UNTIL_MS),
    ]);
    Ok((RENEW_PERMIT, params))
}

pub(super) async fn release_permit<S: Sql>(c: &SqlCatalog<S>, p: &Permit) -> Result<()> {
    c.sql
        .exec_unserialized(RELEASE_PERMIT, &permit_params(p)?)
        .await?;
    Ok(())
}

const SEED_SLOTS: &str = "INSERT OR IGNORE INTO provider_permits(provider_id, slot) \
             WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n + 1 < ?2) \
             SELECT ?1, n FROM s WHERE n < ?2";

// A conflict with a slot that has a write open waits for that write. A refused
// acquire comes here too, so the statement names only the slots that are missing.
const SEED_SLOTS_PG: &str = "INSERT INTO provider_permits(provider_id, slot) \
             WITH RECURSIVE s(n) AS (SELECT 0::bigint UNION ALL SELECT n + 1 FROM s WHERE n + 1 < ?2) \
             SELECT ?1, n FROM s WHERE n < ?2 AND NOT EXISTS (SELECT 1 FROM provider_permits \
               WHERE provider_id = ?1 AND slot = n) ON CONFLICT DO NOTHING";

const LIVE_GATES: &str = "SELECT DISTINCT holder FROM provider_permits \
             WHERE lease_until = ?1 AND holder IS NOT NULL ORDER BY holder";

macro_rules! take_drill_slot {
    ($lock:literal) => {
        concat!(
            "UPDATE provider_permits SET token = token + 1, holder = ?2, lease_until = ?3, \
               pool = NULL, background = 0 \
             WHERE provider_id = ?1 AND slot = (SELECT slot FROM provider_permits \
               WHERE provider_id = ?1 AND slot < ?4 AND lease_until < ?5 \
               ORDER BY slot LIMIT 1",
            $lock,
            ") \
             RETURNING slot, token"
        )
    };
}

const REAP_EXPIRED: &str = "UPDATE provider_permits SET lease_until = 0, holder = NULL \
             WHERE (provider_id = ?1 OR pool = ?3) AND lease_until > 0 AND lease_until < ?2";

// Every write of several slots takes their rows in the order of the key: this
// one, a gate's seizure and the renewals of a job. Two of them could otherwise
// each wait for a row of the other.
const REAP_EXPIRED_PG: &str = "UPDATE provider_permits SET lease_until = 0, holder = NULL \
             WHERE (provider_id, slot) IN (SELECT provider_id, slot FROM provider_permits \
               WHERE (provider_id = ?1 OR pool = ?3) AND lease_until > 0 AND lease_until < ?2 \
               ORDER BY provider_id, slot FOR UPDATE)";

// An older Worker's acquire frees no slots of a pool. An expiry less the
// lifetime of its class is the time of the slot's last acquire or renewal, so
// a later time in the pool means that this lease has ended. `?7` leaves out
// the slots that a gate has seized.
const RENEW_PERMIT: &str = "UPDATE provider_permits \
         SET lease_until = ?5 + CASE background WHEN 1 THEN ?4 ELSE ?6 END \
         WHERE provider_id = ?1 AND slot = ?2 AND token = ?3 AND lease_until >= ?5 \
           AND NOT EXISTS (SELECT 1 FROM provider_permits AS other \
             WHERE other.pool = provider_permits.pool AND other.lease_until < ?7 \
               AND other.lease_until - CASE other.background WHEN 1 THEN ?4 ELSE ?6 END \
                 > provider_permits.lease_until)";

const RELEASE_PERMIT: &str = "UPDATE provider_permits SET lease_until = 0, holder = NULL \
             WHERE provider_id = ?1 AND slot = ?2 AND token = ?3";

const TAKE_ASC: &str = take_slot!("ASC", "", "?6", "?8");
const TAKE_DESC: &str = take_slot!("DESC", "", "?6", "?8");
const TAKE_DRILL: &str = take_drill_slot!("");

// A slot whose late renewal is not committed yet is about to be held again. To
// wait for it would keep a caller from the free slots, so each pick skips it.
const TAKE_DRILL_PG: &str = take_drill_slot!(" FOR UPDATE SKIP LOCKED");

// An absent pool or IP limit binds UNKNOWN, so its IS NULL test has to
// provide a type even though the other occurrences have a typed context.
const TAKE_ASC_PG: &str = take_slot!("ASC", " FOR UPDATE SKIP LOCKED", "?6::text", "?8::bigint");
const TAKE_DESC_PG: &str = take_slot!("DESC", " FOR UPDATE SKIP LOCKED", "?6::text", "?8::bigint");

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    const I: SqlValue = SqlValue::Int(0);
    const T: SqlValue = SqlValue::Text(String::new());
    vec![
        (SEED_SLOTS_PG.to_owned(), vec![T, I]),
        (LIVE_GATES.to_owned(), vec![I]),
        (TAKE_DRILL_PG.to_owned(), vec![T, T, I, I, I]),
        (REAP_EXPIRED_PG.to_owned(), vec![T, I, T]),
        (RENEW_PERMIT.to_owned(), vec![T, I, I, I, I, I, I]),
        (RELEASE_PERMIT.to_owned(), vec![T, I, I]),
        (TAKE_ASC_PG.to_owned(), vec![T, T, I, I, I, T, I, I, I, I]),
        (
            TAKE_DESC_PG.to_owned(),
            vec![
                T,
                T,
                I,
                I,
                I,
                SqlValue::Null,
                I,
                SqlValue::Null,
                I,
                SqlValue::Null,
            ],
        ),
    ]
}

#[cfg(all(
    test,
    feature = "pg-test-record",
    feature = "testkit-pg",
    not(target_arch = "wasm32")
))]
mod postgres_tests {
    use super::{SEED_SLOTS, SEED_SLOTS_PG, TAKE_ASC, TAKE_ASC_PG, TAKE_DESC, TAKE_DESC_PG};
    use crate::{gate::pg_background_fixture as pg, testkit::RusqliteSql};
    use rusqlite::{params, OptionalExtension};

    #[tokio::test]
    async fn permit_quotas_match_sqlite_and_postgres() {
        let cases = [
            ("p", "job1", Some("pool"), Some(2_i64), 1_i64, Some(0_i64)),
            ("q", "job2", Some("pool"), Some(2), 1, None),
            ("p", "job2", None, Some(2), 1, None),
            ("p", "job1", None, Some(2), 1, Some(1)),
            ("p", "reader", None, Some(2), 0, Some(3)),
            ("p", "other-reader", None, Some(2), 0, None),
            ("q", "unlimited", None, None, 0, Some(3)),
        ];
        let sqlite = RusqliteSql::with_schema_unarmed().unwrap();
        sqlite.with_conn(|db| {
            for provider in ["p", "q"] {
                assert_eq!(db.execute(SEED_SLOTS, params![provider, 4]).unwrap(), 4);
                assert_eq!(db.execute(SEED_SLOTS, params![provider, 4]).unwrap(), 0);
            }
            for (provider, holder, pool, ips, background, slot) in cases {
                let (query, cap) = if background == 1 {
                    (TAKE_ASC, 3)
                } else {
                    (TAKE_DESC, 4)
                };
                let found = db
                    .query_row(
                        query,
                        params![
                            provider,
                            holder,
                            50,
                            cap,
                            10,
                            pool,
                            1,
                            ips,
                            background,
                            ips.map(|n| n - 1)
                        ],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                    )
                    .optional()
                    .unwrap();
                assert_eq!(found, slot.map(|s| (s, 1)), "{provider}/{holder}");
            }
        });
        let Some(mut db) = pg::connect().await else {
            return;
        };
        let tx = pg::transaction(&mut db).await;
        let seed = pg::sql(SEED_SLOTS_PG);
        for provider in ["p", "q"] {
            assert_eq!(tx.execute(&seed, &[&provider, &4_i64]).await.unwrap(), 4);
            assert_eq!(tx.execute(&seed, &[&provider, &4_i64]).await.unwrap(), 0);
        }
        use tokio_postgres::types::Type;
        const T: Type = Type::TEXT;
        const I: Type = Type::INT8;
        let types = [T, T, I, I, I, T, I, I, I, I];
        let take_asc = tx
            .prepare_typed(&pg::sql(TAKE_ASC_PG), &types)
            .await
            .unwrap();
        let take_desc = tx
            .prepare_typed(&pg::sql(TAKE_DESC_PG), &types)
            .await
            .unwrap();
        for (provider, holder, pool, ips, background, slot) in cases {
            let (query, cap) = if background == 1 {
                (&take_asc, 3_i64)
            } else {
                (&take_desc, 4_i64)
            };
            let found = tx
                .query_opt(
                    query,
                    &[
                        &provider,
                        &holder,
                        &50_i64,
                        &cap,
                        &10_i64,
                        &pool,
                        &1_i64,
                        &ips,
                        &background,
                        &ips.map(|n| n - 1),
                    ],
                )
                .await
                .unwrap()
                .map(|r| (r.get::<_, i64>(0), r.get::<_, i64>(1)));
            assert_eq!(found, slot.map(|s| (s, 1)), "{provider}/{holder}");
        }
        tx.rollback().await.unwrap();
    }
}
