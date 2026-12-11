use super::objects::{clear_floor, ms, opt, retire_live_in, text, uint};
use super::uploads::int;
use super::SqlCatalog;
use crate::ports::{Sql, SqlLimits, SqlValue};
use crate::recovery::{start_after, GENERATION_PREFIX, RECORD_PREFIX};
use crate::replay::{ReplayExtent, ReplayMark, ReplayProbe, ReplayPublish, RestoreProgress};
use crate::stamp::StampRow;
use crate::types::{
    ArticleRow, BridgeError, Bucket, ExtentId, ExtentPlacement, GenerationId, GenerationRow,
    GenerationState, Result, SafetyState, UnixMs,
};

type Stmt = (&'static str, Vec<SqlValue>);

const FENCE_CLAIMS: &str =
    "UPDATE outbox SET lease_token = lease_token + 1, lease_owner = NULL, lease_until = NULL, \
       cursor = CASE stage WHEN 'verify' THEN 0 ELSE cursor END \
     WHERE extent_id = ?1 \
       AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
         AND parity IS ?3 AND quote(parity_count) = ?4)";

const BATCH_STATEMENTS: usize = 300;

pub(super) async fn replay_probe<S: Sql>(
    c: &SqlCatalog<S>,
    g: &GenerationRow,
) -> Result<ReplayProbe> {
    let rows = c
        .sql
        .query(
            REPLAY_PROBE,
            &[
                text(g.id.as_str()),
                text(g.bucket_id.as_str()),
                text(&g.key),
            ],
        )
        .await?;
    Ok(match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(0), SqlValue::Int(0)]) => ReplayProbe::Absent,
        Some([SqlValue::Int(0), SqlValue::Int(_)]) => ReplayProbe::Superseded,
        Some([SqlValue::Int(_), _]) => ReplayProbe::Present,
        _ => return Err(BridgeError::Sql("row decode: replay probe".into())),
    })
}

fn bucket_insert(dialect: crate::ports::Dialect, b: &Bucket) -> Stmt {
    (
        dialect.pick(INSERT_BUCKET, INSERT_BUCKET_PG),
        vec![
            text(b.id.as_str()),
            text(&b.name),
            text(&b.owner),
            SqlValue::Blob(b.bdk_wrapped.clone()),
            SqlValue::Int(i64::from(b.kek_version)),
            SqlValue::Int(i64::from(b.disposable)),
            ms(b.created_at),
        ],
    )
}

fn article_insert(dialect: crate::ports::Dialect, a: &ArticleRow) -> Result<Stmt> {
    Ok((
        dialect.pick(INSERT_ARTICLE, INSERT_ARTICLE_PG),
        vec![
            text(a.extent_id.as_str()),
            SqlValue::Int(i64::from(a.idx)),
            text(&a.message_id),
            text(&a.newsgroup),
            SqlValue::Blob(a.headers.clone()),
            uint(a.cipher_offset)?,
            uint(a.cipher_len)?,
            SqlValue::Blob(a.payload_sha256.to_vec()),
            opt(a.yenc_name.as_deref(), text),
            text(a.state.as_str()),
        ],
    ))
}

fn extent_stmts(
    dialect: crate::ports::Dialect,
    x: &ReplayExtent,
    now: UnixMs,
    out: &mut Vec<Stmt>,
) -> Result<()> {
    let e = &x.row;
    let id = || text(e.id.as_str());
    let safety = if x.safety_present {
        SafetyState::Held
    } else {
        SafetyState::Deleted
    };
    out.push((
        dialect.pick(INSERT_EXTENT, INSERT_EXTENT_PG),
        vec![
            id(),
            text(e.bucket_id.as_str()),
            uint(e.plain_size)?,
            uint(e.cipher_size)?,
            SqlValue::Blob(e.media_header.clone()),
            SqlValue::Int(i64::from(e.key_mode)),
            opt(e.wrapped_file_key.clone(), SqlValue::Blob),
            SqlValue::Blob(e.plain_md5.to_vec()),
            SqlValue::Blob(e.plain_sha256.to_vec()),
            SqlValue::Blob(e.cipher_sha256.to_vec()),
            text(safety.as_str()),
            SqlValue::Int(i64::from(e.plan_rev)),
            ms(e.created_at),
        ],
    ));
    match (&x.plan, &x.packed) {
        (Some(plan), Some(packed)) => {
            let (parity, parity_count) = parity_of(x, packed);
            out.push((
                RESTORE_PACKED_PLAN,
                vec![
                    id(),
                    SqlValue::Int(i64::try_from(plan.len()).unwrap_or(i64::MAX)),
                    SqlValue::Int(i64::from(e.plan_rev)),
                    SqlValue::Blob(packed.clone()),
                    parity,
                    parity_count,
                ],
            ))
        }
        (Some(plan), None) => {
            for a in plan {
                out.push(article_insert(dialect, a)?);
            }
            out.push((
                RESTORE_UNPACKED_COUNT,
                vec![
                    id(),
                    SqlValue::Int(i64::try_from(plan.len()).unwrap_or(i64::MAX)),
                    SqlValue::Int(i64::from(e.plan_rev)),
                ],
            ));
        }
        (None, _) => {}
    }
    if !x.safety_present {
        out.push((SET_ABSENT_SAFETY, vec![id()]));
        out.push((TERMINATE_ABSENT_OUTBOX, vec![id(), ms(now)]));
        out.push((RESTORE_ARTICLES_POSTED, vec![id()]));
        out.push((
            RESTORE_EXTENT_POSTED,
            vec![id(), SqlValue::Int(crate::plan::POSTED_AT_UNKNOWN)],
        ));
    }
    Ok(())
}

fn parity_of(x: &ReplayExtent, packed: &[u8]) -> (SqlValue, SqlValue) {
    addendum_of(x, packed, x.parity.as_deref())
}

fn addendum_of(x: &ReplayExtent, packed: &[u8], addendum: Option<&[u8]>) -> (SqlValue, SqlValue) {
    let read = addendum.and_then(|addendum| {
        let parity = crate::parity::expand(&x.row.id, x.row.cipher_size, packed, addendum).ok()?;
        Some((addendum, i64::try_from(parity.articles.len()).ok()?))
    });
    match read {
        Some((addendum, count)) => (SqlValue::Blob(addendum.to_vec()), SqlValue::Int(count)),
        None => (SqlValue::Null, SqlValue::Null),
    }
}

struct Unreadable {
    extent: ExtentId,
    stored: Vec<u8>,
    parity: Option<Vec<u8>>,
    plan: Option<Vec<u8>>,
}

struct LostAddendum {
    extent: ExtentId,
    plan: Vec<u8>,
    stored: SqlValue,
    stored_count: SqlValue,
    parity: SqlValue,
    parity_count: SqlValue,
}

async fn unreadable_plans<S: Sql>(
    c: &SqlCatalog<S>,
    extents: &[ReplayExtent],
) -> Result<(Vec<Unreadable>, Vec<LostAddendum>)> {
    let mut out = Vec::new();
    let mut addenda = Vec::new();
    for chunk in extents.chunks(LOST_CHUNK) {
        let rows = c
            .sql
            .query(
                &unreadable_plan_sql(c.sql.dialect(), chunk.len()),
                &chunk
                    .iter()
                    .map(|x| text(x.row.id.as_str()))
                    .collect::<Vec<_>>(),
            )
            .await?;
        for row in rows {
            let mut r = super::uploads::Cols::new(row);
            let id = ExtentId::new(r.text()?);
            let cipher_size: u64 = r.num()?;
            let stored = r.blob()?;
            let parity = r.opt_blob()?;
            let count = r.value()?;
            let count_cas = r.value()?;
            let Some(x) = chunk.iter().find(|x| x.row.id == id) else {
                continue;
            };
            if crate::plan::expand(&id, cipher_size, &stored, None, None).is_ok() {
                let on_row = match &parity {
                    Some(parity) => SqlValue::Blob(parity.clone()),
                    None => SqlValue::Null,
                };
                let reads = addendum_of(x, &stored, parity.as_deref());
                let sound = match (&on_row, &count) {
                    (SqlValue::Null, SqlValue::Null) => true,
                    _ => reads == (on_row.clone(), count.clone()),
                };
                if sound {
                    continue;
                }
                let (from_record, record_count) = addendum_of(x, &stored, x.parity.as_deref());
                if from_record != SqlValue::Null {
                    addenda.push(LostAddendum {
                        extent: id,
                        plan: stored,
                        stored: on_row,
                        stored_count: count_cas,
                        parity: from_record,
                        parity_count: record_count,
                    });
                }
                continue;
            }
            let plan = match (&x.packed, &x.plan) {
                (Some(packed), _) => Some(packed.clone()),
                (None, Some(rows)) => crate::plan::repack(&id, cipher_size, rows, None),
                (None, None) => None,
            };
            let plan =
                plan.filter(|p| crate::plan::expand(&id, cipher_size, p, None, None).is_ok());
            out.push(Unreadable {
                extent: id,
                stored,
                parity,
                plan,
            });
        }
    }
    Ok((out, addenda))
}

pub(super) async fn replay_extents<S: Sql>(
    c: &SqlCatalog<S>,
    bucket: &Bucket,
    extents: &[ReplayExtent],
    now: UnixMs,
) -> Result<Vec<ExtentId>> {
    let (unreadable, addenda) = unreadable_plans(c, extents).await?;
    let mut stmts: Vec<Stmt> = Vec::new();
    for x in extents {
        if stmts.is_empty() {
            stmts.push(bucket_insert(c.sql.dialect(), bucket));
        }
        extent_stmts(c.sql.dialect(), x, now, &mut stmts)?;
        for u in unreadable.iter().filter(|u| u.extent == x.row.id) {
            let Some(plan) = &u.plan else { continue };
            let from_record = addendum_of(x, plan, x.parity.as_deref());
            let (parity, parity_count) = match from_record {
                (SqlValue::Null, _) => addendum_of(x, plan, u.parity.as_deref()),
                found => found,
            };
            let swapped = || {
                vec![
                    text(x.row.id.as_str()),
                    SqlValue::Blob(u.stored.clone()),
                    parity.clone(),
                ]
            };
            stmts.push((
                c.sql
                    .dialect()
                    .pick(DROP_PASSES_FOR_SWAP, DROP_PASSES_FOR_SWAP_PG),
                swapped(),
            ));
            stmts.push((
                c.sql
                    .dialect()
                    .pick(FENCE_CLAIMS_FOR_SWAP, FENCE_CLAIMS_FOR_SWAP_PG),
                swapped(),
            ));
            stmts.push((
                REPLACE_UNREADABLE_PLAN,
                vec![
                    text(x.row.id.as_str()),
                    SqlValue::Int(i64::try_from(x.plan.as_ref().map_or(0, Vec::len)).unwrap_or(0)),
                    SqlValue::Int(i64::from(x.row.plan_rev)),
                    SqlValue::Blob(plan.clone()),
                    SqlValue::Blob(u.stored.clone()),
                    parity,
                    parity_count,
                ],
            ));
        }
        for a in addenda.iter().filter(|a| a.extent == x.row.id) {
            let read = || {
                vec![
                    text(a.extent.as_str()),
                    SqlValue::Blob(a.plan.clone()),
                    a.stored.clone(),
                    a.stored_count.clone(),
                ]
            };
            stmts.push((
                c.sql
                    .dialect()
                    .pick(DROP_PASSES_FOR_ADDENDUM, DROP_PASSES_FOR_ADDENDUM_PG),
                read(),
            ));
            stmts.push((c.sql.dialect().pick(FENCE_CLAIMS, FENCE_CLAIMS_PG), read()));
            let mut params = read();
            params.extend([a.parity.clone(), a.parity_count.clone()]);
            stmts.push((
                c.sql.dialect().pick(REPLACE_ADDENDUM, REPLACE_ADDENDUM_PG),
                params,
            ));
        }
        if stmts.len() >= BATCH_STATEMENTS {
            c.sql.batch(core::mem::take(&mut stmts)).await?;
        }
    }
    if !stmts.is_empty() {
        c.sql.batch(stmts).await?;
    }
    Ok(unreadable
        .into_iter()
        .filter(|u| u.plan.is_none())
        .map(|u| u.extent)
        .collect())
}

pub(super) async fn replay_damaged<S: Sql>(
    c: &SqlCatalog<S>,
    limit: u32,
) -> Result<(u64, Vec<GenerationId>)> {
    let count = c.sql.query(COUNT_DAMAGED, &[]).await?;
    let count = match count.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => u64::try_from(*n).unwrap_or(0),
        _ => return Err(BridgeError::Sql("row decode: damaged count".into())),
    };
    let rows = c
        .sql
        .query(LIST_DAMAGED, &[SqlValue::Int(i64::from(limit))])
        .await?;
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        match row.as_slice() {
            [SqlValue::Text(id)] => ids.push(GenerationId::new(id.clone())),
            _ => return Err(BridgeError::Sql("row decode: damaged id".into())),
        }
    }
    Ok((count, ids))
}

pub(super) async fn held_extents<S: Sql>(
    c: &SqlCatalog<S>,
    after: &str,
    limit: u32,
) -> Result<Vec<ExtentId>> {
    let rows = c
        .sql
        .query(
            REPLAY_HELD_PAGE,
            &[text(after), SqlValue::Int(i64::from(limit))],
        )
        .await?;
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        match row.as_slice() {
            [SqlValue::Text(id)] => ids.push(ExtentId::new(id.clone())),
            _ => return Err(BridgeError::Sql("row decode: held extent".into())),
        }
    }
    Ok(ids)
}

const BEGIN_ATTEMPTS: u32 = 4;

pub(super) async fn restore_begin<S: Sql>(
    c: &SqlCatalog<S>,
    since: UnixMs,
    now: UnixMs,
) -> Result<std::result::Result<UnixMs, UnixMs>> {
    for _ in 0..BEGIN_ATTEMPTS {
        let rows = c.sql.query(REPLAY_STATE, &[]).await?;
        let before = match rows.first().map(Vec::as_slice) {
            None => None,
            Some([SqlValue::Int(mark), SqlValue::Int(ended), SqlValue::Int(point)]) => {
                if *ended == 0 && *point >= 0 && since.0 > *point {
                    return Ok(Err(UnixMs(*point)));
                }
                Some(*mark)
            }
            Some(_) => return Err(BridgeError::Sql("row decode: restore mark".into())),
        };
        let run = before.map_or(now.0, |mark| now.0.max(mark.saturating_add(1)));
        let first_key = start_after(GENERATION_PREFIX, since);
        let first_read = first_key
            .strip_prefix(RECORD_PREFIX)
            .ok_or(BridgeError::Invalid("a record key without its prefix"))?;
        let stmts: Vec<Stmt> = vec![
            (
                c.sql.dialect().pick(GUARD_REPLAY_RUN, GUARD_REPLAY_RUN_PG),
                vec![opt(before, SqlValue::Int)],
            ),
            (GUARD_REPLAY_WINDOW, vec![ms(since)]),
            (PRUNE_WRITE_INTENTS, vec![text(first_read)]),
            (ARM_REPLAY, vec![ms(since), SqlValue::Int(run)]),
        ];
        match c.sql.batch(stmts).await {
            Ok(_) => return Ok(Ok(UnixMs(run))),
            Err(BridgeError::GuardFailed) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(BridgeError::Sql("restore mark kept moving".into()))
}

pub(super) async fn restore_finish<S: Sql>(
    c: &SqlCatalog<S>,
    run: UnixMs,
    now: UnixMs,
    stamp: u64,
    seen: Option<u64>,
    catalogue: &str,
) -> Result<bool> {
    let seen = match seen {
        Some(counter) => int(counter)?,
        None => SqlValue::Null,
    };
    let changed = c
        .sql
        .batch(vec![
            (
                c.sql.dialect().pick(LEVEL_STAMP, LEVEL_STAMP_PG),
                vec![int(stamp)?, ms(run), text(catalogue), seen],
            ),
            (FINISH_REPLAY_STATE, vec![ms(now), ms(run), int(stamp)?]),
        ])
        .await?;
    Ok(changed.get(1) == Some(&1))
}

pub(super) async fn stamp<S: Sql>(c: &SqlCatalog<S>, catalogue: &str) -> Result<StampRow> {
    let rows = c.sql.query(READ_STAMP, &[text(catalogue)]).await?;
    match rows.first().map(Vec::as_slice) {
        None => Ok(StampRow {
            counter: None,
            rolled_back: false,
        }),
        Some([_, _, SqlValue::Int(0)]) => Err(crate::stamp::ERR_CATALOGUE_ID),
        Some([SqlValue::Int(counter), SqlValue::Int(rolled), SqlValue::Int(_)]) => Ok(StampRow {
            counter: Some(
                u64::try_from(*counter)
                    .map_err(|_| BridgeError::Sql("row decode: stamp counter".into()))?,
            ),
            rolled_back: *rolled != 0,
        }),
        _ => Err(BridgeError::Sql("row decode: rollback stamp".into())),
    }
}

pub(super) async fn stamp_advance<S: Sql>(
    c: &SqlCatalog<S>,
    from: Option<u64>,
    catalogue: &str,
) -> Result<bool> {
    let changed = match from {
        None => c.sql.exec(SEED_STAMP, &[text(catalogue)]).await?,
        Some(from) => c.sql.exec(ADVANCE_STAMP, &[int(from)?]).await?,
    };
    Ok(changed == 1)
}

pub(super) async fn stamp_rolled_back<S: Sql>(
    c: &SqlCatalog<S>,
    seen: Option<u64>,
    now: UnixMs,
    catalogue: &str,
) -> Result<bool> {
    let changed = match seen {
        None => {
            c.sql
                .exec(SEED_ROLLBACK_MARK, &[ms(now), text(catalogue)])
                .await?
        }
        Some(seen) => c.sql.exec(MARK_ROLLBACK, &[ms(now), int(seen)?]).await?,
    };
    Ok(changed == 1)
}

pub(super) async fn restore_pending<S: Sql>(c: &SqlCatalog<S>) -> Result<bool> {
    let rows = c.sql.query(REPLAY_ACTIVE, &[]).await?;
    match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => Ok(*n != 0),
        _ => Err(BridgeError::Sql("row decode: restore state".into())),
    }
}

pub(super) fn guard_no_replay() -> Stmt {
    (GUARD_NO_REPLAY, Vec::new())
}

pub(super) async fn restore_progress<S: Sql>(
    c: &SqlCatalog<S>,
    run: UnixMs,
) -> Result<Option<RestoreProgress>> {
    let rows = c.sql.query(REPLAY_PROGRESS, &[ms(run)]).await?;
    let bad = || BridgeError::Sql("row decode: restore progress".into());
    match rows.first().map(Vec::as_slice) {
        None => Ok(None),
        Some([SqlValue::Int(since), SqlValue::Null, _, _, SqlValue::Int(ended)]) => {
            Ok(Some(RestoreProgress {
                since: UnixMs(*since),
                reached: None,
                ended: *ended != 0,
            }))
        }
        Some(
            [SqlValue::Int(since), SqlValue::Int(phase), SqlValue::Text(after), SqlValue::Int(extent), SqlValue::Int(ended)],
        ) => Ok(Some(RestoreProgress {
            since: UnixMs(*since),
            reached: Some(ReplayMark {
                phase: i16::try_from(*phase).map_err(|_| bad())?,
                after: after.clone(),
                extent: u32::try_from(*extent).map_err(|_| bad())?,
            }),
            ended: *ended != 0,
        })),
        Some(_) => Err(bad()),
    }
}

pub(super) async fn restore_advance<S: Sql>(
    c: &SqlCatalog<S>,
    run: UnixMs,
    next: &ReplayMark,
) -> Result<()> {
    c.sql
        .exec(
            ADVANCE_REPLAY_PROGRESS,
            &[
                ms(run),
                SqlValue::Int(i64::from(next.phase)),
                text(&next.after),
                SqlValue::Int(i64::from(next.extent)),
            ],
        )
        .await?;
    Ok(())
}

const LOST_CHUNK: usize = 50;

const UNREAD_ROWS: usize = 500;

async fn has_lost_extent<S: Sql>(c: &SqlCatalog<S>, values: &[String]) -> Result<bool> {
    for value in values {
        let rows = c
            .sql
            .query_after_refusal(
                c.sql
                    .dialect()
                    .pick(EXTENT_HAS_NO_COPY, EXTENT_HAS_NO_COPY_PG),
                &[SqlValue::Text(value.clone())],
            )
            .await?;
        if !rows.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn has_unread_extent<S: Sql>(
    c: &SqlCatalog<S>,
    placements: &[ExtentPlacement],
    limits: SqlLimits,
) -> Result<bool> {
    let window = SqlLimits {
        set_rows: limits.set_rows.min(UNREAD_ROWS),
        ..limits
    };
    for value in super::publish::placement_values(placements, window)? {
        let sizes = c
            .sql
            .query(
                c.sql
                    .dialect()
                    .pick(UNREAD_PLAN_SIZES, UNREAD_PLAN_SIZES_PG),
                &[SqlValue::Text(value)],
            )
            .await?;
        let mut sized = Vec::with_capacity(sizes.len());
        for row in sizes {
            let mut r = super::uploads::Cols::new(row);
            let id = r.text()?;
            let bytes: u64 = r.num()?;
            sized.push((id, bytes));
        }
        for ids in plan_runs(&sized, limits)? {
            let rows = c
                .sql
                .query(
                    c.sql
                        .dialect()
                        .pick(UNREAD_PLAN_VALUES, UNREAD_PLAN_VALUES_PG),
                    &[SqlValue::Text(ids)],
                )
                .await?;
            for row in rows {
                let mut r = super::uploads::Cols::new(row);
                let id = ExtentId::new(r.text()?);
                let cipher_size: u64 = r.num()?;
                let stored = r.blob()?;
                if crate::plan::expand(&id, cipher_size, &stored, None, None).is_err() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn plan_runs(sized: &[(String, u64)], limits: SqlLimits) -> Result<Vec<String>> {
    let budget = u64::try_from(limits.result_bytes).unwrap_or(u64::MAX);
    let mut runs = Vec::new();
    let mut run = String::new();
    let mut held = 0u64;
    for (id, bytes) in sized {
        let id = serde_json::to_string(id)
            .map_err(|_| BridgeError::Invalid("an extent id that is not JSON text"))?;
        let full = held.saturating_add(*bytes) > budget
            || run.len().saturating_add(id.len()).saturating_add(2) > limits.value_bytes;
        if !run.is_empty() && full {
            run.push(']');
            runs.push(core::mem::take(&mut run));
            held = 0;
        }
        run.push(if run.is_empty() { '[' } else { ',' });
        run.push_str(&id);
        held = held.saturating_add(*bytes);
    }
    if !run.is_empty() {
        run.push(']');
        runs.push(run);
    }
    Ok(runs)
}

pub(super) async fn replay_twin<S: Sql>(
    c: &SqlCatalog<S>,
    g: &GenerationRow,
    placements: &[ExtentPlacement],
) -> Result<Option<GenerationId>> {
    let Some(live) = super::objects::live_generation_asked(c, &g.bucket_id, &g.key, true).await?
    else {
        return Ok(None);
    };
    let distinct = placements.windows(2).all(|w| w[0].seq < w[1].seq);
    if live.size != g.size
        || live.etag != g.etag
        || usize::try_from(live.extent_count).ok() != Some(placements.len())
        || !distinct
    {
        return Ok(None);
    }
    let count = |rows: Vec<crate::ports::Row>| match rows.first().map(Vec::as_slice) {
        Some([SqlValue::Int(n)]) => {
            u64::try_from(*n).map_err(|_| BridgeError::Sql("row decode: twin count".into()))
        }
        _ => Err(BridgeError::Sql("row decode: twin count".into())),
    };
    let wanted = placements.len() as u64;
    let held = count(
        c.sql
            .query_after_refusal(COUNT_REPLAY_EXTENTS, &[text(live.id.as_str())])
            .await?,
    )?;
    if held != wanted {
        return Ok(None);
    }
    let mut same = 0u64;
    for value in super::publish::placement_values(placements, c.sql.limits())? {
        same += count(
            c.sql
                .query_after_refusal(
                    c.sql
                        .dialect()
                        .pick(COUNT_MATCHED_PLACEMENTS, COUNT_MATCHED_PLACEMENTS_PG),
                    &[text(live.id.as_str()), SqlValue::Text(value)],
                )
                .await?,
        )?;
    }
    Ok((same == wanted).then_some(live.id))
}

async fn has_older<S: Sql>(
    c: &SqlCatalog<S>,
    g: &GenerationRow,
    after_refusal: bool,
) -> Result<bool> {
    let sql = HAS_OLDER_GENERATION;
    let params = [
        text(g.bucket_id.as_str()),
        text(&g.key),
        text(g.id.as_str()),
    ];
    let older = if after_refusal {
        c.sql.query_after_refusal(sql, &params).await?
    } else {
        c.sql.query(sql, &params).await?
    };
    Ok(!older.is_empty())
}

pub(super) async fn replay_publish<S: Sql>(
    c: &SqlCatalog<S>,
    g: &GenerationRow,
    placements: &[ExtentPlacement],
    now: UnixMs,
) -> Result<ReplayPublish> {
    if g.state != GenerationState::Live
        || g.retired_at.is_some()
        || usize::try_from(g.extent_count).ok() != Some(placements.len())
    {
        return Err(BridgeError::Invalid(
            "replay does not describe one live generation",
        ));
    }
    let limits = c.sql.limits();
    if has_older(c, g, false).await? && has_unread_extent(c, placements, limits).await? {
        return Ok(ReplayPublish::Damaged);
    }
    let values = super::publish::placement_values(placements, limits)?;
    let gen_id = || text(g.id.as_str());
    let bucket = || text(g.bucket_id.as_str());
    let versions = c.sql.supports_bucket_versioning();
    let mut stmts: Vec<Stmt> = Vec::with_capacity(14 + 2 * values.len());
    stmts.push((
        if versions {
            GUARD_REPLAY_NEW_GENERATION_VERSIONS
        } else {
            GUARD_REPLAY_NEW_GENERATION
        },
        vec![gen_id(), bucket(), text(&g.key)],
    ));
    stmts.push(clear_floor(&g.bucket_id, &g.key, &g.id));
    stmts.push(insert_live(g)?);
    stmts.extend(super::publish::adopt_in(
        c.sql.dialect(),
        &g.id,
        &g.bucket_id,
        super::publish::Source::Record,
        &values,
    ));
    stmts.push((
        GUARD_REPLAY_TILING,
        vec![
            gen_id(),
            SqlValue::Int(i64::from(g.extent_count)),
            uint(g.size)?,
        ],
    ));
    stmts.push((GUARD_DAMAGED_REPLAY, vec![gen_id(), bucket(), text(&g.key)]));
    stmts.push((
        c.sql
            .dialect()
            .pick(INSERT_REPLAY_OUTBOX, INSERT_REPLAY_OUTBOX_PG),
        vec![gen_id(), ms(now)],
    ));
    stmts.push((REARM_REPLAY_OUTBOX, vec![gen_id(), ms(now)]));
    stmts.push((CLOSE_REPLAY_GC, vec![gen_id(), ms(now)]));
    if versions {
        stmts.extend(super::versioning::replaced_in(
            &g.bucket_id,
            &g.key,
            &g.id,
            now,
        ));
    } else {
        stmts.extend(retire_live_in(
            c.sql.dialect(),
            &g.bucket_id,
            &g.key,
            GenerationState::Superseded,
            now,
        ));
    }
    stmts.push((
        SET_REPLAY_LIVE_POINTER,
        vec![bucket(), text(&g.key), gen_id()],
    ));
    if versions {
        stmts.extend(super::versioning::stamp_stmts(&g.bucket_id, &g.id));
    }
    match c.sql.batch(stmts).await {
        Ok(_) => Ok(ReplayPublish::Published),
        Err(BridgeError::GuardFailed) => {
            if has_older(c, g, true).await? && has_lost_extent(c, &values).await? {
                Ok(ReplayPublish::Damaged)
            } else {
                Ok(ReplayPublish::Refused)
            }
        }
        Err(e) => Err(e),
    }
}

fn insert_live(g: &GenerationRow) -> Result<Stmt> {
    Ok((
        INSERT_REPLAY_GENERATION,
        vec![
            text(g.id.as_str()),
            text(g.bucket_id.as_str()),
            text(&g.key),
            uint(g.size)?,
            text(&g.etag),
            opt(g.checksum_json.as_deref(), text),
            text(&g.content_json),
            text(&g.user_meta_json),
            SqlValue::Int(i64::from(g.extent_count)),
            ms(g.created_at),
        ],
    ))
}

const FENCE_CLAIMS_PG: &str =
    "UPDATE outbox SET lease_token = lease_token + 1, lease_owner = NULL, lease_until = NULL, \
       cursor = CASE stage WHEN 'verify' THEN 0 ELSE cursor END \
     WHERE extent_id = ?1 \
       AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
         AND parity IS NOT DISTINCT FROM ?3 AND parity_count IS NOT DISTINCT FROM ?4::bigint)";

const INSERT_BUCKET: &str =
    "INSERT OR IGNORE INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, \
           created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)";

const INSERT_BUCKET_PG: &str =
    "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, \
           created_at) VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT DO NOTHING";

const INSERT_ARTICLE: &str =
    "INSERT OR IGNORE INTO articles(extent_id, idx, message_id, newsgroup, headers, \
           cipher_offset, cipher_len, payload_sha256, yenc_name, state) \
           SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 \
           WHERE (SELECT plan FROM extents WHERE id = ?1) IS NULL";

const INSERT_ARTICLE_PG: &str =
    "INSERT INTO articles(extent_id, idx, message_id, newsgroup, headers, \
           cipher_offset, cipher_len, payload_sha256, yenc_name, state) \
           SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 \
           WHERE (SELECT plan FROM extents WHERE id = ?1) IS NULL ON CONFLICT DO NOTHING";

const INSERT_EXTENT: &str =
    "INSERT OR IGNORE INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
           plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
           plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
         VALUES (?1,?2,NULL,'staged',NULL,NULL,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL,?12,?13)";

const INSERT_EXTENT_PG: &str = "INSERT INTO extents(id, bucket_id, generation_id, state, seq, plain_offset, \
           plain_size, cipher_size, media_header, key_mode, wrapped_file_key, plain_md5, \
           plain_sha256, cipher_sha256, safety_state, article_count, plan_rev, created_at) \
         VALUES (?1,?2,NULL,'staged',NULL,NULL,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL,?12,?13) ON CONFLICT DO NOTHING";

const DROP_PASSES_FOR_SWAP: &str = "DELETE FROM verifications WHERE extent_id = ?1 \
                   AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
                     AND parity IS NOT ?3)";

const DROP_PASSES_FOR_SWAP_PG: &str = "DELETE FROM verifications WHERE extent_id = ?1 \
                   AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
                     AND parity IS DISTINCT FROM ?3)";

const FENCE_CLAIMS_FOR_SWAP: &str =
    "UPDATE outbox SET lease_token = lease_token + 1, lease_owner = NULL, \
                   lease_until = NULL, \
                   cursor = CASE stage WHEN 'verify' THEN 0 ELSE cursor END \
                 WHERE extent_id = ?1 \
                   AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
                     AND parity IS NOT ?3)";

const FENCE_CLAIMS_FOR_SWAP_PG: &str =
    "UPDATE outbox SET lease_token = lease_token + 1, lease_owner = NULL, \
                   lease_until = NULL, \
                   cursor = CASE stage WHEN 'verify' THEN 0 ELSE cursor END \
                 WHERE extent_id = ?1 \
                   AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
                     AND parity IS DISTINCT FROM ?3)";

const DROP_PASSES_FOR_ADDENDUM: &str = "DELETE FROM verifications WHERE extent_id = ?1 \
                   AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
                     AND parity IS ?3 AND quote(parity_count) = ?4)";

const DROP_PASSES_FOR_ADDENDUM_PG: &str = "DELETE FROM verifications WHERE extent_id = ?1 \
                   AND EXISTS (SELECT 1 FROM extents WHERE id = ?1 AND plan = ?2 \
                     AND parity IS NOT DISTINCT FROM ?3 AND parity_count IS NOT DISTINCT FROM ?4::bigint)";

const REPLACE_ADDENDUM: &str = "UPDATE extents SET parity = ?5, parity_count = ?6 \
                 WHERE id = ?1 AND plan = ?2 AND parity IS ?3 AND quote(parity_count) = ?4";

const REPLACE_ADDENDUM_PG: &str = "UPDATE extents SET parity = ?5, parity_count = ?6 \
                 WHERE id = ?1 AND plan = ?2 AND parity IS NOT DISTINCT FROM ?3 AND parity_count IS NOT DISTINCT FROM ?4::bigint";

fn unreadable_plan_sql(dialect: crate::ports::Dialect, arity: usize) -> String {
    let marks = vec!["?"; arity].join(",");
    match dialect {
        crate::ports::Dialect::Sqlite => format!(
            "SELECT id, cipher_size, plan, parity, \
                       CASE WHEN typeof(parity_count) = 'real' \
                           OR (typeof(parity_count) = 'integer' \
                             AND parity_count NOT BETWEEN 0 AND 4294967295) \
                         THEN quote(parity_count) ELSE parity_count END, \
                       quote(parity_count) \
                     FROM extents WHERE id IN ({marks}) AND plan IS NOT NULL"
        ),
        crate::ports::Dialect::Postgres => format!(
            "SELECT id, cipher_size, plan, parity, \
            parity_count, parity_count FROM extents WHERE id IN ({marks}) AND plan IS NOT NULL"
        ),
    }
}

const GUARD_REPLAY_RUN: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
                   (SELECT started_at FROM restore_state WHERE id = 1) IS NOT ?1";

const GUARD_REPLAY_RUN_PG: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
                   (SELECT started_at FROM restore_state WHERE id = 1) IS DISTINCT FROM ?1";

const LEVEL_STAMP: &str = "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
                 SELECT 1, ?1, ?3, NULL WHERE EXISTS (SELECT 1 FROM restore_state \
                   WHERE id = 1 AND started_at = ?2 AND state = 'replaying') \
                   AND (SELECT counter FROM rollback_stamp WHERE id = 1) IS ?4 \
                 ON CONFLICT(id) DO UPDATE SET \
                   counter = max(counter, excluded.counter), rolled_back_at = NULL";

const LEVEL_STAMP_PG: &str = "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
                 SELECT 1, ?1, ?3, NULL WHERE EXISTS (SELECT 1 FROM restore_state \
                   WHERE id = 1 AND started_at = ?2 AND state = 'replaying') \
                   AND (SELECT counter FROM rollback_stamp WHERE id = 1) IS NOT DISTINCT FROM ?4 \
                 ON CONFLICT(id) DO UPDATE SET \
                   counter = GREATEST(rollback_stamp.counter, excluded.counter), rolled_back_at = NULL";

macro_rules! damaged {
    () => {
        "FROM objects o WHERE EXISTS (SELECT 1 FROM generation_extents ge \
         JOIN extents e ON e.id = ge.extent_id \
         WHERE ge.generation_id = o.generation_id AND e.safety_state = 'deleted' \
           AND e.plan IS NULL \
           AND NOT EXISTS (SELECT 1 FROM articles a WHERE a.extent_id = e.id))"
    };
}

const COUNT_DAMAGED: &str = concat!("SELECT COUNT(*) ", damaged!());
const LIST_DAMAGED: &str = concat!(
    "SELECT o.generation_id ",
    damaged!(),
    " ORDER BY o.generation_id LIMIT ?1"
);

const UNREAD_PLAN_SIZES: &str = "SELECT e.id, length(e.plan) FROM json_each(?1) j \
                   CROSS JOIN extents e ON e.id = json_extract(j.value,'$[0]') \
                  WHERE +e.safety_state = 'deleted' AND e.plan IS NOT NULL";

const UNREAD_PLAN_SIZES_PG: &str =
    "SELECT e.id, octet_length(e.plan) FROM jsonb_array_elements(?1::jsonb) AS j(value) \
                   JOIN extents e ON e.id = (j.value->>0) \
                  WHERE e.safety_state = 'deleted' AND e.plan IS NOT NULL";

const UNREAD_PLAN_VALUES: &str = "SELECT e.id, e.cipher_size, e.plan FROM json_each(?1) j \
                       CROSS JOIN extents e ON e.id = j.value \
                      WHERE +e.safety_state = 'deleted' AND e.plan IS NOT NULL";

const UNREAD_PLAN_VALUES_PG: &str =
    "SELECT e.id, e.cipher_size, e.plan FROM jsonb_array_elements_text(?1::jsonb) AS j(value) \
                       JOIN extents e ON e.id = j.value \
                      WHERE e.safety_state = 'deleted' AND e.plan IS NOT NULL";

const COUNT_MATCHED_PLACEMENTS: &str =
    "SELECT COUNT(*) FROM json_each(?2) j CROSS JOIN generation_extents ge \
                         ON ge.generation_id = ?1 AND ge.seq = json_extract(j.value,'$[1]') \
                      WHERE ge.extent_id = json_extract(j.value,'$[0]') \
                        AND ge.plain_offset = json_extract(j.value,'$[2]')";

const COUNT_MATCHED_PLACEMENTS_PG: &str =
    "SELECT COUNT(*) FROM jsonb_array_elements(?2::jsonb) AS j(value) JOIN generation_extents ge \
                         ON ge.generation_id = ?1 AND ge.seq = (j.value->>1)::bigint \
                      WHERE ge.extent_id = (j.value->>0) \
                        AND ge.plain_offset = (j.value->>2)::bigint";

macro_rules! no_copy {
    () => {
        "e.safety_state = 'deleted' AND e.plan IS NULL \
     AND NOT EXISTS (SELECT 1 FROM articles a WHERE a.extent_id = e.id)"
    };
}

const EXTENT_HAS_NO_COPY: &str = concat!(
    "SELECT 1 FROM json_each(?1) j \
                       CROSS JOIN extents e ON e.id = json_extract(j.value,'$[0]') \
                      WHERE ",
    no_copy!(),
    " LIMIT 1"
);
const EXTENT_HAS_NO_COPY_PG: &str = concat!(
    "SELECT 1 FROM jsonb_array_elements(?1::jsonb) AS j(value) \
                       JOIN extents e ON e.id = (j.value->>0) \
                      WHERE ",
    no_copy!(),
    " LIMIT 1"
);

const INSERT_REPLAY_OUTBOX: &str =
    "INSERT OR IGNORE INTO outbox(extent_id, generation_id, stage, next_at, updated_at) \
         SELECT e.id, e.generation_id, \
                CASE e.safety_state WHEN 'held' THEN 'post' ELSE 'done' END, ?2, ?2 \
           FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1";

const INSERT_REPLAY_OUTBOX_PG: &str =
    "INSERT INTO outbox(extent_id, generation_id, stage, next_at, updated_at) \
         SELECT e.id, e.generation_id, \
                CASE e.safety_state WHEN 'held' THEN 'post' ELSE 'done' END, ?2, ?2 \
           FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 ON CONFLICT DO NOTHING";

const REPLAY_PROBE: &str = "SELECT (SELECT COUNT(*) FROM generations WHERE id = ?1), \
                    (SELECT COUNT(*) FROM objects WHERE bucket_id = ?2 AND key = ?3 \
                       AND generation_id > ?1)";

const RESTORE_PACKED_PLAN: &str =
    "UPDATE extents SET article_count = ?2, plan_rev = ?3, plan = ?4, \
                   parity = ?5, parity_count = ?6 \
                 WHERE id = ?1 AND plan IS NULL \
                   AND NOT EXISTS (SELECT 1 FROM articles WHERE extent_id = ?1)";

const RESTORE_UNPACKED_COUNT: &str = "UPDATE extents SET article_count = ?2, plan_rev = ?3 \
                 WHERE id = ?1 AND article_count IS NULL";

const SET_ABSENT_SAFETY: &str =
    "UPDATE extents SET safety_state = 'deleted', evict_seq = evict_seq + 1 \
             WHERE id = ?1 AND safety_state IN ('held', 'releasing')";

const TERMINATE_ABSENT_OUTBOX: &str = "UPDATE outbox SET stage = 'done', lease_owner = NULL, lease_until = NULL, \
               sent_at = NULL, updated_at = ?2 WHERE extent_id = ?1 AND stage IN ('post', 'verify', 'release')";

const RESTORE_ARTICLES_POSTED: &str =
    "UPDATE articles SET state = 'posted' WHERE extent_id = ?1 AND state = 'planned'";

const RESTORE_EXTENT_POSTED: &str = "UPDATE extents SET posted_at = ?2 \
             WHERE id = ?1 AND plan IS NOT NULL AND posted_at IS NULL";

const REPLACE_UNREADABLE_PLAN: &str =
    "UPDATE extents SET article_count = ?2, plan_rev = ?3, plan = ?4, \
                   parity = ?6, parity_count = ?7 \
                 WHERE id = ?1 AND plan = ?5";

const REPLAY_HELD_PAGE: &str =
    "SELECT id FROM extents WHERE id > ?1 AND safety_state IN ('held', 'releasing') \
             ORDER BY id LIMIT ?2";

const REPLAY_STATE: &str =
    "SELECT started_at, state = 'complete', since_ms FROM restore_state WHERE id = 1";

const GUARD_REPLAY_WINDOW: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (SELECT 1 FROM restore_state \
                   WHERE id = 1 AND state <> 'complete' AND since_ms >= 0 AND ?1 > since_ms)";

const PRUNE_WRITE_INTENTS: &str = "DELETE FROM write_intents WHERE NOT \
                   (state = 'kept' AND generation_id IS NOT NULL AND generation_id <= ?1)";

const ARM_REPLAY: &str = "INSERT INTO restore_state(id, state, since_ms, started_at, finished_at) \
                 VALUES (1, 'replaying', ?1, ?2, NULL) \
                 ON CONFLICT(id) DO UPDATE SET state = 'replaying', since_ms = excluded.since_ms, \
                   started_at = excluded.started_at, \
                   finished_at = NULL, reached_phase = NULL, reached_after = NULL, \
                   reached_extent = NULL";

const FINISH_REPLAY_STATE: &str = "UPDATE restore_state SET state = 'complete', \
                   finished_at = COALESCE(finished_at, ?1) \
                 WHERE id = 1 AND started_at = ?2 AND (state = 'complete' OR EXISTS \
                   (SELECT 1 FROM rollback_stamp WHERE id = 1 AND counter >= ?3 \
                    AND rolled_back_at IS NULL))";

const READ_STAMP: &str = "SELECT counter, rolled_back_at IS NOT NULL, catalogue_id = ?1 \
             FROM rollback_stamp WHERE id = 1";

const SEED_STAMP: &str = "INSERT INTO rollback_stamp(id, counter, catalogue_id) VALUES (1, 1, ?1) \
                     ON CONFLICT(id) DO NOTHING";

const ADVANCE_STAMP: &str = "UPDATE rollback_stamp SET counter = counter + 1 \
                     WHERE id = 1 AND counter = ?1 AND rolled_back_at IS NULL";

const SEED_ROLLBACK_MARK: &str =
    "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
                     VALUES (1, 0, ?2, ?1) ON CONFLICT(id) DO NOTHING";

const MARK_ROLLBACK: &str = "UPDATE rollback_stamp SET rolled_back_at = ?1 \
                     WHERE id = 1 AND counter = ?2 AND rolled_back_at IS NULL";

macro_rules! replay_active {
    () => {
        "(SELECT COUNT(*) FROM restore_state WHERE state <> 'complete') \
                  + (SELECT COUNT(*) FROM rollback_stamp \
                     WHERE id = 1 AND rolled_back_at IS NOT NULL)"
    };
}
pub(super) use replay_active;
const REPLAY_ACTIVE: &str = concat!("SELECT ", replay_active!());

const GUARD_NO_REPLAY: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS \
           (SELECT 1 FROM restore_state WHERE id = 1 AND state <> 'complete') \
           OR EXISTS (SELECT 1 FROM rollback_stamp WHERE id = 1 AND rolled_back_at IS NOT NULL)";

const REPLAY_PROGRESS: &str =
    "SELECT since_ms, reached_phase, reached_after, reached_extent, state = 'complete' \
             FROM restore_state WHERE id = 1 AND started_at = ?1";

const ADVANCE_REPLAY_PROGRESS: &str =
    "UPDATE restore_state SET reached_phase = ?2, reached_after = ?3, reached_extent = ?4 \
             WHERE id = 1 AND started_at = ?1 AND (reached_phase IS NULL \
               OR (reached_phase, reached_after, reached_extent) < (?2, ?3, ?4))";

const COUNT_REPLAY_EXTENTS: &str =
    "SELECT COUNT(*) FROM generation_extents WHERE generation_id = ?1";

const HAS_OLDER_GENERATION: &str = "SELECT 1 FROM generations WHERE bucket_id = ?1 AND key = ?2 \
               AND id < ?3 LIMIT 1";

const GUARD_REPLAY_NEW_GENERATION: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (SELECT 1 FROM generations WHERE id = ?1) \
         OR EXISTS (SELECT 1 FROM objects WHERE bucket_id = ?2 AND key = ?3 \
                    AND generation_id > ?1)";

const GUARD_REPLAY_NEW_GENERATION_VERSIONS: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (SELECT 1 FROM generations WHERE id = ?1) \
         OR EXISTS (SELECT 1 FROM objects WHERE bucket_id = ?2 AND key = ?3 \
                    AND generation_id > ?1) \
         OR EXISTS (SELECT 1 FROM generations WHERE bucket_id = ?2 AND key = ?3 \
                    AND (state = 'live' OR delete_marker = 1) AND id > ?1)";

const GUARD_REPLAY_TILING: &str = "INSERT INTO tx_guard(ok) SELECT 0 WHERE \
           (SELECT COUNT(*) FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
             WHERE ge.generation_id = ?1 AND e.wrapped_file_key IS NOT NULL) <> ?2 \
           OR (SELECT COALESCE(SUM(e.plain_size), 0) FROM generation_extents ge \
                 JOIN extents e ON e.id = ge.extent_id WHERE ge.generation_id = ?1) <> ?3 \
           OR EXISTS (SELECT 1 FROM (SELECT ge.plain_offset AS plain_offset, \
                SUM(e.plain_size) OVER (ORDER BY ge.seq \
                ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS expected \
                FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
               WHERE ge.generation_id = ?1) \
              WHERE plain_offset <> COALESCE(expected, 0))";

const GUARD_DAMAGED_REPLAY: &str =
    "INSERT INTO tx_guard(ok) SELECT 0 WHERE EXISTS (SELECT 1 FROM generations \
           WHERE bucket_id = ?2 AND key = ?3 AND id < ?1) \
         AND EXISTS (SELECT 1 FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
          WHERE ge.generation_id = ?1 AND e.safety_state = 'deleted' AND e.plan IS NULL \
            AND NOT EXISTS (SELECT 1 FROM articles a WHERE a.extent_id = e.id))";

const REARM_REPLAY_OUTBOX: &str = "UPDATE outbox SET stage = CASE (SELECT e.safety_state FROM extents e \
                                          WHERE e.id = outbox.extent_id) \
                                   WHEN 'held' THEN 'post' WHEN 'releasing' THEN 'release' \
                                   ELSE 'done' END, \
                attempts = 0, cursor = 0, last_error = NULL, next_at = ?2, updated_at = ?2, \
                sent_at = NULL, lease_token = lease_token + 1, lease_owner = NULL, lease_until = NULL \
          WHERE stage = 'cancelled' AND extent_id IN \
                (SELECT extent_id FROM generation_extents WHERE generation_id = ?1)";

const CLOSE_REPLAY_GC: &str = "UPDATE gc SET done_at = ?2 WHERE done_at IS NULL AND extent_id IN \
                (SELECT extent_id FROM generation_extents WHERE generation_id = ?1)";

const SET_REPLAY_LIVE_POINTER: &str =
    "INSERT INTO objects(bucket_id, key, generation_id) VALUES (?1, ?2, ?3) \
         ON CONFLICT(bucket_id, key) DO UPDATE SET generation_id = excluded.generation_id";

const INSERT_REPLAY_GENERATION: &str =
    "INSERT INTO generations(id, bucket_id, key, state, size, etag, checksum_json, \
           content_json, user_meta_json, extent_count, created_at, retired_at) \
         VALUES (?1,?2,?3,'live',?4,?5,?6,?7,?8,?9,?10,NULL)";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(super) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    const I: SqlValue = SqlValue::Int(0);
    const T: SqlValue = SqlValue::Text(String::new());
    const B: SqlValue = SqlValue::Blob(Vec::new());
    let mut statements = vec![
        (FENCE_CLAIMS_PG.to_owned(), vec![T, B, B, I]),
        (INSERT_BUCKET_PG.to_owned(), vec![T, T, T, B, I, I, I]),
        (
            INSERT_ARTICLE_PG.to_owned(),
            vec![T, I, T, T, B, I, I, B, T, T],
        ),
        (
            INSERT_EXTENT_PG.to_owned(),
            vec![T, T, I, I, B, I, B, B, B, B, T, I, I],
        ),
        (DROP_PASSES_FOR_SWAP_PG.to_owned(), vec![T, B, B]),
        (FENCE_CLAIMS_FOR_SWAP_PG.to_owned(), vec![T, B, B]),
        (DROP_PASSES_FOR_ADDENDUM_PG.to_owned(), vec![T, B, B, I]),
        (REPLACE_ADDENDUM_PG.to_owned(), vec![T, B, B, I, B, I]),
        (GUARD_REPLAY_RUN_PG.to_owned(), vec![I]),
        (LEVEL_STAMP_PG.to_owned(), vec![I, I, T, I]),
        (COUNT_DAMAGED.to_owned(), vec![]),
        (LIST_DAMAGED.to_owned(), vec![I]),
        (UNREAD_PLAN_SIZES_PG.to_owned(), vec![T]),
        (UNREAD_PLAN_VALUES_PG.to_owned(), vec![T]),
        (COUNT_MATCHED_PLACEMENTS_PG.to_owned(), vec![T, T]),
        (EXTENT_HAS_NO_COPY_PG.to_owned(), vec![T]),
        (INSERT_REPLAY_OUTBOX_PG.to_owned(), vec![T, I]),
        (REPLAY_PROBE.to_owned(), vec![T, T, T]),
        (RESTORE_PACKED_PLAN.to_owned(), vec![T, I, I, B, B, I]),
        (RESTORE_UNPACKED_COUNT.to_owned(), vec![T, I, I]),
        (SET_ABSENT_SAFETY.to_owned(), vec![T]),
        (TERMINATE_ABSENT_OUTBOX.to_owned(), vec![T, I]),
        (RESTORE_ARTICLES_POSTED.to_owned(), vec![T]),
        (RESTORE_EXTENT_POSTED.to_owned(), vec![T, I]),
        (
            REPLACE_UNREADABLE_PLAN.to_owned(),
            vec![T, I, I, B, B, B, I],
        ),
        (REPLAY_HELD_PAGE.to_owned(), vec![T, I]),
        (REPLAY_STATE.to_owned(), vec![]),
        (GUARD_REPLAY_WINDOW.to_owned(), vec![I]),
        (PRUNE_WRITE_INTENTS.to_owned(), vec![T]),
        (ARM_REPLAY.to_owned(), vec![I, I]),
        (FINISH_REPLAY_STATE.to_owned(), vec![I, I, I]),
        (READ_STAMP.to_owned(), vec![T]),
        (SEED_STAMP.to_owned(), vec![T]),
        (ADVANCE_STAMP.to_owned(), vec![I]),
        (SEED_ROLLBACK_MARK.to_owned(), vec![I, T]),
        (MARK_ROLLBACK.to_owned(), vec![I, I]),
        (REPLAY_ACTIVE.to_owned(), vec![]),
        (GUARD_NO_REPLAY.to_owned(), vec![]),
        (REPLAY_PROGRESS.to_owned(), vec![I]),
        (ADVANCE_REPLAY_PROGRESS.to_owned(), vec![I, I, T, I]),
        (COUNT_REPLAY_EXTENTS.to_owned(), vec![T]),
        (HAS_OLDER_GENERATION.to_owned(), vec![T, T, T]),
        (
            GUARD_REPLAY_NEW_GENERATION_VERSIONS.to_owned(),
            vec![T, T, T],
        ),
        (GUARD_REPLAY_TILING.to_owned(), vec![T, I, I]),
        (GUARD_DAMAGED_REPLAY.to_owned(), vec![T, T, T]),
        (REARM_REPLAY_OUTBOX.to_owned(), vec![T, I]),
        (CLOSE_REPLAY_GC.to_owned(), vec![T, I]),
        (SET_REPLAY_LIVE_POINTER.to_owned(), vec![T, T, T]),
        (
            INSERT_REPLAY_GENERATION.to_owned(),
            vec![T, T, T, I, T, T, T, T, I, I],
        ),
    ];
    statements.extend((1..=LOST_CHUNK).map(|arity| {
        (
            unreadable_plan_sql(crate::ports::Dialect::Postgres, arity),
            vec![T; arity],
        )
    }));
    statements
}
