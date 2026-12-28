//! `POST /_admin/restore/check`: reads back from Usenet the extents that the
//! last replay left unchecked, with the articles compared as in a drill. It
//! changes no file, but it takes connection slots and records the health of
//! providers, as any read does.

use super::*;
use crate::articles::article_spans;
use crate::fetch::plan_covers;
use crate::recovery::read_article_plan;
use crate::replay::RecordRef;
use crate::types::ExtentId;
use serde::Serialize;

const PAGE: u32 = 16;

/// A call that has run this long ends after the extent it is reading.
const CALL_MS: i64 = 20_000;

const FILES_NAMED: u32 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CheckBody {
    cursor: Option<CheckCursor>,
}

/// `run_ms` is the replay that the check belongs to. A later one ends it.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum CheckCursor {
    After { run_ms: i64, after: String },
    Only { run_ms: i64, only: Vec<String> },
}

#[derive(Serialize)]
struct Unread {
    extent: String,
    files_total: u64,
    files: Vec<RecordRef>,
}

#[derive(Serialize)]
struct CheckReport {
    /// In the first and the last answer only. A check is complete when
    /// both name as many as it has looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    unchecked_total: Option<u64>,
    whole: u32,
    /// Every configured provider was asked for what is missing, none had it
    /// intact, and the parity does not cover it. Or neither the catalogue nor
    /// the records have an article plan, and the replay found no other copy.
    lost: Vec<Unread>,
    /// Not read, and not known to be lost: a provider is off, posts only, is
    /// busy or failed, or its article plan is not whole or cannot be read.
    unresolved: Vec<Unread>,
    next: Option<CheckCursor>,
    /// The `unresolved` ones whose read failed. Asking again for the others
    /// gives the same answer until a provider or the article plan is put right.
    again: Option<CheckCursor>,
}

enum Found {
    Whole,
    Missing,
    NeverPlanned,
    NoWholePlan,
    ReadFailed,
}

pub(super) async fn check<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    body: CheckBody,
) -> Admin<S3Response> {
    let refused = |why| fail(409, "OperationAborted", why);
    let run = bridge
        .catalog
        .replay_ended()
        .await
        .or_internal()?
        .ok_or_else(|| refused("No replay has run to its end. Run it first."))?;
    still_covers(bridge, run).await?;
    let first = body.cursor.is_none();
    let cursor = body.cursor.unwrap_or(CheckCursor::After {
        run_ms: run.0,
        after: String::new(),
    });
    let (CheckCursor::After { run_ms, .. } | CheckCursor::Only { run_ms, .. }) = &cursor;
    if *run_ms != run.0 {
        return Err(refused(
            "This cursor is of a check before the last replay. Start again without one.",
        ));
    }
    let extents = match &cursor {
        CheckCursor::After { after, .. } => bridge.catalog.replay_unchecked_page(after, PAGE).await,
        CheckCursor::Only { only, .. } if only.len() > PAGE as usize => {
            let why = "A call reads at most 16 named extents.";
            return Err(fail(400, "InvalidArgument", why));
        }
        CheckCursor::Only { only, .. } => bridge.catalog.replay_unchecked_among(only).await,
    }
    .or_internal()?;
    let until = bridge.clock.now().plus_ms(CALL_MS);
    let mut reader = bridge.drill_reader(bridge.cfg.cold_sockets).or_internal()?;
    let mut reads = Vec::with_capacity(extents.len());
    for extent in &extents {
        let bytes = cold_step_bytes(extent.cipher_size, reader.sockets());
        let Ok(charge) = bridge.budget.charge(bytes).await else {
            reader.close().await;
            return Err(busy());
        };
        let (mut charge, mut articles, mut retries) = (Some(charge), 0, 0);
        let counts = (&mut articles, &mut retries);
        let read = drill_extent(bridge, &mut reader, extent, (&mut charge, bytes), counts);
        let found = match read.await {
            Ok(Some(_)) => Found::Whole,
            Ok(None) => unread(bridge, extent).await,
            Err(_) => Found::ReadFailed,
        };
        reads.push((&extent.id, found));
        if bridge.clock.now() >= until {
            break;
        }
    }
    reader.close().await;

    let providers = &bridge.cfg.providers;
    let all_asked = !providers.is_empty() && providers.iter().all(|p| p.enabled && p.read);
    let only = |only: Vec<String>| {
        let run_ms = run.0;
        (!only.is_empty()).then_some(CheckCursor::Only { run_ms, only })
    };
    let name = |id: &ExtentId| id.as_str().to_owned();
    let rest = &extents[reads.len()..];
    let next = match cursor {
        CheckCursor::Only { .. } => only(rest.iter().map(|e| name(&e.id)).collect()),
        CheckCursor::After { run_ms, .. } => {
            let more = !rest.is_empty() || extents.len() == PAGE as usize;
            let last = reads.last().filter(|_| more);
            last.map(|(id, _)| CheckCursor::After {
                run_ms,
                after: name(id),
            })
        }
    };
    let failed = reads
        .iter()
        .filter(|(_, found)| matches!(found, Found::ReadFailed));
    let again = only(failed.map(|(id, _)| name(id)).collect());
    let mut report = CheckReport {
        unchecked_total: None,
        whole: 0,
        lost: Vec::new(),
        unresolved: Vec::new(),
        next,
        again,
    };
    for (extent, found) in reads {
        let list = match found {
            Found::Whole => {
                report.whole += 1;
                continue;
            }
            Found::NeverPlanned => &mut report.lost,
            Found::Missing if all_asked => &mut report.lost,
            Found::Missing | Found::NoWholePlan | Found::ReadFailed => &mut report.unresolved,
        };
        let files = bridge.catalog.extent_files(extent, FILES_NAMED);
        let (files_total, files) = files.await.or_internal()?;
        list.push(Unread {
            extent: extent.as_str().to_owned(),
            files_total,
            files,
        });
    }
    if first || report.next.is_none() {
        report.unchecked_total = Some(bridge.catalog.replay_unchecked().await.or_internal()?);
    }
    // A replay that began during the reads makes them say nothing about it.
    if bridge.catalog.replay_ended().await.or_internal()? != Some(run) {
        return Err(refused(
            "A replay was started during this check. Start again once it has ended.",
        ));
    }
    still_covers(bridge, run).await?;
    Ok(ok(&json!(report)))
}

/// Why the drill has no bytes of this extent. Without a whole plan of posted
/// articles it gives up before it asks any provider.
async fn unread<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    extent: &ExtentRow,
) -> Found {
    let Ok(plan) = bridge.catalog.stored_plan(&extent.id).await else {
        return Found::ReadFailed;
    };
    let posted = plan.rows.iter().all(|a| a.state == ArticleState::Posted);
    if plan.rows.is_empty() {
        // A replay restores an extent without its plan when the record does
        // not open, and its articles may be posted all the same.
        let record = read_article_plan(&bridge.safety, &bridge.kek, &extent.id).await;
        match record {
            Ok(read) if read.record.is_none() && read.unreadable.is_empty() => Found::NeverPlanned,
            Ok(_) => Found::NoWholePlan,
            Err(_) => Found::ReadFailed,
        }
    } else if posted && plan_covers(&plan.rows, &article_spans(extent.cipher_size)) {
        Found::Missing
    } else {
        Found::NoWholePlan
    }
}
