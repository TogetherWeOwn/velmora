//! `POST /_admin/restore/check`: reads back from Usenet the extents that the
//! last replay left unchecked, with the articles compared as in a drill. It
//! changes no file, but it takes connection slots and records the health of
//! providers, as any read does.

use super::*;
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
    /// intact, and the parity does not cover it.
    lost: Vec<Unread>,
    /// Not read, and not known to be lost: a provider is off, posts only, is
    /// busy or failed.
    unresolved: Vec<Unread>,
    next: Option<CheckCursor>,
    /// The `unresolved` ones whose read failed. Of the others every
    /// provider that this Worker may read from has answered.
    again: Option<CheckCursor>,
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
        reads.push((&extent.id, read.await.map(|cipher| cipher.is_some())));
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
    let unread = &extents[reads.len()..];
    let next = match cursor {
        CheckCursor::Only { .. } => only(unread.iter().map(|e| name(&e.id)).collect()),
        CheckCursor::After { run_ms, .. } => {
            let more = !unread.is_empty() || extents.len() == PAGE as usize;
            let last = reads.last().filter(|_| more);
            last.map(|(id, _)| CheckCursor::After {
                run_ms,
                after: name(id),
            })
        }
    };
    let failed = reads.iter().filter(|(_, read)| read.is_err());
    let again = only(failed.map(|(id, _)| name(id)).collect());
    let mut report = CheckReport {
        unchecked_total: None,
        whole: 0,
        lost: Vec::new(),
        unresolved: Vec::new(),
        next,
        again,
    };
    for (extent, read) in reads {
        let list = match read {
            Ok(true) => {
                report.whole += 1;
                continue;
            }
            Ok(false) if all_asked => &mut report.lost,
            Ok(false) | Err(_) => &mut report.unresolved,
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
    Ok(ok(&json!(report)))
}
