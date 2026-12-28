//! `POST /_admin/restore/check`: reads back from Usenet the extents that the
//! last replay left unchecked, with the articles compared as in a drill. It
//! changes no file, but it takes connection slots and records the health of
//! providers, as any read does.

use super::*;
use crate::articles::article_spans;
use crate::fetch::plan_covers;
use crate::recovery::read_article_plan;
use crate::replay::RecordRef;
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckCursor {
    /// The replay that this check belongs to. A later one ends the check.
    run_ms: i64,
    after: String,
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
}

enum Found {
    Whole,
    Missing,
    NeverPlanned,
    Unknown,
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
    let after = match body.cursor {
        Some(cursor) if cursor.run_ms != run.0 => {
            return Err(refused(
                "This cursor is of a check before the last replay. Start again without one.",
            ));
        }
        Some(cursor) => cursor.after,
        None => String::new(),
    };

    let page = bridge.catalog.replay_unchecked_page(&after, PAGE);
    let extents = page.await.or_internal()?;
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
            Err(_) => Found::Unknown,
        };
        reads.push((&extent.id, found));
        if bridge.clock.now() >= until {
            break;
        }
    }
    reader.close().await;

    let providers = &bridge.cfg.providers;
    let all_asked = !providers.is_empty() && providers.iter().all(|p| p.enabled && p.read);
    let last = reads.last().map(|(id, _)| id.as_str().to_owned());
    let more = reads.len() < extents.len() || extents.len() == PAGE as usize;
    let mut report = CheckReport {
        unchecked_total: None,
        whole: 0,
        lost: Vec::new(),
        unresolved: Vec::new(),
        next: last.filter(|_| more).map(|after| CheckCursor {
            run_ms: run.0,
            after,
        }),
    };
    for (extent, found) in reads {
        let list = match found {
            Found::Whole => {
                report.whole += 1;
                continue;
            }
            Found::NeverPlanned => &mut report.lost,
            Found::Missing if all_asked => &mut report.lost,
            Found::Missing | Found::Unknown => &mut report.unresolved,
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
        return Found::Unknown;
    };
    let posted = plan.rows.iter().all(|a| a.state == ArticleState::Posted);
    if plan.rows.is_empty() {
        // A replay restores an extent without its plan when the record does
        // not open, and its articles may be posted all the same.
        let record = read_article_plan(&bridge.safety, &bridge.kek, &extent.id).await;
        match record {
            Ok(read) if read.record.is_none() && read.unreadable.is_empty() => Found::NeverPlanned,
            _ => Found::Unknown,
        }
    } else if posted && plan_covers(&plan.rows, &article_spans(extent.cipher_size)) {
        Found::Missing
    } else {
        Found::Unknown
    }
}
