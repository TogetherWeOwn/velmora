//! GetObject and HeadObject.
//!
//! HEAD answers from the catalogue alone. GET serves each extent from the
//! R2 cache or safety copy. On a miss, it verifies the Usenet ciphertext,
//! then serves it directly or fills R2 and reads back the requested span.
//! Only plaintext whose sealed chunks authenticated is returned.
//! A read stamps the extent's
//! `last_read_at`, at most once an hour: the hot-tier eviction order.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use futures_util::future::{poll_fn, select, Either, FutureExt, LocalBoxFuture};
use futures_util::stream::{self, Stream, StreamExt};
use velmora_s3_proto::{plan_read, Conditions, ErrorCode, ObjectMetadata};

use super::common::{
    authenticate_read_observed, internal, s3_error, stored_checksum, stored_headers, unavailable,
    ReadAsk,
};
use crate::config::{ColdFill, Maintenance, COLD_FILL_REREAD_MS, MAX_EXTENT_BYTES_LIMIT};
use crate::crypto::{cipher_span, open_range, unwrap_bdk};
use crate::fanout::{admit, Fanout, Grant, FRONT_SUBREQUEST_BUDGET, MAX_RETRIES, TOKEN_TTL_MS};
use crate::fetch::{
    cold_poll_ms, cold_read_bytes, cold_rebuild_most, cold_step_bytes, ColdFetch, ColdReader,
    FillStore, FillWrite, COLD_WAIT_MS,
};
use crate::ingress::{ByteBudget, Charge, ColdReadTurn, Sleeper, Spawner};
use crate::metrics::download;
use crate::metrics::{Fault, GetFailureStage as Stage, GetObservation, ServeTier};
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector, ReadExtent};
use crate::types::{
    BridgeError, Bucket, ByteSpan, ExtentId, ExtentRow, GenerationId, GenerationRow, R2Copies,
    RespBody, Result, S3Request, S3Response, SafetyState, UnixMs, VersionStamp,
};

pub const READ_STAMP_MS: i64 = 3_600_000;
const SMALL_EXTENT_BYTES: u64 = 1024 * 1024;
const HIT_FLUSH_MS: i64 = 15 * 60 * 1_000;
const HIT_FLUSH_BYTES: u64 = 1 << 30;

#[derive(Clone, Copy, Default)]
struct HitAccumulator {
    bytes: u64,
    uncounted_misses: u64,
    last_flush: Option<UnixMs>,
}

impl HitAccumulator {
    fn record(&mut self, bytes: u64, now: UnixMs) -> Option<(u64, u64)> {
        self.bytes = self.bytes.saturating_add(bytes);
        let not_due = self
            .last_flush
            .is_some_and(|at| now.0.saturating_sub(at.0) < HIT_FLUSH_MS);
        let empty = self.bytes == 0 && self.uncounted_misses == 0;
        if empty || (self.bytes < HIT_FLUSH_BYTES && not_due) {
            return None;
        }
        self.last_flush = Some(now);
        Some((
            std::mem::take(&mut self.bytes),
            std::mem::take(&mut self.uncounted_misses),
        ))
    }
}

thread_local! {
    static HOT_HITS: Cell<HitAccumulator> = const { Cell::new(HitAccumulator { bytes: 0, uncounted_misses: 0, last_flush: None }) };
}

pub(super) fn record_hit<C, B, N, J, K, T>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    spawner: &Spawner,
    bytes: u64,
) where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    if bridge.catalog.is_frozen() {
        return;
    }
    let flush = HOT_HITS.with(|slot| {
        let mut pending = slot.get();
        let flush = pending.record(bytes, bridge.clock.now());
        slot.set(pending);
        flush
    });
    if let Some((hits, uncounted_misses)) = flush {
        let bridge = Rc::clone(bridge);
        // A transport error may have committed. Never retry an add.
        spawner(
            async move {
                let _ = bridge
                    .catalog
                    .hot_counters_add(hits, uncounted_misses)
                    .await;
            }
            .boxed_local(),
        );
    }
}
const STAMP_MEMO: usize = 4096;

thread_local! {
    static STAMPED: RefCell<HashMap<String, i64>> = RefCell::new(HashMap::new());
}

fn stamped_recently(now: UnixMs, at: i64) -> bool {
    now.within(UnixMs(at), READ_STAMP_MS)
}

fn remembered(now: UnixMs, extent: &ExtentId, from_cache: bool, copies: Option<R2Copies>) -> bool {
    if from_cache && copies.is_some_and(|copies| !copies.cache) {
        return false;
    }
    STAMPED.with(|memo| {
        memo.borrow()
            .get(extent.as_str())
            .is_some_and(|&at| stamped_recently(now, at))
    })
}

async fn stamp_read<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    extent: &ExtentRow,
    from_cache: bool,
    copies: Option<R2Copies>,
) where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if bridge.catalog.is_frozen() {
        return;
    }
    let now = bridge.clock.now();
    if remembered(now, &extent.id, from_cache, copies) {
        return;
    }
    let min_gap_ms = if extent.plain_size < SMALL_EXTENT_BYTES {
        READ_STAMP_MS.min(now.0.saturating_sub(extent.created_at.0).max(0))
    } else {
        READ_STAMP_MS
    };
    let stamped = bridge
        .catalog
        .touch_read(&extent.id, now, min_gap_ms, from_cache);
    if let Ok(at) = stamped.await {
        if small_creation_seed(extent, at) {
            return;
        }
        STAMPED.with(|memo| {
            let mut memo = memo.borrow_mut();
            if memo.len() >= STAMP_MEMO {
                memo.clear();
            }
            memo.insert(extent.id.as_str().to_owned(), at.0);
        });
    }
}

fn small_creation_seed(extent: &ExtentRow, at: UnixMs) -> bool {
    extent.plain_size < SMALL_EXTENT_BYTES && at == extent.created_at
}

/// Whether a verified cold read of `extent` is written to R2. Under
/// [`ColdFill::Reread`] a released extent is cached only if it was read
/// within [`COLD_FILL_REREAD_MS`]. For small extents the creation time
/// seeded at release only sets eviction order and does not count as a
/// read. An extent that is not released, or is no longer releasable (the
/// fill is its safety copy), always fills, as does one whose stamp cannot
/// be read.
async fn admit_fill<C, B, N, J, K, T>(bridge: &Bridge<C, B, N, J, K, T>, extent: &ExtentRow) -> bool
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if bridge.cfg.cold_fill == ColdFill::Always
        || extent.safety_state != SafetyState::Released
        || bridge.unreleasable_now(extent)
    {
        return true;
    }
    let stamp = bounded(
        bridge.budget.sleeper(),
        ADMIT_WAIT_MS,
        bridge.catalog.last_read_at(&extent.id),
    );
    match stamp.await {
        Some(Ok(Some(at))) => {
            !small_creation_seed(extent, at) && bridge.clock.now().within(at, COLD_FILL_REREAD_MS)
        }
        Some(Ok(None)) => false,
        Some(Err(_)) | None => true,
    }
}

const ADMIT_WAIT_MS: u32 = 2_000;

async fn bounded<F: Future>(sleeper: Option<&Sleeper>, ms: u32, f: F) -> Option<F::Output> {
    match sleeper {
        Some(sleep) => match select(core::pin::pin!(f), sleep(ms)).await {
            Either::Left((out, _)) => Some(out),
            Either::Right(_) => None,
        },
        None => Some(f.await),
    }
}

/// How long a cold read waits for its miss to be counted. The count goes
/// before the read's own stamp, which would hide the age of the reuse.
const COUNT_WAIT_MS: u32 = 500;

/// Counts a cold read for the hot-tier controller. The read is served
/// whatever becomes of the count. After one timeout (`stalled`) the rest
/// of the body does not wait again. A miss that was not counted goes out
/// with the next hits, so that the hit ratio does not rise by its loss.
async fn count_miss<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    extent: &ExtentRow,
    stalled: &Cell<bool>,
) where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if !stalled.get() {
        let count = bridge.catalog.hot_ghost(&extent.id, bridge.clock.now());
        let counted = match bridge.budget.sleeper() {
            Some(sleep) => bounded(Some(sleep), COUNT_WAIT_MS, count).await,
            None => count.now_or_never(),
        };
        match counted {
            Some(Ok(())) => return,
            Some(Err(_)) => {}
            None => stalled.set(true),
        }
    }
    download::uncounted_miss();
    HOT_HITS.with(|slot| {
        let mut pending = slot.get();
        pending.uncounted_misses = pending.uncounted_misses.saturating_add(extent.cipher_size);
        slot.set(pending);
    });
}

struct Piece {
    extent: ExtentRow,
    copies: Option<R2Copies>,
    off: u64,
    len: u64,
}

enum ReadFail {
    Busy(Stage),
    Unavailable(Fault),
    ColdBusy(Stage),
    ColdUnavailable(Stage, Fault),
    Internal(Stage, Option<Fault>),
}

impl ReadFail {
    fn cold_error(error: BridgeError) -> Self {
        let stage = match error {
            BridgeError::Sql(_) | BridgeError::GuardFailed => Stage::Lookup,
            BridgeError::Blob(_) => Stage::R2,
            BridgeError::Nntp(_) => Stage::Nntp,
            BridgeError::Crypto(_) => Stage::Decrypt,
            _ => Stage::Other,
        };
        Self::Internal(stage, Some(Fault::of(&error)))
    }

    fn mark(&self, observed: &mut GetObservation) {
        match *self {
            Self::Internal(stage, Some(fault)) | Self::ColdUnavailable(stage, fault) => {
                observed.mark_fault(stage, fault)
            }
            Self::Unavailable(fault) => observed.mark_fault(Stage::R2, fault),
            _ => observed.mark_stage(self.stage()),
        }
    }

    fn stage(&self) -> Stage {
        match *self {
            Self::Busy(stage)
            | Self::ColdBusy(stage)
            | Self::ColdUnavailable(stage, _)
            | Self::Internal(stage, _) => stage,
            Self::Unavailable(_) => Stage::R2,
        }
    }

    fn response(&self) -> S3Response {
        match self {
            ReadFail::Busy(_) | ReadFail::ColdBusy(_) => s3_error(ErrorCode::SlowDown),
            ReadFail::Unavailable(_) | ReadFail::ColdUnavailable(..) => unavailable(),
            ReadFail::Internal(..) => internal(),
        }
    }

    fn stream_error(&self, activity: Option<&download::ReadActivity>) -> BridgeError {
        let (kind, message) = match *self {
            Self::Busy(_) => ("Busy", "read interrupted: busy"),
            Self::ColdBusy(_) => ("ColdBusy", "read interrupted: busy"),
            Self::Unavailable(_) => ("Unavailable", "read interrupted: extent unavailable"),
            Self::ColdUnavailable(..) => {
                ("ColdUnavailable", "read interrupted: extent unavailable")
            }
            Self::Internal(_, fault) => (
                fault.map_or("Internal", |fault| fault.variant()),
                "read interrupted",
            ),
        };
        if let Some(activity) = activity {
            activity.body_error(self.stage(), kind);
        }
        BridgeError::Invalid(message)
    }
}

pub(super) async fn get_object<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut GetObservation,
    hit_flush: Option<Spawner>,
) -> S3Response {
    match download::observe(
        download::Scope::Front,
        Box::pin(read(bridge, req, false, observed, hit_flush)),
    )
    .await
    {
        Ok(resp) | Err(resp) => resp,
    }
}

pub(super) async fn head_object<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut GetObservation,
) -> S3Response {
    match read(bridge, req, true, observed, None).await {
        Ok(resp) => resp,
        // A HEAD response has no body, errors included.
        Err(mut resp) => {
            resp.headers.retain(|(name, _)| name != "content-type");
            resp.body = RespBody::Empty;
            resp
        }
    }
}

/// The pieces of `extents` that cover plaintext `[start, start + len)` of
/// the object, in order. `extents` is a run of the object's extents: all
/// of them, or those of the range alone ([`Catalog::extents_in`]). `None`
/// unless they tile the range exactly, the first beginning at or before
/// `start` and each next one where the last ended: a gap would otherwise
/// be served as a short or shifted body.
fn pieces(extents: Vec<(ExtentRow, Option<R2Copies>)>, start: u64, len: u64) -> Option<Vec<Piece>> {
    let end = start.checked_add(len)?;
    let mut out = Vec::new();
    let mut expect = extents.first()?.0.plain_offset.filter(|&at| at <= start)?;
    let mut covered = 0u64;
    for (extent, copies) in extents {
        if extent.plain_offset != Some(expect) {
            return None;
        }
        let ext_end = expect.checked_add(extent.plain_size)?;
        let from = start.max(expect);
        let to = end.min(ext_end);
        if from < to {
            covered += to - from;
            out.push(Piece {
                off: from - expect,
                len: to - from,
                extent,
                copies,
            });
        }
        expect = ext_end;
    }
    (covered == len).then_some(out)
}

/// Marks an object response `no-transform` so the edge in front of the
/// Worker passes it on as it is.
///
/// Without it, the edge compresses responses of compressible types
/// (`text/*`, JSON, JavaScript, SVG, ...) when the client accepts gzip or
/// brotli, and rewrites `text/html` (email obfuscation and similar)
/// whatever the client accepts. Either way it drops `Content-Length` and
/// drops or weakens the `ETag`, also on HEAD. S3 clients read the size
/// and the MD5 from exactly those two headers; rclone, for one, takes the
/// missing length as size 0, calls the upload corrupt and deletes it.
fn forbid_edge_transform(headers: &mut Vec<(String, String)>) {
    const DIRECTIVE: &str = "no-transform";
    match headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("cache-control"))
    {
        Some((_, value)) => {
            let present = directives(value)
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(DIRECTIVE));
            if !present {
                let base = value
                    .trim()
                    .trim_end_matches(|c: char| c == ',' || c.is_ascii_whitespace());
                *value = if base.is_empty() {
                    DIRECTIVE.to_string()
                } else {
                    format!("{base}, {DIRECTIVE}")
                };
            }
        }
        None => headers.push(("cache-control".to_string(), DIRECTIVE.to_string())),
    }
}

fn directives(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&value[start..]);
    out
}

enum Planned {
    Done(S3Response),
    Preflight(S3Response, Vec<Piece>),
    Body(S3Response, Bucket, Vec<Piece>),
}

async fn read<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    head: bool,
    observed: &mut GetObservation,
    hit_flush: Option<Spawner>,
) -> core::result::Result<S3Response, S3Response> {
    // Every catalogue read of the request on one connection; blob I/O
    // after it. Restore authentication checks a revocation marker in R2,
    // so under maintenance the reads are not scoped.
    let planned = if bridge.cfg.maintenance == Maintenance::Off {
        bridge
            .catalog
            .with_read_connection(plan(bridge, req, head, observed))
            .await
    } else {
        plan(bridge, req, head, observed).await
    }?;
    match planned {
        Planned::Done(resp) => Ok(resp),
        Planned::Preflight(resp, todo) => {
            preflight(bridge, &todo, observed).await?;
            Ok(resp)
        }
        Planned::Body(mut resp, bucket, todo) => {
            resp.body = body(bridge, bucket, todo, observed, hit_flush, false, false).await?;
            Ok(resp)
        }
    }
}

async fn plan<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    head: bool,
    observed: &mut GetObservation,
) -> core::result::Result<Planned, S3Response> {
    observed.mark_stage(Stage::Auth);
    let mut ask = ReadAsk {
        head,
        max_len: bridge.cfg.get_fanout_bytes.unwrap_or(u64::MAX),
        found: None,
    };
    let authed = authenticate_read_observed(bridge, &req, Some(&mut ask), observed).await?;
    let (bucket, key) = authed.object()?;
    observed.mark_stage(Stage::Lookup);
    let wants_version = super::versioning::requested_version(&authed.target)?.is_some();
    let (generation, version, near) = match ask.found {
        Some(found) if !wants_version => {
            let found = found.map_err(|e| lookup_failed(observed, &e))?;
            match found.generation {
                Some(generation) => {
                    let stamp =
                        VersionStamp::of(&generation.id, found.versioned, found.status.is_some());
                    (generation, stamp, found.extents)
                }
                None if found.status.is_none() => return Err(s3_error(ErrorCode::NoSuchKey)),
                None => {
                    let (generation, version) =
                        resolve(bridge, bucket, key, &authed, observed).await?;
                    (generation, version, Vec::new())
                }
            }
        }
        _ => {
            let (generation, version) = resolve(bridge, bucket, key, &authed, observed).await?;
            (generation, version, Vec::new())
        }
    };
    // A live pointer is served only for the object it was asked for.
    if generation.bucket_id != bucket.id || generation.key != key {
        return Err(internal());
    }

    observed.record_size(generation.size);
    observed.mark_stage(if head { Stage::Other } else { Stage::Plan });
    let metadata = ObjectMetadata::new(
        generation.id.as_str().to_owned(),
        generation.size,
        generation.etag.clone(),
        generation.created_at.secs().0,
        stored_headers(&generation).ok_or_else(internal)?,
        stored_checksum(&generation),
    )
    .map_err(|_| internal())?;
    // HEAD has no ranges: a `Range` header is ignored. Nor does a GET
    // take one whose `If-Range` names another representation: the
    // client gets the whole current object instead, with 200.
    let range = authed.headers.get("range").filter(|_| {
        !head
            && authed
                .headers
                .get("if-range")
                .is_none_or(|validator| metadata.matches_if_range(validator))
    });
    let plan = plan_read(
        &metadata,
        head,
        &Conditions::from_headers(&authed.headers),
        range,
        authed.headers.get("x-amz-checksum-mode").is_some(),
    )
    .map_err(s3_error)?;
    let mut headers = plan.headers;
    forbid_edge_transform(&mut headers);
    let mut resp = S3Response {
        status: plan.status,
        headers,
        body: RespBody::Empty,
    };
    super::versioning::with_version(&mut resp, &version);
    let Some(range) = plan.body else {
        return Ok(Planned::Done(resp));
    };

    let end = range
        .start
        .checked_add(range.length())
        .ok_or_else(internal)?;
    if let Some(chunk) = bridge.cfg.get_fanout_bytes.filter(|&n| range.length() > n) {
        let mint = {
            let bridge = Rc::clone(bridge);
            let (bucket, generation) = (bucket.id.clone(), generation.id.clone());
            Rc::new(move |start: u64, len: u64| {
                Grant {
                    bucket: bucket.clone(),
                    generation: generation.clone(),
                    start,
                    len,
                    expires: bridge.clock.now().plus_ms(TOKEN_TTL_MS),
                }
                .seal(&bridge.kek)
            })
        };
        // A range with more sub-ranges than one invocation may ask
        // for is refused, never served in part.
        let frozen = bridge.catalog.is_frozen();
        let fanout = Fanout::new(range.start, range.length(), chunk, mint).ok_or_else(|| {
            if frozen {
                unavailable()
            } else {
                internal()
            }
        })?;
        if frozen {
            let least_extents = range.length().div_ceil(MAX_EXTENT_BYTES_LIMIT);
            if !frozen_front_fits(least_extents, fanout.count()) {
                return Err(unavailable());
            }
            let todo =
                plan_pieces(&bridge.catalog, &generation.id, range.start, end, observed).await?;
            if !frozen_front_fits(todo.len() as u64, fanout.count())
                || !frozen_children_fit(&todo, chunk)
            {
                return Err(unavailable());
            }
            resp.body = RespBody::Fanout(fanout);
            return Ok(Planned::Preflight(resp, todo));
        }
        resp.body = RespBody::Fanout(fanout);
        return Ok(Planned::Done(resp));
    }
    let todo = match covers(&near, range.start, end) {
        true => {
            observed.mark_stage(Stage::Plan);
            pieces(known(near, bridge.clock.now()), range.start, range.length())
                .filter(|todo| !todo.is_empty())
                .ok_or_else(internal)?
        }
        false => plan_pieces(&bridge.catalog, &generation.id, range.start, end, observed).await?,
    };
    Ok(Planned::Body(resp, bucket.clone(), todo))
}

fn covers(extents: &[ReadExtent], start: u64, end: u64) -> bool {
    let begins = extents
        .first()
        .and_then(|e| e.row.plain_offset)
        .is_some_and(|at| at <= start);
    let reaches = extents
        .last()
        .and_then(|e| e.row.plain_offset?.checked_add(e.row.plain_size))
        .is_some_and(|at| at >= end);
    begins && reaches
}

fn known(extents: Vec<ReadExtent>, now: UnixMs) -> Vec<(ExtentRow, Option<R2Copies>)> {
    STAMPED.with(|memo| {
        let mut memo = memo.borrow_mut();
        for extent in &extents {
            let Some(at) = extent.last_read_at else {
                continue;
            };
            if small_creation_seed(&extent.row, at) || !stamped_recently(now, at.0) {
                continue;
            }
            if memo.len() >= STAMP_MEMO {
                memo.clear();
            }
            let seen = memo
                .entry(extent.row.id.as_str().to_owned())
                .or_insert(at.0);
            *seen = (*seen).max(at.0);
        }
    });
    extents
        .into_iter()
        .map(|extent| (extent.row, extent.copies))
        .collect()
}

async fn resolve<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    authed: &super::common::Authed,
    observed: &mut GetObservation,
) -> core::result::Result<(GenerationRow, VersionStamp), S3Response> {
    let catalog = &bridge.catalog;
    if let Some(version) = super::versioning::requested_version(&authed.target)? {
        let found = catalog
            .object_version(&bucket.id, key, &version)
            .await
            .map_err(|e| lookup_failed(observed, &e))?
            .ok_or_else(super::versioning::no_such_version)?;
        let stamp = super::versioning::stamp_of(found.versioned, &found.generation.id);
        if found.delete_marker {
            return Err(super::versioning::marker_not_allowed(
                &stamp,
                found.generation.created_at,
            ));
        }
        return Ok((found.generation, stamp));
    }
    let head = catalog
        .object_head(&bucket.id, key)
        .await
        .map_err(|e| lookup_failed(observed, &e))?;
    let stamp = head.current_stamp();
    match (head.current, head.marker) {
        (Some(generation), _) => Ok((generation, stamp)),
        (None, Some(marker)) => {
            let mut response = s3_error(ErrorCode::NoSuchKey);
            super::versioning::with_marker(&mut response, &marker);
            Err(response)
        }
        (None, None) => Err(s3_error(ErrorCode::NoSuchKey)),
    }
}

const FROZEN_HEADS_PER_EXTENT: u64 = 2;
const FROZEN_CHILD_CALLS_PER_EXTENT: u64 = FROZEN_HEADS_PER_EXTENT + 2 * 2;

fn frozen_front_fits(extents: u64, children: u64) -> bool {
    extents * FROZEN_HEADS_PER_EXTENT + children + u64::from(MAX_RETRIES) <= FRONT_SUBREQUEST_BUDGET
}

fn frozen_children_fit(todo: &[Piece], chunk: u64) -> bool {
    let mut child_room = chunk;
    let mut child_extents = 0;
    for piece in todo {
        let mut left = piece.len;
        while left != 0 {
            child_extents += 1;
            if child_extents * FROZEN_CHILD_CALLS_PER_EXTENT > FRONT_SUBREQUEST_BUDGET {
                return false;
            }
            let taken = left.min(child_room);
            left -= taken;
            child_room -= taken;
            if child_room == 0 {
                child_room = chunk;
                child_extents = 0;
            }
        }
    }
    true
}

async fn plan_pieces(
    catalog: &impl Catalog,
    generation: &GenerationId,
    start: u64,
    end: u64,
    observed: &mut GetObservation,
) -> core::result::Result<Vec<Piece>, S3Response> {
    observed.mark_stage(Stage::Lookup);
    let extents = catalog
        .extents_to_serve(generation, start, end)
        .await
        .map_err(|e| lookup_failed(observed, &e))?;
    observed.mark_stage(Stage::Plan);
    pieces(extents, start, end - start)
        .filter(|todo| !todo.is_empty())
        .ok_or_else(internal)
}

/// Serves one sub-range of a large GET (see [`crate::fanout`]): the
/// plaintext the request's token grants, from the generation it names,
/// as a `200` of exactly that length. A request without a valid token is
/// `403`, whatever is wrong with it.
pub(super) async fn fanout_piece<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut GetObservation,
    hit_flush: Option<Spawner>,
) -> S3Response {
    let grant = match admit(&bridge.kek, &req, bridge.clock.now()) {
        Ok(grant) => grant,
        Err(reason) => {
            if bridge.cfg.grant_refusal_reasons {
                observed.mark_grant_refusal(reason);
            } else {
                observed.mark_stage(Stage::Grant);
            }
            return s3_error(ErrorCode::AccessDenied);
        }
    };
    match download::observe(
        download::Scope::Part,
        Box::pin(granted(bridge, &grant, observed, hit_flush)),
    )
    .await
    {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn granted<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    grant: &Grant,
    observed: &mut GetObservation,
    hit_flush: Option<Spawner>,
) -> core::result::Result<S3Response, S3Response> {
    observed.mark_stage(Stage::Lookup);
    let end = grant.start.checked_add(grant.len).ok_or_else(internal)?;
    let pinned = bridge
        .catalog
        .pinned_read(&grant.bucket, &grant.generation, grant.start, end)
        .await
        .map_err(|e| lookup_failed(observed, &e))?;
    observed.mark_stage(Stage::Grant);
    let (bucket, generation, extents) = pinned.ok_or_else(internal)?;
    observed.record_size(generation.size);
    if end > generation.size {
        return Err(internal());
    }
    observed.mark_stage(Stage::Plan);
    let todo = pieces(known(extents, bridge.clock.now()), grant.start, grant.len)
        .filter(|todo| !todo.is_empty())
        .ok_or_else(internal)?;
    let no_cold_fill = bridge.catalog.is_frozen();
    Ok(S3Response {
        status: 200,
        headers: vec![
            ("content-length".into(), grant.len.to_string()),
            ("content-type".into(), "application/octet-stream".into()),
        ],
        body: body(
            bridge,
            bucket,
            todo,
            observed,
            hit_flush,
            no_cold_fill,
            true,
        )
        .await?,
    })
}

/// Check full ciphertext lengths using metadata only. The read still
/// authenticates every piece; HEAD does not pin a cache copy in place.
async fn preflight<B: BlobStore>(
    bridge: &Bridge<impl Catalog, B, impl NntpConnector, impl JobSink, impl Kek, impl Clock>,
    todo: &[Piece],
    observed: &mut GetObservation,
) -> core::result::Result<(), S3Response> {
    let fault = std::cell::Cell::new(None);
    let fault = &fault;
    let missing = stream::iter(todo)
        .map(|piece| async move {
            let extent = &piece.extent;
            let size = Some(extent.cipher_size);
            let mut failed = None;
            let mut seen = |head: Result<Option<u64>>| match head {
                Ok(found) => found,
                Err(error) => {
                    failed = Some(Fault::of(&error));
                    None
                }
            };
            let missing = seen(bridge.cache.head(&extent.id.cache_key()).await) != size
                && seen(bridge.safety.head(&extent.id.safety_key()).await) != size;
            if missing {
                fault.set(failed.or_else(|| fault.get()));
            }
            missing
        })
        .buffer_unordered(4)
        .any(futures_util::future::ready)
        .await;
    if missing {
        let fault = fault.get().unwrap_or(Fault::named("ExtentMissing"));
        observed.mark_fault(Stage::R2, fault);
        return Err(unavailable());
    }
    Ok(())
}

fn lookup_failed(observed: &mut GetObservation, error: &BridgeError) -> S3Response {
    observed.mark_error(Stage::Lookup, error);
    internal()
}

async fn body<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    bucket: Bucket,
    todo: Vec<Piece>,
    observed: &mut GetObservation,
    hit_flush: Option<Spawner>,
    no_cold_fill: bool,
    fanout_child: bool,
) -> core::result::Result<RespBody, S3Response> {
    if (no_cold_fill || bridge.catalog.is_frozen()) && todo.len() > 1 {
        preflight(bridge, &todo, observed).await?;
    }
    // One item per extent, also for a single extent: the plaintext that
    // is waiting to be pulled stays charged to the byte budget, and the
    // charge is released when the item is handed over or the body is
    // dropped. A later failure ends the stream with an error; the client
    // sees a body shorter than Content-Length.
    let measure = !no_cold_fill && bridge.cfg.hot_ctl.mode != crate::config::HotCtlMode::Fixed;
    let hits = hit_flush
        .filter(|_| measure)
        .map(|spawner| (Rc::clone(bridge), spawner));
    let bridge = Rc::clone(bridge);
    let spawner = bridge.budget.spawner().cloned();
    let activity = download::current();
    let body_activity = activity.clone();
    let first_tier = Rc::new(Cell::new(None));
    let relay_tier = Rc::clone(&first_tier);
    let mut items = driven(spawner.as_ref(), move |out| {
        download::scoped(
            activity,
            Box::pin(relay(
                bridge,
                bucket,
                todo,
                out,
                measure,
                no_cold_fill,
                relay_tier,
            )),
        )
    });
    // The first piece is produced before the status line goes out, so an
    // object that cannot be read is an error response, not a cut-off 200.
    let first = items.next().await;
    if let Some(tier) = first_tier.get() {
        observed.mark_tier(tier);
    }
    let first = match first {
        Some((Ok(held), hit_bytes)) => (Ok(held), hit_bytes),
        Some((Err(fail), _)) => {
            fail.mark(observed);
            let mut response = fail.response();
            if fanout_child && matches!(fail, ReadFail::ColdUnavailable(..) | ReadFail::ColdBusy(_))
            {
                response
                    .headers
                    .push((crate::fanout::NO_RETRY_HEADER.into(), "1".into()));
            }
            return Err(response);
        }
        None => {
            observed.mark_stage(Stage::Other);
            return Err(internal());
        }
    };
    Ok(RespBody::Stream(
        stream::once(async move { first })
            .chain(items)
            // Count R2 pieces only when pulled, not when read ahead or
            // taken back from a stalled stream. The charge ends here too.
            .map(move |(item, hit_bytes)| {
                if hit_bytes != 0 {
                    if let Some((bridge, spawner)) = &hits {
                        record_hit(bridge, spawner, hit_bytes);
                    }
                }
                item.map(|(bytes, _charge)| bytes)
                    .map_err(|fail| fail.stream_error(body_activity.as_deref()))
            })
            .boxed_local(),
    ))
}

type Item = core::result::Result<(Vec<u8>, Charge), ReadFail>;

enum Prepared<'a> {
    Warm((Vec<u8>, Charge)),
    Cold((Vec<u8>, Charge)),
    Fill(LocalBoxFuture<'a, Item>),
}

pub(crate) const COLD_FILL_MS: u32 = 12_000;

struct Shared<T> {
    slot: RefCell<Option<T>>,
    work: RefCell<Option<LocalBoxFuture<'static, ()>>>,
    reader: RefCell<Option<Waker>>,
    task: RefCell<Option<Waker>>,
    wanted: Cell<bool>,
    spawned: bool,
}

impl<T> Shared<T> {
    fn run(&self, cx: &mut Context<'_>) {
        let mut work = self.work.borrow_mut();
        if let Some(running) = work.as_mut() {
            if running.as_mut().poll(cx).is_ready() {
                *work = None;
            }
        }
    }

    fn wake(who: &RefCell<Option<Waker>>) {
        let waker = who.borrow_mut().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct Out<T> {
    shared: Rc<Shared<T>>,
}

impl<T> Out<T> {
    async fn send(&self, item: T) {
        self.shared.wanted.set(false);
        *self.shared.slot.borrow_mut() = Some(item);
        poll_fn(|_| match self.shared.slot.borrow().is_some() {
            true => Poll::Pending,
            false => Poll::Ready(()),
        })
        .await;
    }

    async fn send_within(&self, item: T, patience: impl Future<Output = ()>) -> bool {
        let sent = core::pin::pin!(self.send(item));
        let patience = core::pin::pin!(patience);
        if let Either::Left(_) = select(sent, patience).await {
            return true;
        }
        let back = self.shared.slot.borrow_mut().take();
        back.is_none()
    }

    fn ahead(&self) -> bool {
        self.shared.spawned
    }

    fn is_wanted(&self) -> bool {
        self.shared.wanted.get()
    }

    async fn wanted(&self) {
        poll_fn(|_| match self.is_wanted() {
            true => Poll::Ready(()),
            false => Poll::Pending,
        })
        .await;
    }
}

/// A stream of what one future hands to its [`Out`]. The future never
/// runs past an item that was not taken, so at most one item waits, and
/// it ends the stream by returning.
///
/// Without a spawner the future runs only while the stream is polled.
/// With one it runs as a task of the host, so the next item is produced
/// while the reader is busy with the one it took (a client takes about as
/// long to receive an extent as Usenet takes to deliver the next).
///
/// Dropping the stream drops the future and the waiting item right then,
/// spawned or not: nothing they hold outlives the body.
struct Driven<T> {
    shared: Rc<Shared<T>>,
    spawned: bool,
}

fn driven<T: 'static, F: Future<Output = ()> + 'static>(
    spawner: Option<&Spawner>,
    make: impl FnOnce(Out<T>) -> F,
) -> Driven<T> {
    let shared = Rc::new(Shared {
        slot: RefCell::new(None),
        work: RefCell::new(None),
        reader: RefCell::new(None),
        task: RefCell::new(None),
        wanted: Cell::new(false),
        spawned: spawner.is_some(),
    });
    let work = make(Out {
        shared: Rc::clone(&shared),
    });
    *shared.work.borrow_mut() = Some(work.boxed_local());
    if let Some(spawn) = spawner {
        let shared = Rc::clone(&shared);
        spawn(
            poll_fn(move |cx| {
                *shared.task.borrow_mut() = Some(cx.waker().clone());
                shared.run(cx);
                let over = shared.work.borrow().is_none();
                if over || shared.slot.borrow().is_some() {
                    Shared::<T>::wake(&shared.reader);
                }
                match over {
                    true => Poll::Ready(()),
                    false => Poll::Pending,
                }
            })
            .boxed_local(),
        );
    }
    Driven {
        shared,
        spawned: spawner.is_some(),
    }
}

impl<T> Stream for Driven<T> {
    type Item = T;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let shared = &self.shared;
        let take = || {
            let item = shared.slot.borrow_mut().take()?;
            Shared::<T>::wake(&shared.task);
            Some(item)
        };
        if let Some(item) = take() {
            return Poll::Ready(Some(item));
        }
        if !self.spawned {
            shared.wanted.set(true);
            shared.run(cx);
            if let Some(item) = take() {
                return Poll::Ready(Some(item));
            }
        }
        if shared.work.borrow().is_none() {
            return Poll::Ready(None);
        }
        if self.spawned {
            *shared.reader.borrow_mut() = Some(cx.waker().clone());
            if !shared.wanted.replace(true) {
                Shared::<T>::wake(&shared.task);
            }
        }
        Poll::Pending
    }
}

impl<T> Drop for Driven<T> {
    fn drop(&mut self) {
        let work = self.shared.work.borrow_mut().take();
        drop(work);
        let item = self.shared.slot.borrow_mut().take();
        drop(item);
        Shared::<T>::wake(&self.shared.task);
    }
}

async fn relay<C, B, N, J, K, T>(
    bridge: Rc<Bridge<C, B, N, J, K, T>>,
    bucket: Bucket,
    todo: Vec<Piece>,
    out: Out<(Item, u64)>,
    measure: bool,
    no_cold_fill: bool,
    first_tier: Rc<Cell<Option<ServeTier>>>,
) where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let mut cold = Cold::new(&bridge);
    cold.measure = measure;
    cold.no_cold_fill = no_cold_fill;
    let last = todo.len() - 1;
    let timer = bridge.budget.sleeper();
    let can_run_ahead = out.ahead() && timer.is_some();
    let mut eager = can_run_ahead;
    let mut prefetched: Option<Prefetched<'_>> = None;
    for (at, piece) in todo.iter().enumerate() {
        let mut first_eligible_at = None;
        let mut read_from_usenet = false;
        loop {
            if out.ahead() && !eager && !out.is_wanted() {
                // Nothing is held while the reader is busy: neither a
                // piece nor a provider slot.
                cold.hang_up().await;
                out.wanted().await;
            }
            cold.mid = at > 0;
            let was_prefetched = prefetched.is_some();
            let prepared = if let Some(prefetched) = prefetched.take() {
                first_eligible_at = Some(prefetched.first_eligible_at);
                prefetched.prepared
            } else {
                let first = *first_eligible_at.get_or_insert_with(|| bridge.clock.now());
                cold.prepare(&bucket, piece, first).await
            };
            if at == 0 {
                // Set before the piece is sent: the headers wait for it.
                first_tier.set(match &prepared {
                    Ok(Prepared::Cold(_) | Prepared::Fill(_)) => Some(ServeTier::Cold),
                    Ok(Prepared::Warm(_)) | Err(_) => cold.tier,
                });
            }
            let mut following = None;
            let (item, from_usenet) = match prepared {
                Ok(Prepared::Warm(held)) => (Ok(held), false),
                Ok(Prepared::Cold(held)) => (Ok(held), true),
                Ok(Prepared::Fill(fill)) => {
                    read_from_usenet = true;
                    match (timer, &todo[at + 1..]) {
                        (Some(sleep), [next, rest @ ..])
                            if eager
                                && piece.extent.id != next.extent.id
                                && cold.can_prefetch(next) =>
                        {
                            let next = ReadAhead {
                                piece: next,
                                last: rest.is_empty(),
                                wait_for_reader: was_prefetched,
                            };
                            match Box::pin(send_cold_with_prefetch(
                                &mut cold, &bucket, &out, fill, next, sleep,
                            ))
                            .await
                            {
                                PairResult::Sent(next) => {
                                    prefetched = next;
                                    break;
                                }
                                PairResult::Stalled => {
                                    download::stalled_piece();
                                    eager = false;
                                    continue;
                                }
                                PairResult::Failed(error, next) => {
                                    following = next;
                                    (cold.after_fill(&bucket, piece, error).await, true)
                                }
                            }
                        }
                        _ => (cold.settle(&bucket, piece, fill).await, true),
                    }
                }
                Err(error) => (Err(error), false),
            };
            let failed = item.is_err();
            read_from_usenet |= from_usenet;
            let hit_bytes = if measure
                && !failed
                && !read_from_usenet
                && !matches!(cold.wrote(&piece.extent), FillWrite::Stored(_))
            {
                piece.extent.cipher_size
            } else {
                0
            };
            let item = (item, hit_bytes);
            // Release the provider slots before the last item or an error.
            // The client may stop reading the body after either.
            if failed {
                drop(following.take());
            }
            if at == last || failed {
                cold.hang_up().await;
            }
            let spent = Rc::clone(&cold.spent);
            match timer {
                // A piece that is not taken in time is taken back, with
                // its charge: a reader that stalls must not keep an
                // extent of the byte budget from every other request.
                // The connections are ended earlier if their slots run
                // out first.
                Some(sleep) if eager && !failed => {
                    let sent = out.send_within(item, sleep(PIECE_WAIT_MS));
                    let sent = Spent::time(&bridge.clock, &spent.send, sent);
                    if !cold.wait(sent).await {
                        cold.finish_prefetch(following).await;
                        download::stalled_piece();
                        eager = false;
                        continue;
                    }
                }
                _ => {
                    if !out.ahead() {
                        cold.hang_up().await;
                    }
                    let sent = Spent::time(&bridge.clock, &spent.send, out.send(item));
                    sent.await;
                    eager = match timer {
                        Some(sleep) if can_run_ahead && at != last && !failed => {
                            let asked = async {
                                let asked = core::pin::pin!(out.wanted());
                                let late = sleep(PIECE_WAIT_MS);
                                matches!(select(asked, late).await, Either::Left(_))
                            };
                            cold.wait(asked).await
                        }
                        _ => false,
                    };
                }
            }
            if failed {
                return;
            }
            prefetched = following;
            break;
        }
    }
}

struct Prefetched<'a> {
    prepared: core::result::Result<Prepared<'a>, ReadFail>,
    first_eligible_at: UnixMs,
}

enum PairResult<'a> {
    Sent(Option<Prefetched<'a>>),
    Stalled,
    Failed(ReadFail, Option<Prefetched<'a>>),
}

struct ReadAhead<'a> {
    piece: &'a Piece,
    last: bool,
    wait_for_reader: bool,
}

async fn send_cold_with_prefetch<'b, 'p, C, B, N, J, K, T>(
    cold: &mut Cold<'b, C, B, N, J, K, T>,
    bucket: &'p Bucket,
    out: &Out<(Item, u64)>,
    fill: LocalBoxFuture<'_, Item>,
    next: ReadAhead<'p>,
    sleep: &Sleeper,
) -> PairResult<'p>
where
    'b: 'p,
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let bridge = cold.bridge;
    let spent = Rc::clone(&cold.spent);
    let started = Cell::new(false);
    let mut current = core::pin::pin!(async {
        let held = fill.await?;
        let send = out.send_within((Ok(held), 0), sleep(PIECE_WAIT_MS));
        Ok(Spent::time(&bridge.clock, &spent.send, send).await)
    });
    let (sent, prepared) = {
        let ahead = core::pin::pin!(async {
            if next.wait_for_reader && !out.is_wanted() {
                cold.wait(out.wanted()).await;
                if !cold.can_prefetch(next.piece) {
                    return None;
                }
            }
            started.set(true);
            let first_eligible_at = bridge.clock.now();
            cold.mid = true;
            let prepared = cold.prepare(bucket, next.piece, first_eligible_at).await;
            let prepared = match prepared {
                Ok(Prepared::Fill(fill)) if next.last => cold
                    .settle(bucket, next.piece, fill)
                    .await
                    .map(Prepared::Cold),
                other => other,
            };
            if matches!(prepared, Ok(Prepared::Cold(_)) | Err(_)) {
                cold.hang_up().await;
            }
            Some(Prefetched {
                prepared,
                first_eligible_at,
            })
        });
        match select(current.as_mut(), ahead).await {
            Either::Left((sent, ahead)) => {
                let prepared = if started.get() { ahead.await } else { None };
                (Some(sent), prepared)
            }
            Either::Right((prepared, _)) => (None, prepared),
        }
    };
    let sent = match sent {
        Some(sent) => sent,
        None => cold.wait(current).await,
    };
    match sent {
        Ok(true) => PairResult::Sent(prepared),
        Ok(false) => {
            cold.finish_prefetch(prepared).await;
            PairResult::Stalled
        }
        Err(error) => PairResult::Failed(error, prepared),
    }
}

/// How long a piece that was produced ahead waits for the reader of the
/// body before it is taken back. Well under the time a request waits for
/// room in the byte budget, so a reader that stalls costs another
/// request this wait and not its answer.
pub const PIECE_WAIT_MS: u32 = 5_000;

pub(super) struct CopiedStream {
    pub(super) plain_size: u64,
    pub(super) plain_md5: [u8; 16],
    pub(super) plain_sha256: [u8; 32],
    pub(super) sealed: crate::crypto::SealedStream,
}

/// Streams hot-tier source extents into a fresh sealed destination extent
/// in bounded memory. Returns `Ok(None)` when a piece misses or fails
/// authentication so the caller falls back cleanly to `read_range`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stream_copy_hot<C, B, N, J, K, T>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    bucket: &Bucket,
    extents: &[ExtentRow],
    start: u64,
    len: u64,
    dst_extent: &ExtentId,
    observed: &mut GetObservation,
) -> core::result::Result<Option<CopiedStream>, S3Response>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    use crate::crypto::ExtentSealer;
    use crate::ports::StreamMeta;
    use futures_util::StreamExt;
    use std::collections::VecDeque;
    use velmora::media::{self, CIPHER_CHUNK_SIZE, PLAIN_CHUNK_SIZE};
    use velmora::rng::SystemRng;
    use velmora_s3_proto::UploadSha256;

    if len == 0 {
        return Ok(None);
    }
    let todo_vec = pieces(
        extents.iter().cloned().map(|e| (e, None)).collect(),
        start,
        len,
    )
    .ok_or_else(internal)?;
    if todo_vec.is_empty() {
        return Ok(None);
    }
    let bdk = unwrap_bdk(
        &bridge.kek,
        bucket.kek_version,
        &bucket.id,
        &bucket.bdk_wrapped,
    )
    .map_err(|_| internal())?;
    let sealer = ExtentSealer::begin(&bdk, &bucket.id, dst_extent, len, &mut SystemRng)
        .map_err(|_| internal())?;
    let cipher_size = sealer.cipher_size();
    let plain_sha = UploadSha256::new().map_err(|_| internal())?;
    let charge = bridge.budget.charge_stream(len).await.map_err(|_| {
        observed.mark_stage(Stage::Budget);
        ReadFail::Busy(Stage::Budget).response()
    })?;

    struct ActiveSrc {
        piece: Piece,
        from_cache: bool,
        stream: crate::types::ByteStream,
        cipher_buf: Vec<u8>,
        chunk_idx: u64,
        last_chunk: u64,
    }
    struct CopyState<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock> {
        bridge: Rc<Bridge<C, B, N, J, K, T>>,
        bucket: Bucket,
        bdk: crate::crypto::DataKey,
        todo: VecDeque<Piece>,
        active: Option<ActiveSrc>,
        plain_buf: Vec<u8>,
        dec_buf: Vec<u8>,
        md5: md5::Context,
        sha: Option<UploadSha256>,
        sealer: Option<ExtentSealer>,
        produced: u64,
        len: u64,
        done_cell: Rc<RefCell<Option<CopiedStream>>>,
        fallback: Rc<Cell<bool>>,
        finished: bool,
    }

    let done_cell = Rc::new(RefCell::new(None));
    let fallback = Rc::new(Cell::new(false));
    let state = CopyState {
        bridge: Rc::clone(bridge),
        bucket: bucket.clone(),
        bdk,
        todo: todo_vec.into(),
        active: None,
        plain_buf: Vec::with_capacity(PLAIN_CHUNK_SIZE as usize),
        dec_buf: Vec::with_capacity(PLAIN_CHUNK_SIZE as usize),
        md5: md5::Context::new(),
        sha: Some(plain_sha),
        sealer: Some(sealer),
        produced: 0,
        len,
        done_cell: Rc::clone(&done_cell),
        fallback: Rc::clone(&fallback),
        finished: false,
    };

    let out_stream: crate::types::ByteStream =
        Box::pin(futures_util::stream::unfold(state, |mut st| async move {
            if st.finished {
                return None;
            }
            let fail_fallback = |st: &mut CopyState<C, B, N, J, K, T>| {
                st.fallback.set(true);
                st.finished = true;
                BridgeError::Blob("hot copy fallback".into())
            };
            let target_chunk = st.len.saturating_sub(st.produced).min(PLAIN_CHUNK_SIZE) as usize;
            while st.plain_buf.len() < target_chunk {
                if st.active.is_none() {
                    let Some(piece) = st.todo.pop_front() else {
                        let err = fail_fallback(&mut st);
                        return Some((Err(err), st));
                    };
                    let Some(span) = cipher_span(piece.extent.plain_size, piece.off, piece.len)
                    else {
                        let err = fail_fallback(&mut st);
                        return Some((Err(err), st));
                    };
                    let (primary, _) = stores(piece.extent.safety_state, piece.copies);
                    let mut opened = None;
                    for from_cache in primary {
                        let res = if from_cache {
                            st.bridge
                                .cache
                                .get_stream(&piece.extent.id.cache_key(), Some(span))
                                .await
                        } else {
                            st.bridge
                                .safety
                                .get_stream(&piece.extent.id.safety_key(), Some(span))
                                .await
                        };
                        if let Ok(Some(stream)) = res {
                            opened = Some((from_cache, stream));
                            break;
                        }
                    }
                    let Some((from_cache, stream)) = opened else {
                        let err = fail_fallback(&mut st);
                        return Some((Err(err), st));
                    };
                    let first_chunk = piece.off / PLAIN_CHUNK_SIZE;
                    let last_chunk = (piece.off + piece.len - 1) / PLAIN_CHUNK_SIZE;
                    st.active = Some(ActiveSrc {
                        piece,
                        from_cache,
                        stream,
                        cipher_buf: Vec::with_capacity(CIPHER_CHUNK_SIZE as usize),
                        chunk_idx: first_chunk,
                        last_chunk,
                    });
                }
                let active = st.active.as_mut().expect("active set");
                let chunk_plain_start = active.chunk_idx * PLAIN_CHUNK_SIZE;
                let chunk_plain_len = active
                    .piece
                    .extent
                    .plain_size
                    .saturating_sub(chunk_plain_start)
                    .min(PLAIN_CHUNK_SIZE);
                let chunk_cipher_len = (chunk_plain_len + 16) as usize;
                let Some(chunk_cipher_off) = media::chunk_offset(active.chunk_idx) else {
                    let err = fail_fallback(&mut st);
                    return Some((Err(err), st));
                };
                while active.cipher_buf.len() < chunk_cipher_len {
                    match active.stream.next().await {
                        Some(Ok(bytes)) => active.cipher_buf.extend_from_slice(&bytes),
                        Some(Err(_)) | None => {
                            let err = fail_fallback(&mut st);
                            return Some((Err(err), st));
                        }
                    }
                }
                let piece_end = active.piece.off + active.piece.len;
                let want_start = chunk_plain_start.max(active.piece.off);
                let want_end = (chunk_plain_start + chunk_plain_len).min(piece_end);
                let want_len = (want_end - want_start) as usize;
                st.dec_buf.resize(want_len, 0);
                let ok = open_range(
                    &st.bdk,
                    &st.bucket.id,
                    &active.piece.extent,
                    chunk_cipher_off,
                    &active.cipher_buf[..chunk_cipher_len],
                    want_start,
                    &mut st.dec_buf,
                )
                .ok()
                    == Some(want_len);
                if !ok {
                    let err = fail_fallback(&mut st);
                    return Some((Err(err), st));
                }
                active.cipher_buf.drain(..chunk_cipher_len);
                st.md5.consume(&st.dec_buf[..want_len]);
                if let Some(sha) = st.sha.as_mut() {
                    if sha.update(&st.dec_buf[..want_len]).is_err() {
                        let err = fail_fallback(&mut st);
                        return Some((Err(err), st));
                    }
                }
                st.plain_buf.extend_from_slice(&st.dec_buf[..want_len]);
                active.chunk_idx += 1;
                if active.chunk_idx > active.last_chunk {
                    let done_src = st.active.take().expect("active");
                    stamp_read(
                        &st.bridge,
                        &done_src.piece.extent,
                        done_src.from_cache,
                        done_src.piece.copies,
                    )
                    .await;
                }
            }

            let take = target_chunk;
            let sealed_chunk = {
                let sealer = st.sealer.as_mut()?;
                match sealer.seal_next(&st.plain_buf[..take]) {
                    Ok(c) => c,
                    Err(err) => {
                        st.finished = true;
                        return Some((Err(err), st));
                    }
                }
            };
            st.plain_buf.drain(..take);
            st.produced = st.produced.saturating_add(take as u64);
            if st.produced >= st.len {
                st.finished = true;
                let Some(sealer) = st.sealer.take() else {
                    return Some((Err(BridgeError::Invalid("missing sealer")), st));
                };
                let Some(sha) = st.sha.take() else {
                    return Some((Err(BridgeError::Invalid("missing sha")), st));
                };
                let Ok(plain_sha256) = sha.finish() else {
                    return Some((Err(BridgeError::Invalid("sha finish")), st));
                };
                let sealed = match sealer.finish() {
                    Ok(s) => s,
                    Err(err) => return Some((Err(err), st)),
                };
                let plain_md5 = std::mem::replace(&mut st.md5, md5::Context::new())
                    .finalize()
                    .0;
                *st.done_cell.borrow_mut() = Some(CopiedStream {
                    plain_size: st.len,
                    plain_md5,
                    plain_sha256,
                    sealed,
                });
            }
            Some((Ok(sealed_chunk), st))
        }));

    let put_res = bridge
        .safety
        .put_stream(
            &dst_extent.safety_key(),
            cipher_size,
            out_stream,
            &StreamMeta {
                bucket: &bucket.id,
                extent: dst_extent,
            },
        )
        .await;
    drop(charge);
    if fallback.get() {
        return Ok(None);
    }
    let receipt = put_res.map_err(|error| {
        observed.mark_error(Stage::R2, &error);
        internal()
    })?;
    let Some(done) = done_cell.borrow_mut().take() else {
        return Err(internal());
    };
    if receipt.size != done.sealed.cipher_size || receipt.md5 != done.sealed.cipher_md5 {
        observed.mark_stage(Stage::R2);
        return Err(internal());
    }
    Ok(Some(done))
}

/// Plaintext `[start, start + len)` of an object, in memory, for a copy
/// that seals it again. Every byte comes through [`read_piece`], so it was
/// authenticated exactly as a GET would have it. Comes with the charge
/// for the result. Nothing else may be held for it while it runs: one
/// full-size extent needs most of an isolate's budget to be read.
pub(super) async fn read_range<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    extents: Vec<ExtentRow>,
    start: u64,
    len: u64,
    observed: &mut GetObservation,
) -> core::result::Result<(Vec<u8>, Charge), S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let extents = extents.into_iter().map(|extent| (extent, None)).collect();
    let todo = pieces(extents, start, len).ok_or_else(internal)?;
    // A cold extent comes back whole and needs twice its size while it
    // does, and more if articles of it are lost and rebuilt from its
    // parity. Beside the pieces already held that can be more than the
    // budget has, however long the read waits. Such an extent is read
    // once on its own first: that leaves it in the cache, and the read
    // below then needs room for its piece only.
    let mut held = 0u64;
    let mut prewarmed_at = vec![None; todo.len()];
    for (piece, first_eligible_at) in todo.iter().zip(&mut prewarmed_at) {
        let (size, sockets) = (piece.extent.cipher_size, bridge.cfg.cold_sockets);
        // Whether the extent has parity, and lost anything, is not
        // known before it is read: the most a rebuild of it may hold.
        let rebuilt = cold_step_bytes(size, sockets).saturating_add(cold_rebuild_most(size));
        let cold = cold_read_bytes(size, sockets).max(rebuilt);
        if held > 0 && held.saturating_add(cold) > bridge.budget.capacity() {
            drop(
                read_piece(
                    bridge,
                    bucket,
                    piece,
                    *first_eligible_at.insert(bridge.clock.now()),
                    true,
                )
                .await
                .map_err(|fail| {
                    fail.mark(observed);
                    fail.response()
                })?,
            );
        }
        held = held.saturating_add(piece.len);
    }
    let mut parts = Vec::with_capacity(todo.len());
    for (piece, prewarmed) in todo.iter().zip(prewarmed_at) {
        let first_eligible_at = prewarmed.unwrap_or_else(|| bridge.clock.now());
        parts.push(
            read_piece(bridge, bucket, piece, first_eligible_at, false)
                .await
                .map_err(|fail| {
                    fail.mark(observed);
                    fail.response()
                })?,
        );
    }
    if parts.len() == 1 {
        return parts.pop().ok_or_else(internal);
    }
    // Several pieces: they and the joined copy are live together.
    let held = bridge.budget.charge(len).await.map_err(|_| {
        observed.mark_stage(Stage::Budget);
        ReadFail::Busy(Stage::Budget).response()
    })?;
    let mut out = Vec::with_capacity(usize::try_from(len).map_err(|_| internal())?);
    for (bytes, _) in &parts {
        out.extend_from_slice(bytes);
    }
    Ok((out, held))
}

/// Decrypts one piece from ciphertext `src` that starts at stream offset
/// `base`. `None` if any chunk fails to authenticate.
fn open<K: Kek>(kek: &K, bucket: &Bucket, piece: &Piece, base: u64, src: &[u8]) -> Option<Vec<u8>> {
    let bdk = unwrap_bdk(kek, bucket.kek_version, &bucket.id, &bucket.bdk_wrapped).ok()?;
    let mut plain = vec![0u8; usize::try_from(piece.len).ok()?];
    let n = open_range(
        &bdk,
        &bucket.id,
        &piece.extent,
        base,
        src,
        piece.off,
        &mut plain,
    )
    .ok()?;
    (n == plain.len()).then_some(plain)
}

async fn read_span<B: BlobStore>(
    store: &B,
    key: &str,
    span: ByteSpan,
) -> core::result::Result<Vec<u8>, Fault> {
    let bytes = store
        .get(key, Some(span))
        .await
        .map_err(|error| Fault::of(&error).with_variant("R2Read"))?
        .ok_or(Fault::named("ExtentMissing"))?;
    if bytes.len() as u64 != span.len {
        return Err(Fault::named("ExtentLength"));
    }
    Ok(bytes)
}

/// The plaintext of `piece` from the first of `stores` (`true`: the
/// cache, `false`: the safety copy) whose copy of `span` authenticates,
/// and whether that was the cache. Missing, short and unauthenticated
/// copies are skipped.
async fn from_r2<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    piece: &Piece,
    span: ByteSpan,
    stores: &[bool],
    spent: &Spent,
) -> core::result::Result<(Vec<u8>, bool), Fault>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let extent = &piece.extent;
    let mut failure = Fault::named("ExtentMissing");
    for &from_cache in stores {
        let asked = async {
            match from_cache {
                true => read_span(&bridge.cache, &extent.id.cache_key(), span).await,
                false => read_span(&bridge.safety, &extent.id.safety_key(), span).await,
            }
        };
        match Spent::time(&bridge.clock, &spent.warm, asked).await {
            Ok(src) => {
                if let Some(plain) = open(&bridge.kek, bucket, piece, span.start, &src) {
                    return Ok((plain, from_cache));
                }
                failure = Fault::named("ExtentAuthentication");
            }
            Err(fault) if fault.variant() != "ExtentMissing" => failure = fault,
            Err(_) => {}
        }
    }
    Err(failure)
}

/// Swaps the working charge of a finished piece for one that covers
/// just its plaintext. Nothing can run between the release and the new
/// charge, and the plaintext is never larger than what was released.
fn retain(budget: &ByteBudget, work: Charge, plain: Vec<u8>) -> Option<(Vec<u8>, Charge)> {
    drop(work);
    let held = budget.try_charge(plain.len() as u64)?;
    Some((plain, held))
}

/// How often the read of one extent is begun again after every provider
/// broke off in the middle of it. A download in sub-ranges that fails
/// after its first byte is lost whole, so one bad moment of a provider
/// or a proxy should not be the end of it.
pub const INTERRUPTED_RETRIES: u32 = 2;

static WAITERS: AtomicU64 = AtomicU64::new(0);

/// Produces one piece of plaintext together with the byte-budget charge
/// that covers it; the caller keeps the charge for as long as it keeps
/// the bytes. A cold extent is filled and read back from R2 before this
/// returns.
async fn read_piece<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    piece: &Piece,
    first_eligible_at: UnixMs,
    fill_always: bool,
) -> Item
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let mut cold = Cold::new(bridge);
    cold.fill_always = fill_always;
    let item = match cold.prepare(bucket, piece, first_eligible_at).await {
        Ok(Prepared::Warm(held) | Prepared::Cold(held)) => Ok(held),
        Ok(Prepared::Fill(fill)) => cold.settle(bucket, piece, fill).await,
        Err(error) => Err(error),
    };
    cold.hang_up().await;
    item
}

/// The R2 stores to read an extent from (`true`: the cache, `false`: the
/// safety copy), in order: before the cold path, and after it failed.
///
/// With the catalogue's counts known, a pinned extent (`held`,
/// `releasing`) reads its safety copy first, and a released one only the
/// counted copies before the cold path: an extent with neither goes to
/// Usenet without two R2 misses. Without the counts both stores are
/// read, the safety copy first only for a held extent.
fn stores(state: SafetyState, copies: Option<R2Copies>) -> (Vec<bool>, Vec<bool>) {
    let pinned = matches!(state, SafetyState::Held | SafetyState::Releasing);
    match copies {
        None if state == SafetyState::Held => (vec![false, true], Vec::new()),
        None => (vec![true, false], Vec::new()),
        Some(_) if pinned => (vec![false, true], Vec::new()),
        Some(copies) => {
            [true, false]
                .into_iter()
                .partition(|&cache| if cache { copies.cache } else { copies.safety })
        }
    }
}

type StoredFill = Rc<Cell<FillWrite>>;

struct Cold<'b, C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    bridge: &'b Bridge<C, B, N, J, K, T>,
    reader: Option<ColdReader<'b, C, N, T>>,
    read_turn: Option<ColdReadTurn<'b>>,
    spent: Rc<Spent>,
    room: Rc<ByteBudget>,
    mid: bool,
    measure: bool,
    count_stalled: Rc<Cell<bool>>,
    no_cold_fill: bool,
    fill_always: bool,
    /// How far the fills of this body wrote, by extent. Kept by the fill
    /// as it goes, so a fill that was dropped still tells: a write sent
    /// and never confirmed is never read back.
    writes: Rc<RefCell<HashMap<String, StoredFill>>>,
    /// What served the last piece prepared, for the point of the request.
    tier: Option<ServeTier>,
}

const MID_BODY_WAITS: u32 = 3;

/// Milliseconds of one cold body by what it was waiting for, for the log.
/// The clock of a Worker stands still while code runs, so each number is
/// time spent waiting, and what runs beside something is counted twice.
#[derive(Default)]
struct Spent {
    warm: Cell<i64>,
    read: Cell<i64>,
    wait: Cell<i64>,
    send: Cell<i64>,
    put: Cell<i64>,
}

impl Spent {
    async fn time<F: Future>(clock: &impl Clock, to: &Cell<i64>, f: F) -> F::Output {
        let began = clock.now();
        let out = f.await;
        to.set(to.get() + clock.now().0 - began.0);
        out
    }
}

impl<'b, C, B, N, J, K, T> Cold<'b, C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    fn new(bridge: &'b Bridge<C, B, N, J, K, T>) -> Self {
        Self {
            bridge,
            reader: None,
            read_turn: None,
            spent: Rc::default(),
            room: Rc::new(bridge.budget.for_request()),
            mid: false,
            measure: false,
            count_stalled: Rc::default(),
            no_cold_fill: false,
            fill_always: false,
            tier: None,
            writes: Rc::default(),
        }
    }

    async fn hang_up(&mut self) {
        self.close_reader().await;
        self.read_turn = None;
    }

    async fn close_reader(&mut self) {
        if let Some(reader) = self.reader.take() {
            let stats = reader.stats();
            reader.close().await;
            let ms = &self.spent;
            crate::trace::cold_read(|| {
                format!(
                    "{stats} warm_ms={} read_ms={} wait_ms={} send_ms={} put_ms={}",
                    ms.warm.get(),
                    ms.read.get(),
                    ms.wait.get(),
                    ms.send.get(),
                    ms.put.get()
                )
            });
        }
    }

    fn limit(&self) -> Option<LocalBoxFuture<'static, ()>> {
        let ms = self.reader.as_ref()?.idle_ms()?;
        Some(self.bridge.budget.sleeper()?(ms))
    }

    /// Waits for work outside Usenet. Close the open connections before
    /// they outlive their permits, including when both futures finish
    /// on the same poll.
    async fn wait<F: Future>(&mut self, f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        if let Some(limit) = self.limit() {
            match select(f.as_mut(), limit).await {
                Either::Left((out, _)) => {
                    if self.reader.as_ref().and_then(ColdReader::idle_ms) == Some(0) {
                        self.hang_up().await;
                    }
                    return out;
                }
                Either::Right(_) => self.hang_up().await,
            }
        }
        f.await
    }

    /// Waits for the entire next charge in turn so a body running ahead
    /// of its reader cannot repeatedly take room from an older waiter.
    async fn charge(&mut self, need: u64) -> core::result::Result<Charge, ReadFail> {
        let bridge = self.bridge;
        let budget = Rc::clone(&self.room);
        if let Some(charge) = budget.try_charge_in_turn(need) {
            return Ok(charge);
        }
        let spent = Rc::clone(&self.spent);
        let began = bridge.clock.now();
        let mut room = self.wait(budget.charge_in_turn(need)).await;
        let mut waits = 1;
        while room.is_err() && self.mid && waits < MID_BODY_WAITS {
            room = self.wait(budget.charge_in_turn(need)).await;
            waits += 1;
        }
        spent
            .wait
            .set(spent.wait.get() + bridge.clock.now().0 - began.0);
        room.map_err(|_| ReadFail::Busy(Stage::Budget))
    }

    async fn warm(
        &mut self,
        bucket: &Bucket,
        piece: &Piece,
        span: ByteSpan,
        stores: &[bool],
    ) -> Item {
        if stores.is_empty() {
            return Err(ReadFail::Unavailable(Fault::named("ExtentMissing")));
        }
        let bridge = self.bridge;
        let spent = Rc::clone(&self.spent);
        let all = span.len + piece.len;
        let room = Rc::clone(&self.room);
        let work = match room.try_charge_in_turn(all) {
            Some(work) => work,
            None => self.charge(all).await?,
        };
        let found = from_r2(bridge, bucket, piece, span, stores, &spent);
        let (plain, from_cache) = self.wait(found).await.map_err(ReadFail::Unavailable)?;
        let held = retain(&room, work, plain).ok_or(ReadFail::Internal(Stage::Budget, None))?;
        self.tier = Some(if from_cache {
            ServeTier::Cache
        } else {
            ServeTier::Safety
        });
        if !self.no_cold_fill {
            self.wait(stamp_read(bridge, &piece.extent, from_cache, piece.copies))
                .await;
        }
        Ok(held)
    }

    /// Two complete working sets may run together only if the same
    /// request budget would admit the second beside the first.
    fn can_prefetch(&self, piece: &Piece) -> bool {
        let needed = cold_step_bytes(piece.extent.cipher_size, self.bridge.cfg.cold_sockets);
        self.room.try_charge_in_turn(needed).is_some()
    }

    async fn prepare<'p>(
        &mut self,
        bucket: &'p Bucket,
        piece: &'p Piece,
        first_eligible_at: UnixMs,
    ) -> core::result::Result<Prepared<'p>, ReadFail>
    where
        'b: 'p,
    {
        let bridge = self.bridge;
        let extent = &piece.extent;
        let span = cipher_span(extent.plain_size, piece.off, piece.len)
            .ok_or(ReadFail::Internal(Stage::Plan, None))?;
        let frozen = bridge.catalog.is_frozen();
        let can_fill = !self.no_cold_fill && !frozen;
        let (first, skipped) = self.plan(piece);
        let warm_failure = match self.warm(bucket, piece, span, &first).await {
            Err(ReadFail::Unavailable(fault)) => fault,
            found => {
                self.hang_up().await;
                return found.map(Prepared::Warm);
            }
        };

        if !can_fill {
            let reason = if frozen {
                "ColdFillFenced"
            } else {
                "ColdFillDisabled"
            };
            return Err(ReadFail::ColdUnavailable(
                Stage::R2,
                warm_failure.with_variant(reason),
            ));
        }
        // From here the time to the first byte is the cold path's, whatever
        // ends up serving the piece.
        self.tier = Some(ServeTier::Cold);
        let cold = if matches!(self.wrote(extent), FillWrite::Unread(_)) {
            Err(ReadFail::ColdUnavailable(
                Stage::R2,
                Fault::named("ColdFillReadbackUnconfirmed"),
            ))
        } else {
            Box::pin(self.prepare_cold(bucket, piece, span, first_eligible_at)).await
        };
        let Err(cold_fail) = cold else {
            return cold;
        };
        let cold_fail = match cold_fail {
            ReadFail::Unavailable(_) => ReadFail::Unavailable(warm_failure),
            other => other,
        };
        if skipped.is_empty() {
            return Err(cold_fail);
        }
        self.hang_up().await;
        match self.warm(bucket, piece, span, &skipped).await {
            Ok(held) => {
                self.tier = Some(ServeTier::Cold);
                Ok(Prepared::Warm(held))
            }
            Err(ReadFail::Unavailable(fault))
                if matches!(cold_fail, ReadFail::Unavailable(_))
                    && fault.variant() != "ExtentMissing" =>
            {
                Err(ReadFail::Unavailable(fault))
            }
            Err(_) => Err(cold_fail),
        }
    }

    /// The stores to read `piece` from before the cold path, and those
    /// skipped ([`stores`]). A store holding a write of this body that
    /// was sent and not confirmed is in neither: it is never read back.
    /// Nor is one whose read back after a confirmed write has not
    /// succeeded: as before, that read is not tried again by the body.
    fn plan(&self, piece: &Piece) -> (Vec<bool>, Vec<bool>) {
        let bridge = self.bridge;
        let extent = &piece.extent;
        let can_fill = !self.no_cold_fill && !bridge.catalog.is_frozen();
        let wrote = self.wrote(extent);
        let copies = piece
            .copies
            .filter(|_| can_fill && bridge.cfg.maintenance == Maintenance::Off)
            .map(|counted| R2Copies {
                cache: counted.cache || wrote == FillWrite::Stored(FillStore::Cache),
                safety: counted.safety || wrote == FillWrite::Stored(FillStore::Safety),
            });
        let (mut first, mut skipped) = stores(extent.safety_state, copies);
        if let FillWrite::Sent(store) | FillWrite::Unread(store) = wrote {
            let unconfirmed = store == FillStore::Cache;
            first.retain(|&cache| cache != unconfirmed);
            skipped.retain(|&cache| cache != unconfirmed);
        }
        (first, skipped)
    }

    fn wrote(&self, extent: &ExtentRow) -> FillWrite {
        self.writes
            .borrow()
            .get(extent.id.as_str())
            .map_or(FillWrite::NotSent, |w| w.get())
    }

    async fn settle(
        &mut self,
        bucket: &Bucket,
        piece: &Piece,
        fill: LocalBoxFuture<'_, Item>,
    ) -> Item {
        match self.wait(fill).await {
            Err(fail) => self.after_fill(bucket, piece, fail).await,
            done => done,
        }
    }

    async fn finish_prefetch(&mut self, prefetched: Option<Prefetched<'_>>) {
        if let Some(Prefetched {
            prepared: Ok(Prepared::Fill(fill)),
            ..
        }) = prefetched
        {
            drop(self.wait(fill).await);
        }
    }

    async fn after_fill(&mut self, bucket: &Bucket, piece: &Piece, fail: ReadFail) -> Item {
        let Some(span) = cipher_span(piece.extent.plain_size, piece.off, piece.len) else {
            return Err(fail);
        };
        let (first, skipped) = self.plan(piece);
        let stores: Vec<bool> = first.into_iter().chain(skipped).collect();
        if stores.is_empty() {
            return Err(fail);
        }
        self.hang_up().await;
        match self.warm(bucket, piece, span, &stores).await {
            Ok(held) => Ok(held),
            Err(_) => Err(fail),
        }
    }

    /// Serves `piece` from a verified cold read without writing it to R2:
    /// the reader checked `cipher` against the extent's SHA-256, and
    /// `open` authenticates every chunk served, as on a readback. The
    /// working charge `work` covers the ciphertext until it is swapped for
    /// the plaintext. Then the miss is recorded, as before a fill, and the
    /// read is stamped so that the next one within the window fills.
    async fn serve_unfilled<'p>(
        &mut self,
        bucket: &'p Bucket,
        piece: &'p Piece,
        span: ByteSpan,
        cipher: Vec<u8>,
        work: Charge,
    ) -> core::result::Result<Prepared<'p>, ReadFail>
    where
        'b: 'p,
    {
        let bridge = self.bridge;
        let extent = &piece.extent;
        let src = usize::try_from(span.start)
            .ok()
            .zip(usize::try_from(span.start + span.len).ok())
            .and_then(|(from, to)| cipher.get(from..to))
            .ok_or(ReadFail::Internal(Stage::Plan, None))?;
        let plain = open(&bridge.kek, bucket, piece, span.start, src).ok_or(
            ReadFail::ColdUnavailable(Stage::Decrypt, Fault::named("ColdDecrypt")),
        )?;
        drop(cipher);
        // Keep the part of the working charge that covers the plaintext:
        // no new admission, which live input may have overcommitted.
        let keep = plain.len() as u64;
        let held = if work.bytes() >= keep {
            let mut work = work;
            drop(work.split_off(work.bytes() - keep));
            (plain, work)
        } else {
            retain(&self.room, work, plain).ok_or(ReadFail::ColdBusy(Stage::Budget))?
        };
        if self.measure {
            let stalled = Rc::clone(&self.count_stalled);
            self.wait(count_miss(bridge, extent, &stalled)).await;
        }
        let stamp = bounded(
            bridge.budget.sleeper(),
            ADMIT_WAIT_MS,
            stamp_read(bridge, extent, false, piece.copies),
        );
        self.wait(stamp).await;
        Ok(Prepared::Cold(held))
    }

    async fn prepare_cold<'p>(
        &mut self,
        bucket: &'p Bucket,
        piece: &'p Piece,
        span: ByteSpan,
        first_eligible_at: UnixMs,
    ) -> core::result::Result<Prepared<'p>, ReadFail>
    where
        'b: 'p,
    {
        let bridge = self.bridge;
        let extent = &piece.extent;
        let room = Rc::clone(&self.room);
        let need = cold_step_bytes(extent.cipher_size, bridge.cfg.cold_sockets);
        let read_slots: u32 = bridge
            .cfg
            .providers
            .iter()
            .filter(|provider| provider.enabled && provider.read)
            .map(|provider| provider.max_conns)
            .sum();
        let narrow_pool = read_slots > 0 && read_slots < bridge.cfg.cold_sockets;
        let waiter = WAITERS.fetch_add(1, Ordering::Relaxed);
        // If one read can take the entire configured pool, queue
        // alongside local peers before reserving memory or trying
        // the global provider permits.
        if narrow_pool
            && self
                .read_turn
                .as_ref()
                .is_some_and(|turn| !turn.renew_if_uncontended(bridge.clock.now()))
        {
            self.hang_up().await;
        }
        if narrow_pool && self.read_turn.is_none() {
            let busy = || ReadFail::ColdBusy(Stage::SlotWait);
            let deadline = first_eligible_at.plus_ms(i64::from(COLD_WAIT_MS));
            let waiting = bridge.budget.wait_for_cold_read_turn(waiter, deadline);
            let mut left = COLD_WAIT_MS;
            loop {
                let now = bridge.clock.now();
                if let Some(turn) = waiting.try_enter(now) {
                    self.read_turn = Some(turn);
                    break;
                }
                let sleep = room.sleeper().ok_or_else(busy)?;
                let Ok(remaining @ 1..) = u32::try_from(deadline.0 - now.0) else {
                    return Err(busy());
                };
                let delay = cold_poll_ms((now.0 as u64) ^ waiter ^ u64::from(left))
                    .min(remaining)
                    .min(left);
                // The timer belongs to the waiting request. Waking a
                // future directly from another Worker request can
                // resume it in the wrong I/O context.
                Spent::time(&bridge.clock, &self.spent.wait, sleep(delay)).await;
                left -= delay;
                if left == 0 || bridge.clock.now() >= deadline {
                    return Err(busy());
                }
            }
        }
        let mut rebuild = 0u64;
        let mut wait_stage = Stage::Budget;
        let mut retry_deadline = None;
        for attempt in 0..=INTERRUPTED_RETRIES {
            let mut reserved = None;
            if attempt > 0 {
                self.close_reader().await;
                let busy = || ReadFail::ColdBusy(wait_stage);
                let sleep = bridge.budget.sleeper().ok_or_else(busy)?;
                let now = bridge.clock.now();
                let deadline = *retry_deadline.get_or_insert_with(|| now.plus_ms(1_750));
                let seed = (now.0 as u64) ^ waiter.rotate_left(32) ^ u64::from(attempt);
                let delay = cold_poll_ms(seed) * if attempt == 1 { 4 } else { 12 };
                let Ok(remaining @ 1..) = u32::try_from(deadline.0 - now.0) else {
                    return Err(busy());
                };
                if delay > remaining {
                    return Err(busy());
                }
                let pause = sleep(delay);
                if wait_stage == Stage::Budget {
                    let charge = core::pin::pin!(room.charge_in_turn(need.saturating_add(rebuild)));
                    if let Either::Left((charge, _)) = select(charge, pause).await {
                        reserved = charge.ok();
                    }
                } else {
                    pause.await;
                }
                if bridge.clock.now() >= deadline {
                    return Err(busy());
                }
            }
            let mut work =
                match reserved.or_else(|| room.try_charge_in_turn(need.saturating_add(rebuild))) {
                    Some(work) => work,
                    None if attempt == 0 => {
                        self.close_reader().await;
                        let work =
                            Spent::time(&bridge.clock, &self.spent.wait, room.charge_in_turn(need))
                                .await
                                .map_err(|_| ReadFail::ColdBusy(Stage::Budget))?;

                        let cached = if matches!(
                            self.wrote(extent),
                            FillWrite::Sent(FillStore::Cache) | FillWrite::Unread(FillStore::Cache)
                        ) {
                            None
                        } else {
                            Spent::time(
                                &bridge.clock,
                                &self.spent.warm,
                                read_span(&bridge.cache, &extent.id.cache_key(), span),
                            )
                            .await
                            .ok()
                        };
                        if let Some(plain) = cached
                            .and_then(|src| open(&bridge.kek, bucket, piece, span.start, &src))
                        {
                            let item = retain(&room, work, plain)
                                .ok_or(ReadFail::ColdBusy(Stage::Budget))?;
                            self.read_turn = None;
                            stamp_read(bridge, extent, true, piece.copies).await;
                            return Ok(Prepared::Warm(item));
                        }
                        work
                    }
                    None => {
                        wait_stage = Stage::Budget;
                        continue;
                    }
                };
            let reader = match &mut self.reader {
                Some(reader) => reader,
                none => none.insert(
                    bridge
                        .cold_reader()
                        .map_err(ReadFail::cold_error)?
                        .charged_to(Rc::clone(&room)),
                ),
            };
            if rebuild > 0 {
                reader.fund(work.split_off(rebuild));
            }
            let fetching = Spent::time(
                &bridge.clock,
                &self.spent.read,
                reader.fetch_at(extent, first_eligible_at),
            );
            if attempt > 0 {
                download::provider_retry();
            }
            let read = match &self.read_turn {
                Some(turn) => turn
                    .keep_during(&bridge.clock, room.sleeper(), fetching)
                    .await
                    .ok_or(ReadFail::ColdBusy(Stage::SlotWait))?,
                None => fetching.await,
            };
            let shortfall = reader.settle();
            rebuild = rebuild.max(shortfall);
            wait_stage = match read {
                Ok(ColdFetch::Filled(cipher)) => {
                    // Decided while the working charge still covers the
                    // ciphertext, and outside the fill's deadline.
                    // Through `wait`: the open connections never outlive
                    // their permits while the catalogue answers.
                    if !(self.fill_always || self.wait(admit_fill(bridge, extent)).await) {
                        return self.serve_unfilled(bucket, piece, span, cipher, work).await;
                    }
                    // Another operation can overcommit with live input.
                    // Revalidate admission for the store's copy before
                    // starting an R2 write.
                    drop(work);
                    let charge = room
                        .try_charge((cipher.len() as u64).saturating_mul(2))
                        .ok_or(ReadFail::ColdBusy(Stage::Budget))?;
                    let spent = Rc::clone(&self.spent);
                    let count = self.measure.then(|| Rc::clone(&self.count_stalled));
                    let wrote = Rc::clone(
                        self.writes
                            .borrow_mut()
                            .entry(extent.id.as_str().to_owned())
                            .or_default(),
                    );
                    let fill = async move {
                        let store = Spent::time(
                            &bridge.clock,
                            &spent.put,
                            bridge.cache_fill(extent, cipher, &wrote),
                        )
                        .await
                        .map_err(|error| {
                            ReadFail::ColdUnavailable(
                                Stage::R2,
                                Fault::of(&error).with_variant("ColdFillWrite"),
                            )
                        })?;
                        let mut charge = charge;
                        drop(charge.split_off(charge.bytes().saturating_sub(span.len + piece.len)));
                        let filled = store;
                        let (store, key) = match store {
                            FillStore::Cache => (&bridge.cache, extent.id.cache_key()),
                            FillStore::Safety => (&bridge.safety, extent.id.safety_key()),
                        };
                        wrote.set(FillWrite::Unread(filled));
                        let src =
                            Spent::time(&bridge.clock, &spent.warm, read_span(store, &key, span))
                                .await
                                .map_err(|fault| {
                                    let reason = match fault.variant() {
                                        "ExtentMissing" => "ColdFillReadbackMissing",
                                        "ExtentLength" => "ColdFillReadbackLength",
                                        _ => "ColdFillReadback",
                                    };
                                    ReadFail::ColdUnavailable(Stage::R2, fault.with_variant(reason))
                                })?;
                        let plain = open(&bridge.kek, bucket, piece, span.start, &src).ok_or(
                            ReadFail::ColdUnavailable(Stage::Decrypt, Fault::named("ColdDecrypt")),
                        )?;
                        wrote.set(FillWrite::Stored(filled));
                        drop(src);
                        retain(&room, charge, plain).ok_or(ReadFail::ColdBusy(Stage::Budget))
                    };
                    let fill = async move {
                        // Before the deadline of the fill begins.
                        if let Some(stalled) = count {
                            count_miss(bridge, extent, &stalled).await;
                        }
                        // A write with a lost result may still land. Do not
                        // repeat it automatically, or serve from its input.
                        match bridge.budget.sleeper() {
                            Some(sleep) => {
                                match select(core::pin::pin!(fill), sleep(COLD_FILL_MS)).await {
                                    Either::Left((item, _)) => item,
                                    Either::Right(_) => Err(ReadFail::ColdUnavailable(
                                        Stage::R2,
                                        Fault::named("ColdFillTimeout"),
                                    )),
                                }
                            }
                            None => fill.await,
                        }
                    };
                    return Ok(Prepared::Fill(fill.boxed_local()));
                }
                Ok(ColdFetch::Busy) if shortfall > 0 => Stage::Budget,
                Ok(ColdFetch::Busy) => Stage::SlotWait,
                Ok(ColdFetch::Interrupted) => Stage::Nntp,
                Ok(ColdFetch::Unrecoverable) => {
                    crate::trace::cold_read(|| {
                        format!("extent-unrecoverable extent={}", extent.id)
                    });
                    return Err(ReadFail::ColdUnavailable(
                        Stage::Nntp,
                        Fault::named("ColdUnrecoverable"),
                    ));
                }
                Ok(ColdFetch::Unavailable) => {
                    return Err(if extent.article_count.is_none() {
                        ReadFail::Unavailable(Fault::named("ExtentMissing"))
                    } else {
                        ReadFail::ColdUnavailable(
                            Stage::Nntp,
                            Fault::named("ColdProviderUnavailable"),
                        )
                    });
                }
                Err(error) => return Err(ReadFail::cold_error(error)),
            };
        }
        Err(ReadFail::ColdBusy(wait_stage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_choose_the_stores_and_their_absence_keeps_the_old_order() {
        use SafetyState::{Held, Released, Releasing};
        let (both, none) = (vec![true, false], Vec::new());
        assert_eq!(stores(Held, None), (vec![false, true], none.clone()));
        assert_eq!(stores(Releasing, None), (both.clone(), none.clone()));
        assert_eq!(stores(Released, None), (both.clone(), none.clone()));
        let uncounted = Some(R2Copies::default());
        assert_eq!(
            stores(Releasing, uncounted),
            (vec![false, true], none.clone())
        );
        assert_eq!(stores(Released, uncounted), (none.clone(), both.clone()));
        let safety = Some(R2Copies {
            cache: false,
            safety: true,
        });
        assert_eq!(stores(Released, safety), (vec![false], vec![true]));
        let cache = Some(R2Copies {
            cache: true,
            safety: true,
        });
        assert_eq!(stores(Released, cache), (both, none));
    }

    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    use futures_util::task::{noop_waker, waker, ArcWake};

    #[test]
    fn busy_hit_accumulator_flushes_at_one_gib_without_waiting_fifteen_minutes() {
        const GIB: u64 = 1 << 30;
        let mut pending = HitAccumulator::default();
        assert_eq!(pending.record(1, UnixMs(0)), Some((1, 0)));
        assert_eq!(pending.record(GIB - 1, UnixMs(1)), None);
        assert_eq!(pending.record(1, UnixMs(2)), Some((GIB, 0)));
        assert_eq!(pending.record(0, UnixMs(HIT_FLUSH_MS + 2)), None);
        pending.uncounted_misses = 7;
        assert_eq!(pending.record(0, UnixMs(HIT_FLUSH_MS + 1)), None);
        assert_eq!(
            pending.record(0, UnixMs(HIT_FLUSH_MS + 2)),
            Some((0, 7)),
            "a lost miss count goes out without a hit"
        );
    }

    #[test]
    fn cold_read_port_errors_keep_their_dependency_stage() {
        for (error, expected, fields) in [
            (
                BridgeError::Sql("d1: network lost: statement failed".into()),
                Stage::Lookup,
                "stage=lookup err=Sql code=d1_network_lost",
            ),
            (
                BridgeError::Sql(crate::fetch::CATALOGUE_FAILED.into()),
                Stage::Lookup,
                "stage=lookup err=Sql code=cold_catalogue",
            ),
            (
                BridgeError::GuardFailed,
                Stage::Lookup,
                "stage=lookup err=GuardFailed code=-",
            ),
            (
                BridgeError::Blob("r2: get failed (10001)".into()),
                Stage::R2,
                "stage=r2 err=Blob code=r2_get_10001",
            ),
            (
                BridgeError::Nntp(velmora::Error::Io(std::io::ErrorKind::TimedOut.into())),
                Stage::Nntp,
                "stage=nntp err=Nntp code=nntp_io_timed_out",
            ),
            (
                BridgeError::Crypto("fixture"),
                Stage::Decrypt,
                "stage=decrypt err=Crypto code=-",
            ),
            (
                BridgeError::Invalid("fixture"),
                Stage::Other,
                "stage=other err=Invalid code=-",
            ),
        ] {
            let fail = ReadFail::cold_error(error);
            assert_eq!(fail.stage(), expected);
            assert_eq!(fail.response().status, 500);
            let mut observed = GetObservation::default();
            fail.mark(&mut observed);
            assert_eq!(observed.log_fields(), fields);
        }
    }

    #[test]
    fn a_stamp_a_moment_ahead_is_recent_and_one_far_ahead_is_not() {
        let now = UnixMs(10_000_000);
        for ahead in [1, 24, 5_000] {
            assert!(stamped_recently(now, now.0 + ahead), "{ahead} ms ahead");
        }
        assert!(stamped_recently(now, now.0 - (READ_STAMP_MS - 1)));
        assert!(!stamped_recently(now, now.0 - READ_STAMP_MS));
        assert!(!stamped_recently(now, now.0 + READ_STAMP_MS));
    }

    #[test]
    fn a_remembered_stamp_never_skips_counting_a_cache_copy() {
        let now = UnixMs(10_000_000);
        let extent = ExtentId::new("ext-remembered".to_owned());
        STAMPED.with(|memo| {
            memo.borrow_mut()
                .insert(extent.as_str().to_owned(), now.0 - 1_000)
        });
        let counted = |cache| {
            Some(R2Copies {
                cache,
                safety: true,
            })
        };
        assert!(remembered(now, &extent, false, counted(false)));
        assert!(remembered(now, &extent, true, counted(true)));
        assert!(remembered(now, &extent, true, None));
        assert!(!remembered(now, &extent, true, counted(false)));
        let other = ExtentId::new("ext-other".to_owned());
        assert!(!remembered(now, &other, false, counted(true)));
    }

    fn pull<S: Stream + Unpin>(stream: &mut S) -> Poll<Option<S::Item>> {
        stream.poll_next_unpin(&mut Context::from_waker(&noop_waker()))
    }

    #[test]
    fn a_driven_stream_is_paced_by_its_reader() {
        let made = Rc::new(Cell::new(0u32));
        let count = Rc::clone(&made);
        let mut items = Box::pin(driven(None, move |out: Out<u32>| async move {
            for n in 1..=3u32 {
                count.set(n);
                out.send(n).await;
            }
            count.set(99);
        }));
        assert_eq!(made.get(), 0, "nothing runs before the first pull");
        assert_eq!(pull(&mut items), Poll::Ready(Some(1)));
        assert_eq!(made.get(), 1, "the second item waits for the next pull");
        assert_eq!(pull(&mut items), Poll::Ready(Some(2)));
        assert_eq!(pull(&mut items), Poll::Ready(Some(3)));
        assert_eq!(made.get(), 3);
        assert_eq!(pull(&mut items), Poll::Ready(None));
        assert_eq!(made.get(), 99);
        assert_eq!(pull(&mut items), Poll::Ready(None));
    }

    #[test]
    fn a_driven_stream_waits_with_its_future_and_ends_with_its_reader() {
        let gate = Rc::new(Cell::new(false));
        let done = Rc::new(Cell::new(false));
        let (open, ended) = (Rc::clone(&gate), Rc::clone(&done));
        let mut items = Box::pin(driven(None, move |out: Out<u32>| async move {
            poll_fn(|_| match open.get() {
                true => Poll::Ready(()),
                false => Poll::Pending,
            })
            .await;
            out.send(7u32).await;
            out.send(8u32).await;
            ended.set(true);
        }));
        assert_eq!(pull(&mut items), Poll::Pending);
        gate.set(true);
        assert_eq!(pull(&mut items), Poll::Ready(Some(7)));
        drop(items);
        assert!(!done.get());
    }

    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl ArcWake for Woken {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Woken {
        fn times(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Default)]
    struct Host {
        tasks: Rc<RefCell<Vec<LocalBoxFuture<'static, ()>>>>,
        woken: Arc<Woken>,
    }

    impl Host {
        fn spawner(&self) -> Spawner {
            let tasks = Rc::clone(&self.tasks);
            Rc::new(move |task| tasks.borrow_mut().push(task))
        }

        fn turn(&self) {
            let waker = waker(Arc::clone(&self.woken));
            let mut cx = Context::from_waker(&waker);
            self.tasks
                .borrow_mut()
                .retain_mut(|task| task.as_mut().poll(&mut cx).is_pending());
        }

        fn running(&self) -> usize {
            self.tasks.borrow().len()
        }
    }

    fn pull_with<S: Stream + Unpin>(stream: &mut S, reader: &Arc<Woken>) -> Poll<Option<S::Item>> {
        stream.poll_next_unpin(&mut Context::from_waker(&waker(Arc::clone(reader))))
    }

    #[test]
    fn an_item_that_is_not_taken_in_time_is_taken_back() {
        let host = Host::default();
        let reader = Arc::new(Woken::default());
        let patience = Rc::new(Cell::new(false));
        let held = Rc::new(());
        let log = Rc::new(RefCell::new(Vec::new()));
        let (over, item, notes) = (Rc::clone(&patience), Rc::clone(&held), Rc::clone(&log));
        let mut items = Box::pin(driven(
            Some(&host.spawner()),
            move |out: Out<(u32, Rc<()>)>| async move {
                for n in 1..=2u32 {
                    loop {
                        let wait = poll_fn(|_| match over.get() {
                            true => Poll::Ready(()),
                            false => Poll::Pending,
                        });
                        if out.send_within((n, Rc::clone(&item)), wait).await {
                            notes.borrow_mut().push(("sent", n));
                            break;
                        }
                        notes.borrow_mut().push(("back", n));
                        assert!(!out.is_wanted());
                        out.wanted().await;
                        over.set(false);
                    }
                }
            },
        ));
        host.turn();
        assert_eq!(Rc::strong_count(&held), 3, "the item waits");
        patience.set(true);
        host.turn();
        assert_eq!(*log.borrow(), [("back", 1)]);
        assert_eq!(Rc::strong_count(&held), 2, "what it held is given up");
        host.turn();
        assert_eq!(Rc::strong_count(&held), 2, "nothing is made unasked");
        let woken = host.woken.times();
        assert_eq!(pull_with(&mut items, &reader), Poll::Pending);
        assert_eq!(host.woken.times(), woken + 1, "asking wakes the task");
        host.turn();
        assert!(matches!(
            pull_with(&mut items, &reader),
            Poll::Ready(Some((1, _)))
        ));
        host.turn();
        assert_eq!(*log.borrow(), [("back", 1), ("sent", 1)]);
        patience.set(true);
        assert!(matches!(
            pull_with(&mut items, &reader),
            Poll::Ready(Some((2, _)))
        ));
        host.turn();
        assert_eq!(*log.borrow(), [("back", 1), ("sent", 1), ("sent", 2)]);
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(None));
        assert_eq!(host.running(), 0);
    }

    #[test]
    fn a_spawned_stream_is_one_item_ahead_of_its_reader() {
        let host = Host::default();
        let reader = Arc::new(Woken::default());
        let made = Rc::new(Cell::new(0u32));
        let count = Rc::clone(&made);
        let mut items = Box::pin(driven(
            Some(&host.spawner()),
            move |out: Out<u32>| async move {
                for n in 1..=3u32 {
                    count.set(n);
                    out.send(n).await;
                }
                count.set(99);
            },
        ));
        assert_eq!(made.get(), 0, "the future runs on the host only");
        assert_eq!(pull_with(&mut items, &reader), Poll::Pending);
        assert_eq!(made.get(), 0);
        host.turn();
        assert_eq!(made.get(), 1);
        assert_eq!(reader.times(), 1, "the waiting reader is told");
        host.turn();
        host.turn();
        assert_eq!(made.get(), 1);
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(Some(1)));
        assert_eq!(host.woken.times(), 1, "taking an item wakes the task");
        host.turn();
        assert_eq!(made.get(), 2);
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(Some(2)));
        assert_eq!(made.get(), 2, "a pull does not run the future");
        host.turn();
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(Some(3)));
        assert_eq!(pull_with(&mut items, &reader), Poll::Pending);
        host.turn();
        assert_eq!(made.get(), 99);
        assert_eq!(reader.times(), 2, "the waiting reader is told of the end");
        assert_eq!(host.running(), 0, "the task ends with its future");
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(None));
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(None));
    }

    #[test]
    fn a_spawned_stream_that_is_dropped_takes_its_future_along() {
        struct Held(Rc<Cell<u32>>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let host = Host::default();
        let dropped = Rc::new(Cell::new(0u32));
        let done = Rc::new(Cell::new(false));
        let (in_item, in_future) = (Held(Rc::clone(&dropped)), Held(Rc::clone(&dropped)));
        let ended = Rc::clone(&done);
        let items = Box::pin(driven(
            Some(&host.spawner()),
            move |out: Out<Held>| async move {
                let _held = in_future;
                out.send(in_item).await;
                ended.set(true);
            },
        ));
        host.turn();
        assert_eq!(dropped.get(), 0);
        assert_eq!(host.running(), 1);
        drop(items);
        assert_eq!(dropped.get(), 2, "the item and what the future held");
        assert_eq!(host.woken.times(), 1, "the task is woken to end");
        host.turn();
        assert_eq!(host.running(), 0);
        assert!(!done.get(), "the future ran no further");
    }

    #[test]
    fn a_spawned_stream_dropped_before_it_ran_never_runs() {
        let host = Host::default();
        let ran = Rc::new(Cell::new(false));
        let run = Rc::clone(&ran);
        let items = Box::pin(driven(
            Some(&host.spawner()),
            move |out: Out<u32>| async move {
                run.set(true);
                out.send(1).await;
            },
        ));
        drop(items);
        host.turn();
        assert!(!ran.get());
        assert_eq!(host.running(), 0);
    }

    fn served(stored: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut headers = stored
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        forbid_edge_transform(&mut headers);
        headers
    }

    fn cache_control(headers: &[(String, String)]) -> Vec<&str> {
        headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cache-control"))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[test]
    fn an_object_without_cache_control_gets_no_transform() {
        let h = served(&[("content-type", "text/html"), ("etag", "\"e\"")]);
        assert_eq!(cache_control(&h), ["no-transform"]);
        assert_eq!(h.len(), 3);
    }

    #[test]
    fn a_stored_cache_control_is_kept_and_extended() {
        let h = served(&[("cache-control", "max-age=60, private")]);
        assert_eq!(cache_control(&h), ["max-age=60, private, no-transform"]);
    }

    #[test]
    fn a_stored_no_transform_is_not_repeated() {
        for stored in [
            "no-transform",
            "max-age=60, No-Transform",
            " no-transform ,public",
        ] {
            let h = served(&[("cache-control", stored)]);
            assert_eq!(cache_control(&h), [stored], "{stored:?}");
        }
        let h = served(&[("cache-control", "x-no-transform-ish")]);
        assert_eq!(cache_control(&h), ["x-no-transform-ish, no-transform"]);
    }

    #[test]
    fn a_quoted_argument_is_not_a_directive() {
        // RFC 9111 field-name lists: the quoted `no-transform` is a name.
        let stored = r#"private="x-a,no-transform,x-b""#;
        let h = served(&[("cache-control", stored)]);
        assert_eq!(cache_control(&h), [format!("{stored}, no-transform")]);
        let stored = r#"private="a\",no-transform", max-age=5"#;
        let h = served(&[("cache-control", stored)]);
        assert_eq!(cache_control(&h), [format!("{stored}, no-transform")]);
        let stored = r#"no-cache="set-cookie, x", no-transform"#;
        let h = served(&[("cache-control", stored)]);
        assert_eq!(cache_control(&h), [stored]);
    }

    #[test]
    fn an_empty_stored_cache_control_becomes_no_transform() {
        for stored in ["", " ", ","] {
            let h = served(&[("Cache-Control", stored)]);
            assert_eq!(cache_control(&h), ["no-transform"], "{stored:?}");
        }
    }

    #[test]
    fn a_trailing_comma_is_not_doubled() {
        for stored in ["max-age=60, ", "max-age=60, ,", "max-age=60,,"] {
            let h = served(&[("cache-control", stored)]);
            assert_eq!(
                cache_control(&h),
                ["max-age=60, no-transform"],
                "{stored:?}"
            );
        }
    }
}
