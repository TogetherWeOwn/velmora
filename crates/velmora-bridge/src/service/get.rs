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
use crate::metrics::{Fault, GetFailureStage as Stage, GetObservation};
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector, ReadExtent};
use crate::types::{
    BridgeError, Bucket, ByteSpan, ExtentId, ExtentRow, GenerationId, GenerationRow, R2Copies,
    RespBody, Result, S3Request, S3Response, SafetyState, UnixMs, VersionStamp,
};

/// Least time between two `last_read_at` writes for one extent. The
/// eviction order only needs to be this fine.
pub const READ_STAMP_MS: i64 = 3_600_000;
/// A second provider fetch is bounded to one small extent when the first
/// cold read skips promotion based on a creation-only stamp.
const SMALL_EXTENT_BYTES: u64 = 1024 * 1024;
const HIT_FLUSH_MS: i64 = 15 * 60 * 1_000;
// Bound the unflushed traffic when a busy isolate is retired before the
// time gate. Sparse traffic can still lose its last best-effort batch.
const HIT_FLUSH_BYTES: u64 = 1 << 30;

#[derive(Clone, Copy, Default)]
struct HitAccumulator {
    bytes: u64,
    last_flush: Option<UnixMs>,
}

impl HitAccumulator {
    fn record(&mut self, bytes: u64, now: UnixMs) -> Option<u64> {
        self.bytes = self.bytes.saturating_add(bytes);
        let not_due = self
            .last_flush
            .is_some_and(|at| now.0.saturating_sub(at.0) < HIT_FLUSH_MS);
        if self.bytes == 0 || (self.bytes < HIT_FLUSH_BYTES && not_due) {
            return None;
        }
        self.last_flush = Some(now);
        Some(std::mem::take(&mut self.bytes))
    }
}

thread_local! {
    static HOT_HITS: Cell<HitAccumulator> = const { Cell::new(HitAccumulator { bytes: 0, last_flush: None }) };
}

/// With zero bytes, only drains an existing batch that aged out.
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
    if let Some(bytes) = flush {
        let bridge = Rc::clone(bridge);
        // A transport error may have committed. Never retry an add.
        spawner(
            async move {
                let _ = bridge.catalog.hot_counters_add(bytes).await;
            }
            .boxed_local(),
        );
    }
}
/// Extents whose last stamp this isolate remembers.
const STAMP_MEMO: usize = 4096;

thread_local! {
    /// The `last_read_at` this isolate last saw per extent, so that a hot
    /// extent costs one catalogue statement an hour instead of one per
    /// read. The catalogue applies the same gap across isolates.
    static STAMPED: RefCell<HashMap<String, i64>> = RefCell::new(HashMap::new());
}

/// Whether a stamp `at` this isolate remembers is recent enough at `now`
/// to skip the catalogue. The stamp is the catalogue's, written by any
/// invocation or isolate, so it can be a moment ahead of this clock: that
/// is recent, not a reason to stamp again (see [`UnixMs::within`]).
fn stamped_recently(now: UnixMs, at: i64) -> bool {
    now.within(UnixMs(at), READ_STAMP_MS)
}

/// Whether this isolate remembers a recent stamp of `extent`, so a read
/// of it need not stamp it again. Never for a read from a cache copy the
/// catalogue did not count (`copies`): only its stamp counts that copy.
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

/// Records that `extent` served a read, for the eviction order. Best
/// effort: a failed stamp never fails the read. `from_cache`: the bytes
/// came from the cache fill; the same write counts a fill that the
/// catalogue did not know about. `copies`: what the catalogue counted
/// when this read planned; a cache copy it did not count is stamped
/// whatever this isolate remembers, since only the stamp counts it.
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
    // Let a small extent's first read replace the creation seed even
    // within the first hour. A concurrent read's newer stamp still wins.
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
        // Another isolate may have stamped it: remember the stamp the
        // catalogue holds, not the time of this read.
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

/// How long a cold read waits for its fill decision or its read stamp.
/// Neither runs under the fill's own deadline ([`COLD_FILL_MS`]).
const ADMIT_WAIT_MS: u32 = 2_000;

/// `f`'s output, or `None` if it takes over `ms` where there is a timer.
async fn bounded<F: Future>(sleeper: Option<&Sleeper>, ms: u32, f: F) -> Option<F::Output> {
    match sleeper {
        Some(sleep) => match select(core::pin::pin!(f), sleep(ms)).await {
            Either::Left((out, _)) => Some(out),
            Either::Right(_) => None,
        },
        None => Some(f.await),
    }
}

/// The part of one extent a read needs: `len` plaintext bytes from
/// plaintext offset `off` within the extent.
struct Piece {
    extent: ExtentRow,
    /// The R2 copies the catalogue counts. `None`: not known.
    copies: Option<R2Copies>,
    off: u64,
    len: u64,
}

/// Why a piece could not be produced.
enum ReadFail {
    /// Out of byte budget or provider slots, or interrupted: `503 SlowDown`.
    Busy(Stage),
    /// No source holds the extent intact: `503 ServiceUnavailable`.
    Unavailable(Fault),
    /// The GET already spent its cold-path retry or operation allowance.
    ColdBusy(Stage),
    ColdUnavailable(Stage, Fault),
    /// With the port error behind it, when there was one.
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

    /// Marks this failure on `observed`: its stage, and its error if known.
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

    /// The error that ends a body stream already in flight.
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
    // Where the next extent must begin.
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
///
/// The stored metadata is not changed. A stored `Cache-Control` is kept
/// and `no-transform` is appended to it (`max-age=60` is served as
/// `max-age=60, no-transform`), unless it already has the directive; an
/// object without one is served `Cache-Control: no-transform`.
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
                // Trailing commas are dropped rather than doubled.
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

/// Headers that keep an object from acting as a page of the host that
/// serves it: `X-Content-Type-Options: nosniff` (the browser takes the
/// stored type as it is) and `Content-Security-Policy: sandbox` (an
/// object opened as a document runs no script, submits no form and has
/// an origin of its own, so it reads no cookie and no storage of the
/// host's site). An S3 object is data, never a page of the service.
///
/// Media and downloads are not affected: `sandbox` applies to a
/// document, and `Content-Disposition` is left as stored. A stored
/// header of either name (an object stores neither today) is replaced,
/// so an object cannot opt out.
fn sandbox_object(headers: &mut Vec<(String, String)>) {
    const SET: [(&str, &str); 2] = [
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", "sandbox"),
    ];
    headers.retain(|(name, _)| !SET.iter().any(|(set, _)| name.eq_ignore_ascii_case(set)));
    headers.extend(SET.iter().map(|(n, v)| (n.to_string(), v.to_string())));
}

/// The directives of a `Cache-Control` value: split at the commas outside
/// quoted strings (`private="a, b"` is one directive), a backslash escaping
/// the next character inside one.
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

/// What [`read`] does after the catalogue reads of [`plan`].
enum Planned {
    /// The answer is complete: no body, or a fan-out without a probe.
    Done(S3Response),
    /// A fan-out answer of the frozen catalogue, once its pieces pass the
    /// blob probes of [`preflight`].
    Preflight(S3Response, Vec<Piece>),
    /// The answer and the pieces of its body.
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

/// The catalogue part of [`read`]: authentication with the live
/// generation, the response head and, for a body, its extent plan.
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
    // One catalogue statement for the request: who asks, what the key
    // holds now, and the extents of the range the headers name. The
    // range is only a guess there (it is judged below, against the
    // object); extents that do not cover what is served are read again.
    let mut ask = ReadAsk {
        head,
        max_len: bridge.cfg.get_fanout_bytes.unwrap_or(u64::MAX),
        found: None,
    };
    let authed = authenticate_read_observed(bridge, &req, Some(&mut ask), observed).await?;
    let (bucket, key) = authed.object()?;
    observed.mark_stage(Stage::Lookup);
    // The fused lookup answers a read of the current version; a
    // `versionId`, or a miss in a bucket with versioning configured (a
    // delete marker answers it), is looked up on its own.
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
    sandbox_object(&mut headers);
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
    // A body above the fan-out size is not read here: the runtime asks
    // for it in sub-ranges, each from an invocation of its own, all
    // pinned to this generation.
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
            // No uploaded extent can exceed MAX_EXTENT_BYTES_LIMIT. If
            // even the fewest possible rows cannot fit, don't ask for a
            // potentially huge range from the frozen catalogue.
            let least_extents = range.length().div_ceil(MAX_EXTENT_BYTES_LIMIT);
            if !frozen_front_fits(least_extents, fanout.count()) {
                return Err(unavailable());
            }
            // One catalogue lookup for the whole range; no extent data is
            // fetched or decrypted in the parent. Both tiers are read-only.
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

/// Whether `extents`, in order, begin at or before `start` and reach
/// `end`. Whether they tile the range between is judged by [`pieces`].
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

/// The rows of `extents` with their hot-tier counts. The read stamp each
/// came with is remembered: an extent stamped within [`READ_STAMP_MS`]
/// is not stamped by this read, as if this isolate had stamped it, unless
/// the read is from a cache copy the catalogue does not count, which only
/// its stamp counts ([`remembered`]).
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

/// The generation a GET or HEAD reads and the version it shows. With
/// `versionId`: that version, which must be live (a delete marker is
/// `405`, anything else `NoSuchVersion`). Without: the current version,
/// read with the bucket's versioning status in one statement; a key
/// whose newest entry is a delete marker is `NoSuchKey` that says so.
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

// A frozen extent may need a probe of both the cache and the safety copy.
const FROZEN_HEADS_PER_EXTENT: u64 = 2;
// A child can also GET from both tiers, then do so once more if relay
// took back a piece while the client stalled. It makes no cold fills.
const FROZEN_CHILD_CALLS_PER_EXTENT: u64 = FROZEN_HEADS_PER_EXTENT + 2 * 2;

fn frozen_front_fits(extents: u64, children: u64) -> bool {
    extents * FROZEN_HEADS_PER_EXTENT + children + u64::from(MAX_RETRIES) <= FRONT_SUBREQUEST_BUDGET
}

/// Count every piece overlapping each child, splitting at the same chunk
/// boundaries as the fan-out plan. A boundary can cut an extent in two.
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

/// One catalogue query, then validate that its extent rows tile the range.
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
    // The grant was minted for a generation that existed and a range
    // inside it; anything else here is a fault, not a client error.
    // The generation and the extents of the granted range in one
    // catalogue statement.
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
    // A local copy can disappear after the parent's HEAD. Frozen
    // children try both read-only tiers but never try a cold fill.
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
    // A failed head counts as a miss, as before; its error is kept for
    // the request log when the piece is missing from both tiers.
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

/// `500` for a catalogue read of the GET path, marked with its error.
fn lookup_failed(observed: &mut GetObservation, error: &BridgeError) -> S3Response {
    observed.mark_error(Stage::Lookup, error);
    internal()
}

/// Streams plaintext from the validated pieces in order.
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
    // Check all pieces before headers when frozen. For a single piece,
    // its read below already does this without a separate probe.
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
    let mut items = driven(spawner.as_ref(), move |out| {
        download::scoped(
            activity,
            Box::pin(relay(bridge, bucket, todo, out, measure, no_cold_fill)),
        )
    });
    // The first piece is produced before the status line goes out, so an
    // object that cannot be read is an error response, not a cut-off 200.
    let first = match items.next().await {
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

/// One produced piece, or why the body ends here.
type Item = core::result::Result<(Vec<u8>, Charge), ReadFail>;

enum Prepared<'a> {
    Warm((Vec<u8>, Charge)),
    /// Read from Usenet and ready to serve, including after a settled fill.
    Cold((Vec<u8>, Charge)),
    Fill(LocalBoxFuture<'a, Item>),
}

/// Deadline for the catalogue and R2 stages after verified NNTP input.
pub(crate) const COLD_FILL_MS: u32 = 12_000;

/// What a [`Driven`] stream shares with the future that feeds it.
struct Shared<T> {
    /// The one item that was produced and not taken yet.
    slot: RefCell<Option<T>>,
    /// The feeding future, until it returned or its stream was dropped.
    work: RefCell<Option<LocalBoxFuture<'static, ()>>>,
    /// The reader of the stream, waiting for an item of a spawned future.
    reader: RefCell<Option<Waker>>,
    /// The spawned task, waiting for its item to be taken.
    task: RefCell<Option<Waker>>,
    /// The reader asked for an item and found none: it is waiting.
    wanted: Cell<bool>,
    /// The future runs as a task of the host.
    spawned: bool,
}

impl<T> Shared<T> {
    /// Polls the feeding future once, if it is still there.
    fn run(&self, cx: &mut Context<'_>) {
        let mut work = self.work.borrow_mut();
        if let Some(running) = work.as_mut() {
            if running.as_mut().poll(cx).is_ready() {
                *work = None;
            }
        }
    }

    /// Wakes whoever waits in `who`. The waker is taken out first, so it
    /// runs after the borrow ended.
    fn wake(who: &RefCell<Option<Waker>>) {
        let waker = who.borrow_mut().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The hand-over from the future that produces a body to the stream that
/// carries it: one item at a time.
struct Out<T> {
    shared: Rc<Shared<T>>,
}

impl<T> Out<T> {
    /// Hands `item` to the stream and returns once it was taken. The
    /// future is polled again after that: by the stream when it is asked
    /// for the next item, or by its task, which the stream wakes.
    async fn send(&self, item: T) {
        self.shared.wanted.set(false);
        *self.shared.slot.borrow_mut() = Some(item);
        poll_fn(|_| match self.shared.slot.borrow().is_some() {
            true => Poll::Pending,
            false => Poll::Ready(()),
        })
        .await;
    }

    /// As [`Self::send`], but only until `patience` is over: an item
    /// that was not taken by then is taken back and dropped, with all it
    /// holds. `false` = taken back; the caller produces it again when
    /// the reader asks ([`Self::wanted`]).
    async fn send_within(&self, item: T, patience: impl Future<Output = ()>) -> bool {
        let sent = core::pin::pin!(self.send(item));
        let patience = core::pin::pin!(patience);
        if let Either::Left(_) = select(sent, patience).await {
            return true;
        }
        let back = self.shared.slot.borrow_mut().take();
        back.is_none()
    }

    /// Whether the future runs ahead of its reader, as a task of the
    /// host. Otherwise it runs only while the reader asks.
    fn ahead(&self) -> bool {
        self.shared.spawned
    }

    /// Whether the reader is waiting for an item now.
    fn is_wanted(&self) -> bool {
        self.shared.wanted.get()
    }

    /// Returns once the reader is waiting for an item.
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
            // The task may go on to the next item.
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
            // A task that holds an item back until it is asked for
            // learns here that it is.
            if !shared.wanted.replace(true) {
                Shared::<T>::wake(&shared.task);
            }
        }
        Poll::Pending
    }
}

impl<T> Drop for Driven<T> {
    fn drop(&mut self) {
        // Taken out first: what the future holds is dropped after the
        // borrow ended.
        let work = self.shared.work.borrow_mut().take();
        drop(work);
        let item = self.shared.slot.borrow_mut().take();
        drop(item);
        // The task finds its future gone and ends.
        Shared::<T>::wake(&self.shared.task);
    }
}

/// Produces the pieces of one body in order. The connections to Usenet
/// stay open between consecutive cold extents while their permits allow.
/// The producer can fill and read the next extent while the client takes
/// the previous one.
async fn relay<C, B, N, J, K, T>(
    bridge: Rc<Bridge<C, B, N, J, K, T>>,
    bucket: Bucket,
    todo: Vec<Piece>,
    out: Out<(Item, u64)>,
    measure: bool,
    no_cold_fill: bool,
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
    // Whether pieces are produced ahead of the reader: on a host that
    // runs this as a task and has a timer to watch a piece that waits.
    let can_run_ahead = out.ahead() && timer.is_some();
    // After a piece waited too long for the reader, it is produced
    // again when the reader asks, and the body runs ahead again once
    // the reader asks for a piece soon after it took the one before.
    let mut eager = can_run_ahead;
    let mut prefetched: Option<Prefetched<'_>> = None;
    for (at, piece) in todo.iter().enumerate() {
        // A piece taken back after a client stall is still the same read.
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
            // A warm retry of a previously cold piece is still the same miss.
            read_from_usenet |= from_usenet;
            // A fill completed during a stall is still a miss for this body.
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
                    // The reader is waiting on a host that runs this as
                    // a task. On any other host this runs only while
                    // the reader asks, and nobody watches the time
                    // until then: the connections do not stay open.
                    if !out.ahead() {
                        cold.hang_up().await;
                    }
                    let sent = Spent::time(&bridge.clock, &spent.send, out.send(item));
                    sent.await;
                    // A reader that let a piece wait too long gets
                    // pieces ahead again once it asks for the next one
                    // in less than that time. Until then each piece is
                    // made when it is asked for: a slow reader would
                    // otherwise have every extent read twice, once to
                    // be taken back and once to be served.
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

/// Overlaps the fill and readback with preparing the next piece. Return
/// its fill to the relay if there is another fetch to overlap with it.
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
            // While the client is still busy with the previous piece, a
            // prefetched fill is already as far ahead as it may go.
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
                // There is no following fetch to start beside the last
                // fill, so it can run beside the preceding one.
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
                // Finish any read already underway. Cancelling it here
                // makes a resumed or recovered body fetch those bytes again.
                let prepared = if started.get() { ahead.await } else { None };
                (Some(sent), prepared)
            }
            Either::Right((prepared, _)) => (None, prepared),
        }
    };
    let sent = match sent {
        Some(sent) => sent,
        // The fetch finished first. Keep watching its open sessions while
        // the current piece finishes its fill and waits for the client.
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

/// A blob-store read of exactly `span`. Warm reads treat faults as misses.
/// Cold fill readback keeps the fault for the response diagnostics.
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

/// Tells concurrent waiters apart in the poll jitter.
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

/// How far the R2 write of the cold fills of one extent got.
type StoredFill = Rc<Cell<FillWrite>>;

/// Keeps provider connections for the next cold extent. Each piece is
/// read from R2, after a verified fill when both R2 tiers missed.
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
    /// The byte budget, counting what this body holds: its charges are
    /// taken through it.
    room: Rc<ByteBudget>,
    /// Whether a piece of the body was made before: its reader has part
    /// of it already.
    mid: bool,
    // Only customer GET (possibly a granted subrange), never a copy.
    measure: bool,
    /// Frozen fan-out children never refill the cache or stamp reads.
    no_cold_fill: bool,
    /// Every cold read of this body fills the cache, whatever
    /// [`ColdFill`] says: a prewarm leaves the extent there for the read
    /// that follows it.
    fill_always: bool,
    /// How far the fills of this body wrote, by extent. Kept by the fill
    /// as it goes, so a fill that was dropped still tells: a write sent
    /// and never confirmed is never read back.
    writes: Rc<RefCell<HashMap<String, StoredFill>>>,
}

/// How many times a body that has begun waits
/// [`CHARGE_WAIT_MS`](crate::ingress::CHARGE_WAIT_MS) for
/// room before it ends short. Its reader has a part already and gets
/// an error if the rest does not come; a request that has sent nothing
/// waits once and is told to slow down.
const MID_BODY_WAITS: u32 = 3;

/// Milliseconds of one cold body by what it was waiting for, for the log.
/// The clock of a Worker stands still while code runs, so each number is
/// time spent waiting, and what runs beside something is counted twice.
#[derive(Default)]
struct Spent {
    /// Reading from the cache or safety store.
    warm: Cell<i64>,
    /// Reading extents from Usenet.
    read: Cell<i64>,
    /// Waiting for room in the budget.
    wait: Cell<i64>,
    /// Waiting for the reader of the body to take a piece.
    send: Cell<i64>,
    /// Writing extents to the cache.
    put: Cell<i64>,
}

impl Spent {
    /// Runs `f` and adds the time it took to `to`.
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
            no_cold_fill: false,
            fill_always: false,
            writes: Rc::default(),
        }
    }

    /// Ends the connections and frees their slots.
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

    /// A timer for the time the connections may still sit idle
    /// ([`ColdReader::idle_ms`]). `None`: none is open, or the host has
    /// no timer.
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

    /// The piece from the first of `stores` (`true`: the cache, `false`:
    /// the safety copy) that has it intact, stamped as read. Missing,
    /// short and unauthenticated copies are skipped.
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
        let cold = if matches!(self.wrote(extent), FillWrite::Unread(_)) {
            // A fill of this body was confirmed and could not be read
            // back: as on a first failure, it is not fetched or filled
            // again by the same body.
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
        // A copy the catalogue does not count still serves a read the
        // cold path could not.
        if skipped.is_empty() {
            return Err(cold_fail);
        }
        // Nothing more is read from Usenet for this piece: its admission
        // turn and sessions are not held over the R2 read.
        self.hang_up().await;
        match self.warm(bucket, piece, span, &skipped).await {
            Ok(held) => Ok(Prepared::Warm(held)),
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
            .map(|counted| {
                // A fill this body made is there even if the piece is
                // made again (taken back from a stalled reader, or a
                // prefetch that was dropped).
                R2Copies {
                    cache: counted.cache || wrote == FillWrite::Stored(FillStore::Cache),
                    safety: counted.safety || wrote == FillWrite::Stored(FillStore::Safety),
                }
            });
        let (mut first, mut skipped) = stores(extent.safety_state, copies);
        if let FillWrite::Sent(store) | FillWrite::Unread(store) = wrote {
            let unconfirmed = store == FillStore::Cache;
            first.retain(|&cache| cache != unconfirmed);
            skipped.retain(|&cache| cache != unconfirmed);
        }
        (first, skipped)
    }

    /// How far this body's last fill of `extent` wrote.
    fn wrote(&self, extent: &ExtentRow) -> FillWrite {
        self.writes
            .borrow()
            .get(extent.id.as_str())
            .map_or(FillWrite::NotSent, |w| w.get())
    }

    /// Waits for a cold fill of `piece`, with [`Cold::after_fill`] when it
    /// fails.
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

    /// Give an already fetched extent its normal cache fill before
    /// releasing its charge. A stalled body can then resume from R2
    /// without fetching those bytes from Usenet a second time.
    async fn finish_prefetch(&mut self, prefetched: Option<Prefetched<'_>>) {
        if let Some(Prefetched {
            prepared: Ok(Prepared::Fill(fill)),
            ..
        }) = prefetched
        {
            drop(self.wait(fill).await);
        }
    }

    /// After a failed fill: the piece from any store [`Cold::plan`] allows,
    /// so one the fill confirmed before its counts failed as well as the
    /// skipped ones, but never one it may have written unconfirmed. Else
    /// `fail`.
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
            let ghost = bridge.catalog.hot_ghost(&extent.id, bridge.clock.now());
            match bridge.budget.sleeper() {
                Some(sleep) => self
                    .wait(bounded(Some(sleep), COLD_FILL_MS, ghost))
                    .await
                    .and_then(Result::ok),
                None => ghost.now_or_never().and_then(Result::ok),
            }
            .ok_or(ReadFail::ColdUnavailable(
                Stage::Lookup,
                Fault::named("ColdGhostLookup"),
            ))?;
        }
        // Best effort: a stalled stamp never costs the read.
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
                // Keep the admission turn and close the provider sessions
                // while the read waits to retry.
                self.close_reader().await;
                let busy = || ReadFail::ColdBusy(wait_stage);
                let sleep = bridge.budget.sleeper().ok_or_else(busy)?;
                let now = bridge.clock.now();
                let deadline = *retry_deadline.get_or_insert_with(|| now.plus_ms(1_750));
                let seed = (now.0 as u64) ^ waiter.rotate_left(32) ^ u64::from(attempt);
                // Two jittered waits, at most 1.2 s in all.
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
                        // Wait in the normal admission queue before spending any of
                        // the retries for a read that actually reached a provider.
                        self.close_reader().await;
                        let work =
                            Spent::time(&bridge.clock, &self.spent.wait, room.charge_in_turn(need))
                                .await
                                .map_err(|_| ReadFail::ColdBusy(Stage::Budget))?;

                        // Another range can fill this extent while we wait. Reuse
                        // that copy under the charge we already hold, unless
                        // this body sent it a write it never confirmed.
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
                    let measure = self.measure;
                    // One record per extent: a later attempt never forgets
                    // what an earlier one sent or stored.
                    let wrote = Rc::clone(
                        self.writes
                            .borrow_mut()
                            .entry(extent.id.as_str().to_owned())
                            .or_default(),
                    );
                    let fill = async move {
                        if measure {
                            let ghost = bridge.catalog.hot_ghost(&extent.id, bridge.clock.now());
                            match bridge.budget.sleeper() {
                                Some(_) => ghost.await.ok(),
                                None => ghost.now_or_never().and_then(Result::ok),
                            }
                            .ok_or(ReadFail::ColdUnavailable(
                                Stage::Lookup,
                                Fault::named("ColdGhostLookup"),
                            ))?;
                        }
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
                        // Until the read back succeeds, also if the deadline
                        // drops it midway.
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
        assert_eq!(pending.record(1, UnixMs(0)), Some(1));
        assert_eq!(pending.record(GIB - 1, UnixMs(1)), None);
        assert_eq!(pending.record(1, UnixMs(2)), Some(GIB));
        assert_eq!(pending.record(0, UnixMs(HIT_FLUSH_MS + 2)), None);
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

    /// The stamp the catalogue holds may come from a clock a moment
    /// ahead of this one: it is recent, and the read is not stamped
    /// again. One a whole gap ahead is old, so a clock that jumped cannot
    /// keep an extent from being stamped.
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

    /// A stamp this isolate remembers, from its own write or from a
    /// lookup, spares a read its stamp, but not a read from a cache copy
    /// the catalogue does not count: that stamp is what counts the copy.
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

    /// Polls `stream` once for its next item.
    fn pull<S: Stream + Unpin>(stream: &mut S) -> Poll<Option<S::Item>> {
        stream.poll_next_unpin(&mut Context::from_waker(&noop_waker()))
    }

    /// The items come out in the order they were handed over, and the
    /// future that produces them never runs past one that was not taken.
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
        // What the future does after its last item runs with the pull
        // that finds the end.
        assert_eq!(pull(&mut items), Poll::Ready(None));
        assert_eq!(made.get(), 99);
        assert_eq!(pull(&mut items), Poll::Ready(None));
    }

    /// A future that waits is asked again with each pull; one that is
    /// dropped with its stream runs no further.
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

    /// Counts how often it was woken.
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

    /// A host that runs what is spawned on it only when the test says so.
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

        /// Polls every task once; the ones that ended are gone.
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

    /// Polls `stream` once with a waker that counts.
    fn pull_with<S: Stream + Unpin>(stream: &mut S, reader: &Arc<Woken>) -> Poll<Option<S::Item>> {
        stream.poll_next_unpin(&mut Context::from_waker(&waker(Arc::clone(reader))))
    }

    /// An item that is not taken before the patience is over is taken
    /// back and dropped with what it holds, the reader finds nothing,
    /// and the future is woken when the reader asks: it hands the item
    /// over again. An item that was taken in time is not handed over
    /// twice.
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
        // Taken just as the patience ends: not handed over again.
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

    /// A spawned future runs without its reader, one item ahead and no
    /// further, and the items come out in order.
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
        // A pull does not run it either: the reader waits to be woken.
        assert_eq!(pull_with(&mut items, &reader), Poll::Pending);
        assert_eq!(made.get(), 0);
        host.turn();
        assert_eq!(made.get(), 1);
        assert_eq!(reader.times(), 1, "the waiting reader is told");
        // However often the host runs it, it stays at the item not taken.
        host.turn();
        host.turn();
        assert_eq!(made.get(), 1);
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(Some(1)));
        assert_eq!(host.woken.times(), 1, "taking an item wakes the task");
        // The next one is produced while the reader is away.
        host.turn();
        assert_eq!(made.get(), 2);
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(Some(2)));
        assert_eq!(made.get(), 2, "a pull does not run the future");
        host.turn();
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(Some(3)));
        // The end is not there before the future returned.
        assert_eq!(pull_with(&mut items, &reader), Poll::Pending);
        host.turn();
        assert_eq!(made.get(), 99);
        assert_eq!(reader.times(), 2, "the waiting reader is told of the end");
        assert_eq!(host.running(), 0, "the task ends with its future");
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(None));
        assert_eq!(pull_with(&mut items, &reader), Poll::Ready(None));
    }

    /// Dropping the stream drops the spawned future and the item that
    /// waits right then, not when the host next runs the task.
    #[test]
    fn a_spawned_stream_that_is_dropped_takes_its_future_along() {
        /// Says when it was dropped.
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

    /// The same for a stream that is dropped before the host ever ran
    /// its task.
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
    fn an_object_is_served_sandboxed_and_unsniffed() {
        let mut h = vec![
            ("content-type".to_string(), "text/html".to_string()),
            (
                "Content-Security-Policy".to_string(),
                "default-src *".to_string(),
            ),
            ("content-disposition".to_string(), "inline".to_string()),
        ];
        sandbox_object(&mut h);
        fn get(h: &[(String, String)], n: &str) -> Vec<String> {
            h.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.clone())
                .collect()
        }
        assert_eq!(get(&h, "content-security-policy"), ["sandbox"]);
        assert_eq!(get(&h, "x-content-type-options"), ["nosniff"]);
        assert_eq!(get(&h, "content-type"), ["text/html"]);
        assert_eq!(get(&h, "content-disposition"), ["inline"]);
        sandbox_object(&mut h);
        assert_eq!(get(&h, "content-security-policy"), ["sandbox"]);
        assert_eq!(h.len(), 4);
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
        // A directive that only contains the word does not count.
        let h = served(&[("cache-control", "x-no-transform-ish")]);
        assert_eq!(cache_control(&h), ["x-no-transform-ish, no-transform"]);
    }

    #[test]
    fn a_quoted_argument_is_not_a_directive() {
        // RFC 9111 field-name lists: the quoted `no-transform` is a name.
        let stored = r#"private="x-a,no-transform,x-b""#;
        let h = served(&[("cache-control", stored)]);
        assert_eq!(cache_control(&h), [format!("{stored}, no-transform")]);
        // An escaped quote does not end the quoted string.
        let stored = r#"private="a\",no-transform", max-age=5"#;
        let h = served(&[("cache-control", stored)]);
        assert_eq!(cache_control(&h), [format!("{stored}, no-transform")]);
        // A real directive after a quoted argument counts.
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
