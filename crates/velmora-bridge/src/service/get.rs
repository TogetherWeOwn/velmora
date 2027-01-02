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
use super::generation_delete::GENERATION_HEADER;
use crate::articles::{article_spans, articles_for_plain_range};
use crate::config::{ColdFill, Maintenance, COLD_FILL_REREAD_MS, MAX_EXTENT_BYTES_LIMIT};
use crate::crypto::{cipher_span, open_range, unwrap_bdk};
use crate::fanout::{admit, Fanout, Grant, FRONT_SUBREQUEST_BUDGET, MAX_RETRIES, TOKEN_TTL_MS};
use crate::fetch::{
    cold_poll_ms, cold_read_bytes, cold_rebuild_most, cold_step_bytes, ColdFetch, ColdReader,
    FillStore, FillWrite, RangeRead, COLD_WAIT_MS,
};
use crate::hotctl::Counters;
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
/// Waits before each further write of a doubt: 15 s of waiting, plus the
/// writes, inside the 30 s the runtime gives background work.
const DOUBT_RETRY_MS: [u32; 4] = [1_000, 2_000, 4_000, 8_000];
/// The longest one report may hold back the next request's: no report
/// runs longer in a Worker, and a stuck one must not hold them forever.
const DOUBT_REPORT_MS: i64 = 30_000;

/// What this isolate counted and has not sent. It is sent by the next
/// request once due, so an isolate that serves nothing more holds it, and
/// an isolate that is evicted loses it unseen.
#[derive(Clone, Copy, Default)]
struct HitAccumulator {
    counters: Counters,
    last_flush: Option<UnixMs>,
    /// Until when a report of the doubts in `counters` is being written.
    reporting_until: Option<UnixMs>,
    /// How many times something left `counters`: a flush's number.
    sends: u64,
    /// Flushes numbered up to this one had a doubt sent for them.
    doubted_through: u64,
    /// Flushes after `doubted_through` with no answer yet.
    unanswered: u32,
}

impl HitAccumulator {
    fn record(&mut self, bytes: u64, now: UnixMs) -> Option<(Counters, u64)> {
        self.counters.hit = self.counters.hit.saturating_add(bytes);
        let not_due = self
            .last_flush
            .is_some_and(|at| now.0.saturating_sub(at.0) < HIT_FLUSH_MS);
        let reporting = self.reporting_until.is_some_and(|until| now < until);
        let small = self.counters.hit < HIT_FLUSH_BYTES && (self.counters.unsure == 0 || reporting);
        let idle = self.counters == Counters::NONE && self.unanswered == 0;
        if idle || (small && not_due) {
            return None;
        }
        self.last_flush = Some(now);
        self.sends = self.sends.wrapping_add(1);
        let mut counters = std::mem::take(&mut self.counters);
        // A flush still unanswered when the next is due may never answer,
        // even while this isolate serves on: that one carries its doubt.
        if self.unanswered > 0 {
            counters.unsure = counters.unsure.saturating_add(1);
            self.doubted_through = self.sends.wrapping_sub(1);
            self.unanswered = 0;
        }
        self.unanswered = self.unanswered.saturating_add(1);
        Some((counters, self.sends))
    }

    /// Whether a later flush already carried a doubt for this one.
    fn answer(&mut self, flush: u64) -> bool {
        let doubted = flush <= self.doubted_through;
        if !doubted {
            self.unanswered = self.unanswered.saturating_sub(1);
        }
        doubted
    }
}

thread_local! {
    static HOT_HITS: Cell<HitAccumulator> = const { Cell::new(HitAccumulator { counters: Counters::NONE, last_flush: None, reporting_until: None, sends: 0, doubted_through: 0, unanswered: 0 }) };
}

fn pending<R>(change: impl FnOnce(&mut HitAccumulator) -> R) -> Option<R> {
    HOT_HITS
        .try_with(|slot| {
            let mut pending = slot.get();
            let result = change(&mut pending);
            slot.set(pending);
            result
        })
        .ok()
}

fn add_doubt() {
    pending(|p| p.counters.unsure = p.counters.unsure.saturating_add(1));
}

/// Takes what this isolate counted and has not sent, as a flush would.
#[cfg(feature = "testkit")]
pub(crate) fn take_hot_counters() -> Counters {
    HOT_HITS.with(|slot| {
        let mut pending = slot.get();
        pending.sends = pending.sends.wrapping_add(1);
        let counters = std::mem::take(&mut pending.counters);
        slot.set(pending);
        counters
    })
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
    if let Some((counters, flush)) = flush {
        let bridge = Rc::clone(bridge);
        // A transport error may have committed. Never retry an add: count
        // the doubt instead, before anything else can stop this task.
        spawner(
            async move {
                let unanswered = Unanswered(flush);
                let result = bridge.catalog.hot_counters_add(&counters).await;
                std::mem::forget(unanswered);
                let late = pending(|p| p.answer(flush)).unwrap_or(false);
                match result {
                    Ok(()) if !late => return,
                    // Its counts landed in a later sample than they belong to.
                    Ok(()) => crate::trace::alert(|| "hot-counters-late".to_string()),
                    Err(error) => crate::trace::alert(|| format!("hot-counters-unsure {error}")),
                }
                add_doubt();
                report_doubts(&bridge).await;
            }
            .boxed_local(),
        );
    }
}
/// A counts write dropped before its answer may have landed: a doubt,
/// for the next request.
struct Unanswered(u64);

impl Drop for Unanswered {
    fn drop(&mut self) {
        pending(|p| p.answer(self.0));
        add_doubt();
    }
}

/// However a report's task ends, it stops holding back the next request,
/// unless a newer report holds them now.
struct Reporting(UnixMs);

impl Drop for Reporting {
    fn drop(&mut self) {
        pending(|p| {
            if p.reporting_until == Some(self.0) {
                p.reporting_until = None;
            }
        });
    }
}

/// Writes this isolate's doubts at most five times, so they land without
/// waiting for a request. They stay pending until one lands, so a report
/// that is dropped or stalls loses none. A doubt written twice is harmless:
/// the controller only asks whether the count moved.
async fn report_doubts<C, B, N, J, K, T>(bridge: &Bridge<C, B, N, J, K, T>)
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let now = bridge.clock.now();
    let until = now.plus_ms(DOUBT_REPORT_MS);
    let started = pending(|p| match p.reporting_until {
        Some(running) if now < running => false,
        _ => {
            p.reporting_until = Some(until);
            true
        }
    });
    if started != Some(true) {
        return;
    }
    let _reporting = Reporting(until);
    let sleeper = bridge.budget.sleeper();
    let mut waits = DOUBT_RETRY_MS.into_iter();
    for _ in 0..=DOUBT_RETRY_MS.len() {
        let Some((unsure, sends)) = pending(|p| (p.counters.unsure, p.sends)) else {
            return;
        };
        if unsure == 0 {
            return;
        }
        let doubts = Counters {
            unsure,
            ..Counters::NONE
        };
        if bridge.catalog.hot_counters_add(&doubts).await.is_ok() {
            // A flush or report that took them meanwhile sent them too.
            pending(|p| {
                if p.sends == sends {
                    p.counters.unsure = p.counters.unsure.saturating_sub(unsure);
                    p.sends = p.sends.wrapping_add(1);
                }
            });
            continue;
        }
        match (sleeper, waits.next()) {
            (Some(sleep), Some(ms)) => sleep(ms).await,
            _ => break,
        }
    }
    if pending(|p| p.counters.unsure).unwrap_or(0) > 0 {
        crate::trace::alert(|| "hot-counters-doubt-unsent".to_string());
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

pub(super) async fn stamp_read<C, B, N, J, K, T>(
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
    if always_fills(bridge, extent) {
        return true;
    }
    let stamp = bounded(
        bridge.budget.sleeper(),
        ADMIT_WAIT_MS,
        bridge.catalog.last_read_at(&extent.id),
    );
    match stamp.await {
        Some(Ok(at)) => reread(extent, at, bridge.clock.now()),
        Some(Err(_)) | None => true,
    }
}

fn always_fills<C, B, N, J, K, T>(bridge: &Bridge<C, B, N, J, K, T>, extent: &ExtentRow) -> bool
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    bridge.cfg.cold_fill == ColdFill::Always
        || extent.safety_state != SafetyState::Released
        || bridge.unreleasable_now(extent)
}

fn reread(extent: &ExtentRow, at: Option<UnixMs>, now: UnixMs) -> bool {
    at.is_some_and(|at| !small_creation_seed(extent, at) && now.within(at, COLD_FILL_REREAD_MS))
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

/// Counts a cold read for the hot-tier controller by how long ago its
/// extent was read before, as the lookup found it, and sends it with the
/// next hits. The read never waits for it, and its own stamp cannot hide
/// that age.
fn count_miss(now: UnixMs, piece: &Piece) {
    HOT_HITS.with(|slot| {
        let mut pending = slot.get();
        let bytes = piece.extent.cipher_size;
        pending.counters.add_miss(bytes, now, piece.read_at);
        slot.set(pending);
    });
}

pub(super) struct Piece {
    pub(super) extent: ExtentRow,
    copies: Option<R2Copies>,
    /// When the extent was read before this read, as the lookup found it.
    read_at: Option<UnixMs>,
    off: u64,
    len: u64,
    /// No other piece of the range follows.
    last: bool,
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
fn pieces(extents: Vec<ReadExtent>, start: u64, len: u64) -> Option<Vec<Piece>> {
    let end = start.checked_add(len)?;
    let mut out = Vec::new();
    let mut expect = extents
        .first()?
        .row
        .plain_offset
        .filter(|&at| at <= start)?;
    let mut covered = 0u64;
    for ReadExtent {
        row: extent,
        copies,
        last_read_at: read_at,
    } in extents
    {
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
                last: to == end,
                extent,
                copies,
                read_at,
            });
        }
        expect = ext_end;
    }
    (covered == len).then_some(out)
}

impl Piece {
    /// The plaintext bytes of the extent to read.
    pub(super) fn range(&self) -> core::ops::Range<u64> {
        self.off..self.off + self.len
    }
}

/// [`pieces`] of the source of a copy, whose rows come without counts.
pub(super) fn copy_pieces(extents: Vec<ExtentRow>, start: u64, len: u64) -> Option<Vec<Piece>> {
    let uncounted = |row| ReadExtent {
        row,
        copies: None,
        last_read_at: None,
    };
    pieces(extents.into_iter().map(uncounted).collect(), start, len)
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

// https://mimesniff.spec.whatwg.org/#javascript-mime-type
fn javascript_type(value: &str) -> bool {
    let essence = value.split_once(';').map_or(value, |(mime, _)| mime).trim();
    [
        "application/ecmascript",
        "application/javascript",
        "application/x-ecmascript",
        "application/x-javascript",
        "text/ecmascript",
        "text/javascript",
        "text/javascript1.0",
        "text/javascript1.1",
        "text/javascript1.2",
        "text/javascript1.3",
        "text/javascript1.4",
        "text/javascript1.5",
        "text/jscript",
        "text/livescript",
        "text/x-ecmascript",
        "text/x-javascript",
    ]
    .iter()
    .any(|mime| essence.eq_ignore_ascii_case(mime))
}

fn sandbox_object(headers: &mut Vec<(String, String)>, javascript: bool) {
    for (name, value) in [
        ("x-content-type-options", Some("nosniff")),
        (
            "content-security-policy",
            Some("sandbox; default-src 'none'"),
        ),
        (
            "cross-origin-resource-policy",
            javascript.then_some("same-origin"),
        ),
    ] {
        headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
        if let Some(value) = value {
            headers.push((name.to_owned(), value.to_owned()));
        }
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
    // A 304 omits Content-Type but must refresh the same policy as a 200.
    let content_headers = stored_headers(&generation).ok_or_else(internal)?;
    let javascript = content_headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("content-type") && javascript_type(value));
    let metadata = ObjectMetadata::new(
        generation.id.as_str().to_owned(),
        generation.size,
        generation.etag.clone(),
        generation.created_at.secs().0,
        content_headers,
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
    sandbox_object(&mut headers, javascript);
    let mut resp = S3Response {
        status: plan.status,
        headers,
        body: RespBody::Empty,
    };
    super::versioning::with_version(&mut resp, &version);
    if bridge.catalog.generation_deletes_enabled() {
        let id = generation.id.as_str().to_owned();
        resp.headers.push((GENERATION_HEADER.into(), id));
    }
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

fn known(extents: Vec<ReadExtent>, now: UnixMs) -> Vec<ReadExtent> {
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

#[derive(Clone, Copy)]
enum Demand<'a> {
    Direct,
    Reader(&'a Out<(Item, u64)>),
    // The reader can still be asking for the preceding piece.
    Prefetch,
}

impl Demand<'_> {
    fn speculative(self) -> bool {
        match self {
            Self::Direct => false,
            Self::Reader(out) => !out.is_wanted(),
            Self::Prefetch => true,
        }
    }
}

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
    let demand = Demand::Reader(&out);
    let mut prefetched: Option<Prefetched<'_>> = None;
    for (at, piece) in todo.iter().enumerate() {
        let mut first_eligible_at = None;
        let mut read_from_usenet = false;
        loop {
            // A speculative piece can outlive a waiter's slot backoff.
            if prefetched.is_none() && !out.is_wanted() && cold.room.would_delay_waiter(piece.len) {
                eager = false;
            }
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
                cold.prepare(&bucket, piece, first, demand).await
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
                                    (cold.after_fill(&bucket, piece, error, demand).await, true)
                                }
                            }
                        }
                        _ => (cold.settle(&bucket, piece, fill, demand).await, true),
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
            let prepared = cold
                .prepare(bucket, next.piece, first_eligible_at, Demand::Prefetch)
                .await;
            let prepared = match prepared {
                // Do not wait for demand here: the current piece may still
                // need this task to recover from a failed fill.
                Err(ReadFail::Busy(Stage::Budget)) => return None,
                Ok(Prepared::Fill(fill)) if next.last => match cold.wait(fill).await {
                    Ok(held) => Ok(Prepared::Cold(held)),
                    // Recover on the relay, where demand is for this piece.
                    Err(fail) => {
                        cold.hang_up().await;
                        Ok(Prepared::Fill(
                            futures_util::future::ready(Err(fail)).boxed_local(),
                        ))
                    }
                },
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
    let todo = copy_pieces(extents, start, len).ok_or_else(internal)?;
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
    let item = match cold
        .prepare(bucket, piece, first_eligible_at, Demand::Direct)
        .await
    {
        Ok(Prepared::Warm(held) | Prepared::Cold(held)) => Ok(held),
        Ok(Prepared::Fill(fill)) => cold.settle(bucket, piece, fill, Demand::Direct).await,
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
pub(super) fn stores(state: SafetyState, copies: Option<R2Copies>) -> (Vec<bool>, Vec<bool>) {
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
        demand: Demand<'_>,
    ) -> Item {
        if stores.is_empty() {
            return Err(ReadFail::Unavailable(Fault::named("ExtentMissing")));
        }
        let bridge = self.bridge;
        let spent = Rc::clone(&self.spent);
        let all = span.len + piece.len;
        let room = Rc::clone(&self.room);
        let mut work = match room.try_charge_in_turn(all) {
            Some(work) => work,
            None if matches!(demand, Demand::Prefetch) => {
                return Err(ReadFail::Busy(Stage::Budget))
            }
            None => self.charge(all).await?,
        };
        // Check at admission, including after a queue wait. The request
        // already holds the whole working buffer, and even a temporary
        // charge can outlast the cold retry if storage is slow.
        if room.would_delay_waiter(0) {
            match demand {
                Demand::Prefetch => return Err(ReadFail::Busy(Stage::Budget)),
                Demand::Reader(out) if !out.is_wanted() => {
                    drop(work);
                    self.hang_up().await;
                    out.wanted().await;
                    work = self.charge(all).await?;
                }
                _ => {}
            }
        }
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
        !self.room.would_delay_waiter(needed) && self.room.try_charge(needed).is_some()
    }

    async fn prepare<'p>(
        &mut self,
        bucket: &'p Bucket,
        piece: &'p Piece,
        first_eligible_at: UnixMs,
        demand: Demand<'_>,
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
        let warm_failure = match self.warm(bucket, piece, span, &first, demand).await {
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
            let result = self
                .prepare_cold(bucket, piece, span, first_eligible_at, demand)
                .await;
            if matches!(result, Err(ReadFail::Busy(Stage::Budget))) {
                // A speculative cold charge yielded before any provider attempt.
                // A cache fill during the wait might fit with just the warm buffer.
                if self.can_recheck_cache(extent) {
                    match self.warm(bucket, piece, span, &[true], demand).await {
                        Err(ReadFail::Unavailable(_)) => {}
                        hit => {
                            self.tier = Some(ServeTier::Cold);
                            return hit.map(Prepared::Warm);
                        }
                    }
                }
                let Demand::Reader(out) = demand else {
                    return result;
                };
                out.wanted().await;
                self.prepare_cold(bucket, piece, span, first_eligible_at, Demand::Direct)
                    .await
            } else {
                result
            }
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
        match self.warm(bucket, piece, span, &skipped, demand).await {
            Ok(held) => {
                self.tier = Some(ServeTier::Cold);
                Ok(Prepared::Warm(held))
            }
            Err(busy @ ReadFail::Busy(Stage::Budget)) if matches!(demand, Demand::Prefetch) => {
                Err(busy)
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

    fn can_recheck_cache(&self, extent: &ExtentRow) -> bool {
        !matches!(
            self.wrote(extent),
            FillWrite::Sent(FillStore::Cache) | FillWrite::Unread(FillStore::Cache)
        )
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
        demand: Demand<'_>,
    ) -> Item {
        match self.wait(fill).await {
            Err(fail) => self.after_fill(bucket, piece, fail, demand).await,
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

    async fn after_fill(
        &mut self,
        bucket: &Bucket,
        piece: &Piece,
        fail: ReadFail,
        demand: Demand<'_>,
    ) -> Item {
        let Some(span) = cipher_span(piece.extent.plain_size, piece.off, piece.len) else {
            return Err(fail);
        };
        let (first, skipped) = self.plan(piece);
        let stores: Vec<bool> = first.into_iter().chain(skipped).collect();
        if stores.is_empty() {
            return Err(fail);
        }
        self.hang_up().await;
        match self.warm(bucket, piece, span, &stores, demand).await {
            Ok(held) => Ok(held),
            Err(_) => Err(fail),
        }
    }

    /// The articles to read first for `piece`: those that hold it, when they
    /// are not all of the extent's and no known read makes this one fill the
    /// cache. Only for the last piece: a next one would else be read sooner,
    /// maybe before a fresh article of it can be seen.
    fn articles_first(&self, piece: &Piece) -> Option<core::ops::Range<usize>> {
        let (bridge, extent) = (self.bridge, &piece.extent);
        if self.fill_always
            || !piece.last
            || piece.copies.is_none()
            || always_fills(bridge, extent)
            || reread(extent, piece.read_at, bridge.clock.now())
        {
            return None;
        }
        let holding = articles_for_plain_range(extent.plain_size, piece.off, piece.len);
        let holding = holding.start as usize..holding.end as usize;
        (!holding.is_empty() && holding.len() < article_spans(extent.cipher_size).len())
            .then_some(holding)
    }

    /// Serves `piece` from a verified cold read without writing it to R2:
    /// the reader checked the extent's SHA-256, or in a partial read only
    /// that of each article holding `piece`. Either way,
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
            count_miss(bridge.clock.now(), piece);
        }
        let stamp = bounded(
            bridge.budget.sleeper(),
            ADMIT_WAIT_MS,
            stamp_read(bridge, extent, false, piece.copies),
        );
        self.wait(stamp).await;
        Ok(Prepared::Cold(held))
    }

    // Construct and box the large provider future here. Otherwise the
    // unoptimized prepare frame needs space for it at both call sites,
    // including the retry after yielding to a slot waiter.
    fn prepare_cold<'s, 'p>(
        &'s mut self,
        bucket: &'p Bucket,
        piece: &'p Piece,
        span: ByteSpan,
        first_eligible_at: UnixMs,
        demand: Demand<'s>,
    ) -> LocalBoxFuture<'s, core::result::Result<Prepared<'p>, ReadFail>>
    where
        'b: 'p,
        'p: 's,
    {
        Box::pin(self.prepare_cold_inner(bucket, piece, span, first_eligible_at, demand))
    }

    async fn prepare_cold_inner<'p>(
        &mut self,
        bucket: &'p Bucket,
        piece: &'p Piece,
        span: ByteSpan,
        first_eligible_at: UnixMs,
        demand: Demand<'_>,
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
                let delay = cold_poll_ms((now.0.cast_unsigned()) ^ waiter ^ u64::from(left))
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
        let mut first = self.articles_first(piece);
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
                let seed = (now.0.cast_unsigned()) ^ waiter.rotate_left(32) ^ u64::from(attempt);
                let delay = cold_poll_ms(seed) * if attempt == 1 { 4 } else { 12 };
                let Ok(remaining @ 1..) = u32::try_from(deadline.0 - now.0) else {
                    return Err(busy());
                };
                if delay > remaining {
                    return Err(busy());
                }
                let pause = sleep(delay);
                let all = need.saturating_add(rebuild);
                if wait_stage == Stage::Budget {
                    reserved = room.charge_in_turn_until(all, pause).await.ok();
                } else {
                    let _waiting = (wait_stage == Stage::SlotWait).then(|| room.slot_backoff(all));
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

                        if demand.speculative() && room.would_delay_waiter(0) {
                            // Return both the working charge and the local turn
                            // before checking the cache or waiting for demand.
                            self.read_turn = None;
                            return Err(ReadFail::Busy(Stage::Budget));
                        }
                        let cached = if !self.can_recheck_cache(extent) {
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
                    // The retry deadline bounds provider backoff. Before
                    // sending headers, reclaim memory on the normal budget
                    // timer even if this is the last provider attempt.
                    None if !self.mid && wait_stage == Stage::SlotWait => Spent::time(
                        &bridge.clock,
                        &self.spent.wait,
                        room.charge_in_turn(need.saturating_add(rebuild)),
                    )
                    .await
                    .map_err(|_| ReadFail::ColdBusy(Stage::Budget))?,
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
            // The answer of this try only: one that failed may not hold later.
            let admitted = Cell::new(None);
            // Only until something was asked for: a later try would spend
            // more of the time all tries share.
            let articles = first.take();
            let fetch = async {
                let Some(articles) = articles.clone() else {
                    let read = reader.fetch_at(extent, first_eligible_at).await?;
                    return Ok(RangeRead::Whole(read));
                };
                let fills = async {
                    let fills = admit_fill(bridge, extent).await;
                    admitted.set(Some(fills));
                    fills
                };
                reader
                    .fetch_range(extent, articles, first_eligible_at, fills.boxed_local())
                    .await
            };
            let fetching = Spent::time(&bridge.clock, &self.spent.read, fetch);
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
            let read = match read {
                Ok(RangeRead::Part(cipher)) => {
                    return self.serve_unfilled(bucket, piece, span, cipher, work).await;
                }
                Ok(RangeRead::Unasked) => {
                    first = articles;
                    Ok(ColdFetch::Busy)
                }
                Ok(RangeRead::Whole(read)) => Ok(read),
                Err(error) => Err(error),
            };
            wait_stage = match read {
                Ok(ColdFetch::Filled(cipher)) => {
                    // Decided while the working charge still covers the
                    // ciphertext, and outside the fill's deadline.
                    // Through `wait`: the open connections never outlive
                    // their permits while the catalogue answers.
                    let fills = match admitted.get() {
                        Some(fills) => fills,
                        None => self.fill_always || self.wait(admit_fill(bridge, extent)).await,
                    };
                    if !fills {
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
                        if measure {
                            count_miss(bridge.clock.now(), piece);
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
        let flush = |pending: &mut HitAccumulator, bytes, at| {
            let (counters, flush) = pending.record(bytes, UnixMs(at))?;
            assert!(!pending.answer(flush));
            Some(counters)
        };
        let hits = |hit| {
            Some(Counters {
                hit,
                ..Counters::NONE
            })
        };
        assert_eq!(flush(&mut pending, 1, 0), hits(1));
        assert_eq!(flush(&mut pending, GIB - 1, 1), None);
        assert_eq!(flush(&mut pending, 1, 2), hits(GIB));
        assert_eq!(flush(&mut pending, 0, HIT_FLUSH_MS + 2), None);
        pending.counters.add_miss(7, UnixMs(0), None);
        assert_eq!(flush(&mut pending, 0, HIT_FLUSH_MS + 1), None);
        let mut misses = Counters::NONE;
        misses.add_miss(7, UnixMs(0), None);
        assert_eq!(
            flush(&mut pending, 0, HIT_FLUSH_MS + 2),
            Some(misses),
            "misses go out without a hit"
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
    fn an_object_is_served_sandboxed_and_unsniffed() {
        let mut h = vec![
            ("content-type".to_string(), "text/html".to_string()),
            (
                "Content-Security-Policy".to_string(),
                "default-src *".to_string(),
            ),
            ("content-disposition".to_string(), "inline".to_string()),
        ];
        sandbox_object(&mut h, false);
        fn get(h: &[(String, String)], n: &str) -> Vec<String> {
            h.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(n))
                .map(|(_, v)| v.clone())
                .collect()
        }
        assert_eq!(
            get(&h, "content-security-policy"),
            ["sandbox; default-src 'none'"]
        );
        assert_eq!(get(&h, "x-content-type-options"), ["nosniff"]);
        assert_eq!(get(&h, "content-type"), ["text/html"]);
        assert_eq!(get(&h, "content-disposition"), ["inline"]);
        sandbox_object(&mut h, false);
        assert_eq!(
            get(&h, "content-security-policy"),
            ["sandbox; default-src 'none'"]
        );
        assert_eq!(h.len(), 4);
        h.push(("Cross-Origin-Resource-Policy".into(), "cross-origin".into()));
        sandbox_object(&mut h, true);
        sandbox_object(&mut h, true);
        assert_eq!(get(&h, "cross-origin-resource-policy"), ["same-origin"]);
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
