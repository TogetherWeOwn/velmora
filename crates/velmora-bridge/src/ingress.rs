//! [`origin_form`] takes the target from the runtime's own URL string,
//! byte for byte (no URL parser: it would resolve `..` and rewrite `\`).
//!
//! For an `aws-chunked` upload the declared length is the **decoded** one,
//! `x-amz-decoded-content-length`: the cap, the charge and the buffer are
//! sized by it. `Content-Length`, when present, is the encoded length and
//! is only checked against the bytes received (clients that stream with
//! HTTP `Transfer-Encoding: chunked` send none).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::rc::Rc;

use futures_util::future::{select, Either, LocalBoxFuture};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use velmora::media::{CIPHER_CHUNK_SIZE, HEADER_SIZE, PLAIN_CHUNK_SIZE};
use velmora_s3_proto::{is_aws_chunked, DecodedUpload, ErrorCode, UploadValidator};

use crate::config::BridgeConfig;
use crate::crypto::{ExtentSealer, SealedStream};
use crate::ports::{
    BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector, READ_PERMIT_SECS,
};
use crate::service::{classify, preflight_bucket, ActualRequest, Route};
use crate::types::{Body, BridgeError, ByteStream, Method, S3Request, S3Response, UnixMs};

pub const CHARGE_WAIT_MS: u32 = 20_000;

pub const CHARGE_POLL_MS: u32 = 100;

pub const TURN_WAIT_MS: u32 = 5_000;

pub const STREAM_CHARGE_BYTES: u64 = 8 * CIPHER_CHUNK_SIZE;

pub const STREAM_ITEM_ALLOWANCE: u64 = 2 * PLAIN_CHUNK_SIZE;
const _: () =
    assert!(6 * CIPHER_CHUNK_SIZE + 2 * STREAM_ITEM_ALLOWANCE <= STREAM_CHARGE_BYTES / 2 * 3);

pub const PART_STREAM_CHARGE_BYTES: u64 = 2 * STREAM_CHARGE_BYTES;
pub(crate) const PART_R2_STREAM_CHUNKS: u64 = 4;
const _: () = assert!(
    4 * (PART_R2_STREAM_CHUNKS * CIPHER_CHUNK_SIZE + HEADER_SIZE)
        + 2 * STREAM_ITEM_ALLOWANCE
        + 2 * CIPHER_CHUNK_SIZE
        <= PART_STREAM_CHARGE_BYTES / 2 * 3
);

pub fn part_stream_charge(declared_len: u64) -> u64 {
    declared_len.saturating_mul(2).min(PART_STREAM_CHARGE_BYTES)
}

const MAX_LENGTH_DIGITS: usize = 20;
pub const MAX_DELETE_BODY_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressError {
    InvalidTarget,
    EntryRefused,
    InsecureTransport,
    AccessDenied,
    AdminUnauthenticated,
    AdminForbidden,
    AdminHidden,
    InvalidContentLength,
    MissingContentLength,
    EntityTooLarge,
    UploadPartTooLarge(u64),
    IncompleteBody,
    SlowDown,
    Internal,
}

impl IngressError {
    pub fn status(self) -> u16 {
        match self {
            IngressError::InsecureTransport
            | IngressError::AccessDenied
            | IngressError::AdminForbidden => 403,
            IngressError::AdminUnauthenticated => 401,
            IngressError::AdminHidden => 404,
            IngressError::MissingContentLength => 411,
            IngressError::SlowDown => 503,
            IngressError::Internal => 500,
            IngressError::InvalidTarget
            | IngressError::EntryRefused
            | IngressError::InvalidContentLength
            | IngressError::EntityTooLarge
            | IngressError::UploadPartTooLarge(_)
            | IngressError::IncompleteBody => 400,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            IngressError::InvalidTarget
            | IngressError::EntryRefused
            | IngressError::InvalidContentLength => "InvalidRequest",
            IngressError::InsecureTransport
            | IngressError::AccessDenied
            | IngressError::AdminForbidden => "AccessDenied",
            IngressError::AdminUnauthenticated => "Unauthorized",
            IngressError::AdminHidden => "NotFound",
            IngressError::MissingContentLength => "MissingContentLength",
            IngressError::EntityTooLarge | IngressError::UploadPartTooLarge(_) => "EntityTooLarge",
            IngressError::IncompleteBody => "IncompleteBody",
            IngressError::SlowDown => "SlowDown",
            IngressError::Internal => "InternalError",
        }
    }

    fn message(self) -> Cow<'static, str> {
        let message = match self {
            IngressError::InvalidTarget => "The request target is not valid.",
            IngressError::EntryRefused => "The request is not valid.",
            IngressError::InsecureTransport => "Requests must use HTTPS.",
            IngressError::AccessDenied => "Access Denied",
            IngressError::AdminUnauthenticated => "A bearer token is required.",
            IngressError::AdminForbidden => "Access Denied",
            IngressError::AdminHidden => "Not found.",
            IngressError::InvalidContentLength => "The Content-Length header is not valid.",
            IngressError::MissingContentLength => "You must provide the Content-Length HTTP header.",
            IngressError::EntityTooLarge => {
                "Your proposed upload exceeds the maximum allowed size."
            }
            IngressError::UploadPartTooLarge(max) => {
                return format!(
                    "UploadPart accepts up to {max} decoded bytes per part. Use smaller parts."
                )
                .into();
            }
            IngressError::IncompleteBody => {
                "You did not provide the number of bytes specified by the Content-Length HTTP header."
            }
            IngressError::SlowDown => "Please reduce your request rate.",
            IngressError::Internal => "We encountered an internal error. Please try again.",
        };
        message.into()
    }

    pub fn response(self) -> S3Response {
        let mut resp = S3Response::error(self.status(), self.code(), &self.message());
        match self {
            IngressError::AdminUnauthenticated => resp
                .headers
                .push(("www-authenticate".into(), "Bearer".into())),
            IngressError::SlowDown => resp.headers.push(("retry-after".into(), "1".into())),
            _ => {}
        }
        resp
    }
}

impl fmt::Display for IngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for IngressError {}

pub fn origin_form(url: &str) -> Result<&str, IngressError> {
    if !url.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        return Err(IngressError::InvalidTarget);
    }
    let scheme_end = url.find("://").ok_or(IngressError::InvalidTarget)?;
    let scheme = &url[..scheme_end];
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return Err(IngressError::InvalidTarget);
    }
    let rest = &url[scheme_end + 3..];
    let target_start = rest.find(['/', '?']).ok_or(IngressError::InvalidTarget)?;
    if target_start == 0 {
        return Err(IngressError::InvalidTarget);
    }
    let target = &rest[target_start..];
    if !target.starts_with('/') {
        return Err(IngressError::InvalidTarget);
    }
    Ok(target)
}

/// Puts back the `Accept-Encoding` value the client sent, so a client that
/// signed it (rclone does by default) verifies.
///
/// Cloudflare's edge overwrites an incoming `Accept-Encoding` with its own
/// value (`gzip, br` in production, `br, gzip` under `wrangler dev`) before
/// the Worker runs. It reports the client's value, lightly normalised
/// (lowercased, codings it knows reordered, a repeated field cut to the first),
/// as `request.cf.clientAcceptEncoding`. That value is runtime metadata: a
/// client cannot set it except through its own `Accept-Encoding` header.
///
/// Rules for anyone touching this later:
/// - The restored value is an authentication input only. It must never drive
///   response compression, caching, a cache key or `Vary`: it is the client's
///   claim, and the edge negotiates the response encoding itself.
/// - The signature binds the edge-normalised value, not the client's raw
///   bytes. A client that signed a value the edge reports differently fails
///   closed: `GZIP` reported as `gzip`, or a repeated field cut to the first,
///   is `SignatureDoesNotMatch`; a multi-coding value such as `br, gzip`
///   (reported as `gzip, br`) is already refused by the comma guard with
///   `InvalidRequest` before the signature is checked.
pub fn restore_accept_encoding(headers: &mut Vec<(String, String)>, client: Option<&str>) {
    let Some(client) = client.filter(|v| !v.is_empty()) else {
        return;
    };
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case("accept-encoding"));
    headers.push(("accept-encoding".to_owned(), client.to_owned()));
}

pub fn is_https(url: &str) -> bool {
    url.as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
}

pub fn declared_length(headers: &[(String, String)]) -> Result<Option<u64>, IngressError> {
    strict_length(headers, "content-length")
}

fn strict_length(headers: &[(String, String)], name: &str) -> Result<Option<u64>, IngressError> {
    let mut values = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim());
    let Some(v) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some()
        || v.is_empty()
        || v.len() > MAX_LENGTH_DIGITS
        || !v.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(IngressError::InvalidContentLength);
    }
    v.parse::<u64>()
        .map(Some)
        .map_err(|_| IngressError::InvalidContentLength)
}

pub fn require_length(declared: Option<u64>, max: u64) -> Result<u64, IngressError> {
    let len = declared.ok_or(IngressError::MissingContentLength)?;
    if len > max {
        return Err(IngressError::EntityTooLarge);
    }
    Ok(len)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadLengths {
    pub encoded: Option<u64>,
    pub decoded: u64,
}

pub fn upload_lengths(
    headers: &[(String, String)],
    max: u64,
) -> Result<UploadLengths, IngressError> {
    let encoded = declared_length(headers)?;
    let chunked = headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("content-encoding") && is_aws_chunked(v));
    if !chunked {
        let decoded = require_length(encoded, max)?;
        return Ok(UploadLengths { encoded, decoded });
    }
    let decoded = require_length(strict_length(headers, "x-amz-decoded-content-length")?, max)?;
    if encoded.is_some_and(|n| n < decoded) {
        return Err(IngressError::InvalidContentLength);
    }
    Ok(UploadLengths { encoded, decoded })
}

pub(crate) fn upload_part_lengths(
    headers: &[(String, String)],
    max: u64,
) -> Result<UploadLengths, IngressError> {
    upload_lengths(headers, max).map_err(|error| match error {
        IngressError::EntityTooLarge => IngressError::UploadPartTooLarge(max),
        error => error,
    })
}

fn header<'a>(req: &'a S3Request, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn host_name(host: &str) -> Option<String> {
    let name = match host.rsplit_once(':') {
        None => host,
        Some((name, port)) => {
            let numeric = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
            if !numeric || port.parse::<u16>().map_or(true, |p| p == 0) {
                return None;
            }
            name
        }
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let fits = (1..=253).contains(&name.len())
        && name.split('.').all(|label| !label.is_empty())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    fits.then(|| name.to_ascii_lowercase())
}

pub fn on_customer_host(req: &S3Request, cfg: &BridgeConfig) -> bool {
    let mut customers = cfg
        .s3_hosts
        .iter()
        .filter(|h| h.class == crate::config::HostClass::Customer)
        .peekable();
    if customers.peek().is_none() {
        return false;
    }
    let Some(name) = header(req, "host").and_then(host_name) else {
        return true;
    };
    customers.any(|h| {
        let configured = h.name.split(':').next().unwrap_or(&h.name);
        configured.eq_ignore_ascii_case(&name)
    })
}

pub fn check_admin_bearer(req: &S3Request, token: &str) -> Result<(), IngressError> {
    let presented = header(req, "authorization").and_then(|v| {
        let (scheme, rest) = v.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
    });
    let Some(presented) = presented.filter(|p| !p.is_empty()) else {
        return Err(IngressError::AdminUnauthenticated);
    };
    if token.is_empty() || !bool::from(presented.as_bytes().ct_eq(token.as_bytes())) {
        return Err(IngressError::AdminForbidden);
    }
    Ok(())
}

/// The admin routes a read-only token may `GET`, without the query.
/// None of them changes anything or returns a secret.
pub const ADMIN_READ_ROUTES: [&str; 4] = [
    "/_admin/status",
    "/_admin/ops-snapshot",
    "/_admin/usage/buckets",
    "/_admin/cost",
];

pub fn check_admin(req: &S3Request, cfg: &BridgeConfig) -> Result<(), IngressError> {
    if on_customer_host(req, cfg) {
        return Err(IngressError::AdminHidden);
    }
    if let Some(only) = &cfg.admin_host {
        let named = header(req, "host")
            .and_then(host_name)
            .is_some_and(|name| name.eq_ignore_ascii_case(only));
        if !named {
            return Err(IngressError::AdminHidden);
        }
    }
    let presented = header(req, "authorization").and_then(|v| {
        let (scheme, rest) = v.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
    });
    let Some(presented) = presented.filter(|p| !p.is_empty()) else {
        return Err(IngressError::AdminUnauthenticated);
    };
    let matches =
        |token: &str| !token.is_empty() && bool::from(presented.as_bytes().ct_eq(token.as_bytes()));
    let write = matches(cfg.admin_token.expose());
    let read = cfg
        .admin_read_token
        .as_ref()
        .is_some_and(|t| matches(t.expose()));
    if write {
        return Ok(());
    }
    let path = req
        .raw_target
        .split_once('?')
        .map_or(req.raw_target.as_str(), |(p, _)| p);
    if read && req.method == crate::types::Method::Get && ADMIN_READ_ROUTES.contains(&path) {
        return Ok(());
    }
    Err(IngressError::AdminForbidden)
}

pub fn has_s3_credential(req: &S3Request) -> bool {
    if header(req, "authorization").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    let query = req.raw_target.split_once('?').map_or("", |(_, q)| q);
    crate::service::query_names(query).is_some_and(|names| {
        names
            .iter()
            .any(|n| n.as_slice() == b"X-Amz-Signature" || n.as_slice() == b"X-Amz-Credential")
    })
}

pub fn is_admin_target(raw_target: &str) -> bool {
    matches!(
        classify(&crate::types::Method::Get, raw_target),
        Route::Admin { .. }
    )
}

/// The host and port of a full request URL, as a `Host` header has
/// them. A request that came through a service binding may carry no
/// `Host` header; its URL names the host it was sent to.
pub fn url_authority(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    (!authority.is_empty()).then_some(authority)
}

pub fn is_admin_url(url: &str) -> bool {
    origin_form(url).map_or(true, is_admin_target)
}

pub fn no_store(resp: &mut S3Response) {
    if !resp
        .headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("cache-control"))
    {
        resp.headers
            .push(("cache-control".to_string(), "no-store".to_string()));
    }
}

pub async fn front<F, Fut>(req: S3Request, cfg: &BridgeConfig, https: bool, handle: F) -> S3Response
where
    F: FnOnce(S3Request) -> Fut,
    Fut: core::future::Future<Output = S3Response>,
{
    front_inner(req, cfg, https, false, handle, |_, error| async move {
        error.response()
    })
    .await
}

pub async fn front_with_bucket_cors<C, B, N, J, K, T, F, Fut>(
    req: S3Request,
    bridge: &Bridge<C, B, N, J, K, T>,
    https: bool,
    handle: F,
) -> S3Response
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
    F: FnOnce(S3Request) -> Fut,
    Fut: core::future::Future<Output = S3Response>,
{
    let enabled = bridge.catalog.bucket_cors_enabled();
    let vary_read = enabled && matches!(req.method, Method::Get | Method::Head);
    let mut response = front_inner(
        req,
        &bridge.cfg,
        https,
        enabled,
        handle,
        |req, error| async move {
            let mut response = error.response();
            let actual = if enabled && error != IngressError::InsecureTransport {
                ActualRequest::from_request(&bridge.cfg, &req)
            } else {
                None
            };
            drop(req);
            if let Some(actual) = actual {
                actual.apply(bridge, &mut response).await;
            }
            response
        },
    )
    .await;
    if vary_read {
        response.vary_on_origin();
    }
    response
}

async fn front_inner<F, Fut, R, Refused>(
    req: S3Request,
    cfg: &BridgeConfig,
    https: bool,
    bucket_cors: bool,
    handle: F,
    refuse: R,
) -> S3Response
where
    F: FnOnce(S3Request) -> Fut,
    Fut: core::future::Future<Output = S3Response>,
    R: FnOnce(S3Request, IngressError) -> Refused,
    Refused: core::future::Future<Output = S3Response>,
{
    if crate::fanout::is_internal_target(&req.raw_target) {
        return handle(req).await;
    }
    let admin = is_admin_target(&req.raw_target);
    let checked = {
        let route = classify(&req.method, &req.raw_target);
        precheck_inner(&route, &req, cfg, https, bucket_cors)
    };
    let mut resp = match checked {
        Err(e) => refuse(req, e).await,
        Ok(()) => handle(req).await,
    };
    if admin {
        no_store(&mut resp);
    }
    resp
}

pub fn precheck(
    route: &Route<'_>,
    req: &S3Request,
    cfg: &BridgeConfig,
    https: bool,
) -> Result<(), IngressError> {
    precheck_inner(route, req, cfg, https, false)
}

fn precheck_inner(
    route: &Route<'_>,
    req: &S3Request,
    cfg: &BridgeConfig,
    https: bool,
    bucket_cors: bool,
) -> Result<(), IngressError> {
    if !https && !cfg.dev_trust_http {
        return Err(IngressError::InsecureTransport);
    }
    match route {
        Route::Admin { .. } => check_admin(req, cfg)?,
        _ if has_s3_credential(req) => {}
        _ if bucket_cors && preflight_bucket(cfg, req).is_some() => {}
        _ => return Err(IngressError::AccessDenied),
    }
    let copy = header(req, "x-amz-copy-source").is_some();
    match route {
        Route::PutObject { .. } if !copy => {
            upload_lengths(&req.headers, cfg.max_put_bytes)?;
        }
        Route::UploadPart { .. } if !copy => {
            upload_part_lengths(&req.headers, cfg.max_put_bytes)?;
        }
        Route::DeleteObjects { .. } => {
            upload_lengths(&req.headers, MAX_DELETE_BODY_BYTES)?;
        }
        _ => {
            let declared = declared_length(&req.headers)?;
            if declared.is_some_and(|n| n > cfg.max_extent_bytes) {
                return Err(IngressError::EntityTooLarge);
            }
        }
    }
    Ok(())
}

pub type Sleeper = Rc<dyn Fn(u32) -> LocalBoxFuture<'static, ()>>;

pub type Spawner = Rc<dyn Fn(LocalBoxFuture<'static, ()>)>;

#[derive(Debug)]
struct BudgetState {
    capacity: u64,
    job_capacity: u64,
    requests: Cell<u64>,
    jobs: Cell<u64>,
    peak: Cell<u64>,
    refused: Cell<u64>,
    pressure: Cell<Pressure>,
    next_wait: Cell<u64>,
    waiting: RefCell<Vec<Listed>>,
    cold_reader: RefCell<ColdReadAdmission>,
}

const COLD_TURN_MS: i64 = READ_PERMIT_SECS as i64 * 1000;
const COLD_WAITER_IDLE_MS: i64 = 1_000;
const COLD_TURN_RENEW_MS: u32 = READ_PERMIT_SECS * 1000 / 3;

#[derive(Debug, Default)]
struct ColdReadAdmission {
    holder: Option<(u64, UnixMs)>,
    waiting: VecDeque<(u64, UnixMs)>,
}

impl ColdReadAdmission {
    fn expire(&mut self, now: UnixMs) {
        // A terminated Worker request may never run Drop.
        self.waiting.retain(|&(_, deadline)| now < deadline);
        if self.holder.is_some_and(|(_, expires)| now >= expires) {
            self.holder = None;
        }
    }

    fn renew(&mut self, id: u64, now: UnixMs) -> bool {
        if self
            .holder
            .is_some_and(|(holder, expires)| holder == id && now < expires)
        {
            self.holder = Some((id, now.plus_ms(COLD_TURN_MS)));
            return true;
        }
        false
    }
}

pub(crate) struct ColdReadWait<'a> {
    admission: &'a RefCell<ColdReadAdmission>,
    id: u64,
    deadline: UnixMs,
}

impl<'a> ColdReadWait<'a> {
    pub(crate) fn try_enter(&self, now: UnixMs) -> Option<ColdReadTurn<'a>> {
        let mut state = self.admission.borrow_mut();
        state.expire(now);
        if now >= self.deadline {
            return None;
        }
        let expires = self.deadline.min(now.plus_ms(COLD_WAITER_IDLE_MS));
        if let Some((_, deadline)) = state.waiting.iter_mut().find(|(id, _)| *id == self.id) {
            *deadline = expires;
        } else {
            state.waiting.push_back((self.id, expires));
        }
        if state.holder.is_some() || !state.waiting.front().is_some_and(|&(id, _)| id == self.id) {
            return None;
        }
        state.waiting.pop_front();
        state.holder = Some((self.id, now.plus_ms(COLD_TURN_MS)));
        Some(ColdReadTurn {
            admission: self.admission,
            id: self.id,
        })
    }
}

impl Drop for ColdReadWait<'_> {
    fn drop(&mut self) {
        self.admission
            .borrow_mut()
            .waiting
            .retain(|&(id, _)| id != self.id);
    }
}

pub(crate) struct ColdReadTurn<'a> {
    admission: &'a RefCell<ColdReadAdmission>,
    id: u64,
}

impl ColdReadTurn<'_> {
    pub(crate) fn renew_if_uncontended(&self, now: UnixMs) -> bool {
        let mut state = self.admission.borrow_mut();
        state.expire(now);
        state.waiting.is_empty() && state.renew(self.id, now)
    }

    pub(crate) async fn keep_during<F: Future>(
        &self,
        clock: &impl Clock,
        sleeper: Option<&Sleeper>,
        work: F,
    ) -> Option<F::Output> {
        let mut work = core::pin::pin!(work);
        loop {
            if !self.admission.borrow_mut().renew(self.id, clock.now()) {
                return None;
            }
            let Some(sleep) = sleeper else {
                return Some(work.await);
            };
            if let Either::Left((result, _)) =
                select(work.as_mut(), sleep(COLD_TURN_RENEW_MS)).await
            {
                return Some(result);
            }
        }
    }
}

impl Drop for ColdReadTurn<'_> {
    fn drop(&mut self) {
        let mut state = self.admission.borrow_mut();
        if state.holder.is_some_and(|(id, _)| id == self.id) {
            state.holder = None;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pressure {
    pub request_waits: u64,
    pub request_wait_ms: u64,
    pub request_refused: u64,
    pub job_waits: u64,
    pub job_wait_ms: u64,
    pub job_refused: u64,
    pub too_large: u64,
}

impl BudgetState {
    fn press(&self, f: impl FnOnce(&mut Pressure)) {
        let mut p = self.pressure.get();
        f(&mut p);
        self.pressure.set(p);
    }
}

#[derive(Clone, Copy, Debug)]
struct Listed {
    number: u64,
    requests: u64,
    jobs: u64,
}

struct Waiting {
    state: Rc<BudgetState>,
    number: u64,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.state
            .waiting
            .borrow_mut()
            .retain(|w| w.number != self.number);
    }
}

impl BudgetState {
    fn fits(&self, requests: u64, jobs: u64) -> bool {
        let (cap, job_cap) = (u128::from(self.capacity), u128::from(self.job_capacity));
        if cap == 0 || job_cap == 0 {
            return requests == 0 && jobs == 0;
        }
        u128::from(requests) * job_cap + u128::from(jobs) * cap <= cap * job_cap
    }

    fn in_the_way(&self, requests: u64, jobs: u64, held: u64, mine: Option<u64>) -> bool {
        let others = self.requests.get().saturating_sub(held);
        let own = requests.saturating_add(held);
        self.waiting
            .borrow()
            .iter()
            .filter(|w| mine.is_none_or(|mine| w.number < mine))
            .any(|w| {
                let (requests, all_jobs) = (
                    others.saturating_add(w.requests),
                    self.jobs.get().saturating_add(w.jobs),
                );
                self.fits(requests, all_jobs)
                    && !self.fits(requests.saturating_add(own), all_jobs.saturating_add(jobs))
            })
    }
}

pub struct ByteBudget {
    state: Rc<BudgetState>,
    sleeper: Option<Sleeper>,
    spawner: Option<Spawner>,
    held: Option<Rc<Cell<u64>>>,
}

impl fmt::Debug for ByteBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteBudget")
            .field("capacity", &self.state.capacity)
            .field("job_capacity", &self.state.job_capacity)
            .field("requests", &self.state.requests.get())
            .field("jobs", &self.state.jobs.get())
            .field("peak", &self.state.peak.get())
            .finish_non_exhaustive()
    }
}

impl ByteBudget {
    pub fn new(capacity: u64) -> Self {
        ByteBudget {
            state: Rc::new(BudgetState {
                capacity,
                job_capacity: capacity,
                requests: Cell::new(0),
                jobs: Cell::new(0),
                peak: Cell::new(0),
                refused: Cell::new(0),
                pressure: Cell::new(Pressure::default()),
                next_wait: Cell::new(0),
                waiting: RefCell::new(Vec::new()),
                cold_reader: RefCell::default(),
            }),
            sleeper: None,
            spawner: None,
            held: None,
        }
    }

    pub fn with_job_capacity(self, job_capacity: u64) -> Self {
        let s = &self.state;
        ByteBudget {
            state: Rc::new(BudgetState {
                capacity: s.capacity,
                job_capacity: job_capacity.max(s.capacity),
                requests: Cell::new(0),
                jobs: Cell::new(0),
                peak: Cell::new(0),
                refused: Cell::new(0),
                pressure: Cell::new(Pressure::default()),
                next_wait: Cell::new(0),
                waiting: RefCell::new(Vec::new()),
                cold_reader: RefCell::default(),
            }),
            sleeper: self.sleeper,
            spawner: self.spawner,
            held: None,
        }
    }

    pub fn for_request(&self) -> ByteBudget {
        ByteBudget {
            state: Rc::clone(&self.state),
            sleeper: self.sleeper.clone(),
            spawner: self.spawner.clone(),
            held: Some(Rc::default()),
        }
    }

    pub fn with_sleeper(mut self, sleeper: Sleeper) -> Self {
        self.sleeper = Some(sleeper);
        self
    }

    pub fn with_spawner(mut self, spawner: Spawner) -> Self {
        self.spawner = Some(spawner);
        self
    }

    pub fn capacity(&self) -> u64 {
        self.state.capacity
    }

    pub(crate) fn wait_for_cold_read_turn(&self, id: u64, deadline: UnixMs) -> ColdReadWait<'_> {
        ColdReadWait {
            admission: &self.state.cold_reader,
            id,
            deadline,
        }
    }

    pub fn job_capacity(&self) -> u64 {
        self.state.job_capacity
    }

    pub fn sleeper(&self) -> Option<&Sleeper> {
        self.sleeper.as_ref()
    }

    pub fn spawner(&self) -> Option<&Spawner> {
        self.spawner.as_ref()
    }

    pub fn in_use(&self) -> u64 {
        self.state
            .requests
            .get()
            .saturating_add(self.state.jobs.get())
    }

    pub fn jobs_in_use(&self) -> u64 {
        self.state.jobs.get()
    }

    pub fn refused(&self) -> u64 {
        self.state.refused.get()
    }

    pub fn pressure(&self) -> Pressure {
        self.state.pressure.get()
    }

    pub fn waiting(&self) -> usize {
        self.state.waiting.borrow().len()
    }

    pub fn peak(&self) -> u64 {
        self.state.peak.get()
    }

    pub fn try_charge(&self, bytes: u64) -> Option<Charge> {
        self.try_charge_as(bytes, false)
    }

    pub fn try_charge_job(&self, bytes: u64) -> Option<Charge> {
        self.try_charge_as(bytes, true)
    }

    fn try_charge_as(&self, bytes: u64, job: bool) -> Option<Charge> {
        let s = &self.state;
        let (requests, jobs) = if job { (0, bytes) } else { (bytes, 0) };
        let next_requests = s.requests.get().checked_add(requests)?;
        let next_jobs = s.jobs.get().checked_add(jobs)?;
        if !s.fits(next_requests, next_jobs) {
            return None;
        }
        s.requests.set(next_requests);
        s.jobs.set(next_jobs);
        let in_use = next_requests.saturating_add(next_jobs);
        if in_use > s.peak.get() {
            s.peak.set(in_use);
        }
        if let Some(held) = &self.held {
            held.set(held.get().saturating_add(bytes));
        }
        Some(Charge {
            state: Rc::clone(&self.state),
            requests,
            jobs,
            held: self.held.clone(),
        })
    }

    fn held(&self) -> u64 {
        self.held.as_ref().map_or(0, |held| held.get())
    }

    pub fn try_charge_in_turn(&self, bytes: u64) -> Option<Charge> {
        match self.state.in_the_way(bytes, 0, self.held(), None) {
            true => None,
            false => self.try_charge(bytes),
        }
    }

    pub async fn charge_in_turn(&self, bytes: u64) -> Result<Charge, IngressError> {
        self.charge_as(bytes, false, true).await
    }

    pub async fn charge(&self, bytes: u64) -> Result<Charge, IngressError> {
        self.charge_as(bytes, false, false).await
    }

    pub async fn charge_job(&self, bytes: u64) -> Result<Charge, IngressError> {
        self.charge_as(bytes, true, false).await
    }

    async fn charge_as(
        &self,
        bytes: u64,
        job: bool,
        in_turn: bool,
    ) -> Result<Charge, IngressError> {
        let limit = if job {
            self.state.job_capacity
        } else {
            self.state.capacity
        };
        if bytes > limit {
            let s = &self.state;
            s.press(|p| p.too_large = p.too_large.saturating_add(1));
            return Err(IngressError::SlowDown);
        }
        let mut waited = 0u32;
        let mut waiting: Option<Waiting> = None;
        loop {
            let behind = in_turn && waited < TURN_WAIT_MS && {
                let mine = waiting.as_ref().map(|w| w.number);
                let (requests, jobs) = if job { (0, bytes) } else { (bytes, 0) };
                self.state.in_the_way(requests, jobs, self.held(), mine)
            };
            if !behind {
                if let Some(c) = self.try_charge_as(bytes, job) {
                    return Ok(c);
                }
            }
            let Some(sleep) = &self.sleeper else {
                return Err(IngressError::SlowDown);
            };
            if waited >= CHARGE_WAIT_MS {
                let s = &self.state;
                s.refused.set(s.refused.get().saturating_add(1));
                s.press(|p| {
                    let n = if job {
                        &mut p.job_refused
                    } else {
                        &mut p.request_refused
                    };
                    *n = n.saturating_add(1);
                });
                return Err(IngressError::SlowDown);
            }
            if waiting.is_none() {
                self.state.press(|p| {
                    let n = if job {
                        &mut p.job_waits
                    } else {
                        &mut p.request_waits
                    };
                    *n = n.saturating_add(1);
                });
                let number = self.state.next_wait.get();
                self.state.next_wait.set(number.wrapping_add(1));
                let (requests, jobs) = if job { (0, bytes) } else { (bytes, 0) };
                self.state.waiting.borrow_mut().push(Listed {
                    number,
                    requests,
                    jobs,
                });
                waiting = Some(Waiting {
                    state: Rc::clone(&self.state),
                    number,
                });
            }
            sleep(CHARGE_POLL_MS).await;
            waited = waited.saturating_add(CHARGE_POLL_MS);
            self.state.press(|p| {
                let ms = if job {
                    &mut p.job_wait_ms
                } else {
                    &mut p.request_wait_ms
                };
                *ms = ms.saturating_add(u64::from(CHARGE_POLL_MS));
            });
        }
    }

    pub async fn charge_body(&self, declared_len: u64) -> Result<Charge, IngressError> {
        self.charge(declared_len.saturating_mul(2)).await
    }

    pub async fn charge_stream(&self, declared_len: u64) -> Result<Charge, IngressError> {
        self.charge(stream_charge(declared_len)).await
    }
}

#[must_use = "dropping a charge releases it"]
pub struct Charge {
    state: Rc<BudgetState>,
    requests: u64,
    jobs: u64,
    held: Option<Rc<Cell<u64>>>,
}

impl Charge {
    fn count(&self, bytes: u64, on: bool) {
        if let Some(held) = &self.held {
            held.set(match on {
                true => held.get().saturating_add(bytes),
                false => held.get().saturating_sub(bytes),
            });
        }
    }

    pub fn bytes(&self) -> u64 {
        self.requests.saturating_add(self.jobs)
    }

    pub fn beside(&self) -> Charge {
        Charge {
            state: Rc::clone(&self.state),
            requests: 0,
            jobs: 0,
            held: self.held.clone(),
        }
    }

    pub fn hold(&mut self, bytes: u64) {
        let s = &self.state;
        self.count(self.requests, false);
        let others = s.requests.get().saturating_sub(self.requests);
        s.requests.set(others.saturating_add(bytes));
        self.requests = bytes;
        self.count(bytes, true);
        let in_use = s.requests.get().saturating_add(s.jobs.get());
        if in_use > s.peak.get() {
            s.peak.set(in_use);
        }
    }

    pub fn split_off(&mut self, bytes: u64) -> Charge {
        let mut part = self.beside();
        part.requests = bytes.min(self.requests);
        self.requests -= part.requests;
        part
    }

    pub fn absorb(&mut self, mut other: Charge) {
        if Rc::ptr_eq(&self.state, &other.state) {
            other.count(other.bytes(), false);
            self.count(other.bytes(), true);
            self.requests = self.requests.saturating_add(other.requests);
            self.jobs = self.jobs.saturating_add(other.jobs);
            other.requests = 0;
            other.jobs = 0;
        }
    }
}

impl fmt::Debug for Charge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Charge")
            .field("bytes", &self.bytes())
            .finish()
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.count(self.bytes(), false);
        let s = &self.state;
        s.requests
            .set(s.requests.get().saturating_sub(self.requests));
        s.jobs.set(s.jobs.get().saturating_sub(self.jobs));
    }
}

#[cfg(test)]
mod charge_tests {
    use super::*;

    #[test]
    fn a_cold_read_turn_expires_when_its_holder_is_never_dropped() {
        let budget = ByteBudget::new(100);
        let start = UnixMs::ZERO;
        let deadline = start.plus_ms(3 * COLD_TURN_MS);
        let first = budget.wait_for_cold_read_turn(1, deadline);
        core::mem::forget(first.try_enter(start).unwrap());

        let second = budget.wait_for_cold_read_turn(2, deadline);
        assert!(second.try_enter(start.plus_ms(COLD_TURN_MS - 1)).is_none());
        let expired = second.try_enter(start.plus_ms(COLD_TURN_MS)).unwrap();
        let third = budget.wait_for_cold_read_turn(3, deadline);
        let next = third.try_enter(start.plus_ms(2 * COLD_TURN_MS)).unwrap();
        drop(expired);

        let observer = budget.wait_for_cold_read_turn(4, deadline);
        assert!(observer
            .try_enter(start.plus_ms(2 * COLD_TURN_MS))
            .is_none());
        drop(next);
        assert!(observer
            .try_enter(start.plus_ms(2 * COLD_TURN_MS))
            .is_some());
    }

    #[test]
    fn a_waiting_cold_read_goes_first_after_the_previous_holder_yields() {
        let budget = ByteBudget::new(100);
        let start = UnixMs::ZERO;
        let deadline = start.plus_ms(3 * COLD_TURN_MS);
        let first = budget.wait_for_cold_read_turn(1, deadline);
        let holder = first.try_enter(start).unwrap();
        let abandoned = budget.wait_for_cold_read_turn(2, start.plus_ms(1));
        assert!(abandoned.try_enter(start).is_none());
        core::mem::forget(abandoned);
        let peer = budget.wait_for_cold_read_turn(3, deadline);
        assert!(peer.try_enter(start).is_none());
        let now = start.plus_ms(1);
        assert!(!holder.renew_if_uncontended(now));
        drop(holder);

        let returning = budget.wait_for_cold_read_turn(4, deadline);
        assert!(returning.try_enter(now).is_none());
        drop(peer.try_enter(now).unwrap());
        assert!(returning.try_enter(now).is_some());
    }

    #[test]
    fn a_forgotten_head_waiter_stops_blocking_before_its_outer_deadline() {
        let budget = ByteBudget::new(100);
        let start = UnixMs::ZERO;
        let deadline = start.plus_ms(40_000);
        let first = budget.wait_for_cold_read_turn(1, deadline);
        let holder = first.try_enter(start).unwrap();
        let abandoned = budget.wait_for_cold_read_turn(2, deadline);
        assert!(abandoned.try_enter(start).is_none());
        core::mem::forget(abandoned);
        drop(holder);

        let live = budget.wait_for_cold_read_turn(3, deadline);
        assert!(live.try_enter(start.plus_ms(999)).is_none());
        assert!(live.try_enter(start.plus_ms(1_000)).is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_provider_fetch_keeps_its_admission_turn_past_one_lease() {
        struct TestClock(Cell<UnixMs>);
        impl Clock for TestClock {
            fn now(&self) -> UnixMs {
                self.0.get()
            }
        }

        let budget = ByteBudget::new(100);
        let start = UnixMs::ZERO;
        let deadline = start.plus_ms(3 * COLD_TURN_MS);
        let clock = Rc::new(TestClock(Cell::new(start)));
        let sleeper: Sleeper = {
            let clock = Rc::clone(&clock);
            Rc::new(move |ms| {
                let clock = Rc::clone(&clock);
                Box::pin(async move { clock.0.set(clock.now().plus_ms(i64::from(ms))) })
            })
        };
        let first = budget.wait_for_cold_read_turn(1, deadline);
        let holder = first.try_enter(start).unwrap();
        let live = budget.wait_for_cold_read_turn(2, deadline);
        let fetch = futures_util::future::poll_fn(|_| {
            let now = clock.now();
            assert!(live.try_enter(now).is_none());
            if now >= start.plus_ms(2 * COLD_TURN_MS) {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        });
        assert_eq!(
            holder
                .keep_during(clock.as_ref(), Some(&sleeper), fetch)
                .await,
            Some(())
        );
        drop(holder);
        assert!(live.try_enter(clock.now()).is_some());
    }

    #[test]
    fn splitting_a_charge_keeps_the_same_request_and_budget_totals() {
        let budget = ByteBudget::new(100);
        let request = budget.for_request();
        let mut work = request.try_charge(60).unwrap();
        let spare = work.split_off(25);
        assert_eq!((work.bytes(), spare.bytes()), (35, 25));
        assert_eq!(
            (budget.in_use(), budget.peak(), request.held()),
            (60, 60, 60)
        );

        drop(spare);
        assert_eq!((budget.in_use(), request.held()), (35, 35));
        let all = work.split_off(100);
        assert_eq!((work.bytes(), all.bytes()), (0, 35));
        drop(work);
        assert_eq!((budget.in_use(), request.held()), (35, 35));
        drop(all);
        assert_eq!((budget.in_use(), request.held()), (0, 0));
    }
}

/// A body can arrive without a `Content-Length` (chunked transfer), so
/// the header alone does not answer this.
pub async fn body_is_empty(body: Body) -> bool {
    let Body::Stream { mut stream, .. } = body else {
        return true;
    };
    while let Some(chunk) = stream.next().await {
        if !chunk.is_ok_and(|bytes| bytes.is_empty()) {
            return false;
        }
    }
    true
}

pub async fn read_capped(
    body: Body,
    declared_len: u64,
    charge: &Charge,
) -> Result<Vec<u8>, IngressError> {
    if charge.bytes() < declared_len {
        return Err(IngressError::Internal);
    }
    let cap = usize::try_from(declared_len).map_err(|_| IngressError::EntityTooLarge)?;
    let mut stream = match body {
        Body::Empty if cap == 0 => return Ok(Vec::new()),
        Body::Empty => return Err(IngressError::IncompleteBody),
        Body::Stream { stream, .. } => stream,
    };
    let mut out = Vec::with_capacity(cap);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| IngressError::IncompleteBody)?;
        if chunk.len() > cap - out.len() {
            return Err(IngressError::EntityTooLarge);
        }
        out.extend_from_slice(&chunk);
    }
    if out.len() != cap {
        return Err(IngressError::IncompleteBody);
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadReadError {
    Ingress(IngressError),
    Proto(ErrorCode),
}

impl From<IngressError> for UploadReadError {
    fn from(e: IngressError) -> Self {
        UploadReadError::Ingress(e)
    }
}

impl From<ErrorCode> for UploadReadError {
    fn from(e: ErrorCode) -> Self {
        UploadReadError::Proto(e)
    }
}

pub async fn read_upload(
    body: Body,
    lengths: UploadLengths,
    charge: &Charge,
    validator: &mut UploadValidator,
) -> Result<Vec<u8>, UploadReadError> {
    if charge.bytes() < lengths.decoded || validator.decoded_length() != lengths.decoded {
        return Err(IngressError::Internal.into());
    }
    let cap = usize::try_from(lengths.decoded).map_err(|_| IngressError::EntityTooLarge)?;
    let mut out = Vec::with_capacity(cap);
    let mut received: u64 = 0;
    if let Body::Stream { mut stream, .. } = body {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| IngressError::IncompleteBody)?;
            received = received.saturating_add(chunk.len() as u64);
            if lengths.encoded.is_some_and(|n| received > n) {
                return Err(IngressError::EntityTooLarge.into());
            }
            validator.push_body(&chunk, &mut |decoded| out.extend_from_slice(decoded))?;
        }
    }
    if lengths.encoded.is_some_and(|n| received != n) {
        return Err(IngressError::IncompleteBody.into());
    }
    Ok(out)
}

pub fn stream_charge(declared_len: u64) -> u64 {
    declared_len.saturating_mul(2).min(STREAM_CHARGE_BYTES)
}

pub fn stream_item_charge(item_len: u64) -> u64 {
    match item_len > STREAM_ITEM_ALLOWANCE {
        true => item_len.saturating_mul(2),
        false => 0,
    }
}

#[derive(Debug)]
pub struct SealedUpload {
    pub decoded: DecodedUpload,
    pub sealed: SealedStream,
}

enum SealState {
    Open,
    Refused(UploadReadError),
    Sealed(Box<SealedUpload>),
}

pub struct UploadSeal(Rc<RefCell<SealState>>);

impl fmt::Debug for UploadSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UploadSeal")
    }
}

impl UploadSeal {
    pub fn outcome(self) -> Result<SealedUpload, Option<UploadReadError>> {
        match self.0.replace(SealState::Open) {
            SealState::Sealed(upload) => Ok(*upload),
            SealState::Refused(e) => Err(Some(e)),
            SealState::Open => Err(None),
        }
    }
}

fn upload_refused() -> BridgeError {
    BridgeError::Invalid("upload refused before its last piece")
}

struct SealPump {
    body: Option<ByteStream>,
    validator: Option<UploadValidator>,
    sealer: Option<ExtentSealer>,
    lengths: UploadLengths,
    received: u64,
    incoming: Vec<u8>,
    taken: usize,
    item: Charge,
    plain: Vec<u8>,
    state: Rc<RefCell<SealState>>,
    done: bool,
}

impl SealPump {
    async fn next(&mut self) -> Option<crate::types::Result<Vec<u8>>> {
        if self.done {
            return None;
        }
        match self.piece().await {
            Ok(piece) => Some(Ok(piece)),
            Err(e) => {
                self.done = true;
                self.body = None;
                self.validator = None;
                self.sealer = None;
                self.incoming = Vec::new();
                self.item.hold(0);
                self.plain = Vec::new();
                *self.state.borrow_mut() = SealState::Refused(e);
                Some(Err(upload_refused()))
            }
        }
    }

    async fn piece(&mut self) -> Result<Vec<u8>, UploadReadError> {
        let chunk = PLAIN_CHUNK_SIZE as usize;
        loop {
            let (Some(sealer), Some(validator)) = (self.sealer.as_mut(), self.validator.as_mut())
            else {
                return Err(IngressError::Internal.into());
            };
            if self.plain.len() >= chunk && sealer.remaining() > PLAIN_CHUNK_SIZE {
                let piece = sealer
                    .seal_next(&self.plain[..chunk])
                    .map_err(|_| IngressError::Internal)?;
                self.plain.drain(..chunk);
                return Ok(piece);
            }
            if self.taken < self.incoming.len() {
                let end = self.incoming.len().min(self.taken.saturating_add(chunk));
                let plain = &mut self.plain;
                validator.push_body(&self.incoming[self.taken..end], &mut |decoded| {
                    plain.extend_from_slice(decoded)
                })?;
                self.taken = end;
                if self.plain.len() as u64 > sealer.remaining() {
                    return Err(IngressError::EntityTooLarge.into());
                }
                continue;
            }
            let next = match self.body.as_mut() {
                Some(body) => body.next().await,
                None => None,
            };
            match next {
                Some(Ok(bytes)) => {
                    self.received = self.received.saturating_add(bytes.len() as u64);
                    if self.lengths.encoded.is_some_and(|n| self.received > n) {
                        return Err(IngressError::EntityTooLarge.into());
                    }
                    self.item.hold(stream_item_charge(bytes.len() as u64));
                    self.incoming = bytes;
                    self.taken = 0;
                }
                Some(Err(_)) => return Err(IngressError::IncompleteBody.into()),
                None => return self.end(),
            }
        }
    }

    fn end(&mut self) -> Result<Vec<u8>, UploadReadError> {
        self.body = None;
        self.incoming = Vec::new();
        self.item.hold(0);
        if self.lengths.encoded.is_some_and(|n| self.received != n) {
            return Err(IngressError::IncompleteBody.into());
        }
        let (Some(validator), Some(mut sealer)) = (self.validator.take(), self.sealer.take())
        else {
            return Err(IngressError::Internal.into());
        };
        let decoded = validator.finish()?;
        if decoded.length() != self.lengths.decoded || self.plain.len() as u64 != sealer.remaining()
        {
            return Err(IngressError::IncompleteBody.into());
        }
        let piece = sealer
            .seal_next(&self.plain)
            .map_err(|_| IngressError::Internal)?;
        let sealed = sealer.finish().map_err(|_| IngressError::Internal)?;
        self.plain = Vec::new();
        self.done = true;
        *self.state.borrow_mut() = SealState::Sealed(Box::new(SealedUpload { decoded, sealed }));
        Ok(piece)
    }
}

pub fn seal_upload(
    body: Body,
    lengths: UploadLengths,
    validator: UploadValidator,
    sealer: ExtentSealer,
    charge: &Charge,
) -> Result<(ByteStream, UploadSeal), IngressError> {
    if validator.decoded_length() != lengths.decoded
        || sealer.remaining() != lengths.decoded
        || !sealer.is_new()
    {
        return Err(IngressError::Internal);
    }
    let state = Rc::new(RefCell::new(SealState::Open));
    let pump = SealPump {
        body: match body {
            Body::Stream { stream, .. } => Some(stream),
            _ => None,
        },
        validator: Some(validator),
        sealer: Some(sealer),
        lengths,
        received: 0,
        incoming: Vec::new(),
        taken: 0,
        item: charge.beside(),
        plain: Vec::new(),
        state: Rc::clone(&state),
        done: false,
    };
    let stream = futures_util::stream::unfold(pump, |mut pump| async move {
        let item = pump.next().await?;
        Some((item, pump))
    });
    Ok((stream.boxed_local(), UploadSeal(state)))
}

pub fn log_line(method: &str, raw_target: &str, status: u16, request_id: &str) -> String {
    log_line_with(method, raw_target, status, request_id, None)
}

pub fn log_line_with(
    method: &str,
    raw_target: &str,
    status: u16,
    request_id: &str,
    observed: Option<&crate::metrics::RequestObservation>,
) -> String {
    let line = request_line(method, raw_target, status, request_id);
    let grant_refused = status == 403 && observed.and_then(|o| o.grant_refusal()).is_some();
    if status < 500 && !grant_refused {
        return line;
    }
    let fields = observed.map_or_else(
        || crate::metrics::RequestObservation::default().log_fields(),
        |o| o.log_fields(),
    );
    format!("{line} {fields}")
}

pub fn settled_log_line(
    method: &str,
    raw_target: &str,
    request_id: &str,
    admin: bool,
    intended: u16,
    wire: u16,
    observed: &mut crate::metrics::RequestObservation,
) -> (u16, String) {
    let counted = observed.response_status(method, admin, intended, wire);
    let line = log_line_with(method, raw_target, wire, request_id, Some(observed));
    (counted, line)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Answer<'a> {
    pub colo: &'a str,
    pub elapsed_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub s3_code: Option<&'a str>,
    pub copy: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn settled_record(
    method: &str,
    raw_target: &str,
    request_id: &str,
    admin: bool,
    intended: u16,
    wire: u16,
    answer: &Answer<'_>,
    observed: &mut crate::metrics::RequestObservation,
) -> (u16, String) {
    let counted = observed.response_status(method, admin, intended, wire);
    (
        counted,
        record(method, raw_target, request_id, wire, answer, Some(observed)),
    )
}

const RESERVED_BUCKETS: [&str; 2] = ["_fanout", "_admin"];

pub fn request_operation(method: &str, raw_target: &str, copy: bool) -> &'static str {
    if !raw_target.starts_with('/') {
        return "unrouted";
    }
    if method == "OPTIONS" {
        return "PreflightRequest";
    }
    match classify(&Method::parse(method), raw_target) {
        Route::PutObject { .. } if copy => "CopyObject",
        Route::UploadPart { .. } if copy => "UploadPartCopy",
        Route::ListObjects { bucket: "_fanout" }
        | Route::GetObject {
            bucket: "_fanout", ..
        } => "FanoutSubrange",
        Route::ListObjects { .. } if crate::service::lists_v2(raw_target) => "ListObjectsV2",
        route => route.name(),
    }
}

pub fn record(
    method: &str,
    raw_target: &str,
    request_id: &str,
    status: u16,
    answer: &Answer<'_>,
    observed: Option<&crate::metrics::RequestObservation>,
) -> String {
    let token = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
    let op = request_operation(method, raw_target, answer.copy);
    let bucket = path
        .strip_prefix('/')
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    let (bucket_hash, reserved) = if bucket.is_empty() || raw_target == "-" {
        (None, None)
    } else if let Some(&name) = RESERVED_BUCKETS.iter().find(|&&name| name == bucket) {
        (None, Some(name))
    } else {
        let digest = Sha256::digest(bucket.as_bytes());
        (
            Some(
                digest[..8]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            ),
            None,
        )
    };
    let request_id = token(request_id, 64).then_some(request_id);
    let cf_ray = request_id
        .filter(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|id| {
            if answer.colo.len() == 3 && answer.colo.bytes().all(|b| b.is_ascii_uppercase()) {
                format!("{id}-{}", answer.colo)
            } else {
                id.to_owned()
            }
        });
    let s3_code = answer
        .s3_code
        .filter(|c| !c.is_empty() && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric()));
    let fault = observed.and_then(|o| o.fault()).map(|f| f.variant());
    let error_class = (status >= 400).then(|| {
        s3_code
            .or(fault)
            .map_or_else(|| format!("http_{status}"), str::to_owned)
    });
    let mut line = serde_json::json!({
        "msg": "req",
        "requestId": request_id,
        "cfRay": cf_ray,
        "op": op,
        "method": if token(method, 16) { method } else { "-" },
        "bucketHash": bucket_hash,
        "status": status,
        "durationMs": answer.elapsed_ms,
        "bytesIn": answer.bytes_in,
        "bytesOut": answer.bytes_out,
        "errorClass": error_class,
    });
    if let Some(name) = reserved {
        line["bucket"] = name.into();
    }
    let grant_refused = status == 403 && observed.and_then(|o| o.grant_refusal()).is_some();
    if status >= 500 || grant_refused {
        let observed = observed.copied().unwrap_or_default();
        line["stage"] = observed
            .stage()
            .map_or("-", crate::metrics::FailureStage::code)
            .into();
        line["err"] = observed.fault().map_or("-", |f| f.variant()).into();
        line["code"] = observed
            .fault()
            .map_or_else(|| "-".to_string(), |f| f.code())
            .into();
    }
    line.to_string()
}

fn request_line(method: &str, raw_target: &str, status: u16, request_id: &str) -> String {
    let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
    let path = path.strip_prefix('/').unwrap_or(path);
    let (bucket, key) = path
        .split_once('/')
        .map_or((path, None), |(b, k)| (b, Some(k)));
    let safe = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let method = if safe(method, 16) { method } else { "-" };
    let bucket = if safe(bucket, 63) { bucket } else { "-" };
    let key = match key {
        Some(k) if !k.is_empty() => {
            let digest = Sha256::digest(k.as_bytes());
            digest[..8].iter().map(|b| format!("{b:02x}")).collect()
        }
        _ => "-".to_string(),
    };
    let request_id = if safe(request_id, 64) {
        request_id
    } else {
        "-"
    };
    format!("req method={method} bucket={bucket} key#={key} status={status} id={request_id}")
}
