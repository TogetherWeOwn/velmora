//! Large GETs served by several invocations.
//!
//! One invocation has a bounded CPU budget, and every byte of a GET is
//! decrypted in it, so one invocation can only serve so much plaintext. A
//! GET whose body is larger than `GET_FANOUT_BYTES` is therefore split:
//! the invocation that received it (the *front*) authenticates it, plans
//! the response and its headers as for any GET, and then asks for the body
//! in consecutive sub-ranges, each from an invocation of its own. The
//! front opens one sub-range ahead while the runtime pipes the current
//! one into the client's response ([`SubPipe`]).
//!
//! # The sub-request
//!
//! A sub-request is `GET /_fanout` with one header, [`TOKEN_HEADER`]. It
//! carries no S3 credential. What it may read is in the token, a
//! [`Grant`]: bucket id, generation id, plaintext offset and length, and
//! an expiry, under an HMAC-SHA256 whose key is derived from the active
//! KEK (HKDF, its own label). A request is served only when
//!
//! 1. it carries no header that the edge adds to a request from the
//!    Internet ([`from_edge`]): the front reaches the Worker through its
//!    service binding, and such a request carries only the headers the
//!    front set;
//! 2. the tag verifies, in constant time, under the KEK version the token
//!    names;
//! 3. the token has not expired.
//!
//! Anything else is `403`, with one answer for every cause. The tag is the
//! guard; the header rule only narrows who can even present one.
//!
//! The grant names a generation, not a key: every sub-range of one
//! download comes from the generation the front planned, whatever is
//! published to the key meanwhile. A generation whose extents are no
//! longer readable fails the sub-request, and with it the download.
//!
//! # Failure
//!
//! The front opens the first sub-range before its own status line goes
//! out, so an object that cannot be read is an error response
//! ([`Fanout::open_first`]). Later, a sub-range that is refused, has
//! another length than asked, or breaks while it is piped aborts the
//! client's stream ([`Fanout::pump`]): the response has a declared
//! length, so the client sees a failed transfer, never a short success. A
//! `503` is retried a few times first, since nothing of that sub-range
//! has been sent yet.

use std::cell::Cell;
use std::fmt;
use std::pin::pin;
use std::rc::Rc;

use futures_util::future::{select, Either};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::metrics::{Fault, GetFailureStage as Stage, GetObservation};
use crate::ports::Kek;
use crate::types::{BucketId, GenerationId, KekBytes, RespBody, S3Request, S3Response, UnixMs};

pub const INTERNAL_TARGET: &str = "/_fanout";
/// Its name has `token` in it: the platform's request logs leave out the
/// value of such a header.
pub const TOKEN_HEADER: &str = "x-velmora-fanout-token";
pub const NO_RETRY_HEADER: &str = "x-velmora-fanout-no-retry";
pub const TOKEN_TTL_MS: i64 = 120_000;
/// Smallest and largest `GET_FANOUT_BYTES`. The upper bound keeps one
/// sub-range well inside the CPU budget of one invocation (300 s): a
/// sub-range read from Usenet took 50 to 90 s of CPU per GiB on a
/// deployed Worker, one read from the cache 20 to 40 s.
pub const MIN_FANOUT_BYTES: u64 = 1024 * 1024;
pub const MAX_FANOUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// With [`MAX_RETRIES`] and the catalogue round trips of the front it
/// stays under the subrequest limit of an invocation (10,000). One
/// request to a deployed Worker made 9,000 calls through a service
/// binding.
pub const MAX_SUBRANGES: u64 = 8192;
pub const MAX_RETRIES: u32 = 1024;
pub(crate) const FRONT_SUBREQUEST_BUDGET: u64 = 9_500;
const _: () = assert!(MAX_SUBRANGES + (MAX_RETRIES as u64) < FRONT_SUBREQUEST_BUDGET);

const ATTEMPTS: usize = 3;
const RETRY_PAUSE_MS: [u32; ATTEMPTS - 1] = [500, 2_000];
pub const MAX_REFUSAL_BYTES: usize = 16 * 1024;

const KEY_INFO: &[u8] = b"velmora/fanout/v1/mac-key";
const MAC_DOMAIN: &[u8] = b"velmora/fanout/v1/grant";
const VERSION: &str = "v1";

pub fn is_internal_target(raw_target: &str) -> bool {
    let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);
    path == INTERNAL_TARGET
}

/// `true` if the request carries a header that the edge adds to every
/// request it takes from the Internet (or from another Worker's global
/// `fetch`). A client cannot remove them. A request through the service
/// binding has none.
pub fn from_edge(req: &S3Request) -> bool {
    req.headers
        .iter()
        .any(|(name, _)| edge_header(name).is_some())
}

const EDGE_HEADER_LABELS: &[(&str, &str)] = &[
    ("cf-connecting-ip", "cf_connecting_ip"),
    ("cf-connecting-ipv6", "cf_connecting_ipv6"),
    ("cf-ew-via", "cf_ew_via"),
    ("cf-ipcountry", "cf_ipcountry"),
    ("cf-ray", "cf_ray"),
    ("cf-visitor", "cf_visitor"),
    ("cf-worker", "cf_worker"),
    ("x-forwarded-for", "x_forwarded_for"),
    ("x-forwarded-host", "x_forwarded_host"),
    ("x-forwarded-port", "x_forwarded_port"),
    ("x-forwarded-proto", "x_forwarded_proto"),
    ("x-real-ip", "x_real_ip"),
    ("forwarded", "forwarded"),
    ("via", "via"),
    ("true-client-ip", "true_client_ip"),
];
const _: () = assert!(EDGE_HEADER_LABELS.len() < u16::BITS as usize);

fn edge_header(name: &str) -> Option<u16> {
    let name = name.to_ascii_lowercase();
    let refused = name.starts_with("cf-")
        || name.starts_with("x-forwarded-")
        || name == "x-real-ip"
        || name == "forwarded"
        || name == "via"
        || name == "true-client-ip";
    refused.then(|| {
        1 << EDGE_HEADER_LABELS
            .iter()
            .position(|(header, _)| *header == name)
            .unwrap_or(EDGE_HEADER_LABELS.len())
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeHeaders(u16);

impl EdgeHeaders {
    fn of(req: &S3Request) -> Option<Self> {
        let bits = req
            .headers
            .iter()
            .filter_map(|(name, _)| edge_header(name))
            .fold(0, |bits, bit| bits | bit);
        (bits != 0).then_some(Self(bits))
    }

    fn log_code(self) -> String {
        EDGE_HEADER_LABELS
            .iter()
            .map(|(_, label)| *label)
            .chain(core::iter::once("other"))
            .enumerate()
            .filter_map(|(i, label)| (self.0 & (1 << i) != 0).then_some(label))
            .collect::<Vec<_>>()
            .join("+")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub bucket: BucketId,
    pub generation: GenerationId,
    pub start: u64,
    pub len: u64,
    pub expires: UnixMs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    EdgeHeader(EdgeHeaders),
    Method,
    TokenCount,
    Malformed,
    UnknownKey,
    BadTag,
    Expired { seconds_past_expiry: i64 },
}

impl Refused {
    pub(crate) fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::EdgeHeader(_) => ("EdgeHeader", "grant:EdgeHeader"),
            Self::Method => ("Method", "grant:Method"),
            Self::TokenCount => ("TokenCount", "grant:TokenCount"),
            Self::Malformed => ("Malformed", "grant:Malformed"),
            Self::UnknownKey => ("UnknownKey", "grant:UnknownKey"),
            Self::BadTag => ("BadTag", "grant:BadTag"),
            Self::Expired { .. } => ("Expired", "grant:Expired"),
        }
    }

    pub(crate) fn log_code(self) -> String {
        match self {
            Self::EdgeHeader(headers) => headers.log_code(),
            Self::Expired {
                seconds_past_expiry,
            } => seconds_past_expiry.to_string(),
            _ => "-".to_string(),
        }
    }
}

fn token_safe(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

struct MacKey(Zeroizing<[u8; 32]>);

impl MacKey {
    fn derive(kek: &KekBytes) -> MacKey {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, kek.expose())
            .expand(KEY_INFO, key.as_mut())
            .expect("HKDF-SHA256 output of 32 bytes");
        MacKey(key)
    }

    /// The tag over every field, each with its length in front, so no two
    /// grants share a message.
    fn tag(&self, kek_version: u32, grant: &Grant) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&self.0[..])
            .expect("HMAC accepts a key of any length");
        let mut field = |bytes: &[u8]| {
            mac.update(&(bytes.len() as u64).to_be_bytes());
            mac.update(bytes);
        };
        field(MAC_DOMAIN);
        field(&kek_version.to_be_bytes());
        field(grant.bucket.as_str().as_bytes());
        field(grant.generation.as_str().as_bytes());
        field(&grant.start.to_be_bytes());
        field(&grant.len.to_be_bytes());
        field(&grant.expires.0.to_be_bytes());
        mac.finalize().into_bytes().into()
    }
}

fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn decimal<N: core::str::FromStr>(text: &str) -> Option<N> {
    let canonical = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

impl Grant {
    pub fn seal<K: Kek>(&self, kek: &K) -> Option<String> {
        if !token_safe(self.bucket.as_str())
            || !token_safe(self.generation.as_str())
            || self.len == 0
            || self.start.checked_add(self.len).is_none()
            || self.expires.0 < 0
        {
            return None;
        }
        let (version, key) = kek.active();
        let tag = MacKey::derive(key).tag(version, self);
        Some(format!(
            "{VERSION}.{version}.{}.{}.{}.{}.{}.{}",
            self.expires.0,
            self.start,
            self.len,
            self.bucket.as_str(),
            self.generation.as_str(),
            hex(&tag)
        ))
    }

    pub fn open<K: Kek>(kek: &K, token: &str, now: UnixMs) -> Result<Grant, Refused> {
        let fields: Vec<&str> = token.split('.').collect();
        let [VERSION, version, expires, start, len, bucket, generation, tag] = fields[..] else {
            return Err(Refused::Malformed);
        };
        let version: u32 = decimal(version).ok_or(Refused::Malformed)?;
        let expires: i64 = decimal(expires).ok_or(Refused::Malformed)?;
        let start: u64 = decimal(start).ok_or(Refused::Malformed)?;
        let len: u64 = decimal(len).ok_or(Refused::Malformed)?;
        if !token_safe(bucket)
            || !token_safe(generation)
            || len == 0
            || start.checked_add(len).is_none()
        {
            return Err(Refused::Malformed);
        }
        let tag = unhex(tag).ok_or(Refused::Malformed)?;
        let grant = Grant {
            bucket: BucketId::new(bucket.to_owned()),
            generation: GenerationId::new(generation.to_owned()),
            start,
            len,
            expires: UnixMs(expires),
        };
        let key = kek.version(version).ok_or(Refused::UnknownKey)?;
        let want = MacKey::derive(key).tag(version, &grant);
        if tag.len() != want.len() || !bool::from(want[..].ct_eq(&tag)) {
            return Err(Refused::BadTag);
        }
        if now >= grant.expires {
            return Err(Refused::Expired {
                seconds_past_expiry: (now.0 - grant.expires.0) / 1000,
            });
        }
        Ok(grant)
    }
}

pub fn admit<K: Kek>(kek: &K, req: &S3Request, now: UnixMs) -> Result<Grant, Refused> {
    if let Some(headers) = EdgeHeaders::of(req) {
        return Err(Refused::EdgeHeader(headers));
    }
    if req.method != crate::types::Method::Get {
        return Err(Refused::Method);
    }
    let mut tokens = req
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(TOKEN_HEADER))
        .map(|(_, value)| value.as_str());
    match (tokens.next(), tokens.next()) {
        (Some(token), None) => Grant::open(kek, token, now),
        _ => Err(Refused::TokenCount),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubRequest {
    pub index: u64,
    pub start: u64,
    pub len: u64,
    pub token: String,
}

pub struct Fanout {
    start: u64,
    len: u64,
    chunk: u64,
    mint: Rc<dyn Fn(u64, u64) -> Option<String>>,
    retries: Cell<u32>,
}

impl fmt::Debug for Fanout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fanout")
            .field("start", &self.start)
            .field("len", &self.len)
            .field("chunk", &self.chunk)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FanoutError {
    Mint,
    Transport,
    Status(u16),
    Length,
    Pipe,
}

impl FanoutError {
    pub fn fault(self) -> Fault {
        match self {
            FanoutError::Mint => Fault::named("Mint"),
            FanoutError::Transport => Fault::named("Transport"),
            FanoutError::Status(status) => Fault::upstream("Status", status),
            FanoutError::Length => Fault::named("Length"),
            FanoutError::Pipe => Fault::named("Pipe"),
        }
    }
}

pub struct SubResponse<B> {
    pub status: u16,
    pub no_retry: bool,
    pub length: Option<u64>,
    pub body: B,
}

#[allow(async_fn_in_trait)]
pub trait SubPipe {
    type Body;
    async fn open(&self, sub: &SubRequest) -> Result<SubResponse<Self::Body>, FanoutError>;
    async fn pipe(&self, body: Self::Body) -> Result<(), FanoutError>;
    async fn refusal(&self, body: Self::Body, cap: usize) -> Vec<u8>;
    fn discard(&self, body: Self::Body);
    async fn sleep(&self, ms: u32);
    async fn close(&self) -> Result<(), FanoutError>;
    async fn abort(&self);
}

impl Fanout {
    pub fn new(
        start: u64,
        len: u64,
        chunk: u64,
        mint: Rc<dyn Fn(u64, u64) -> Option<String>>,
    ) -> Option<Fanout> {
        let fits = chunk > 0
            && len > chunk
            && start.checked_add(len).is_some()
            && len.div_ceil(chunk) <= MAX_SUBRANGES;
        fits.then_some(Fanout {
            start,
            len,
            chunk,
            mint,
            retries: Cell::new(MAX_RETRIES),
        })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn count(&self) -> u64 {
        self.len.div_ceil(self.chunk)
    }

    pub fn span(&self, index: u64) -> Option<(u64, u64)> {
        let skip = index.checked_mul(self.chunk)?;
        if skip >= self.len {
            return None;
        }
        Some((self.start + skip, self.chunk.min(self.len - skip)))
    }

    pub fn request(&self, index: u64) -> Result<SubRequest, FanoutError> {
        let (start, len) = self.span(index).ok_or(FanoutError::Mint)?;
        let token = (self.mint)(start, len).ok_or(FanoutError::Mint)?;
        Ok(SubRequest {
            index,
            start,
            len,
            token,
        })
    }

    async fn open<P: SubPipe>(
        &self,
        pipe: &P,
        index: u64,
    ) -> Result<P::Body, (FanoutError, Option<P::Body>)> {
        let mut attempt = 0;
        loop {
            let sub = self.request(index).map_err(|e| (e, None))?;
            let resp = pipe.open(&sub).await.map_err(|e| (e, None))?;
            match resp.status {
                200 if resp.length == Some(sub.len) => return Ok(resp.body),
                200 => {
                    pipe.discard(resp.body);
                    return Err((FanoutError::Length, None));
                }
                503 if !resp.no_retry
                    && index > 0
                    && attempt < RETRY_PAUSE_MS.len()
                    && self.retries.get() > 0 =>
                {
                    self.retries.set(self.retries.get() - 1);
                    pipe.discard(resp.body);
                    pipe.sleep(RETRY_PAUSE_MS[attempt]).await;
                    attempt += 1;
                }
                status => return Err((FanoutError::Status(status), Some(resp.body))),
            }
        }
    }

    pub async fn open_first<P: SubPipe>(
        &self,
        pipe: &P,
        fallback: impl FnOnce() -> S3Response,
    ) -> Result<P::Body, S3Response> {
        self.open_first_observed(pipe, fallback, &mut GetObservation::default())
            .await
    }

    pub async fn open_first_observed<P: SubPipe>(
        &self,
        pipe: &P,
        fallback: impl FnOnce() -> S3Response,
        observed: &mut GetObservation,
    ) -> Result<P::Body, S3Response> {
        match self.open(pipe, 0).await {
            Ok(body) => Ok(body),
            Err((FanoutError::Status(503), Some(body))) => {
                observed.mark_fault(Stage::SubrangeStatus, Fault::upstream("Status", 503));
                let bytes = pipe.refusal(body, MAX_REFUSAL_BYTES).await;
                let mut resp = S3Response {
                    status: 503,
                    headers: vec![("content-type".into(), "application/xml".into())],
                    body: RespBody::Bytes(bytes),
                };
                resp.headers.push(("retry-after".into(), "30".into()));
                Err(resp)
            }
            Err((cause, body)) => {
                if let Some(body) = body {
                    pipe.discard(body);
                }
                let stage = match cause {
                    FanoutError::Mint | FanoutError::Status(403) => Stage::Grant,
                    FanoutError::Transport => Stage::SubrangeTransport,
                    FanoutError::Length => Stage::SubrangeLength,
                    FanoutError::Status(_) => Stage::SubrangeStatus,
                    FanoutError::Pipe => Stage::Other,
                };
                observed.mark_fault(stage, cause.fault());
                Err(fallback())
            }
        }
    }

    pub async fn pump<P: SubPipe>(&self, pipe: &P, first: P::Body) -> Result<(), FanoutError> {
        let run = async {
            let mut current = first;
            for index in 1..self.count() {
                let send = pin!(pipe.pipe(current));
                let open = pin!(self.open(pipe, index));
                let next = match select(send, open).await {
                    Either::Left((sent, open)) => {
                        sent?;
                        open.await
                    }
                    Either::Right((next, send)) => {
                        if let Err(error) = send.await {
                            if let Ok(body) | Err((_, Some(body))) = next {
                                pipe.discard(body);
                            }
                            return Err(error);
                        }
                        next
                    }
                };
                current = match next {
                    Ok(body) => body,
                    Err((e, body)) => {
                        if let Some(body) = body {
                            pipe.discard(body);
                        }
                        return Err(e);
                    }
                };
            }
            pipe.pipe(current).await?;
            pipe.close().await
        };
        let done = run.await;
        if done.is_err() {
            pipe.abort().await;
        }
        done
    }
}
