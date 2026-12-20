use std::cell::Cell;
use std::collections::BTreeMap;

use serde::{Serialize, Serializer};
use velmora_s3_proto::mutation::UploadMetadata;
use velmora_s3_proto::{
    verify, Authority, ChecksumAlgorithm, Credential, ErrorCode, HeaderRefusal, Headers, Limits,
    Policy, StoredChecksum, Target, VerifiedRequest,
};
use zeroize::Zeroizing;

use velmora::rng::SystemRng;
use velmora_s3_proto::UploadValidator;

use crate::config::{BridgeConfig, Maintenance, REAL_DATA_READY};
use crate::crypto::{unwrap_secret, DataKey, ExtentSealer};
use crate::entry::Entry;
use crate::ingress::{
    seal_upload, Charge, IngressError, SealedUpload, UploadLengths, UploadReadError,
};
use crate::metrics::{FailureStage as Stage, Fault, RequestObservation};
use crate::ports::{
    BlobStore, Bridge, Catalog, Clock, JobSink, Kek, LiveRead, NntpConnector, ReadQuery,
    ReadWindow, StreamMeta,
};
use crate::recovery::{discard_generation, revocation_recorded, Unpublished};
use crate::replay::ReplayProbe;
use crate::types::{
    AccessKeyRow, Body, BridgeError, Bucket, BucketId, ExtentId, GenerationId, GenerationRow, Job,
    KeyStatus, OutboxStage, Perm, Precondition, PreconditionError, RespBody, S3Request, S3Response,
    UnixMs, JOB_VERSION,
};

const TARGET_BYTES: usize = 8 * 1024;
const HEADER_BYTES: usize = 32 * 1024;
const HEADER_COUNT: usize = 128;
const QUERY_PAIRS: usize = 32;
const CONTROL_XML_BYTES: usize = 1024 * 1024;
const CLOCK_SKEW_SECS: u32 = 900;
const PRESIGN_SECS: u32 = 604_800;
/// Regions a credential scope may name besides the configured one. Most
/// clients sign for `us-east-1` unless told otherwise, and `auto` is
/// what S3-compatible endpoints without regions document. The region is
/// only a name here: one endpoint, no per-region data.
pub(super) const REGION_ALIASES: [&str; 2] = ["us-east-1", "auto"];

/// Headers that make a mutation conditional. A request that carries one
/// is either held to it by the batch that commits ([`conditional_gate`])
/// or refused ([`mutation_gate`]): none is ever ignored.
const CONDITIONAL_HEADERS: [&str; 4] = [
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];

pub(super) fn object_too_large(max_bytes: u64) -> S3Response {
    S3Response::error(
        400,
        "EntityTooLarge",
        &format!(
            "This endpoint accepts objects up to {max_bytes} bytes. \
             Split larger files into multiple objects."
        ),
    )
}

pub(super) fn s3_error(code: ErrorCode) -> S3Response {
    let message = match code {
        ErrorCode::AccessDenied => "Access Denied",
        ErrorCode::SignatureDoesNotMatch => {
            "The request signature we calculated does not match the signature you provided."
        }
        ErrorCode::RequestTimeTooSkewed => {
            "The difference between the request time and the current time is too large."
        }
        ErrorCode::NoSuchKey => "The specified key does not exist.",
        ErrorCode::NoSuchBucket => "The specified bucket does not exist.",
        ErrorCode::PreconditionFailed => {
            "At least one of the preconditions you specified did not hold."
        }
        ErrorCode::InvalidRange => "The requested range cannot be satisfied.",
        ErrorCode::BadDigest => "The digest you specified did not match what we received.",
        ErrorCode::EntityTooLarge => "Your proposed upload exceeds the maximum allowed size.",
        ErrorCode::IncompleteBody => {
            "You did not provide the number of bytes specified by the Content-Length HTTP header."
        }
        ErrorCode::MalformedXML => "The XML you provided was not well-formed.",
        ErrorCode::NoSuchUpload => {
            "The specified upload does not exist. The upload ID may be invalid, or the upload \
             may have been aborted or completed."
        }
        ErrorCode::NotImplemented => return S3Response::not_implemented(),
        ErrorCode::SlowDown => return IngressError::SlowDown.response(),
        ErrorCode::InternalError => "We encountered an internal error. Please try again.",
        ErrorCode::InvalidAccessKeyId => {
            "The AWS Access Key Id you provided does not exist in our records."
        }
        ErrorCode::InvalidStorageClass => "The storage class you specified is not valid.",
        ErrorCode::AccessControlListNotSupported => "The bucket does not allow ACLs.",
        ErrorCode::AuthorizationHeaderMalformed => {
            "The authorization header is malformed; the region is wrong."
        }
        ErrorCode::AuthorizationQueryParametersError => {
            "Error parsing the X-Amz-Credential parameter; the region is wrong."
        }
        _ => "The request is not valid.",
    };
    S3Response::error(code.status(), &format!("{code:?}"), message)
}

/// `500 InternalError`. Carries no detail: the cause may name storage
/// keys or provider replies.
pub(super) fn internal() -> S3Response {
    s3_error(ErrorCode::InternalError)
}

pub(super) fn catalog_error(error: BridgeError) -> S3Response {
    if error.is_pg_overloaded() {
        s3_error(ErrorCode::SlowDown)
    } else {
        internal()
    }
}

pub(super) fn local_fault(observed: &mut RequestObservation, variant: &'static str) -> S3Response {
    observed.mark_fault(Stage::Other, Fault::named(variant));
    internal()
}

pub(super) fn local_error(observed: &mut RequestObservation, error: &BridgeError) -> S3Response {
    observed.mark_error(Stage::Other, error);
    internal()
}

pub(super) fn unavailable() -> S3Response {
    let mut resp = S3Response::error(
        503,
        "ServiceUnavailable",
        "The object cannot be read right now. Please try again.",
    );
    resp.headers.push(("retry-after".into(), "30".into()));
    resp
}

pub(super) fn writes_refused() -> S3Response {
    let mut resp = S3Response::error(
        503,
        "ServiceUnavailable",
        "Writes are refused until the catalogue has been restored. Please try again later.",
    );
    resp.headers.push(("retry-after".into(), "30".into()));
    resp
}

pub(super) fn from_proto(r: velmora_s3_proto::Response) -> S3Response {
    S3Response {
        status: r.status,
        headers: r.headers,
        body: if r.body.is_empty() {
            RespBody::Empty
        } else {
            RespBody::Bytes(r.body)
        },
    }
}

pub(crate) fn policy(cfg: &BridgeConfig, host: &str) -> Result<Policy, S3Response> {
    policy_with(cfg, host, CONTROL_XML_BYTES, cfg.max_put_bytes)
}

/// The configured host a request is checked against: the one its `Host`
/// names, or `S3_HOST` when it names none. In that case
/// [`host_refused`] answers before the signature is judged, so the
/// fallback is never what a request is accepted for. The value is the
/// configured name, never the request's text.
pub(super) fn signed_host<'a>(cfg: &'a BridgeConfig, req: &S3Request) -> &'a str {
    req.headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .and_then(|(_, value)| cfg.s3_host_for(value))
        .map_or(cfg.s3_host.as_str(), |(name, _)| name)
}

pub(super) fn policy_with(
    cfg: &BridgeConfig,
    host: &str,
    control_xml_bytes: usize,
    upload_bytes: u64,
) -> Result<Policy, S3Response> {
    Policy::new(
        host.to_owned(),
        cfg.region.clone(),
        Limits {
            target_bytes: TARGET_BYTES,
            control_xml_bytes,
            header_bytes: HEADER_BYTES,
            header_count: HEADER_COUNT,
            query_pairs: QUERY_PAIRS,
            upload_bytes,
            clock_skew_seconds: CLOCK_SKEW_SECS,
            presign_seconds: PRESIGN_SECS,
        },
    )
    .and_then(|policy| policy.with_region_aliases(&REGION_ALIASES))
    .map_err(|_| internal())
}

/// The answer to a header the service will not act on. It names the
/// header (in the message and, as S3 does for `NotImplemented`, in
/// `<Header>`), never its value.
pub(super) fn header_refused(refusal: &HeaderRefusal) -> S3Response {
    let header = refusal.header.as_str();
    let message = match refusal.code {
        ErrorCode::NotImplemented => {
            format!("The header '{header}' implies functionality that is not implemented.")
        }
        ErrorCode::InvalidStorageClass => {
            format!("The storage class you specified in '{header}' is not offered. Use STANDARD.")
        }
        ErrorCode::AccessControlListNotSupported => format!(
            "The header '{header}' asks for an ACL that is not supported. Objects are always \
             private; send 'private' or omit the header."
        ),
        ErrorCode::InvalidArgument if header == "x-amz-server-side-encryption" => format!(
            "The encryption method specified in '{header}' is not supported. Objects are \
             always encrypted at rest; send 'AES256' or omit the header."
        ),
        _ => format!("The value of the header '{header}' is not valid."),
    };
    let element = match refusal.code {
        ErrorCode::InvalidArgument => "ArgumentName",
        _ => "Header",
    };
    S3Response::error_with(
        refusal.code.status(),
        &format!("{:?}", refusal.code),
        &message,
        &[(element, header)],
    )
}

/// The answer to a `Host` that is none of the configured endpoints
/// (`S3_HOST` and `S3_HOSTS`), or `None` when it is one. The verifier refuses such a request whatever its
/// signature (a request is only good for the endpoint it was signed
/// for); this says why, before any key is looked up. The usual cause is
/// virtual-hosted-style addressing (`<bucket>.<endpoint>`), so that case
/// is named. The configured endpoint itself is not disclosed.
pub(super) fn host_refused(headers: &Headers, cfg: &BridgeConfig) -> Option<S3Response> {
    host_value_refused(headers.get("host")?, cfg)
}

pub(super) fn host_value_refused(host: &str, cfg: &BridgeConfig) -> Option<S3Response> {
    if cfg.s3_host_for(host).is_some() {
        return None;
    }
    let lower = host.to_ascii_lowercase();
    let virtual_hosted = cfg
        .all_s3_hosts()
        .any(|endpoint| lower.ends_with(&format!(".{}", endpoint.to_ascii_lowercase())));
    let message = if virtual_hosted {
        "Virtual-hosted-style requests are not supported. Use path-style addressing: \
         the bucket goes in the path, not in the host name."
    } else {
        "The Host header does not name this endpoint. Use the endpoint host name you were \
         given, with path-style addressing."
    };
    Some(S3Response::error_with(
        400,
        "InvalidRequest",
        message,
        &[("Header", "host")],
    ))
}

fn claimed_region(headers: &Headers, target: &Target) -> Option<String> {
    let credential = match headers.get("authorization") {
        Some(value) => value
            .split_once("Credential=")
            .map(|(_, rest)| rest.split(',').next().unwrap_or_default().to_owned())?,
        None => target
            .query()
            .iter()
            .find(|(k, _)| k == b"X-Amz-Credential")
            .and_then(|(_, v)| String::from_utf8(v.clone()).ok())?,
    };
    let region = credential.split('/').nth(2)?;
    (!region.is_empty()
        && region.len() <= 32
        && region
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    .then(|| region.to_owned())
}

/// The answer to a request the verifier refused. A scope for a region
/// this endpoint does not answer for is told which region to use, in
/// the words S3 uses; the configured region is no secret (HeadBucket
/// and GetBucketLocation report it).
pub(super) fn auth_refused(
    code: ErrorCode,
    policy: &Policy,
    headers: &Headers,
    target: &Target,
) -> S3Response {
    let expected = policy.region();
    let named = claimed_region(headers, target)
        .map(|r| format!("the region '{r}' is wrong; "))
        .unwrap_or_default();
    let message = match code {
        ErrorCode::AuthorizationHeaderMalformed => {
            format!("The authorization header is malformed; {named}expecting '{expected}'")
        }
        ErrorCode::AuthorizationQueryParametersError => {
            format!("Error parsing the X-Amz-Credential parameter; {named}expecting '{expected}'")
        }
        _ => return s3_error(code),
    };
    S3Response::error_with(
        code.status(),
        &format!("{code:?}"),
        &message,
        &[("Region", expected)],
    )
}

pub(super) struct Authed {
    pub policy: Policy,
    pub target: Target,
    pub headers: Headers,
    pub verified: VerifiedRequest,
    pub bucket: Option<Bucket>,
    /// Whether a replay of the recovery records is under way, as read
    /// with the authority of a write ([`authenticate_write_observed`]).
    /// `None`: not read ([`restore_gate_authed`] then asks).
    pub replaying: Option<bool>,
}

impl Authed {
    pub(super) fn object(&self) -> Result<(&Bucket, &str), S3Response> {
        match (&self.bucket, self.target.key.as_deref()) {
            (Some(bucket), Some(key)) if !key.is_empty() => Ok((bucket, key)),
            _ => Err(s3_error(ErrorCode::InvalidRequest)),
        }
    }
}

/// The one credential this request names, with what it may do to the
/// addressed bucket. An unknown, disabled or revoked key has no secret
/// (`InvalidAccessKeyId`, whatever the bucket); a missing bucket or grant
/// has no permission.
struct OneKey {
    akid: String,
    principal: String,
    secret: Option<Zeroizing<Vec<u8>>>,
    perm: Option<Perm>,
    foreign: bool,
    /// Set when `authorize` refused a bucket this key has no grant on.
    /// The verifier asks `authorize` only once the signature has
    /// verified, so this is only ever set for an authenticated caller.
    no_bucket: Cell<bool>,
}

impl Authority for OneKey {
    fn credential(&self, access_key: &str) -> Option<Credential<'_>> {
        let secret = self.secret.as_ref()?;
        (access_key == self.akid).then_some(Credential {
            secret: super::scope::signing_secret(access_key, secret)?,
            principal: &self.principal,
        })
    }

    fn authorize(&self, principal: &str, method: &str, target: &Target) -> bool {
        if principal != self.principal {
            return false;
        }
        if crate::entry::is_internal_key(&self.akid) && !internal_key_request(method, target) {
            return false;
        }
        if target.bucket.is_empty() {
            // The service root: any valid key may list its own buckets.
            return method == "GET";
        }
        match self.perm {
            // No grant comes first: to a key without one, a bucket of
            // another owner does not exist, as any other bucket it holds
            // no grant on.
            None => {
                self.no_bucket.set(true);
                false
            }
            // A grant across owners gives nothing: `AccessDenied`.
            Some(_) if self.foreign => false,
            Some(Perm::Rw) => true,
            Some(Perm::Ro) => matches!(method, "GET" | "HEAD"),
        }
    }
}

const VERIFIED_KEY_MS: i64 = 15 * 60 * 1000;
const VERIFIED_KEYS: usize = 1024;

/// A key whose signature this isolate verified: its wrapped secret, as
/// the catalogue held it then, and its principal. The secret stays
/// wrapped; it is unwrapped per request, like the catalogue's.
struct VerifiedKey {
    principal: String,
    secret_wrapped: Vec<u8>,
    kek_version: u32,
    until: i64,
}

thread_local! {
    /// Keys that verified here recently ([`remember_verified`]). A read
    /// whose signature holds under one is the only request whose object
    /// is looked up before the catalogue's key row is: the object part of
    /// a lookup never runs for a request whose signature was not checked.
    static VERIFIED: std::cell::RefCell<std::collections::HashMap<String, VerifiedKey>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

fn remember_verified(row: &AccessKeyRow, now: UnixMs) {
    VERIFIED.with(|keys| {
        let mut keys = keys.borrow_mut();
        if keys.len() >= VERIFIED_KEYS && !keys.contains_key(&row.access_key_id) {
            keys.clear();
        }
        keys.insert(
            row.access_key_id.clone(),
            VerifiedKey {
                principal: row.principal.clone(),
                secret_wrapped: row.secret_wrapped.clone(),
                kek_version: row.kek_version,
                until: now.0.saturating_add(VERIFIED_KEY_MS),
            },
        );
    });
}

/// The signature check alone, under one secret: authorization is judged
/// later, from the catalogue's rows.
struct SignedBy<'a> {
    akid: &'a str,
    principal: &'a str,
    secret: &'a [u8],
}

impl Authority for SignedBy<'_> {
    fn credential(&self, access_key: &str) -> Option<Credential<'_>> {
        (access_key == self.akid).then_some(Credential {
            secret: super::scope::signing_secret(access_key, self.secret)?,
            principal: self.principal,
        })
    }

    /// The grant, the owner and the key's state are the statement's to
    /// judge; the rule of an internal key, which it does not know, is
    /// judged here as [`OneKey`] judges it.
    fn authorize(&self, _principal: &str, method: &str, target: &Target) -> bool {
        !crate::entry::is_internal_key(self.akid) || internal_key_request(method, target)
    }
}

/// Whether `req` is signed by `akid` under the secret this isolate last
/// verified for it. (That a key is remembered shows only in the
/// microseconds of an unwrap and a signature check, as on `main` a key
/// that exists does.) False for a key it does not remember, or remembers
/// past [`VERIFIED_KEY_MS`].
fn signed_by_verified<K: Kek>(
    kek: &K,
    akid: &str,
    now: UnixMs,
    check: impl FnOnce(&SignedBy<'_>) -> bool,
) -> bool {
    let known = VERIFIED.with(|keys| {
        keys.borrow()
            .get(akid)
            .filter(|key| now.0 < key.until)
            .map(|key| {
                (
                    key.principal.clone(),
                    key.secret_wrapped.clone(),
                    key.kek_version,
                )
            })
    });
    let Some((principal, wrapped, kek_version)) = known else {
        return false;
    };
    let Ok(secret) = unwrap_secret(kek, kek_version, akid, &wrapped) else {
        return false;
    };
    check(&SignedBy {
        akid,
        principal: &principal,
        secret: &secret,
    })
}

/// Internal keys authorize only what the management plane presigns: a GET
/// or PUT of one object, and the calls of a multipart upload of one
/// object or a `DeleteObjects` of a bucket.
pub(super) fn internal_key_request(method: &str, target: &Target) -> bool {
    const PARAMS: [&[u8]; 6] = [
        b"X-Amz-Algorithm",
        b"X-Amz-Credential",
        b"X-Amz-Date",
        b"X-Amz-Expires",
        b"X-Amz-SignedHeaders",
        b"X-Amz-Signature",
    ];
    let query = target.query();
    // The verifier has already rejected duplicate names.
    let mut extra: Vec<&[u8]> = query
        .iter()
        .map(|(name, _)| name.as_slice())
        .filter(|name| !PARAMS.contains(name))
        .collect();
    extra.sort();
    let on_object = target.key.as_ref().is_some_and(|k| !k.is_empty());
    let shape = matches!(
        (method, on_object, extra.as_slice()),
        ("GET" | "PUT", true, [])
            | ("POST", true, [b"uploads"])
            | ("PUT", true, [b"partNumber", b"uploadId"])
            | ("POST" | "DELETE", true, [b"uploadId"])
            | ("POST", false, [b"delete"])
    );
    shape
        && query.len() == PARAMS.len() + extra.len()
        && query
            .iter()
            .find(|(name, _)| name == b"X-Amz-Expires")
            .and_then(|(_, value)| std::str::from_utf8(value).ok()?.parse::<u32>().ok())
            .is_some_and(|ttl| (1..=crate::entry::INTERNAL_PRESIGN_MAX_S).contains(&ttl))
}

/// The isolation rule of the S3 path: a key acts only on buckets whose
/// `owner` is the key's `principal`, whatever grants it holds. Both
/// values come from rows every request reads anyway (the key row and the
/// bucket row), so the rule costs no catalogue query. Legacy rows hold
/// the same value in both (`admin`) and pass as before.
pub(super) fn owned_by(bucket: &Bucket, principal: &str) -> bool {
    bucket.owner == principal
}

/// Managed S3 credentials get the same access denial for an absent bucket
/// and one outside their grants. Legacy credentials retain the 404.
pub(super) fn ungranted_bucket(entry: Entry, access_key_id: &str, principal: &str) -> ErrorCode {
    #[cfg(feature = "tenancy-catalogue")]
    if entry == Entry::S3
        && (access_key_id.starts_with(crate::entry::S3_KEY_PREFIX)
            || access_key_id.starts_with(crate::entry::SCOPED_KEY_PREFIX))
        && crate::tenancy::valid_tenant_id(principal)
    {
        return ErrorCode::AccessDenied;
    }
    let _ = (entry, access_key_id, principal);
    ErrorCode::NoSuchBucket
}

/// The access key id the request claims, from the `Authorization` header
/// or a presigned query. Only used to look the key up; the verifier
/// parses the credential strictly.
fn claimed_key(headers: &Headers, target: &Target) -> Option<String> {
    let credential = match headers.get("authorization") {
        Some(value) => value
            .split_once("Credential=")
            .map(|(_, rest)| rest.to_owned())?,
        None => target
            .query()
            .iter()
            .find(|(k, _)| k == b"X-Amz-Credential")
            .and_then(|(_, v)| String::from_utf8(v.clone()).ok())?,
    };
    let akid = credential.split(['/', ',']).next()?.trim();
    (!akid.is_empty()).then(|| akid.to_owned())
}

/// Authenticates and authorizes from the request line and headers only.
/// The body is never touched. A key with no usable row is
/// `InvalidAccessKeyId` for every bucket.
///
/// A bucket that does not exist and one the key holds no grant on are
/// indistinguishable, to everyone: a caller that did not authenticate
/// gets the authentication error and learns nothing of the bucket, and
/// one that did gets the same error for both (see [`ungranted_bucket`]).
/// No key can probe for the names of buckets it has no grant on.
/// A key that holds a grant too weak for
/// the operation (read-only, on a write) is `AccessDenied`, and so is a
/// key whose grant names a bucket of another owner ([`owned_by`]): only
/// a stale or forged grant row gets there, and it gives no access.
///
/// This form is for a request whose failure is not observed; see
/// [`authenticate_observed`].
/// Authenticates `req`. A refusal marks the auth stage on `observed`,
/// with the port error behind it when there was one (a catalogue read,
/// a revocation head, a key unwrap).
pub(super) async fn authenticate_observed<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    observed: &mut RequestObservation,
) -> Result<Authed, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    authenticate_read_observed(bridge, req, None, observed).await
}

/// [`authenticate_observed`] of a request that writes: the replay flag
/// ([`Catalog::restore_pending`]) is read in the same catalogue statement
/// as the authority and kept in [`Authed::replaying`], for
/// [`restore_gate_authed`].
pub(super) async fn authenticate_write_observed<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    observed: &mut RequestObservation,
) -> Result<Authed, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    authenticate_ask(bridge, req, None, true, observed).await
}

pub(super) struct ReadAsk {
    pub head: bool,
    pub max_len: u64,
    pub found: Option<crate::types::Result<LiveRead>>,
}

pub(super) async fn authenticate_read_observed<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    read: Option<&mut ReadAsk>,
    observed: &mut RequestObservation,
) -> Result<Authed, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    authenticate_ask(bridge, req, read, false, observed).await
}

async fn authenticate_ask<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    read: Option<&mut ReadAsk>,
    write: bool,
    observed: &mut RequestObservation,
) -> Result<Authed, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let fault = Cell::new(None);
    let authed = authenticate_inner(bridge, req, &fault, read, write).await;
    match &authed {
        Ok(auth) => {
            observed.record_principal(&auth.verified.principal);
            observed.record_bucket(&auth.target.bucket);
        }
        Err(_) => match fault.get() {
            Some(fault) => observed.mark_fault(Stage::Auth, fault),
            None => observed.mark_stage(Stage::Auth),
        },
    }
    authed
}

pub(super) fn noted_internal(fault: &Cell<Option<Fault>>, error: &BridgeError) -> S3Response {
    fault.set(Some(Fault::of(error)));
    internal()
}

pub(super) fn noted(fault: &Cell<Option<Fault>>, error: BridgeError) -> S3Response {
    fault.set(Some(Fault::of(&error)));
    catalog_error(error)
}

async fn authenticate_inner<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    fault: &Cell<Option<Fault>>,
    mut read: Option<&mut ReadAsk>,
    write: bool,
) -> Result<Authed, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let policy = policy(&bridge.cfg, signed_host(&bridge.cfg, req))?;
    let target = Target::parse(&req.raw_target, &policy).map_err(s3_error);
    let fields: Vec<(&str, &str)> = req
        .headers
        .iter()
        .filter(|(n, _)| !crate::entry::dropped_header(n))
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    let headers = Headers::new(&fields, &policy).map_err(s3_error);
    // Refusals that name their cause. Neither reads anything but the
    // request itself and the configuration. The host comes before the
    // path is judged: on a virtual-hosted request the first segment is a
    // key, and "not a bucket name" would name the wrong mistake.
    if let Ok(headers) = &headers {
        if let Some(resp) = host_refused(headers, &bridge.cfg) {
            return Err(resp);
        }
    }
    let target = target?;
    let headers = headers?;
    headers.check_features().map_err(|refusal| {
        if refusal.code == ErrorCode::NotImplemented {
            fault.set(Some(Fault::named("UnsupportedHeader")));
        }
        header_refused(&refusal)
    })?;

    // The entry point admits one kind of key (`crate::entry`): a key of
    // the other kind is looked up as if it did not exist.
    let entry = Entry::of(&req.headers);
    let claimed = claimed_key(&headers, &target);
    // A presigned URI can carry a decoded NUL, which a catalogue text
    // parameter cannot. Leave all other identifiers to the verifier.
    if claimed.as_deref().is_some_and(|akid| akid.contains('\0')) {
        let code = if headers.get("authorization").is_some() {
            ErrorCode::AuthorizationHeaderMalformed
        } else {
            ErrorCode::AuthorizationQueryParametersError
        };
        return Err(auth_refused(code, &policy, &headers, &target));
    }
    let mut authority = OneKey {
        akid: claimed
            .filter(|akid| entry.admits(akid))
            .unwrap_or_default(),
        principal: String::new(),
        secret: None,
        perm: None,
        foreign: false,
        no_bucket: Cell::new(false),
    };
    let mut bucket = None;
    let mut verified_row = None;
    let mut replaying = None;
    if !authority.akid.is_empty() {
        // Under maintenance the catalogue may be a restored copy that
        // still holds a key revoked after it was taken, until the first
        // replay step deletes it; reads are served meanwhile. Its
        // revocation record is the authority then (one head per request,
        // in this mode only). In this mode the key is read once and alone,
        // its record checked, and only that row authenticates: the bucket
        // and grant follow it in turn. Multipart refuses every request
        // earlier.
        let found = if bridge.cfg.maintenance == Maintenance::Restore {
            let key = bridge
                .catalog
                .access_key(&authority.akid)
                .await
                .map_err(|e| noted(fault, e))?
                .filter(|row| row.status == KeyStatus::Active);
            let key = match key {
                Some(row) => {
                    let revoked = revocation_recorded(&bridge.safety, &row.access_key_id)
                        .await
                        .map_err(|e| noted_internal(fault, &e))?;
                    (!revoked).then_some(row)
                }
                None => None,
            };
            let bucket = match &key {
                Some(_) if !target.bucket.is_empty() => bridge
                    .catalog
                    .bucket_by_name(&target.bucket)
                    .await
                    .map_err(|e| noted(fault, e))?,
                _ => None,
            };
            let perm = match &bucket {
                Some(b) => bridge
                    .catalog
                    .grant(&authority.akid, &b.id)
                    .await
                    .map_err(|e| noted(fault, e))?,
                None => None,
            };
            crate::ports::Authority { key, bucket, perm }
        } else {
            // The key, the bucket and the grant in one catalogue read. Each
            // part is used exactly as the lookup in turn would have
            // answered it. A read signed under a secret this isolate
            // verified asks for its object in the same statement; any
            // other request reads its object only once it is judged, so
            // nothing of an object is read for a signature not checked.
            // What is wrong with the object is answered only once the
            // request is judged.
            let key = target.key.as_deref().filter(|key| !key.is_empty());
            let signed = key.is_some()
                && read.is_some()
                && signed_by_verified(&bridge.kek, &authority.akid, bridge.clock.now(), |by| {
                    // Do not fetch a peer object's metadata even speculatively.
                    // Check the fresh row and bucket id again after the lookup.
                    if by.akid.starts_with(crate::entry::SCOPED_KEY_PREFIX)
                        && super::scope::allowed_bucket(
                            by.secret,
                            req,
                            &target,
                            &headers,
                            bridge.clock.now(),
                        )
                        .is_err()
                    {
                        return false;
                    }
                    verify(
                        req.method.as_str(),
                        &target,
                        &headers,
                        true,
                        bridge.clock.now().secs().0,
                        &policy,
                        by,
                    )
                    .is_ok()
                });
            match (read.as_deref_mut().filter(|_| signed), key) {
                (Some(read), Some(key)) => {
                    let q = ReadQuery {
                        key,
                        window: match read.head {
                            true => ReadWindow::Nothing,
                            false => window_hint(headers.get("range")),
                        },
                        max_len: read.max_len,
                    };
                    let found = bridge
                        .catalog
                        .read_lookup(&authority.akid, &target.bucket, &q)
                        .await
                        .map_err(|e| noted(fault, e))?;
                    read.found = found.live;
                    found.authority
                }
                // A write reads the replay flag with its authority. It is
                // judged only once the request is ([`restore_gate_authed`]).
                _ if write => {
                    let (found, flag) = bridge
                        .catalog
                        .write_authority(&authority.akid, &target.bucket)
                        .await
                        .map_err(|e| noted(fault, e))?;
                    replaying = Some(flag);
                    found
                }
                _ => bridge
                    .catalog
                    .authority(&authority.akid, &target.bucket)
                    .await
                    .map_err(|e| noted(fault, e))?,
            }
        };
        let row = found
            .key
            .filter(|row| row.status == KeyStatus::Active && row.access_key_id == authority.akid);
        if let Some(row) = row {
            verified_row = Some(row.clone());
            let secret = unwrap_secret(
                &bridge.kek,
                row.kek_version,
                &row.access_key_id,
                &row.secret_wrapped,
            )
            .map_err(|e| noted_internal(fault, &e))?;
            authority.principal = row.principal;
            authority.secret = Some(secret);
            if !target.bucket.is_empty() {
                bucket = found.bucket.filter(|b| b.name == target.bucket);
            }
            if let Some(b) = &bucket {
                authority.foreign = !owned_by(b, &authority.principal);
                authority.perm = found.perm;
            }
        }
    }

    // Transport was checked at ingress; plain HTTP never reaches a handler
    // outside the dev override.
    let verified = verify(
        req.method.as_str(),
        &target,
        &headers,
        true,
        bridge.clock.now().secs().0,
        &policy,
        &authority,
    )
    .map_err(|code| {
        if code == ErrorCode::AccessDenied && authority.no_bucket.get() {
            // The signature verified; the key has no grant on a bucket
            // of this name, whether or not one exists.
            s3_error(ungranted_bucket(
                entry,
                &authority.akid,
                &authority.principal,
            ))
        } else {
            auth_refused(code, &policy, &headers, &target)
        }
    })?;
    if authority.akid.starts_with(crate::entry::SCOPED_KEY_PREFIX) {
        super::scope::check(
            authority.secret.as_deref().ok_or_else(internal)?,
            bucket.as_ref(),
            req,
            &target,
            &headers,
            bridge.clock.now(),
        )
        .map_err(s3_error)?;
    }
    // Only the row the signature verified under is remembered.
    if let Some(row) = &verified_row {
        remember_verified(row, bridge.clock.now());
    }
    if !target.bucket.is_empty() && bucket.is_none() {
        return Err(s3_error(ErrorCode::NoSuchBucket));
    }
    // Once the signature is judged, the object and the extents of its
    // range come in one statement; without an answer the plan reads as
    // before, and the statement's own gate refuses a key revoked since.
    if let (Some(read), Some(key), Some(row)) = (read, target.key.as_deref(), &verified_row) {
        let cold = read.found.is_none()
            && !read.head
            && !key.is_empty()
            && !authority.foreign
            && bucket.is_some()
            && bridge.cfg.maintenance != Maintenance::Restore
            && matches!(super::versioning::requested_version(&target), Ok(None));
        if cold {
            let q = ReadQuery {
                key,
                window: window_hint(headers.get("range")),
                max_len: read.max_len,
            };
            if let Ok(found) = bridge
                .catalog
                .read_lookup(&row.access_key_id, &target.bucket, &q)
                .await
            {
                read.found = found.live;
            }
        }
    }
    Ok(Authed {
        policy,
        target,
        headers,
        verified,
        bucket,
        replaying,
    })
}

/// The plaintext a `Range` header is expected to select, for the lookup
/// that reads the extents together with the object. Only a guess: the
/// header is judged by `plan_read` against the object, and extents that
/// turn out not to cover the range served are read again. Without a
/// header, or with one that is not a single plain range, the whole
/// object.
pub(super) fn window_hint(range: Option<&str>) -> ReadWindow {
    let all = ReadWindow::Span {
        start: 0,
        end: u64::MAX,
    };
    let Some(spec) = range.and_then(|r| r.trim().strip_prefix("bytes=")) else {
        return all;
    };
    let Some((first, last)) = spec.trim().split_once('-') else {
        return all;
    };
    let (first, last) = (first.trim(), last.trim());
    match (first.parse::<u64>(), last.parse::<u64>()) {
        (Ok(start), Ok(last)) => ReadWindow::Span {
            start,
            end: last.saturating_add(1),
        },
        (Ok(start), Err(_)) if last.is_empty() => ReadWindow::Span {
            start,
            end: u64::MAX,
        },
        (Err(_), Ok(len)) if first.is_empty() => ReadWindow::Tail { len },
        _ => all,
    }
}

/// The condition a write request names, if any. Understood are
/// `If-None-Match: *` and `If-Match` with `*` or one strong ETag, quoted
/// or bare. Everything else is `501 NotImplemented`: a date condition,
/// both headers at once, `If-None-Match` with an ETag, a list of ETags, a
/// weak one. A header that is not understood is refused, never ignored.
pub(super) fn precondition(headers: &Headers) -> Result<Option<Precondition>, S3Response> {
    let refused = || S3Response::not_implemented();
    if headers.get("if-modified-since").is_some() || headers.get("if-unmodified-since").is_some() {
        return Err(refused());
    }
    match (headers.get("if-none-match"), headers.get("if-match")) {
        (None, None) => Ok(None),
        (Some(none), None) if none.trim() == "*" => Ok(Some(Precondition::Absent)),
        (None, Some(tag)) => {
            let tag = tag.trim();
            if tag == "*" {
                return Ok(Some(Precondition::Exists));
            }
            let bare = tag
                .strip_prefix('"')
                .and_then(|t| t.strip_suffix('"'))
                .unwrap_or(tag);
            let opaque = !bare.is_empty()
                && bare
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b',');
            if !opaque {
                return Err(refused());
            }
            Ok(Some(Precondition::Etag(format!("\"{bare}\""))))
        }
        _ => Err(refused()),
    }
}

pub(super) fn precondition_error(e: PreconditionError) -> S3Response {
    s3_error(match e {
        PreconditionError::Failed => ErrorCode::PreconditionFailed,
        PreconditionError::NoSuchKey => ErrorCode::NoSuchKey,
    })
}

/// Judges `condition` against the live object of the key as the
/// catalogue has it now. A write is refused on this answer; it is never
/// accepted on it, only by the guard of its batch.
pub(super) async fn check_precondition<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &BucketId,
    key: &str,
    condition: &Precondition,
) -> Result<(), S3Response> {
    let live = bridge
        .catalog
        .live_generation(bucket, key)
        .await
        .map_err(catalog_error)?;
    condition
        .check(live.as_ref().map(|g| g.etag.as_str()))
        .map_err(precondition_error)
}

pub(super) fn mark_noted(
    observed: &mut RequestObservation,
    stage: Stage,
    fault: &Cell<Option<Fault>>,
) {
    match fault.get() {
        Some(fault) => observed.mark_fault(stage, fault),
        None => observed.mark_stage(stage),
    }
}

pub(super) async fn check_precondition_observed<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &BucketId,
    key: &str,
    condition: &Precondition,
    observed: &mut RequestObservation,
) -> Result<(), S3Response> {
    let live = match bridge.catalog.live_generation(bucket, key).await {
        Ok(live) => live,
        Err(error) => {
            observed.mark_error(Stage::Lookup, &error);
            return Err(catalog_error(error));
        }
    };
    condition
        .check(live.as_ref().map(|g| g.etag.as_str()))
        .map_err(precondition_error)
        .inspect_err(observed.on_error(Stage::Lookup))
}

/// The step of a conditional write between choosing the id `id` and
/// storing the recovery record under it: raises the floor of the key to
/// `id`, then judges the condition. Nothing for an unconditional write.
///
/// From the raise on, whatever is published or deleted on the key takes
/// an id above `id`. So:
/// - a condition that fails here is answered before any record exists:
///   a refused conditional write leaves nothing for a replay to publish;
/// - a record is stored only for a condition that held at this point. If
///   its batch is refused all the same, the key changed after the raise:
///   the record of that change sorts above this one, and a replay puts it
///   on top, should this record outlive its removal.
///
/// The batch judges the condition again, in its own guard
/// (`Catalog::commit_generation`): that one decides what is published.
pub(super) async fn hold_precondition<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &BucketId,
    key: &str,
    id: &GenerationId,
    condition: Option<&Precondition>,
    observed: &mut RequestObservation,
) -> Result<(), S3Response> {
    let Some(condition) = condition else {
        return Ok(());
    };
    // Not marked as a generation record: none is stored yet, and
    // `write_generation` raises the floor again when one is.
    bridge
        .catalog
        .raise_floor(bucket, key, id, false)
        .await
        .inspect_err(observed.on_error(Stage::Commit))
        .map_err(catalog_error)?;
    check_precondition_observed(bridge, bucket, key, condition, observed).await
}

pub(super) fn conditional_gate(
    cfg: &BridgeConfig,
    headers: &Headers,
    bucket: &Bucket,
) -> Result<Option<Precondition>, S3Response> {
    let condition = precondition(headers)?;
    open_gate(cfg, bucket)?;
    Ok(condition)
}

/// The gates every mutation passes after authentication and before its
/// body is read or anything is stored:
/// - a conditional header is `501 NotImplemented`, never ignored (the
///   requests that honour one pass [`conditional_gate`] instead);
/// - a catalogue restore in progress is `503`;
/// - PutObject, CopyObject (the same request shape) and DeleteObject on a
///   non-disposable bucket are refused while `REAL_DATA_READY` is false
///   (it is true now that a lost catalogue can be rebuilt). The multipart
///   routes do not pass this gate, so the constant alone does not make an
///   existing real bucket read-only.
pub(super) fn mutation_gate(
    cfg: &BridgeConfig,
    headers: &Headers,
    bucket: &Bucket,
) -> Result<(), S3Response> {
    if CONDITIONAL_HEADERS.iter().any(|h| headers.get(h).is_some()) {
        return Err(S3Response::not_implemented());
    }
    open_gate(cfg, bucket)
}

fn open_gate(cfg: &BridgeConfig, bucket: &Bucket) -> Result<(), S3Response> {
    if cfg.maintenance == Maintenance::Restore {
        return Err(writes_refused());
    }
    if !REAL_DATA_READY && !bucket.disposable {
        return Err(s3_error(ErrorCode::AccessDenied));
    }
    Ok(())
}

pub(super) fn serialize_metadata(meta: &UploadMetadata, user: bool) -> serde_json::Result<String> {
    struct MetadataHeaders<'a> {
        meta: &'a UploadMetadata,
        user: bool,
    }

    impl Serialize for MetadataHeaders<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            // The input is already sorted by name. Filter it without building
            // a second map or changing the JSON key order.
            serializer.collect_map(
                self.meta
                    .headers
                    .iter()
                    .filter(|(name, _)| name.starts_with("x-amz-meta-") == self.user),
            )
        }
    }

    serde_json::to_string(&MetadataHeaders { meta, user })
}

/// `(content_json, user_meta_json)` for a generation or upload row: two
/// JSON objects of lowercase header name to value. The first holds the
/// standard content headers, the second the `x-amz-meta-*` headers.
pub(super) fn metadata_json(meta: &UploadMetadata) -> (String, String) {
    let json = |user| serialize_metadata(meta, user).unwrap_or_else(|_| "{}".into());
    (json(false), json(true))
}

pub(super) fn stored_headers(g: &GenerationRow) -> Option<Vec<(String, String)>> {
    let mut out: BTreeMap<String, String> = serde_json::from_str(&g.content_json).ok()?;
    let user: BTreeMap<String, String> = serde_json::from_str(&g.user_meta_json).ok()?;
    out.extend(user);
    Some(out.into_iter().collect())
}

pub(super) fn checksum_json(algorithm: ChecksumAlgorithm, value: &str) -> String {
    serde_json::json!({ "algorithm": algorithm.name(), "type": "FULL_OBJECT", "value": value })
        .to_string()
}

pub(super) fn stored_checksum(g: &GenerationRow) -> Option<StoredChecksum> {
    parse_stored_checksum(g.checksum_json.as_deref()?)
}

pub(super) fn parse_stored_checksum(json: &str) -> Option<StoredChecksum> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let algorithm = ChecksumAlgorithm::from_name(v.get("algorithm")?.as_str()?)?;
    let value = v.get("value")?.as_str()?;
    match (v.get("type")?.as_str()?, algorithm) {
        ("FULL_OBJECT", _) => StoredChecksum::full(algorithm, value.to_owned()).ok(),
        ("COMPOSITE", ChecksumAlgorithm::Sha256) => {
            StoredChecksum::composite_sha256_from_value(value.to_owned()).ok()
        }
        _ => None,
    }
}

/// Removes the recovery record of a generation whose publication the
/// catalogue refused. The record of a published generation is never
/// removed: if a row exists under the id after all (the refusal says it
/// cannot), the record stays.
///
/// The delete is tried [`DISCARD_ATTEMPTS`] times. A record that is
/// still there after that replays as an object nobody was told exists:
/// never a lost one.
pub(crate) async fn discard_refused<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    generation: &GenerationRow,
    refused: Unpublished,
) -> crate::types::Result<()> {
    discard_unless_present(bridge, generation, refused)
        .await
        .map(|_| ())
}

/// [`discard_refused`], and whether the record is gone: `false` when a
/// row exists under the id and the record was kept for it.
pub(super) async fn discard_unless_present<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    generation: &GenerationRow,
    refused: Unpublished,
) -> crate::types::Result<bool> {
    let mut last = Ok(false);
    for _ in 0..DISCARD_ATTEMPTS {
        last = match bridge.catalog.replay_probe(generation).await {
            Ok(ReplayProbe::Present) => return Ok(false),
            Ok(_) => discard_generation(&bridge.safety, &refused)
                .await
                .map(|()| true),
            Err(e) => Err(e),
        };
        if last.is_ok() {
            break;
        }
    }
    last
}

/// [`discard_refused`] for a write that goes on to another attempt or
/// to an answer. A record that cannot be removed ends the request with
/// `500`. For a conditional write so does a record that was kept
/// because a row exists under its id: the write may then be published
/// (a replay read its record), and the request must neither say that it
/// was refused nor publish it a second time.
pub(super) async fn discard_before_retry<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    generation: &GenerationRow,
    refused: Unpublished,
    conditional: bool,
    observed: &mut RequestObservation,
) -> Result<(), S3Response> {
    match discard_unless_present(bridge, generation, refused).await {
        Ok(true) => Ok(()),
        Ok(false) if !conditional => Ok(()),
        Ok(false) => {
            observed.mark_fault(Stage::Commit, Fault::named("RecordKept"));
            Err(internal())
        }
        Err(error) => {
            observed.mark_error(discard_failure(&error), &error);
            Err(internal())
        }
    }
}

pub(super) fn discard_failure(error: &crate::types::BridgeError) -> Stage {
    match error {
        crate::types::BridgeError::Sql(_) => Stage::Lookup,
        _ => Stage::storage(error),
    }
}

pub(super) async fn discard_quota_refusal<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    generation: &GenerationRow,
    record: Unpublished,
    observed: &mut RequestObservation,
) -> Result<(), S3Response> {
    let fence = record.quota_fence().ok_or_else(internal)?;
    let check = || bridge.catalog.check_quota_replay_fence(fence);
    check()
        .await
        .inspect_err(observed.on_error(Stage::Commit))
        .map_err(|_| internal())?;
    discard_before_retry(bridge, generation, record, true, observed).await?;
    // Replay could have read the record before the delete and already
    // finished. Confirm the run itself stayed the same before acknowledging the refusal.
    check()
        .await
        .inspect_err(observed.on_error(Stage::Commit))
        .map_err(|_| internal())
}

pub(super) fn quota_refused(reason: crate::types::CustomerQuotaRefusal) -> S3Response {
    use crate::types::CustomerQuotaRefusal;

    match reason {
        CustomerQuotaRefusal::BucketLimit => S3Response::error(
            403,
            "BucketQuotaExceeded",
            "The account bucket quota has been reached.",
        ),
        CustomerQuotaRefusal::StorageLimit => S3Response::error(
            403,
            "StorageQuotaExceeded",
            "The account storage quota has been reached.",
        ),
        CustomerQuotaRefusal::UsageNotReady => {
            let mut response = S3Response::error(
                503,
                "ServiceUnavailable",
                "Writes are unavailable while storage usage is being verified. Please try again later.",
            );
            response.headers.push(("retry-after".into(), "30".into()));
            response
        }
    }
}

const DISCARD_ATTEMPTS: usize = 3;

/// Refuses a mutation while a replay of the recovery records is under
/// way: the catalogue then holds only a part of them, and a write could
/// be published under an id that a record still to come overrides.
/// `MAINTENANCE=restore` refuses the same requests earlier; this one
/// still holds when maintenance is switched off before the replay ended.
pub(super) async fn restore_gate<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
) -> Result<(), S3Response> {
    match bridge.catalog.restore_pending().await {
        Ok(false) => Ok(()),
        Ok(true) => Err(writes_refused()),
        Err(error) => Err(catalog_error(error)),
    }
}

pub(super) async fn restore_gate_observed<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    observed: &mut RequestObservation,
) -> Result<(), S3Response> {
    match bridge.catalog.restore_pending().await {
        Ok(false) => Ok(()),
        Ok(true) => {
            observed.mark_fault(Stage::Other, Fault::named("RestorePending"));
            Err(writes_refused())
        }
        Err(error) => {
            observed.mark_error(Stage::Lookup, &error);
            Err(catalog_error(error))
        }
    }
}

pub(super) async fn restore_gate_authed<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    authed: &Authed,
    observed: &mut RequestObservation,
) -> Result<(), S3Response> {
    match authed.replaying {
        Some(false) => Ok(()),
        Some(true) => {
            observed.mark_fault(Stage::Other, Fault::named("RestorePending"));
            Err(writes_refused())
        }
        None => restore_gate_observed(bridge, observed).await,
    }
}

const JOB_BATCH: usize = 100;

/// Sends the post job of each of `extents`: the rows a publication of
/// `generation` has just inserted, marked as sent at its `now`.
///
/// The outbox rows are the durable obligation; the queue messages are
/// only a wake-up. If a send fails, the marks are taken back (all of
/// them: which jobs of a failed batch were taken is not known, and a
/// second job for a row costs one empty claim), so the next dispatcher
/// run sends the jobs. A message lost after it was taken, or a mark
/// that could not be taken back, is made up for by the dispatcher when
/// the mark has aged.
pub(super) async fn send_post_jobs<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    generation: &GenerationId,
    extents: Vec<ExtentId>,
    now: UnixMs,
) where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let post = |extent: ExtentId| Job::Extent {
        v: JOB_VERSION,
        extent,
        generation: generation.clone(),
        stage: OutboxStage::Post,
    };
    let jobs: Vec<Job> = extents
        .chunks(bridge.cfg.post_batch_size)
        .map(|group| {
            let (first, rest) = group.split_first().expect("nonempty chunk");
            if rest.is_empty() {
                return post(first.clone());
            }
            Job::Wake {
                v: JOB_VERSION,
                extent: first.clone(),
                generation: generation.clone(),
                stage: OutboxStage::Post,
                at: now,
                additional_extents: rest.to_vec(),
            }
        })
        .collect();
    let mut refused = false;
    match &jobs[..] {
        [job] => refused = bridge.jobs.send(job, 0).await.is_err(),
        jobs => {
            for batch in jobs.chunks(JOB_BATCH) {
                refused |= bridge.jobs.send_many(batch).await.is_err();
            }
        }
    }
    if refused {
        let jobs: Vec<Job> = extents.into_iter().map(post).collect();
        let _ = bridge.catalog.unmark_sent(&jobs, now).await;
    }
}

pub(super) async fn send_post_jobs_compact<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    generation: &GenerationId,
    extents: &crate::types::CompactIds,
    now: UnixMs,
) where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let total = extents.len();
    if total == 0 {
        return;
    }
    let group_size = bridge.cfg.post_batch_size.max(1);
    let total_jobs = total.div_ceil(group_size);
    let mut batch: Vec<Job> = Vec::with_capacity(JOB_BATCH.min(total_jobs));
    let mut refused = false;
    let mut pos = 0usize;
    while pos < total {
        let end = (pos + group_size).min(total);
        let first = ExtentId::new(extents.get(pos).unwrap_or(""));
        let job = if end - pos == 1 {
            Job::Extent {
                v: JOB_VERSION,
                extent: first,
                generation: generation.clone(),
                stage: OutboxStage::Post,
            }
        } else {
            let mut rest = Vec::with_capacity(end - pos - 1);
            for i in pos + 1..end {
                rest.push(ExtentId::new(extents.get(i).unwrap_or("")));
            }
            Job::Wake {
                v: JOB_VERSION,
                extent: first,
                generation: generation.clone(),
                stage: OutboxStage::Post,
                at: now,
                additional_extents: rest,
            }
        };
        batch.push(job);
        pos = end;
        if batch.len() == JOB_BATCH || pos == total {
            if total_jobs == 1 {
                refused |= bridge.jobs.send(&batch[0], 0).await.is_err();
            } else {
                refused |= bridge.jobs.send_many(&batch).await.is_err();
            }
            batch.clear();
        }
    }
    if refused {
        let mut unmark = Vec::with_capacity(JOB_BATCH);
        for i in 0..total {
            unmark.push(Job::Extent {
                v: JOB_VERSION,
                extent: ExtentId::new(extents.get(i).unwrap_or("")),
                generation: generation.clone(),
                stage: OutboxStage::Post,
            });
            if unmark.len() == JOB_BATCH || i + 1 == total {
                let _ = bridge.catalog.unmark_sent(&unmark, now).await;
                unmark.clear();
            }
        }
    }
}

/// Stores one upload body as one extent in the safety store **while the
/// body arrives**: each chunk is decoded, sealed and handed to the store
/// as it comes, so sealing runs beside the store's write instead of
/// before it, and only a window of the body is in memory (charge
/// [`crate::ingress::ByteBudget::charge_stream`] first).
///
/// What holds, as for a body that is read whole and then stored:
///
/// - **No blob for a refused body.** The stream's final chunk leaves
///   only after the validator accepted the whole body
///   ([`seal_upload`]), and the store keeps nothing of a stream that did
///   not end whole ([`BlobStore::put_stream`]). The refusal is answered
///   as it would be before any byte was stored.
/// - **The stored copy is checked before anything names it.** The store
///   cannot be told the digest up front, so its own size and MD5 of what
///   it holds are compared with what was sealed. If they differ the
///   answer is `500` and the blob stays an unreferenced orphan, as after
///   a failed catalogue write: a handler never deletes from the safety
///   store.
/// - **One attempt.** A store that fails ends the request with `500`
///   and the client sends the body again.
///
/// The extent `blob` names must be newly minted (see [`ExtentSealer`]).
/// `charge` is the one taken for this body.
#[allow(clippy::too_many_arguments)]
pub(super) async fn store_streamed<B: BlobStore>(
    safety: &B,
    body: Body,
    lengths: UploadLengths,
    validator: UploadValidator,
    bdk: &DataKey,
    blob: StreamMeta<'_>,
    charge: &Charge,
    observed: &mut RequestObservation,
) -> Result<SealedUpload, UploadReadError> {
    let sealer = ExtentSealer::begin(
        bdk,
        blob.bucket,
        blob.extent,
        lengths.decoded,
        &mut SystemRng,
    )
    .map_err(|_| IngressError::Internal)?;
    let cipher_size = sealer.cipher_size();
    let (stream, seal) = seal_upload(body, lengths, validator, sealer, charge)?;
    let receipt = safety
        .put_stream(&blob.extent.safety_key(), cipher_size, stream, &blob)
        .await;
    let fault = match (receipt, seal.outcome()) {
        (_, Err(Some(refused))) => {
            if refused == UploadReadError::Ingress(IngressError::Internal) {
                observed.mark_fault(Stage::Other, Fault::named("SealInternal"));
            }
            return Err(refused);
        }
        (Ok(receipt), Ok(upload))
            if receipt.size == upload.sealed.cipher_size
                && receipt.md5 == upload.sealed.cipher_md5 =>
        {
            return Ok(upload);
        }
        (Err(error), _) => Fault::of(&error),
        (Ok(_), Err(None)) => Fault::named("StoreStoppedReading"),
        (Ok(receipt), Ok(upload)) if receipt.size != upload.sealed.cipher_size => {
            Fault::named("StoredSizeMismatch")
        }
        (Ok(_), Ok(_)) => Fault::named("StoredMd5Mismatch"),
    };
    observed.mark_fault(Stage::R2, fault);
    Err(IngressError::Internal.into())
}
