//! Multipart uploads: Create, UploadPart, Complete, Abort.
//!
//! Every call authenticates from headers only, then addresses the upload
//! through an [`UploadTarget`] built from the *authorized* request target:
//! the bucket the signature was checked for, the decoded key and the
//! upload id. The catalogue filters on all three, so an id presented under
//! another bucket or key is an unknown upload (`NoSuchUpload`). The id is
//! never an authorization boundary.
//!
//! - **Create** stores the upload row (state `open`, revision 0) with the
//!   object metadata of the request.
//! - **UploadPart** seals the body like a single PUT into a fresh extent,
//!   stores the ciphertext in the safety store while the body arrives
//!   and records it as a staged part once the store holds all of it. A
//!   refused body leaves no blob and no part. A body above one extent is
//!   stored as slices, like a PutObject
//!   of that length, and the part is the list of their extents. Nothing
//!   is posted before Complete. A part copied from an object is read and
//!   sealed the same way, a window at a time, if R2 has its source.
//! - **Complete** validates the listed parts against the upload as read at
//!   revision `R` and publishes their extents, in part order and body
//!   order, in one guarded batch pinned to `R`. An upload that holds
//!   more extents than one object may have is refused and stays open.
//!   The stored receipt makes a retry return the same ETag without
//!   publishing again.
//! - **Abort** closes the upload; its part extents go to garbage
//!   collection.
//!
//! Conditional headers are refused with `501 NotImplemented`, never
//! ignored. UploadPart verifies checksums in headers and aws-chunked
//! trailers. It records validated SHA-256 alongside the part's ETag.
//! Complete publishes the SHA-256 composite of the selected parts when
//! all of them have SHA-256 evidence, and saves it in the retry receipt.

use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::{
    copy_part_response, parse_complete, CommitResult, MultipartChecksum, PartEvidence,
    UploadMetadata,
};
use velmora_s3_proto::{
    verify, Authority, ChecksumAlgorithm, Credential, ErrorCode, Headers, Limits,
    PartUploadValidator, Policy, StoredChecksum, Target, UploadValidator, VerifiedRequest,
};
use zeroize::Zeroizing;

use crate::config::{BridgeConfig, Maintenance};
use crate::crypto::HEADER_LEN;

use crate::config::SINGLE_RECORD_EXTENTS;
use crate::crypto::{seal_extent, unwrap_bdk, WrappedKey};
use crate::ingress::{
    body_is_empty, declared_length, part_stream_charge, read_upload, upload_lengths,
    upload_part_lengths, IngressError, SealedUpload, UploadLengths, UploadReadError,
};
use crate::intents::WRITER_MAX_AGE_MS;
use crate::keepalive::{Deferred, XML_DECLARATION};
use crate::metrics::{FailureStage as Stage, Fault, RequestObservation};
use crate::ports::{
    BlobMeta, BlobStore, Bridge, Catalog, Clock, Guard, JobSink, Kek, NntpConnector,
    PublishOutcome, StatusRead, StreamMeta, UploadTarget,
};
use crate::recovery::{id_after, write_generation, SegmentWriter, SEGMENT_EXTENTS};
use crate::service::common::{
    auth_refused, check_precondition_observed, discard_failure, discard_refused,
    discard_unless_present, header_refused, hold_precondition, host_refused, parse_stored_checksum,
    precondition, restore_gate_observed, send_post_jobs, serialize_metadata, signed_host,
    store_streamed, writes_refused, REGION_ALIASES,
};
use crate::service::part_copy::{copy_charge, HotSource};
use crate::service::slices::{SliceError, SliceSink};
use crate::service::streamed_parts::{store_part_slices, StoredPartSlices};
use crate::types::{
    Body, BridgeError, Bucket, CompleteUpload, CompleteUploadParts, ExtentId, ExtentPlacement,
    ExtentRow, ExtentState, GenerationRow, GenerationState, KeyStatus, PartExtent, PartPlacement,
    Perm, Precondition, RespBody, S3Request, S3Response, SafetyState, UploadId, UploadPartRow,
    UploadRow, UploadState, VersionStamp, WriteId,
};

pub const MIN_PART_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_PARTS: u16 = 10_000;
const SEGMENTED_COMPLETE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_COMPLETE_BODY_BYTES: u64 = 2 * 1024 * 1024;
const COMPLETE_ATTEMPTS: u32 = 3;
/// `KeyMode::Random`.
const KEY_MODE_RANDOM: u8 = 1;

/// Why a call failed. Carries a class only, never request data.
enum Fail {
    S3(ErrorCode),
    Ingress(IngressError),
    Internal,
    Response(S3Response),
}

impl From<ErrorCode> for Fail {
    fn from(e: ErrorCode) -> Self {
        Fail::S3(e)
    }
}

impl From<S3Response> for Fail {
    fn from(resp: S3Response) -> Self {
        Fail::Response(resp)
    }
}

impl From<IngressError> for Fail {
    fn from(e: IngressError) -> Self {
        Fail::Ingress(e)
    }
}

impl From<UploadReadError> for Fail {
    fn from(e: UploadReadError) -> Self {
        match e {
            UploadReadError::Ingress(e) => Fail::Ingress(e),
            UploadReadError::Proto(e) => Fail::S3(e),
        }
    }
}

impl From<BridgeError> for Fail {
    fn from(error: BridgeError) -> Self {
        if error.is_pg_overloaded() {
            Fail::S3(ErrorCode::SlowDown)
        } else {
            Fail::Internal
        }
    }
}

type Outcome<T> = Result<T, Fail>;

fn message(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::AccessDenied => "Access Denied",
        ErrorCode::SignatureDoesNotMatch => {
            "The request signature we calculated does not match the signature you provided."
        }
        ErrorCode::RequestTimeTooSkewed => {
            "The difference between the request time and the current time is too large."
        }
        ErrorCode::InvalidArgument => "Invalid Argument",
        ErrorCode::InvalidDigest => "The Content-MD5 or checksum value you specified is not valid.",
        ErrorCode::BadDigest => {
            "The Content-MD5 or checksum value you specified did not match what we received."
        }
        ErrorCode::IncompleteBody => {
            "You did not provide the number of bytes specified by the Content-Length HTTP header."
        }
        ErrorCode::EntityTooLarge => "Your proposed upload exceeds the maximum allowed size.",
        ErrorCode::MalformedXML => "The XML you provided was not well-formed.",
        ErrorCode::NoSuchUpload => {
            "The specified upload does not exist. The upload ID may be invalid, or the upload \
             may have been aborted or completed."
        }
        ErrorCode::InvalidPart => {
            "One or more of the specified parts could not be found, or its entity tag does not \
             match the part that was uploaded."
        }
        ErrorCode::InvalidPartOrder => {
            "The list of parts was not in ascending order. The parts list must be specified in \
             order by part number."
        }
        ErrorCode::EntityTooSmall => {
            "Your proposed upload is smaller than the minimum allowed object size."
        }
        ErrorCode::NotImplemented => {
            "A header or operation you provided implies functionality that is not implemented."
        }
        ErrorCode::SlowDown => "Please reduce your request rate.",
        ErrorCode::InternalError => "We encountered an internal error. Please try again.",
        ErrorCode::PreconditionFailed => {
            "At least one of the pre-conditions you specified did not hold."
        }
        ErrorCode::NoSuchKey => "The specified key does not exist.",
        ErrorCode::NoSuchBucket => "The specified bucket does not exist.",
        _ => "The request is not valid.",
    }
}

fn s3_error(code: ErrorCode) -> S3Response {
    let mut resp = S3Response::error(code.status(), &format!("{code:?}"), message(code));
    if code == ErrorCode::SlowDown {
        resp.headers.push(("retry-after".into(), "1".into()));
    }
    resp
}

impl Fail {
    fn response(self) -> S3Response {
        match self {
            Fail::S3(code) => s3_error(code),
            Fail::Ingress(e) => e.response(),
            Fail::Internal => s3_error(ErrorCode::InternalError),
            Fail::Response(resp) => resp,
        }
    }
}

fn respond(outcome: Outcome<S3Response>) -> S3Response {
    outcome.unwrap_or_else(Fail::response)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

fn part_md5(etag: &str) -> Option<[u8; 16]> {
    let digits = bare_etag(etag).as_bytes();
    if digits.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (digits[2 * i] as char).to_digit(16)?;
        let lo = (digits[2 * i + 1] as char).to_digit(16)?;
        *slot = u8::try_from(hi * 16 + lo).ok()?;
    }
    Some(out)
}

fn bare_etag(etag: &str) -> &str {
    etag.strip_prefix('"')
        .and_then(|e| e.strip_suffix('"'))
        .unwrap_or(etag)
}

fn xml_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn random<const N: usize>() -> Outcome<[u8; N]> {
    let mut out = [0u8; N];
    SystemRng.fill_bytes(&mut out).map_err(|_| Fail::Internal)?;
    Ok(out)
}

fn from_proto(resp: velmora_s3_proto::Response) -> S3Response {
    S3Response {
        status: resp.status,
        headers: resp.headers,
        body: if resp.body.is_empty() {
            RespBody::Empty
        } else {
            RespBody::Bytes(resp.body)
        },
    }
}

fn policy(cfg: &BridgeConfig, host: &str) -> Outcome<Policy> {
    Policy::new(
        host.to_owned(),
        cfg.region.clone(),
        Limits {
            target_bytes: 8 * 1024,
            control_xml_bytes: usize::try_from(MAX_COMPLETE_BODY_BYTES).expect("2 MiB fits wasm32"),
            header_bytes: 32 * 1024,
            header_count: 128,
            query_pairs: 32,
            upload_bytes: cfg.max_put_bytes,
            clock_skew_seconds: 900,
            presign_seconds: 604_800,
        },
    )
    .and_then(|policy| policy.with_region_aliases(&REGION_ALIASES))
    .map_err(|_| Fail::Internal)
}

fn query_one<'a>(target: &'a Target, name: &str) -> Outcome<Option<&'a str>> {
    let mut values = target
        .query()
        .iter()
        .filter(|(k, _)| k.as_slice() == name.as_bytes());
    let Some((_, first)) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ErrorCode::InvalidRequest.into());
    }
    std::str::from_utf8(first)
        .map(Some)
        .map_err(|_| ErrorCode::InvalidRequest.into())
}

#[derive(Default)]
struct OneKey {
    key: Option<KeyMaterial>,
    writable_bucket: Option<String>,
    granted: bool,
    /// Set when `authorize` refused a bucket this key has no grant on.
    /// The verifier asks `authorize` only once the signature has
    /// verified, so this is only ever set for an authenticated caller.
    no_bucket: Cell<bool>,
}

struct KeyMaterial {
    access_key_id: String,
    principal: String,
    secret: Zeroizing<Vec<u8>>,
}

impl Authority for OneKey {
    fn credential(&self, access_key: &str) -> Option<Credential<'_>> {
        let key = self.key.as_ref()?;
        (key.access_key_id == access_key).then_some(Credential {
            secret: super::scope::signing_secret(access_key, &key.secret)?,
            principal: &key.principal,
        })
    }

    /// Every multipart call mutates, so it needs `rw` on the bucket.
    fn authorize(&self, principal: &str, method: &str, target: &Target) -> bool {
        if !self.key.as_ref().is_some_and(|k| {
            k.principal == principal
                && (!crate::entry::is_internal_key(&k.access_key_id)
                    || super::common::internal_key_request(method, target))
        }) {
            return false;
        }
        if !self.granted {
            self.no_bucket.set(true);
        }
        self.writable_bucket.as_deref() == Some(target.bucket.as_str())
    }
}

/// The access key id a request presents, before any verification:
/// `Credential=<id>/…` of the `Authorization` header or the presigned
/// `X-Amz-Credential`. `verify` parses the same fields strictly.
fn presented_access_key(target: &Target, headers: &Headers) -> Option<String> {
    let credential = match headers.get("authorization") {
        Some(value) => value
            .strip_prefix("AWS4-HMAC-SHA256 ")?
            .split(',')
            .find_map(|field| field.trim().strip_prefix("Credential="))?,
        None => query_one(target, "X-Amz-Credential").ok().flatten()?,
    };
    let id = credential.split('/').next()?;
    (!id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| id.to_string())
}

struct Authed {
    policy: Policy,
    target: Target,
    headers: Headers,
    verified: VerifiedRequest,
    bucket: Bucket,
    key: String,
    /// The status of the upload the request names, if it was read with the
    /// request's authority ([`Catalog::part_authority`]).
    upload_status: StatusRead,
}

/// [`authenticate`] of a request that does not read an upload's status
/// with its authority.
async fn authenticate<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    observed: &mut RequestObservation,
) -> Outcome<Authed>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    authenticate_asking(bridge, req, false, observed).await
}

/// Authenticates a multipart request. With `with_status` the status of
/// the upload it names is read in the same catalogue statement as the
/// authority and kept in [`Authed::upload_status`]; like the replay flag,
/// it is used only once the signature has verified.
async fn authenticate_asking<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: &S3Request,
    with_status: bool,
    observed: &mut RequestObservation,
) -> Outcome<Authed>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if bridge.cfg.maintenance == Maintenance::Restore {
        return Err(ErrorCode::SlowDown.into());
    }
    observed.mark_stage(Stage::Auth);
    let policy = policy(&bridge.cfg, signed_host(&bridge.cfg, req))?;
    let target = Target::parse(&req.raw_target, &policy);
    let fields: Vec<(&str, &str)> = req
        .headers
        .iter()
        .filter(|(n, _)| !crate::entry::dropped_header(n))
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    let headers = Headers::new(&fields, &policy);
    // The named refusals of `common::authenticate`, in the same order:
    // the host before the path is judged.
    if let Ok(headers) = &headers {
        if let Some(resp) = host_refused(headers, &bridge.cfg) {
            return Err(resp.into());
        }
    }
    let target = target?;
    let headers = headers?;
    headers
        .check_features()
        .map_err(|refusal| header_refused(&refusal))?;

    let mut authority = OneKey::default();
    let mut prefixes = crate::crypto::GrantPrefixes::new();
    let mut bucket = None;
    let mut replaying = None;
    let mut upload_status = None;
    // The entry point admits one kind of key (`crate::entry`): a key of
    // the other kind is looked up as if it did not exist.
    let entry = crate::entry::Entry::of(&req.headers);
    if let Some(akid) = presented_access_key(&target, &headers).filter(|akid| entry.admits(akid)) {
        // The limits of a scoped key are checked after this read, so it
        // must not reach a peer's upload: that key asks once it is judged.
        let with_status = with_status && !akid.starts_with(crate::entry::SCOPED_KEY_PREFIX);
        // Unknown and disabled keys look the same: no credential. The key,
        // the bucket, the grant and the replay flag are one catalogue
        // read; the flag is judged once the request is.
        let asked = target
            .key
            .as_deref()
            .filter(|key| with_status && !key.is_empty())
            .zip(upload_id(&target).ok());
        let found = match asked {
            Some((key, id)) => {
                let (found, status) = bridge
                    .catalog
                    .part_authority(&akid, &target.bucket, key, &id)
                    .await
                    .inspect_err(observed.on_error(Stage::Auth))?;
                upload_status = status;
                found
            }
            None => bridge
                .catalog
                .authority(&akid, &target.bucket)
                .await
                .inspect_err(observed.on_error(Stage::Auth))?,
        };
        replaying = Some(found.replaying);
        if let Some(row) = found
            .key
            .filter(|r| r.status == KeyStatus::Active && r.access_key_id == akid)
        {
            let opened = crate::crypto::open_key(&bridge.kek, &row)
                .inspect_err(observed.on_error(Stage::Auth))?;
            bucket = found.bucket.filter(|b| b.name == target.bucket);
            let perm = match &bucket {
                Some(_) => found.perm,
                None => None,
            };
            // The isolation rule (`common::owned_by`): a grant on a bucket
            // of another owner writes nothing, and is `AccessDenied` (it is
            // a grant, so not `NoSuchBucket`).
            let own = bucket
                .as_ref()
                .is_some_and(|b| super::common::owned_by(b, &row.principal));
            authority.granted = perm.is_some();
            authority.writable_bucket =
                (perm == Some(Perm::Rw) && own).then(|| target.bucket.clone());
            prefixes = opened.prefixes;
            authority.key = Some(KeyMaterial {
                access_key_id: row.access_key_id,
                principal: row.principal,
                secret: opened.secret,
            });
        }
    }
    // Ingress refuses untrusted transport before any handler runs.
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
            // This flag can only be set by an authenticated key.
            let refusal = authority.key.as_ref().map_or(code, |key| {
                super::common::ungranted_bucket(entry, &key.access_key_id, &key.principal)
            });
            Fail::S3(refusal)
        } else {
            Fail::Response(auth_refused(code, &policy, &headers, &target))
        }
    })?;
    super::scope::check_grant(&prefixes, bucket.as_ref(), req, &target, &headers)?;
    if let Some(key) = authority.key.filter(|key| {
        key.access_key_id
            .starts_with(crate::entry::SCOPED_KEY_PREFIX)
    }) {
        super::scope::check(
            &key.secret,
            bucket.as_ref(),
            req,
            &target,
            &headers,
            bridge.clock.now(),
        )?;
    }
    observed.record_principal(&verified.principal);
    // `authorize` passed, so the bucket exists and the grant is `rw`.
    let bucket = bucket.ok_or(ErrorCode::NoSuchBucket)?;
    // A replay that was started and did not end: see `restore_gate`.
    // A verified signature means a key was found, so the flag was read
    // with it.
    observed.mark_stage(Stage::Other);
    if replaying.ok_or(ErrorCode::InternalError)? {
        return Err(ErrorCode::SlowDown.into());
    }
    let key = target
        .key
        .clone()
        .filter(|k| !k.is_empty())
        .ok_or(ErrorCode::InvalidRequest)?;
    Ok(Authed {
        policy,
        target,
        headers,
        verified,
        bucket,
        key,
        upload_status,
    })
}

/// Conditional mutations are refused, never ignored: publishing does not
/// evaluate them atomically yet.
fn refuse_conditional(headers: &Headers) -> Outcome<()> {
    const CONDITIONAL: [&str; 4] = [
        "if-match",
        "if-none-match",
        "if-modified-since",
        "if-unmodified-since",
    ];
    if CONDITIONAL.iter().any(|h| headers.get(h).is_some()) {
        return Err(ErrorCode::NotImplemented.into());
    }
    Ok(())
}

fn upload_id(target: &Target) -> Outcome<UploadId> {
    let raw = query_one(target, "uploadId")?.ok_or(ErrorCode::InvalidRequest)?;
    if raw.len() != 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ErrorCode::NoSuchUpload.into());
    }
    Ok(UploadId::new(raw))
}

fn part_count_error(max_part_bytes: u64) -> S3Response {
    S3Response::error(
        400,
        "InvalidArgument",
        &format!(
            "Part numbers must be 1 through {MAX_PARTS}. Use at most {MAX_PARTS} parts. \
             Divide the object size in bytes by {MAX_PARTS} and round up to get the required \
             part size. This endpoint accepts up to {max_part_bytes} decoded bytes per part."
        ),
    )
}

fn part_number(target: &Target, max_part_bytes: u64) -> Outcome<u16> {
    let raw = query_one(target, "partNumber")?.ok_or(ErrorCode::InvalidRequest)?;
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(part_count_error(max_part_bytes).into());
    }
    match raw.parse::<u16>() {
        Ok(n) if (1..=MAX_PARTS).contains(&n) => Ok(n),
        _ => Err(part_count_error(max_part_bytes).into()),
    }
}

async fn read_verified_body<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    a: &Authed,
    req: S3Request,
    max: u64,
    observed: &mut RequestObservation,
) -> Outcome<Vec<u8>>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let lengths = upload_lengths(&req.headers, max)?;
    let fields: Vec<_> = req
        .headers
        .iter()
        .filter(|(name, _)| {
            !name.eq_ignore_ascii_case("x-amz-checksum-type") && !crate::entry::dropped_header(name)
        })
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let body_headers = Headers::new(&fields, &a.policy)?;
    let mut validator = UploadValidator::new(&body_headers, &a.verified, &a.policy)?;
    let charge = bridge
        .budget
        .charge_body(lengths.decoded)
        .await
        .inspect_err(observed.on_error(Stage::Budget))?;
    let body = read_upload(req.body, lengths, &charge, &mut validator).await?;
    validator.finish()?;
    // Only the small, validated control document outlives the charge.
    drop(charge);
    Ok(body)
}

pub(super) async fn create<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
    _bucket: &str,
    _key: &str,
) -> S3Response {
    respond(create_inner(bridge, req, observed).await)
}

async fn create_inner<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let a = authenticate(bridge, &req, observed).await?;
    refuse_conditional(&a.headers)?;
    let sha256_composite = bridge.catalog.multipart_sha256_enabled()
        && a.headers
            .get("x-amz-checksum-algorithm")
            .or_else(|| a.headers.get("x-amz-sdk-checksum-algorithm"))
            == Some("SHA256");
    match (a.headers.get("x-amz-checksum-type"), sha256_composite) {
        (None, _) | (Some("COMPOSITE"), true) | (Some("FULL_OBJECT"), false) => {}
        _ => return Err(ErrorCode::NotImplemented.into()),
    }
    let (content_json, user_meta_json) = {
        let metadata = UploadMetadata::from_headers(&a.headers)?;
        let json = |user| serialize_metadata(&metadata, user).map_err(|_| Fail::Internal);
        (json(false)?, json(true)?)
    };
    let id = UploadId::mint(random()?);
    bridge
        .catalog
        .create_upload(&UploadRow {
            id: id.clone(),
            bucket_id: a.bucket.id.clone(),
            key: a.key.clone(),
            content_json,
            user_meta_json,
            state: UploadState::Open,
            revision: 0,
            completed_generation_id: None,
            complete_digest: None,
            result_etag: None,
            result_checksum_json: None,
            sha256_composite,
            initiated_at: bridge.clock.now(),
        })
        .await?;

    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<InitiateMultipartUploadResult \
         xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key>\
         <UploadId>{}</UploadId></InitiateMultipartUploadResult>",
        xml_text(&a.target.bucket),
        xml_text(&a.key),
        id.as_str()
    );
    Ok(S3Response {
        status: 200,
        headers: vec![("content-type".into(), "application/xml".into())],
        body: RespBody::Bytes(body.into_bytes()),
    })
}

pub(super) async fn upload_part<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    respond(upload_part_inner(bridge, req, observed).await)
}

struct StoredPart {
    plain_size: u64,
    cipher_size: u64,
    media_header: [u8; HEADER_LEN],
    wrapped_file_key: WrappedKey,
    plain_md5: [u8; 16],
    plain_sha256: [u8; 32],
    cipher_sha256: [u8; 32],
    checksum_sha256: Option<String>,
}

type PartChecksum = (ChecksumAlgorithm, String);

/// The part's validated checksum, as SHA-256 or as that of another
/// algorithm.
fn split_checksum(checksum: Option<PartChecksum>) -> (Option<String>, Option<PartChecksum>) {
    match checksum {
        Some((ChecksumAlgorithm::Sha256, value)) => (Some(value), None),
        other => (None, other),
    }
}

fn upload_part_response(part: UploadPartRow) -> S3Response {
    let mut headers = vec![("etag".into(), part.etag)];
    if let Some(checksum) = part.checksum_sha256 {
        headers.push((ChecksumAlgorithm::Sha256.header().into(), checksum));
    }
    S3Response {
        status: 200,
        headers,
        body: RespBody::Empty,
    }
}

async fn upload_part_inner<C, B, N, J, K, T>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    let mut a = authenticate_asking(bridge, &req, true, observed).await?;
    refuse_conditional(&a.headers)?;
    let copy = a.headers.get("x-amz-copy-source").is_some();
    if !copy && a.headers.get("x-amz-copy-source-range").is_some() {
        return Err(ErrorCode::InvalidRequest.into());
    }
    let number = part_number(&a.target, bridge.cfg.max_put_bytes)?;
    let id = upload_id(&a.target)?;
    let target = UploadTarget {
        bucket: &a.bucket.id,
        key: &a.key,
        id: &id,
    };
    // Refuse an unknown or closed upload before the body is read or
    // anything is stored. The guarded batch below decides for real.
    // The state alone: reading the parts here would cost a row per part
    // already uploaded, on every part. It came with the authority, unless
    // the key had limits to check first.
    let status = match a.upload_status.take() {
        Some(read) => read,
        None => bridge.catalog.upload_status(&target).await,
    };
    let Some((UploadState::Open, sha256_composite)) =
        status.inspect_err(observed.on_error(Stage::Lookup))?
    else {
        return Err(ErrorCode::NoSuchUpload.into());
    };

    // A fresh id per seal: the key wrap binds the id, never a version.
    let mut extent_id = ExtentId::mint(random()?);
    let bdk = || {
        unwrap_bdk(
            &bridge.kek,
            a.bucket.kek_version,
            &a.bucket.id,
            &a.bucket.bdk_wrapped,
        )
    };
    let mut checksum_other = None;
    let stored = if copy {
        let source = copy_source(bridge, &a, &req.headers, req.body, observed).await?;
        let mut stored =
            match copy_streamed(bridge, &a.bucket, &source, &extent_id, bdk()?, observed).await? {
                Some(stored) => stored,
                None => {
                    extent_id = ExtentId::mint(random()?);
                    copy_whole(bridge, &a.bucket, source, &extent_id, &bdk()?, observed).await?
                }
            };
        stored.checksum_sha256 = sha256_composite.then(|| STANDARD.encode(stored.plain_sha256));
        stored
    } else {
        // A part may be as long as a PutObject. Above one extent it is
        // stored as slices, never read whole.
        let lengths = upload_part_lengths(&req.headers, bridge.cfg.max_put_bytes)?;
        if lengths.decoded > bridge.cfg.max_extent_bytes {
            return sliced_part(bridge, &a, &target, number, req.body, lengths, observed).await;
        }
        let validator = UploadValidator::new(&a.headers, &a.verified, &a.policy)?;
        let bdk = bdk()?;
        // Nothing of the body is read before this charge is held. The
        // body is sealed and stored while it arrives, and the stored
        // copy is whole only if the validator accepted the body.
        let charge = bridge
            .budget
            .charge_stream(lengths.decoded)
            .await
            .inspect_err(observed.on_error(Stage::Budget))?;
        let SealedUpload { decoded, sealed } = store_streamed(
            &bridge.safety,
            req.body,
            lengths,
            validator,
            &bdk,
            StreamMeta {
                bucket: &a.bucket.id,
                extent: &extent_id,
            },
            &charge,
            observed,
        )
        .await?;
        drop(charge);
        let checksum = decoded
            .checksum()
            .filter(|_| bridge.catalog.multipart_sha256_enabled());
        let (checksum_sha256, other) = split_checksum(checksum.cloned());
        checksum_other = other;
        StoredPart {
            plain_size: decoded.length(),
            cipher_size: sealed.cipher_size,
            media_header: sealed.media_header,
            wrapped_file_key: sealed.wrapped_file_key,
            plain_md5: *decoded.md5(),
            plain_sha256: *decoded.sha256(),
            cipher_sha256: sealed.cipher_sha256,
            checksum_sha256,
        }
    };
    let declared = stored.plain_size;
    let now = bridge.clock.now();
    let etag = format!("\"{}\"", hex(&stored.plain_md5));
    let extent = ExtentRow {
        id: extent_id.clone(),
        bucket_id: a.bucket.id.clone(),
        generation_id: None,
        state: ExtentState::Staged,
        seq: None,
        plain_offset: None,
        plain_size: declared,
        cipher_size: stored.cipher_size,
        media_header: stored.media_header.to_vec(),
        key_mode: KEY_MODE_RANDOM,
        wrapped_file_key: Some(stored.wrapped_file_key.to_vec()),
        plain_md5: stored.plain_md5,
        plain_sha256: stored.plain_sha256,
        cipher_sha256: stored.cipher_sha256,
        safety_state: SafetyState::Held,
        article_count: None,
        plan_rev: 0,
        last_verified_at: None,
        release_evidence: None,
        released_at: None,
        created_at: now,
    };

    let part = UploadPartRow {
        upload_id: id.clone(),
        part_number: number,
        extent_id,
        size: declared,
        etag,
        checksum_sha256: stored.checksum_sha256,
        checksum_other,
        uploaded_at: now,
    };
    match bridge
        .catalog
        .put_upload_part(&target, &part, &extent, now)
        .await
        .inspect_err(observed.on_error(Stage::Commit))?
    {
        Guard::Applied(()) if copy => Ok(from_proto(copy_part_response(
            &part.etag,
            now.0,
            part.checksum_sha256.as_deref(),
        )?)),
        Guard::Applied(()) => Ok(upload_part_response(part)),
        Guard::Lost => {
            // The upload was completed or aborted meanwhile. The batch
            // wrote nothing, so the blob just stored is an orphan no
            // catalogue row names. It is left for garbage collection,
            // which is the only path that deletes from the safety store.
            Err(ErrorCode::NoSuchUpload.into())
        }
    }
}

/// A part body above one extent. It is stored as a PutObject of that
/// length is (`slices.rs`): slice by slice while the rest is still on
/// the wire, each slice a staged extent with an intent row written
/// before its blob. The part is the list of those extents in body order,
/// and its ETag is the MD5 of the whole body.
///
/// No recovery record names a staged part, so the stamp is what tells a
/// restored catalogue from this one: it is raised after the part is
/// committed and before the answer, and a part whose raise failed is not
/// acknowledged. The client sends it again, and that replaces it.
/// With `DEFER_PART_STAMPS` on, the part is answered without a raise and
/// the raise that CompleteMultipartUpload makes before its recovery
/// record covers it.
async fn sliced_part<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    a: &Authed,
    target: &UploadTarget<'_>,
    number: u16,
    body: Body,
    lengths: UploadLengths,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let slice_bytes = bridge.cfg.multipart_slice_bytes;
    let count =
        usize::try_from(lengths.decoded.div_ceil(slice_bytes)).map_err(|_| Fail::Internal)?;
    let limit = bridge.cfg.max_object_extents;
    let held = bridge
        .catalog
        .upload_extents_held(target.id, number)
        .await
        .inspect_err(observed.on_error(Stage::Lookup))?;
    if held.saturating_add(count as u64) > u64::from(limit) {
        return Err(too_many_extents(limit).into());
    }
    let validator = PartUploadValidator::new(&a.headers, &a.verified, &a.policy)?;
    // Seal and store one slice at a time in bounded chunks. Nothing of
    // the body is read before the window is charged and the intents exist.
    let charge = bridge
        .budget
        .charge(part_stream_charge(lengths.decoded))
        .await
        .inspect_err(observed.on_error(Stage::Budget))?;

    let started = bridge.clock.now();
    let write = WriteId::mint(random()?);
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        ids.push(ExtentId::mint(random()?));
    }
    let bdk = unwrap_bdk(
        &bridge.kek,
        a.bucket.kek_version,
        &a.bucket.id,
        &a.bucket.bdk_wrapped,
    )?;
    // Every slice has its row before its blob exists: whatever happens
    // to this request from here on, the catalogue names what it stored.
    match bridge
        .catalog
        .open_intents(&write, &ids, started)
        .await
        .inspect_err(observed.on_error(Stage::Commit))?
    {
        Guard::Applied(()) => {}
        Guard::Lost => {
            restore_gate_observed(bridge, observed).await?;
            return Err(writes_refused().into());
        }
    }
    // From here on a failure gives the rows up. No record of the write
    // exists anywhere, so the sweep need not wait for them. A row that is
    // given up no longer passes the guard of the batch below: a batch
    // whose answer was lost cannot apply after this.
    let give_up = || async {
        let _ = bridge.catalog.abandon_intents(&write).await;
    };

    let mut rng = SystemRng;
    let sink = SliceSink {
        safety: &bridge.safety,
        bdk: &bdk,
        bucket: &a.bucket.id,
        ids: &ids,
        slice_bytes,
        rng: &mut rng,
    };
    let StoredPartSlices {
        slices,
        md5,
        checksum,
    } = match store_part_slices(sink, body, lengths, charge, validator).await {
        Ok(stored) => stored,
        Err(e) => {
            give_up().await;
            return Err(match e {
                SliceError::Ingress(e) => Fail::Ingress(e),
                SliceError::Proto(e) => Fail::S3(e),
                SliceError::Internal | SliceError::SourceUnread => Fail::Internal,
                SliceError::Store(fault) => {
                    observed.mark_fault(Stage::R2, fault);
                    Fail::Internal
                }
            });
        }
    };
    if slices.len() != count {
        give_up().await;
        return Err(Fail::Internal);
    }

    let now = bridge.clock.now();
    // The ETag of a part is the MD5 of its whole body, whatever the
    // number of extents it is stored in.
    let etag = format!("\"{}\"", hex(&md5));
    let extents: Vec<ExtentRow> = ids
        .iter()
        .zip(slices)
        .map(|(id, slice)| ExtentRow {
            id: id.clone(),
            bucket_id: a.bucket.id.clone(),
            generation_id: None,
            state: ExtentState::Staged,
            seq: None,
            plain_offset: None,
            plain_size: slice.plain_size,
            cipher_size: slice.sealed.cipher_size,
            media_header: slice.sealed.media_header.to_vec(),
            key_mode: KEY_MODE_RANDOM,
            wrapped_file_key: Some(slice.sealed.wrapped_file_key.to_vec()),
            plain_md5: slice.plain_md5,
            plain_sha256: slice.plain_sha256,
            cipher_sha256: slice.sealed.cipher_sha256,
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: now,
        })
        .collect();
    let Some(first) = ids.first() else {
        give_up().await;
        return Err(Fail::Internal);
    };
    let (checksum_sha256, checksum_other) =
        split_checksum(checksum.filter(|_| bridge.catalog.multipart_sha256_enabled()));
    let part = UploadPartRow {
        upload_id: target.id.clone(),
        part_number: number,
        extent_id: first.clone(),
        size: lengths.decoded,
        etag,
        checksum_sha256,
        checksum_other,
        uploaded_at: now,
    };
    // A write this old stops here. The sweep takes `open` rows only
    // long after this age, and the batch refuses rows it took.
    if now.0.saturating_sub(started.0) > WRITER_MAX_AGE_MS {
        give_up().await;
        return Err(ErrorCode::SlowDown.into());
    }
    match bridge
        .catalog
        .put_upload_part_sliced(target, &part, &extents, &write, now)
        .await
    {
        Ok(Guard::Applied(())) => {}
        Ok(Guard::Lost) => {
            // The batch wrote nothing. The upload was completed or
            // aborted meanwhile, a replay began, or the rows are no
            // longer this request's. The slices are left to the sweep.
            give_up().await;
            restore_gate_observed(bridge, observed).await?;
            let state = bridge
                .catalog
                .upload_state(target)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?;
            return Err(match state {
                Some(UploadState::Open) => {
                    observed.mark_stage(Stage::Commit);
                    ErrorCode::SlowDown
                }
                _ => ErrorCode::NoSuchUpload,
            }
            .into());
        }
        Err(error) => {
            // Unknown whether the batch applied. If it did, the rows
            // are gone and this changes nothing; if not, it cannot
            // apply any more.
            give_up().await;
            observed.mark_error(Stage::Commit, &error);
            return Err(Fail::Internal);
        }
    }
    // Before the answer: a catalogue restored to a point before this
    // commit is then behind its stamp, the sweep refuses there, and the
    // slices stay. Without the raise the part is not acknowledged.
    // Deferred (`DEFER_PART_STAMPS`), the raise before Complete covers
    // the part instead. A rollback into the part loses its row, and
    // the completion that names it fails, as for any open upload a
    // restore does not bring back. Collection (`GC_MODE`) and the intent
    // sweep must be off: either could delete slices before any raise
    // covers what named them.
    let deferred = bridge.cfg.defer_part_stamps
        && bridge.cfg.gc_mode == crate::config::GcMode::Off
        && !bridge.cfg.intent_sweep;
    if deferred {
        return Ok(upload_part_response(part));
    }
    if let Err(error) = bridge.raise_stamp().await {
        restore_gate_observed(bridge, observed).await?;
        observed.mark_error(Stage::stamp(&error), &error);
        return Err(ErrorCode::SlowDown.into());
    }
    Ok(upload_part_response(part))
}

fn copy_range(value: &str, size: u64) -> Outcome<(u64, u64)> {
    let number = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    value
        .strip_prefix("bytes=")
        .and_then(|range| range.split_once('-'))
        .and_then(|(first, last)| Some((number(first)?, number(last)?)))
        .filter(|(first, last)| first <= last && *last < size)
        .map(|(first, last)| (first, last - first + 1))
        .ok_or_else(|| ErrorCode::InvalidArgument.into())
}

/// Plaintext `[start, start + len)` of an object and the extents it is in.
struct CopySource {
    extents: Vec<ExtentRow>,
    start: u64,
    len: u64,
}

/// The bytes UploadPartCopy names: a range of a live object in the same
/// bucket (see `copy.rs`), or all of it. They are read the way a GET
/// reads them, authenticated extent by extent, and the caller seals them
/// as a new extent of this upload. A part is one extent, so the range
/// is capped like an uploaded part.
///
/// The source's extents are not referenced, whatever the range: a part
/// row would then keep an extent of another object in service, which the
/// part garbage collection does not account for.
async fn copy_source<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    a: &Authed,
    raw: &[(String, String)],
    sent: crate::types::Body,
    observed: &mut RequestObservation,
) -> Outcome<CopySource>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if declared_length(raw)?.is_some_and(|len| len != 0) || !body_is_empty(sent).await {
        return Err(ErrorCode::InvalidRequest.into());
    }
    if ChecksumAlgorithm::ALL
        .iter()
        .any(|alg| a.headers.get(alg.header()).is_some())
    {
        return Err(ErrorCode::InvalidRequest.into());
    }
    let key = super::copy::source_key(&a.headers, &a.policy, &a.bucket)?;
    let fault = std::cell::Cell::new(None);
    let source = super::copy::source_generation(bridge, &a.headers, &a.bucket, &key, &fault)
        .await
        .inspect_err(|_| super::common::mark_noted(observed, Stage::Lookup, &fault))?;
    let (start, len) = match a.headers.get("x-amz-copy-source-range") {
        Some(range) => copy_range(range, source.size)?,
        None => (0, source.size),
    };
    if len > bridge.cfg.max_extent_bytes {
        return Err(ErrorCode::EntityTooLarge.into());
    }
    // The extents of the range alone, by the generation the conditions
    // were judged on: a source of any size costs the rows of one part.
    // An empty source has no byte to ask for; its one empty extent
    // begins at 0, where a range of one byte looks.
    let end = start.checked_add(len.max(1)).ok_or(Fail::Internal)?;
    let extents = bridge
        .catalog
        .extents_in(&source.id, start, end)
        .await
        .inspect_err(observed.on_error(Stage::Lookup))?;
    Ok(CopySource {
        extents,
        start,
        len,
    })
}

/// Stores the copy as `extent` while its source is read. If a smaller
/// whole copy is needed or R2 cannot supply the source, returns `None`
/// with nothing stored under `extent`.
async fn copy_streamed<C, B, N, J, K, T>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    bucket: &Bucket,
    source: &CopySource,
    extent: &ExtentId,
    bdk: crate::crypto::DataKey,
    observed: &mut RequestObservation,
) -> Outcome<Option<StoredPart>>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    let CopySource {
        extents,
        start,
        len,
    } = source;
    // An empty source has nothing to stream and must not wait for memory.
    let pieces = super::get::copy_pieces(extents.clone(), *start, *len);
    let Some(pieces) = pieces.filter(|pieces| !pieces.is_empty()) else {
        return Ok(None);
    };
    let bytes = copy_charge(*len);
    let charge = if bytes > 2 * len {
        // A short copy can fit whole even when the stream window cannot.
        let Some(charge) = bridge.budget.try_charge(bytes) else {
            return Ok(None);
        };
        charge
    } else {
        bridge
            .budget
            .charge(bytes)
            .await
            .inspect_err(observed.on_error(Stage::Budget))?
    };
    let Some(hot) = HotSource::open(bridge, bucket, bdk, pieces, charge).await else {
        return Ok(None);
    };
    match hot.store(extent, *len).await {
        Ok(slice) => Ok(Some(StoredPart {
            plain_size: slice.plain_size,
            cipher_size: slice.sealed.cipher_size,
            media_header: slice.sealed.media_header,
            wrapped_file_key: slice.sealed.wrapped_file_key,
            plain_md5: slice.plain_md5,
            plain_sha256: slice.plain_sha256,
            cipher_sha256: slice.sealed.cipher_sha256,
            checksum_sha256: None,
        })),
        Err(SliceError::SourceUnread) => Ok(None),
        Err(SliceError::Store(fault)) => {
            observed.mark_fault(Stage::R2, fault);
            Err(Fail::Internal)
        }
        Err(SliceError::Ingress(_) | SliceError::Proto(_) | SliceError::Internal) => {
            Err(Fail::Internal)
        }
    }
}

/// Reads all of `source` into memory, from R2 or Usenet, then seals and
/// stores it as `extent`.
async fn copy_whole<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    source: CopySource,
    extent: &ExtentId,
    bdk: &crate::crypto::DataKey,
    observed: &mut RequestObservation,
) -> Outcome<StoredPart>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let CopySource {
        extents,
        start,
        len,
    } = source;
    // The read holds what it needs piece by piece and hands back the
    // charge for the plaintext. Charging for the seal before the read
    // would leave a full-size extent no room to be read in.
    let (body, mut charge) =
        super::get::read_range(bridge, bucket, extents, start, len, observed).await?;
    // Plaintext and ciphertext live together while sealing: the charge
    // covers both and is held until the ciphertext has been handed over.
    charge.absorb(
        bridge
            .budget
            .charge(len)
            .await
            .inspect_err(observed.on_error(Stage::Budget))?,
    );
    let sealed = seal_extent(bdk, &bucket.id, extent, &body, &mut SystemRng)?;
    let plain_size = body.len() as u64;
    drop(body);
    let cipher_size = sealed.ciphertext.len() as u64;
    bridge
        .safety
        .put(
            &extent.safety_key(),
            sealed.ciphertext,
            &BlobMeta {
                bucket: &bucket.id,
                extent,
                cipher_sha256: &sealed.cipher_sha256,
            },
        )
        .await
        .inspect_err(observed.on_error(Stage::R2))?;
    drop(charge);
    Ok(StoredPart {
        plain_size,
        cipher_size,
        media_header: sealed.media_header,
        wrapped_file_key: sealed.wrapped_file_key,
        plain_md5: sealed.plain_md5,
        plain_sha256: sealed.plain_sha256,
        cipher_sha256: sealed.cipher_sha256,
        checksum_sha256: None,
    })
}

/// SHA-256 of the canonical `(part_number, etag)` list of a Complete
/// request: one `<number>:<etag without quotes>\n` line per part.
fn receipt_digest(listed: &[PartEvidence]) -> [u8; 32] {
    let mut h = Sha256::new();
    if listed.iter().any(|part| part.checksum.is_some()) {
        h.update(b"\0sha256-parts");
        for part in listed {
            let etag = bare_etag(&part.etag).as_bytes();
            h.update(part.number.to_be_bytes());
            h.update((etag.len() as u64).to_be_bytes());
            h.update(etag);
            match &part.checksum {
                None => h.update([0]),
                Some((ChecksumAlgorithm::Sha256, checksum)) => {
                    h.update([1]);
                    h.update(checksum);
                }
                Some((algorithm, checksum)) => {
                    h.update([2]);
                    h.update(algorithm.name());
                    h.update([0]);
                    h.update(checksum);
                }
            }
        }
        return h.finalize().into();
    }
    // Keep the receipt digest used by uploads completed before SHA-256 support.
    for p in listed {
        h.update(p.number.to_string().as_bytes());
        h.update(b":");
        h.update(bare_etag(&p.etag).as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
}

fn names_sha256(part: &PartEvidence) -> bool {
    matches!(part.checksum, Some((ChecksumAlgorithm::Sha256, _)))
}

struct ListedPart {
    number: u16,
    first: ExtentId,
    size: u64,
}

struct Publication {
    parts: Vec<ListedPart>,
    size: u64,
    etag: String,
    checksum: Option<StoredChecksum>,
}

fn plan(
    listed: &[PartEvidence],
    stored: &[UploadPartRow],
    requires_composite: bool,
) -> Outcome<Publication> {
    let mut parts = Vec::with_capacity(listed.len());
    let mut md5s = Vec::with_capacity(listed.len() * 16);
    let mut checksums = Vec::with_capacity(listed.len());
    let mut size = 0u64;
    let mut too_small = false;
    for (i, want) in listed.iter().enumerate() {
        let have = stored
            .binary_search_by_key(&want.number, |p| p.part_number)
            .map(|at| &stored[at])
            .map_err(|_| ErrorCode::InvalidPart)?;
        if bare_etag(&want.etag) != bare_etag(&have.etag) {
            return Err(ErrorCode::InvalidPart.into());
        }
        if let Some((algorithm, checksum)) = &want.checksum {
            let validated = match (algorithm, &have.checksum_other) {
                (ChecksumAlgorithm::Sha256, _) => have.checksum_sha256.as_ref(),
                (want, Some((have, value))) if want == have => Some(value),
                _ => None,
            };
            if validated != Some(&STANDARD.encode(checksum)) {
                return Err(ErrorCode::InvalidPart.into());
            }
        }
        checksums.extend(have.checksum_sha256.iter().cloned());
        too_small |= i + 1 < listed.len() && have.size < MIN_PART_BYTES;
        md5s.extend_from_slice(&part_md5(&have.etag).ok_or(Fail::Internal)?);
        parts.push(ListedPart {
            number: have.part_number,
            first: have.extent_id.clone(),
            size: have.size,
        });
        size = size.checked_add(have.size).ok_or(Fail::Internal)?;
    }
    if too_small {
        return Err(ErrorCode::EntityTooSmall.into());
    }
    let etag = format!("\"{}-{}\"", hex(&md5::compute(&md5s).0), listed.len());
    let requires_composite = requires_composite || listed.iter().any(names_sha256);
    let consecutive = listed
        .iter()
        .enumerate()
        .all(|(i, part)| usize::from(part.number) == i + 1);
    if requires_composite && !consecutive {
        return Err(ErrorCode::InvalidPartOrder.into());
    }
    let checksum = if consecutive && checksums.len() == listed.len() {
        Some(StoredChecksum::composite_sha256(checksums).map_err(|_| Fail::Internal)?)
    } else {
        if requires_composite {
            return Err(ErrorCode::InvalidPart.into());
        }
        None
    };
    Ok(Publication {
        parts,
        size,
        etag,
        checksum,
    })
}

/// The extents of the listed parts as the generation will hold them: in
/// part order and, within a part, in body order. `staged` is ordered by
/// part number and piece. `None` when it does not hold exactly the parts
/// that were listed: a part was replaced after the upload was read.
fn place(
    parts: &[ListedPart],
    staged: Vec<PartExtent>,
    first_seq: u32,
    mut offset: u64,
) -> Option<(Vec<ExtentRow>, Vec<PartPlacement>)> {
    let mut out = Vec::with_capacity(staged.len());
    let mut by_part: HashMap<u16, Vec<ExtentRow>> = HashMap::new();
    for PartExtent {
        part_number,
        piece,
        extent,
    } in staged
    {
        // Most parts are one extent. A `Vec` left to grow makes room for
        // four rows at once, and an upload has up to 10,000 parts.
        let rows = by_part
            .entry(part_number)
            .or_insert_with(|| Vec::with_capacity(1));
        if usize::try_from(piece).ok() != Some(rows.len()) {
            return None;
        }
        rows.push(extent);
    }
    let mut starts = Vec::with_capacity(parts.len());
    for part in parts {
        let rows = by_part.remove(&part.number)?;
        if rows.first().map(|e| &e.id) != Some(&part.first)
            || rows.iter().any(|e| e.safety_state == SafetyState::Deleted)
        {
            return None;
        }
        let start = offset;
        starts.push(PartPlacement {
            number: part.number,
            first: part.first.clone(),
            seq: first_seq.checked_add(u32::try_from(out.len()).ok()?)?,
            plain_offset: start,
        });
        for mut row in rows {
            row.seq = Some(first_seq.checked_add(u32::try_from(out.len()).ok()?)?);
            row.plain_offset = Some(offset);
            offset = offset.checked_add(row.plain_size)?;
            out.push(row);
        }
        if offset - start != part.size {
            return None;
        }
    }
    Some((out, starts))
}

pub(super) async fn complete<
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    respond(complete_inner(bridge, req, observed).await)
}

fn too_many_extents(limit: u32) -> S3Response {
    S3Response::error(
        400,
        "EntityTooLarge",
        &format!(
            "The upload holds more than {limit} stored extents, the most one object may have. \
             A part above one extent is stored as several. Use a smaller part size."
        ),
    )
}

/// The answer of a Complete whose condition does not hold: `refusal`,
/// unless the upload was completed in the meantime by the same request
/// sent twice. Then the object the condition met may be the one this
/// upload published, and the answer is the receipt, as for any retry of
/// a Complete that won.
async fn refused_unless_completed<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    target: &UploadTarget<'_>,
    digest: &[u8; 32],
    request: &CompletionRequest,
    refusal: S3Response,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if let Some(upload) = bridge
        .catalog
        .upload_row(target)
        .await
        .inspect_err(observed.on_error(Stage::Lookup))?
    {
        if upload.state == UploadState::Completed && upload.complete_digest == Some(*digest) {
            observed.mark_stage(Stage::Other);
            let version = receipt_version(bridge, &upload, observed).await?;
            return complete_from_receipt(request, upload, bridge.clock.now().0, &version);
        }
    }
    Err(refusal.into())
}

async fn receipt_version<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    upload: &UploadRow,
    observed: &mut RequestObservation,
) -> Outcome<VersionStamp>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let Some(id) = upload
        .completed_generation_id
        .as_ref()
        .filter(|_| bridge.catalog.bucket_versioning_enabled())
    else {
        return Ok(VersionStamp::Unversioned);
    };
    Ok(bridge
        .catalog
        .generation_stamp(&upload.bucket_id, id)
        .await
        .inspect_err(observed.on_error(Stage::Lookup))?)
}

fn complete_from_receipt(
    request: &CompletionRequest,
    upload: UploadRow,
    modified_ms: i64,
    version: &VersionStamp,
) -> Outcome<S3Response> {
    let a = &request.authed;
    if request.deferred
        && (upload.result_checksum_json.is_some() || *version != VersionStamp::Unversioned)
    {
        return Err(ErrorCode::SlowDown.into());
    }
    let etag = upload.result_etag.ok_or(Fail::Internal)?;
    let checksum = upload
        .result_checksum_json
        .as_deref()
        .map(|json| parse_stored_checksum(json).ok_or(Fail::Internal))
        .transpose()?;
    if checksum.is_none() && a.headers.get("x-amz-checksum-type") == Some("COMPOSITE") {
        return Err(ErrorCode::InvalidPart.into());
    }
    let mut response = complete_response(a, etag, checksum, modified_ms)?;
    super::versioning::with_version(&mut response, version);
    Ok(response)
}

fn complete_response(
    a: &Authed,
    etag: String,
    checksum: Option<StoredChecksum>,
    modified_ms: i64,
) -> Outcome<S3Response> {
    let result = CommitResult {
        bucket: a.target.bucket.clone(),
        key: a.key.clone(),
        etag,
        checksum,
        modified_ms,
    };
    Ok(from_proto(result.complete_response(&a.target, &a.policy)?))
}

struct CompletionRequest {
    authed: Authed,
    id: UploadId,
    condition: Option<Precondition>,
    listed: Vec<PartEvidence>,
    deferred: bool,
}

enum InitialUpload {
    Unloaded,
    Row(UploadRow),
    Loaded(UploadRow, Vec<UploadPartRow>),
}

/// Loads and validates only one window of selected parts at a time.
/// The SQL transaction later checks the revision from before the first
/// page, so a change during these reads cannot publish the result.
async fn gather_segments<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    target: &UploadTarget<'_>,
    listed: &[ListedPart],
    writer: &mut SegmentWriter<'_, B, K>,
    observed: &mut RequestObservation,
) -> Outcome<Option<(Vec<PartPlacement>, u32)>> {
    let mut remaining = listed;
    let mut starts = Vec::with_capacity(listed.len());
    let (mut seq, mut offset) = (0u32, 0u64);
    while !remaining.is_empty() {
        let mut len = remaining.len().min(128);
        let staged = loop {
            let records = catalog
                .upload_extents_between(
                    target,
                    remaining[0].number,
                    remaining[len - 1].number,
                    u32::try_from(SEGMENT_EXTENTS).expect("4096 extents per segment") + 1,
                )
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?;
            if records.len() <= SEGMENT_EXTENTS {
                break records;
            }
            if len == 1 {
                return Err(Fail::Internal);
            }
            len = len.div_ceil(2);
        };
        let Some((extents, parts)) = place(&remaining[..len], staged, seq, offset) else {
            return Ok(None);
        };
        starts.extend(parts);
        seq += u32::try_from(extents.len()).expect("bounded by object extent limit");
        for extent in extents {
            offset += extent.plain_size;
            writer
                .push(&extent)
                .await
                .inspect_err(|error| observed.mark_error(Stage::storage(error), error))?;
        }
        remaining = &remaining[len..];
    }
    Ok(Some((starts, seq)))
}

async fn complete_inner<C, B, N, J, K, T>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    let a = authenticate(bridge, &req, observed).await?;
    // Before the body is read or anything is published: `If-None-Match:
    // *` or `If-Match` is a condition on the key, held to by the batch
    // that publishes. Any other conditional header is refused.
    let condition = precondition(&a.headers)?;
    let sha256_enabled = bridge.catalog.multipart_sha256_enabled();
    let checksum_type = a.headers.get("x-amz-checksum-type");
    if ChecksumAlgorithm::ALL
        .iter()
        .any(|c| a.headers.get(c.header()).is_some())
        || checksum_type.is_some_and(|t| !sha256_enabled || t != "COMPOSITE")
    {
        return Err(ErrorCode::NotImplemented.into());
    }
    let id = upload_id(&a.target)?;
    let max = MAX_COMPLETE_BODY_BYTES.min(bridge.cfg.max_extent_bytes);
    let body = read_verified_body(bridge, &a, req, max, observed).await?;
    let listed = parse_complete(
        &body,
        &a.policy,
        MAX_PARTS,
        if sha256_enabled {
            MultipartChecksum::Optional
        } else {
            MultipartChecksum::None
        },
    )
    .map_err(|e| match e {
        ErrorCode::InvalidArgument => part_count_error(bridge.cfg.max_put_bytes).into(),
        ErrorCode::InvalidPart | ErrorCode::InvalidRequest
            if !body.windows(5).any(|w| w == b"<Part") =>
        {
            ErrorCode::MalformedXML.into()
        }
        e => Fail::from(e),
    })?;
    drop(body);
    let target = UploadTarget {
        bucket: &a.bucket.id,
        key: &a.key,
        id: &id,
    };
    let (large, initial) = if bridge.cfg.max_object_extents > SINGLE_RECORD_EXTENTS {
        let Some(upload) = bridge
            .catalog
            .upload_row(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
        else {
            return Err(ErrorCode::NoSuchUpload.into());
        };
        let large = upload.state == UploadState::Open
            && bridge
                .catalog
                .upload_extents_held(&id, 0)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?
                > u64::from(SINGLE_RECORD_EXTENTS);
        let initial = if large && sha256_enabled {
            let parts = bridge
                .catalog
                .upload_parts(&id)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?;
            InitialUpload::Loaded(upload, parts)
        } else {
            InitialUpload::Row(upload)
        };
        (large, initial)
    } else {
        (false, InitialUpload::Unloaded)
    };
    let sha256_response = checksum_type.is_some()
        || listed.iter().any(names_sha256)
        || match &initial {
            InitialUpload::Loaded(upload, parts) => {
                upload.sha256_composite
                    || upload.result_checksum_json.is_some()
                    || parts.iter().any(|part| part.checksum_sha256.is_some())
            }
            InitialUpload::Row(upload) => {
                upload.sha256_composite || upload.result_checksum_json.is_some()
            }
            InitialUpload::Unloaded => false,
        };
    let deferred = large
        && !sha256_response
        && !(bridge.catalog.bucket_versioning_enabled()
            && bridge
                .catalog
                .bucket_versioning(&a.bucket.id)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?
                .is_some());
    let request = CompletionRequest {
        authed: a,
        id,
        condition,
        listed,
        deferred,
    };
    if !deferred {
        return publish_complete(bridge, &request, initial, observed).await;
    }
    let work = {
        let bridge = Rc::clone(bridge);
        async move {
            let response = respond(
                publish_complete(
                    &bridge,
                    &request,
                    initial,
                    &mut RequestObservation::default(),
                )
                .await,
            );
            complete_document(response)
        }
    };
    Ok(S3Response {
        status: 200,
        headers: vec![("content-type".into(), "application/xml".into())],
        body: RespBody::Deferred(Deferred::new(work, complete_failure_document)),
    })
}

fn complete_failure_document() -> Vec<u8> {
    complete_document(s3_error(ErrorCode::InternalError))
}

fn complete_document(response: S3Response) -> Vec<u8> {
    let RespBody::Bytes(mut body) = response.body else {
        unreachable!("Complete responses always have an XML body");
    };
    if body.starts_with(XML_DECLARATION) {
        body.drain(..XML_DECLARATION.len());
    }
    body
}

async fn publish_complete<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    request: &CompletionRequest,
    mut initial: InitialUpload,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let CompletionRequest {
        authed: a,
        id,
        condition,
        listed,
        ..
    } = request;
    let target = UploadTarget {
        bucket: &a.bucket.id,
        key: &a.key,
        id,
    };
    let digest = receipt_digest(listed);

    let mut lost_at: Option<u64> = None;
    for _ in 0..COMPLETE_ATTEMPTS {
        let (upload, loaded_parts) = match std::mem::replace(&mut initial, InitialUpload::Unloaded)
        {
            InitialUpload::Loaded(upload, parts) => (upload, Some(parts)),
            InitialUpload::Row(upload) => (upload, None),
            InitialUpload::Unloaded => {
                let Some(upload) = bridge
                    .catalog
                    .upload_row(&target)
                    .await
                    .inspect_err(observed.on_error(Stage::Lookup))?
                else {
                    return Err(ErrorCode::NoSuchUpload.into());
                };
                (upload, None)
            }
        };
        match upload.state {
            UploadState::Open => {}
            UploadState::Aborted => return Err(ErrorCode::NoSuchUpload.into()),
            UploadState::Completed => {
                // A retry of the Complete that won: answer from the
                // receipt and publish nothing, so a later overwrite of the
                // key is never rolled back. A declared size is not
                // checked again: the same part list was held to it when
                // it won, and a replay publishes nothing to guard.
                if upload.complete_digest != Some(digest) {
                    return Err(ErrorCode::NoSuchUpload.into());
                }
                let version = receipt_version(bridge, &upload, observed).await?;
                return complete_from_receipt(request, upload, bridge.clock.now().0, &version);
            }
        }
        if lost_at == Some(upload.revision) {
            return Err(ErrorCode::InvalidPart.into());
        }
        // A condition that does not hold now is answered before anything
        // is written for this attempt, the floor of the key included.
        if let Some(condition) = condition {
            if let Err(refusal) =
                check_precondition_observed(bridge, &a.bucket.id, &a.key, condition, observed).await
            {
                return refused_unless_completed(
                    bridge, &target, &digest, request, refusal, observed,
                )
                .await;
            }
        }
        let parts = match loaded_parts {
            Some(parts) => parts,
            None => bridge
                .catalog
                .upload_parts(id)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?,
        };
        let publication = plan(
            listed,
            &parts,
            upload.sha256_composite || a.headers.get("x-amz-checksum-type") == Some("COMPOSITE"),
        )?;
        let max = bridge.cfg.max_object_bytes;
        if publication.size > max {
            return Err(super::common::object_too_large(max).into());
        }
        if request.deferred && publication.checksum.is_some() {
            return Err(ErrorCode::SlowDown.into());
        }
        observed.record_size(publication.size);
        drop(parts);
        // The size the client says the object has is its guard against a
        // part that went missing: an object of another size is not
        // published. The header is checked as a decimal before this.
        if let Some(declared) = a.headers.get("x-amz-mp-object-size") {
            if declared.parse::<u64>().ok() != Some(publication.size) {
                let message = format!(
                    "The x-amz-mp-object-size header declares {declared} bytes, but the \
                     listed parts hold {} bytes. This request published nothing.",
                    publication.size
                );
                return Err(S3Response::error_with(
                    400,
                    "InvalidRequest",
                    &message,
                    &[("Header", "x-amz-mp-object-size")],
                )
                .into());
            }
        }
        let limit = bridge.cfg.max_object_extents;
        let held = if limit > SINGLE_RECORD_EXTENTS {
            bridge
                .catalog
                .upload_extents_held(id, 0)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?
        } else {
            0
        };
        if held > u64::from(limit) {
            return Err(too_many_extents(limit).into());
        }
        let staged = if held <= u64::from(SINGLE_RECORD_EXTENTS) {
            bridge
                .catalog
                .upload_extents(&target, limit.min(SINGLE_RECORD_EXTENTS) + 1)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?
        } else {
            Vec::new()
        };
        if staged.len() as u64 > u64::from(limit) {
            return Err(too_many_extents(limit).into());
        }
        let use_segments = held > u64::from(SINGLE_RECORD_EXTENTS)
            || staged.len() > SINGLE_RECORD_EXTENTS as usize;
        let sliced = use_segments || staged.iter().any(|p| p.piece > 0);
        let (count, rows, segments, _charge) = if use_segments {
            drop(staged);
            let charge = bridge
                .budget
                .charge_in_turn(SEGMENTED_COMPLETE_BYTES)
                .await?;
            let mut writer = SegmentWriter::new(
                &bridge.safety,
                &bridge.kek,
                &bridge.cfg.records,
                &a.bucket,
                bridge.clock.now(),
            )?;
            let Some((parts, count)) = gather_segments(
                &bridge.catalog,
                &target,
                &publication.parts,
                &mut writer,
                observed,
            )
            .await?
            else {
                lost_at = Some(upload.revision);
                continue;
            };
            if count > limit {
                return Err(too_many_extents(limit).into());
            }
            (count, Vec::new(), Some((writer, parts)), Some(charge))
        } else {
            let Some((extents, _)) = place(&publication.parts, staged, 0, 0) else {
                lost_at = Some(upload.revision);
                continue;
            };
            (
                u32::try_from(extents.len()).expect("bounded by object extent limit"),
                extents,
                None,
                None,
            )
        };
        // Any sliced part may have been stored without its rollback
        // stamp. Raise it before writing a recovery head. A segmented
        // upload necessarily has slices: S3 permits at most 10,000 parts.
        if sliced {
            if let Err(error) = bridge.raise_stamp().await {
                restore_gate_observed(bridge, observed).await?;
                observed.mark_error(Stage::stamp(&error), &error);
                return Err(ErrorCode::SlowDown.into());
            }
        }
        let now = bridge.clock.now();
        // The id sorts after everything already on the key, so the order
        // of ids on a key is the order of its commits; the batch checks
        // it again, against whatever commits in between.
        let newest = bridge
            .catalog
            .newest_id(&a.bucket.id, &a.key)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?;
        let generation = GenerationRow {
            id: id_after(now, newest.as_ref(), random()?),
            bucket_id: a.bucket.id.clone(),
            key: a.key.clone(),
            state: GenerationState::Live,
            size: publication.size,
            etag: publication.etag.clone(),
            checksum_json: publication.checksum.as_ref().map(|c| {
                serde_json::json!({
                    "algorithm": c.algorithm().name(),
                    "type": c.checksum_type(),
                    "value": c.value(),
                })
                .to_string()
            }),
            content_json: upload.content_json,
            user_meta_json: upload.user_meta_json,
            extent_count: count,
            created_at: now,
            retired_at: None,
        };
        // A condition that does not hold ends the request with `412`
        // or `404`, before a record exists under this id. The upload is
        // not touched: it stays open with its parts, to be completed
        // again or aborted.
        if let Err(refusal) = hold_precondition(
            bridge,
            &a.bucket.id,
            &a.key,
            &generation.id,
            condition.as_ref(),
            observed,
        )
        .await
        {
            return refused_unless_completed(bridge, &target, &digest, request, refusal, observed)
                .await;
        }
        let outcome = if let Some((writer, parts)) = segments {
            let record = writer
                .finish(&bridge.catalog, &generation)
                .await
                .inspect_err(|error| observed.mark_error(Stage::storage(error), error))?;
            let commit = CompleteUploadParts {
                headers_sent: request.deferred,
                generation: generation.clone(),
                parts,
                now,
            };
            bridge
                .catalog
                .complete_upload_parts_stamped(
                    &target,
                    upload.revision,
                    &digest,
                    &commit,
                    condition.as_ref(),
                    record,
                )
                .await
        } else {
            let record = write_generation(
                &bridge.catalog,
                &bridge.safety,
                &bridge.kek,
                &bridge.cfg.records,
                &a.bucket,
                &generation,
                &rows,
            )
            .await
            .inspect_err(|error| observed.mark_error(Stage::storage(error), error))?;
            let placements = rows
                .iter()
                .map(|e| {
                    Ok(ExtentPlacement {
                        extent_id: e.id.clone(),
                        seq: e.seq.ok_or(Fail::Internal)?,
                        plain_offset: e.plain_offset.ok_or(Fail::Internal)?,
                    })
                })
                .collect::<Outcome<Vec<_>>>()?;
            let commit = CompleteUpload {
                headers_sent: request.deferred,
                generation: generation.clone(),
                placements,
                now,
            };
            bridge
                .catalog
                .complete_upload_stamped(
                    &target,
                    upload.revision,
                    &digest,
                    &commit,
                    condition.as_ref(),
                    record,
                )
                .await
        }
        .inspect_err(observed.on_error(Stage::Commit))?;
        let (outcome, version) = outcome;
        match outcome {
            PublishOutcome::Applied => {
                if !use_segments {
                    let ids = rows.into_iter().map(|e| e.id).collect();
                    send_post_jobs(bridge, &generation.id, ids, now).await;
                }
                let mut response =
                    complete_response(a, publication.etag, publication.checksum, now.0)?;
                super::versioning::with_version(&mut response, &version);
                return Ok(response);
            }
            PublishOutcome::Refused(record) => {
                // Nothing was published under this id, so its record
                // must not publish it in a replay either. While the record
                // stays, the answer is `500` and never a refusal.
                let discarded = discard_unless_present(bridge, &generation, record).await;
                // Refused as well when a replay started after this
                // request passed the gate.
                if bridge
                    .catalog
                    .restore_pending()
                    .await
                    .inspect_err(observed.on_error(Stage::Lookup))?
                {
                    return Err(ErrorCode::SlowDown.into());
                }
                if request.deferred
                    && bridge
                        .catalog
                        .bucket_versioning(&a.bucket.id)
                        .await
                        .inspect_err(observed.on_error(Stage::Lookup))?
                        .is_some()
                {
                    return Err(ErrorCode::SlowDown.into());
                }
                if !discarded
                    .inspect_err(|error| observed.mark_error(discard_failure(error), error))?
                {
                    observed.mark_fault(Stage::Commit, Fault::named("RecordKept"));
                    return Err(Fail::Internal);
                }
                if let Some(condition) = &condition {
                    if let Err(refusal) = check_precondition_observed(
                        bridge,
                        &a.bucket.id,
                        &a.key,
                        condition,
                        observed,
                    )
                    .await
                    {
                        return refused_unless_completed(
                            bridge, &target, &digest, request, refusal, observed,
                        )
                        .await;
                    }
                }
                let newest = bridge
                    .catalog
                    .newest_id(&a.bucket.id, &a.key)
                    .await
                    .inspect_err(observed.on_error(Stage::Lookup))?;
                let outrun = newest.is_some_and(|n| n > generation.id);
                lost_at = (!outrun).then_some(upload.revision);
            }
            PublishOutcome::QuotaRefused(record, reason) => {
                super::common::discard_quota_refusal(bridge, &generation, record, observed).await?;
                return Err(super::common::quota_refused(reason).into());
            }
            PublishOutcome::Fenced(record) => {
                // The catalogue failed, then showed that nothing was
                // published. Without its record this attempt cannot come
                // back in a replay, also after the client aborts.
                let _ = discard_refused(bridge, &generation, record).await;
                observed.mark_fault(Stage::Commit, Fault::named("Fenced"));
                return Err(Fail::Internal);
            }
            PublishOutcome::FencedOverloaded(record) => {
                let _ = discard_refused(bridge, &generation, record).await;
                observed.mark_fault(Stage::Commit, Fault::named("FencedOverloaded"));
                return Err(ErrorCode::SlowDown.into());
            }
        }
    }
    if let Some(upload) = bridge
        .catalog
        .upload_row(&target)
        .await
        .inspect_err(observed.on_error(Stage::Lookup))?
    {
        match upload.state {
            UploadState::Completed if upload.complete_digest == Some(digest) => {
                let version = receipt_version(bridge, &upload, observed).await?;
                return complete_from_receipt(request, upload, bridge.clock.now().0, &version);
            }
            UploadState::Completed | UploadState::Aborted => {
                return Err(ErrorCode::NoSuchUpload.into());
            }
            UploadState::Open => {}
        }
    } else {
        return Err(ErrorCode::NoSuchUpload.into());
    }
    observed.mark_fault(Stage::Commit, Fault::named("AttemptsExhausted"));
    Err(ErrorCode::SlowDown.into())
}

pub(super) async fn abort<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
    _bucket: &str,
    _key: &str,
) -> S3Response {
    respond(abort_inner(bridge, req, observed).await)
}

async fn abort_inner<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Outcome<S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let a = authenticate(bridge, &req, observed).await?;
    refuse_conditional(&a.headers)?;
    let id = upload_id(&a.target)?;
    let target = UploadTarget {
        bucket: &a.bucket.id,
        key: &a.key,
        id: &id,
    };
    let no_content = || S3Response {
        status: 204,
        headers: Vec::new(),
        body: RespBody::Empty,
    };
    for _ in 0..2 {
        if let Guard::Applied(()) = bridge
            .catalog
            .abort_upload(&target, bridge.clock.now())
            .await?
        {
            return Ok(no_content());
        }
        match bridge.catalog.upload_state(&target).await? {
            Some(UploadState::Aborted) => return Ok(no_content()),
            Some(UploadState::Open) => {}
            Some(UploadState::Completed) | None => return Err(ErrorCode::NoSuchUpload.into()),
        }
    }
    Err(ErrorCode::SlowDown.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::heap;
    use crate::types::{BucketId, UnixMs};

    fn staged(part_number: u16, piece: u32) -> PartExtent {
        PartExtent {
            part_number,
            piece,
            extent: ExtentRow {
                id: ExtentId::new(format!("x_{part_number:016x}{piece:016x}")),
                bucket_id: BucketId::new("b_0123456789abcdef"),
                generation_id: None,
                state: ExtentState::Staged,
                seq: None,
                plain_offset: None,
                plain_size: 10,
                cipher_size: 50,
                media_header: vec![1; 56],
                key_mode: 1,
                wrapped_file_key: Some(vec![2; 73]),
                plain_md5: [3; 16],
                plain_sha256: [4; 32],
                cipher_sha256: [5; 32],
                safety_state: SafetyState::Held,
                article_count: None,
                plan_rev: 0,
                last_verified_at: None,
                release_evidence: None,
                released_at: None,
                created_at: UnixMs(0),
            },
        }
    }

    #[test]
    fn placing_ten_thousand_parts_holds_their_rows_twice_at_most() {
        let rows: Vec<PartExtent> = (1..=10_000).map(|part| staged(part, 0)).collect();
        let listed: Vec<ListedPart> = rows
            .iter()
            .map(|row| ListedPart {
                number: row.part_number,
                first: row.extent.id.clone(),
                size: row.extent.plain_size,
            })
            .collect();
        let held = rows.len() * size_of::<PartExtent>();

        let before = heap::mark();
        let (extents, _) = place(&listed, rows, 0, 0).unwrap();
        let grew = (heap::peak() - before) as usize;

        assert!(extents.iter().map(|e| e.seq).eq((0..10_000).map(Some)));
        assert!(
            grew < held * 5 / 2,
            "placing rows of {held} bytes took {grew} more bytes of heap"
        );
    }
}
