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
//!   is posted before Complete.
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
use std::rc::Rc;

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::{
    copy_part_response, CommitResult, CompletePartStream, MultipartChecksum, UploadMetadata,
};
use velmora_s3_proto::{
    verify, Authority, ChecksumAlgorithm, Credential, DecodedUpload, ErrorCode, Headers, Limits,
    PartUploadValidator, Policy, StoredChecksum, Target, UploadValidator, VerifiedRequest,
};
use zeroize::Zeroizing;

use crate::config::{BridgeConfig, Maintenance};
use velmora::media::HEADER_SIZE;

use crate::config::SINGLE_RECORD_EXTENTS;
use crate::crypto::{seal_extent, unwrap_bdk, unwrap_secret, WrappedKey};
use crate::ingress::{
    body_is_empty, declared_length, part_stream_charge, stream_upload, upload_lengths,
    upload_part_lengths, Charge, IngressError, SealedUpload, UploadLengths, UploadReadError,
};
use crate::intents::WRITER_MAX_AGE_MS;
use crate::keepalive::{Deferred, XML_DECLARATION};
use crate::metrics::{FailureStage as Stage, Fault, RequestObservation};
use crate::ports::{
    BlobMeta, BlobStore, Bridge, Catalog, Clock, Guard, JobSink, Kek, NntpConnector,
    PublishOutcome, StreamMeta, UploadTarget,
};
use crate::recovery::{
    extent_record_json_len, finish_segmented_head, generation_manifest_prefix, id_after,
    mint_segment_set, segment_prefix, write_generation, write_generation_streamed,
    write_segment_streamed, SegmentEntry, StreamedRecordEncoder, MAX_SEGMENTS, SEGMENT_EXTENTS,
};
use crate::service::common::{
    auth_refused, check_precondition_observed, discard_failure, discard_refused,
    discard_unless_present, header_refused, hold_precondition, host_refused, parse_stored_checksum,
    precondition, restore_gate_observed, send_post_jobs, send_post_jobs_compact,
    serialize_metadata, signed_host, store_streamed, writes_refused, REGION_ALIASES,
};
use crate::service::slices::{SliceError, SliceSink};
use crate::service::streamed_parts::{store_part_slices, StoredPartSlices};
use crate::types::{
    Body, BridgeError, Bucket, ByteStream, CompactIds, CompleteUpload, CompleteUploadRanges,
    ExtentId, ExtentPlacement, ExtentRow, ExtentState, GenerationRow, GenerationState, KeyStatus,
    PartExtent, PartExtentMeta, Perm, Precondition, RespBody, S3Request, S3Response, SafetyState,
    UploadId, UploadPartRow, UploadRow, UploadState, VersionStamp, WriteId,
};

pub const MIN_PART_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_PARTS: u16 = 10_000;
const SEGMENTED_COMPLETE_BYTES: u64 = 4 * 1024 * 1024;
const FLAT_STREAM_THRESHOLD: usize = 256;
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
            control_xml_bytes: MAX_COMPLETE_BODY_BYTES as usize,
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
}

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
    let mut bucket = None;
    let mut replaying = None;
    // The entry point admits one kind of key (`crate::entry`): a key of
    // the other kind is looked up as if it did not exist.
    let entry = crate::entry::Entry::of(&req.headers);
    if let Some(akid) = presented_access_key(&target, &headers).filter(|akid| entry.admits(akid)) {
        // Unknown and disabled keys look the same: no credential. The key,
        // the bucket, the grant and the replay flag are one catalogue
        // read; the flag is judged once the request is.
        let (found, flag) = bridge
            .catalog
            .write_authority(&akid, &target.bucket)
            .await
            .inspect_err(observed.on_error(Stage::Auth))?;
        replaying = Some(flag);
        if let Some(row) = found
            .key
            .filter(|r| r.status == KeyStatus::Active && r.access_key_id == akid)
        {
            let secret = unwrap_secret(
                &bridge.kek,
                row.kek_version,
                &row.access_key_id,
                &row.secret_wrapped,
            )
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
            authority.key = Some(KeyMaterial {
                access_key_id: row.access_key_id,
                principal: row.principal,
                secret,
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

async fn stream_complete_parts<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    a: &Authed,
    req: S3Request,
    max: u64,
    checksum: MultipartChecksum,
    observed: &mut RequestObservation,
) -> Outcome<CompactPartList>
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
        .charge_stream(lengths.decoded)
        .await
        .inspect_err(observed.on_error(Stage::Budget))?;
    let mut parser = CompletePartStream::new(&a.policy, MAX_PARTS, checksum);
    let mut parts = CompactPartList::new();
    let mut parse_err: Option<ErrorCode> = None;
    stream_upload(req.body, lengths, &mut validator, |decoded| {
        if parse_err.is_none() {
            if let Err(err) = parser.push(decoded, |num, etag, sum| {
                parts.push(num, etag, sum);
            }) {
                parse_err = Some(err);
            }
        }
    })
    .await?;
    validator.finish()?;
    drop(charge);
    let saw_part_open = parser.saw_part_open();
    let xml_result = match parse_err {
        Some(err) => Err(err),
        None => parser.finish(|num, etag, sum| {
            parts.push(num, etag, sum);
        }),
    };
    xml_result.map_err(|e| match e {
        ErrorCode::InvalidArgument => part_count_error(bridge.cfg.max_put_bytes).into(),
        ErrorCode::InvalidPart | ErrorCode::InvalidRequest if !saw_part_open => {
            ErrorCode::MalformedXML.into()
        }
        e => Fail::from(e),
    })?;
    Ok(parts)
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
    media_header: [u8; HEADER_SIZE as usize],
    wrapped_file_key: WrappedKey,
    plain_md5: [u8; 16],
    plain_sha256: [u8; 32],
    cipher_sha256: [u8; 32],
    checksum_sha256: Option<String>,
}

fn validated_sha256(decoded: &DecodedUpload, enabled: bool) -> Option<String> {
    let (algorithm, value) = decoded.checksum()?;
    (enabled && *algorithm == ChecksumAlgorithm::Sha256).then(|| value.clone())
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
    let a = authenticate(bridge, &req, observed).await?;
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
    // already uploaded, on every part.
    let Some((UploadState::Open, sha256_composite)) =
        bridge
            .catalog
            .upload_status(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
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
    let stored = if copy {
        let (extents, start, len) =
            copied_part_source(bridge, &a, &req.headers, req.body, observed).await?;
        if let Some(done) = super::get::stream_copy_hot(
            bridge, &a.bucket, &extents, start, len, &extent_id, observed,
        )
        .await?
        {
            StoredPart {
                plain_size: done.plain_size,
                cipher_size: done.sealed.cipher_size,
                media_header: done.sealed.media_header,
                wrapped_file_key: done.sealed.wrapped_file_key,
                plain_md5: done.plain_md5,
                plain_sha256: done.plain_sha256,
                cipher_sha256: done.sealed.cipher_sha256,
                checksum_sha256: sha256_composite.then(|| STANDARD.encode(done.plain_sha256)),
            }
        } else {
            // Fresh extent id when falling back after an aborted streamed put.
            extent_id = ExtentId::mint(random()?);
            let (body, mut charge) =
                super::get::read_range(bridge, &a.bucket, extents, start, len, observed).await?;
            charge.absorb(
                bridge
                    .budget
                    .charge(len)
                    .await
                    .inspect_err(observed.on_error(Stage::Budget))?,
            );
            let sealed = seal_extent(&bdk()?, &a.bucket.id, &extent_id, &body, &mut SystemRng)?;
            let plain_size = body.len() as u64;
            drop(body);
            let cipher_size = sealed.ciphertext.len() as u64;
            bridge
                .safety
                .put(
                    &extent_id.safety_key(),
                    sealed.ciphertext,
                    &BlobMeta {
                        bucket: &a.bucket.id,
                        extent: &extent_id,
                        cipher_sha256: &sealed.cipher_sha256,
                    },
                )
                .await
                .inspect_err(observed.on_error(Stage::R2))?;
            drop(charge);
            StoredPart {
                plain_size,
                cipher_size,
                media_header: sealed.media_header,
                wrapped_file_key: sealed.wrapped_file_key,
                plain_md5: sealed.plain_md5,
                plain_sha256: sealed.plain_sha256,
                cipher_sha256: sealed.cipher_sha256,
                checksum_sha256: sha256_composite.then(|| STANDARD.encode(sealed.plain_sha256)),
            }
        }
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
        StoredPart {
            plain_size: decoded.length(),
            cipher_size: sealed.cipher_size,
            media_header: sealed.media_header,
            wrapped_file_key: sealed.wrapped_file_key,
            plain_md5: *decoded.md5(),
            plain_sha256: *decoded.sha256(),
            cipher_sha256: sealed.cipher_sha256,
            checksum_sha256: validated_sha256(&decoded, bridge.catalog.multipart_sha256_enabled()),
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
        checksum_sha256,
    } = match store_part_slices(sink, body, lengths, charge, validator).await {
        Ok(stored) => stored,
        Err(e) => {
            give_up().await;
            return Err(match e {
                SliceError::Ingress(e) => Fail::Ingress(e),
                SliceError::Proto(e) => Fail::S3(e),
                SliceError::Internal => Fail::Internal,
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
    let part = UploadPartRow {
        upload_id: target.id.clone(),
        part_number: number,
        extent_id: first.clone(),
        size: lengths.decoded,
        etag,
        checksum_sha256: checksum_sha256.filter(|_| bridge.catalog.multipart_sha256_enabled()),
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

/// The bytes UploadPartCopy names: a range of a live object in the same
/// bucket (see `copy.rs`), or all of it. They are read the way a GET
/// reads them, authenticated extent by extent, and the caller seals them
/// as a new extent of this upload. A part is one extent, so the range
/// is capped like an uploaded part.
///
/// The source's extents are not referenced, whatever the range: a part
/// row would then keep an extent of another object in service, which the
/// part garbage collection does not account for.
async fn copied_part_source<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    a: &Authed,
    raw: &[(String, String)],
    sent: crate::types::Body,
    observed: &mut RequestObservation,
) -> Outcome<(Vec<ExtentRow>, u64, u64)>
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
    let end = start.checked_add(len.max(1)).ok_or(Fail::Internal)?;
    let extents = bridge
        .catalog
        .extents_in(&source.id, start, end)
        .await
        .inspect_err(observed.on_error(Stage::Lookup))?;
    Ok((extents, start, len))
}

const PARTS_PAGE_SIZE: u16 = 512;

enum CompactEtags {
    LowerMd5(Vec<[u8; 16]>),
    Raw { buf: Vec<u8>, ends: Vec<u32> },
}

fn lower_hex_md5(bare: &str) -> Option<[u8; 16]> {
    let raw = bare.as_bytes();
    if raw.len() != 32 {
        return None;
    }
    let hex_val = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (hex_val(raw[2 * i])? << 4) | hex_val(raw[2 * i + 1])?;
    }
    Some(out)
}

fn format_lower_hex(md5: &[u8; 16], dst: &mut [u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in md5.iter().enumerate() {
        dst[2 * i] = HEX[(b >> 4) as usize];
        dst[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
}

struct CompactPartList {
    numbers: Vec<u16>,
    etags: CompactEtags,
    checksums: Option<Vec<Option<[u8; 32]>>>,
}

impl CompactPartList {
    fn new() -> Self {
        Self {
            numbers: Vec::new(),
            etags: CompactEtags::LowerMd5(Vec::new()),
            checksums: None,
        }
    }

    fn len(&self) -> usize {
        self.numbers.len()
    }

    fn part_ranges(&self) -> Vec<(u16, u16)> {
        let mut ranges: Vec<(u16, u16)> = Vec::new();
        for &n in &self.numbers {
            if let Some(last) = ranges.last_mut() {
                if last.1.checked_add(1) == Some(n) {
                    last.1 = n;
                    continue;
                }
            }
            ranges.push((n, n));
        }
        ranges
    }

    fn has_any_checksum(&self) -> bool {
        self.checksums.is_some()
    }

    fn push(&mut self, number: u16, raw_etag: &str, checksum: Option<&[u8]>) {
        let idx = self.numbers.len();
        self.numbers.push(number);
        let bare = bare_etag(raw_etag);
        match &mut self.etags {
            CompactEtags::LowerMd5(list) => {
                if let Some(md5) = lower_hex_md5(bare) {
                    list.push(md5);
                } else {
                    let mut buf = Vec::with_capacity(list.len() * 32 + bare.len());
                    let mut ends = Vec::with_capacity(list.len() + 1);
                    let mut tmp = [0u8; 32];
                    for m in list.iter() {
                        format_lower_hex(m, &mut tmp);
                        buf.extend_from_slice(&tmp);
                        ends.push(buf.len() as u32);
                    }
                    buf.extend_from_slice(bare.as_bytes());
                    ends.push(buf.len() as u32);
                    self.etags = CompactEtags::Raw { buf, ends };
                }
            }
            CompactEtags::Raw { buf, ends } => {
                buf.extend_from_slice(bare.as_bytes());
                ends.push(buf.len() as u32);
            }
        }
        if let Some(sum) = checksum {
            let arr: [u8; 32] = sum.try_into().expect("validated SHA-256 checksum length");
            let vec = self.checksums.get_or_insert_with(|| vec![None; idx]);
            vec.push(Some(arr));
        } else if let Some(vec) = &mut self.checksums {
            vec.push(None);
        }
    }

    fn with_bare_etag<R>(&self, idx: usize, f: impl FnOnce(&[u8]) -> R) -> R {
        match &self.etags {
            CompactEtags::LowerMd5(list) => {
                let mut tmp = [0u8; 32];
                format_lower_hex(&list[idx], &mut tmp);
                f(&tmp)
            }
            CompactEtags::Raw { buf, ends } => {
                let start = if idx == 0 { 0 } else { ends[idx - 1] as usize };
                let end = ends[idx] as usize;
                f(&buf[start..end])
            }
        }
    }

    fn etag_matches(&self, idx: usize, stored_raw: &str) -> bool {
        let other = bare_etag(stored_raw).as_bytes();
        self.with_bare_etag(idx, |want| want == other)
    }

    fn checksum_at(&self, idx: usize) -> Option<&[u8; 32]> {
        self.checksums.as_ref()?.get(idx)?.as_ref()
    }

    fn receipt_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        if self.has_any_checksum() {
            h.update(b"\0sha256-parts");
            for i in 0..self.len() {
                h.update(self.numbers[i].to_be_bytes());
                self.with_bare_etag(i, |etag| {
                    h.update((etag.len() as u64).to_be_bytes());
                    h.update(etag);
                });
                let sum = self.checksum_at(i);
                h.update([u8::from(sum.is_some())]);
                if let Some(checksum) = sum {
                    h.update(checksum);
                }
            }
            return h.finalize().into();
        }
        // Keep the receipt digest used by uploads completed before SHA-256 support.
        let mut num_buf = [0u8; 8];
        for i in 0..self.len() {
            let n = format_u16_ascii(self.numbers[i], &mut num_buf);
            h.update(n);
            h.update(b":");
            self.with_bare_etag(i, |etag| h.update(etag));
            h.update(b"\n");
        }
        h.finalize().into()
    }
}

fn format_u16_ascii(mut n: u16, buf: &mut [u8; 8]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &buf[i..]
}

fn hash_extent_id(id: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in id.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

enum FirstIds {
    Strings { buf: Vec<u8>, ends: Vec<u32> },
    Hashes(Vec<u64>),
}

struct CompactListedParts {
    numbers: Vec<u16>,
    sizes: Vec<u64>,
    firsts: FirstIds,
}

impl CompactListedParts {
    fn with_capacity(n: usize) -> Self {
        Self {
            numbers: Vec::with_capacity(n),
            sizes: Vec::with_capacity(n),
            firsts: FirstIds::Strings {
                buf: Vec::with_capacity(n * 38),
                ends: Vec::with_capacity(n),
            },
        }
    }

    fn len(&self) -> usize {
        self.numbers.len()
    }

    fn push(&mut self, number: u16, first: &str, size: u64) {
        self.numbers.push(number);
        self.sizes.push(size);
        match &mut self.firsts {
            FirstIds::Strings { buf, ends } => {
                buf.extend_from_slice(first.as_bytes());
                ends.push(buf.len() as u32);
            }
            FirstIds::Hashes(hashes) => hashes.push(hash_extent_id(first)),
        }
    }

    fn compact_to_hashes(&mut self) {
        let FirstIds::Strings { buf, ends } = &self.firsts else {
            return;
        };
        let mut hashes = Vec::with_capacity(ends.len());
        let mut start = 0usize;
        for &end in ends {
            let end = end as usize;
            let s = std::str::from_utf8(&buf[start..end]).unwrap_or("");
            hashes.push(hash_extent_id(s));
            start = end;
        }
        self.firsts = FirstIds::Hashes(hashes);
    }

    fn number(&self, idx: usize) -> u16 {
        self.numbers[idx]
    }

    fn size(&self, idx: usize) -> u64 {
        self.sizes[idx]
    }

    fn into_first_ids(self) -> CompactIds {
        match self.firsts {
            FirstIds::Strings { buf, ends } => CompactIds::from_raw(buf, ends),
            FirstIds::Hashes(_) => CompactIds::with_capacity(0),
        }
    }

    fn first(&self, idx: usize) -> &str {
        match &self.firsts {
            FirstIds::Strings { buf, ends } => {
                let start = if idx == 0 { 0 } else { ends[idx - 1] as usize };
                let end = ends[idx] as usize;
                std::str::from_utf8(&buf[start..end]).unwrap_or("")
            }
            FirstIds::Hashes(_) => "",
        }
    }

    fn matches_first(&self, idx: usize, id: &str) -> bool {
        match &self.firsts {
            FirstIds::Strings { .. } => self.first(idx) == id,
            FirstIds::Hashes(hashes) => hashes[idx] == hash_extent_id(id),
        }
    }
}

struct Publication {
    parts: CompactListedParts,
    size: u64,
    etag: String,
    checksum: Option<StoredChecksum>,
}

async fn plan_paged<C: Catalog>(
    catalog: &C,
    target: &UploadTarget<'_>,
    listed: &CompactPartList,
    requires_composite: bool,
    observed: &mut RequestObservation,
) -> Outcome<Publication> {
    let n = listed.len();
    let mut parts = CompactListedParts::with_capacity(n);
    let mut md5_ctx = md5::Context::new();
    let mut sha_ctx = Sha256::new();
    let mut checksum_count = 0usize;
    let mut size = 0u64;
    let mut too_small = false;
    let mut consecutive = true;
    let mut idx = 0usize;

    while idx < n {
        let after = listed.numbers[idx].saturating_sub(1);
        let page = catalog
            .upload_parts_page(target, after, PARTS_PAGE_SIZE)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?;
        let page_len = page.len();
        let mut p_i = 0usize;
        while idx < n {
            let want_num = listed.numbers[idx];
            while p_i < page_len && page[p_i].part_number < want_num {
                p_i += 1;
            }
            if p_i == page_len {
                if page_len < usize::from(PARTS_PAGE_SIZE) {
                    return Err(ErrorCode::InvalidPart.into());
                }
                break;
            }
            let have = &page[p_i];
            if have.part_number > want_num {
                return Err(ErrorCode::InvalidPart.into());
            }
            if !listed.etag_matches(idx, &have.etag) {
                return Err(ErrorCode::InvalidPart.into());
            }
            if let Some(checksum) = listed.checksum_at(idx) {
                if have.checksum_sha256.as_deref() != Some(STANDARD.encode(checksum).as_str()) {
                    return Err(ErrorCode::InvalidPart.into());
                }
            }
            if let Some(sum) = &have.checksum_sha256 {
                let raw = STANDARD.decode(sum).map_err(|_| Fail::Internal)?;
                if raw.len() != 32 {
                    return Err(Fail::Internal);
                }
                sha_ctx.update(&raw);
                checksum_count += 1;
            }
            too_small |= idx + 1 < n && have.size < MIN_PART_BYTES;
            md5_ctx.consume(part_md5(&have.etag).ok_or(Fail::Internal)?);
            parts.push(have.part_number, have.extent_id.as_str(), have.size);
            size = size.checked_add(have.size).ok_or(Fail::Internal)?;
            consecutive &= usize::from(want_num) == idx + 1;
            idx += 1;
            p_i += 1;
        }
    }
    if too_small {
        return Err(ErrorCode::EntityTooSmall.into());
    }
    let etag = format!("\"{}-{}\"", hex(&md5_ctx.finalize().0), n);
    let requires_composite = requires_composite || listed.has_any_checksum();
    if requires_composite && !consecutive {
        return Err(ErrorCode::InvalidPartOrder.into());
    }
    let checksum = if consecutive && checksum_count == n {
        let value = format!("{}-{n}", STANDARD.encode(sha_ctx.finalize()));
        Some(StoredChecksum::composite_sha256_from_value(value).map_err(|_| Fail::Internal)?)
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
    parts: &CompactListedParts,
    range: std::ops::Range<usize>,
    staged: Vec<PartExtent>,
    first_seq: u32,
    mut offset: u64,
) -> Option<Vec<ExtentRow>> {
    let mut out = Vec::with_capacity(staged.len());
    let mut iter = staged.into_iter().peekable();
    for idx in range {
        let want_num = parts.number(idx);
        while iter.peek().is_some_and(|e| e.part_number < want_num) {
            let skipped = iter.next()?;
            let mut next_piece = skipped.piece + 1;
            while iter
                .peek()
                .is_some_and(|e| e.part_number == skipped.part_number)
            {
                let more = iter.next()?;
                if more.piece != next_piece {
                    return None;
                }
                next_piece += 1;
            }
        }
        let first_ext = iter.next()?;
        if first_ext.part_number != want_num
            || first_ext.piece != 0
            || !parts.matches_first(idx, first_ext.extent.id.as_str())
        {
            return None;
        }
        let start = offset;
        let mut push_row = |mut row: ExtentRow, offset: &mut u64| -> Option<()> {
            row.seq = Some(first_seq.checked_add(u32::try_from(out.len()).ok()?)?);
            row.plain_offset = Some(*offset);
            *offset = offset.checked_add(row.plain_size)?;
            out.push(row);
            Some(())
        };
        push_row(first_ext.extent, &mut offset)?;
        let mut expected_piece = 1u32;
        while iter.peek().is_some_and(|e| e.part_number == want_num) {
            let piece_ext = iter.next()?;
            if piece_ext.piece != expected_piece {
                return None;
            }
            expected_piece += 1;
            push_row(piece_ext.extent, &mut offset)?;
        }
        if offset - start != parts.size(idx) {
            return None;
        }
    }
    Some(out)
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
    listed: CompactPartList,
    deferred: bool,
}

struct FlatMetaPlan {
    sliced_ids: Option<CompactIds>,
    extents_json_bytes: u64,
    count: u32,
    sliced: bool,
}

async fn gather_flat_meta<C: Catalog>(
    catalog: &C,
    target: &UploadTarget<'_>,
    parts: &CompactListedParts,
    limit: u32,
    observed: &mut RequestObservation,
) -> Outcome<Option<FlatMetaPlan>> {
    const META_PARTS_WINDOW: usize = 512;
    const META_EXTENTS_LIMIT: u32 = 512;
    let total = parts.len();
    let mut pos = 0usize;
    let mut window = META_PARTS_WINDOW;
    let mut seq = 0u32;
    let mut offset = 0u64;
    let mut sliced = false;
    let mut extents_json_bytes = 0u64;
    let mut sliced_ids: Option<CompactIds> = None;

    while pos < total {
        let mut len = (total - pos).min(window);
        let staged = loop {
            let records = catalog
                .upload_extents_meta_between(
                    target,
                    parts.number(pos),
                    parts.number(pos + len - 1),
                    META_EXTENTS_LIMIT + 1,
                )
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?;
            if records.len() <= META_EXTENTS_LIMIT as usize {
                break records;
            }
            if len == 1 {
                return Err(Fail::Internal);
            }
            len = (len / 2).max(1);
            window = len;
        };
        let mut iter = staged.into_iter().peekable();
        for idx in pos..pos + len {
            let want_num = parts.number(idx);
            while iter.peek().is_some_and(|e| e.part_number < want_num) {
                let skipped = iter.next().ok_or(Fail::Internal)?;
                let mut next_piece = skipped.piece + 1;
                while iter
                    .peek()
                    .is_some_and(|e| e.part_number == skipped.part_number)
                {
                    let more = iter.next().ok_or(Fail::Internal)?;
                    if more.piece != next_piece {
                        return Ok(None);
                    }
                    next_piece += 1;
                }
            }
            let Some(first_ext) = iter.next() else {
                return Ok(None);
            };
            if first_ext.part_number != want_num
                || first_ext.piece != 0
                || first_ext.extent_id.as_str() != parts.first(idx)
            {
                return Ok(None);
            }
            let start = offset;
            let mut process = |meta: PartExtentMeta| -> Outcome<bool> {
                if seq >= limit {
                    return Ok(false);
                }
                sliced |= meta.piece > 0;
                let json_len =
                    extent_record_json_len(&meta, seq, offset).map_err(|_| Fail::Internal)?;
                if seq > 0 {
                    extents_json_bytes = extents_json_bytes.checked_add(1).ok_or(Fail::Internal)?;
                }
                extents_json_bytes = extents_json_bytes
                    .checked_add(json_len)
                    .ok_or(Fail::Internal)?;
                if let Some(ids) = sliced_ids.as_mut() {
                    ids.push(meta.extent_id.as_str());
                } else if meta.piece > 0 {
                    let mut ids = CompactIds::with_capacity(parts.len());
                    for prev_idx in 0..=idx {
                        ids.push(parts.first(prev_idx));
                    }
                    ids.push(meta.extent_id.as_str());
                    sliced_ids = Some(ids);
                }
                offset = offset.checked_add(meta.plain_size).ok_or(Fail::Internal)?;
                seq = seq.checked_add(1).ok_or(Fail::Internal)?;
                Ok(true)
            };
            if !process(first_ext)? {
                return Err(too_many_extents(limit).into());
            }
            let mut expected_piece = 1u32;
            while iter.peek().is_some_and(|e| e.part_number == want_num) {
                let piece_ext = iter.next().ok_or(Fail::Internal)?;
                if piece_ext.piece != expected_piece {
                    return Ok(None);
                }
                expected_piece += 1;
                if !process(piece_ext)? {
                    return Err(too_many_extents(limit).into());
                }
            }
            if offset - start != parts.size(idx) {
                return Ok(None);
            }
        }
        pos += len;
    }
    Ok(Some(FlatMetaPlan {
        sliced_ids,
        extents_json_bytes,
        count: seq,
        sliced,
    }))
}

fn build_flat_manifest_stream<C, B, N, J, K, T>(
    bridge: Rc<Bridge<C, B, N, J, K, T>>,
    bucket_id: crate::types::BucketId,
    key: String,
    upload_id: UploadId,
    parts: Rc<CompactListedParts>,
    encoder: StreamedRecordEncoder,
    stale: Rc<Cell<bool>>,
) -> ByteStream
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    const STREAM_PARTS_WINDOW: usize = 256;
    const STREAM_EXTENTS_LIMIT: u32 = 256;
    struct State<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock> {
        bridge: Rc<Bridge<C, B, N, J, K, T>>,
        bucket_id: crate::types::BucketId,
        key: String,
        upload_id: UploadId,
        parts: Rc<CompactListedParts>,
        encoder: Option<StreamedRecordEncoder>,
        stale: Rc<Cell<bool>>,
        pos: usize,
        window: usize,
        seq: u32,
        offset: u64,
        pending_rows: std::vec::IntoIter<ExtentRow>,
        finished: bool,
    }
    let state = State {
        bridge,
        bucket_id,
        key,
        upload_id,
        parts,
        encoder: Some(encoder),
        stale,
        pos: 0,
        window: STREAM_PARTS_WINDOW,
        seq: 0,
        offset: 0,
        pending_rows: Vec::new().into_iter(),
        finished: false,
    };
    Box::pin(futures_util::stream::unfold(state, |mut st| async move {
        if st.finished {
            return None;
        }
        loop {
            while let Some(row) = st.pending_rows.next() {
                let first = row.seq == Some(0);
                let enc = st.encoder.as_mut()?;
                if let Err(err) = enc.push_extent(first, &row) {
                    st.stale.set(true);
                    st.finished = true;
                    return Some((Err(err), st));
                }
                if let Some(chunk) = enc.take_ready_chunk() {
                    return Some((Ok(chunk), st));
                }
            }
            if st.pos >= st.parts.len() {
                st.finished = true;
                let enc = st.encoder.take()?;
                return match enc.finish() {
                    Ok(chunk) => Some((Ok(chunk), st)),
                    Err(err) => {
                        st.stale.set(true);
                        Some((Err(err), st))
                    }
                };
            }
            let target = UploadTarget {
                bucket: &st.bucket_id,
                key: &st.key,
                id: &st.upload_id,
            };
            let mut len = (st.parts.len() - st.pos).min(st.window);
            let staged = loop {
                match st
                    .bridge
                    .catalog
                    .upload_extents_between(
                        &target,
                        st.parts.number(st.pos),
                        st.parts.number(st.pos + len - 1),
                        STREAM_EXTENTS_LIMIT + 1,
                    )
                    .await
                {
                    Ok(records) if records.len() <= STREAM_EXTENTS_LIMIT as usize => break records,
                    Ok(_) if len > 1 => {
                        len = (len / 2).max(1);
                        st.window = len;
                    }
                    Ok(_) => {
                        st.finished = true;
                        return Some((Err(BridgeError::Invalid("part exceeds stream page")), st));
                    }
                    Err(err) => {
                        st.finished = true;
                        return Some((Err(err), st));
                    }
                }
            };
            let Some(extents) = place(&st.parts, st.pos..st.pos + len, staged, st.seq, st.offset)
            else {
                st.stale.set(true);
                st.finished = true;
                return Some((
                    Err(BridgeError::Invalid("upload changed while streaming")),
                    st,
                ));
            };
            for ext in &extents {
                st.offset += ext.plain_size;
            }
            st.seq += extents.len() as u32;
            st.pos += len;
            st.pending_rows = extents.into_iter();
        }
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_segment_stream<C, B, N, J, K, T>(
    bridge: Rc<Bridge<C, B, N, J, K, T>>,
    bucket_id: crate::types::BucketId,
    key: String,
    upload_id: UploadId,
    parts: Rc<CompactListedParts>,
    start_part: usize,
    start_piece: u32,
    first_seq: u32,
    first_offset: u64,
    seg_count: u32,
    window_parts: usize,
    encoder: StreamedRecordEncoder,
    stale: Rc<Cell<bool>>,
) -> ByteStream
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    const SEG_STREAM_LIMIT: u32 = 256;
    struct State<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock> {
        bridge: Rc<Bridge<C, B, N, J, K, T>>,
        bucket_id: crate::types::BucketId,
        key: String,
        upload_id: UploadId,
        parts: Rc<CompactListedParts>,
        encoder: Option<StreamedRecordEncoder>,
        stale: Rc<Cell<bool>>,
        pos: usize,
        window: usize,
        skip_pieces: u32,
        seq: u32,
        offset: u64,
        emitted: u32,
        seg_count: u32,
        pending_rows: std::vec::IntoIter<ExtentRow>,
        finished: bool,
    }
    let state = State {
        bridge,
        bucket_id,
        key,
        upload_id,
        parts,
        encoder: Some(encoder),
        stale,
        pos: start_part,
        window: window_parts.max(1),
        skip_pieces: start_piece,
        seq: first_seq,
        offset: first_offset,
        emitted: 0,
        seg_count,
        pending_rows: Vec::new().into_iter(),
        finished: false,
    };
    Box::pin(futures_util::stream::unfold(state, |mut st| async move {
        if st.finished {
            return None;
        }
        loop {
            while let Some(mut row) = st.pending_rows.next() {
                if st.skip_pieces > 0 {
                    st.skip_pieces -= 1;
                    continue;
                }
                if st.emitted >= st.seg_count {
                    st.pending_rows = Vec::new().into_iter();
                    break;
                }
                row.seq = Some(st.seq);
                row.plain_offset = Some(st.offset);
                let first = st.emitted == 0;
                st.seq += 1;
                st.offset += row.plain_size;
                st.emitted += 1;
                let enc = st.encoder.as_mut()?;
                if let Err(err) = enc.push_extent(first, &row) {
                    st.stale.set(true);
                    st.finished = true;
                    return Some((Err(err), st));
                }
                if let Some(chunk) = enc.take_ready_chunk() {
                    return Some((Ok(chunk), st));
                }
            }
            if st.emitted >= st.seg_count {
                st.finished = true;
                let enc = st.encoder.take()?;
                return match enc.finish() {
                    Ok(chunk) => Some((Ok(chunk), st)),
                    Err(err) => {
                        st.stale.set(true);
                        Some((Err(err), st))
                    }
                };
            }
            if st.pos >= st.parts.len() {
                st.stale.set(true);
                st.finished = true;
                return Some((
                    Err(BridgeError::Invalid("upload changed while streaming")),
                    st,
                ));
            }
            let target = UploadTarget {
                bucket: &st.bucket_id,
                key: &st.key,
                id: &st.upload_id,
            };
            let mut len = (st.parts.len() - st.pos).min(st.window);
            let staged = loop {
                match st
                    .bridge
                    .catalog
                    .upload_extents_between(
                        &target,
                        st.parts.number(st.pos),
                        st.parts.number(st.pos + len - 1),
                        SEG_STREAM_LIMIT + 1,
                    )
                    .await
                {
                    Ok(records) if records.len() <= SEG_STREAM_LIMIT as usize => break records,
                    Ok(_) if len > 1 => {
                        len = (len / 2).max(1);
                        st.window = len;
                    }
                    Ok(_) => {
                        st.finished = true;
                        return Some((Err(BridgeError::Invalid("part exceeds stream page")), st));
                    }
                    Err(err) => {
                        st.finished = true;
                        return Some((Err(err), st));
                    }
                }
            };
            let Some(extents) = place(&st.parts, st.pos..st.pos + len, staged, 0, 0) else {
                st.stale.set(true);
                st.finished = true;
                return Some((
                    Err(BridgeError::Invalid("upload changed while streaming")),
                    st,
                ));
            };
            st.pos += len;
            st.pending_rows = extents.into_iter();
        }
    }))
}

/// Streams segmented recovery records without buffering any segment or
/// extent list in memory.
#[allow(clippy::too_many_arguments)]
async fn stream_segments<C, B, N, J, K, T>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    bucket: &Bucket,
    target: &UploadTarget<'_>,
    parts: &Rc<CompactListedParts>,
    set: &str,
    limit: u32,
    observed: &mut RequestObservation,
) -> Outcome<Option<(Vec<SegmentEntry>, u32)>>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    const SEG_META_PARTS: usize = 256;
    const SEG_META_LIMIT: u32 = 512;
    const SEG_STREAM_PARTS: usize = 128;
    const SEG_STREAM_LIMIT: usize = 256;
    let total_parts = parts.len();
    let mut segments: Vec<SegmentEntry> = Vec::new();
    let mut part_idx = 0usize;
    let mut piece_skip = 0u32;
    let mut total_seq = 0u32;
    let mut total_offset = 0u64;
    let mut meta_window = SEG_META_PARTS;
    let mut meta_fetched_until = 0usize;
    let mut meta_queue: std::collections::VecDeque<PartExtentMeta> =
        std::collections::VecDeque::new();
    let mut pending_tail: std::collections::VecDeque<PartExtentMeta> =
        std::collections::VecDeque::new();

    while part_idx < total_parts {
        if segments.len() >= MAX_SEGMENTS {
            return Err(Fail::Internal);
        }
        let seg_start_part = part_idx;
        let seg_start_piece = piece_skip;
        let seg_first_seq = total_seq;
        let seg_first_offset = total_offset;
        let mut seg_count = 0u32;
        let mut seg_json_bytes = 0u64;
        let mut max_part_pieces = 1usize;
        let mut scan_part = part_idx;
        let mut scan_skip = piece_skip;

        'measure: {
            if !pending_tail.is_empty() {
                while let Some(meta) = pending_tail.pop_front() {
                    if total_seq >= limit {
                        return Err(too_many_extents(limit).into());
                    }
                    let json_len = extent_record_json_len(&meta, total_seq, total_offset)
                        .map_err(|_| Fail::Internal)?;
                    if seg_count > 0 {
                        seg_json_bytes = seg_json_bytes.checked_add(1).ok_or(Fail::Internal)?;
                    }
                    seg_json_bytes = seg_json_bytes.checked_add(json_len).ok_or(Fail::Internal)?;
                    total_seq = total_seq.checked_add(1).ok_or(Fail::Internal)?;
                    total_offset = total_offset
                        .checked_add(meta.plain_size)
                        .ok_or(Fail::Internal)?;
                    seg_count += 1;
                    scan_skip += 1;
                    if (seg_count as usize) == SEGMENT_EXTENTS {
                        if pending_tail.is_empty() {
                            scan_part += 1;
                            scan_skip = 0;
                        }
                        break 'measure;
                    }
                }
                scan_part += 1;
                scan_skip = 0;
            }

            while scan_part < total_parts && (seg_count as usize) < SEGMENT_EXTENTS {
                if scan_part >= meta_fetched_until {
                    let mut len = (total_parts - meta_fetched_until).min(meta_window);
                    let staged = loop {
                        let records = bridge
                            .catalog
                            .upload_extents_meta_between(
                                target,
                                parts.number(meta_fetched_until),
                                parts.number(meta_fetched_until + len - 1),
                                SEG_META_LIMIT + 1,
                            )
                            .await
                            .inspect_err(observed.on_error(Stage::Lookup))?;
                        if records.len() <= SEG_META_LIMIT as usize {
                            break records;
                        }
                        if len == 1 {
                            return Err(Fail::Internal);
                        }
                        len = (len / 2).max(1);
                        meta_window = len;
                    };
                    meta_queue.extend(staged);
                    meta_fetched_until += len;
                }
                let want_num = parts.number(scan_part);
                while meta_queue.front().is_some_and(|e| e.part_number < want_num) {
                    let skipped = meta_queue.pop_front().ok_or(Fail::Internal)?;
                    let mut next_piece = skipped.piece + 1;
                    while meta_queue
                        .front()
                        .is_some_and(|e| e.part_number == skipped.part_number)
                    {
                        let more = meta_queue.pop_front().ok_or(Fail::Internal)?;
                        if more.piece != next_piece {
                            return Ok(None);
                        }
                        next_piece += 1;
                    }
                }
                let Some(first_ext) = meta_queue.pop_front() else {
                    return Ok(None);
                };
                if first_ext.part_number != want_num
                    || first_ext.piece != 0
                    || !parts.matches_first(scan_part, first_ext.extent_id.as_str())
                {
                    return Ok(None);
                }
                let mut part_metas = vec![first_ext];
                let mut expected_piece = 1u32;
                while meta_queue
                    .front()
                    .is_some_and(|e| e.part_number == want_num)
                {
                    let piece_ext = meta_queue.pop_front().ok_or(Fail::Internal)?;
                    if piece_ext.piece != expected_piece {
                        return Ok(None);
                    }
                    expected_piece += 1;
                    part_metas.push(piece_ext);
                }
                max_part_pieces = max_part_pieces.max(part_metas.len());
                let part_sum = part_metas
                    .iter()
                    .try_fold(0u64, |acc, m| acc.checked_add(m.plain_size))
                    .ok_or(Fail::Internal)?;
                if part_sum != parts.size(scan_part) {
                    return Ok(None);
                }
                let mut drained = part_metas.into_iter().enumerate();
                while let Some((p_i, meta)) = drained.next() {
                    if total_seq >= limit {
                        return Err(too_many_extents(limit).into());
                    }
                    let json_len = extent_record_json_len(&meta, total_seq, total_offset)
                        .map_err(|_| Fail::Internal)?;
                    if seg_count > 0 {
                        seg_json_bytes = seg_json_bytes.checked_add(1).ok_or(Fail::Internal)?;
                    }
                    seg_json_bytes = seg_json_bytes.checked_add(json_len).ok_or(Fail::Internal)?;
                    total_seq = total_seq.checked_add(1).ok_or(Fail::Internal)?;
                    total_offset = total_offset
                        .checked_add(meta.plain_size)
                        .ok_or(Fail::Internal)?;
                    seg_count += 1;
                    if (seg_count as usize) == SEGMENT_EXTENTS {
                        let rem: Vec<_> = drained.map(|(_, m)| m).collect();
                        if !rem.is_empty() {
                            pending_tail.extend(rem);
                            scan_skip = (p_i + 1) as u32;
                        } else {
                            scan_part += 1;
                            scan_skip = 0;
                        }
                        break 'measure;
                    }
                }
                scan_part += 1;
                scan_skip = 0;
            }
        }

        let stream_window = (SEG_STREAM_LIMIT / max_part_pieces).clamp(1, SEG_STREAM_PARTS);
        meta_window = ((SEG_META_LIMIT as usize) / max_part_pieces).clamp(1, SEG_META_PARTS);

        let index = segments.len() as u32;
        let seg_key = bridge.cfg.records.segment_key(set, index);
        let prefix = segment_prefix(set, index).map_err(|_| Fail::Internal)?;
        let expected_plain = (prefix.len() as u64)
            .checked_add(seg_json_bytes)
            .and_then(|v| v.checked_add(2))
            .ok_or(Fail::Internal)?;
        let (encoder, digests) =
            StreamedRecordEncoder::new(&bridge.kek, &seg_key, expected_plain, &prefix)
                .map_err(|_| Fail::Internal)?;
        let stale = Rc::new(Cell::new(false));
        let stream = build_segment_stream(
            Rc::clone(bridge),
            target.bucket.clone(),
            target.key.to_owned(),
            target.id.clone(),
            Rc::clone(parts),
            seg_start_part,
            seg_start_piece,
            seg_first_seq,
            seg_first_offset,
            seg_count,
            stream_window,
            encoder,
            Rc::clone(&stale),
        );
        let sha256 = match write_segment_streamed(
            &bridge.safety,
            &bridge.cfg.records,
            bucket,
            set,
            index,
            expected_plain,
            stream,
            digests,
        )
        .await
        {
            Ok(hash) => hash,
            Err(_) if stale.get() => return Ok(None),
            Err(error) => {
                observed.mark_error(Stage::storage(&error), &error);
                return Err(error.into());
            }
        };
        segments.push(SegmentEntry {
            seq: seg_first_seq,
            count: seg_count,
            plain_offset: seg_first_offset,
            plain_size: total_offset - seg_first_offset,
            sha256: sha256.to_vec(),
        });
        part_idx = scan_part;
        piece_skip = scan_skip;
    }

    Ok(Some((segments, total_seq)))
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
    let checksum_mode = if sha256_enabled {
        MultipartChecksum::OptionalCompositeSha256
    } else {
        MultipartChecksum::None
    };
    let listed = stream_complete_parts(bridge, &a, req, max, checksum_mode, observed).await?;
    let target = UploadTarget {
        bucket: &a.bucket.id,
        key: &a.key,
        id: &id,
    };
    let large = bridge.cfg.max_object_extents > SINGLE_RECORD_EXTENTS
        && bridge
            .catalog
            .upload_state(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
            == Some(UploadState::Open)
        && bridge
            .catalog
            .upload_extents_held(&id, 0)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
            > u64::from(SINGLE_RECORD_EXTENTS);
    let initial = if large && sha256_enabled {
        bridge
            .catalog
            .upload_row(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
    } else {
        None
    };
    let mut sha256_response = checksum_type.is_some()
        || listed.has_any_checksum()
        || initial
            .as_ref()
            .is_some_and(|upload| upload.sha256_composite || upload.result_checksum_json.is_some());
    if !sha256_response && initial.is_some() {
        sha256_response = bridge
            .catalog
            .upload_has_part_sha256(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?;
    }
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
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    request: &CompletionRequest,
    mut initial: Option<UploadRow>,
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
    let digest = listed.receipt_digest();

    let mut lost_at: Option<u64> = None;
    for _ in 0..COMPLETE_ATTEMPTS {
        let loaded = match initial.take() {
            Some(upload) => Some(upload),
            None => bridge
                .catalog
                .upload_row(&target)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?,
        };
        let Some(upload) = loaded else {
            return Err(ErrorCode::NoSuchUpload.into());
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
        let publication = plan_paged(
            &bridge.catalog,
            &target,
            listed,
            upload.sha256_composite || a.headers.get("x-amz-checksum-type") == Some("COMPOSITE"),
            observed,
        )
        .await?;
        let max = bridge.cfg.max_object_bytes;
        if publication.size > max {
            return Err(super::common::object_too_large(max).into());
        }
        if request.deferred && publication.checksum.is_some() {
            return Err(ErrorCode::SlowDown.into());
        }
        observed.record_size(publication.size);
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
        let check_held =
            limit > SINGLE_RECORD_EXTENTS || publication.parts.len() > FLAT_STREAM_THRESHOLD;
        let held = if check_held {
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
        let use_segments = held > u64::from(SINGLE_RECORD_EXTENTS);
        let stream_flat = !use_segments
            && (publication.parts.len() > FLAT_STREAM_THRESHOLD
                || held > FLAT_STREAM_THRESHOLD as u64);

        enum PreparedComplete {
            SmallFlat {
                rows: Vec<ExtentRow>,
                sliced: bool,
            },
            StreamFlat {
                parts: Rc<CompactListedParts>,
                plan: FlatMetaPlan,
            },
            Segmented {
                set: String,
                segments: Vec<SegmentEntry>,
                _charge: Charge,
            },
        }

        let (count, prepared) = if use_segments {
            let charge = bridge
                .budget
                .charge_in_turn(SEGMENTED_COMPLETE_BYTES)
                .await?;
            let set =
                mint_segment_set(&bridge.cfg.records, bridge.clock.now()).map_err(Fail::from)?;
            let mut seg_parts = publication.parts;
            seg_parts.compact_to_hashes();
            let parts_rc = Rc::new(seg_parts);
            let Some((segments, count)) =
                stream_segments(bridge, &a.bucket, &target, &parts_rc, &set, limit, observed)
                    .await?
            else {
                lost_at = Some(upload.revision);
                continue;
            };
            drop(parts_rc);
            if count > limit {
                return Err(too_many_extents(limit).into());
            }
            (
                count,
                PreparedComplete::Segmented {
                    set,
                    segments,
                    _charge: charge,
                },
            )
        } else if stream_flat {
            let Some(plan) = gather_flat_meta(
                &bridge.catalog,
                &target,
                &publication.parts,
                limit,
                observed,
            )
            .await?
            else {
                lost_at = Some(upload.revision);
                continue;
            };
            let count = plan.count;
            (
                count,
                PreparedComplete::StreamFlat {
                    parts: Rc::new(publication.parts),
                    plan,
                },
            )
        } else {
            let staged = bridge
                .catalog
                .upload_extents(&target, limit.min(SINGLE_RECORD_EXTENTS) + 1)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?;
            if staged.len() as u64 > u64::from(limit) {
                return Err(too_many_extents(limit).into());
            }
            let sliced = staged.iter().any(|p| p.piece > 0);
            let Some(extents) = place(&publication.parts, 0..publication.parts.len(), staged, 0, 0)
            else {
                lost_at = Some(upload.revision);
                continue;
            };
            let count = extents.len() as u32;
            (
                count,
                PreparedComplete::SmallFlat {
                    rows: extents,
                    sliced,
                },
            )
        };
        if match &prepared {
            PreparedComplete::SmallFlat { sliced, .. } => *sliced,
            PreparedComplete::StreamFlat { plan, .. } => plan.sliced,
            PreparedComplete::Segmented { .. } => true,
        } {
            if let Err(error) = bridge.raise_stamp().await {
                restore_gate_observed(bridge, observed).await?;
                observed.mark_error(Stage::stamp(&error), &error);
                return Err(ErrorCode::SlowDown.into());
            }
        }
        let now = bridge.clock.now();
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
        enum PostJobIds {
            None,
            Vec(Vec<ExtentId>),
            Compact(CompactIds),
        }
        let (outcome, post_ids) = match prepared {
            PreparedComplete::Segmented {
                set,
                segments,
                _charge,
            } => {
                let record = finish_segmented_head(
                    &bridge.catalog,
                    &bridge.safety,
                    &bridge.kek,
                    &bridge.cfg.records,
                    &a.bucket,
                    &generation,
                    set,
                    segments,
                )
                .await
                .inspect_err(|error| observed.mark_error(Stage::storage(error), error))?;
                let commit = CompleteUploadRanges {
                    headers_sent: request.deferred,
                    generation: generation.clone(),
                    part_ranges: listed.part_ranges(),
                    mark_post_sent: false,
                    now,
                };
                let outcome = bridge
                    .catalog
                    .complete_upload_ranges_stamped(
                        &target,
                        upload.revision,
                        &digest,
                        &commit,
                        condition.as_ref(),
                        record,
                    )
                    .await
                    .inspect_err(observed.on_error(Stage::Commit))?;
                (outcome, PostJobIds::None)
            }
            PreparedComplete::StreamFlat { parts, plan } => {
                let name = bridge.cfg.records.generation_key(&generation.id);
                let prefix =
                    generation_manifest_prefix(&a.bucket, &generation).map_err(Fail::from)?;
                let expected_plain = (prefix.len() as u64)
                    .checked_add(plan.extents_json_bytes)
                    .and_then(|v| v.checked_add(2))
                    .ok_or(Fail::Internal)?;
                let (encoder, digests) =
                    StreamedRecordEncoder::new(&bridge.kek, &name, expected_plain, &prefix)
                        .map_err(Fail::from)?;
                let stale = Rc::new(Cell::new(false));
                let stream = build_flat_manifest_stream(
                    Rc::clone(bridge),
                    a.bucket.id.clone(),
                    a.key.clone(),
                    id.clone(),
                    Rc::clone(&parts),
                    encoder,
                    Rc::clone(&stale),
                );
                let record = match write_generation_streamed(
                    &bridge.catalog,
                    &bridge.safety,
                    &bridge.cfg.records,
                    &a.bucket,
                    &generation,
                    expected_plain,
                    stream,
                    digests,
                )
                .await
                {
                    Ok(rec) => rec,
                    Err(_) if stale.get() => {
                        lost_at = Some(upload.revision);
                        continue;
                    }
                    Err(error) => {
                        observed.mark_error(Stage::storage(&error), &error);
                        return Err(error.into());
                    }
                };
                let post_ids = match plan.sliced_ids {
                    Some(ids) => {
                        drop(parts);
                        ids
                    }
                    None => Rc::try_unwrap(parts)
                        .ok()
                        .expect("unique parts owner")
                        .into_first_ids(),
                };
                let commit = CompleteUploadRanges {
                    headers_sent: request.deferred,
                    generation: generation.clone(),
                    part_ranges: listed.part_ranges(),
                    mark_post_sent: true,
                    now,
                };
                let outcome = bridge
                    .catalog
                    .complete_upload_ranges_stamped(
                        &target,
                        upload.revision,
                        &digest,
                        &commit,
                        condition.as_ref(),
                        record,
                    )
                    .await
                    .inspect_err(observed.on_error(Stage::Commit))?;
                (outcome, PostJobIds::Compact(post_ids))
            }
            PreparedComplete::SmallFlat { rows, .. } => {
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
                let outcome = bridge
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
                    .inspect_err(observed.on_error(Stage::Commit))?;
                let ids = rows.into_iter().map(|e| e.id).collect();
                (outcome, PostJobIds::Vec(ids))
            }
        };
        let (outcome, version) = outcome;
        match outcome {
            PublishOutcome::Applied => {
                match post_ids {
                    PostJobIds::None => {}
                    PostJobIds::Vec(ids) => send_post_jobs(bridge, &generation.id, ids, now).await,
                    PostJobIds::Compact(ids) => {
                        send_post_jobs_compact(bridge, &generation.id, &ids, now).await
                    }
                }
                let mut response =
                    complete_response(a, publication.etag, publication.checksum, now.0)?;
                super::versioning::with_version(&mut response, &version);
                return Ok(response);
            }
            PublishOutcome::Refused(record) => {
                // Nothing was published under this id, so its record
                // must not publish it in a replay either. Best effort: a
                // record left behind replays as a PUT that failed, and
                // under everything that follows it on the key, which
                // the floor raised for it holds to a later id.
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
                if let Some(condition) = &condition {
                    // A conditional Complete says `412` or `404` only
                    // when no record of it is left: with one, a replay
                    // could publish what the answer says was refused.
                    // The same for a record that was kept because a row
                    // exists under its id: a replay may have published it.
                    if !discarded
                        .inspect_err(|error| observed.mark_error(discard_failure(error), error))?
                    {
                        observed.mark_stage(Stage::Commit);
                        return Err(Fail::Internal);
                    }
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
