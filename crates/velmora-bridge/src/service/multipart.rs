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
    verify, Authority, ChecksumAlgorithm, Credential, DecodedUpload, ErrorCode, Headers, Limits,
    PartUploadValidator, Policy, StoredChecksum, Target, UploadValidator, VerifiedRequest,
};
use zeroize::Zeroizing;

use crate::config::{BridgeConfig, Maintenance};
use velmora::media::HEADER_SIZE;

use crate::config::SINGLE_RECORD_EXTENTS;
use crate::crypto::{seal_extent, unwrap_bdk, unwrap_secret, WrappedKey};
use crate::ingress::{
    body_is_empty, declared_length, part_stream_charge, read_upload, upload_lengths,
    upload_part_lengths, Charge, IngressError, SealedUpload, UploadLengths, UploadReadError,
};
use crate::intents::WRITER_MAX_AGE_MS;
use crate::keepalive::{Deferred, XML_DECLARATION};
use crate::metrics::{FailureStage as Stage, Fault, RequestObservation};
use crate::ports::{
    BlobMeta, BlobStore, Bridge, Catalog, Clock, Guard, JobSink, Kek, NntpConnector,
    PublishOutcome, StreamMeta, UploadTarget,
};
use crate::recovery::{id_after, write_generation, SegmentWriter, SEGMENT_EXTENTS};
use crate::service::common::{
    auth_refused, check_precondition_observed, discard_failure, discard_refused,
    discard_unless_present, header_refused, hold_precondition, host_refused, parse_stored_checksum,
    precondition, restore_gate_observed, send_post_jobs, serialize_metadata, signed_host,
    store_streamed, writes_refused, REGION_ALIASES,
};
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
const KEY_MODE_RANDOM: u8 = 1;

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
        (key.access_key_id == access_key).then(|| Credential {
            secret: &key.secret,
            principal: &key.principal,
        })
    }

    fn authorize(&self, principal: &str, _method: &str, target: &Target) -> bool {
        if !self.key.as_ref().is_some_and(|k| {
            k.principal == principal && !crate::entry::is_internal_key(&k.access_key_id)
        }) {
            return false;
        }
        if !self.granted {
            self.no_bucket.set(true);
        }
        self.writable_bucket.as_deref() == Some(target.bucket.as_str())
    }
}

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
    let entry = crate::entry::Entry::of(&req.headers);
    if let Some(akid) = presented_access_key(&target, &headers).filter(|akid| entry.admits(akid)) {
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
            Fail::S3(ErrorCode::NoSuchBucket)
        } else {
            Fail::Response(auth_refused(code, &policy, &headers, &target))
        }
    })?;
    observed.record_principal(&verified.principal);
    let bucket = bucket.ok_or(ErrorCode::NoSuchBucket)?;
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
    let Some((UploadState::Open, sha256_composite)) =
        bridge
            .catalog
            .upload_status(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
    else {
        return Err(ErrorCode::NoSuchUpload.into());
    };

    let extent_id = ExtentId::mint(random()?);
    let bdk = || {
        unwrap_bdk(
            &bridge.kek,
            a.bucket.kek_version,
            &a.bucket.id,
            &a.bucket.bdk_wrapped,
        )
    };
    let stored = if copy {
        let (body, charge) = copied_part(bridge, &a, &req.headers, req.body, observed).await?;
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
    } else {
        let lengths = upload_part_lengths(&req.headers, bridge.cfg.max_put_bytes)?;
        if lengths.decoded > bridge.cfg.max_extent_bytes {
            return sliced_part(bridge, &a, &target, number, req.body, lengths, observed).await;
        }
        let validator = UploadValidator::new(&a.headers, &a.verified, &a.policy)?;
        let bdk = bdk()?;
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
        Guard::Lost => Err(ErrorCode::NoSuchUpload.into()),
    }
}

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
            give_up().await;
            observed.mark_error(Stage::Commit, &error);
            return Err(Fail::Internal);
        }
    }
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

async fn copied_part<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    a: &Authed,
    raw: &[(String, String)],
    sent: crate::types::Body,
    observed: &mut RequestObservation,
) -> Outcome<(Vec<u8>, Charge)>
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
    let (body, mut charge) =
        super::get::read_range(bridge, &a.bucket, extents, start, len, observed).await?;
    charge.absorb(
        bridge
            .budget
            .charge(len)
            .await
            .inspect_err(observed.on_error(Stage::Budget))?,
    );
    Ok((body, charge))
}

fn receipt_digest(listed: &[PartEvidence]) -> [u8; 32] {
    let mut h = Sha256::new();
    if listed.iter().any(|part| part.checksum.is_some()) {
        h.update(b"\0sha256-parts");
        for part in listed {
            let etag = bare_etag(&part.etag).as_bytes();
            h.update(part.number.to_be_bytes());
            h.update((etag.len() as u64).to_be_bytes());
            h.update(etag);
            h.update([u8::from(part.checksum.is_some())]);
            if let Some(checksum) = &part.checksum {
                h.update(checksum);
            }
        }
        return h.finalize().into();
    }
    for p in listed {
        h.update(p.number.to_string().as_bytes());
        h.update(b":");
        h.update(bare_etag(&p.etag).as_bytes());
        h.update(b"\n");
    }
    h.finalize().into()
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
        if let Some(checksum) = &want.checksum {
            if have.checksum_sha256.as_deref() != Some(STANDARD.encode(checksum).as_str()) {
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
    let requires_composite =
        requires_composite || listed.iter().any(|part| part.checksum.is_some());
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

fn place(
    parts: &[ListedPart],
    staged: Vec<PartExtent>,
    first_seq: u32,
    mut offset: u64,
) -> Option<(Vec<ExtentRow>, Vec<PartPlacement>)> {
    let mut by_part: HashMap<u16, Vec<ExtentRow>> = HashMap::new();
    for PartExtent {
        part_number,
        piece,
        extent,
    } in staged
    {
        let rows = by_part.entry(part_number).or_default();
        if usize::try_from(piece).ok() != Some(rows.len()) {
            return None;
        }
        rows.push(extent);
    }
    let mut out = Vec::new();
    let mut starts = Vec::with_capacity(parts.len());
    for part in parts {
        let rows = by_part.remove(&part.number)?;
        if rows.first().map(|e| &e.id) != Some(&part.first) {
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
    if let Some((upload, _)) = bridge
        .catalog
        .upload(target)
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
                    SEGMENT_EXTENTS as u32 + 1,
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
        seq += extents.len() as u32;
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
            MultipartChecksum::OptionalCompositeSha256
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
            .upload(&target)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))?
    } else {
        None
    };
    let sha256_response = checksum_type.is_some()
        || listed.iter().any(|part| part.checksum.is_some())
        || initial.as_ref().is_some_and(|(upload, parts)| {
            upload.sha256_composite
                || upload.result_checksum_json.is_some()
                || parts.iter().any(|part| part.checksum_sha256.is_some())
        });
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
    mut initial: Option<(UploadRow, Vec<UploadPartRow>)>,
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
        let loaded = match initial.take() {
            Some(upload) => Some(upload),
            None => bridge
                .catalog
                .upload(&target)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))?,
        };
        let Some((upload, parts)) = loaded else {
            return Err(ErrorCode::NoSuchUpload.into());
        };
        match upload.state {
            UploadState::Open => {}
            UploadState::Aborted => return Err(ErrorCode::NoSuchUpload.into()),
            UploadState::Completed => {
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
            (extents.len() as u32, extents, None, None)
        };
        if sliced {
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
                let discarded = discard_unless_present(bridge, &generation, record).await;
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
            PublishOutcome::Fenced(record) => {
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
