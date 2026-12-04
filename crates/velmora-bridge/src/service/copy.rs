//! CopyObject: a new generation that references the extents of its source.
//!
//! Nothing is read, re-encrypted or posted. The copy is one catalogue
//! batch, guarded on the source still being the live object it was when
//! its conditions were checked. From then on the extents are in service
//! for as long as either generation is live.
//!
//! Served only when `SERVER_SIDE_COPY` is on (see `BridgeConfig`).
//!
//! `If-None-Match: *` and `If-Match` are conditions on the destination
//! key, as for a PutObject, and judged by the same batch. The
//! `x-amz-copy-source-if-*` headers are conditions on the source.
//!
//! Not served, each `501 NotImplemented`:
//! - a source in another bucket. Its file keys are wrapped under that
//!   bucket's data key, so the copy would need a second wrapped key per
//!   extent;
//! - a source `versionId` where the catalogue has no versioning, and in
//!   UploadPartCopy;
//! - a checksum algorithm other than the one stored with the source.

use std::cell::Cell;

use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::{CommitResult, UploadMetadata};
use velmora_s3_proto::{
    ChecksumAlgorithm, Conditions, ErrorCode, Headers, ObjectMetadata, Policy, Target,
};

use super::common::{
    catalog_error, check_precondition_observed, discard_before_retry, hold_precondition, internal,
    mark_noted, metadata_json, noted, object_too_large, restore_gate_observed, s3_error,
    stored_checksum, stored_headers, unavailable, Authed,
};
use crate::config::SINGLE_RECORD_EXTENTS;
use crate::metrics::{FailureStage as Stage, Fault, RequestObservation};
use crate::ports::{
    BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector, PublishOutcome,
};
use crate::recovery::{id_after, write_generation};
use crate::types::{
    Body, Bucket, CopyGeneration, ExtentRow, GenerationId, GenerationRow, GenerationState,
    Precondition, S3Response, VersionRef, VersionStamp,
};

/// Times the copy is re-planned when the source changes under it.
const ATTEMPTS: usize = 3;

/// The key `x-amz-copy-source` names, in the request's own bucket.
///
/// The value is `/bucket/key` or `bucket/key`, percent-encoded like a
/// request path, so it is parsed by the same rules.
pub(super) fn source_key(
    headers: &Headers,
    policy: &Policy,
    bucket: &Bucket,
) -> Result<String, S3Response> {
    match source_version(headers, policy, bucket, false)? {
        (key, None) => Ok(key),
        (_, Some(_)) => Err(S3Response::not_implemented()),
    }
}

/// [`source_key`] with the `versionId` the source names, read only where
/// `versions` (the catalogue has versioning); elsewhere one is
/// `NotImplemented`.
fn source_version(
    headers: &Headers,
    policy: &Policy,
    bucket: &Bucket,
    versions: bool,
) -> Result<(String, Option<VersionRef>), S3Response> {
    let value = headers
        .get("x-amz-copy-source")
        .ok_or_else(|| s3_error(ErrorCode::InvalidRequest))?;
    let raw = if value.starts_with('/') {
        value.to_owned()
    } else {
        format!("/{value}")
    };
    let source = Target::parse(&raw, policy).map_err(s3_error)?;
    let version = match source.query() {
        [] => None,
        [(name, _)] if name == b"versionId" && !versions => {
            return Err(S3Response::not_implemented())
        }
        [(name, value)] if name == b"versionId" => Some(
            std::str::from_utf8(value)
                .ok()
                .and_then(VersionRef::parse)
                .ok_or_else(|| s3_error(ErrorCode::InvalidArgument))?,
        ),
        _ => return Err(s3_error(ErrorCode::InvalidArgument)),
    };
    let key = source
        .key
        .filter(|k| !k.is_empty())
        .ok_or_else(|| s3_error(ErrorCode::InvalidArgument))?;
    // The caller holds write on the destination bucket, which includes
    // read. Any other bucket is refused without a lookup, so the answer
    // says nothing about which buckets exist.
    if source.bucket != bucket.name {
        return Err(S3Response::error(
            501,
            "NotImplemented",
            "Copying from another bucket is not implemented.",
        ));
    }
    Ok((key, version))
}

/// Judges the `x-amz-copy-source-if-*` conditions of a copy on the
/// generation it reads from.
fn check_source(headers: &Headers, generation: &GenerationRow) -> Result<(), S3Response> {
    let metadata = ObjectMetadata::new(
        generation.id.as_str().to_owned(),
        generation.size,
        generation.etag.clone(),
        generation.created_at.secs().0,
        stored_headers(generation).ok_or_else(internal)?,
        stored_checksum(generation),
    )
    .map_err(|_| internal())?;
    Conditions::from_copy_source(headers)
        .check_copy_source(&metadata)
        .map_err(s3_error)
}

/// The live generation a copy reads from, after its
/// `x-amz-copy-source-if-*` conditions held: the generation row alone.
/// UploadPartCopy reads the extents of its range by the id of this
/// generation, as a GET does.
pub(super) async fn source_generation<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    headers: &Headers,
    bucket: &Bucket,
    key: &str,
    fault: &Cell<Option<Fault>>,
) -> Result<GenerationRow, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let Some(generation) = bridge
        .catalog
        .live_generation(&bucket.id, key)
        .await
        .map_err(|e| noted(fault, e))?
    else {
        return Err(s3_error(ErrorCode::NoSuchKey));
    };
    check_source(headers, &generation)?;
    Ok(generation)
}

/// The answer to a CopyObject whose source has more extents than one
/// copy takes ([`SINGLE_RECORD_EXTENTS`]). S3 refuses a CopyObject of
/// more than 5 GB the same way, and clients copy a large object in
/// parts.
fn source_too_large() -> S3Response {
    S3Response::error(
        400,
        "InvalidRequest",
        "The specified copy source is larger than the maximum allowable size for a copy \
         source. Copy it in parts with UploadPartCopy.",
    )
}

/// The live object a CopyObject shares its extents with, every extent
/// row of it, after the `x-amz-copy-source-if-*` conditions held.
///
/// A copy names every extent of its source in one recovery record and
/// loads every row for that, so a source of more than
/// [`SINGLE_RECORD_EXTENTS`] extents is refused, and it is refused on
/// its generation row, before any extent row is read. The key can get
/// another generation between the two reads, so what was loaded is
/// judged again, on its conditions and on its count; only in that
/// window are the rows of a source above the limit read before it is
/// refused.
async fn source_object<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    headers: &Headers,
    bucket: &Bucket,
    key: &str,
    version: Option<&VersionRef>,
    fault: &Cell<Option<Fault>>,
) -> Result<(GenerationRow, Vec<ExtentRow>, VersionStamp), S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if let Some(version) = version {
        return source_by_version(bridge, headers, bucket, key, version, fault).await;
    }
    let seen = source_generation(bridge, headers, bucket, key, fault).await?;
    let max = bridge.cfg.max_object_bytes;
    if seen.size > max {
        return Err(object_too_large(max));
    }
    if seen.extent_count > SINGLE_RECORD_EXTENTS {
        return Err(source_too_large());
    }
    let Some((generation, extents)) = bridge
        .catalog
        .live_object(&bucket.id, key)
        .await
        .map_err(|e| noted(fault, e))?
    else {
        return Err(s3_error(ErrorCode::NoSuchKey));
    };
    if generation.id != seen.id {
        check_source(headers, &generation)?;
        if generation.size > max {
            return Err(object_too_large(max));
        }
    }
    let count = u32::try_from(extents.len()).unwrap_or(u32::MAX);
    if generation.extent_count.max(count) > SINGLE_RECORD_EXTENTS {
        return Err(source_too_large());
    }
    let stamp = current_stamp(bridge, bucket, &generation.id, fault).await?;
    Ok((generation, extents, stamp))
}

/// The version the current source of a copy is, by the id of the
/// generation copied (so a later write to the key does not change it):
/// none where the bucket never had versioning configured.
async fn current_stamp<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    id: &GenerationId,
    fault: &Cell<Option<Fault>>,
) -> Result<VersionStamp, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    if !bridge.catalog.bucket_versioning_enabled()
        || bridge
            .catalog
            .bucket_versioning(&bucket.id)
            .await
            .map_err(|e| noted(fault, e))?
            .is_none()
    {
        return Ok(VersionStamp::Unversioned);
    }
    let stamp = bridge
        .catalog
        .generation_stamp(&bucket.id, id)
        .await
        .map_err(|e| noted(fault, e))?;
    Ok(match stamp {
        VersionStamp::Id(_) => stamp,
        VersionStamp::Null | VersionStamp::Unversioned => VersionStamp::Null,
    })
}

/// The version a CopyObject names with `?versionId=` in its source, with
/// every extent row of it. A delete marker is `InvalidRequest`, as S3
/// answers a copy from one; a version that is not there,
/// `NoSuchVersion`. The batch holds the copy to the version still being
/// there ([`Catalog::copy_generation_stamped`]).
async fn source_by_version<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    headers: &Headers,
    bucket: &Bucket,
    key: &str,
    version: &VersionRef,
    fault: &Cell<Option<Fault>>,
) -> Result<(GenerationRow, Vec<ExtentRow>, VersionStamp), S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let found = bridge
        .catalog
        .object_version(&bucket.id, key, version)
        .await
        .map_err(|e| noted(fault, e))?
        .ok_or_else(super::versioning::no_such_version)?;
    if found.delete_marker {
        return Err(S3Response::error(
            400,
            "InvalidRequest",
            "The source of a copy request may not specifically refer to a delete marker by \
             version id.",
        ));
    }
    let stamp = super::versioning::stamp_of(found.versioned, &found.generation.id);
    let generation = found.generation;
    check_source(headers, &generation)?;
    if generation.extent_count > SINGLE_RECORD_EXTENTS {
        return Err(source_too_large());
    }
    // Every extent, by the range of the whole object. An empty object's
    // one empty extent begins at 0, where a range of one byte looks.
    let extents = bridge
        .catalog
        .extents_in(&generation.id, 0, generation.size.max(1))
        .await
        .map_err(|e| noted(fault, e))?;
    if u32::try_from(extents.len()).ok() != Some(generation.extent_count) {
        // Taken by a delete of the version since it was read.
        return Err(super::versioning::no_such_version());
    }
    Ok((generation, extents, stamp))
}

/// `PUT /bucket/key` with `x-amz-copy-source`. The caller authenticated
/// the request and passed the mutation gates.
pub(super) async fn copy_object<C, B, N, J, K, T>(
    bridge: &Bridge<C, B, N, J, K, T>,
    authed: &Authed,
    declared: Option<u64>,
    body: Body,
    condition: Option<Precondition>,
    observed: &mut RequestObservation,
) -> Result<S3Response, S3Response>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    let (bucket, key) = authed.object()?;
    if !bridge.cfg.server_side_copy {
        observed.mark_fault(Stage::Other, Fault::named("CopyDisabled"));
        return Err(S3Response::error(
            501,
            "NotImplemented",
            "Server-side copy is not enabled.",
        ));
    }
    // A copy has no body; one that was sent would be silently dropped.
    // It can come without a declared length, so the stream is asked too.
    if declared.is_some_and(|len| len != 0) || !crate::ingress::body_is_empty(body).await {
        return Err(s3_error(ErrorCode::InvalidRequest));
    }
    if authed.headers.get("x-amz-copy-source-range").is_some() {
        return Err(s3_error(ErrorCode::InvalidRequest));
    }
    // No bytes arrive, so there is nothing a checksum value could be
    // checked against.
    if ChecksumAlgorithm::ALL
        .iter()
        .any(|a| authed.headers.get(a.header()).is_some())
    {
        return Err(s3_error(ErrorCode::InvalidRequest));
    }
    let wanted = authed
        .headers
        .get("x-amz-checksum-algorithm")
        .or_else(|| authed.headers.get("x-amz-sdk-checksum-algorithm"))
        .map(|name| {
            ChecksumAlgorithm::from_name(name).ok_or_else(|| s3_error(ErrorCode::InvalidRequest))
        })
        .transpose()?;
    let replacement = UploadMetadata::from_headers(&authed.headers).map_err(s3_error)?;
    let replace = match authed.headers.get("x-amz-metadata-directive") {
        None | Some("COPY") => false,
        Some("REPLACE") => true,
        Some(_) => return Err(s3_error(ErrorCode::InvalidArgument)),
    };
    let (source, source_version) = source_version(
        &authed.headers,
        &authed.policy,
        bucket,
        bridge.catalog.bucket_versioning_enabled(),
    )?;
    // Copying a version of the key onto the key restores it, as in S3.
    if source == key && !replace && source_version.is_none() {
        return Err(S3Response::error(
            400,
            "InvalidRequest",
            "This copy request is illegal because it is trying to copy an object to itself \
             without changing the object's metadata.",
        ));
    }

    for _ in 0..ATTEMPTS {
        // A condition on the destination that does not hold now is
        // answered before anything is written for the copy, the floor of
        // the key included.
        if let Some(condition) = &condition {
            check_precondition_observed(bridge, &bucket.id, key, condition, observed).await?;
        }
        let fault = Cell::new(None);
        let (from, extents, from_version) = source_object(
            bridge,
            &authed.headers,
            bucket,
            &source,
            source_version.as_ref(),
            &fault,
        )
        .await
        .inspect_err(|_| mark_noted(observed, Stage::Lookup, &fault))?;
        observed.record_size(from.size);
        // The copy keeps the checksum stored with the source. Computing
        // another one would mean reading every byte.
        if wanted.is_some_and(|a| stored_checksum(&from).map(|c| c.algorithm()) != Some(a)) {
            return Err(S3Response::error(
                501,
                "NotImplemented",
                "A copy keeps the checksum of its source; computing another is not implemented.",
            ));
        }
        // The newest id on the destination key, its live generation or
        // its floor, so that the copy's id sorts after it. The batch
        // holds the copy to that. The floor also covers the attempt that
        // lost: should its record have survived, it sorts before this
        // one. The id of the source does not matter: a replay applies
        // the two records in either order (`sql/replay.rs`), and a copy
        // onto its own source finds it as the newest id of the key.
        let newest = bridge
            .catalog
            .newest_id(&bucket.id, key)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))
            .map_err(catalog_error)?;
        let now = bridge.clock.now();
        let mut rand = [0u8; 8];
        SystemRng.fill_bytes(&mut rand).map_err(|_| internal())?;
        let (content_json, user_meta_json) = if replace {
            metadata_json(&replacement)
        } else {
            (from.content_json.clone(), from.user_meta_json.clone())
        };
        let generation = GenerationRow {
            id: id_after(now, newest.as_ref(), rand),
            bucket_id: bucket.id.clone(),
            key: key.to_owned(),
            state: GenerationState::Live,
            size: from.size,
            etag: from.etag.clone(),
            // The bytes are the source's, whatever the directive says.
            checksum_json: from.checksum_json.clone(),
            content_json,
            user_meta_json,
            extent_count: from.extent_count,
            created_at: now,
            retired_at: None,
        };
        let result = CommitResult {
            bucket: bucket.name.clone(),
            key: key.to_owned(),
            etag: generation.etag.clone(),
            checksum: stored_checksum(&generation),
            modified_ms: now.0,
        };
        // A condition on the destination that does not hold ends the
        // copy here, before a record exists under this id.
        hold_precondition(
            bridge,
            &bucket.id,
            key,
            &generation.id,
            condition.as_ref(),
            observed,
        )
        .await?;
        // The recovery record is durable before the catalogue batch, as
        // for a PUT. It describes every extent in full, so a replay can
        // rebuild the copy when the source it shares them with is gone.
        // The extents have the same places in the copy as in the source.
        let record = write_generation(
            &bridge.catalog,
            &bridge.safety,
            &bridge.kek,
            &bridge.cfg.records,
            bucket,
            &generation,
            &extents,
        )
        .await
        .map_err(|error| {
            observed.mark_error(Stage::storage(&error), &error);
            catalog_error(error)
        })?;
        drop(extents);
        let copy = CopyGeneration {
            generation,
            source: from.id,
            source_key: source.clone(),
            now,
        };
        let refused = match bridge
            .catalog
            .copy_generation_stamped(&copy, condition.as_ref(), record, source_version.is_some())
            .await
            .inspect_err(observed.on_error(Stage::Commit))
            .map_err(catalog_error)?
        {
            (PublishOutcome::Applied, version) => {
                let mut response = result
                    .copy_response()
                    .map(super::common::from_proto)
                    .map_err(|_| internal())?;
                super::versioning::with_version(&mut response, &version);
                if let Some(id) = from_version.header() {
                    response
                        .headers
                        .push(("x-amz-copy-source-version-id".into(), id.to_owned()));
                }
                return Ok(response);
            }
            (PublishOutcome::Refused(record) | PublishOutcome::Fenced(record), _) => record,
            (PublishOutcome::QuotaRefused(record, reason), _) => {
                super::common::discard_quota_refusal(bridge, &copy.generation, record, observed)
                    .await?;
                return Err(super::common::quota_refused(reason));
            }
            (PublishOutcome::FencedOverloaded(_), _) => {
                observed.mark_fault(Stage::Commit, Fault::named("FencedOverloaded"));
                return Err(s3_error(ErrorCode::SlowDown));
            }
        };
        // The source was overwritten or deleted since it was read, the
        // destination got a generation this id does not sort after, or
        // the condition on the destination no longer holds.
        // Nothing was published under this id, so its record must not
        // publish it in a replay either. A record that cannot be removed
        // ends the request: no copy was made, and the caller is told so.
        discard_before_retry(
            bridge,
            &copy.generation,
            refused,
            condition.is_some(),
            observed,
        )
        .await?;
        // Refused as well when a replay started after this request
        // passed the gate.
        restore_gate_observed(bridge, observed).await?;
        // Plan again against what is live now.
    }
    observed.mark_fault(Stage::Commit, Fault::named("AttemptsExhausted"));
    Err(unavailable())
}
