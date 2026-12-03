//! S3 bucket versioning: `GET|PUT /<bucket>?versioning`,
//! `GET /<bucket>?versions` and the `versionId` helpers of the object
//! routes. Served only where [`Catalog::bucket_versioning_enabled`]
//! (the PostgreSQL catalogue); elsewhere the router answers
//! `NotImplemented` before any of this runs.
//!
//! A bucket opts in with PutBucketVersioning. Until it does, nothing here
//! changes what its requests do or answer.

use std::rc::Rc;

use velmora_s3_proto::mutation::{parse_versioning, versioning_response, MAX_VERSIONING_BYTES};
use velmora_s3_proto::versions::{ListObjectVersions, VersionRow};
use velmora_s3_proto::{ErrorCode, Target, UploadValidator};

use super::common::{
    authenticate_observed, catalog_error, from_proto, mutation_gate, policy_with, restore_gate,
    s3_error, signed_host,
};
use crate::config::Maintenance;
use crate::ingress::{read_upload, upload_lengths, UploadReadError};
use crate::metrics::RequestObservation;
use crate::ports::{BlobStore, Bridge, Catalog, Clock, Guard, JobSink, Kek, NntpConnector};
use crate::types::{
    BucketId, GenerationId, Method, RespBody, S3Request, S3Response, UnixMs, VersionQuery,
    VersionRef, VersionStamp, VersioningStatus,
};

/// Catalogue reads one ListObjectVersions page may spend; a page that
/// runs out is returned truncated with valid markers.
const QUERY_BUDGET: u32 = 50;

/// The `versionId` of an object request, if it names one. Present more
/// than once: `InvalidRequest`. Neither `null` nor an id this service
/// mints: `InvalidArgument`, as S3 answers an ill-formed version id.
pub(super) fn requested_version(target: &Target) -> Result<Option<VersionRef>, S3Response> {
    let mut values = target
        .query()
        .iter()
        .filter(|(name, _)| name.as_slice() == b"versionId")
        .map(|(_, value)| value);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(s3_error(ErrorCode::InvalidRequest));
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(VersionRef::parse)
        .map(Some)
        .ok_or_else(invalid_version)
}

fn invalid_version() -> S3Response {
    S3Response::error_with(
        400,
        "InvalidArgument",
        "Invalid version id specified",
        &[("ArgumentName", "versionId")],
    )
}

/// Adds `x-amz-version-id` for a version that has one to show.
pub(super) fn with_version(response: &mut S3Response, stamp: &VersionStamp) {
    if let Some(id) = stamp.header() {
        response
            .headers
            .push(("x-amz-version-id".into(), id.to_owned()));
    }
}

/// Marks a response as about the delete marker `stamp`.
pub(super) fn with_marker(response: &mut S3Response, stamp: &VersionStamp) {
    response
        .headers
        .push(("x-amz-delete-marker".into(), "true".into()));
    with_version(response, stamp);
}

pub(super) fn no_such_version() -> S3Response {
    S3Response::error(
        404,
        "NoSuchVersion",
        "The specified version does not exist.",
    )
}

/// A GET or HEAD of a delete marker by its version id, with the time the
/// marker was written.
pub(super) fn marker_not_allowed(stamp: &VersionStamp, written: UnixMs) -> S3Response {
    let mut response = S3Response::error(
        405,
        "MethodNotAllowed",
        "The specified method is not allowed against this resource.",
    );
    with_marker(&mut response, stamp);
    if let Some(date) = velmora_s3_proto::http_date(written.secs().0) {
        response.headers.push(("last-modified".into(), date));
    }
    response
}

/// The stamp a version shows: its id, or `null`.
pub(super) fn stamp_of(versioned: bool, id: &GenerationId) -> VersionStamp {
    VersionStamp::of(id, versioned, true)
}

/// `GET|PUT /<bucket>?versioning`.
pub(super) async fn configuration<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    match handle_configuration(bridge, req, observed).await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn handle_configuration<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Result<S3Response, S3Response> {
    let authed = authenticate_observed(bridge, &req, observed).await?;
    let bucket = authed
        .bucket
        .as_ref()
        .ok_or_else(|| s3_error(ErrorCode::NoSuchBucket))?;
    if req.method == Method::Get {
        let status = bridge
            .catalog
            .bucket_versioning(&bucket.id)
            .await
            .map_err(catalog_error)?;
        return Ok(from_proto(versioning_response(status.map(proto_status))));
    }
    // Configuring versioning waits for `BUCKET_VERSIONING=on`: the first
    // row is the rollback floor, so it may only appear once a deploy
    // whose own rollback target understands versioning has turned it on.
    if !bridge.catalog.bucket_versioning_puts() {
        return Err(S3Response::not_implemented());
    }
    mutation_gate(&bridge.cfg, &authed.headers, bucket)?;
    restore_gate(bridge).await?;
    let max = MAX_VERSIONING_BYTES as u64;
    let xml_policy = policy_with(
        &bridge.cfg,
        signed_host(&bridge.cfg, &req),
        MAX_VERSIONING_BYTES,
        max,
    )?;
    let lengths = upload_lengths(&req.headers, max).map_err(|err| err.response())?;
    let mut validator =
        UploadValidator::new(&authed.headers, &authed.verified, &xml_policy).map_err(s3_error)?;
    let charge = bridge
        .budget
        .charge_body(lengths.decoded)
        .await
        .map_err(|err| err.response())?;
    let body = read_upload(req.body, lengths, &charge, &mut validator)
        .await
        .map_err(|err| match err {
            UploadReadError::Ingress(err) => err.response(),
            UploadReadError::Proto(err) => s3_error(err),
        })?;
    validator.finish().map_err(s3_error)?;
    // Without `Status` the configuration is left as it is, as S3 does.
    let Some(status) = parse_versioning(&body).map_err(s3_error)? else {
        return Ok(ok());
    };
    match bridge
        .catalog
        .set_bucket_versioning(bucket, bridge_status(status), bridge.clock.now())
        .await
        .map_err(catalog_error)?
    {
        Guard::Applied(()) => Ok(ok()),
        Guard::Lost => {
            restore_gate(bridge).await?;
            Err(s3_error(ErrorCode::NoSuchBucket))
        }
    }
}

fn ok() -> S3Response {
    S3Response {
        status: 200,
        headers: Vec::new(),
        body: RespBody::Empty,
    }
}

fn proto_status(status: VersioningStatus) -> velmora_s3_proto::mutation::VersioningStatus {
    match status {
        VersioningStatus::Enabled => velmora_s3_proto::mutation::VersioningStatus::Enabled,
        VersioningStatus::Suspended => velmora_s3_proto::mutation::VersioningStatus::Suspended,
    }
}

fn bridge_status(status: velmora_s3_proto::mutation::VersioningStatus) -> VersioningStatus {
    match status {
        velmora_s3_proto::mutation::VersioningStatus::Enabled => VersioningStatus::Enabled,
        velmora_s3_proto::mutation::VersioningStatus::Suspended => VersioningStatus::Suspended,
    }
}

/// `GET /<bucket>?versions`: ListObjectVersions.
pub(super) async fn list_versions<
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
    let listing = versions(bridge, req, observed);
    match if bridge.cfg.maintenance == Maintenance::Off {
        bridge.catalog.with_read_connection(listing).await
    } else {
        listing.await
    } {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn versions<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Result<S3Response, S3Response> {
    let authed = authenticate_observed(bridge, &req, observed).await?;
    let Some(bucket) = &authed.bucket else {
        return Err(s3_error(ErrorCode::InvalidRequest));
    };
    let mut page = ListObjectVersions::parse(&authed.target).map_err(s3_error)?;
    let (mut after, null_passed) = start(bridge, &bucket.id, &page).await?;
    // The key whose `null` entry the listing has passed. A key lists one
    // `null` entry, its newest, as `versionId=null` names it: an older
    // one (two can be left by a Worker from before versioning) would
    // share its continuation marker and loop the client.
    let mut null_key = null_passed
        .then(|| after.as_ref().map(|(key, _)| key.clone()))
        .flatten();
    // The key whose newest entry this page has passed: the rows of a
    // key below a version-id-marker are not its latest. Known limit: if
    // that newest entry is removed for good between the pages, the next
    // row of the key is the latest but is still listed `IsLatest=false`;
    // telling it needs the flag from the statement that reads the row.
    let mut seen = after
        .as_ref()
        .filter(|(_, below)| below.is_some())
        .map(|(key, _)| key.clone());
    let mut exhausted = false;
    let mut queries = 0;
    while page.wants_more() && queries < QUERY_BUDGET {
        queries += 1;
        if let Some((key, below)) = after.as_mut() {
            // The rest of a key the page folds or that is outside the
            // prefix is not read: only later keys are.
            let folded = page.skip_prefix().is_some_and(|p| key.starts_with(p));
            if folded || !key.starts_with(page.prefix()) {
                *below = None;
            }
        }
        let wanted = page.wanted();
        let tail = after.as_ref().is_some_and(|(_, below)| below.is_some());
        let rows = bridge
            .catalog
            .list_versions(
                &bucket.id,
                &VersionQuery {
                    prefix: page.prefix().to_owned(),
                    after: after.clone(),
                    skip_prefix: page.skip_prefix().map(str::to_owned),
                    limit: wanted,
                },
            )
            .await
            .map_err(catalog_error)?;
        let complete = u32::try_from(rows.len()).is_ok_and(|n| n >= wanted);
        for row in rows {
            if !page.wants_more() {
                break;
            }
            let latest = seen.as_deref() != Some(row.key.as_str());
            seen = Some(row.key.clone());
            after = Some((row.key.clone(), Some(row.id.clone())));
            if row.version_id() == "null" {
                if null_key.as_deref() == Some(row.key.as_str()) {
                    continue;
                }
                null_key = Some(row.key.clone());
            }
            page.push(VersionRow {
                version_id: row.version_id().to_owned(),
                key: row.key,
                is_latest: latest,
                delete_marker: row.delete_marker,
                last_modified_ms: row.created_at.0,
                etag: row.etag,
                size: row.size,
            })
            .map_err(s3_error)?;
        }
        if !complete {
            if tail {
                // That key has no more entries; the next read is of the
                // keys after it.
                if let Some((_, below)) = after.as_mut() {
                    *below = None;
                }
                continue;
            }
            exhausted = true;
            break;
        }
    }
    page.finish(exhausted).map(from_proto).map_err(s3_error)
}

/// Where a page starts: after its key-marker and, within that key, below
/// its version-id-marker. `null` is the key's null entry; a marker that
/// names nothing listed resumes after the whole key. `true` = the start is
/// below the key's (newest) `null` entry, which an earlier page listed.
async fn start<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &BucketId,
    page: &ListObjectVersions,
) -> Result<(Option<(String, Option<GenerationId>)>, bool), S3Response> {
    let Some(key) = page.key_marker() else {
        return Ok((None, false));
    };
    let Some(marker) = page.version_id_marker() else {
        return Ok((Some((key.to_owned(), None)), false));
    };
    // No stored key contains NUL (nor can PostgreSQL text): such a key
    // has no entries.
    let null = if key.contains('\0') {
        None
    } else {
        bridge
            .catalog
            .object_version(bucket, key, &VersionRef::Null)
            .await
            .map_err(catalog_error)?
            .map(|v| v.generation.id)
    };
    let (below, passed) = match VersionRef::parse(marker).ok_or_else(invalid_version)? {
        VersionRef::Id(id) => {
            let passed = null.is_some_and(|n| n > id);
            (Some(id), passed)
        }
        VersionRef::Null => (null, true),
    };
    Ok((Some((key.to_owned(), below)), passed))
}
