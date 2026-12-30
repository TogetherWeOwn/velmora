//! DeleteObject and DeleteObjects: retire the live generation of a key.
//! Idempotent, so a key that does not exist is deleted too (`204`, or a
//! `Deleted` entry).
//!
//! There is one delete of a key: the gate against a replay, the ids of
//! the key, the tombstone record, then the guarded catalogue batch.
//! DeleteObject runs it for the key in the path ([`delete_key`]).
//! DeleteObjects runs the same steps for the keys of its body, a chunk
//! of keys at a time ([`delete_chunk`]): each step is one catalogue call
//! for the whole chunk instead of one per key, and the tombstone of
//! every key is on record before the batch that deletes it. A key whose
//! turn in the chunk did not settle it (another request is at work on
//! it) goes on alone, on the path of a DeleteObject. A DeleteObjects
//! request of N keys leaves what N DeleteObject requests leave.
//!
//! A DeleteObject with `If-Match` takes [`delete_key_if`]: it deletes
//! only the object the condition names, which the batch that deletes
//! checks itself, and answers `412` or `404` otherwise. So does a key of
//! a DeleteObjects body with an `ETag`, as the answer of that key. A key
//! with a `Generation` goes through [`super::generation_delete`]. Any
//! other condition on a DeleteObjects is `501` before a key is deleted.
//!
//! On a bucket with versioning configured (PostgreSQL catalogue only),
//! a delete without `versionId` puts a delete marker on top of the key
//! ([`delete_marker`]) and one with `versionId` removes that version for
//! good ([`delete_version`]). Neither takes a condition: `501`. A bucket
//! that never configured versioning deletes as above; `versionId=null`
//! names its object, and any other version id names nothing.

use std::collections::HashMap;
use std::rc::Rc;

use futures_util::stream::{self, StreamExt};
use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::{
    delete_result_versions, parse_delete, DeleteOutcome, DeleteRequest,
};
use velmora_s3_proto::{storable_key, ChecksumAlgorithm, ErrorCode, UploadValidator};

use super::common::{
    authenticate_observed, catalog_error, conditional_gate, if_match, internal, mutation_gate,
    policy_with, precondition_error, restore_gate, s3_error, signed_host, writes_refused, KeyRetry,
};
use super::generation_delete::{delete_generation, destinations, Destinations, Hold};
use crate::ingress::{read_upload, upload_lengths, UploadReadError};
use crate::keepalive::Deferred;
use crate::metrics::RequestObservation;
use crate::ports::Guard;
use crate::ports::{BlobStore, Bridge, Catalog, Clock, DeleteView, JobSink, Kek, NntpConnector};
use crate::recovery::id_after;
use crate::recovery::{tombstone_id, write_tombstone, write_tombstones, NewTombstone};
use crate::types::{
    BridgeError, Bucket, GenerationId, Precondition, PreconditionError, RespBody, S3Request,
    S3Response, UnixMs, VersionRef, VersionStamp, VersioningStatus,
};

/// Most keys one DeleteObjects request may name (the S3 limit).
pub const MAX_DELETE_KEYS: usize = 1000;
pub use crate::ingress::MAX_DELETE_BODY_BYTES;
const DELETE_CHUNK_KEYS: usize = 50;
const DELETE_CHUNK_KEY_BYTES: usize = 32 * 1024;
const DELETE_CHUNKS: usize = 4;
const DELETE_CONCURRENCY: usize = 6;

#[derive(Clone, Copy)]
pub(super) enum DeleteError {
    Internal,
    Refused,
    Busy,
    /// The condition of the delete does not hold.
    Unmet(PreconditionError),
    /// A condition on a bucket with versioning configured.
    Unsupported,
    /// The copy a delete was held to is not the object of its key.
    Uncopied,
    /// The bucket of that copy is not one the request may read.
    Denied,
}

impl From<PreconditionError> for DeleteError {
    fn from(error: PreconditionError) -> Self {
        Self::Unmet(error)
    }
}

impl From<BridgeError> for DeleteError {
    fn from(error: BridgeError) -> Self {
        if error.is_pg_overloaded() {
            Self::Busy
        } else {
            Self::Internal
        }
    }
}

impl DeleteError {
    fn response(&self) -> S3Response {
        match self {
            DeleteError::Internal => internal(),
            DeleteError::Refused => writes_refused(),
            DeleteError::Busy => s3_error(ErrorCode::SlowDown),
            DeleteError::Unmet(e) => precondition_error(*e),
            DeleteError::Unsupported => S3Response::not_implemented(),
            DeleteError::Uncopied => precondition_error(PreconditionError::Failed),
            DeleteError::Denied => s3_error(ErrorCode::AccessDenied),
        }
    }

    fn outcome(&self) -> DeleteOutcome {
        match self {
            DeleteError::Internal => DeleteOutcome::Failed {
                code: "InternalError",
                message: "We encountered an internal error. Please try again.",
            },
            DeleteError::Refused => DeleteOutcome::Failed {
                code: "ServiceUnavailable",
                message: "Writes are refused until the catalogue has been restored. \
                          Please try again later.",
            },
            DeleteError::Busy => DeleteOutcome::Failed {
                code: "SlowDown",
                message: "Please reduce your request rate.",
            },
            DeleteError::Unmet(PreconditionError::Failed) => DeleteOutcome::Failed {
                code: "PreconditionFailed",
                message: "At least one of the preconditions you specified did not hold.",
            },
            DeleteError::Unmet(PreconditionError::NoSuchKey) => DeleteOutcome::Failed {
                code: "NoSuchKey",
                message: "The specified key does not exist.",
            },
            DeleteError::Unsupported => DeleteOutcome::Failed {
                code: "NotImplemented",
                message: "A header or operation you provided implies functionality that is \
                          not implemented.",
            },
            DeleteError::Uncopied => DeleteOutcome::Failed {
                code: "DestinationChanged",
                message: "The object the upload left at the destination is not there any more.",
            },
            DeleteError::Denied => DeleteOutcome::Failed {
                code: "AccessDenied",
                message: "Access Denied.",
            },
        }
    }
}

pub(super) async fn delete_object<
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
    match delete(bridge, req, observed).await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn delete<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Result<S3Response, S3Response> {
    let authed = authenticate_observed(bridge, &req, observed).await?;
    let (bucket, key) = authed.object()?;
    let versions = bridge.catalog.bucket_versioning_enabled();
    let version = if versions {
        super::versioning::requested_version(&authed.target)?
    } else {
        None
    };
    let condition = conditional_gate(&bridge.cfg, &authed.headers, bucket);
    let (status, first) = if !versions {
        (None, None)
    } else if version.is_none() && matches!(condition, Ok(None)) {
        let view = bridge
            .catalog
            .delete_view(&bucket.id, key)
            .await
            .map_err(catalog_error)?;
        (view.versioning, Some(view))
    } else {
        let status = bridge
            .catalog
            .bucket_versioning(&bucket.id)
            .await
            .map_err(catalog_error)?;
        (status, None)
    };
    let condition = condition?;
    if status.is_some() || version.is_some() {
        if condition.is_some() {
            return Err(S3Response::not_implemented());
        }
        let removed = delete_versioned(bridge, bucket, key, status, version.as_ref())
            .await
            .map_err(|e| e.response())?;
        let mut response = S3Response {
            status: 204,
            headers: Vec::new(),
            body: RespBody::Empty,
        };
        if removed.delete_marker {
            response
                .headers
                .push(("x-amz-delete-marker".into(), "true".into()));
        }
        if let Some(id) = removed.version_id.or(removed.delete_marker_version_id) {
            response.headers.push(("x-amz-version-id".into(), id));
        }
        return Ok(response);
    }
    match condition {
        None => delete_key_in(bridge, bucket, key, KeyRetry::Contended, first)
            .await
            .map_err(|e| e.response())?,
        Some(Precondition::Absent) => return Err(S3Response::not_implemented()),
        Some(condition) => delete_key_if(bridge, bucket, key, &condition)
            .await
            .map_err(|e| e.response())?,
    }
    Ok(S3Response {
        status: 204,
        headers: Vec::new(),
        body: RespBody::Empty,
    })
}

struct Removed {
    version_id: Option<String>,
    delete_marker: bool,
    delete_marker_version_id: Option<String>,
}

impl Removed {
    fn outcome(self) -> DeleteOutcome {
        DeleteOutcome::Removed {
            version_id: self.version_id,
            delete_marker: self.delete_marker,
            delete_marker_version_id: self.delete_marker_version_id,
        }
    }
}

async fn delete_versioned<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    status: Option<VersioningStatus>,
    version: Option<&VersionRef>,
) -> Result<Removed, DeleteError> {
    match (version, status) {
        // A DeleteObjects entry without a version id, in a request that
        // names one for another key, on a bucket that never had
        // versioning: a plain delete. A marker attempt there could not
        // apply, yet would leave its tombstone above the live object.
        (None, None) => {
            delete_key(bridge, bucket, key).await?;
            Ok(Removed {
                version_id: None,
                delete_marker: false,
                delete_marker_version_id: None,
            })
        }
        (None, Some(_)) => {
            let stamp = delete_marker(bridge, bucket, key).await?;
            Ok(Removed {
                version_id: None,
                delete_marker: true,
                delete_marker_version_id: stamp.header().map(str::to_owned),
            })
        }
        (Some(VersionRef::Null), None) => {
            delete_key(bridge, bucket, key).await?;
            Ok(Removed {
                version_id: Some("null".into()),
                delete_marker: false,
                delete_marker_version_id: None,
            })
        }
        (Some(v @ VersionRef::Id(_)), None) => Ok(Removed {
            version_id: Some(v.as_str().to_owned()),
            delete_marker: false,
            delete_marker_version_id: None,
        }),
        (Some(v), Some(_)) => delete_version(bridge, bucket, key, v).await,
    }
}

/// A delete without `versionId` on a bucket with versioning configured:
/// a delete marker on top of the key, under an id after everything on
/// it. Its tombstone is on record first, as for any delete: a replay
/// puts the marker again where the catalogue it replays into has the
/// bucket's versioning, and deletes the key where not. An attempt whose
/// batch is refused leaves its record, as every delete does.
async fn delete_marker<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
) -> Result<VersionStamp, DeleteError> {
    let failed = DeleteError::from;
    for _ in 0..DELETE_ATTEMPTS {
        if bridge.catalog.restore_pending().await.map_err(failed)? {
            return Err(DeleteError::Refused);
        }
        let newest = bridge
            .catalog
            .newest_id(&bucket.id, key)
            .await
            .map_err(failed)?;
        let now = bridge.clock.now();
        let mut rand = [0u8; 8];
        SystemRng
            .fill_bytes(&mut rand)
            .map_err(|_| DeleteError::Internal)?;
        let marker = id_after(now, newest.as_ref(), rand);
        write_tombstone(
            &bridge.catalog,
            &bridge.safety,
            &bridge.kek,
            &bridge.cfg.records,
            &bucket.id,
            key,
            &marker,
            now,
        )
        .await
        .map_err(failed)?;
        match bridge
            .catalog
            .put_delete_marker(&bucket.id, key, &marker, now)
            .await
            .map_err(failed)?
        {
            Guard::Applied(stamp) => return Ok(stamp),
            Guard::Lost => {}
        }
    }
    Err(DeleteError::Busy)
}

async fn delete_version<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    version: &VersionRef,
) -> Result<Removed, DeleteError> {
    let failed = DeleteError::from;
    if bridge.catalog.restore_pending().await.map_err(failed)? {
        return Err(DeleteError::Refused);
    }
    let now = bridge.clock.now();
    match bridge
        .catalog
        .delete_version(&bucket.id, key, version, now)
        .await
        .map_err(failed)?
    {
        Guard::Applied(deleted) => {
            let id = version.as_str().to_owned();
            Ok(Removed {
                delete_marker_version_id: deleted.delete_marker.then(|| id.clone()),
                version_id: Some(id),
                delete_marker: deleted.delete_marker,
            })
        }
        Guard::Lost => Err(DeleteError::Refused),
    }
}

/// Deletes `key` of `bucket` for a request that is authorized to write
/// the bucket and passed [`mutation_gate`]. `Ok` = the delete is the
/// newest thing that happened to the key: nothing is live on it, and
/// every write that comes takes an id after the tombstone.
///
/// A delete that finds a newer id on the key than its tombstone (a
/// write that began, or was published, after the tombstone was chosen)
/// changes nothing and starts again above that id. Its tombstone would
/// not cover that write in a replay, and a write that is held to the
/// object this delete removes (`If-Match`) must not be published beside
/// it: neither here nor by a replay of its record.
async fn delete_key<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
) -> Result<(), DeleteError> {
    let policy = KeyRetry::Immediate(DELETE_ATTEMPTS);
    delete_key_in(bridge, bucket, key, policy, None).await
}

async fn delete_key_in<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    policy: KeyRetry,
    mut first: Option<DeleteView>,
) -> Result<(), DeleteError> {
    let mut attempts = 0;
    while !delete_key_once(bridge, bucket, key, first.take()).await? {
        attempts += 1;
        if !policy.retry(attempts, &bridge.budget).await {
            return Err(DeleteError::Busy);
        }
    }
    Ok(())
}

/// One attempt of [`delete_key`], on `view` when the caller read it.
/// `false` = the key took a newer id than the tombstone of this attempt,
/// and nothing was changed.
async fn delete_key_once<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    view: Option<DeleteView>,
) -> Result<bool, DeleteError> {
    let failed = DeleteError::from;
    let view = match view {
        Some(view) => view,
        None => bridge
            .catalog
            .delete_view(&bucket.id, key)
            .await
            .map_err(failed)?,
    };
    if view.replaying {
        return Err(DeleteError::Refused);
    }
    let seen = match view.live.transpose().map_err(failed)? {
        Some(live) => live,
        // Nothing live. A write that was not published may still have
        // its record (its batch failed, or the record could not be
        // removed): a replay would publish it, over this delete. The
        // floor of the key says so, and then the delete leaves a
        // tombstone as if the object were live. Otherwise there is
        // nothing to delete and nothing to record.
        None => match view.unpublished_floor {
            Some(floor) => floor,
            None => return Ok(true),
        },
    };
    // The newest id on the key: the live generation, or a floor above
    // it, left by the record of a write or a delete that did not commit.
    // The tombstone sorts after that record too, so a replay cannot
    // apply it over this delete.
    let newest = view.newest.map_or(seen.clone(), |n| n.max(seen.clone()));
    let now = bridge.clock.now();
    let mut rand = [0u8; 8];
    SystemRng
        .fill_bytes(&mut rand)
        .map_err(|_| DeleteError::Internal)?;
    // The tombstone is durable before the catalogue batch, so an
    // acknowledged delete stays deleted in a restored catalogue. It
    // covers every generation older than itself. The floor of the key
    // is raised to the tombstone before the record is stored: when the
    // batch below finds nothing left to delete (another delete was
    // faster), the record stays, and every later write sorts after it.
    let tombstone = tombstone_id(now, &newest, rand);
    write_tombstone(
        &bridge.catalog,
        &bridge.safety,
        &bridge.kek,
        &bridge.cfg.records,
        &bucket.id,
        key,
        &tombstone,
        now,
    )
    .await
    .map_err(failed)?;
    commit_delete(bridge, bucket, key, &tombstone, now).await
}

/// The end of one attempt: the batch that deletes `key` under its
/// `tombstone`, which is on record, and what it means when the batch
/// changed nothing. `false` as [`delete_key_once`].
async fn commit_delete<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    tombstone: &GenerationId,
    now: UnixMs,
) -> Result<bool, DeleteError> {
    let failed = DeleteError::from;
    let deleted = bridge
        .catalog
        .delete_object_before(&bucket.id, key, tombstone, now)
        .await
        .map_err(failed)?;
    if deleted {
        return Ok(true);
    }
    // Nothing was changed. A replay started after this request passed
    // the gate: the delete was not done.
    if bridge.catalog.restore_pending().await.map_err(failed)? {
        return Err(DeleteError::Refused);
    }
    // Or the bucket has had versioning configured since the request read
    // its status: a delete there leaves a marker, which the client's
    // retry does.
    if bridge
        .catalog
        .bucket_versioning(&bucket.id)
        .await
        .map_err(failed)?
        .is_some()
    {
        return Err(DeleteError::Busy);
    }
    // Or the key has an id above the tombstone, of a write that is
    // published or on its way: the next attempt sorts after it.
    let newest = bridge
        .catalog
        .newest_id(&bucket.id, key)
        .await
        .map_err(failed)?;
    if newest.is_some_and(|n| n > *tombstone) {
        return Ok(false);
    }
    // Or nothing older than the tombstone was live any more (another
    // delete was faster), and the delete holds.
    let live = bridge
        .catalog
        .live_generation(&bucket.id, key)
        .await
        .map_err(failed)?;
    match live {
        Some(live) if live.id < *tombstone => Err(DeleteError::Refused),
        _ => Ok(true),
    }
}

/// The first attempt of [`delete_key`] for every key of `keys` (each
/// key once), with one catalogue call a step for all of them, and the
/// later attempts of the keys that need one. The answers are in the
/// order of `keys`.
///
/// Every key goes through the steps of [`delete_key_once`] in their
/// order: the gate, its ids, its floor, its tombstone record, the mark
/// on the floor, the batch. A step before the batch that is one call
/// here fails for all keys that take it, as it fails for the key of a
/// DeleteObject: they answer `InternalError` and nothing further is done
/// for them. The batch deletes all keys that have a live object, or
/// none. When it deletes none (one of them is held up by a newer id,
/// another delete or a replay), each key takes the rest of its attempt
/// alone, under the tombstone it has, and its later attempts. When the
/// batch is not answered, each key takes the rest of its attempt alone
/// and no later one ([`after_unanswered`]).
async fn delete_chunk<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    keys: &[&str],
) -> Vec<Result<(), DeleteError>> {
    let all = |e: DeleteError| keys.iter().map(|_| Err(e)).collect::<Vec<_>>();
    match bridge.catalog.restore_pending().await {
        Ok(false) => {}
        Ok(true) => return all(DeleteError::Refused),
        Err(error) => return all(error.into()),
    }
    let heads = match bridge.catalog.key_heads(&bucket.id, keys).await {
        Ok(heads) => heads,
        Err(error) => return all(error.into()),
    };
    if heads.len() != keys.len() {
        return all(DeleteError::Internal);
    }
    let mut done: Vec<Result<(), DeleteError>> = vec![Ok(()); keys.len()];
    let mut places = Vec::new();
    let mut tombstones = Vec::new();
    for (place, (key, head)) in keys.iter().zip(heads).enumerate() {
        // Nothing live and no record a replay would publish: nothing to
        // delete and nothing to record (see `delete_key_once`).
        if head.live.is_none() && !head.unpublished {
            continue;
        }
        let live = head.live.is_some();
        let Some(newest) = head.live.max(head.floor) else {
            done[place] = Err(DeleteError::Internal);
            continue;
        };
        let now = bridge.clock.now();
        let mut rand = [0u8; 8];
        if SystemRng.fill_bytes(&mut rand).is_err() {
            done[place] = Err(DeleteError::Internal);
            continue;
        }
        places.push((place, live));
        tombstones.push(NewTombstone {
            key,
            id: tombstone_id(now, &newest, rand),
            now,
        });
    }
    // Every tombstone is durable before the batch below.
    let stored = match write_tombstones(
        &bridge.catalog,
        &bridge.safety,
        &bridge.kek,
        &bridge.cfg.records,
        &bucket.id,
        &tombstones,
    )
    .await
    {
        Ok(stored) if stored.len() == tombstones.len() => stored,
        failed => {
            let error = match failed {
                Err(error) => error.into(),
                Ok(_) => DeleteError::Internal,
            };
            for (place, _) in places {
                done[place] = Err(error);
            }
            return done;
        }
    };
    // The keys whose tombstone is on record. Those with a live object
    // share the batch that deletes. A key without one has a tombstone
    // for the record of a write that was not published: its own batch
    // finds nothing to delete, which would undo the batch of all, so it
    // takes the end of its attempt alone.
    let mut batch = Vec::new();
    let mut alone = Vec::new();
    for (((place, live), tombstone), stored) in places.into_iter().zip(&tombstones).zip(stored) {
        match stored {
            Ok(()) if live => batch.push((place, tombstone)),
            Ok(()) => alone.push((place, tombstone, false)),
            Err(error) => done[place] = Err(error.into()),
        }
    }
    if !batch.is_empty() {
        // Each key under the clock reading of its tombstone, as in
        // `delete_key_once`: the floor the delete leaves stays in the
        // millisecond of the tombstone.
        let deletes: Vec<(&str, &GenerationId, UnixMs)> =
            batch.iter().map(|(_, t)| (t.key, &t.id, t.now)).collect();
        match bridge
            .catalog
            .delete_objects_before(&bucket.id, &deletes)
            .await
        {
            Ok(true) => {}
            Ok(false) => alone.extend(batch.into_iter().map(|(p, t)| (p, t, false))),
            Err(error) if error.is_pg_overloaded() => {
                for (place, _) in batch {
                    done[place] = Err(DeleteError::Busy);
                }
            }
            // No answer: the batch failed, or it was applied. The
            // tombstones are on record, so each key still gets its own
            // try under the tombstone it has, but no later attempt (see
            // below).
            Err(_) => alone.extend(batch.into_iter().map(|(p, t)| (p, t, true))),
        }
    }
    let alone: Vec<(usize, Result<(), DeleteError>)> = stream::iter(alone)
        .map(|(place, tombstone, unanswered)| async move {
            let key = tombstone.key;
            let policy = KeyRetry::Immediate(DELETE_ATTEMPTS - 1);
            let result =
                match commit_delete(bridge, bucket, key, &tombstone.id, tombstone.now).await {
                    Ok(true) => Ok(()),
                    Ok(false) if unanswered => after_unanswered(bridge, bucket, key).await,
                    Ok(false) => delete_key_in(bridge, bucket, key, policy, None).await,
                    Err(e) => Err(e),
                };
            (place, result)
        })
        .buffered(DELETE_CONCURRENCY)
        .collect()
        .await;
    for (place, result) in alone {
        done[place] = result;
    }
    done
}

/// The answer for a key whose chunk batch was not answered, when its
/// own batch under the same tombstone changed nothing and the key has an
/// id above the tombstone.
///
/// That id is the floor the chunk batch left when it was applied, or a
/// write that came after. A later attempt would store a tombstone above
/// it, and where the chunk batch was applied that deletes an object
/// that was written after this delete was done: a write that held
/// `If-None-Match: *` and was told so would be gone. So there is no
/// later attempt. The key is answered as deleted when nothing is live
/// on it and no record of an unpublished write is left for a replay;
/// otherwise the outcome is not known, as for a DeleteObject whose
/// batch was not answered.
async fn after_unanswered<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
) -> Result<(), DeleteError> {
    match bridge
        .catalog
        .key_heads(&bucket.id, &[key])
        .await
        .as_deref()
    {
        Ok([head]) if head.live.is_none() && !head.unpublished => Ok(()),
        _ => Err(DeleteError::Internal),
    }
}

fn delete_chunks<'k, 'a>(keys: &'k [&'a str]) -> Vec<&'k [&'a str]> {
    let mut chunks = Vec::new();
    let (mut start, mut bytes) = (0, 0);
    for (i, key) in keys.iter().enumerate() {
        if i > start
            && (i - start == DELETE_CHUNK_KEYS || bytes + key.len() > DELETE_CHUNK_KEY_BYTES)
        {
            chunks.push(&keys[start..i]);
            (start, bytes) = (i, 0);
        }
        bytes += key.len();
    }
    if start < keys.len() {
        chunks.push(&keys[start..]);
    }
    chunks
}

const DELETE_ATTEMPTS: usize = 4;

pub(super) const CONDITIONAL_ATTEMPTS: u32 = 4;

/// Deletes `key` if its live object meets `condition` (`If-Match`), for
/// a request that is authorized to write the bucket and passed the gate.
/// `Ok` = this request deleted the object the condition names.
///
/// Unlike [`delete_key`] it is not idempotent: without a live object
/// the answer is `404 NoSuchKey`, with another one `412`.
///
/// The tombstone is a record a replay applies whatever became of the
/// request, and it is never removed. So it is stored only once the floor
/// of the key stands at its id and the condition held after that: from
/// then on nothing is published on the key under an id the tombstone
/// covers, and all it can delete in a replay is the object the condition
/// named, or one that was gone before it. A request that answers `412`
/// or `404` stored no tombstone under the id it judged with; one from an
/// earlier turn covers only what a later write or delete had already
/// taken the place of.
async fn delete_key_if<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    key: &str,
    condition: &Precondition,
) -> Result<(), DeleteError> {
    let judge = || async {
        let live = bridge.catalog.live_generation(&bucket.id, key).await?;
        condition.check(live.as_ref().map(|g| g.etag.as_str()))?;
        Ok::<(), DeleteError>(())
    };
    for _ in 0..CONDITIONAL_ATTEMPTS {
        if bridge.catalog.restore_pending().await? {
            return Err(DeleteError::Refused);
        }
        judge().await?;
        let Some(newest) = bridge.catalog.newest_id(&bucket.id, key).await? else {
            continue;
        };
        let now = bridge.clock.now();
        let mut rand = [0u8; 8];
        SystemRng
            .fill_bytes(&mut rand)
            .map_err(|_| DeleteError::Internal)?;
        let tombstone = tombstone_id(now, &newest, rand);
        bridge
            .catalog
            .raise_floor(&bucket.id, key, &tombstone, false)
            .await?;
        judge().await?;
        write_tombstone(
            &bridge.catalog,
            &bridge.safety,
            &bridge.kek,
            &bridge.cfg.records,
            &bucket.id,
            key,
            &tombstone,
            now,
        )
        .await?;
        if bridge
            .catalog
            .delete_object_if(&bucket.id, key, &tombstone, condition, now)
            .await?
        {
            return Ok(());
        }
        if bridge
            .catalog
            .bucket_versioning(&bucket.id)
            .await?
            .is_some()
        {
            return Err(DeleteError::Unsupported);
        }
    }
    Err(DeleteError::Busy)
}

pub(super) async fn delete_objects<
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
    _bucket: &str,
) -> S3Response {
    match delete_many(bridge, req, observed).await {
        Ok(resp) | Err(resp) => resp,
    }
}

/// S3 requires an integrity check on the body: `Content-MD5`, or a
/// checksum in a header or in the aws-chunked trailer. The validator
/// then holds the body to whichever one the request names.
fn names_integrity_check(headers: &velmora_s3_proto::Headers) -> bool {
    headers.get("content-md5").is_some()
        || headers.get("x-amz-trailer").is_some()
        || ChecksumAlgorithm::ALL
            .into_iter()
            .any(|a| headers.get(a.header()).is_some())
}

async fn delete_many<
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
) -> Result<S3Response, S3Response> {
    let authed = authenticate_observed(bridge, &req, observed).await?;
    let Some(bucket) = &authed.bucket else {
        return Err(s3_error(ErrorCode::InvalidRequest));
    };
    mutation_gate(&bridge.cfg, &authed.headers, bucket)?;
    restore_gate(bridge).await?;
    if !names_integrity_check(&authed.headers) {
        return Err(S3Response::error(
            400,
            "InvalidRequest",
            "Missing required header for this request: Content-MD5.",
        ));
    }

    let xml_policy = policy_with(
        &bridge.cfg,
        signed_host(&bridge.cfg, &req),
        MAX_DELETE_BODY_BYTES as usize,
        MAX_DELETE_BODY_BYTES,
    )?;
    let lengths = upload_lengths(&req.headers, MAX_DELETE_BODY_BYTES).map_err(|e| e.response())?;
    let mut validator =
        UploadValidator::new(&authed.headers, &authed.verified, &xml_policy).map_err(s3_error)?;
    let charge = bridge
        .budget
        .charge_body(lengths.decoded)
        .await
        .map_err(|e| e.response())?;
    let body = read_upload(req.body, lengths, &charge, &mut validator)
        .await
        .map_err(|e| match e {
            UploadReadError::Ingress(e) => e.response(),
            UploadReadError::Proto(e) => s3_error(e),
        })?;
    let verified = validator.finish().map_err(s3_error)?;
    if authed.headers.get("content-md5").is_none() && verified.checksum().is_none() {
        return Err(s3_error(ErrorCode::InvalidRequest));
    }

    let request = parse_delete(&body, &xml_policy, MAX_DELETE_KEYS).map_err(s3_error)?;
    drop(body);
    let versions = bridge.catalog.bucket_versioning_enabled();
    if !versions && request.version_ids.iter().any(Option::is_some) {
        let held = request.etags.iter().chain(&request.generations);
        return Err(if held.flatten().next().is_some() {
            S3Response::not_implemented()
        } else {
            s3_error(ErrorCode::InvalidRequest)
        });
    }
    let status = if versions {
        bridge
            .catalog
            .bucket_versioning(&bucket.id)
            .await
            .map_err(catalog_error)?
    } else {
        None
    };
    drop(charge);

    let versioned = status.is_some() || request.version_ids.iter().any(Option::is_some);
    if !bridge.catalog.generation_deletes_enabled()
        && request.generations.iter().any(Option::is_some)
    {
        return Err(S3Response::not_implemented());
    }
    let conditions = conditions(&request, &bucket.name, versioned)?;
    let destinations = destinations(bridge, &authed, bucket, &conditions).await?;
    let keys = Rc::new(request.keys);
    let quiet = request.quiet;
    let version_ids = Rc::new(request.version_ids);
    let work = {
        let (bridge, bucket, keys) = (Rc::clone(bridge), bucket.clone(), Rc::clone(&keys));
        let version_ids = Rc::clone(&version_ids);
        async move {
            let outcomes = if versioned {
                delete_versions(&bridge, &bucket, &keys, &version_ids, status).await
            } else {
                delete_keys(&bridge, &bucket, &keys, &conditions, &destinations).await
            };
            delete_document(&keys, &version_ids, &outcomes, quiet)
        }
    };
    let fallback = move || {
        let outcomes = vec![DeleteError::Internal.outcome(); keys.len()];
        delete_document(&keys, &version_ids, &outcomes, quiet)
    };
    Ok(S3Response {
        status: 200,
        headers: vec![("content-type".to_string(), "application/xml".to_string())],
        body: RespBody::Deferred(Deferred::new(work, fallback)),
    })
}

/// The condition of each entry, or `501` for the whole request when one
/// cannot be honoured: an ETag `If-Match` does not take either, any
/// condition beside versions, or a key that is named under two of them.
/// A malformed generation or copy is `400`, also for the whole request.
fn conditions(
    request: &DeleteRequest,
    bucket: &str,
    versioned: bool,
) -> Result<Vec<Option<Hold>>, S3Response> {
    let keys = &request.keys;
    let conditions = (keys.iter().zip(&request.etags))
        .zip(request.generations.iter().zip(&request.copies))
        .map(
            |((key, etag), (generation, copy))| match (etag, generation) {
                (Some(etag), _) => Ok(Some(Hold::Object(if_match(etag)?))),
                (None, Some(id)) => Hold::generation((bucket, key), id, copy.as_ref()).map(Some),
                (None, None) => Ok(None),
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    if versioned && conditions.iter().any(Option::is_some) {
        return Err(S3Response::not_implemented());
    }
    let mut first: HashMap<&str, &Option<Hold>> = HashMap::new();
    for (key, condition) in keys.iter().zip(&conditions) {
        if *first.entry(key).or_insert(condition) != condition {
            return Err(S3Response::not_implemented());
        }
    }
    Ok(conditions)
}

/// `conditions` is parallel to `keys` and the same for every mention of
/// a key ([`conditions`]).
async fn delete_keys<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    keys: &[String],
    conditions: &[Option<Hold>],
    destinations: &Destinations,
) -> Vec<DeleteOutcome> {
    // Every key is deleted as a DeleteObject deletes it, once: a key
    // that is named again gets the answer of its first mention, so the
    // request leaves the records of one delete per key, and no two
    // deletes of this request are at work on one key. The answers come
    // back in request order.
    let mut first: HashMap<&str, usize> = HashMap::new();
    let mut distinct: Vec<(&str, Option<&Hold>)> = Vec::new();
    let slots: Vec<usize> = keys
        .iter()
        .zip(conditions)
        .map(|(key, condition)| {
            *first.entry(key.as_str()).or_insert_with(|| {
                distinct.push((key.as_str(), condition.as_ref()));
                distinct.len() - 1
            })
        })
        .collect();
    let mut done: Vec<DeleteOutcome> = vec![
        DeleteOutcome::Failed {
            code: "InvalidArgument",
            message: "The key is not valid.",
        };
        distinct.len()
    ];
    let (mut places, mut storable, mut held) = (Vec::new(), Vec::new(), Vec::new());
    for (place, (key, condition)) in distinct.into_iter().enumerate() {
        match condition {
            _ if !storable_key(key) => {}
            Some(condition) => held.push((place, key, condition)),
            None => {
                places.push(place);
                storable.push(key);
            }
        }
    }
    let deleted: Vec<Vec<Result<(), DeleteError>>> = stream::iter(delete_chunks(&storable))
        .map(|chunk| delete_chunk(bridge, bucket, chunk))
        .buffered(DELETE_CHUNKS)
        .collect()
        .await;
    let deleted_if: Vec<(usize, Result<(), DeleteError>)> = stream::iter(held)
        .map(|(place, key, condition)| async move {
            let result = match condition {
                Hold::Object(condition) => delete_key_if(bridge, bucket, key, condition).await,
                Hold::Generation(id, copy) => {
                    let copy = copy.as_ref().map(|copy| (copy, destinations));
                    delete_generation(bridge, bucket, key, id, copy).await
                }
            };
            (place, result)
        })
        .buffered(DELETE_CONCURRENCY)
        .collect()
        .await;
    let deleted = places.into_iter().zip(deleted.into_iter().flatten());
    for (place, result) in deleted.chain(deleted_if) {
        done[place] = match result {
            Ok(()) => DeleteOutcome::Deleted,
            Err(e) => e.outcome(),
        };
    }
    slots.into_iter().map(|i| done[i].clone()).collect()
}

async fn delete_versions<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &Bucket,
    keys: &[String],
    version_ids: &[Option<String>],
    status: Option<VersioningStatus>,
) -> Vec<DeleteOutcome> {
    let mut first: HashMap<(&str, Option<&str>), usize> = HashMap::new();
    let mut distinct: Vec<(&str, Option<&str>)> = Vec::new();
    let slots: Vec<usize> = keys
        .iter()
        .zip(
            version_ids
                .iter()
                .map(Option::as_deref)
                .chain(std::iter::repeat(None)),
        )
        .map(|(key, version)| {
            *first.entry((key.as_str(), version)).or_insert_with(|| {
                distinct.push((key.as_str(), version));
                distinct.len() - 1
            })
        })
        .collect();
    let done: Vec<DeleteOutcome> = stream::iter(distinct)
        .map(|(key, version)| async move {
            if !storable_key(key) {
                return DeleteOutcome::Failed {
                    code: "InvalidArgument",
                    message: "The key is not valid.",
                };
            }
            let version = match version.map(VersionRef::parse) {
                None => None,
                Some(Some(v)) => Some(v),
                Some(None) => {
                    return DeleteOutcome::Failed {
                        code: "InvalidArgument",
                        message: "Invalid version id specified",
                    }
                }
            };
            match delete_versioned(bridge, bucket, key, status, version.as_ref()).await {
                Ok(removed) => removed.outcome(),
                Err(e) => e.outcome(),
            }
        })
        .buffered(DELETE_CONCURRENCY)
        .collect()
        .await;
    slots.into_iter().map(|i| done[i].clone()).collect()
}

fn delete_document(
    keys: &[String],
    version_ids: &[Option<String>],
    outcomes: &[DeleteOutcome],
    quiet: bool,
) -> Vec<u8> {
    match delete_result_versions(keys, version_ids, outcomes, quiet) {
        Ok(resp) => resp.body,
        Err(_) => {
            let failed = vec![DeleteError::Internal.outcome(); keys.len()];
            delete_result_versions(keys, version_ids, &failed, quiet)
                .map(|resp| resp.body)
                .unwrap_or_default()
        }
    }
}
