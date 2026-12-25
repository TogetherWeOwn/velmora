//! The deletes of a DeleteObjects that name one `Generation`, and with
//! `WhileCopied` the copy a move made of it. Their record is held before
//! the batch and a tombstone only after it, by a compare-and-swap that a
//! replay can win: docs/conditional-writes.md, "Deleting one generation".

use std::collections::HashMap;

use futures_util::stream::{self, StreamExt, TryStreamExt};
use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::CopiedTo;
use velmora_s3_proto::storable_key;

use super::common::{catalog_error, owned_by, Authed};
use super::delete::{DeleteError, CONDITIONAL_ATTEMPTS};
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::recovery::{decide_tombstone, hold_tombstone, tombstone_id};
use crate::types::{
    Bucket, CompletedCopy, GenerationDelete, GenerationId, KeyStatus, Precondition,
    PreconditionError, S3Response, UnixMs, UploadId,
};

/// The generation a GET or HEAD answered for. Only a catalogue that can
/// hold a delete to it names one.
pub(super) const GENERATION_HEADER: &str = "x-kofra-generation";

const RECORD_ATTEMPTS: u32 = 4;
/// R2 may refuse a second put of a name within a second, and the held
/// record of a delete was put just before.
const RECORD_PAUSE_MS: u32 = 1_100;
const LOOKUPS: usize = 6;

/// What a key of a DeleteObjects is held to.
#[derive(PartialEq, Eq)]
pub(super) enum Hold {
    Object(Precondition),
    Generation(GenerationId, Option<Copy>),
}

/// `WhileCopied`, as the request names it.
#[derive(PartialEq, Eq)]
pub(super) struct Copy {
    bucket: String,
    key: String,
    upload: UploadId,
}

impl Hold {
    pub(super) fn generation(
        source: (&str, &str),
        id: &str,
        copy: Option<&CopiedTo>,
    ) -> Result<Self, S3Response> {
        let id = GenerationId::parse(id).ok_or_else(|| invalid("Invalid generation specified"))?;
        let copy = copy
            .map(|to| {
                if source == (to.bucket.as_str(), to.key.as_str()) {
                    return Err(invalid("A copy cannot vouch for its own delete"));
                }
                let upload = UploadId::parse(&to.upload_id)
                    .filter(|_| storable_key(&to.key))
                    .ok_or_else(|| invalid("Invalid copy specified"))?;
                Ok(Copy {
                    bucket: to.bucket.clone(),
                    key: to.key.clone(),
                    upload,
                })
            })
            .transpose()?;
        Ok(Self::Generation(id, copy))
    }
}

fn invalid(message: &str) -> S3Response {
    S3Response::error(400, "InvalidArgument", message)
}

/// The buckets the copies of a request are in, by name. `None`: not one
/// the request may read.
pub(super) type Destinations = HashMap<String, Option<Bucket>>;

/// Authorizes every bucket a copy is said to be in, before anything of it
/// is looked at. One that is missing, of another tenant or not granted to
/// the key of the request is `None`: the three are not told apart.
pub(super) async fn destinations<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
    authed: &Authed,
    source: &Bucket,
    holds: &[Option<Hold>],
) -> Result<Destinations, S3Response> {
    let mut found = Destinations::new();
    for hold in holds.iter().flatten() {
        if let Hold::Generation(_, Some(copy)) = hold {
            found.entry(copy.bucket.clone()).or_default();
        }
    }
    let names: Vec<String> = found.into_keys().collect();
    stream::iter(names)
        .map(|name| async move {
            if name == source.name {
                return Ok((name, Some(source.clone())));
            }
            let bucket = readable(bridge, authed, &name).await?;
            if let Some(bucket) = &bucket {
                let versioning = bridge.catalog.bucket_versioning(&bucket.id).await;
                if versioning.map_err(catalog_error)?.is_some() {
                    return Err(S3Response::not_implemented());
                }
            }
            Ok((name, bucket))
        })
        .buffered(LOOKUPS)
        .try_collect()
        .await
}

async fn readable<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    authed: &Authed,
    name: &str,
) -> Result<Option<Bucket>, S3Response> {
    let by = &authed.verified;
    let found = bridge
        .catalog
        .authority(&by.access_key, name)
        .await
        .map_err(catalog_error)?;
    let active = found
        .key
        .is_some_and(|key| key.status == KeyStatus::Active && key.principal == by.principal);
    Ok(found
        .bucket
        .filter(|b| active && found.perm.is_some() && b.name == name && owned_by(b, &by.principal)))
}

/// Deletes the generation `id` of `key`, for a request that is authorized
/// to write the bucket and passed the gates. `Ok` = this request deleted
/// it, and the tombstone that keeps it deleted is stored.
pub(super) async fn delete_generation<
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
    id: &GenerationId,
    copy: Option<(&Copy, &Destinations)>,
) -> Result<(), DeleteError> {
    let copy = match copy {
        None => None,
        Some((copy, destinations)) => {
            let to = destinations.get(&copy.bucket).and_then(Option::as_ref);
            Some(CompletedCopy {
                bucket: to.ok_or(DeleteError::Denied)?.id.clone(),
                key: copy.key.clone(),
                upload: copy.upload.clone(),
            })
        }
    };
    let delete = GenerationDelete {
        bucket: bucket.id.clone(),
        key: key.to_owned(),
        generation: id.clone(),
        copy,
    };
    let catalog = &bridge.catalog;
    for _ in 0..CONDITIONAL_ATTEMPTS {
        if catalog.restore_pending().await? {
            return Err(DeleteError::Refused);
        }
        let seen = catalog.generation_delete_state(&delete).await?;
        // Deleted before, and the request that did it may have ended there.
        if let (None, true, Some((tombstone, at))) = (&seen.live, seen.unrecorded, &seen.deleted) {
            record(bridge, &delete, tombstone, *at).await?;
        }
        if !seen.copied {
            return Err(DeleteError::Uncopied);
        }
        match &seen.live {
            None => return Err(PreconditionError::NoSuchKey.into()),
            Some(live) if live != id || id.is_zero() => {
                return Err(PreconditionError::Failed.into())
            }
            Some(_) => {}
        }
        let now = bridge.clock.now();
        let tombstone = held(bridge, &delete, seen.newest.as_ref(), now, now).await?;
        match catalog.delete_generation(&delete, &tombstone, now).await {
            Ok(true) => return record(bridge, &delete, &tombstone, now).await,
            // Not answered: it may have been applied all the same.
            Err(error) => {
                let deleted = catalog.generation_delete_state(&delete).await?.deleted;
                if deleted.is_some_and(|(by, _)| by == tombstone) {
                    return record(bridge, &delete, &tombstone, now).await;
                }
                return Err(error.into());
            }
            Ok(false) => {}
        }
        let to = delete.copy.as_ref().map(|copy| &copy.bucket);
        for side in std::iter::once(&delete.bucket).chain(to) {
            if catalog.bucket_versioning(side).await?.is_some() {
                return Err(DeleteError::Unsupported);
            }
        }
    }
    Err(DeleteError::Busy)
}

/// A new tombstone id above `newest`, with its record held.
async fn held<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    delete: &GenerationDelete,
    newest: Option<&GenerationId>,
    now: UnixMs,
    at: UnixMs,
) -> Result<GenerationId, DeleteError> {
    let mut rand = [0u8; 8];
    SystemRng
        .fill_bytes(&mut rand)
        .map_err(|_| DeleteError::Internal)?;
    let id = tombstone_id(now, newest.unwrap_or(&delete.generation), rand);
    let layout = &bridge.cfg.records;
    hold_tombstone(&bridge.safety, &bridge.kek, layout, delete, &id, at).await?;
    Ok(id)
}

/// Makes the held record of a delete the catalogue has applied a tombstone.
/// `Ok` = no rebuild brings the generation back. A record that a replay
/// made void stays so: if the delete is in the catalogue all the same, it
/// gets another one, and if not, the source is back and this fails.
async fn record<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    delete: &GenerationDelete,
    tombstone: &GenerationId,
    at: UnixMs,
) -> Result<(), DeleteError> {
    let catalog = &bridge.catalog;
    let mut owed = tombstone.clone();
    let mut failed = None;
    for _ in 0..RECORD_ATTEMPTS {
        if let (Some(_), Some(sleep)) = (&failed, bridge.budget.sleeper()) {
            sleep(RECORD_PAUSE_MS).await;
        }
        match decide_tombstone(&bridge.safety, &bridge.kek, &owed, true).await {
            Ok(true) => {
                let settled = catalog.settle_floor(&delete.bucket, &delete.key, &owed);
                match settled.await {
                    Ok(()) => return Ok(()),
                    Err(error) => failed = Some(error.into()),
                }
            }
            Ok(false) => {
                let seen = catalog.generation_delete_state(delete).await?;
                if !seen.deleted.is_some_and(|(by, _)| by == owed) {
                    return Err(DeleteError::Internal);
                }
                // An acknowledged write or delete above it covers it.
                if seen.live.is_some() || !seen.unrecorded {
                    return Ok(());
                }
                let now = bridge.clock.now();
                let next = held(bridge, delete, seen.newest.as_ref(), now, at).await?;
                if catalog.owe_tombstone(delete, &owed, &next).await? {
                    owed = next;
                }
                failed = None;
            }
            Err(error) => failed = Some(error.into()),
        }
    }
    Err(failed.unwrap_or(DeleteError::Internal))
}
