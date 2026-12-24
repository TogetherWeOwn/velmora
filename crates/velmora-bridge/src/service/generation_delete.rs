//! The deletes of a DeleteObjects that name one `Generation`, and with
//! `WhileCopied` the copy a move made of it.
//!
//! An ETag is the content of an object, so a rewrite with the same bytes
//! passes it. A generation is the object: a rewrite, a copy onto itself
//! and a recreated key are all others.
//!
//! These deletes store their tombstone **after** the catalogue batch,
//! unlike every other. A replay applies a tombstone whatever became of
//! its request, and what this batch refuses on can be the state of
//! another key, which no floor of the source holds still. So a refused
//! delete, or one that ends before its batch, has no record at all.
//!
//! What the order gives up is made good before the answer: `Deleted` is
//! said only once the tombstone is stored. The batch leaves the mark of a
//! missing record on the key (`key_floors.unpublished`) and the tombstone
//! id on the generation (`generations.deleted_by`). A request that ends in
//! between was not answered: a replay brings the source back, and until
//! then the same request sent again stores that tombstone.

use std::collections::HashMap;

use futures_util::stream::{self, StreamExt, TryStreamExt};
use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::CopiedTo;
use velmora_s3_proto::storable_key;

use super::common::{catalog_error, owned_by, Authed};
use super::delete::{DeleteError, CONDITIONAL_ATTEMPTS};
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::recovery::{tombstone_id, write_tombstone};
use crate::types::{
    Bucket, CompletedCopy, GenerationDelete, GenerationId, KeyStatus, Precondition,
    PreconditionError, S3Response, UnixMs, UploadId,
};

/// The generation a GET or HEAD answered for. Only a catalogue that can
/// hold a delete to it names one.
pub(super) const GENERATION_HEADER: &str = "x-velmora-generation";

const RECORD_ATTEMPTS: u32 = 3;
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
/// is looked at: the key of the request must hold a grant on it and its
/// tenant must own it. A bucket that is missing, of another tenant or not
/// granted is the same `AccessDenied` for its keys. One with versioning
/// configured is `501` for the request.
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
            Some(live) if live != id => return Err(PreconditionError::Failed.into()),
            Some(_) => {}
        }
        let now = bridge.clock.now();
        let mut rand = [0u8; 8];
        SystemRng
            .fill_bytes(&mut rand)
            .map_err(|_| DeleteError::Internal)?;
        let tombstone = tombstone_id(now, seen.newest.as_ref().unwrap_or(id), rand);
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

/// Stores the tombstone of a delete the catalogue has applied. It fails
/// when the catalogue no longer says so: it was rebuilt meanwhile, maybe
/// before the tombstone was there to be read.
async fn record<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    delete: &GenerationDelete,
    tombstone: &GenerationId,
    at: UnixMs,
) -> Result<(), DeleteError> {
    let mut attempt = 1;
    while let Err(error) = write_tombstone(
        &bridge.catalog,
        &bridge.safety,
        &bridge.kek,
        &bridge.cfg.records,
        &delete.bucket,
        &delete.key,
        tombstone,
        at,
    )
    .await
    {
        if attempt == RECORD_ATTEMPTS {
            return Err(error.into());
        }
        attempt += 1;
    }
    let seen = bridge.catalog.generation_delete_state(delete).await?;
    match seen.deleted {
        Some((by, _)) if by == *tombstone => Ok(()),
        _ => Err(DeleteError::Internal),
    }
}
