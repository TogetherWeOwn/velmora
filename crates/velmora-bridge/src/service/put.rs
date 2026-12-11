use std::rc::Rc;

use velmora::rng::{FillRandom, SystemRng};
use velmora_s3_proto::mutation::{CommitResult, UploadMetadata};
use velmora_s3_proto::{ErrorCode, StoredChecksum, UploadValidator};

use super::common::{
    authenticate_write_observed, catalog_error, check_precondition_observed, checksum_json,
    conditional_gate, discard_before_retry, from_proto, hold_precondition, internal, local_error,
    local_fault, metadata_json, restore_gate_authed, restore_gate_observed, s3_error,
    send_post_jobs, store_streamed, writes_refused,
};
use super::slices::{store_slices, SliceError, SliceSink};
use crate::crypto::unwrap_bdk;
use crate::ingress::{upload_lengths, SealedUpload, UploadLengths, UploadReadError};
use crate::intents::WRITER_MAX_AGE_MS;
use crate::metrics::{FailureStage as Stage, Fault, RequestObservation};
use crate::ports::{
    BlobStore, Bridge, Catalog, Clock, Guard, JobSink, Kek, NntpConnector, PublishOutcome,
    StreamMeta,
};
use crate::recovery::{id_after, write_generation};
use crate::types::{
    Body, Bucket, CommitGeneration, ExtentId, ExtentRow, ExtentState, GenerationId, GenerationRow,
    GenerationState, Precondition, S3Request, S3Response, SafetyState, WriteId,
};

const COMMIT_ATTEMPTS: u32 = 4;

const KEY_MODE_RANDOM: u8 = 1;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) async fn put_object<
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
    match put(bridge, req, observed).await {
        Ok(resp) | Err(resp) => resp,
    }
}

async fn put<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> Result<S3Response, S3Response> {
    let authed = authenticate_write_observed(bridge, &req, observed).await?;
    let (bucket, key) = authed.object()?;
    let condition = conditional_gate(&bridge.cfg, &authed.headers, bucket)?;
    restore_gate_authed(bridge, &authed, observed).await?;
    if authed.headers.get("x-amz-copy-source").is_some() {
        let declared = crate::ingress::declared_length(&req.headers).map_err(|e| e.response())?;
        return super::copy::copy_object(bridge, &authed, declared, req.body, condition, observed)
            .await;
    }
    if let Some(condition) = &condition {
        check_precondition_observed(bridge, &bucket.id, key, condition, observed).await?;
    }
    let metadata = UploadMetadata::from_headers(&authed.headers).map_err(s3_error)?;
    let lengths =
        upload_lengths(&req.headers, bridge.cfg.max_put_bytes).map_err(|e| e.response())?;
    let len = lengths.decoded;
    observed.record_size(len);
    let mut validator = UploadValidator::new(&authed.headers, &authed.verified, &authed.policy)
        .map_err(s3_error)?;
    if len > bridge.cfg.max_extent_bytes {
        validator.skip_unrequested_sha256();
        let upload = SlicedUpload {
            bucket,
            key,
            metadata,
            lengths,
            validator,
            condition,
        };
        return put_sliced(bridge, req.body, upload, observed).await;
    }

    let mut rng = SystemRng;
    let mut extent_rand = [0u8; 13];
    rng.fill_bytes(&mut extent_rand)
        .map_err(|_| local_fault(observed, "Rng"))?;
    let extent_id = ExtentId::mint(extent_rand);
    let bdk = unwrap_bdk(
        &bridge.kek,
        bucket.kek_version,
        &bucket.id,
        &bucket.bdk_wrapped,
    )
    .map_err(|e| local_error(observed, &e))?;

    let charge = bridge
        .budget
        .charge_stream(len)
        .await
        .inspect_err(observed.on_error(Stage::Budget))
        .map_err(|e| e.response())?;
    let SealedUpload { decoded, sealed } = store_streamed(
        &bridge.safety,
        req.body,
        lengths,
        validator,
        &bdk,
        StreamMeta {
            bucket: &bucket.id,
            extent: &extent_id,
        },
        &charge,
        observed,
    )
    .await
    .map_err(|e| match e {
        UploadReadError::Ingress(e) => e.response(),
        UploadReadError::Proto(e) => s3_error(e),
    })?;
    drop(charge);

    let now = bridge.clock.now();
    let mut generation_rand = [0u8; 8];
    rng.fill_bytes(&mut generation_rand)
        .map_err(|_| local_fault(observed, "Rng"))?;
    let generation_id = GenerationId::mint(now, generation_rand);

    let etag = format!("\"{}\"", hex(decoded.md5()));
    let checksum = decoded.checksum().cloned();
    let (content_json, user_meta_json) = metadata_json(&metadata);
    let extent = ExtentRow {
        id: extent_id.clone(),
        bucket_id: bucket.id.clone(),
        generation_id: Some(generation_id.clone()),
        state: ExtentState::Committed,
        seq: Some(0),
        plain_offset: Some(0),
        plain_size: len,
        cipher_size: sealed.cipher_size,
        media_header: sealed.media_header.to_vec(),
        key_mode: KEY_MODE_RANDOM,
        wrapped_file_key: Some(sealed.wrapped_file_key.to_vec()),
        plain_md5: *decoded.md5(),
        plain_sha256: *decoded.sha256(),
        cipher_sha256: sealed.cipher_sha256,
        safety_state: SafetyState::Held,
        article_count: None,
        plan_rev: 0,
        last_verified_at: None,
        release_evidence: None,
        released_at: None,
        created_at: now,
    };
    let generation = GenerationRow {
        id: generation_id.clone(),
        bucket_id: bucket.id.clone(),
        key: key.to_owned(),
        state: GenerationState::Live,
        size: len,
        etag: etag.clone(),
        checksum_json: checksum.as_ref().map(|(a, v)| checksum_json(*a, v)),
        content_json,
        user_meta_json,
        extent_count: 1,
        created_at: now,
        retired_at: None,
    };

    let mut commit = CommitGeneration {
        generation,
        extents: vec![extent],
        now,
    };
    let mut attempts = 0;
    let (generation_id, version) = loop {
        hold_precondition(
            bridge,
            &bucket.id,
            key,
            &commit.generation.id,
            condition.as_ref(),
            observed,
        )
        .await?;
        let record = write_generation(
            &bridge.catalog,
            &bridge.safety,
            &bridge.kek,
            &bridge.cfg.records,
            bucket,
            &commit.generation,
            &commit.extents,
        )
        .await
        .map_err(|error| {
            observed.mark_error(Stage::storage(&error), &error);
            catalog_error(error)
        })?;
        let refused = match bridge
            .catalog
            .commit_generation_stamped(&commit, condition.as_ref(), record)
            .await
            .inspect_err(observed.on_error(Stage::Commit))
            .map_err(catalog_error)?
        {
            (PublishOutcome::Applied, version) => break (commit.generation.id.clone(), version),
            (PublishOutcome::Refused(record) | PublishOutcome::Fenced(record), _) => record,
            (PublishOutcome::FencedOverloaded(_), _) => {
                observed.mark_fault(Stage::Commit, Fault::named("FencedOverloaded"));
                return Err(s3_error(ErrorCode::SlowDown));
            }
        };
        discard_before_retry(
            bridge,
            &commit.generation,
            refused,
            condition.is_some(),
            observed,
        )
        .await?;
        restore_gate_observed(bridge, observed).await?;
        attempts += 1;
        if attempts == COMMIT_ATTEMPTS {
            observed.mark_fault(Stage::Commit, Fault::named("AttemptsExhausted"));
            return Err(s3_error(ErrorCode::SlowDown));
        }
        let newest = bridge
            .catalog
            .newest_id(&bucket.id, key)
            .await
            .inspect_err(observed.on_error(Stage::Lookup))
            .map_err(catalog_error)?;
        rng.fill_bytes(&mut generation_rand)
            .map_err(|_| local_fault(observed, "Rng"))?;
        let id = id_after(bridge.clock.now(), newest.as_ref(), generation_rand);
        for e in &mut commit.extents {
            e.generation_id = Some(id.clone());
        }
        commit.generation.id = id;
    };

    send_post_jobs(bridge, &generation_id, vec![extent_id], commit.now).await;

    let checksum = match checksum {
        Some((algorithm, value)) => Some(
            StoredChecksum::full(algorithm, value)
                .map_err(|_| local_fault(observed, "Checksum"))?,
        ),
        None => None,
    };
    let mut response = from_proto(
        CommitResult {
            bucket: bucket.name.clone(),
            key: key.to_owned(),
            etag,
            checksum,
            modified_ms: now.0,
        }
        .put_response(),
    );
    super::versioning::with_version(&mut response, &version);
    Ok(response)
}

struct SlicedUpload<'a> {
    bucket: &'a Bucket,
    key: &'a str,
    metadata: UploadMetadata,
    lengths: UploadLengths,
    validator: UploadValidator,
    condition: Option<Precondition>,
}

async fn give_up<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    write: &WriteId,
) {
    let _ = bridge.catalog.abandon_intents(write).await;
}

async fn put_sliced<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    body: Body,
    upload: SlicedUpload<'_>,
    observed: &mut RequestObservation,
) -> Result<S3Response, S3Response> {
    let SlicedUpload {
        bucket,
        key,
        metadata,
        lengths,
        mut validator,
        condition,
    } = upload;
    let len = lengths.decoded;
    let slice_bytes = bridge.cfg.slice_bytes;
    let count = usize::try_from(len.div_ceil(slice_bytes))
        .map_err(|_| local_fault(observed, "Overflow"))?;

    let charge = bridge
        .budget
        .charge_body(slice_bytes)
        .await
        .inspect_err(observed.on_error(Stage::Budget))
        .map_err(|e| e.response())?;

    let started = bridge.clock.now();
    let mut rng = SystemRng;
    let mut write_rand = [0u8; 16];
    rng.fill_bytes(&mut write_rand)
        .map_err(|_| local_fault(observed, "Rng"))?;
    let write = WriteId::mint(write_rand);
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let mut extent_rand = [0u8; 13];
        rng.fill_bytes(&mut extent_rand)
            .map_err(|_| local_fault(observed, "Rng"))?;
        ids.push(ExtentId::mint(extent_rand));
    }
    let bdk = unwrap_bdk(
        &bridge.kek,
        bucket.kek_version,
        &bucket.id,
        &bucket.bdk_wrapped,
    )
    .map_err(|e| local_error(observed, &e))?;

    match bridge.catalog.open_intents(&write, &ids, started).await {
        Ok(Guard::Applied(())) => {}
        Ok(Guard::Lost) => {
            restore_gate_observed(bridge, observed).await?;
            return Err(writes_refused());
        }
        Err(error) => {
            observed.mark_error(Stage::Commit, &error);
            return Err(catalog_error(error));
        }
    }

    let sink = SliceSink {
        safety: &bridge.safety,
        bdk: &bdk,
        bucket: &bucket.id,
        ids: &ids,
        slice_bytes,
        rng: &mut rng,
    };
    let stored = match store_slices(sink, body, lengths, &charge, &mut validator).await {
        Ok(stored) => stored,
        Err(e) => {
            give_up(bridge, &write).await;
            return Err(match e {
                SliceError::Ingress(e) => e.response(),
                SliceError::Proto(e) => s3_error(e),
                SliceError::Internal => local_fault(observed, "SliceInternal"),
                SliceError::Store(fault) => {
                    observed.mark_fault(Stage::R2, fault);
                    internal()
                }
            });
        }
    };
    let (md5, checksum) = match validator.finish_metadata() {
        Ok(metadata) => metadata,
        Err(e) => {
            give_up(bridge, &write).await;
            return Err(s3_error(e));
        }
    };
    if stored.len() != count {
        give_up(bridge, &write).await;
        return Err(local_fault(observed, "SliceCount"));
    }

    let now = bridge.clock.now();
    let mut generation_rand = [0u8; 8];
    if rng.fill_bytes(&mut generation_rand).is_err() {
        give_up(bridge, &write).await;
        return Err(local_fault(observed, "Rng"));
    }
    let generation_id = GenerationId::mint(now, generation_rand);
    // The ETag of a PutObject is the MD5 of its whole body, whatever the
    // number of extents it is stored in.
    let etag = format!("\"{}\"", hex(&md5));
    let (content_json, user_meta_json) = metadata_json(&metadata);

    let mut extents = Vec::with_capacity(count);
    let mut offset = 0u64;
    for (seq, (id, slice)) in ids.iter().zip(stored).enumerate() {
        extents.push(ExtentRow {
            id: id.clone(),
            bucket_id: bucket.id.clone(),
            generation_id: Some(generation_id.clone()),
            state: ExtentState::Committed,
            seq: u32::try_from(seq).ok(),
            plain_offset: Some(offset),
            plain_size: slice.plain_size,
            cipher_size: slice.cipher_size,
            media_header: slice.sealed.media_header.to_vec(),
            key_mode: KEY_MODE_RANDOM,
            wrapped_file_key: Some(slice.sealed.wrapped_file_key.to_vec()),
            plain_md5: slice.sealed.plain_md5,
            plain_sha256: slice.sealed.plain_sha256,
            cipher_sha256: slice.sealed.cipher_sha256,
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: now,
        });
        offset = offset.saturating_add(slice.plain_size);
    }
    let generation = GenerationRow {
        id: generation_id,
        bucket_id: bucket.id.clone(),
        key: key.to_owned(),
        state: GenerationState::Live,
        size: len,
        etag: etag.clone(),
        checksum_json: checksum.as_ref().map(|(a, v)| checksum_json(*a, v)),
        content_json,
        user_meta_json,
        extent_count: u32::try_from(count).map_err(|_| local_fault(observed, "Overflow"))?,
        created_at: now,
        retired_at: None,
    };

    let mut commit = CommitGeneration {
        generation,
        extents,
        now,
    };
    let mut attempts = 0;
    let version = loop {
        if bridge.clock.now().0.saturating_sub(started.0) > WRITER_MAX_AGE_MS {
            give_up(bridge, &write).await;
            return Err(s3_error(ErrorCode::SlowDown));
        }
        match bridge
            .catalog
            .intents_generation(&write, &commit.generation.id, count)
            .await
        {
            Ok(Guard::Applied(())) => {}
            Ok(Guard::Lost) => {
                give_up(bridge, &write).await;
                restore_gate_observed(bridge, observed).await?;
                observed.mark_fault(Stage::Commit, Fault::named("IntentsLost"));
                return Err(internal());
            }
            Err(error) => {
                give_up(bridge, &write).await;
                observed.mark_error(Stage::Commit, &error);
                return Err(catalog_error(error));
            }
        }
        if let Err(error) = bridge.raise_stamp().await {
            give_up(bridge, &write).await;
            restore_gate_observed(bridge, observed).await?;
            observed.mark_error(Stage::stamp(&error), &error);
            return Err(s3_error(ErrorCode::SlowDown));
        }
        if let Err(resp) = hold_precondition(
            bridge,
            &bucket.id,
            key,
            &commit.generation.id,
            condition.as_ref(),
            observed,
        )
        .await
        {
            give_up(bridge, &write).await;
            return Err(resp);
        }
        let record = write_generation(
            &bridge.catalog,
            &bridge.safety,
            &bridge.kek,
            &bridge.cfg.records,
            bucket,
            &commit.generation,
            &commit.extents,
        )
        .await
        .map_err(|error| {
            observed.mark_error(Stage::storage(&error), &error);
            catalog_error(error)
        })?;
        let refused = match bridge
            .catalog
            .commit_sliced_stamped(&commit, &write, condition.as_ref(), record)
            .await
            .inspect_err(observed.on_error(Stage::Commit))
            .map_err(catalog_error)?
        {
            (PublishOutcome::Applied, stamp) => break stamp,
            (PublishOutcome::Refused(record) | PublishOutcome::Fenced(record), _) => record,
            (PublishOutcome::FencedOverloaded(_), _) => {
                observed.mark_fault(Stage::Commit, Fault::named("FencedOverloaded"));
                return Err(s3_error(ErrorCode::SlowDown));
            }
        };
        discard_before_retry(
            bridge,
            &commit.generation,
            refused,
            condition.is_some(),
            observed,
        )
        .await?;
        if let Err(resp) = restore_gate_observed(bridge, observed).await {
            give_up(bridge, &write).await;
            return Err(resp);
        }
        attempts += 1;
        if attempts == COMMIT_ATTEMPTS {
            give_up(bridge, &write).await;
            observed.mark_fault(Stage::Commit, Fault::named("AttemptsExhausted"));
            return Err(s3_error(ErrorCode::SlowDown));
        }
        let next = async {
            let newest = bridge
                .catalog
                .newest_id(&bucket.id, key)
                .await
                .inspect_err(observed.on_error(Stage::Lookup))
                .map_err(catalog_error)?;
            rng.fill_bytes(&mut generation_rand)
                .map_err(|_| local_fault(observed, "Rng"))?;
            Ok::<_, S3Response>(id_after(
                bridge.clock.now(),
                newest.as_ref(),
                generation_rand,
            ))
        };
        let id = match next.await {
            Ok(id) => id,
            Err(response) => {
                give_up(bridge, &write).await;
                return Err(response);
            }
        };
        for e in &mut commit.extents {
            e.generation_id = Some(id.clone());
        }
        commit.generation.id = id;
    };
    let _ = bridge.raise_stamp().await;
    drop(charge);

    let rows = commit.extents.iter().map(|e| e.id.clone()).collect();
    send_post_jobs(bridge, &commit.generation.id, rows, commit.now).await;

    let checksum = match checksum {
        Some((algorithm, value)) => Some(
            StoredChecksum::full(algorithm, value)
                .map_err(|_| local_fault(observed, "Checksum"))?,
        ),
        None => None,
    };
    let mut response = from_proto(
        CommitResult {
            bucket: bucket.name.clone(),
            key: key.to_owned(),
            etag,
            checksum,
            modified_ms: now.0,
        }
        .put_response(),
    );
    super::versioning::with_version(&mut response, &version);
    Ok(response)
}
