//! Stage the extents of an UploadPart with a single bounded body window,
//! and that of an UploadPartCopy with a window of its source
//! (`part_copy.rs`).
//! The caller opens all intents first and commits only after every R2
//! receipt and the whole part's signature and checksums have passed.

use std::cell::RefCell;
use std::rc::Rc;

use futures_util::{stream, StreamExt};
use velmora::media::{CIPHER_CHUNK_SIZE, HEADER_SIZE, PLAIN_CHUNK_SIZE};
use velmora::rng::FillRandom;
use velmora_s3_proto::{ChecksumAlgorithm, PartUploadValidator, UploadSha256};

use super::slices::{SliceError, SliceSink};
use crate::crypto::{ExtentSealer, SealedStream};
use crate::ingress::{
    part_stream_charge, stream_item_charge, Charge, IngressError, UploadLengths,
    PART_R2_STREAM_CHUNKS,
};
use crate::metrics::Fault;
use crate::ports::{BlobStore, StreamMeta};
use crate::types::{Body, BridgeError, ByteStream};

pub(super) struct StoredPartSlice {
    pub(super) plain_size: u64,
    pub(super) plain_md5: [u8; 16],
    pub(super) plain_sha256: [u8; 32],
    pub(super) sealed: SealedStream,
}

pub(super) struct StoredPartSlices {
    pub(super) slices: Vec<StoredPartSlice>,
    pub(super) md5: [u8; 16],
    pub(super) checksum: Option<(ChecksumAlgorithm, String)>,
}

/// The plaintext of slices, in order.
pub(super) trait PlainInput {
    const BATCH_CHUNKS: u64;

    /// Fills [`Self::plain`] with the next `wanted` bytes, fewer only at
    /// the end of the input.
    async fn read(&mut self, wanted: usize) -> Result<(), SliceError>;
    fn plain(&self) -> &[u8];
}

struct PartBody {
    body: Option<ByteStream>,
    validator: PartUploadValidator,
    lengths: UploadLengths,
    received: u64,
    incoming: Vec<u8>,
    taken: usize,
    item: Charge,
    plain: Vec<u8>,
    // The adapter can still hold the streaming body if a put fails or
    // its caller is dropped. Keep its window charged for that lifetime.
    _charge: Charge,
}

impl PlainInput for PartBody {
    const BATCH_CHUNKS: u64 = PART_R2_STREAM_CHUNKS;

    fn plain(&self) -> &[u8] {
        &self.plain
    }

    async fn read(&mut self, wanted: usize) -> Result<(), SliceError> {
        self.plain.clear();
        while self.plain.len() < wanted {
            if self.taken < self.incoming.len() {
                let end = self
                    .incoming
                    .len()
                    .min(self.taken.saturating_add(wanted - self.plain.len()));
                let plain = &mut self.plain;
                self.validator
                    .push_body(&self.incoming[self.taken..end], &mut |bytes| {
                        plain.extend_from_slice(bytes);
                    })?;
                self.taken = end;
                continue;
            }
            self.incoming = Vec::new();
            self.item.hold(0);
            let next = match self.body.as_mut() {
                Some(body) => body.next().await,
                None => None,
            };
            let Some(next) = next else {
                self.body = None;
                if self.lengths.encoded.is_some_and(|n| n != self.received) {
                    return Err(IngressError::IncompleteBody.into());
                }
                break;
            };
            self.incoming = next.map_err(|_| IngressError::IncompleteBody)?;
            self.taken = 0;
            self.received = self.received.saturating_add(self.incoming.len() as u64);
            self.item
                .hold(stream_item_charge(self.incoming.len() as u64));
            if self.lengths.encoded.is_some_and(|n| self.received > n) {
                return Err(IngressError::EntityTooLarge.into());
            }
        }
        Ok(())
    }
}

struct SliceStream<I> {
    input: I,
    sealer: ExtentSealer,
    plain_size: u64,
    plain_md5: md5::Context,
    plain_sha256: UploadSha256,
}

impl<I: PlainInput> SliceStream<I> {
    async fn next_batch(&mut self) -> Result<Vec<u8>, SliceError> {
        let chunks = self
            .sealer
            .remaining()
            .div_ceil(PLAIN_CHUNK_SIZE)
            .min(I::BATCH_CHUNKS);
        if chunks == 1 {
            return self.next_piece().await;
        }
        let mut batch = Vec::with_capacity(
            usize::try_from(chunks * CIPHER_CHUNK_SIZE + HEADER_SIZE)
                .map_err(|_| SliceError::Internal)?,
        );
        for _ in 0..chunks {
            batch.extend_from_slice(&self.next_piece().await?);
        }
        Ok(batch)
    }

    async fn next_piece(&mut self) -> Result<Vec<u8>, SliceError> {
        let wanted = self.sealer.remaining().min(PLAIN_CHUNK_SIZE) as usize;
        self.input.read(wanted).await?;
        let plain = self.input.plain();
        if plain.len() != wanted {
            return Err(IngressError::IncompleteBody.into());
        }
        self.plain_md5.consume(plain);
        self.plain_sha256
            .update(plain)
            .map_err(|_| SliceError::Internal)?;
        self.sealer
            .seal_next(plain)
            .map_err(|_| SliceError::Internal)
    }

    fn finish(self) -> Result<(I, StoredPartSlice), SliceError> {
        let sealed = self.sealer.finish().map_err(|_| SliceError::Internal)?;
        Ok((
            self.input,
            StoredPartSlice {
                plain_size: self.plain_size,
                plain_md5: self.plain_md5.finalize().0,
                plain_sha256: self
                    .plain_sha256
                    .finish()
                    .map_err(|_| SliceError::Internal)?,
                sealed,
            },
        ))
    }
}

/// Seals the next bytes of `input`, as many as `sealer` was begun for,
/// and stores them as the extent `blob` names while they are read. No
/// catalogue row may name the extent before this returns: only then has
/// the store acknowledged all of it.
pub(super) async fn store_slice<B: BlobStore, I: PlainInput + 'static>(
    safety: &B,
    blob: StreamMeta<'_>,
    sealer: ExtentSealer,
    input: I,
) -> Result<(I, StoredPartSlice), SliceError> {
    let cipher_size = sealer.cipher_size();
    let slice = SliceStream {
        input,
        plain_size: sealer.remaining(),
        sealer,
        plain_md5: md5::Context::new(),
        plain_sha256: UploadSha256::new().map_err(|_| SliceError::Internal)?,
    };

    // The input comes back once the final piece is sealed.
    let outcome = Rc::new(RefCell::new(None));
    let finished = Rc::clone(&outcome);
    let stream = stream::unfold(Some(slice), move |slice| {
        let finished = Rc::clone(&finished);
        async move {
            let mut slice = slice?;
            match slice.next_batch().await {
                Ok(piece) if !slice.sealer.is_complete() => Some((Ok(piece), Some(slice))),
                Ok(piece) => {
                    let done = slice.finish();
                    let item = if done.is_ok() {
                        Ok(piece)
                    } else {
                        Err(stream_refused())
                    };
                    finished.replace(Some(done));
                    Some((item, None))
                }
                Err(error) => {
                    finished.replace(Some(Err(error)));
                    Some((Err(stream_refused()), None))
                }
            }
        }
    });
    let receipt = safety
        .put_stream(
            &blob.extent.safety_key(),
            cipher_size,
            stream.boxed_local(),
            &blob,
        )
        .await;
    let end = outcome.take().transpose()?;
    let receipt = receipt.map_err(|error| SliceError::Store(Fault::of(&error)))?;
    let (input, slice) = end.ok_or(SliceError::Store(Fault::named("StoreStoppedReading")))?;
    if receipt.size != slice.sealed.cipher_size {
        return Err(SliceError::Store(Fault::named("StoredSizeMismatch")));
    }
    if receipt.md5 != slice.sealed.cipher_md5 {
        return Err(SliceError::Store(Fault::named("StoredMd5Mismatch")));
    }
    Ok((input, slice))
}

pub(super) async fn store_part_slices<B: BlobStore, R: FillRandom>(
    sink: SliceSink<'_, B, R>,
    body: Body,
    lengths: UploadLengths,
    charge: Charge,
    validator: PartUploadValidator,
) -> Result<StoredPartSlices, SliceError> {
    if sink.slice_bytes == 0
        || lengths.decoded.div_ceil(sink.slice_bytes) != sink.ids.len() as u64
        || validator.decoded_length() != lengths.decoded
        || charge.bytes() < part_stream_charge(lengths.decoded)
    {
        return Err(SliceError::Internal);
    }
    let mut input = PartBody {
        body: match body {
            Body::Stream { stream, .. } => Some(stream),
            _ => None,
        },
        validator,
        lengths,
        received: 0,
        incoming: Vec::new(),
        taken: 0,
        item: charge.beside(),
        plain: Vec::with_capacity(sink.slice_bytes.min(PLAIN_CHUNK_SIZE) as usize),
        _charge: charge,
    };
    let mut stored = Vec::with_capacity(sink.ids.len());
    let mut remaining = lengths.decoded;
    for id in sink.ids {
        let plain_size = remaining.min(sink.slice_bytes);
        let sealer = ExtentSealer::begin(sink.bdk, sink.bucket, id, plain_size, sink.rng)
            .map_err(|_| SliceError::Internal)?;
        let blob = StreamMeta {
            bucket: sink.bucket,
            extent: id,
        };
        let (next, slice) = store_slice(sink.safety, blob, sealer, input).await?;
        input = next;
        stored.push(slice);
        remaining -= plain_size;
    }

    // The part is not valid until the wire stream ends exactly and the
    // whole-part digest, chunk signature chain and trailers are checked.
    // Any staged slices of a refused part are left to the intent sweep.
    input.read(1).await?;
    if !input.plain.is_empty() {
        return Err(SliceError::Internal);
    }
    let (md5, checksum) = input.validator.finish_with_checksum()?;
    Ok(StoredPartSlices {
        slices: stored,
        md5,
        checksum,
    })
}

fn stream_refused() -> BridgeError {
    BridgeError::Invalid("part slice refused before its last piece")
}
