//! The source of an UploadPartCopy, read from R2 chunk by chunk while its
//! copy is stored. A source that cannot all be read there ends the copy
//! with [`SliceError::SourceUnread`] and nothing stored; the caller then
//! reads it whole ([`super::get::read_range`]), from Usenet if need be.

use std::collections::VecDeque;
use std::rc::Rc;

use futures_util::StreamExt;
use velmora::media::{CIPHER_CHUNK_SIZE, HEADER_SIZE, PLAIN_CHUNK_SIZE};
use velmora::rng::SystemRng;

use super::get::{stamp_read, stores, Piece};
use super::slices::SliceError;
use super::streamed_parts::{store_slice, PlainInput, StoredPartSlice};
use crate::crypto::{cipher_span, open_range, DataKey, ExtentSealer};
use crate::ingress::{stream_charge, Charge, STREAM_CHARGE_BYTES};
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector, StreamMeta};
use crate::types::{Bucket, ByteStream, ExtentId};

/// The most the source side holds at once: the ciphertext of a chunk and
/// the item that completes it, that item in the runtime, and the chunk
/// opened and gathered. A range of one byte still opens a whole chunk.
const SOURCE_WINDOW: u64 = 4 * CIPHER_CHUNK_SIZE + 2 * PLAIN_CHUNK_SIZE;

// Send one chunk per item, like an ordinary UploadPart. The item, its
// copy and two queued items must fit beside the source.
const COPY_R2_STREAM_CHUNKS: u64 = 1;
const _: () = assert!(
    4 * (COPY_R2_STREAM_CHUNKS * CIPHER_CHUNK_SIZE + HEADER_SIZE) + SOURCE_WINDOW
        <= STREAM_CHARGE_BYTES / 2 * 3
);

/// A short copy needs up to four more charged chunks for the six chunks
/// of source buffers. A long upload's window already covers both sides.
pub(super) fn copy_charge(len: u64) -> u64 {
    (stream_charge(len) + 4 * PLAIN_CHUNK_SIZE).min(STREAM_CHARGE_BYTES)
}

/// One piece of the source while its ciphertext arrives.
struct Reading {
    piece: Piece,
    from_cache: bool,
    body: ByteStream,
    /// Ciphertext that arrived and is not opened yet, from the start of
    /// the chunk that holds `at`.
    cipher: Vec<u8>,
    /// The next plaintext byte to open, as an offset in the extent.
    at: u64,
}

pub(super) struct HotSource<C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    bridge: Rc<Bridge<C, B, N, J, K, T>>,
    bucket: Bucket,
    bdk: DataKey,
    todo: VecDeque<Piece>,
    reading: Option<Reading>,
    read: Vec<(Piece, bool)>,
    opened: Vec<u8>,
    taken: usize,
    plain: Vec<u8>,
    // Held for as long as the store may hold the stream.
    _charge: Charge,
}

impl<C, B, N, J, K, T> HotSource<C, B, N, J, K, T>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    /// `None` when no store has the first piece: then nothing was begun.
    pub(super) async fn open(
        bridge: &Rc<Bridge<C, B, N, J, K, T>>,
        bucket: &Bucket,
        bdk: DataKey,
        pieces: Vec<Piece>,
        charge: Charge,
    ) -> Option<Self> {
        let mut source = HotSource {
            bridge: Rc::clone(bridge),
            bucket: bucket.clone(),
            bdk,
            todo: pieces.into(),
            reading: None,
            read: Vec::new(),
            opened: Vec::new(),
            taken: 0,
            plain: Vec::with_capacity(
                usize::try_from(PLAIN_CHUNK_SIZE).expect("media chunk fits wasm32"),
            ),
            _charge: charge,
        };
        source.open_next().await?;
        Some(source)
    }

    /// Seals `len` bytes, all of this source, as `extent` and stores them.
    pub(super) async fn store(
        self,
        extent: &ExtentId,
        len: u64,
    ) -> Result<StoredPartSlice, SliceError> {
        let bridge = Rc::clone(&self.bridge);
        let bucket = self.bucket.id.clone();
        let sealer = ExtentSealer::begin(&self.bdk, &bucket, extent, len, &mut SystemRng)
            .map_err(|_| SliceError::Internal)?;
        let blob = StreamMeta {
            bucket: &bucket,
            extent,
        };
        let (source, stored) = store_slice(&bridge.safety, blob, sealer, self).await?;
        for (piece, from_cache) in &source.read {
            stamp_read(&bridge, &piece.extent, *from_cache, None).await;
        }
        Ok(stored)
    }

    async fn open_next(&mut self) -> Option<()> {
        let piece = self.todo.pop_front()?;
        let extent = &piece.extent;
        let range = piece.range();
        let span = cipher_span(extent.plain_size, range.start, range.end - range.start)?;
        let (first, _) = stores(extent.safety_state, None);
        for from_cache in first {
            let body = match from_cache {
                true => {
                    let key = extent.id.cache_key();
                    self.bridge.cache.get_stream(&key, span).await
                }
                false => {
                    let key = extent.id.safety_key();
                    self.bridge.safety.get_stream(&key, span).await
                }
            };
            if let Ok(Some(body)) = body {
                self.reading = Some(Reading {
                    at: range.start,
                    piece,
                    from_cache,
                    body,
                    cipher: Vec::with_capacity(
                        usize::try_from(CIPHER_CHUNK_SIZE).expect("media chunk fits wasm32"),
                    ),
                });
                return Some(());
            }
        }
        None
    }

    /// Opens the part of the next source chunk that is copied.
    async fn open_chunk(&mut self) -> Option<()> {
        if self.reading.is_none() {
            self.open_next().await?;
        }
        let reading = self.reading.as_mut()?;
        let extent = &reading.piece.extent;
        let end = reading.piece.range().end;
        let to = end.min((reading.at / PLAIN_CHUNK_SIZE + 1) * PLAIN_CHUNK_SIZE);
        let span = cipher_span(extent.plain_size, reading.at, to - reading.at)?;
        let size = usize::try_from(span.len).ok()?;
        while reading.cipher.len() < size {
            let item = reading.body.next().await?.ok()?;
            reading.cipher.extend_from_slice(&item);
        }
        // A copy longer than the piece is not the copy the catalogue names.
        if to == end && (reading.cipher.len() > size || reading.body.next().await.is_some()) {
            return None;
        }
        self.opened.clear();
        self.opened
            .resize(usize::try_from(to - reading.at).ok()?, 0);
        self.taken = 0;
        let opened = open_range(
            &self.bdk,
            &self.bucket.id,
            extent,
            span.start,
            &reading.cipher[..size],
            reading.at,
            &mut self.opened,
        );
        if opened.ok() != Some(self.opened.len()) {
            return None;
        }
        reading.cipher.drain(..size);
        reading.at = to;
        if to == end {
            let done = self.reading.take()?;
            self.read.push((done.piece, done.from_cache));
        }
        Some(())
    }
}

impl<C, B, N, J, K, T> PlainInput for HotSource<C, B, N, J, K, T>
where
    C: Catalog + 'static,
    B: BlobStore + 'static,
    N: NntpConnector + 'static,
    J: JobSink + 'static,
    K: Kek + 'static,
    T: Clock + 'static,
{
    const BATCH_CHUNKS: u64 = COPY_R2_STREAM_CHUNKS;

    async fn read(&mut self, wanted: usize) -> Result<(), SliceError> {
        self.plain.clear();
        while self.plain.len() < wanted {
            if self.taken == self.opened.len() {
                self.open_chunk().await.ok_or(SliceError::SourceUnread)?;
            }
            let end = self
                .opened
                .len()
                .min(self.taken + wanted - self.plain.len());
            self.plain.extend_from_slice(&self.opened[self.taken..end]);
            self.taken = end;
        }
        Ok(())
    }

    fn plain(&self) -> &[u8] {
        &self.plain
    }
}
