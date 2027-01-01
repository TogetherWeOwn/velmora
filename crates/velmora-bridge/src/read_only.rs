//! A blob store that a Worker may only read (`SAFETY_READ_ONLY`): a
//! recovery drill binds production's `SAFETY` bucket through it.

use crate::ports::{
    BlobEntry, BlobIdentity, BlobMeta, BlobStore, PutReceipt, ReadAheadBlob, StreamMeta,
};
use crate::recovery::Unpublished;
use crate::types::{BridgeError, ByteSpan, ByteStream, Result};

pub const ERR_READ_ONLY: BridgeError = BridgeError::Invalid("the blob store is read-only");

/// Refuses every change before the store behind it is asked, if `read_only`.
pub struct Guarded<B> {
    inner: B,
    read_only: bool,
}

impl<B> Guarded<B> {
    pub fn new(inner: B, read_only: bool) -> Self {
        Guarded { inner, read_only }
    }

    fn writable(&self) -> Result<&B> {
        if self.read_only {
            return Err(ERR_READ_ONLY);
        }
        Ok(&self.inner)
    }
}

impl<B: BlobStore> BlobStore for Guarded<B> {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.writable()?.put(key, bytes, meta).await
    }

    async fn put_new(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<bool> {
        self.writable()?.put_new(key, bytes, meta).await
    }

    async fn tag(&self, key: &str) -> Result<Option<String>> {
        self.inner.tag(key).await
    }

    async fn put_over(
        &self,
        key: &str,
        bytes: Vec<u8>,
        meta: &BlobMeta<'_>,
        seen: &str,
    ) -> Result<bool> {
        self.writable()?.put_over(key, bytes, meta, seen).await
    }

    async fn put_stream(
        &self,
        key: &str,
        len: u64,
        body: ByteStream,
        meta: &StreamMeta<'_>,
    ) -> Result<PutReceipt> {
        self.writable()?.put_stream(key, len, body, meta).await
    }

    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        self.inner.get(key, span).await
    }

    async fn get_stream(&self, key: &str, span: ByteSpan) -> Result<Option<ByteStream>> {
        self.inner.get_stream(key, span).await
    }

    async fn get_for_read_ahead(
        &self,
        key: &str,
        reserve: impl FnOnce(u64) -> bool,
    ) -> Result<ReadAheadBlob> {
        self.inner.get_for_read_ahead(key, reserve).await
    }

    async fn head(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head(key).await
    }

    async fn head_identity(&self, key: &str) -> Result<Option<BlobIdentity>> {
        self.inner.head_identity(key).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.writable()?.delete(key).await
    }

    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.writable()?.delete_record(refused).await
    }

    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.inner.list(prefix, start_after, limit).await
    }

    async fn list_entries(
        &self,
        prefix: &str,
        start_after: &str,
        limit: u32,
    ) -> Result<Vec<BlobEntry>> {
        self.inner.list_entries(prefix, start_after, limit).await
    }
}
