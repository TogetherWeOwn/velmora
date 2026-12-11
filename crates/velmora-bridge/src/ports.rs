//! These are native `async fn`s in traits with no `Send` bound, because the
//! workers-rs futures are `!Send`.

#![allow(async_fn_in_trait)]

use futures_util::StreamExt;
use sha2::{Digest, Sha256};

use crate::config::BridgeConfig;
use crate::ingress::ByteBudget;
use crate::plan::{PackReport, StoredPlan};
use crate::recovery::{Recorded, Unpublished};
use crate::replay::{ReplayExtent, ReplayMark, ReplayProbe, ReplayPublish, RestoreProgress};
use crate::types::R2Copies;
pub use crate::types::Result;
use crate::types::{
    AccessKeyRow, AccessKeySummary, ArticleRow, BackboneStatus, Backlog, Bucket, BucketId,
    ByteSpan, CommitGeneration, CompleteUpload, CompleteUploadParts, CopyGeneration, DueRow,
    EvictCandidate, EvictCheck, ExtentId, ExtentPlacement, ExtentRow, FailClass, GcRow, GcStep,
    GenerationId, GenerationRow, HotStats, IntentFence, IntentStats, Job, JobExtent, KekBytes,
    ListEntry, ListPage, ListQuery, ObjectStatus, OpenUpload, OutboxStage, OutboxStats, PartExtent,
    Perm, Precondition, ProviderConfig, ProviderFault, ProviderLoad, Resend, SafetyState,
    SizeCommand, UnixMs, UploadId, UploadListQuery, UploadPartRow, UploadRow, UploadState,
    VerificationRow, VerifyEscalation, WriteId,
};
use crate::types::{
    BridgeError, BucketUsage, ByteStream, RecountState, RecountStep, ScrubCandidate, ScrubResult,
    ScrubRun, ScrubState, UsageCounters, UsageRecount, UsageSnapshot,
};
use crate::types::{
    ListedVersion, ObjectHead, ObjectVersion, VersionDeleted, VersionQuery, VersionRef,
    VersionStamp, VersioningStatus,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

pub type Row = Vec<SqlValue>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

impl Dialect {
    pub const fn pick(self, sqlite: &'static str, pg: &'static str) -> &'static str {
        match self {
            Self::Sqlite => sqlite,
            Self::Postgres => pg,
        }
    }
}

pub trait Sql {
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>>;
    async fn with_read_connection<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        work.await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64>;
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>>;
    /// A database may charge a refused batch in full and answer the
    /// statements after a large one with an error for some seconds (D1
    /// does: "D1 DB is overloaded", measured at 65,536 extents). An
    /// adapter for such a database waits and asks again here, a bounded
    /// number of times.
    async fn query_after_refusal(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.query(sql, params).await
    }
    fn limits(&self) -> SqlLimits {
        SqlLimits::D1
    }
    fn dialect(&self) -> Dialect {
        Dialect::Sqlite
    }
    fn supports_bucket_cors(&self) -> bool {
        true
    }
    fn supports_mgmt_keys(&self) -> bool {
        true
    }
    fn supports_multipart_sha256(&self) -> bool {
        true
    }
    fn supports_bucket_versioning(&self) -> bool {
        true
    }
    fn is_frozen(&self) -> bool {
        false
    }
}

/// D1's bound-parameter limit per statement.
pub const MAX_SQL_PARAMS: usize = 100;

/// D1's limit on one bound text or blob value, in bytes. More is an error.
pub const MAX_SQL_VALUE_BYTES: usize = 2_000_000;

/// The largest integer D1 takes or returns, and the negative of the
/// smallest: a value crosses to D1 as a JS number, which is exact up to
/// `Number.MAX_SAFE_INTEGER` only. A bound integer outside
/// `-MAX_SQL_INT..=MAX_SQL_INT` is an error, before the statement runs.
pub const MAX_SQL_INT: i64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlLimits {
    pub value_bytes: usize,
    pub set_rows: usize,
    pub result_bytes: usize,
}

impl SqlLimits {
    pub const D1: SqlLimits = SqlLimits {
        value_bytes: 1_900_000,
        set_rows: 25_000,
        result_bytes: 8 * 1024 * 1024,
    };
}

const _: () = assert!(SqlLimits::D1.value_bytes < MAX_SQL_VALUE_BYTES);

/// Whether a database error message is the `tx_guard` CHECK firing
/// (`CHECK (ok = 1)` in `0001_init.sql`). SQLite and D1 both report
/// `CHECK constraint failed: ok = 1`.
pub fn is_tx_guard_violation(message: &str) -> bool {
    message.contains("CHECK constraint failed") && message.contains("ok = 1")
}

#[derive(Clone, Copy, Debug)]
pub struct BlobMeta<'a> {
    pub bucket: &'a BucketId,
    pub extent: &'a ExtentId,
    pub cipher_sha256: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub struct StreamMeta<'a> {
    pub bucket: &'a BucketId,
    pub extent: &'a ExtentId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobIdentity {
    pub size: u64,
    pub sha256: Option<[u8; 32]>,
}

impl BlobIdentity {
    pub fn is(&self, size: u64, sha256: &[u8; 32]) -> bool {
        self.size == size && self.sha256.as_ref() == Some(sha256)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutReceipt {
    pub size: u64,
    pub md5: [u8; 16],
}

fn stream_length() -> BridgeError {
    BridgeError::Blob("stream length differs from the declared one".into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobEntry {
    pub key: String,
    pub size: u64,
    pub md5: String,
}

pub async fn put_stream_whole<B: BlobStore + ?Sized>(
    store: &B,
    key: &str,
    len: u64,
    mut body: ByteStream,
    meta: &StreamMeta<'_>,
) -> Result<PutReceipt> {
    let cap = usize::try_from(len).map_err(|_| stream_length())?;
    let mut bytes = Vec::with_capacity(cap);
    while let Some(piece) = body.next().await {
        let piece = piece?;
        if piece.len() > cap - bytes.len() {
            return Err(stream_length());
        }
        bytes.extend_from_slice(&piece);
    }
    if bytes.len() != cap {
        return Err(stream_length());
    }
    drop(body);
    let stored = PutReceipt {
        size: len,
        md5: md5::compute(&bytes).0,
    };
    let cipher_sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let meta = BlobMeta {
        bucket: meta.bucket,
        extent: meta.extent,
        cipher_sha256: &cipher_sha256,
    };
    store.put(key, bytes, &meta).await?;
    Ok(stored)
}

pub enum ReadAheadBlob {
    Missing,
    Skipped,
    Body(Vec<u8>),
}

pub trait BlobStore {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()>;
    async fn put_new(&self, _key: &str, _bytes: Vec<u8>, _meta: &BlobMeta<'_>) -> Result<bool> {
        Err(BridgeError::NotImplemented("create-only put"))
    }
    async fn put_stream(
        &self,
        key: &str,
        len: u64,
        body: ByteStream,
        meta: &StreamMeta<'_>,
    ) -> Result<PutReceipt> {
        put_stream_whole(self, key, len, body, meta).await
    }
    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>>;
    async fn get_for_read_ahead(
        &self,
        _key: &str,
        _reserve: impl FnOnce(u64) -> bool,
    ) -> Result<ReadAheadBlob> {
        Ok(ReadAheadBlob::Skipped)
    }
    async fn head(&self, key: &str) -> Result<Option<u64>>;
    async fn head_identity(&self, key: &str) -> Result<Option<BlobIdentity>> {
        Ok(self
            .head(key)
            .await?
            .map(|size| BlobIdentity { size, sha256: None }))
    }
    async fn delete(&self, key: &str) -> Result<()>;
    async fn delete_record(&self, refused: &Unpublished) -> Result<()>;
    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>>;
    /// Keys as [`BlobStore::list`] gives them, with the size and MD5 of
    /// each. The end rule is not that of `list`: only an **empty** answer
    /// means no more keys. A short answer is not the end (a key removed
    /// since it was listed is left out); the caller goes on from the
    /// last key returned. A `limit` of 0 is read as 1.
    async fn list_entries(
        &self,
        prefix: &str,
        start_after: &str,
        limit: u32,
    ) -> Result<Vec<BlobEntry>> {
        let mut entries = Vec::new();
        let mut after = start_after.to_string();
        while entries.is_empty() {
            let keys = self.list(prefix, &after, limit.max(1)).await?;
            let Some(last) = keys.last().cloned() else {
                break;
            };
            for key in keys {
                if let Some(bytes) = self.get(&key, None).await? {
                    entries.push(BlobEntry {
                        size: bytes.len() as u64,
                        md5: crate::remote::md5_hex(&bytes),
                        key,
                    });
                }
            }
            after = last;
        }
        Ok(entries)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyOutcome {
    Found,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeOutcome {
    Missing,
    Present(Option<u64>),
    /// The provider has the article, and its answer carries a size that
    /// is not the provider's own count: a header written where the
    /// article was first received, which travels with it. It says what
    /// arrived there, not what this provider stores.
    Carried(u64),
}

pub trait NntpSession {
    async fn post(
        &mut self,
        message_id: &str,
        article: &[u8],
    ) -> Result<velmora::nntp::PostOutcome>;
    async fn post_observed(
        &mut self,
        message_id: &str,
        article: &[u8],
        written: impl FnOnce(),
    ) -> Result<velmora::nntp::PostOutcome> {
        let outcome = self.post(message_id, article).await?;
        if outcome == velmora::nntp::PostOutcome::Posted {
            written();
        }
        Ok(outcome)
    }
    async fn stat(&mut self, message_id: &str) -> Result<bool>;
    async fn head_exists(&mut self, _message_id: &str) -> Result<Option<bool>> {
        Ok(None)
    }
    async fn body_exists(&mut self, _message_id: &str) -> Result<Option<bool>> {
        Ok(None)
    }
    async fn size(&mut self, message_id: &str, how: SizeCommand) -> Result<SizeOutcome> {
        let _ = how;
        Ok(match self.stat(message_id).await? {
            true => SizeOutcome::Present(None),
            false => SizeOutcome::Missing,
        })
    }
    async fn ask_many(
        &mut self,
        message_ids: &[&str],
        how: Option<SizeCommand>,
    ) -> Result<Vec<SizeOutcome>> {
        let mut out = Vec::with_capacity(message_ids.len());
        for id in message_ids {
            out.push(match how {
                Some(how) => self.size(id, how).await?,
                None => match self.stat(id).await? {
                    true => SizeOutcome::Present(None),
                    false => SizeOutcome::Missing,
                },
            });
        }
        Ok(out)
    }
    async fn body(&mut self, message_id: &str, out: &mut Vec<u8>) -> Result<BodyOutcome>;
    async fn quit(self);
}

pub const ASK_MANY: usize = 32;

pub const NNTP_CALL_SECS: u32 = 80;

pub const READ_CALL_SECS: u32 = 20;

pub const QUIT_SECS: u32 = 5;

pub trait NntpConnector {
    type Session: NntpSession;
    async fn connect(&self, provider: &ProviderConfig, permit: &Permit) -> Result<Self::Session>;
}

/// Longest queue delivery delay Queues accepts (12 h).
pub const MAX_QUEUE_DELAY_SECS: u32 = 43_200;

pub trait JobSink {
    async fn send(&self, job: &Job, delay_secs: u32) -> Result<()>;
    async fn send_many(&self, jobs: &[Job]) -> Result<()>;
    async fn backlog(&self) -> Backlog {
        Backlog::default()
    }
}

pub trait Clock {
    fn now(&self) -> UnixMs;
}

pub trait Kek {
    fn active(&self) -> (u32, &KekBytes);
    fn version(&self, v: u32) -> Option<&KekBytes>;
}

/// Multipart target, built only from the authorized request target.
#[derive(Clone, Copy, Debug)]
pub struct UploadTarget<'a> {
    pub bucket: &'a BucketId,
    pub key: &'a str,
    pub id: &'a UploadId,
}

pub const LEASE_SECS: u32 = 600;

pub const PERMIT_SECS: u32 = 120;

pub const READ_RENEW_SECS: u32 = 5;

pub const READ_SLACK_SECS: u32 = 5;

pub const READ_PERMIT_SECS: u32 = 35;
const _: () =
    assert!(READ_PERMIT_SECS >= READ_RENEW_SECS + READ_CALL_SECS + QUIT_SECS + READ_SLACK_SECS);
const _: () = assert!(READ_CALL_SECS <= NNTP_CALL_SECS && READ_PERMIT_SECS <= PERMIT_SECS);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub extent: ExtentId,
    pub generation: GenerationId,
    pub stage: OutboxStage,
    pub token: u64,
    pub attempts: u32,
    pub cursor: u32,
    pub claimed_at: UnixMs,
}

impl Lease {
    pub fn fresh_at(&self, now: UnixMs) -> bool {
        (0..crate::post::KEEP_EVERY_MS).contains(&(now.0 - self.claimed_at.0))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    pub provider: String,
    pub slot: u32,
    pub token: u64,
    pub class: PermitClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitClass {
    Background,
    Read,
    Drill,
}

impl PermitClass {
    pub const fn permit_secs(self) -> u32 {
        match self {
            PermitClass::Background => PERMIT_SECS,
            PermitClass::Read | PermitClass::Drill => READ_PERMIT_SECS,
        }
    }

    pub const fn call_secs(self) -> u32 {
        match self {
            PermitClass::Background => NNTP_CALL_SECS,
            PermitClass::Read | PermitClass::Drill => READ_CALL_SECS,
        }
    }

    pub const fn renew_secs(self) -> Option<u32> {
        match self {
            PermitClass::Background => None,
            PermitClass::Read | PermitClass::Drill => Some(READ_RENEW_SECS),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyRecord {
    Stored,
    Kept,
    Fenced,
}

impl VerifyRecord {
    pub fn held(self) -> bool {
        self != VerifyRecord::Fenced
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guard<T> {
    Applied(T),
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantPut {
    Applied,
    Narrowing,
    Lost,
    CrossOwner,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Applied,
    Refused(Unpublished),
    Fenced(Unpublished),
    FencedOverloaded(Unpublished),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyHead {
    pub live: Option<GenerationId>,
    pub floor: Option<GenerationId>,
    pub unpublished: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOwnership {
    pub principal: String,
    pub grants: Vec<(BucketId, String, String)>,
}

#[derive(Default)]
pub struct Authority {
    pub key: Option<AccessKeyRow>,
    pub bucket: Option<Bucket>,
    pub perm: Option<Perm>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadWindow {
    Nothing,
    Span { start: u64, end: u64 },
    Tail { len: u64 },
}

#[derive(Clone, Copy, Debug)]
pub struct ReadQuery<'a> {
    pub key: &'a str,
    pub window: ReadWindow,
    pub max_len: u64,
}

#[derive(Clone, Debug)]
pub struct ReadExtent {
    pub row: ExtentRow,
    pub copies: Option<R2Copies>,
    pub last_read_at: Option<UnixMs>,
}

#[derive(Clone, Debug, Default)]
pub struct LiveRead {
    pub generation: Option<GenerationRow>,
    pub versioned: bool,
    pub status: Option<VersioningStatus>,
    pub extents: Vec<ReadExtent>,
}

#[derive(Default)]
pub struct ReadLookup {
    pub authority: Authority,
    pub live: Option<Result<LiveRead>>,
}

pub fn read_window(window: ReadWindow, size: u64, max_len: u64) -> Option<(u64, u64)> {
    let (start, end) = match window {
        ReadWindow::Nothing => return None,
        ReadWindow::Span { start, end } => (start, end.min(size)),
        ReadWindow::Tail { len } => (size.saturating_sub(len), size),
    };
    (start < end && end - start <= max_len).then_some((start, end))
}

pub async fn read_lookup_by_parts<C: Catalog + ?Sized>(
    c: &C,
    akid: &str,
    bucket: &str,
    q: &ReadQuery<'_>,
) -> Result<ReadLookup> {
    let authority = c.authority(akid, bucket).await?;
    let live = match (&authority.key, &authority.bucket) {
        (Some(key), Some(b))
            if key.status == crate::types::KeyStatus::Active
                && authority.perm.is_some()
                && b.owner == key.principal =>
        {
            Some(live_read_by_parts(c, &b.id, q).await)
        }
        _ => None,
    };
    Ok(ReadLookup { authority, live })
}

pub async fn pinned_read_by_parts<C: Catalog + ?Sized>(
    c: &C,
    bucket: &BucketId,
    generation: &GenerationId,
    start: u64,
    end: u64,
) -> Result<Option<(Bucket, GenerationRow, Vec<ReadExtent>)>> {
    let Some((bucket, generation)) = c.generation_by_id(bucket, generation).await? else {
        return Ok(None);
    };
    let extents = c.extents_to_serve(&generation.id, start, end).await?;
    Ok(Some((bucket, generation, unstamped(extents))))
}

async fn live_read_by_parts<C: Catalog + ?Sized>(
    c: &C,
    bucket: &BucketId,
    q: &ReadQuery<'_>,
) -> Result<LiveRead> {
    let head = c.object_head(bucket, q.key).await?;
    let Some(generation) = head.current else {
        return Ok(LiveRead {
            status: head.status,
            ..LiveRead::default()
        });
    };
    let extents = match read_window(q.window, generation.size, q.max_len) {
        Some((start, end)) => c
            .extents_to_serve(&generation.id, start, end)
            .await
            .map(unstamped)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    Ok(LiveRead {
        generation: Some(generation),
        versioned: head.current_versioned,
        status: head.status,
        extents,
    })
}

fn unstamped(extents: Vec<(ExtentRow, Option<R2Copies>)>) -> Vec<ReadExtent> {
    extents
        .into_iter()
        .map(|(row, copies)| ReadExtent {
            row,
            copies,
            last_read_at: None,
        })
        .collect()
}

pub trait Catalog {
    async fn with_read_connection<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        work.await
    }

    fn multipart_sha256_enabled(&self) -> bool {
        false
    }

    fn bucket_versioning_enabled(&self) -> bool {
        false
    }

    fn bucket_versioning_puts(&self) -> bool {
        false
    }

    async fn bucket_versioning(&self, _bucket: &BucketId) -> Result<Option<VersioningStatus>> {
        Ok(None)
    }

    async fn set_bucket_versioning(
        &self,
        _bucket: &Bucket,
        _status: VersioningStatus,
        _now: UnixMs,
    ) -> Result<Guard<()>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    async fn object_head(&self, bucket: &BucketId, key: &str) -> Result<ObjectHead> {
        Ok(ObjectHead {
            current: self.live_generation(bucket, key).await?,
            ..ObjectHead::default()
        })
    }

    async fn object_version(
        &self,
        bucket: &BucketId,
        key: &str,
        v: &VersionRef,
    ) -> Result<Option<ObjectVersion>> {
        Ok(match v {
            VersionRef::Null => {
                self.live_generation(bucket, key)
                    .await?
                    .map(|generation| ObjectVersion {
                        generation,
                        versioned: false,
                        delete_marker: false,
                    })
            }
            VersionRef::Id(_) => None,
        })
    }

    async fn generation_stamp(
        &self,
        _bucket: &BucketId,
        _generation: &GenerationId,
    ) -> Result<VersionStamp> {
        Ok(VersionStamp::Unversioned)
    }

    async fn put_delete_marker(
        &self,
        _bucket: &BucketId,
        _key: &str,
        _marker: &GenerationId,
        _now: UnixMs,
    ) -> Result<Guard<VersionStamp>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    async fn delete_version(
        &self,
        _bucket: &BucketId,
        _key: &str,
        _v: &VersionRef,
        _now: UnixMs,
    ) -> Result<Guard<VersionDeleted>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    async fn list_versions(
        &self,
        _bucket: &BucketId,
        _q: &VersionQuery,
    ) -> Result<Vec<ListedVersion>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    async fn commit_generation_stamped(
        &self,
        c: &CommitGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        Ok((
            self.commit_generation(c, condition, record).await?,
            VersionStamp::Unversioned,
        ))
    }

    async fn commit_sliced_stamped(
        &self,
        c: &CommitGeneration,
        write: &WriteId,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        Ok((
            self.commit_sliced(c, write, condition, record).await?,
            VersionStamp::Unversioned,
        ))
    }

    async fn copy_generation_stamped(
        &self,
        c: &CopyGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
        source_version: bool,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        if source_version {
            return Err(BridgeError::Invalid("bucket versioning is not supported"));
        }
        Ok((
            self.copy_generation(c, condition, record).await?,
            VersionStamp::Unversioned,
        ))
    }

    async fn complete_upload_stamped(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        Ok((
            self.complete_upload(t, revision, digest, c, condition, record)
                .await?,
            VersionStamp::Unversioned,
        ))
    }

    async fn complete_upload_parts_stamped(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUploadParts,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        Ok((
            self.complete_upload_parts(t, revision, digest, c, condition, record)
                .await?,
            VersionStamp::Unversioned,
        ))
    }

    fn is_frozen(&self) -> bool {
        false
    }

    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_create(
        &self,
        recorded: &crate::tenancy::TenantRecorded,
    ) -> Result<Option<crate::types::TenantCreate>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_get(&self, id: &str) -> Result<Option<crate::types::Tenant>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn smoke_tenant_get(&self, _id: &str) -> Result<Option<crate::types::Tenant>> {
        Ok(None)
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_by_external_ref(
        &self,
        external_ref: &str,
    ) -> Result<Option<crate::types::Tenant>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn buckets_by_owner(
        &self,
        owner: &str,
        after_name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Bucket>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_row_exists(&self, sha256: &str) -> Result<bool>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_rows_present(&self, sha256s: &[String]) -> Result<Vec<String>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenants_present(&self, ids: &[String]) -> Result<Vec<(String, String)>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_disable(&self, recorded: &crate::tenancy::DisableRecorded) -> Result<()>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_find(&self, scope: &crate::idem::Scope) -> Result<Option<crate::idem::IdemRow>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn create_once(
        &self,
        once: &crate::idem::Once,
        effect: crate::idem::Effect,
    ) -> Result<crate::idem::OnceOutcome>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn bucket_create_once(
        &self,
        once: &crate::idem::Once,
        bucket: &Bucket,
    ) -> Result<crate::idem::OnceOutcome>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_sweep(&self, limit: u32) -> Result<u64>;

    async fn create_bucket(&self, b: &Bucket) -> Result<Guard<()>>;
    async fn create_access_key(&self, k: &AccessKeyRow) -> Result<()>;
    async fn put_grant(&self, akid: &str, bucket: &BucketId, perm: Perm) -> Result<()>;
    async fn put_grant_if_present(
        &self,
        akid: &str,
        bucket: &BucketId,
        perm: Perm,
    ) -> Result<GrantPut>;
    async fn bucket_by_name(&self, name: &str) -> Result<Option<Bucket>>;
    fn bucket_cors_enabled(&self) -> bool {
        false
    }
    async fn bucket_cors(&self, _id: &BucketId) -> Result<Option<String>> {
        Ok(None)
    }
    async fn cached_bucket_cors(
        &self,
        _name: &str,
        _now: UnixMs,
    ) -> Result<Option<std::rc::Rc<velmora_s3_proto::mutation::CorsConfiguration>>> {
        Ok(None)
    }
    async fn set_bucket_cors(
        &self,
        _bucket: &Bucket,
        _doc_and_rules: Option<(&str, usize)>,
        _now: UnixMs,
    ) -> Result<Guard<()>> {
        Err(BridgeError::Sql("bucket CORS unavailable".into()))
    }
    async fn bucket_in_use(&self, bucket: &BucketId) -> Result<bool>;
    async fn delete_bucket(&self, bucket: &Bucket) -> Result<Guard<()>>;
    async fn buckets_for(&self, akid: &str) -> Result<Vec<Bucket>>;
    async fn access_key(&self, akid: &str) -> Result<Option<AccessKeyRow>>;
    async fn grant(&self, akid: &str, bucket: &BucketId) -> Result<Option<Perm>>;
    async fn authority(&self, akid: &str, bucket: &str) -> Result<Authority> {
        let key = self.access_key(akid).await?;
        let bucket = match &key {
            Some(_) if !bucket.is_empty() => self.bucket_by_name(bucket).await?,
            _ => None,
        };
        let perm = match &bucket {
            Some(b) => self.grant(akid, &b.id).await?,
            None => None,
        };
        Ok(Authority { key, bucket, perm })
    }
    async fn write_authority(&self, akid: &str, bucket: &str) -> Result<(Authority, bool)> {
        let authority = self.authority(akid, bucket).await?;
        Ok((authority, self.restore_pending().await?))
    }
    async fn read_lookup(&self, akid: &str, bucket: &str, q: &ReadQuery<'_>) -> Result<ReadLookup> {
        read_lookup_by_parts(self, akid, bucket, q).await
    }
    async fn pinned_read(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Option<(Bucket, GenerationRow, Vec<ReadExtent>)>> {
        pinned_read_by_parts(self, bucket, generation, start, end).await
    }
    async fn access_key_exists(&self, akid: &str) -> Result<bool>;
    async fn list_access_keys(&self, after: &str, limit: u32) -> Result<Vec<AccessKeySummary>>;
    async fn delete_access_keys(&self, akids: &[String], now: crate::types::UnixMs) -> Result<u64>;

    async fn access_key_owner(&self, akid: &str) -> Result<Option<KeyOwnership>>;
    async fn owner_change_seq(&self) -> Result<i64>;
    async fn assign_owner(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        stamp: Option<u64>,
    ) -> Result<Guard<()>>;
    async fn owner_change_register(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        now: UnixMs,
    ) -> Result<()>;
    async fn owner_change_settle(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        now: UnixMs,
        stamp: Option<u64>,
    ) -> Result<Option<bool>>;
    async fn owner_change_logged(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
    ) -> Result<bool>;
    async fn owner_change_voids(&self, after: &str, limit: u32) -> Result<Vec<(String, UnixMs)>>;
    async fn owner_change_void_done(&self, name: &str) -> Result<()>;
    async fn owner_change_forget(&self, name: &str, stamp: Option<u64>) -> Result<()>;
    async fn replay_owner_change(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
    ) -> Result<bool>;

    async fn live_object(
        &self,
        bucket: &BucketId,
        key: &str,
    ) -> Result<Option<(GenerationRow, Vec<ExtentRow>)>>;
    async fn live_generation(&self, bucket: &BucketId, key: &str) -> Result<Option<GenerationRow>>;
    async fn generation_by_id(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
    ) -> Result<Option<(Bucket, GenerationRow)>>;
    async fn extents_in(
        &self,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Vec<ExtentRow>>;
    async fn extents_to_serve(
        &self,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Vec<(ExtentRow, Option<R2Copies>)>> {
        let placed = self.extents_in(generation, start, end).await?;
        Ok(placed.into_iter().map(|extent| (extent, None)).collect())
    }
    async fn commit_generation(
        &self,
        c: &CommitGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    async fn commit_sliced(
        &self,
        c: &CommitGeneration,
        write: &WriteId,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;

    async fn open_intents(
        &self,
        write: &WriteId,
        extents: &[ExtentId],
        now: UnixMs,
    ) -> Result<Guard<()>>;
    async fn intents_generation(
        &self,
        write: &WriteId,
        generation: &GenerationId,
        slices: usize,
    ) -> Result<Guard<()>>;
    async fn abandon_intents(&self, write: &WriteId) -> Result<()>;
    async fn due_intents(&self, open_before: UnixMs, limit: u32) -> Result<Vec<WriteId>>;
    async fn fence_intents(
        &self,
        write: &WriteId,
        open_before: UnixMs,
        stamp: Option<u64>,
    ) -> Result<IntentFence>;
    async fn hold_intent_fence(
        &self,
        write: &WriteId,
        slices: usize,
        stamp: Option<u64>,
    ) -> Result<bool>;
    async fn keep_intents(&self, write: &WriteId) -> Result<()>;
    async fn drop_intents(&self, write: &WriteId) -> Result<()>;
    async fn intent_stats(&self, open_before: UnixMs) -> Result<IntentStats>;
    async fn newest_id(&self, bucket: &BucketId, key: &str) -> Result<Option<GenerationId>>;
    async fn raise_floor(
        &self,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
        generation: bool,
    ) -> Result<()>;
    async fn settle_floor(&self, bucket: &BucketId, key: &str, id: &GenerationId) -> Result<()>;
    async fn unpublished_floor(&self, bucket: &BucketId, key: &str)
        -> Result<Option<GenerationId>>;
    async fn copy_generation(
        &self,
        c: &CopyGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    async fn delete_object_before(
        &self,
        bucket: &BucketId,
        key: &str,
        before: &GenerationId,
        now: UnixMs,
    ) -> Result<bool>;
    async fn delete_object_if(
        &self,
        bucket: &BucketId,
        key: &str,
        before: &GenerationId,
        condition: &Precondition,
        now: UnixMs,
    ) -> Result<bool>;
    async fn key_heads(&self, bucket: &BucketId, keys: &[&str]) -> Result<Vec<KeyHead>>;
    async fn raise_floors(&self, bucket: &BucketId, ids: &[(&str, &GenerationId)]) -> Result<()>;
    async fn settle_floors(&self, bucket: &BucketId, ids: &[(&str, &GenerationId)]) -> Result<()>;
    async fn delete_objects_before(
        &self,
        bucket: &BucketId,
        deletes: &[(&str, &GenerationId, UnixMs)],
    ) -> Result<bool>;
    async fn list(&self, bucket: &BucketId, q: &ListQuery) -> Result<ListPage>;
    async fn list_heads(&self, bucket: &BucketId, q: &ListQuery) -> Result<Vec<ListEntry>>;
    async fn object_status(&self, bucket: &BucketId, key: &str) -> Result<Option<ObjectStatus>>;
    async fn set_safety_state(
        &self,
        extent: &ExtentId,
        from: SafetyState,
        to: SafetyState,
    ) -> Result<bool>;

    async fn create_upload(&self, u: &UploadRow) -> Result<()>;
    async fn upload(&self, t: &UploadTarget<'_>)
        -> Result<Option<(UploadRow, Vec<UploadPartRow>)>>;
    async fn upload_status(&self, t: &UploadTarget<'_>) -> Result<Option<(UploadState, bool)>>;
    async fn upload_state(&self, t: &UploadTarget<'_>) -> Result<Option<UploadState>> {
        Ok(self.upload_status(t).await?.map(|(state, _)| state))
    }
    async fn list_uploads(&self, bucket: &BucketId, q: &UploadListQuery)
        -> Result<Vec<OpenUpload>>;
    async fn put_upload_part(
        &self,
        t: &UploadTarget<'_>,
        part: &UploadPartRow,
        extent: &ExtentRow,
        now: UnixMs,
    ) -> Result<Guard<()>>;
    async fn put_upload_part_sliced(
        &self,
        t: &UploadTarget<'_>,
        part: &UploadPartRow,
        extents: &[ExtentRow],
        write: &WriteId,
        now: UnixMs,
    ) -> Result<Guard<()>>;
    async fn complete_upload(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    async fn complete_upload_parts(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUploadParts,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    async fn upload_extents(&self, t: &UploadTarget<'_>, limit: u32) -> Result<Vec<PartExtent>>;
    async fn upload_extents_between(
        &self,
        t: &UploadTarget<'_>,
        first: u16,
        last: u16,
        limit: u32,
    ) -> Result<Vec<PartExtent>>;
    async fn upload_extents_held(&self, upload: &UploadId, except: u16) -> Result<u64>;
    async fn abort_upload(&self, t: &UploadTarget<'_>, now: UnixMs) -> Result<Guard<()>>;

    async fn claim(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
        stage: OutboxStage,
        owner: &str,
        now: UnixMs,
    ) -> Result<Option<Lease>>;
    async fn renew(&self, l: &Lease, now: UnixMs) -> Result<bool>;
    async fn advance(
        &self,
        l: &Lease,
        to: OutboxStage,
        next_at: UnixMs,
        now: UnixMs,
    ) -> Result<bool>;
    async fn fail(&self, l: &Lease, class: FailClass, next_at: UnixMs, now: UnixMs)
        -> Result<bool>;
    async fn set_cursor(&self, l: &Lease, cursor: u32, now: UnixMs) -> Result<bool>;
    async fn defer(&self, l: &Lease, next_at: UnixMs, now: UnixMs) -> Result<bool>;
    async fn defer_at(&self, l: &Lease, cursor: u32, next_at: UnixMs, now: UnixMs) -> Result<bool> {
        Ok(self.set_cursor(l, cursor, now).await? && self.defer(l, next_at, now).await?)
    }
    async fn job_extent(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
    ) -> Result<Option<JobExtent>>;
    async fn plan_articles(
        &self,
        l: &Lease,
        rows: &[ArticleRow],
    ) -> Result<Option<Vec<ArticleRow>>>;
    async fn plan_packed(
        &self,
        l: &Lease,
        cipher_size: u64,
        plan: &[u8],
        parity: Option<&[u8]>,
    ) -> Result<Option<StoredPlan>>;
    async fn articles(&self, extent: &ExtentId) -> Result<Vec<ArticleRow>>;
    async fn stored_plan(&self, extent: &ExtentId) -> Result<StoredPlan> {
        Ok(StoredPlan {
            rows: self.articles(extent).await?,
            packed: None,
            parity: None,
        })
    }
    async fn mark_posted(&self, l: &Lease, idx: u32, provider: &str, now: UnixMs) -> Result<bool>;
    async fn mark_posted_many(
        &self,
        l: &Lease,
        posted: &[(u32, &str)],
        now: UnixMs,
    ) -> Result<bool>;
    async fn mark_reposted_many(&self, l: &Lease, idxs: &[u32], now: UnixMs) -> Result<bool>;
    async fn renew_all(
        &self,
        l: &Lease,
        permits: &[Permit],
        now: UnixMs,
    ) -> Result<(bool, Vec<bool>)>;
    async fn record_verification(&self, l: &Lease, v: &VerificationRow) -> Result<VerifyRecord>;
    async fn backbone_status(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>>;
    async fn body_checks(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>>;
    async fn begin_release(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
    ) -> Result<Guard<()>>;
    async fn begin_release_light(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        need_full: bool,
    ) -> Result<Guard<()>>;
    async fn release_at_verify(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        light: Option<bool>,
    ) -> Result<Guard<()>>;
    async fn escalate_verify(&self, e: &VerifyEscalation, plan_rev: u32) -> Result<()>;
    async fn verify_raised(&self, extent: &ExtentId, backbone: &str, plan_rev: u32)
        -> Result<bool>;
    async fn verify_escalations(&self, at: UnixMs) -> Result<Vec<VerifyEscalation>>;
    async fn finish_release(&self, l: &Lease, now: UnixMs) -> Result<bool>;
    async fn reopen_release(&self, l: &Lease, now: UnixMs) -> Result<bool>;
    async fn due(&self, now: UnixMs, resend: Resend, limit: u32) -> Result<Vec<DueRow>>;
    async fn mark_sent(&self, extents: &[ExtentId], now: UnixMs) -> Result<u64>;
    async fn unmark_sent(&self, jobs: &[Job], mark: UnixMs) -> Result<u64>;
    async fn bury_exhausted(&self, max_attempts: u32, now: UnixMs) -> Result<u64>;
    async fn record_dispatch(&self, now: UnixMs) -> Result<()>;
    async fn outbox_stats(&self) -> Result<OutboxStats>;
    async fn guard_selftest(&self) -> Result<bool>;

    async fn gc_enqueue_scrub_safety(&self, extent: &ExtentId, now: UnixMs) -> Result<()>;
    async fn gc_due(&self, now: UnixMs, limit: u32, disposable_only: bool) -> Result<Vec<GcRow>>;
    async fn gc_begin(&self, row: &GcRow, now: UnixMs) -> Result<GcStep>;
    async fn gc_done(&self, id: i64, now: UnixMs) -> Result<()>;

    async fn gc_full_window(
        &self,
        _after: crate::gc_full::Position,
        _cutoff: UnixMs,
        _limit: u32,
    ) -> Result<Vec<GcRow>> {
        Err(BridgeError::NotImplemented("full GC window"))
    }
    async fn gc_full_references(
        &self,
        _extent: &ExtentId,
    ) -> Result<Option<crate::gc_full::ExtentEvidence>> {
        Err(BridgeError::NotImplemented("full GC references"))
    }
    async fn gc_full_replay_blocks(&self, _cutoff: UnixMs) -> Result<bool> {
        Err(BridgeError::NotImplemented("full GC replay guard"))
    }
    async fn gc_full_unpublished(&self) -> Result<bool> {
        Err(BridgeError::NotImplemented("full GC unpublished check"))
    }
    async fn gc_full_versioning(&self) -> Result<bool> {
        Err(BridgeError::NotImplemented("full GC versioning check"))
    }
    async fn gc_full_cursor(&self) -> Result<Option<String>> {
        Err(BridgeError::NotImplemented("full GC cursor"))
    }
    async fn gc_full_save_cursor(&self, _previous: Option<&str>, _next: &str) -> Result<bool> {
        Err(BridgeError::NotImplemented("full GC cursor save"))
    }
    async fn gc_full_claim(
        &self,
        _claims: &[crate::gc_full::Claim],
        _cutoff: UnixMs,
        _stamp: Option<u64>,
    ) -> Result<()> {
        Err(BridgeError::NotImplemented("full GC claim"))
    }

    async fn gc_orphans_due(&self, now: UnixMs) -> Result<bool>;
    async fn dropped_parts(&self, ids: &[ExtentId]) -> Result<Vec<ExtentId>>;
    async fn gc_orphans(
        &self,
        now: UnixMs,
        cutoff: UnixMs,
        scan: u32,
        limit: u32,
    ) -> Result<Vec<GcRow>>;
    async fn gc_orphan_claim(
        &self,
        rows: &[GcRow],
        now: UnixMs,
        cutoff: UnixMs,
    ) -> (Vec<bool>, Result<()>);
    async fn gc_orphan_done(&self, id: i64, now: UnixMs) -> Result<()>;

    async fn replay_probe(&self, g: &GenerationRow) -> Result<ReplayProbe>;
    async fn replay_extents(
        &self,
        bucket: &Bucket,
        extents: &[ReplayExtent],
        now: UnixMs,
    ) -> Result<Vec<ExtentId>>;
    async fn held_extents(&self, after: &str, limit: u32) -> Result<Vec<ExtentId>>;
    async fn restore_begin(
        &self,
        since: UnixMs,
        now: UnixMs,
    ) -> Result<std::result::Result<UnixMs, UnixMs>>;
    async fn restore_finish(
        &self,
        run: UnixMs,
        now: UnixMs,
        stamp: u64,
        seen: Option<u64>,
        catalogue: &str,
    ) -> Result<bool>;
    async fn restore_pending(&self) -> Result<bool>;
    async fn restore_import_incomplete(&self) -> Result<bool>;
    async fn stamp(&self, catalogue: &str) -> Result<crate::stamp::StampRow>;
    async fn stamp_advance(&self, from: Option<u64>, catalogue: &str) -> Result<bool>;
    async fn stamp_rolled_back(
        &self,
        seen: Option<u64>,
        now: UnixMs,
        catalogue: &str,
    ) -> Result<bool>;
    async fn restore_progress(&self, run: UnixMs) -> Result<Option<RestoreProgress>>;
    async fn restore_advance(&self, run: UnixMs, next: &ReplayMark) -> Result<()>;
    async fn replay_tombstone(
        &self,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
        now: UnixMs,
    ) -> Result<bool>;
    async fn replay_damaged(&self, limit: u32) -> Result<(u64, Vec<GenerationId>)>;
    async fn replay_publish(
        &self,
        g: &GenerationRow,
        placements: &[ExtentPlacement],
        now: UnixMs,
    ) -> Result<ReplayPublish>;
    async fn replay_twin(
        &self,
        g: &GenerationRow,
        placements: &[ExtentPlacement],
    ) -> Result<Option<GenerationId>>;

    async fn seed_permits(&self, providers: &[ProviderConfig]) -> Result<()>;
    async fn acquire_permit(
        &self,
        p: &ProviderConfig,
        class: PermitClass,
        holder: &str,
        now: UnixMs,
    ) -> Result<Option<Permit>>;
    async fn renew_permit(&self, p: &Permit, now: UnixMs) -> Result<bool>;
    async fn release_permit(&self, p: &Permit) -> Result<()>;
    fn forget_permit(&self, _p: &Permit) {}

    async fn provider_load(&self, now: UnixMs) -> Result<Vec<ProviderLoad>>;
    async fn provider_status(&self, now: UnixMs) -> Result<Vec<ProviderLoad>> {
        self.provider_load(now).await
    }
    async fn provider_failed(
        &self,
        provider: &str,
        fault: ProviderFault,
        now: UnixMs,
    ) -> Result<()>;
    async fn provider_recovered(&self, provider: &str, now: UnixMs) -> Result<()>;
    async fn providers_to_probe(
        &self,
        now: UnixMs,
        quiet_since: UnixMs,
        login_quiet_since: UnixMs,
    ) -> Result<Vec<String>>;
    async fn redrive_underverified(
        &self,
        backbones: &[String],
        required: u32,
        limit: u32,
        now: UnixMs,
    ) -> Result<u64>;
    async fn revive_referenced(&self, limit: u32, now: UnixMs) -> Result<u64>;
    async fn pack_plans(&self, limit: u32) -> Result<PackReport>;

    async fn usage_counters(&self) -> Result<UsageCounters>;
    async fn usage_snapshot(&self, hours: u32) -> Result<UsageSnapshot>;
    async fn usage_buckets(&self, after: &str, limit: u32) -> Result<(bool, Vec<BucketUsage>)>;
    async fn usage_recount_start(
        &self,
        now: UnixMs,
        adopt: bool,
        restart: bool,
        only_on: bool,
    ) -> Result<bool>;
    async fn usage_recount_step(&self, chunk: u32, now: UnixMs) -> Result<RecountStep>;
    async fn usage_recounts(&self) -> Result<(RecountState, Option<UsageRecount>)>;
    async fn usage_off(&self) -> Result<()>;

    async fn scrub_take(&self, _now: UnixMs, _until: UnixMs) -> Result<Option<u64>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_state(&self) -> Result<ScrubState> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_enroll(
        &self,
        _token: u64,
        _backbones: &[String],
        _now: UnixMs,
        _intervals_ms: [i64; 2],
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_due(
        &self,
        _backbones: &[String],
        _now: UnixMs,
        _limit: u32,
    ) -> Result<Vec<ScrubCandidate>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_sample_page(
        &self,
        _backbone: &str,
        _after: Option<&(i64, String)>,
        _limit: u32,
    ) -> Result<Vec<(i64, bool, ScrubCandidate)>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_sample_unkeyed(&self, _backbone: &str) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_sample_state(
        &self,
        _backbone: &str,
    ) -> Result<Option<crate::types::ScrubSampleState>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_sample_save(
        &self,
        _token: u64,
        _backbone: &str,
        _state: &crate::types::ScrubSampleState,
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_advance(
        &self,
        _token: u64,
        _extent: &ExtentId,
        _updates: &[(crate::types::ScrubCheck, UnixMs, Option<UnixMs>)],
        _verified: Option<(UnixMs, u32)>,
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_has_loss(
        &self,
        _extent: &ExtentId,
        _backbones: &[String],
    ) -> Result<Vec<String>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_retire(&self, _token: u64, _extent: &ExtentId) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_record(
        &self,
        _token: u64,
        _extent: &ExtentId,
        _result: ScrubResult,
        _now: UnixMs,
        _next_at: Option<UnixMs>,
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_live(&self, _extent: &ExtentId) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_drop(&self, _token: u64, _extent: &ExtentId) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_repin(
        &self,
        _token: u64,
        _extent: &ExtentId,
        _at: (UnixMs, UnixMs),
        _unread: &[String],
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_put_intent(&self, _extent: &ExtentId, _until: UnixMs) -> Result<()> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_put_intents_due(
        &self,
        _now: UnixMs,
        _limit: u32,
    ) -> Result<Vec<(String, ExtentId)>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_drop_put_intent(&self, _key: &str) -> Result<()> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_repin_landed(&self, _extent: &ExtentId, _at: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_block(
        &self,
        _token: u64,
        _blocked: &[String],
        _body: &[String],
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_defer(&self, _token: u64, _extent: &ExtentId, _next_at: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_free(&self, _token: u64, _now: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    async fn scrub_end(&self, _token: u64, _run: &ScrubRun, _now: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }

    async fn hot_stats(&self) -> Result<HotStats>;
    async fn evictable_bytes(&self) -> Result<u64>;
    async fn hot_shape(&self) -> Result<crate::types::HotShape>;
    async fn hot_ghost(&self, extent: &ExtentId, now: UnixMs) -> Result<()>;
    async fn hot_counters_add(&self, hit_bytes: u64) -> Result<()>;
    async fn hot_ctl_load(&self, keys: &[&str]) -> Result<Vec<Option<i64>>>;
    async fn hot_ctl_store(
        &self,
        expected_at: Option<UnixMs>,
        entries: &[(&str, i64)],
    ) -> Result<bool>;
    async fn evict_candidates(&self, limit: u32) -> Result<Vec<EvictCandidate>>;
    async fn evict_window(
        &self,
        _cursor: &crate::types::EvictCursor,
        _window: u32,
        take: u32,
        _rule: &crate::types::EvictRule,
    ) -> Result<crate::types::EvictWindow> {
        let rows = self.evict_candidates(take).await?;
        let more = rows.len() as u64 >= u64::from(take);
        Ok(crate::types::EvictWindow {
            rows,
            next: crate::types::EvictCursor::Start,
            more,
            unproven: Vec::new(),
        })
    }
    async fn scrub_watch_soon(&self, _extents: &[ExtentId], _at: UnixMs) -> Result<()> {
        Ok(())
    }
    async fn extent_cipher(
        &self,
        _extent: &ExtentId,
    ) -> Result<Option<crate::types::ExtentCipher>> {
        Ok(None)
    }
    async fn evict_point(
        &self,
        _extent: &ExtentId,
        _rule: &crate::types::EvictRule,
    ) -> Result<Option<(u64, bool, crate::types::ExtentCipher)>> {
        Ok(None)
    }
    async fn safety_copy_written(&self, _extent: &ExtentId) -> Result<()> {
        Ok(())
    }
    async fn evict_rule_seen(&self) -> Result<Option<String>> {
        Ok(None)
    }
    async fn set_evict_rule_seen(&self, _fingerprint: &str) -> Result<()> {
        Ok(())
    }
    async fn evict_promoted(&self, _x: &EvictCandidate) -> Result<bool> {
        Ok(false)
    }
    async fn evict_cursor(&self) -> Result<crate::types::EvictCursor> {
        Ok(crate::types::EvictCursor::Start)
    }
    async fn set_evict_cursor(&self, _cursor: &crate::types::EvictCursor) -> Result<()> {
        Ok(())
    }
    async fn begin_evict(&self, x: &EvictCandidate) -> Result<bool>;
    async fn finish_evict(&self, x: &EvictCandidate) -> Result<bool>;
    async fn evict_safety_still_ok(
        &self,
        _x: &EvictCandidate,
        _scrub: Option<&[String]>,
    ) -> Result<EvictCheck> {
        Ok(EvictCheck::Delete)
    }
    async fn record_cache_fill(&self, extent: &ExtentId, now: UnixMs) -> Result<()>;
    async fn touch_read(
        &self,
        extent: &ExtentId,
        now: UnixMs,
        min_gap_ms: i64,
        from_cache: bool,
    ) -> Result<UnixMs>;
    async fn last_read_at(&self, extent: &ExtentId) -> Result<Option<UnixMs>>;
    async fn hot_check_due(&self, now: UnixMs, every_ms: i64) -> Result<bool>;
    async fn hot_checked(&self, now: UnixMs) -> Result<()>;
    async fn hot_drain_set(&self, left: u64) -> Result<()>;
    async fn hot_drain_claim(&self, left: u64) -> Result<bool>;
    async fn hot_seq(&self, extent: &ExtentId) -> Result<u64>;
    async fn hot_forget(
        &self,
        extent: &ExtentId,
        seq: u64,
        safety: bool,
        cache: bool,
    ) -> Result<bool>;
}

pub struct Bridge<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock> {
    pub catalog: C,
    pub safety: B,
    pub cache: B,
    pub nntp: N,
    pub jobs: J,
    pub kek: K,
    pub clock: T,
    pub budget: ByteBudget,
    pub cfg: BridgeConfig,
}
