//! Ports: the traits every runtime adapter implements (frozen with the
//! contract, DESIGN §B.1).
//!
//! These are native `async fn`s in traits with no `Send` bound, because the
//! workers-rs futures are `!Send`. Code is generic over the ports, never
//! `dyn`. Native tests drive them on a current-thread runtime.

// No `Send` bound is intended (see module docs).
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

// ---------------------------------------------------------------------------
// SQL
// ---------------------------------------------------------------------------

/// One bound statement parameter or result column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

/// One result row, columns in statement order.
pub type Row = Vec<SqlValue>;

/// The SQL dialect used by a catalogue adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

impl Dialect {
    /// Select the engine-specific text where a statement is not portable.
    pub const fn pick(self, sqlite: &'static str, pg: &'static str) -> &'static str {
        match self {
            Self::Sqlite => sqlite,
            Self::Postgres => pg,
        }
    }
}

/// The catalogue database: D1 (`workers/s3-bridge/src/d1.rs`), rusqlite
/// (`testkit`), or Postgres.
///
/// `batch` is all-or-nothing. A `tx_guard` CHECK failure is
/// `Err(BridgeError::GuardFailed)` (DESIGN §A.11); any other failing
/// statement is an error too, and in both cases nothing was written.
///
/// As on D1: at most [`MAX_SQL_PARAMS`] bound parameters per statement
/// and [`MAX_SQL_VALUE_BYTES`] per bound value (more is an error), and `exec`/`batch` run every statement to
/// completion, so `RETURNING` and `SELECT` statements are accepted (their
/// rows are discarded; a `SELECT` changes 0 rows).
pub trait Sql {
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>>;
    /// Run a bounded series of autocommit reads. An adapter may reuse a
    /// connection for the duration of this future without sharing snapshots.
    async fn with_read_connection<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        work.await
    }
    /// Returns the number of rows changed.
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64>;
    /// Atomic. Returns rows changed per statement.
    async fn batch(&self, stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>>;
    /// [`Self::query`] for a read that is asked right after a batch was
    /// refused: the read that finds out which guard refused it.
    ///
    /// A database may charge a refused batch in full and answer the
    /// statements after a large one with an error for some seconds (D1
    /// does: "D1 DB is overloaded", measured at 65,536 extents). An
    /// adapter for such a database waits and asks again here, a bounded
    /// number of times. A read is repeated safely; no write goes this
    /// way. The default asks once.
    async fn query_after_refusal(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.query(sql, params).await
    }
    /// What one statement may carry on this database. An adapter for a
    /// database with other limits says so here; catalogue code never
    /// writes such a figure down itself.
    fn limits(&self) -> SqlLimits {
        SqlLimits::D1
    }
    fn dialect(&self) -> Dialect {
        Dialect::Sqlite
    }
    /// False for the legacy D1 backend, whose schema is frozen.
    fn supports_bucket_cors(&self) -> bool {
        true
    }
    /// Whether the schema has the management plane's key table
    /// (`mgmt_keys`, PostgreSQL stage 0012). False for the legacy D1
    /// backend, whose schema is frozen: a key delete there marks nothing.
    fn supports_mgmt_keys(&self) -> bool {
        true
    }
    /// False when the catalogue has only the frozen D1 schema.
    fn supports_multipart_sha256(&self) -> bool {
        true
    }
    /// Whether the schema has opt-in bucket versioning (PostgreSQL stage
    /// 0015 and its SQLite twin). False for the frozen D1 schema: no
    /// statement there names `bucket_versioning` or the version columns.
    fn supports_bucket_versioning(&self) -> bool {
        true
    }
    /// This backend refuses mutations for the duration of a cutover freeze.
    fn is_frozen(&self) -> bool {
        false
    }
}

// The limits of the database behind [`Sql`] live here and nowhere else:
// [`MAX_SQL_PARAMS`], [`MAX_SQL_VALUE_BYTES`], [`MAX_SQL_INT`] and
// [`SqlLimits`]. They are
// D1's. The statements themselves are plain SQLite and run unchanged on
// any SQLite behind the port.

/// D1's bound-parameter limit per statement.
pub const MAX_SQL_PARAMS: usize = 100;

/// D1's limit on one bound text or blob value, in bytes. More is an error.
pub const MAX_SQL_VALUE_BYTES: usize = 2_000_000;

/// The largest integer D1 takes or returns, and the negative of the
/// smallest: a value crosses to D1 as a JS number, which is exact up to
/// `Number.MAX_SAFE_INTEGER` only. A bound integer outside
/// `-MAX_SQL_INT..=MAX_SQL_INT` is an error, before the statement runs.
pub const MAX_SQL_INT: i64 = (1 << 53) - 1;

/// How much a set-based statement may carry: one that takes its rows from
/// a single JSON parameter (the publish of a generation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlLimits {
    /// Largest bound value such a statement is built with, in bytes.
    pub value_bytes: usize,
    /// Most rows one such value describes.
    pub set_rows: usize,
    /// Most bytes of stored values (the packed plans of extents) one
    /// query is asked to return. A row count does not bound them: a plan
    /// grows with the articles of its extent.
    pub result_bytes: usize,
}

impl SqlLimits {
    /// D1. 25,000 rows a value is what a publish of 65,536 extents was
    /// measured with there, in values of up to 1.3 MB. The byte limit is
    /// not from that measurement: it is D1's documented limit of a bound
    /// value ([`MAX_SQL_VALUE_BYTES`]) less a margin, and no value of
    /// 25,000 placements comes near it. Nor are the 8 MiB of a result:
    /// they are far below what D1 returns for one query, and far above
    /// the plan of one extent.
    pub const D1: SqlLimits = SqlLimits {
        value_bytes: 1_900_000,
        set_rows: 25_000,
        result_bytes: 8 * 1024 * 1024,
    };
}

// A value the publish builds is one D1 takes.
const _: () = assert!(SqlLimits::D1.value_bytes < MAX_SQL_VALUE_BYTES);

/// Whether a database error message is the `tx_guard` CHECK firing
/// (`CHECK (ok = 1)` in `0001_init.sql`). SQLite and D1 both report
/// `CHECK constraint failed: ok = 1`. Every `Sql` adapter maps such an
/// error to `BridgeError::GuardFailed` with this one rule.
pub fn is_tx_guard_violation(message: &str) -> bool {
    message.contains("CHECK constraint failed") && message.contains("ok = 1")
}

// ---------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------

/// Custom metadata stored with every ciphertext blob.
#[derive(Clone, Copy, Debug)]
pub struct BlobMeta<'a> {
    pub bucket: &'a BucketId,
    pub extent: &'a ExtentId,
    pub cipher_sha256: &'a [u8; 32],
}

/// Custom metadata of a blob whose bytes are not known when its put
/// begins ([`BlobStore::put_stream`]): what [`BlobMeta`] names, without
/// the digest.
#[derive(Clone, Copy, Debug)]
pub struct StreamMeta<'a> {
    pub bucket: &'a BucketId,
    pub extent: &'a ExtentId,
}

/// What a store says of a blob without reading its bytes
/// ([`BlobStore::head_identity`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobIdentity {
    pub size: u64,
    /// The SHA-256 the store itself checked the body against when it was
    /// stored ([`BlobStore::put`] gives the store the digest to check).
    /// `None` when the store did not check one (a streamed put).
    pub sha256: Option<[u8; 32]>,
}

impl BlobIdentity {
    /// The store checked these bytes against this size and digest: they
    /// are the extent's ciphertext.
    pub fn is(&self, size: u64, sha256: &[u8; 32]) -> bool {
        self.size == size && self.sha256.as_ref() == Some(sha256)
    }
}

/// What the store holds after [`BlobStore::put_stream`], as the store
/// itself reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutReceipt {
    pub size: u64,
    /// MD5 of the stored bytes.
    pub md5: [u8; 16],
}

/// A streamed body that did not give exactly the bytes it declared.
fn stream_length() -> BridgeError {
    BridgeError::Blob("stream length differs from the declared one".into())
}

/// One key of a listing with what identifies its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobEntry {
    pub key: String,
    pub size: u64,
    /// MD5 of the bytes in lowercase hex, as the store reports it for an
    /// object written by one put.
    pub md5: String,
}

/// [`BlobStore::put_stream`] for a store that takes whole blobs only:
/// reads `body` to its end, refuses one that fails or does not give
/// exactly `len` bytes, and only then calls [`BlobStore::put`].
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

/// Outcome of a whole-object read requested only for replay read-ahead.
pub enum ReadAheadBlob {
    Missing,
    Skipped,
    Body(Vec<u8>),
}

/// R2 `SAFETY`/`CACHE` now; any S3-compatible store later.
pub trait BlobStore {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()>;
    /// Stores `bytes` under `key` only if no blob is there, in one step
    /// of the store: `true` = stored, `false` = a blob was there and is
    /// left as it was. Of concurrent calls for one key at most one
    /// stores. This default refuses, so a store that cannot do it is
    /// never taken for one that did.
    async fn put_new(&self, _key: &str, _bytes: Vec<u8>, _meta: &BlobMeta<'_>) -> Result<bool> {
        Err(BridgeError::NotImplemented("create-only put"))
    }
    /// Stores the `len` bytes that `body` gives, piece by piece, without
    /// holding them all. The contract every adapter keeps:
    ///
    /// - **All or nothing.** If `body` gives an error, ends before `len`
    ///   bytes or gives more than `len`, the call fails and no object
    ///   exists under `key` because of it. A body may therefore be
    ///   refused after its first bytes were handed over: the writer
    ///   withholds its last piece until it accepts the whole.
    /// - **The answer is the store's own account** of what it holds
    ///   (size and MD5). The store cannot be given a digest to check the
    ///   bytes against before it has them, so the caller compares the
    ///   answer with what it sent and does not name the blob anywhere
    ///   unless they agree.
    /// - One attempt: a stream cannot be read twice.
    ///
    /// This default holds the whole body and hands it to
    /// [`BlobStore::put`] ([`put_stream_whole`]); an adapter that can
    /// store a stream overrides it.
    async fn put_stream(
        &self,
        key: &str,
        len: u64,
        body: ByteStream,
        meta: &StreamMeta<'_>,
    ) -> Result<PutReceipt> {
        put_stream_whole(self, key, len, body, meta).await
    }
    /// `None` = absent. With a span, exactly that range.
    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>>;
    /// Speculative whole-object read. Call `reserve` with the size of
    /// the same response before buffering its body and validate that size.
    /// An adapter without that guarantee, or a refused reservation,
    /// returns `Skipped`, not `Missing`.
    async fn get_for_read_ahead(
        &self,
        _key: &str,
        _reserve: impl FnOnce(u64) -> bool,
    ) -> Result<ReadAheadBlob> {
        Ok(ReadAheadBlob::Skipped)
    }
    /// Object size, `None` = absent.
    async fn head(&self, key: &str) -> Result<Option<u64>>;
    /// The size and the digest the store checked at the put, `None` =
    /// absent. This default knows no digest.
    async fn head_identity(&self, key: &str) -> Result<Option<BlobIdentity>> {
        Ok(self
            .head(key)
            .await?
            .map(|size| BlobIdentity { size, sha256: None }))
    }
    /// Idempotent. Refuses a recovery record (any key under `m/`, which
    /// includes the tenant keys under `m/tk/`) and a rollback stamp (any
    /// key under `rs/`) with [`crate::recovery::ERR_RECORD_DELETE`]
    /// before the store is asked: no caller can remove one through this
    /// method.
    async fn delete(&self, key: &str) -> Result<()>;
    /// Removes the record of a generation that the catalogue refused to
    /// publish. The only delete of a key under `m/`; the argument exists
    /// only for a record this request wrote and did not publish.
    async fn delete_record(&self, refused: &Unpublished) -> Result<()>;
    /// Up to `limit` keys that start with `prefix` and sort after
    /// `start_after`, in key order. Fewer than `limit` = no more keys.
    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>>;
    /// Keys as [`BlobStore::list`] gives them, with the size and MD5 of
    /// each. The end rule is not that of `list`: only an **empty** answer
    /// means no more keys. A short answer is not the end (a key removed
    /// since it was listed is left out); the caller goes on from the
    /// last key returned. A `limit` of 0 is read as 1.
    ///
    /// This default reads every blob; an adapter whose listing carries
    /// size and MD5 overrides it.
    async fn list_entries(
        &self,
        prefix: &str,
        start_after: &str,
        limit: u32,
    ) -> Result<Vec<BlobEntry>> {
        let mut entries = Vec::new();
        let mut after = start_after.to_string();
        // A key removed since it was listed is left out; an answer is
        // empty only when the listing itself has ended.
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

// ---------------------------------------------------------------------------
// NNTP
// ---------------------------------------------------------------------------

/// Result of one `BODY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyOutcome {
    Found,
    /// `430`; the session stays usable.
    Missing,
}

/// Result of one size command ([`NntpSession::size`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeOutcome {
    /// `430`; the session stays usable.
    Missing,
    /// The provider has the article. `Some` = the size in bytes it
    /// reported for it; `None` = it reported none (the command is not
    /// supported, or the article has no such header), so nothing more
    /// than a `STAT` is known.
    Present(Option<u64>),
    /// The provider has the article, and its answer carries a size that
    /// is not the provider's own count: a header written where the
    /// article was first received, which travels with it. It says what
    /// arrived there, not what this provider stores.
    Carried(u64),
}

/// One authenticated NNTP session. Blanket impl for
/// `velmora::nntp::NntpClient<T: Transport>` lands with the poster lane.
///
/// Any `Err` from a session: drop it (no reuse, no quit) and reconnect.
/// No batch or pipelined read exists.
pub trait NntpSession {
    /// `post_article`.
    async fn post(
        &mut self,
        message_id: &str,
        article: &[u8],
    ) -> Result<velmora::nntp::PostOutcome>;
    /// Observe a complete article-body write. Adapters that cannot
    /// observe that boundary count only an accepted (240) article.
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
    /// `false` = 430.
    async fn stat(&mut self, message_id: &str) -> Result<bool>;
    /// `HEAD` presence: `Some(false)` is a 430, `None` is unsupported.
    async fn head_exists(&mut self, _message_id: &str) -> Result<Option<bool>> {
        Ok(None)
    }
    /// BODY presence without buffering the body. `Some(false)` is a
    /// 430 and `None` means the adapter cannot perform a discard read.
    async fn body_exists(&mut self, _message_id: &str) -> Result<Option<bool>> {
        Ok(None)
    }
    /// Asks whether the article is there and for the size the provider
    /// reports for it, with `how`. A session that has no such command
    /// asks with `STAT`: present, size unknown.
    async fn size(&mut self, message_id: &str, how: SizeCommand) -> Result<SizeOutcome> {
        let _ = how;
        Ok(match self.stat(message_id).await? {
            true => SizeOutcome::Present(None),
            false => SizeOutcome::Missing,
        })
    }
    /// The answers of [`stat`](Self::stat) (`how` is `None`: present
    /// without a size, or missing) or of [`size`](Self::size) for each
    /// of `message_ids`, in that order. A session may write the commands
    /// ahead of their replies; the answers are the same as one by one.
    /// It is one call: no more than [`ASK_MANY`] articles. After an
    /// `Err` no answer counts and the session is dropped.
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
    /// One `body_to`; appends to `out`.
    async fn body(&mut self, message_id: &str, out: &mut Vec<u8>) -> Result<BodyOutcome>;
    async fn quit(self);
}

/// Most articles in one [`NntpSession::ask_many`]: the articles of a
/// whole extent of the largest size, so its check is one call per
/// provider. A size command writes all of them ahead of their replies;
/// `STAT` writes them in the client's groups (16 at a time), so a full
/// call of `STAT` is two round trips. The commands of that many are a
/// few kilobytes, the answers (a header block each at most) well under
/// a megabyte.
pub const ASK_MANY: usize = 32;

/// The longest one `connect`, `post`, `stat`, `body` or `quit` may take, whatever its
/// per-operation timeouts add up to: a connector gives the call up with
/// a transport error once this is over. A posting job counts on it, so
/// that no call outlasts the lease and the permit it started under.
pub const NNTP_CALL_SECS: u32 = 80;

/// The same bound under a permit of a read ([`PermitClass::Read`]): a
/// cold read gives a `connect` or a `body` up after this long. It is
/// short so that the permit can be ([`READ_PERMIT_SECS`]). One article
/// in this time is about 40 KB/s; a provider slower than that fails the
/// call, and the read goes on to the next one.
pub const READ_CALL_SECS: u32 = 20;

/// The longest a `quit` may take, under a permit of any class. The
/// goodbye comes after the last renewal, so it counts against the
/// permit too, and nothing is lost when nobody answers it.
pub const QUIT_SECS: u32 = 5;

/// Opens sessions. No permit, no socket. A `connect` ends within
/// [`PermitClass::call_secs`] of the permit's class, and so does every
/// call on its sessions; a `quit` ends within [`QUIT_SECS`].
pub trait NntpConnector {
    type Session: NntpSession;
    async fn connect(&self, provider: &ProviderConfig, permit: &Permit) -> Result<Self::Session>;
}

// ---------------------------------------------------------------------------
// Queues, clock, keys
// ---------------------------------------------------------------------------

/// Longest queue delivery delay Queues accepts (12 h).
pub const MAX_QUEUE_DELAY_SECS: u32 = 43_200;

pub trait JobSink {
    /// `delay_secs` above [`MAX_QUEUE_DELAY_SECS`] is an error.
    async fn send(&self, job: &Job, delay_secs: u32) -> Result<()>;
    /// Dispatcher only; at most 100 jobs.
    async fn send_many(&self, jobs: &[Job]) -> Result<()>;
    /// Dispatcher only: the oldest message that still waits in the
    /// queues of each kind. Never an error: what is not known is
    /// [`Oldest::Unknown`], which is also the answer of a sink that
    /// cannot tell. It sends nothing.
    async fn backlog(&self) -> Backlog {
        Backlog::default()
    }
}

pub trait Clock {
    fn now(&self) -> UnixMs;
}

/// Key-encryption keys from Worker secrets.
pub trait Kek {
    /// `(VELMORA_KEK_ACTIVE, its key)`.
    fn active(&self) -> (u32, &KekBytes);
    fn version(&self, v: u32) -> Option<&KekBytes>;
}

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

/// Multipart target, built only from the authorized request target. The
/// SQL always filters on all three (DESIGN §A.4).
#[derive(Clone, Copy, Debug)]
pub struct UploadTarget<'a> {
    pub bucket: &'a BucketId,
    pub key: &'a str,
    pub id: &'a UploadId,
}

/// How long a claim or a renewal holds an outbox row. Every [`Catalog`]
/// grants exactly this, so a job can tell from its own clock how long the
/// lease it last renewed is still safe from a takeover.
pub const LEASE_SECS: u32 = 600;

/// How long an acquired or renewed provider permit of a background job
/// holds its slot.
pub const PERMIT_SECS: u32 = 120;

/// The longest the renewal of a read's permit may take. The new expiry
/// counts from the time read before the catalogue round trip, so a slow
/// round trip eats into the permit: after a slower one the read gives
/// the slot up rather than count on what is left.
pub const READ_RENEW_SECS: u32 = 5;

/// Time a read's permit has to spare beyond its renewal, one call and
/// the goodbye: for the steps in between, and for a timer that fires
/// late.
pub const READ_SLACK_SECS: u32 = 5;

/// How long an acquired or renewed permit of a read holds its slot. A
/// read whose client went away is dropped where it waits and releases
/// nothing, so this is how long its slot, and its source address, stay
/// taken. A read renews before every `connect` and every `body`, so the
/// permit has to outlast one such call and the `quit` after the last.
pub const READ_PERMIT_SECS: u32 = 35;
const _: () =
    assert!(READ_PERMIT_SECS >= READ_RENEW_SECS + READ_CALL_SECS + QUIT_SECS + READ_SLACK_SECS);
const _: () = assert!(READ_CALL_SECS <= NNTP_CALL_SECS && READ_PERMIT_SECS <= PERMIT_SECS);

/// A claimed outbox row. Every later mutation carries it and writes only
/// while `token` still matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub extent: ExtentId,
    pub generation: GenerationId,
    pub stage: OutboxStage,
    pub token: u64,
    /// `outbox.attempts` after this claim (the claim counts as one), so
    /// retry backoff is derived from it.
    pub attempts: u32,
    /// `outbox.cursor` at claim time (verify/release: backbone index).
    pub cursor: u32,
    /// The time the claim was made with, read before its round trip:
    /// the row is held for [`LEASE_SECS`] from it, as after a renewal
    /// at that time.
    pub claimed_at: UnixMs,
}

impl Lease {
    /// Whether the claim itself still stands for a renewal: it is less
    /// than the renewal interval old at `now`, so the row is held for as
    /// long from here as a renewal that old would hold it. A job that
    /// starts its work right after its claim does not write the same
    /// expiry a second time.
    ///
    /// The claim says the row was this job's at `claimed_at`, and no
    /// other job can claim it before the lease expires. A row that was
    /// moved without a claim meanwhile (a cancelled posting) is found by
    /// the next renewal, at most one renewal interval later, as it is
    /// between any two renewals; every write of the job is fenced by
    /// the token whatever its renewals say.
    pub fn fresh_at(&self, now: UnixMs) -> bool {
        (0..crate::post::KEEP_EVERY_MS).contains(&(now.0 - self.claimed_at.0))
    }
}

/// A held provider connection slot (fenced by `token`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    pub provider: String,
    pub slot: u32,
    pub token: u64,
    /// The class it was acquired for: how long it holds the slot, and
    /// how long a call under it may take.
    pub class: PermitClass,
}

/// Who takes a slot. Background jobs leave `READ_RESERVE` slots for
/// cold GETs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitClass {
    /// A queue job: post, verify, repost.
    Background,
    /// Work done inside a request: a cold read, and a drill on a
    /// provider without drill connections.
    Read,
    /// A drill (`POST /_admin/drill`) on a provider with
    /// [`ProviderConfig::drill_conns`]: a slot from that range, which is
    /// apart from `max_conns`. It runs inside a request, with the
    /// lifetime and the call bounds of [`PermitClass::Read`].
    Drill,
}

impl PermitClass {
    /// How long a permit of this class holds its slot after an acquire
    /// or a renewal.
    pub const fn permit_secs(self) -> u32 {
        match self {
            PermitClass::Background => PERMIT_SECS,
            PermitClass::Read | PermitClass::Drill => READ_PERMIT_SECS,
        }
    }

    /// The longest one `connect`, `post`, `stat` or `body` may take
    /// under a permit of this class.
    pub const fn call_secs(self) -> u32 {
        match self {
            PermitClass::Background => NNTP_CALL_SECS,
            PermitClass::Read | PermitClass::Drill => READ_CALL_SECS,
        }
    }

    /// The longest a renewal may take for the permit to be counted on
    /// afterwards. `None`: not bounded. A background permit outlasts
    /// one call by [`PERMIT_SECS`] - [`NNTP_CALL_SECS`], and that margin
    /// is what covers a slow renewal of a job.
    pub const fn renew_secs(self) -> Option<u32> {
        match self {
            PermitClass::Background => None,
            PermitClass::Read | PermitClass::Drill => Some(READ_RENEW_SECS),
        }
    }
}

/// Outcome of [`Catalog::record_verification`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyRecord {
    /// The row is on record as written, under the lease's claim.
    Stored,
    /// The lease holds, but a row of the same backbone and millisecond
    /// stays in its place (a failure, or a `body` pass where this is a
    /// `stat` pass): this result is not on record and may be listed as
    /// evidence of nothing.
    Kept,
    /// The lease no longer holds its row; nothing was written.
    Fenced,
}

impl VerifyRecord {
    /// Whether the lease held: [`Self::Stored`] or [`Self::Kept`].
    pub fn held(self) -> bool {
        self != VerifyRecord::Fenced
    }
}

/// Outcome of a guarded batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guard<T> {
    Applied(T),
    /// The guard failed; the batch wrote nothing.
    Lost,
}

/// Outcome of [`Catalog::put_grant_if_present`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantPut {
    /// The grant is stored (inserted, or replaced by an equal or wider one).
    Applied,
    /// Nothing was written: the key has `rw` on the bucket and `ro` was
    /// asked for.
    Narrowing,
    /// Nothing was written: the key or the bucket does not exist.
    Lost,
    /// Nothing was written: the bucket's `owner` is not the key's
    /// `principal`. A grant never crosses owners.
    CrossOwner,
}

/// Outcome of a publication batch. The batch takes the proof of the
/// generation's recovery record and turns it into an [`Unpublished`] only
/// when it wrote nothing, so only then can the record be discarded.
#[derive(Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Applied,
    /// The guard failed; the batch wrote nothing.
    Refused(Unpublished),
    /// CompleteMultipartUpload only. The batch failed with an unknown
    /// outcome and the upload was then moved to its next revision: the
    /// batch had not applied, and its guard can never pass again.
    Fenced(Unpublished),
    /// CompleteMultipartUpload only. Fenced as above; the publication
    /// failure was PostgreSQL overload and should be rendered as SlowDown.
    FencedOverloaded(Unpublished),
}

// Fenced methods return Ok(false) (or None) when the lease token no longer
// matches: the caller stops and acks.

/// The ids the catalogue holds on one key ([`Catalog::key_heads`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyHead {
    /// The id of the live generation.
    pub live: Option<GenerationId>,
    /// The floor of the key.
    pub floor: Option<GenerationId>,
    /// The floor stands for a generation record that may exist, was
    /// never published and is covered by no tombstone
    /// ([`Catalog::unpublished_floor`]).
    pub unpublished: bool,
}

/// What a DeleteObject reads of one key before it records its tombstone
/// ([`Catalog::delete_view`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeleteView {
    /// [`Catalog::bucket_versioning`] of the bucket.
    pub versioning: Option<VersioningStatus>,
    /// [`Catalog::restore_pending`].
    pub replaying: bool,
    /// The id of the live generation ([`Catalog::live_generation`]).
    pub live: Option<GenerationId>,
    /// [`Catalog::unpublished_floor`] of the key.
    pub unpublished_floor: Option<GenerationId>,
    /// [`Catalog::newest_id`] of the key.
    pub newest: Option<GenerationId>,
}

/// A key's owner and grants, as a reassignment checks them
/// ([`Catalog::access_key_owner`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOwnership {
    pub principal: String,
    /// `(bucket id, bucket name, bucket owner)` of every grant, in
    /// bucket id order.
    pub grants: Vec<(BucketId, String, String)>,
}

/// The catalogue rows that authorize one signed request
/// ([`Catalog::authority`]). No `Debug`: the key row holds a wrapped
/// secret.
#[derive(Default)]
pub struct Authority {
    pub key: Option<AccessKeyRow>,
    pub bucket: Option<Bucket>,
    pub perm: Option<Perm>,
}

/// The plaintext a read expects to serve, as far as its request line and
/// headers tell before the object is known ([`Catalog::read_lookup`]).
/// Only a guess: which extents come along with the lookup. The read is
/// planned against the generation afterwards, and extents that do not
/// cover what it serves are read again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadWindow {
    /// No extents (HEAD).
    Nothing,
    /// `[start, end)`, cut at the size of the object.
    Span { start: u64, end: u64 },
    /// The last `len` bytes.
    Tail { len: u64 },
}

/// What a GET or HEAD asks of the catalogue beside its authority.
#[derive(Clone, Copy, Debug)]
pub struct ReadQuery<'a> {
    /// The object key.
    pub key: &'a str,
    pub window: ReadWindow,
    /// The longest window that brings extents: a longer read is not
    /// served from this invocation.
    pub max_len: u64,
}

/// An extent of a read, with the hot-tier counts of
/// [`Catalog::extents_to_serve`] and its last read stamp.
#[derive(Clone, Debug)]
pub struct ReadExtent {
    pub row: ExtentRow,
    pub copies: Option<R2Copies>,
    pub last_read_at: Option<UnixMs>,
}

/// The live object of a read: its generation and the extents of the
/// window the query named. None for a key without a live object.
#[derive(Clone, Debug, Default)]
pub struct LiveRead {
    pub generation: Option<GenerationRow>,
    /// The generation was written while versioning was enabled.
    pub versioned: bool,
    /// The bucket's versioning status; `None` = never configured.
    pub status: Option<VersioningStatus>,
    pub extents: Vec<ReadExtent>,
}

/// [`Catalog::read_lookup`]. The live part is looked up only for an
/// active key with a grant on the bucket (`None` otherwise), and an error
/// reading it is kept apart: what is wrong with an object never changes
/// the answer to a request that is refused. No `Debug`: the key row
/// holds a wrapped secret.
#[derive(Default)]
pub struct ReadLookup {
    pub authority: Authority,
    pub live: Option<Result<LiveRead>>,
}

/// Plaintext `[start, end)` of `window` against an object of `size`
/// bytes; `None` when that is empty or longer than `max_len`.
pub fn read_window(window: ReadWindow, size: u64, max_len: u64) -> Option<(u64, u64)> {
    let (start, end) = match window {
        ReadWindow::Nothing => return None,
        ReadWindow::Span { start, end } => (start, end.min(size)),
        ReadWindow::Tail { len } => (size.saturating_sub(len), size),
    };
    (start < end && end - start <= max_len).then_some((start, end))
}

/// [`Catalog::read_lookup`] from the single reads, in turn: what every
/// catalogue must answer, however it reads it.
pub async fn read_lookup_by_parts<C: Catalog + ?Sized>(
    c: &C,
    akid: &str,
    bucket: &str,
    q: &ReadQuery<'_>,
) -> Result<ReadLookup> {
    let authority = c.authority(akid, bucket).await?;
    // An active key with a grant on a bucket of its own principal (the
    // isolation rule): nothing of another owner's object is read.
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

/// [`Catalog::pinned_read`] from the single reads, in turn.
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

/// The live part of [`Catalog::read_lookup`] from the single reads.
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
    // The extents are a guess at what the body needs: an error reading
    // them is met again by the plan, after the conditions and the range
    // were judged, never in their place.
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

/// The catalogue, implemented once: `sql::SqlCatalog<S: Sql>`.
pub trait Catalog {
    /// Allow the catalogue to reuse a connection for this sequence of reads.
    /// Keep blob I/O and response streaming outside the supplied future.
    async fn with_read_connection<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        work.await
    }

    /// Whether this catalogue can store part SHA-256 and completion checksums.
    fn multipart_sha256_enabled(&self) -> bool {
        false
    }

    /// Whether this catalogue serves S3 bucket versioning. Without it the
    /// versioning routes are `NotImplemented` and every write and read is
    /// the unversioned one.
    fn bucket_versioning_enabled(&self) -> bool {
        false
    }

    /// Whether PutBucketVersioning may create or change a configuration
    /// (`BUCKET_VERSIONING=on`). Off, it answers `NotImplemented` while
    /// every other versioning route and behaviour follows the stored
    /// configuration as [`Self::bucket_versioning_enabled`] says.
    fn bucket_versioning_puts(&self) -> bool {
        false
    }

    /// The bucket's versioning status; `None` = never configured.
    async fn bucket_versioning(&self, _bucket: &BucketId) -> Result<Option<VersioningStatus>> {
        Ok(None)
    }

    /// PutBucketVersioning. `Lost` = the bucket is gone or a replay is
    /// under way; nothing was written.
    async fn set_bucket_versioning(
        &self,
        _bucket: &Bucket,
        _status: VersioningStatus,
        _now: UnixMs,
    ) -> Result<Guard<()>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    /// The current version of the key with the bucket's versioning status
    /// and, without a current version, a delete marker on top: one read.
    async fn object_head(&self, bucket: &BucketId, key: &str) -> Result<ObjectHead> {
        Ok(ObjectHead {
            current: self.live_generation(bucket, key).await?,
            ..ObjectHead::default()
        })
    }

    /// The version `v` of the key if S3 still lists it: a live version or
    /// an active delete marker.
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

    /// The version a published generation is (a completion retry).
    async fn generation_stamp(
        &self,
        _bucket: &BucketId,
        _generation: &GenerationId,
    ) -> Result<VersionStamp> {
        Ok(VersionStamp::Unversioned)
    }

    /// DeleteObject without `versionId` in a bucket with versioning
    /// configured: the delete marker `marker` goes on top of the key.
    /// `Lost` = a replay is under way, versioning is not configured, or
    /// the key has an id at or above `marker` (take a newer one).
    async fn put_delete_marker(
        &self,
        _bucket: &BucketId,
        _key: &str,
        _marker: &GenerationId,
        _now: UnixMs,
    ) -> Result<Guard<VersionStamp>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    /// DeleteObject with `versionId`: that version is removed for good.
    /// `Lost` = a replay is under way.
    async fn delete_version(
        &self,
        _bucket: &BucketId,
        _key: &str,
        _v: &VersionRef,
        _now: UnixMs,
    ) -> Result<Guard<VersionDeleted>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    /// One read of a ListObjectVersions page.
    async fn list_versions(
        &self,
        _bucket: &BucketId,
        _q: &VersionQuery,
    ) -> Result<Vec<ListedVersion>> {
        Err(BridgeError::Invalid("bucket versioning is not supported"))
    }

    /// [`Self::commit_generation`], with the version it published.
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

    /// [`Self::commit_sliced`], with the version it published.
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

    /// [`Self::copy_generation`], with the version it published. With
    /// `source_version` the source is the generation `c.source` of
    /// `c.source_key` as long as it is live, current or not.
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

    /// [`Self::complete_upload`], with the version it published.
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

    /// [`Self::complete_upload_parts`], with the version it published.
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

    /// This catalogue is frozen. Check before starting operations whose
    /// side effects must not outlive a refused catalogue mutation.
    fn is_frozen(&self) -> bool {
        false
    }

    /// Inserts the tenant its stored record names
    /// ([`crate::tenancy::create_tenant`]), or nothing when a row of
    /// its id or of its reference exists. Answers the row of the
    /// reference afterwards, `Created` when this insert changed a row
    /// and `Existing` when a concurrent or earlier create left it, or
    /// `None` when another reference holds the id.
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_create(
        &self,
        recorded: &crate::tenancy::TenantRecorded,
    ) -> Result<Option<crate::types::TenantCreate>>;
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_get(&self, id: &str) -> Result<Option<crate::types::Tenant>>;
    /// Smoke rows are only visible to the authenticated management gate.
    #[cfg(feature = "tenancy-catalogue")]
    async fn smoke_tenant_get(&self, _id: &str) -> Result<Option<crate::types::Tenant>> {
        Ok(None)
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_by_external_ref(
        &self,
        external_ref: &str,
    ) -> Result<Option<crate::types::Tenant>>;
    /// An ordered page within one tenant, starting strictly after `after_name`.
    #[cfg(feature = "tenancy-catalogue")]
    async fn buckets_by_owner(
        &self,
        owner: &str,
        after_name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Bucket>>;
    /// Whether the catalogue holds the disable row of the digest (the
    /// lowercase hex SHA-256, never the token itself). Not the refusal
    /// check: a restored catalogue can lack the row of a disable that
    /// has a record. Refuse with [`crate::tenancy::management_token_disabled`].
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_row_exists(&self, sha256: &str) -> Result<bool>;
    /// Of `sha256s` (at most [`crate::tenancy::MAX_REPLAY_PAGE`]
    /// digests), those that have a disable row. One indexed lookup.
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_rows_present(&self, sha256s: &[String]) -> Result<Vec<String>>;
    /// Of `ids` (at most [`crate::tenancy::MAX_REPLAY_PAGE`] tenant
    /// ids), those that have a row, each with its external reference.
    /// One indexed lookup.
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenants_present(&self, ids: &[String]) -> Result<Vec<(String, String)>>;
    /// Idempotently disable the digest its stored record names
    /// ([`crate::tenancy::disable_management_token`]). A retry never
    /// changes the first row. No call removes one.
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_disable(&self, recorded: &crate::tenancy::DisableRecorded) -> Result<()>;
    /// The applied row of `scope`, unless it has expired by the database's
    /// clock. A point lookup on the primary key; it writes nothing.
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_find(&self, scope: &crate::idem::Scope) -> Result<Option<crate::idem::IdemRow>>;
    /// Applies `effect` under `once` in one batch, in this order: the
    /// replay refusal (a replay of the recovery records under way fails the
    /// batch on `tx_closed`, which is [`crate::idem::OnceOutcome::Closed`]),
    /// the idempotency row, the guard that the row is this attempt's, then
    /// the effect. See
    /// [`crate::idem`]. It returns at the commit and sweeps nothing: after
    /// answering, the caller runs [`Self::idem_sweep`] with
    /// [`crate::idem::SWEEP_LIMIT`] off the answer's path (in the Worker,
    /// in `waitUntil`).
    #[cfg(feature = "tenancy-catalogue")]
    async fn create_once(
        &self,
        once: &crate::idem::Once,
        effect: crate::idem::Effect,
    ) -> Result<crate::idem::OnceOutcome>;
    /// [`Self::create_once`] with the effect of [`Self::create_bucket`]:
    /// [`crate::idem::OnceOutcome::Applied`] only when this batch inserted
    /// the bucket row; [`crate::idem::OnceOutcome::Refused`] when the name
    /// has a bucket (any bucket, even one with this id); and
    /// [`crate::idem::OnceOutcome::Closed`] while a replay of the recovery
    /// records is under way.
    #[cfg(feature = "tenancy-catalogue")]
    async fn bucket_create_once(
        &self,
        once: &crate::idem::Once,
        bucket: &Bucket,
    ) -> Result<crate::idem::OnceOutcome>;
    /// Deletes at most `limit` (capped at [`crate::idem::MAX_SWEEP`])
    /// rows that have expired by the database's clock, oldest first, by
    /// the expiry index. Returns how many it deleted.
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_sweep(&self, limit: u32) -> Result<u64>;

    // admin + auth
    /// `Lost` = name taken.
    async fn create_bucket(&self, b: &Bucket) -> Result<Guard<()>>;
    async fn create_access_key(&self, k: &AccessKeyRow) -> Result<()>;
    async fn put_grant(&self, akid: &str, bucket: &BucketId, perm: Perm) -> Result<()>;
    /// Sets the key's permission on the bucket in one statement that
    /// writes only while both the key row and the bucket row exist and
    /// the bucket's `owner` is the key's `principal` (`CrossOwner`
    /// otherwise), and never narrows a grant: an `rw` grant is not
    /// replaced by `ro`.
    /// Revocation and bucket deletion each remove their row and its
    /// grants in one batch, so a grant stored through this is never left
    /// behind by either, whichever commits first.
    async fn put_grant_if_present(
        &self,
        akid: &str,
        bucket: &BucketId,
        perm: Perm,
    ) -> Result<GrantPut>;
    async fn bucket_by_name(&self, name: &str) -> Result<Option<Bucket>>;
    /// Bucket CORS is disabled unless the deployment opts in on a supported backend.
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
    /// Atomically replace or remove a validated document while the bucket exists.
    async fn set_bucket_cors(
        &self,
        _bucket: &Bucket,
        _doc_and_rules: Option<(&str, usize)>,
        _now: UnixMs,
    ) -> Result<Guard<()>> {
        Err(BridgeError::Sql("bucket CORS unavailable".into()))
    }
    /// `true` while anything of the bucket is on record: a generation
    /// (live or not; none is ever removed), a key floor, an upload in any
    /// state, an extent. Such a bucket is never deleted.
    async fn bucket_in_use(&self, bucket: &BucketId) -> Result<bool>;
    /// Removes the bucket row and its grants in one guarded batch.
    /// `Lost` = nothing was changed: the bucket is in use
    /// ([`Self::bucket_in_use`]), is not there under this id and name any
    /// more, or a replay of the recovery records is under way.
    ///
    /// Only a bucket without history goes. A recovery record is never
    /// removed, and a replay re-creates the bucket of every record it
    /// reads, under the name the record carries: the records of a deleted
    /// bucket would bring it back and, once the name is in use again,
    /// stand against the records of the bucket that now holds it. A
    /// bucket that never had a record has none to leave behind: the floor
    /// of a key is raised before a record is stored
    /// ([`Self::raise_floor`]), it fails once the bucket is gone, and a
    /// floor is only taken away by the publication that leaves a
    /// generation row.
    async fn delete_bucket(&self, bucket: &Bucket) -> Result<Guard<()>>;
    /// The buckets an active key holds a grant on whose `owner` is the
    /// key's `principal` (ListBuckets). A grant across owners is not
    /// listed: it gives no access.
    async fn buckets_for(&self, akid: &str) -> Result<Vec<Bucket>>;
    async fn access_key(&self, akid: &str) -> Result<Option<AccessKeyRow>>;
    async fn grant(&self, akid: &str, bucket: &BucketId) -> Result<Option<Perm>>;
    /// What [`Self::access_key`], [`Self::bucket_by_name`] and
    /// [`Self::grant`] answer for one request: the active key; only with
    /// it, the bucket named `bucket` (none for an empty name); only with
    /// both, the key's permission on it.
    ///
    /// By default these are read in turn. A catalogue may read them with
    /// one statement.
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
    /// [`Self::authority`] for a request that writes, with
    /// [`Self::restore_pending`]. The flag is read whatever the authority
    /// says; the caller uses it only once the request is judged.
    ///
    /// By default these are read in turn. A catalogue may read them with
    /// one statement.
    async fn write_authority(&self, akid: &str, bucket: &str) -> Result<(Authority, bool)> {
        let authority = self.authority(akid, bucket).await?;
        Ok((authority, self.restore_pending().await?))
    }
    /// [`Self::authority`] for a GET or HEAD of `q.key` in the bucket
    /// named `bucket`, with the key's live generation and the extents
    /// ([`Self::extents_to_serve`]) of `q.window`, cut at the size of
    /// that generation. The live part is read only for an active key with
    /// a grant on the bucket.
    ///
    /// By default these are read in turn. A catalogue may read them with
    /// one statement.
    async fn read_lookup(&self, akid: &str, bucket: &str, q: &ReadQuery<'_>) -> Result<ReadLookup> {
        read_lookup_by_parts(self, akid, bucket, q).await
    }
    /// [`Self::generation_by_id`] with the extents of plaintext
    /// `[start, end)` ([`Self::extents_to_serve`]). By default read in
    /// turn; a catalogue may read them with one statement.
    async fn pinned_read(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Option<(Bucket, GenerationRow, Vec<ReadExtent>)>> {
        pinned_read_by_parts(self, bucket, generation, start, end).await
    }
    /// `true` while the key has a row, whatever its status.
    async fn access_key_exists(&self, akid: &str) -> Result<bool>;
    /// Up to `limit` keys whose id sorts after `after`, in id order, each
    /// with its grants. Never the wrapped secret.
    async fn list_access_keys(&self, after: &str, limit: u32) -> Result<Vec<AccessKeySummary>>;
    /// Deletes the rows of these keys and their grants in one batch, so a
    /// lookup finds either the key with all its grants or nothing. In the
    /// same batch, every key of a tenant is marked revoked at `now` in
    /// `mgmt_keys` (its row, or a new one), under the tenant that owned it,
    /// so the management plane answers it as revoked whichever path
    /// deleted it.
    /// Returns how many key rows went; unknown ids are no error.
    async fn delete_access_keys(&self, akids: &[String], now: crate::types::UnixMs) -> Result<u64>;

    // reassignment (`crate::reassign`)
    /// The key's principal and its grants, each with the bucket's id,
    /// name and owner, whatever the key's status. `None`: no such key.
    async fn access_key_owner(&self, akid: &str) -> Result<Option<KeyOwnership>>;
    /// The catalogue's owner change sequence number (0 before the
    /// first): a fence, not a commit marker. A commit sets it to its
    /// record's; a withdrawal or the drop of an old mark raises it to
    /// theirs without any commit. Whether one record committed is
    /// [`Self::owner_change_logged`].
    async fn owner_change_seq(&self) -> Result<i64>;
    /// Applies a stored owner change in one guarded batch: every bucket
    /// and key it names gets its owner as `owner` and `principal`, the
    /// grants that would cross owners go, and its sequence number
    /// becomes the catalogue's. `Lost` = nothing was written: a replay
    /// is under way, a newer owner change was committed, a bucket or key
    /// is gone, (without `drop_other_grants`) a key it names holds a
    /// grant on a bucket of another owner, or the catalogue is below the
    /// rollback stamp counter `stamp` the caller checked.
    async fn assign_owner(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        stamp: Option<u64>,
    ) -> Result<Guard<()>>;
    /// Before a record is stored: marks it in the catalogue, at `now`,
    /// so that the next call finds it whatever comes of this one. The
    /// batch that commits it removes the mark.
    async fn owner_change_register(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        now: UnixMs,
    ) -> Result<()>;
    /// Before a withdrawal, in one batch held to the rollback stamp
    /// counter `stamp`: raises the catalogue's sequence number to the
    /// change's, so that neither a transaction nor a replay can commit it
    /// afterwards, and, unless its commit is logged, keeps (or makes)
    /// its mark. Answers whether its commit is logged (it committed, and
    /// is not withdrawn); `None` = refused, nothing written: a replay is
    /// under way, or the catalogue is below `stamp`.
    async fn owner_change_settle(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        now: UnixMs,
        stamp: Option<u64>,
    ) -> Result<Option<bool>>;
    /// Whether the commit of this owner change is logged.
    async fn owner_change_logged(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
    ) -> Result<bool>;
    /// Record names with a mark, after `after`, at most `limit`, in name
    /// order, each with the time of its mark.
    async fn owner_change_voids(&self, after: &str, limit: u32) -> Result<Vec<(String, UnixMs)>>;
    /// The record `name` is stored withdrawn: its mark goes.
    async fn owner_change_void_done(&self, name: &str) -> Result<()>;
    /// The mark of a record that was never stored: the sequence number
    /// is raised to the one in its name, so no record of that name can
    /// commit, and the mark goes, in one batch held to `stamp`; nothing
    /// while a replay is under way.
    async fn owner_change_forget(&self, name: &str, stamp: Option<u64>) -> Result<()>;
    /// The replay of an owner change record, in one guarded batch: the
    /// writes of [`Self::assign_owner`] (every crossing grant of the keys
    /// it names removed), the sequence number, the commit log and the
    /// removal of its mark, only while the catalogue's sequence number
    /// is below the change's. `false` = nothing was written: the
    /// catalogue holds it already, or it was withdrawn.
    async fn replay_owner_change(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
    ) -> Result<bool>;

    // objects
    async fn live_object(
        &self,
        bucket: &BucketId,
        key: &str,
    ) -> Result<Option<(GenerationRow, Vec<ExtentRow>)>>;
    /// The live generation of the key without its extents: all a HEAD
    /// needs, and what a GET plans from before it reads
    /// [`Self::extents_in`] for the bytes it serves.
    async fn live_generation(&self, bucket: &BucketId, key: &str) -> Result<Option<GenerationRow>>;
    /// The generation with this id in this bucket, whatever its state,
    /// with the bucket row. A read that was planned against a generation
    /// is finished against the same one.
    async fn generation_by_id(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
    ) -> Result<Option<(Bucket, GenerationRow)>>;
    /// The extents of the generation that hold plaintext
    /// `[start, end)`, in order and placed as the generation has them:
    /// from the one that contains `start` to the last that begins before
    /// `end`. The caller checks that they tile the range.
    async fn extents_in(
        &self,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Vec<ExtentRow>>;
    /// [`Catalog::extents_in`] for a GET, with the R2 copies the
    /// catalogue counts of each extent so that the read goes to the
    /// store that has it instead of probing both. `None`: not known,
    /// look in both.
    async fn extents_to_serve(
        &self,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Vec<(ExtentRow, Option<R2Copies>)>> {
        let placed = self.extents_in(generation, start, end).await?;
        Ok(placed.into_iter().map(|extent| (extent, None)).collect())
    }
    /// Single PUT; one batch (DESIGN §A.3 step 6). `Lost` = the key's
    /// live generation carries a newer id or its floor a higher one; nothing
    /// was written. The caller takes a newer id and tries again.
    ///
    /// `condition`, here and on the other publications: the batch also
    /// publishes only while the live object of the key meets it. It is a
    /// guard statement of the batch, judged against the very object the
    /// batch retires. A batch refused for it wrote nothing and is
    /// `Refused` like one refused for its id; the caller tells the two
    /// apart by looking at the key again.
    ///
    /// The posting obligations (outbox rows) of every publication, this
    /// one, [`Self::commit_sliced`] and [`Self::complete_upload`], are
    /// inserted marked as sent at the commit's `now`: the caller sends
    /// the post job of each extent right after an `Applied`, and takes
    /// the mark back with [`Self::unmark_sent`] where that send failed.
    async fn commit_generation(
        &self,
        c: &CommitGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    /// [`Self::commit_generation`] for a body stored as the slices of
    /// `write`. The batch also commits only while every intent of the
    /// write is `open` under this generation id, and deletes them. So a
    /// write the sweep has taken is refused like one with an older id.
    async fn commit_sliced(
        &self,
        c: &CommitGeneration,
        write: &WriteId,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;

    // write intents (the slices of a multi-extent write)
    /// Records the slices of `write` before the first of them is
    /// stored: one `open` row per extent id, in one batch. `Lost` = a
    /// replay is under way; nothing was written.
    async fn open_intents(
        &self,
        write: &WriteId,
        extents: &[ExtentId],
        now: UnixMs,
    ) -> Result<Guard<()>>;
    /// Stores the id of the recovery record that is written next. A
    /// record of the write is then always found from its rows. `Lost` =
    /// the write no longer has `slices` open rows (the sweep took it, or
    /// a replay emptied the table) or a replay is under way: the request
    /// must stop before it writes a record.
    async fn intents_generation(
        &self,
        write: &WriteId,
        generation: &GenerationId,
        slices: usize,
    ) -> Result<Guard<()>>;
    /// The request gave up and no recovery record of the write exists:
    /// its `open` rows become `abandoned`, and the sweep takes them
    /// without waiting for the grace period.
    async fn abandon_intents(&self, write: &WriteId) -> Result<()>;
    /// Writes the sweep has to look at, oldest first: `abandoned`, left
    /// `sweeping` by a job that died, or `open` and created before
    /// `open_before`.
    async fn due_intents(&self, open_before: UnixMs, limit: u32) -> Result<Vec<WriteId>>;
    /// Takes `write` for the sweep in one batch that fails while a
    /// replay is under way, the write has a generation or extent row,
    /// or the stamp counter is below `stamp`: the counter the caller's
    /// rollback check found level with the stamp objects (`None` = it
    /// found no stamp object).
    async fn fence_intents(
        &self,
        write: &WriteId,
        open_before: UnixMs,
        stamp: Option<u64>,
    ) -> Result<IntentFence>;
    /// The checks of the fence once more, just before blobs are
    /// deleted. `true` = all `slices` rows are still `sweeping`, no
    /// replay runs, the write has no catalogue row, and the stamp
    /// counter is not below `stamp` (as for the fence).
    async fn hold_intent_fence(
        &self,
        write: &WriteId,
        slices: usize,
        stamp: Option<u64>,
    ) -> Result<bool>;
    /// A recovery record of the fenced write exists: its rows become
    /// `kept` and one anomaly is counted. Nothing is deleted.
    async fn keep_intents(&self, write: &WriteId) -> Result<()>;
    /// The blobs of the fenced write are gone: its rows go.
    async fn drop_intents(&self, write: &WriteId) -> Result<()>;
    /// Counts for `GET /_admin/status`.
    async fn intent_stats(&self, open_before: UnixMs) -> Result<IntentStats>;
    /// The newest id on `(bucket, key)`: its live generation or its
    /// floor. A publication or a tombstone must sort after it.
    async fn newest_id(&self, bucket: &BucketId, key: &str) -> Result<Option<GenerationId>>;
    /// The bucket's versioning status, the replay flag and the ids of
    /// `key` that a DeleteObject decides on. By default these are read
    /// in turn; a catalogue may read them with one statement.
    async fn delete_view(&self, bucket: &BucketId, key: &str) -> Result<DeleteView> {
        let mut view = DeleteView {
            versioning: if self.bucket_versioning_enabled() {
                self.bucket_versioning(bucket).await?
            } else {
                None
            },
            replaying: self.restore_pending().await?,
            ..DeleteView::default()
        };
        // In the order a delete decides: nothing more under a replay, and
        // no newest id for a key with nothing live and nothing on record.
        if view.replaying {
            return Ok(view);
        }
        view.live = self.live_generation(bucket, key).await?.map(|g| g.id);
        if view.live.is_none() {
            view.unpublished_floor = self.unpublished_floor(bucket, key).await?;
            if view.unpublished_floor.is_none() {
                return Ok(view);
            }
        }
        view.newest = self.newest_id(bucket, key).await?;
        Ok(view)
    }
    /// Raises the floor of `(bucket, key)` to `id`, if it is lower: the
    /// highest id a recovery record of the key may be stored under. The
    /// record writers call it before they store anything
    /// ([`crate::recovery::write_generation`],
    /// [`crate::recovery::write_tombstone`]), and it stands whatever
    /// becomes of the write: every later id on the key sorts after `id`.
    /// `generation` = the record is a generation manifest, which a
    /// replay publishes if nothing on record sorts after it.
    /// An error when the catalogue has no such bucket (it was deleted):
    /// no record is then stored for it.
    async fn raise_floor(
        &self,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
        generation: bool,
    ) -> Result<()>;
    /// The tombstone `id` of the key is stored. It covers the generation
    /// records the floor was raised for, unless the floor is above it.
    async fn settle_floor(&self, bucket: &BucketId, key: &str, id: &GenerationId) -> Result<()>;
    /// The floor of the key, if a generation record may exist under it
    /// that was never published and that no tombstone covers.
    async fn unpublished_floor(&self, bucket: &BucketId, key: &str)
        -> Result<Option<GenerationId>>;
    /// Publishes a generation that references the extents of the source
    /// generation; no extent is written. `Refused` = the source is no
    /// longer the live object of its key, or the destination key's live
    /// generation carries a newer id or its floor a higher one; nothing was
    /// published.
    async fn copy_generation(
        &self,
        c: &CopyGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    /// DeleteObject as the service runs it: retires the live generation
    /// of the key only if its id sorts before `before`, the id of the
    /// tombstone written for this delete. `false` = nothing was changed:
    /// nothing was live, the live generation is newer than the
    /// tombstone, the floor of the key is above the tombstone (a write
    /// began after the tombstone was chosen: the caller starts again
    /// above it), or a replay of the recovery records is under way. A
    /// replay applies the tombstone with [`Self::replay_tombstone`].
    async fn delete_object_before(
        &self,
        bucket: &BucketId,
        key: &str,
        before: &GenerationId,
        now: UnixMs,
    ) -> Result<bool>;
    /// [`Self::delete_object_before`] for a conditional DeleteObject:
    /// the batch also retires the live generation only while it meets
    /// `condition`.
    async fn delete_object_if(
        &self,
        bucket: &BucketId,
        key: &str,
        before: &GenerationId,
        condition: &Precondition,
        now: UnixMs,
    ) -> Result<bool>;
    /// What [`Self::live_object`] and the floor of each key say, for
    /// every key of `keys` in its order, read in one statement: all keys
    /// as of one moment.
    async fn key_heads(&self, bucket: &BucketId, keys: &[&str]) -> Result<Vec<KeyHead>>;
    /// [`Self::raise_floor`] for the tombstone of every `(key, id)`, in
    /// one batch: all floors are raised or, on an error, none.
    async fn raise_floors(&self, bucket: &BucketId, ids: &[(&str, &GenerationId)]) -> Result<()>;
    /// [`Self::settle_floor`] for every `(key, id)`, in one batch.
    async fn settle_floors(&self, bucket: &BucketId, ids: &[(&str, &GenerationId)]) -> Result<()>;
    /// [`Self::delete_object_before`] for every `(key, id, now)` (each
    /// key once), in one batch: every key is deleted as that call
    /// deletes it, in the order given, or nothing is changed. `false` =
    /// nothing was changed, because for at least one key that call would
    /// have answered `false`; the caller then asks key by key.
    async fn delete_objects_before(
        &self,
        bucket: &BucketId,
        deletes: &[(&str, &GenerationId, UnixMs)],
    ) -> Result<bool>;
    async fn list(&self, bucket: &BucketId, q: &ListQuery) -> Result<ListPage>;
    /// The rows a listing page has to see, in key order, at most
    /// `q.max_keys` of them: the keys of the range `q` describes (as
    /// [`Self::list`] reads `prefix`, `after` and `skip_prefix`), except
    /// that after a key that holds `q.delimiter` past the prefix, the
    /// other keys of its group (those that start with that key up to and
    /// including the delimiter) may be left out. The caller folds: it
    /// gets the first key of every group and never needs the rest. Fewer
    /// than `q.max_keys` rows means the range is exhausted.
    ///
    /// One call reads one batch: `q.max_keys` above 1,001 (a full S3
    /// page of 1,000 plus the one row that shows whether it is
    /// truncated) is refused with `Invalid`. A caller that wants more
    /// rows pages, as both listing versions do.
    async fn list_heads(&self, bucket: &BucketId, q: &ListQuery) -> Result<Vec<ListEntry>>;
    /// Admin view.
    async fn object_status(&self, bucket: &BucketId, key: &str) -> Result<Option<ObjectStatus>>;
    /// Compare-and-set; admin evict.
    async fn set_safety_state(
        &self,
        extent: &ExtentId,
        from: SafetyState,
        to: SafetyState,
    ) -> Result<bool>;

    // uploads: every call is bound to the authorized target
    async fn create_upload(&self, u: &UploadRow) -> Result<()>;
    /// The row carries state, revision and the completion receipt.
    async fn upload(&self, t: &UploadTarget<'_>)
        -> Result<Option<(UploadRow, Vec<UploadPartRow>)>>;
    /// State and SHA-256 negotiation, without reading any parts.
    async fn upload_status(&self, t: &UploadTarget<'_>) -> Result<Option<(UploadState, bool)>>;
    async fn upload_state(&self, t: &UploadTarget<'_>) -> Result<Option<UploadState>> {
        Ok(self.upload_status(t).await?.map(|(state, _)| state))
    }
    /// The open uploads of the bucket in `(key, upload id)` order, at
    /// most `q.limit`.
    async fn list_uploads(&self, bucket: &BucketId, q: &UploadListQuery)
        -> Result<Vec<OpenUpload>>;
    async fn put_upload_part(
        &self,
        t: &UploadTarget<'_>,
        part: &UploadPartRow,
        extent: &ExtentRow,
        now: UnixMs,
    ) -> Result<Guard<()>>;
    /// Stores a part whose body was stored as the slices of `write`:
    /// `extents` in body order, the first of them `part.extent_id`. The
    /// intents of the write go in the same batch. `Lost` when the upload
    /// is not open, or the intents are no longer this write's (the sweep
    /// took them, or a replay began).
    async fn put_upload_part_sliced(
        &self,
        t: &UploadTarget<'_>,
        part: &UploadPartRow,
        extents: &[ExtentRow],
        write: &WriteId,
        now: UnixMs,
    ) -> Result<Guard<()>>;
    /// Publishes the staged part extents in place (see [`CompleteUpload`]).
    async fn complete_upload(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    /// Publishes a segmented upload from its validated part starts.
    async fn complete_upload_parts(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUploadParts,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome>;
    /// The extent rows of the upload's current parts, ordered by part
    /// number and, within a part, in body order; at most `limit` of them.
    async fn upload_extents(&self, t: &UploadTarget<'_>, limit: u32) -> Result<Vec<PartExtent>>;
    /// The same rows limited to the inclusive interval of part numbers.
    async fn upload_extents_between(
        &self,
        t: &UploadTarget<'_>,
        first: u16,
        last: u16,
        limit: u32,
    ) -> Result<Vec<PartExtent>>;
    /// How many extents the upload holds under part numbers other than
    /// `except`. A count without a guard: Complete decides for real.
    async fn upload_extents_held(&self, upload: &UploadId, except: u16) -> Result<u64>;
    async fn abort_upload(&self, t: &UploadTarget<'_>, now: UnixMs) -> Result<Guard<()>>;

    // outbox: claim returns the fencing token; everything after takes the Lease
    async fn claim(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
        stage: OutboxStage,
        owner: &str,
        now: UnixMs,
    ) -> Result<Option<Lease>>;
    async fn renew(&self, l: &Lease, now: UnixMs) -> Result<bool>;
    /// Moves the row to stage `to`, due at `next_at`, and frees the
    /// lease. The new stage starts at its first step: attempts and
    /// cursor are 0 again.
    ///
    /// The caller sends the job of a stage that has work (`post`,
    /// `verify`, `release`) itself, right after this call: the same
    /// write marks the row as sent for `next_at`, so the dispatcher does
    /// not send a second job while that one is on its way
    /// ([`Self::due`]). If the send fails, the caller takes the mark
    /// back with [`Self::unmark_sent`] and `next_at`. A job that never
    /// arrives although its send was answered is sent again by the
    /// dispatcher once the mark has aged (`Resend`), counted from
    /// `next_at`. A row moved to an end stage keeps no mark.
    async fn advance(
        &self,
        l: &Lease,
        to: OutboxStage,
        next_at: UnixMs,
        now: UnixMs,
    ) -> Result<bool>;
    /// Releases the lease with `next_at`; stores `class` only.
    async fn fail(&self, l: &Lease, class: FailClass, next_at: UnixMs, now: UnixMs)
        -> Result<bool>;
    /// Fenced resume point (verify/release: next backbone index).
    async fn set_cursor(&self, l: &Lease, cursor: u32, now: UnixMs) -> Result<bool>;
    /// No permit: frees the lease without consuming an attempt.
    async fn defer(&self, l: &Lease, next_at: UnixMs, now: UnixMs) -> Result<bool>;
    /// [`Self::set_cursor`] and [`Self::defer`] as one fenced write: the
    /// row is not written twice for one step of progress.
    async fn defer_at(&self, l: &Lease, cursor: u32, next_at: UnixMs, now: UnixMs) -> Result<bool> {
        Ok(self.set_cursor(l, cursor, now).await? && self.defer(l, next_at, now).await?)
    }
    /// Extent + bucket + generation state: `live` while any live
    /// generation references the extent, else the state of the generation
    /// it was written for.
    async fn job_extent(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
    ) -> Result<Option<JobExtent>>;
    /// Insert-if-absent; returns the STORED plan (`None` = fenced).
    async fn plan_articles(
        &self,
        l: &Lease,
        rows: &[ArticleRow],
    ) -> Result<Option<Vec<ArticleRow>>>;
    /// [`Catalog::plan_articles`] for a packed plan ([`crate::plan`]):
    /// stored as one value on the extent's row unless the extent already
    /// has a plan. `cipher_size` is the extent's. Returns the STORED plan
    /// (`None` = fenced).
    ///
    /// `parity` is the parity addendum of the plan ([`crate::parity`]),
    /// stored in the same write as the plan or not at all: the plan that
    /// was stored first keeps the addendum it was stored with, or none.
    async fn plan_packed(
        &self,
        l: &Lease,
        cipher_size: u64,
        plan: &[u8],
        parity: Option<&[u8]>,
    ) -> Result<Option<StoredPlan>>;
    /// The plan of the extent, in `idx` order: its packed plan when it
    /// has one, else its rows. A packed plan is posted as a whole, so
    /// its articles all have the state and the stamps of their extent.
    /// The data articles only: the parity articles of a plan are in its
    /// addendum ([`StoredPlan::parity_plan`]).
    async fn articles(&self, extent: &ExtentId) -> Result<Vec<ArticleRow>>;
    /// [`Catalog::articles`], with the packed form when the plan is
    /// stored packed, and the parity addendum beside it as it is stored.
    async fn stored_plan(&self, extent: &ExtentId) -> Result<StoredPlan> {
        Ok(StoredPlan {
            rows: self.articles(extent).await?,
            packed: None,
            parity: None,
        })
    }
    /// Marks one article row posted. A packed plan has no row to mark
    /// and is posted only as a whole ([`Catalog::mark_posted_many`]):
    /// on one, nothing is written and the answer is `false`.
    async fn mark_posted(&self, l: &Lease, idx: u32, provider: &str, now: UnixMs) -> Result<bool>;
    /// Marks several articles posted in one atomic write; each entry is
    /// `(idx, provider)`. `false` = fenced, and then nothing was written.
    /// A packed plan is marked only as a whole: by a call that lists
    /// every one of its articles, the parity articles of its addendum
    /// (`idx` from the number of data articles on) included. A call
    /// that lists fewer writes
    /// nothing and is an error: `false` is a lost lease and nothing
    /// else.
    async fn mark_posted_many(
        &self,
        l: &Lease,
        posted: &[(u32, &str)],
        now: UnixMs,
    ) -> Result<bool>;
    /// Stamps the articles `idxs` as posted again at `now`
    /// (`ArticleRow::reposted_at`), in one atomic write. A stamp never
    /// moves back. `false` = fenced, and then nothing was written.
    async fn mark_reposted_many(&self, l: &Lease, idxs: &[u32], now: UnixMs) -> Result<bool>;
    /// Renews the lease and every permit in one round trip. `.0` = the
    /// lease still holds; `.1[i]` = `permits[i]` is still held. Each
    /// renewal stands on its own: a lost lease does not undo the permits.
    /// The permits are those of a lease's job: none of
    /// [`PermitClass::Drill`], which no lease holds and which is renewed
    /// by [`Self::renew_permit`] alone.
    async fn renew_all(
        &self,
        l: &Lease,
        permits: &[Permit],
        now: UnixMs,
    ) -> Result<(bool, Vec<bool>)>;
    /// Appends a verification result under the claim of `l`
    /// (`verifications.lease_token`): only the claim that recorded a
    /// pass can count it as presence for a release.
    async fn record_verification(&self, l: &Lease, v: &VerificationRow) -> Result<VerifyRecord>;
    /// Latest row per backbone for the current `plan_rev`, with `counts`.
    async fn backbone_status(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>>;
    /// The last full read per backbone: its latest `body` row for the
    /// current `plan_rev`, pass or failure. `counts` is true where it is
    /// the full check on record: a complete pass that no later check of
    /// that backbone has cancelled (a later `stat` pass does not hide
    /// it). A row that is not a complete pass means the backbone holds
    /// no copy until it is read in full again. A plan that changed (a
    /// new `plan_rev`) has no rows until it is read again.
    async fn body_checks(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>>;
    /// `counting` = the labels of the backbones that count toward a
    /// release. The guard is the release rule: `required` of those
    /// backbones with a complete pass recorded under this claim (a
    /// `stat` pass is enough, but none counts on a backbone whose last
    /// full read failed), and at least one of these also has the full
    /// check on record ([`Catalog::body_checks`]).
    async fn begin_release(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
    ) -> Result<Guard<()>>;
    /// [`Catalog::begin_release`] under the light check
    /// (`VERIFY_MODE=light`). `required` backbones with a complete pass
    /// under this claim are needed, and none counts on a backbone whose
    /// last check of the bytes failed. With `need_full` false (an extent
    /// outside the sample) the full check on record is not asked for.
    ///
    /// The guard reads the escalations itself
    /// ([`Catalog::verify_escalations`] at the time the extent was
    /// stored), so one raised while the job asked the providers holds:
    /// a backbone under full reads counts only with its own full check
    /// on record, and with any counting backbone under full reads the
    /// full check is asked for whatever `need_full` says.
    async fn begin_release_light(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        need_full: bool,
    ) -> Result<Guard<()>>;
    /// The whole release in one step, for the verify job that releases
    /// what it has just checked (`RELEASE_AT_VERIFY`). `l` is the lease
    /// of that verify job. The guard is that of
    /// [`Catalog::begin_release`] (`light` = `None`) or of
    /// [`Catalog::begin_release_light`] (`light` = `Some(need_full)`),
    /// word for word: "under this claim" is the claim `l` is of, so a
    /// pass from an earlier job counts for nothing. Where it holds, the
    /// copy goes from `held` to `released` and the row from `verify` to
    /// `done` in the same batch, as [`Catalog::finish_release`] leaves
    /// them. Nothing is left `releasing` in between: a job that dies
    /// has released or has not. Only a copy that is `held` is taken: one
    /// found `releasing` is refused, and is for a release job to finish.
    async fn release_at_verify(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        light: Option<bool>,
    ) -> Result<Guard<()>>;
    /// Notes that a full read of a sampled extent failed on `backbone`:
    /// until `until` every extent is read in full there. An earlier end
    /// never replaces a later one. An extent raises a backbone once for
    /// a plan (`plan_rev`): that it did is stored with the escalation,
    /// both or neither, and a second call for the same three changes
    /// nothing.
    async fn escalate_verify(&self, e: &VerifyEscalation, plan_rev: u32) -> Result<()>;
    /// Whether `extent` has raised `backbone` for `plan_rev`
    /// ([`Catalog::escalate_verify`]).
    async fn verify_raised(&self, extent: &ExtentId, backbone: &str, plan_rev: u32)
        -> Result<bool>;
    /// The escalations that have not ended at `at`
    /// ([`Catalog::escalate_verify`]). An extent is read in full on the
    /// backbones of those that had not ended when it was stored (`at` =
    /// its `created_at`), whenever its job runs.
    async fn verify_escalations(&self, at: UnixMs) -> Result<Vec<VerifyEscalation>>;
    /// The last step of a release, by the job whose
    /// [`Catalog::begin_release`] was applied, under the same lease:
    /// `releasing` becomes `released` and the row is done.
    async fn finish_release(&self, l: &Lease, now: UnixMs) -> Result<bool>;
    /// Withdraws a release decision that was not finished: a
    /// `releasing` extent is `held` again and its evidence is dropped.
    /// The lease is kept. `false`: the lease no longer holds the row,
    /// or has run out.
    ///
    /// A job that finds an extent `releasing` did not take that
    /// decision and cannot tell what it was taken on (a version from
    /// before parity decides on the data articles alone). It withdraws
    /// it and decides again: `releasing` on a row is never a reason to
    /// release.
    async fn reopen_release(&self, l: &Lease, now: UnixMs) -> Result<bool>;
    /// Up to `limit` rows in `post`, `verify` or `release` that are due
    /// and held by no job, oldest due time first. Each stage has a third
    /// of `limit` to itself, so these are not always the oldest `limit`
    /// rows of all stages: a stage with fewer due rows than its share
    /// gets all of them listed. A row marked by
    /// [`Self::mark_sent`] is left out until the seconds `resend` has
    /// for its stage after the mark, unless a job claimed it since (a
    /// claim clears the mark) or it was given a due time later than the
    /// mark.
    async fn due(&self, now: UnixMs, resend: Resend, limit: u32) -> Result<Vec<DueRow>>;
    /// The dispatcher has sent a job for each of `extents`: marks the
    /// ones that are still due and held by no job, and returns how many.
    /// The mark is a hint for [`Self::due`] alone; it gates no claim.
    async fn mark_sent(&self, extents: &[ExtentId], now: UnixMs) -> Result<u64>;
    /// `jobs`, each for an outbox row, were not sent: takes
    /// back the mark `mark` their rows were given by
    /// [`Self::advance`] (its `next_at`) or by the publication that
    /// inserted them (its `now`), and returns how many rows had it. A
    /// row that a job claimed since, or that was marked again, is left
    /// as it is. The next dispatcher run sends a row without a mark.
    async fn unmark_sent(&self, jobs: &[Job], mark: UnixMs) -> Result<u64>;
    async fn bury_exhausted(&self, max_attempts: u32, now: UnixMs) -> Result<u64>;
    /// Stamps `meta.last_dispatch_at` (the dispatcher, once per run).
    async fn record_dispatch(&self, now: UnixMs) -> Result<()>;
    /// Counts per stage, dead count, last dispatch time.
    async fn outbox_stats(&self) -> Result<OutboxStats>;
    /// Dev self-test: a batch of `[marker write, failing tx_guard]`.
    /// `true` = the batch failed with `GuardFailed` and the marker is absent.
    async fn guard_selftest(&self) -> Result<bool>;

    // gc
    /// After scrub writes a safety copy but cannot re-pin it, queues a new
    /// delete only for a published extent in a disposable bucket with no
    /// live generation or open upload referencing it.
    async fn gc_enqueue_scrub_safety(&self, extent: &ExtentId, now: UnixMs) -> Result<()>;
    async fn gc_due(&self, now: UnixMs, limit: u32, disposable_only: bool) -> Result<Vec<GcRow>>;
    /// Re-checks that no live generation and no open upload references
    /// the extent; applies catalogue-only actions.
    async fn gc_begin(&self, row: &GcRow, now: UnixMs) -> Result<GcStep>;
    /// After the blob delete that `GcStep::DeleteBlob` asked for.
    async fn gc_done(&self, id: i64, now: UnixMs) -> Result<()>;

    // Full GC. The report calls only the reads here.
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

    // orphaned upload parts (`GC_ORPHANS`)
    /// False while the scan for orphaned parts rests after a full pass:
    /// the dispatcher sends no job for it.
    async fn gc_orphans_due(&self, now: UnixMs) -> Result<bool>;
    /// Of `ids`, the extents that are parts which left their upload and
    /// that nothing can need again: an open `delete_safety` row names
    /// each, it was never adopted by an object or a copy, no open upload
    /// lists it, and no write whose outcome is not known can name it (the
    /// key of its upload, or every upload key of its bucket when its
    /// upload is no longer known, carries no mark). Their pinned copies
    /// are the ones `GC_ORPHANS` takes.
    async fn dropped_parts(&self, ids: &[ExtentId]) -> Result<Vec<ExtentId>>;
    /// Reads the next `scan` open `gc` rows due at or before `cutoff`
    /// and moves the scan past them. Returns the `delete_safety` rows
    /// among them whose extent is an orphaned upload part, at most
    /// `limit` (the scan then stops at the last one returned).
    async fn gc_orphans(
        &self,
        now: UnixMs,
        cutoff: UnixMs,
        scan: u32,
        limit: u32,
    ) -> Result<Vec<GcRow>>;
    /// Records that the safety copies of the rows' extents are gone,
    /// each in one batch with the proof that it may go: the row is open
    /// and was due at or before `cutoff`, the extent is still an
    /// orphaned upload part, no replay or rollback is being handled,
    /// and none ended after `cutoff`. One answer per row, in order;
    /// `false`: nothing was written for it and its blob must stay.
    /// The second value is the first error that left rows undecided
    /// (answered `false`): every answer stands all the same, and the
    /// blobs they grant must go.
    async fn gc_orphan_claim(
        &self,
        rows: &[GcRow],
        now: UnixMs,
        cutoff: UnixMs,
    ) -> (Vec<bool>, Result<()>);
    /// Closes the row after the blob delete that a claim allowed. A row
    /// whose extent the catalogue does not say is deleted stays open.
    async fn gc_orphan_done(&self, id: i64, now: UnixMs) -> Result<()>;

    // recovery replay (DESIGN §A.8); every call is idempotent
    /// Where a manifest's generation stands in this catalogue.
    async fn replay_probe(&self, g: &GenerationRow) -> Result<ReplayProbe>;
    /// Makes the bucket, the extents (new ones staged, without a
    /// generation) and their article plans exist, and records a pinned
    /// copy that is gone.
    ///
    /// A plan the catalogue has is kept as long as it can be read. A
    /// packed plan that cannot gives way to the plan of the extent's
    /// record; the extents returned are those whose record has none to
    /// give, so that their plan stays unreadable.
    async fn replay_extents(
        &self,
        bucket: &Bucket,
        extents: &[ReplayExtent],
        now: UnixMs,
    ) -> Result<Vec<ExtentId>>;
    /// Extents whose row says the pinned copy is held, in id order after
    /// `after`.
    async fn held_extents(&self, after: &str, limit: u32) -> Result<Vec<ExtentId>>;
    /// A replay starts: writes are refused until [`Self::restore_finish`].
    /// `Ok` = the mark of this replay: later than that of every replay
    /// before it. `Err` = refused: a replay from the restore point in
    /// the `Err` has not ended, and `since` is later than that point.
    /// The start removes the write intents in its own batch, all but
    /// the `kept` rows whose record the replay does not read (a record
    /// from before `since`).
    async fn restore_begin(
        &self,
        since: UnixMs,
        now: UnixMs,
    ) -> Result<std::result::Result<UnixMs, UnixMs>>;
    /// The replay with the mark `run` ran to its end. `false` = another
    /// replay was started since; that one is not ended by this.
    /// In the same batch the rollback stamp is made level: the counter
    /// becomes at least `stamp` (the newest stamp object) and a recorded
    /// rollback is cleared. Only the call that ends the replay does
    /// that; a repeated call for a replay that has ended does not.
    /// `seen` is the counter the caller read when it chose `stamp`: if
    /// the catalogue holds another one by now (it was brought back to
    /// an earlier point in between), nothing is changed and the answer
    /// is `false`.
    async fn restore_finish(
        &self,
        run: UnixMs,
        now: UnixMs,
        stamp: u64,
        seen: Option<u64>,
        catalogue: &str,
    ) -> Result<bool>;
    /// Whether writes and jobs must be refused: a replay was started and
    /// has not ended, or a rollback of the catalogue was found and no
    /// replay has ended since.
    async fn restore_pending(&self) -> Result<bool>;
    /// Whether an operator's batched catalogue import has not completed.
    async fn restore_import_incomplete(&self) -> Result<bool>;
    /// The rollback stamp row ([`crate::stamp`]). `catalogue` is the id
    /// this Worker keys the stamp objects by; the row keeps the id it
    /// was created with. [`crate::stamp::ERR_CATALOGUE_ID`] = the two
    /// differ.
    async fn stamp(&self, catalogue: &str) -> Result<crate::stamp::StampRow>;
    /// Moves the stamp counter from `from` to the next value (`None` =
    /// creates the row at 1). `false` = the counter is not at `from`, or
    /// a rollback is recorded: nothing changed.
    async fn stamp_advance(&self, from: Option<u64>, catalogue: &str) -> Result<bool>;
    /// Records that the catalogue was found behind its stamp, if its
    /// counter is still `seen` (`None` = there is no row) and no
    /// rollback is on record. `false` = nothing was recorded: the
    /// counter moved since the caller read it, or another caller
    /// recorded the rollback. The caller reads again.
    async fn stamp_rolled_back(
        &self,
        seen: Option<u64>,
        now: UnixMs,
        catalogue: &str,
    ) -> Result<bool>;
    /// The replay with the mark `run`: its restore point and how far it
    /// has come. `None` = `run` is not the replay that was started last.
    async fn restore_progress(&self, run: UnixMs) -> Result<Option<RestoreProgress>>;
    /// The replay with the mark `run` has come as far as `next`. Never
    /// moves the place backwards.
    async fn restore_advance(&self, run: UnixMs, next: &ReplayMark) -> Result<()>;
    /// Applies a tombstone record in a replay: raises the floor of the
    /// key to `id`, then retires the live generation if its id sorts
    /// before `id`. `true` = a generation was retired.
    async fn replay_tombstone(
        &self,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
        now: UnixMs,
    ) -> Result<bool>;
    /// Live generations with an extent that has neither a pinned copy
    /// nor an article plan: their number and the first `limit` ids.
    async fn replay_damaged(&self, limit: u32) -> Result<(u64, Vec<GenerationId>)>;
    /// Publishes the generation over the extents `replay_extents` left.
    /// A generation with an extent that has no copy anywhere is not
    /// published on a key that has an older generation.
    async fn replay_publish(
        &self,
        g: &GenerationRow,
        placements: &[ExtentPlacement],
        now: UnixMs,
    ) -> Result<ReplayPublish>;
    /// The id of the live generation of the key of `g`, if it is the
    /// same object: the same size and ETag, and exactly these extents at
    /// these places. No extent row is loaded.
    async fn replay_twin(
        &self,
        g: &GenerationRow,
        placements: &[ExtentPlacement],
    ) -> Result<Option<GenerationId>>;

    // provider permits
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
    /// The holder of `p` is gone without releasing it: whatever is
    /// kept open for it on this side is dropped, with nothing awaited.
    /// The slot itself frees when its permit expires, or sooner.
    fn forget_permit(&self, _p: &Permit) {}

    // provider pool
    /// Held slots, slots ever handed out and health, per provider that
    /// has a health row or an entry in the active source of permit load
    /// (gate hint or catalogue slots). With an active gate, slot rows
    /// alone do not contribute, but gate entries without health rows do.
    /// Treat an absent provider as having zero load and being healthy.
    async fn provider_load(&self, now: UnixMs) -> Result<Vec<ProviderLoad>>;
    /// [`Self::provider_load`] for the operator's status, using live gate
    /// load rather than a hint. Gate-only providers are included; an
    /// absent provider has zero load and is healthy.
    async fn provider_status(&self, now: UnixMs) -> Result<Vec<ProviderLoad>> {
        self.provider_load(now).await
    }
    /// One failed session, and why. Repeated failures start a cooldown; a
    /// failure reported while the provider is cooling changes nothing.
    async fn provider_failed(
        &self,
        provider: &str,
        fault: ProviderFault,
        now: UnixMs,
    ) -> Result<()>;
    /// One good session: clears failures and the cooldown history, unless
    /// the provider is cooling now.
    async fn provider_recovered(&self, provider: &str, now: UnixMs) -> Result<()>;
    /// The providers due for a probe session ([`crate::probe`]): a
    /// strike or a cooldown on record, not cooling at `now`, and neither
    /// a strike nor the end of a cooldown after `quiet_since`; when the
    /// last strike was a refused login, no strike after
    /// `login_quiet_since`.
    async fn providers_to_probe(
        &self,
        now: UnixMs,
        quiet_since: UnixMs,
        login_quiet_since: UnixMs,
    ) -> Result<Vec<String>>;
    /// Sends `done` extents of live generations back to verify: safety copy still
    /// `held`, fewer than `required` of `backbones` counting. One call
    /// looks at the next `limit` held extents, in a rotation over all of
    /// them. Returns how many moved.
    async fn redrive_underverified(
        &self,
        backbones: &[String],
        required: u32,
        limit: u32,
        now: UnixMs,
    ) -> Result<u64>;
    /// Re-arms cancelled obligations of extents that a live generation
    /// references. Only a Worker from before extent references leaves
    /// one, after a rollback. One call looks at the next `limit` outbox
    /// rows, in a rotation over all of them. Returns how many it re-armed.
    async fn revive_referenced(&self, limit: u32, now: UnixMs) -> Result<u64>;
    /// Packs plans that are still rows in `articles`: looks at the next
    /// `limit` extents with article rows, in a rotation over all of
    /// them, and for each whose articles are all posted stores the
    /// packed plan on the extent's row and deletes its rows, in one
    /// atomic write. A plan that is not posted in full stays rows: a
    /// packed plan is posted as a whole.
    async fn pack_plans(&self, limit: u32) -> Result<PackReport>;

    // usage counters
    /// The catalogue-wide counters: one row read.
    async fn usage_counters(&self) -> Result<UsageCounters>;
    /// The counters, the oldest waiting row of each stage, the last
    /// `hours` completed hours that had an event and the state of the recount. No read
    /// here grows with the tables.
    async fn usage_snapshot(&self, hours: u32) -> Result<UsageSnapshot>;
    /// Live objects per bucket, in bucket-id order after `after`, and
    /// whether the counters were on when the page was read: the figures
    /// of counters that are off are stale.
    async fn usage_buckets(&self, after: &str, limit: u32) -> Result<(bool, Vec<BucketUsage>)>;
    /// Starts a recount of the counters from the tables. `false` when
    /// one is running and `restart` is not set. The first recount
    /// switches the counters on; a later one replaces them only with
    /// `adopt`, and records what differed either way.
    async fn usage_recount_start(
        &self,
        now: UnixMs,
        adopt: bool,
        restart: bool,
        only_on: bool,
    ) -> Result<bool>;
    /// One bounded step of the running recount: at most `chunk` table
    /// rows, or its end.
    async fn usage_recount_step(&self, chunk: u32, now: UnixMs) -> Result<RecountStep>;
    /// The recount under way and the last one that ended.
    async fn usage_recounts(&self) -> Result<(RecountState, Option<UsageRecount>)>;
    /// Switches the counters off: their triggers write nothing again.
    async fn usage_off(&self) -> Result<()>;

    // scrub (`crate::scrub`); a catalogue without it has none
    /// Takes the scrub's lease until `until` if no run holds it at `now`.
    /// `Some(token)`: the token that fences this run's writes.
    async fn scrub_take(&self, _now: UnixMs, _until: UnixMs) -> Result<Option<u64>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// The scrub's lease and running totals.
    async fn scrub_state(&self) -> Result<ScrubState> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Enroll a bounded page under the lease; true means more may be pending.
    /// `intervals_ms`: the STAT and full read-back cadences; a full cadence
    /// of 0 is none on a schedule (`SCRUB_FULL_INTERVAL_DAYS=off`).
    async fn scrub_enroll(
        &self,
        _token: u64,
        _backbones: &[String],
        _now: UnixMs,
        _intervals_ms: [i64; 2],
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Up to `limit` extents with due checks or repair watches, oldest first.
    async fn scrub_due(
        &self,
        _backbones: &[String],
        _now: UnixMs,
        _limit: u32,
    ) -> Result<Vec<ScrubCandidate>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// The weekly age sample's next page on `backbone`: up to `limit`
    /// enrolled copies after `after` (`(newest post, id)`), oldest first,
    /// with that time. Each candidate has its copy's full
    /// check due at its stored deadline and no repair watch; the caller
    /// passes over an extent that is not released.
    async fn scrub_sample_page(
        &self,
        _backbone: &str,
        _after: Option<&(i64, String)>,
        _limit: u32,
    ) -> Result<Vec<(i64, bool, ScrubCandidate)>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Whether `backbone` has a copy with no age key: one enrolled before
    /// the catalogue had the key. The sample refuses that backbone.
    async fn scrub_sample_unkeyed(&self, _backbone: &str) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Where `backbone`'s age sample stands; `None` if it never ran or its
    /// row cannot be read.
    async fn scrub_sample_state(
        &self,
        _backbone: &str,
    ) -> Result<Option<crate::types::ScrubSampleState>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Stores `backbone`'s age sample state, if the run of `token` still
    /// holds the lease. `false`: nothing was written.
    async fn scrub_sample_save(
        &self,
        _token: u64,
        _backbone: &str,
        _state: &crate::types::ScrubSampleState,
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Move only the named checks, recording their own loss timestamps.
    /// `verified`: a scheduled BODY check passed at that time for that
    /// plan revision, which moves `extents.last_verified_at` forward
    /// (never back) in the same batch.
    async fn scrub_advance(
        &self,
        _token: u64,
        _extent: &ExtentId,
        _updates: &[(crate::types::ScrubCheck, UnixMs, Option<UnixMs>)],
        _verified: Option<(UnixMs, u32)>,
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Labels of counting copies that still have an unresolved check failure.
    async fn scrub_has_loss(
        &self,
        _extent: &ExtentId,
        _backbones: &[String],
    ) -> Result<Vec<String>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Remove the schedules of a tombstoned extent under the scrub lease.
    async fn scrub_retire(&self, _token: u64, _extent: &ExtentId) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Records a check of a released or held extent, if the run of
    /// `token` still holds the lease. `false`: nothing was written.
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
    /// Whether a live generation references the extent.
    async fn scrub_live(&self, _extent: &ExtentId) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Takes an extent the scrub cannot check off its due list.
    async fn scrub_drop(&self, _token: u64, _extent: &ExtentId) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Re-pins a released extent in one guarded batch: `held` again, its
    /// outbox row from `done` back to `verify` (due at `now`), the result
    /// `repairing`, due again at `next_at`. Only if the run of `token`
    /// holds the lease, the extent is released, its posting is done and
    /// a live generation references it; `false`: nothing was written.
    ///
    /// `unread`: the backbones that get a failed full read of the current
    /// plan in the same batch (no provider served the extent's bytes), so
    /// verify reads them in full and no release counts them before that.
    async fn scrub_repin(
        &self,
        _token: u64,
        _extent: &ExtentId,
        _at: (UnixMs, UnixMs),
        _unread: &[String],
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Records, before a scrub safety PUT, that a PUT of the extent's safety
    /// copy may land until `until`.
    async fn scrub_put_intent(&self, _extent: &ExtentId, _until: UnixMs) -> Result<()> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Recorded PUT intents whose PUT can no longer land at `now`, oldest
    /// expiry first: `(key, extent)`.
    async fn scrub_put_intents_due(
        &self,
        _now: UnixMs,
        _limit: u32,
    ) -> Result<Vec<(String, ExtentId)>> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Removes a reconciled PUT intent, by its key.
    async fn scrub_drop_put_intent(&self, _key: &str) -> Result<()> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Whether the re-pin made at `at` is the one on the extent's row: the
    /// point read after a re-pin batch whose reply was lost.
    async fn scrub_repin_landed(&self, _extent: &ExtentId, _at: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Stores the backbones under an incident (`scrub_state.last_incident`)
    /// at once, under the lease of `token`.
    async fn scrub_block(
        &self,
        _token: u64,
        _blocked: &[String],
        _body: &[String],
    ) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Moves an extent's due time only: a check that could not finish.
    async fn scrub_defer(&self, _token: u64, _extent: &ExtentId, _next_at: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Frees the lease only (a run that failed before its first extent),
    /// if the run of `token` still holds it.
    async fn scrub_free(&self, _token: u64, _now: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }
    /// Adds a run's totals and frees the lease, if the run of `token`
    /// still holds it.
    async fn scrub_end(&self, _token: u64, _run: &ScrubRun, _now: UnixMs) -> Result<bool> {
        Err(BridgeError::Invalid("this catalogue has no scrub"))
    }

    // hot tier
    /// Pinned and evictable byte totals (`GET /_admin/status`).
    async fn hot_stats(&self) -> Result<HotStats>;
    /// Bytes R2 holds that may be evicted: released safety copies and
    /// cache fills. One index scan over the evictable extents.
    async fn evictable_bytes(&self) -> Result<u64>;
    /// Evictable bytes, never-read bytes and oldest read in one index pass.
    async fn hot_shape(&self) -> Result<crate::types::HotShape>;
    /// Adds one customer cold fill to its pre-fill reuse bucket.
    async fn hot_ghost(&self, extent: &ExtentId, now: UnixMs) -> Result<()>;
    /// Adds accumulated customer R2 hit bytes, without an extent write.
    async fn hot_counters_add(&self, hit_bytes: u64) -> Result<()>;
    /// Loads controller metadata and counters in the requested key order.
    async fn hot_ctl_load(&self, keys: &[&str]) -> Result<Vec<Option<i64>>>;
    /// Atomically replaces controller state (not counters) only if the
    /// snapshot's controller timestamp is still current. `false`: another
    /// tick stored first; no part of this decision was written.
    async fn hot_ctl_store(
        &self,
        expected_at: Option<UnixMs>,
        entries: &[(&str, i64)],
    ) -> Result<bool>;
    /// Extents with evictable bytes, least recently read first.
    async fn evict_candidates(&self, limit: u32) -> Result<Vec<EvictCandidate>>;
    /// One bounded window of `window` rows of the eviction order after
    /// `cursor`, and of them at most `take` that may go under `rule`: the
    /// cache fill of a pinned extent, or an extent releasable under the
    /// backbones that count now (with the scrub on, and no loss on record
    /// there). The default lists the head of the order unfiltered.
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
    /// Gives each released extent of `extents` a scrub deadline of `at`
    /// unless it has one (with the scrub on: eviction kept them for want of
    /// a release under the backbones that count now).
    async fn scrub_watch_soon(&self, _extents: &[ExtentId], _at: UnixMs) -> Result<()> {
        Ok(())
    }
    /// The extent's ciphertext as recorded. `None` when the catalogue
    /// cannot tell (the default) or the extent is not there: then no blob
    /// is taken for its copy.
    async fn extent_cipher(
        &self,
        _extent: &ExtentId,
    ) -> Result<Option<crate::types::ExtentCipher>> {
        Ok(None)
    }
    /// One extent, read right before `/_admin/evict` deletes its copies:
    /// its eviction sequence, whether its last R2 copy may go now under
    /// `rule` as [`Catalog::evict_window`] decides it (never while pinned),
    /// and its ciphertext. The default cannot tell: `None`.
    async fn evict_point(
        &self,
        _extent: &ExtentId,
        _rule: &crate::types::EvictRule,
    ) -> Result<Option<(u64, bool, crate::types::ExtentCipher)>> {
        Ok(None)
    }
    /// A released extent's checked bytes were written to the safety store
    /// outside eviction (the scrub on a loss, a cold fill of an extent
    /// that is not releasable): the copy is counted.
    async fn safety_copy_written(&self, _extent: &ExtentId) -> Result<()> {
        Ok(())
    }
    /// The fingerprint of the eviction rule the last full promote-only
    /// sweep covered, if any.
    async fn evict_rule_seen(&self) -> Result<Option<String>> {
        Ok(None)
    }
    /// Records the fingerprint a full promote-only sweep covered.
    async fn set_evict_rule_seen(&self, _fingerprint: &str) -> Result<()> {
        Ok(())
    }
    /// Eviction wrote a kept extent's verified cache fill to the safety
    /// store: it is counted if the row is as `x` was listed.
    async fn evict_promoted(&self, _x: &EvictCandidate) -> Result<bool> {
        Ok(false)
    }
    /// Where the current drain's listing is ([`Catalog::evict_window`]).
    async fn evict_cursor(&self) -> Result<crate::types::EvictCursor> {
        Ok(crate::types::EvictCursor::Start)
    }
    /// Stores the drain's listing position.
    async fn set_evict_cursor(&self, _cursor: &crate::types::EvictCursor) -> Result<()> {
        Ok(())
    }
    /// Starts an eviction in one statement that re-checks the extent:
    /// `true` only if it is exactly as listed (sequence, byte counts,
    /// pinned or not). With `x.pinned` only the cache fill is claimed.
    async fn begin_evict(&self, x: &EvictCandidate) -> Result<bool>;
    /// Ends an eviction after the blob deletes. `false` when a hot copy
    /// was recorded since `begin_evict`; the counts then stand.
    async fn finish_evict(&self, x: &EvictCandidate) -> Result<bool>;
    /// Asked right before the safety copy of a started eviction is
    /// deleted: [`EvictCheck::Moved`] once its sequence moved since
    /// `begin_evict` (a re-pin, a refill, another job), and, with `scrub`
    /// (`SCRUB` is on: the backbones that count now),
    /// [`EvictCheck::Keep`] while the scrub has a loss of the extent on
    /// record on one of them: the copy may be the one the re-pin of that
    /// loss keeps. The default keeps the old behaviour of a catalogue
    /// that cannot tell.
    async fn evict_safety_still_ok(
        &self,
        _x: &EvictCandidate,
        _scrub: Option<&[String]>,
    ) -> Result<EvictCheck> {
        Ok(EvictCheck::Delete)
    }
    /// Counts the extent's cache fill and stamps the read. Called before
    /// and after the cache write.
    async fn record_cache_fill(&self, extent: &ExtentId, now: UnixMs) -> Result<()>;
    /// Stamps a read unless the last stamp is younger than `min_gap_ms`.
    /// `from_cache`: the read was served from the cache fill, which is
    /// counted by the same write if it was not.
    /// Returns the stamp the extent has afterwards.
    async fn touch_read(
        &self,
        extent: &ExtentId,
        now: UnixMs,
        min_gap_ms: i64,
        from_cache: bool,
    ) -> Result<UnixMs>;
    /// The extent's read stamp, `None` if it has none or no row.
    async fn last_read_at(&self, extent: &ExtentId) -> Result<Option<UnixMs>>;
    /// Whether no evictable total was recorded in the last `every_ms`.
    async fn hot_check_due(&self, now: UnixMs, every_ms: i64) -> Result<bool>;
    /// Records that the dispatcher took the evictable total at `now`.
    async fn hot_checked(&self, now: UnixMs) -> Result<()>;
    /// Records what a drain step leaves for the next one, before the
    /// step sends that job.
    async fn hot_drain_set(&self, left: u64) -> Result<()>;
    /// Takes up a drain where the last step left it: `true` once per
    /// `hot_drain_set(left)`. A duplicate of the job, or one from a drain
    /// that another has replaced, gets `false` and must do nothing.
    async fn hot_drain_claim(&self, left: u64) -> Result<bool>;
    /// The extent's eviction fencing token now. Read it before deleting
    /// blobs outside an eviction (admin evict) and pass it to `hot_forget`.
    async fn hot_seq(&self, extent: &ExtentId) -> Result<u64>;
    /// After blob deletes outside an eviction: stops counting the named
    /// copies, unless a hot copy was recorded or an eviction ran since
    /// `seq` was read (`false`; the counts stand, since the copy they
    /// count may exist).
    async fn hot_forget(
        &self,
        extent: &ExtentId,
        seq: u64,
        safety: bool,
        cache: bool,
    ) -> Result<bool>;
}

// ---------------------------------------------------------------------------
// The service core
// ---------------------------------------------------------------------------

/// Everything a handler or job touches. `handle` lives in `service`,
/// `run_job` and `dispatch` in `jobs`.
pub struct Bridge<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock> {
    pub catalog: C,
    pub safety: B,
    pub cache: B,
    pub nntp: N,
    pub jobs: J,
    pub kek: K,
    pub clock: T,
    /// Per-isolate in-flight bytes (DESIGN §A.2).
    pub budget: ByteBudget,
    /// Validated configuration.
    pub cfg: BridgeConfig,
}
