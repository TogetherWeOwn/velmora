//! Shared harness for the S3 handler tests: a bridge over the SQL
//! catalogue (in-memory SQLite) and in-memory blob stores, an independent
//! SigV4 signer, and response helpers.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use velmora::rng::SystemRng;
use velmora_bridge::config::{BridgeConfig, Environment, GcMode, Maintenance};
use velmora_bridge::crypto::{wrap_bdk, wrap_secret, DataKey};
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::recovery::Unpublished;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{FakeJobs, FixedClock, MemBlobStore, RusqliteSql, TestKek, TestSql};
use velmora_bridge::*;

pub const T0: UnixMs = UnixMs(1_800_000_000_000);
pub const HOST: &str = "s3.test";
pub const REGION: &str = "auto";
pub const AKID: &str = "AKIDTESTKEY000000001";
pub fn cold_get_backoff(ms: u32) -> bool {
    (200..=300).contains(&ms) || (600..=900).contains(&ms)
}

pub const MIB: usize = 1024 * 1024;
/// The `owner` of every bucket and the `principal` of every key the rig
/// makes: the value production rows hold before tenancy (`admin`).
pub const LEGACY_OWNER: &str = "admin";

/// A secret access key drawn fresh for each test thread, so no test
/// depends on a fixed credential.
pub fn secret() -> &'static str {
    thread_local! {
        static SECRET: &'static str = {
            let mut bytes = [0u8; 20];
            velmora::rng::FillRandom::fill_bytes(&mut SystemRng, &mut bytes).expect("os randomness");
            Box::leak(hex(&bytes).into_boxed_str())
        };
    }
    SECRET.with(|s| *s)
}

pub type TestCatalog = SqlCatalog<FailSql>;
pub type TestBridge<N> = Bridge<TestCatalog, Blobs, N, Jobs, TestKek, FixedClock>;

// ---------------------------------------------------------------------------
// A connector for tests that must never reach Usenet
// ---------------------------------------------------------------------------

pub struct NoNntp;
pub enum NoSession {}

impl NntpSession for NoSession {
    async fn post(&mut self, _: &str, _: &[u8]) -> Result<velmora::nntp::PostOutcome> {
        match *self {}
    }
    async fn stat(&mut self, _: &str) -> Result<bool> {
        match *self {}
    }
    async fn body(&mut self, _: &str, _: &mut Vec<u8>) -> Result<BodyOutcome> {
        match *self {}
    }
    async fn quit(self) {
        match self {}
    }
}

impl NntpConnector for NoNntp {
    type Session = NoSession;
    async fn connect(&self, _: &ProviderConfig, _: &Permit) -> Result<NoSession> {
        panic!("this test must not open an NNTP session");
    }
}

/// A job sink that records sends and can be made to fail.
#[derive(Default)]
pub struct Jobs {
    pub inner: FakeJobs,
    pub fail: Cell<bool>,
}

impl JobSink for Jobs {
    async fn send(&self, job: &Job, delay_secs: u32) -> Result<()> {
        if self.fail.get() {
            return Err(BridgeError::Queue("queue down".into()));
        }
        self.inner.send(job, delay_secs).await
    }
    async fn send_many(&self, jobs: &[Job]) -> Result<()> {
        if self.fail.get() {
            return Err(BridgeError::Queue("queue down".into()));
        }
        self.inner.send_many(jobs).await
    }
}

/// What happens at one call of a store or of the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trip {
    /// The call never answers: the request stops here. Dropping its
    /// future is a handler that was killed at this point;
    /// [`Tripwire::release`] lets it go on.
    Stall,
    /// The call fails and did nothing.
    Fail,
    /// The call is carried out and then fails: no answer.
    Lost,
}

/// Counts the calls of the safety store and of the database of a rig,
/// and trips one of them.
#[derive(Clone, Default)]
pub struct Tripwire(Rc<TripState>);

#[derive(Default)]
struct TripState {
    armed: Cell<Option<(u64, Trip)>>,
    held: Cell<bool>,
    calls: Cell<u64>,
    /// State of the generator behind [`Tripwire::jitter`].
    jitter: Cell<Option<u64>>,
}

impl Tripwire {
    /// Trips the call that comes after `skip` more calls.
    pub fn arm(&self, skip: u64, trip: Trip) {
        self.0.armed.set(Some((skip, trip)));
    }

    pub fn disarm(&self) {
        self.0.armed.set(None);
        self.0.held.set(false);
    }

    /// Whether the wire tripped (it disarms itself when it does).
    pub fn tripped(&self) -> bool {
        self.0.armed.get().is_none()
    }

    /// Lets a stalled call go on.
    pub fn release(&self) {
        self.0.held.set(false);
    }

    /// From now on every call first lets the other requests of the test
    /// run, zero to three times, as `seed` decides: requests that are
    /// polled together then take their store and database calls in an
    /// order that differs from seed to seed and repeats for one seed.
    pub fn jitter(&self, seed: u64) {
        // Never zero: the generator would stay there.
        self.0
            .jitter
            .set(Some(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1));
    }

    /// Calls seen so far.
    pub fn calls(&self) -> u64 {
        self.0.calls.get()
    }

    /// `Some` = the caller fails, before (`Fail`) or after (`Lost`)
    /// doing its work.
    async fn cross(&self) -> Option<Trip> {
        self.0.calls.set(self.0.calls.get() + 1);
        if let Some(mut x) = self.0.jitter.get() {
            // xorshift64
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0.jitter.set(Some(x));
            for _ in 0..(x >> 32) % 4 {
                tokio::task::yield_now().await;
            }
        }
        match self.0.armed.get() {
            None => None,
            Some((0, trip)) => {
                self.0.armed.set(None);
                if trip != Trip::Stall {
                    return Some(trip);
                }
                self.0.held.set(true);
                std::future::poll_fn(|_| {
                    if self.0.held.get() {
                        std::task::Poll::Pending
                    } else {
                        std::task::Poll::Ready(())
                    }
                })
                .await;
                None
            }
            Some((n, trip)) => {
                self.0.armed.set(Some((n - 1, trip)));
                None
            }
        }
    }

    /// Runs one call of a store under the wire.
    async fn guard<V>(
        &self,
        down: fn() -> BridgeError,
        call: impl std::future::Future<Output = Result<V>>,
    ) -> Result<V> {
        match self.cross().await {
            None => call.await,
            Some(Trip::Lost) => {
                call.await?;
                Err(down())
            }
            Some(_) => Err(down()),
        }
    }
}

fn blob_down() -> BridgeError {
    BridgeError::Blob("store down".into())
}

fn sql_down() -> BridgeError {
    BridgeError::Sql("no answer".into())
}

/// A blob store whose operations can be made to fail.
#[derive(Default)]
pub struct Blobs {
    pub inner: MemBlobStore,
    pub trip: Tripwire,
    /// `head` calls so far.
    pub heads: Cell<u64>,
    /// The next GET on this store fails without removing the blob.
    pub fail_next_get: Cell<bool>,
    pub fail_put: Cell<bool>,
    pub frozen: Cell<bool>,
    pub frozen_write_attempts: Cell<u32>,
    /// Puts of keys with this prefix fail.
    pub fail_put_prefix: RefCell<Option<String>>,
    /// Every put that was sent, also one that failed: its key and the
    /// SHA-256 of its bytes.
    pub puts: RefCell<Vec<(String, [u8; 32])>>,
    /// The next list call waits until `list_held` is cleared again.
    pub hold_list: Cell<bool>,
    /// A list call is waiting. Set and cleared through
    /// [`Blobs::release_list`] and the held call, which notify.
    pub list_held: Cell<bool>,
    /// Wakes whoever waits on `list_held` changing.
    pub list_changed: tokio::sync::Notify,
    /// With `hold_list`: the held call reads its keys before it waits,
    /// not after.
    pub list_first: Cell<bool>,
    /// Every list call fails.
    pub fail_list: Cell<bool>,
    /// This many deletes of a recovery record fail.
    pub fail_record_deletes: Cell<u32>,
    /// Deleting this key fails.
    pub fail_delete: RefCell<Option<String>>,
    /// The next this many deletes fail.
    pub fail_deletes: Cell<u32>,
    /// Called once, with the key, at the start of the next delete.
    pub before_delete: Hook,
    /// Called once, with the key, right after the next `head_identity`
    /// has its answer: what another request commits between that check
    /// and what the caller does next.
    pub after_identity: Hook,
    /// Called once, with the key, at the start of the next put.
    pub before_put: Hook,
    /// One-shot hooks for interleavings that must await real catalogue I/O.
    pub before_put_async: AsyncHook,
    pub before_delete_async: AsyncHook,
    /// A put of a key with this prefix waits until this is cleared.
    pub hold_put_prefix: RefCell<Option<String>>,
    /// A put is waiting.
    pub held: Cell<bool>,
    /// Every stream that was put, also one that failed.
    pub streams: RefCell<Vec<StreamSeen>>,
    /// Called with the length of every piece of a stream as the store
    /// takes it.
    pub on_piece: RefCell<Option<PieceHook>>,
    /// Called when a stream has ended (`true`) or given an error
    /// (`false`), while the store still holds it.
    pub at_stream_end: RefCell<Option<EndHook>>,
    /// A stream put fails once the store took this many pieces, without
    /// reading further.
    pub stop_stream_after: Cell<Option<usize>>,
    /// What a stream put answers in place of the true receipt.
    pub false_receipt: Cell<Option<ReceiptLie>>,
    /// A `get` or a `head` answers a turn of the executor later, so
    /// that calls made at the same time are under way together.
    pub slow_reads: Cell<bool>,
    /// The most reads that were under way together, with `slow_reads`.
    pub most_reading: Cell<u32>,
    reading: Cell<u32>,
    /// Milliseconds every put and get waits first (a store latency).
    pub put_delay_ms: Cell<u64>,
    pub get_delay_ms: Cell<u64>,
    /// Microseconds more every put waits per MiB it writes.
    pub put_us_per_mib: Cell<u64>,
    /// The prefix of every listing that was asked for.
    pub listed: RefCell<Vec<String>>,
    /// The next this many gets of this key fail.
    pub fail_gets: RefCell<Option<(String, u32)>>,
    /// HEAD of this key fails immediately.
    pub fail_head: RefCell<Option<String>>,
    /// The blob of this key is gone once the next get of it answered.
    pub lose_after_get: RefCell<Option<String>>,
}

/// Told the length of a piece of a stream.
pub type PieceHook = Box<dyn FnMut(usize)>;
pub type EndHook = Box<dyn FnMut(bool)>;

/// Makes another receipt of the true one.
pub type ReceiptLie = fn(PutReceipt) -> PutReceipt;

/// What the store saw of one stream put.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSeen {
    pub key: String,
    /// The length the put declared.
    pub len: u64,
    /// The length of every piece the store took.
    pub pieces: Vec<usize>,
    /// The stream gave an error.
    pub failed: bool,
    /// The put answered `Ok`.
    pub stored: bool,
}

impl StreamSeen {
    pub fn taken(&self) -> u64 {
        self.pieces.iter().map(|n| *n as u64).sum()
    }
}

/// A read that is under way.
struct Reading<'a>(&'a Cell<u32>);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

impl Blobs {
    /// With `slow_reads`: counts the read and lets the others go on.
    async fn read_turn(&self) {
        if !self.slow_reads.get() {
            return;
        }
        self.reading.set(self.reading.get() + 1);
        let _reading = Reading(&self.reading);
        self.most_reading
            .set(self.most_reading.get().max(self.reading.get()));
        tokio::task::yield_now().await;
    }
}

/// Bound test interleavings by real time: either side may be waiting on SQL I/O.
pub const HOLD_TIMEOUT: Duration = Duration::from_secs(30);

/// Something that happens in the middle of an operation on a store.
pub type Hook = RefCell<Option<Box<dyn FnOnce(&str)>>>;
pub type AsyncHook =
    RefCell<Option<Box<dyn FnOnce(String) -> futures_util::future::LocalBoxFuture<'static, ()>>>>;

async fn fire_async(hook: &AsyncHook, key: &str) {
    let hook = hook.borrow_mut().take();
    if let Some(hook) = hook {
        hook(key.to_owned()).await;
    }
}

fn fire(hook: &Hook, key: &str) {
    let hook = hook.borrow_mut().take();
    if let Some(hook) = hook {
        hook(key);
    }
}

impl std::ops::Deref for Blobs {
    type Target = MemBlobStore;
    fn deref(&self) -> &MemBlobStore {
        &self.inner
    }
}

impl Blobs {
    /// Waits, at most [`HOLD_TIMEOUT`], until a list call is held.
    pub async fn list_is_held(&self) {
        let held = async {
            loop {
                let changed = self.list_changed.notified();
                if self.list_held.get() {
                    return;
                }
                changed.await;
            }
        };
        tokio::time::timeout(HOLD_TIMEOUT, held)
            .await
            .expect("no list call was made");
    }

    /// Lets the held list call go on.
    pub fn release_list(&self) {
        self.list_held.set(false);
        self.list_changed.notify_waiters();
    }

    fn allow_write(&self) -> Result<()> {
        if self.frozen.get() {
            self.frozen_write_attempts
                .set(self.frozen_write_attempts.get() + 1);
            return Err(BridgeError::Blob("store: frozen".into()));
        }
        Ok(())
    }
}

impl BlobStore for Blobs {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.allow_write()?;
        let wait_us = self.put_delay_ms.get() * 1000
            + self.put_us_per_mib.get() * bytes.len() as u64 / (1 << 20);
        if wait_us > 0 {
            tokio::time::sleep(std::time::Duration::from_micros(wait_us)).await;
        }
        self.puts
            .borrow_mut()
            .push((key.to_string(), Sha256::digest(&bytes).into()));
        fire(&self.before_put, key);
        fire_async(&self.before_put_async, key).await;
        let holds = |key: &str| {
            let prefix = self.hold_put_prefix.borrow();
            prefix.as_deref().is_some_and(|p| key.starts_with(p))
        };
        let deadline = Instant::now() + HOLD_TIMEOUT;
        while holds(key) {
            assert!(
                Instant::now() < deadline,
                "the held put call was never let go: {key}"
            );
            self.held.set(true);
            tokio::task::yield_now().await;
        }
        let refused = self
            .fail_put_prefix
            .borrow()
            .as_deref()
            .is_some_and(|p| key.starts_with(p));
        if self.fail_put.get() || refused {
            return Err(BridgeError::Blob("store down".into()));
        }
        self.trip
            .guard(blob_down, self.inner.put(key, bytes, meta))
            .await
    }
    /// With every fault and hook of `put`; the store decides in one step.
    async fn put_new(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<bool> {
        self.allow_write()?;
        self.puts
            .borrow_mut()
            .push((key.to_string(), Sha256::digest(&bytes).into()));
        fire(&self.before_put, key);
        fire_async(&self.before_put_async, key).await;
        let holds = |key: &str| {
            let prefix = self.hold_put_prefix.borrow();
            prefix.as_deref().is_some_and(|p| key.starts_with(p))
        };
        let deadline = Instant::now() + HOLD_TIMEOUT;
        while holds(key) {
            assert!(
                Instant::now() < deadline,
                "the held put call was never let go: {key}"
            );
            self.held.set(true);
            tokio::task::yield_now().await;
        }
        let refused = self
            .fail_put_prefix
            .borrow()
            .as_deref()
            .is_some_and(|p| key.starts_with(p));
        if self.fail_put.get() || refused {
            return Err(BridgeError::Blob("store down".into()));
        }
        self.trip
            .guard(blob_down, self.inner.put_new(key, bytes, meta))
            .await
    }
    /// Takes the stream piece by piece, as a store that writes it as it
    /// comes does, then stores it through `put` with every fault of a
    /// put. Nothing is stored unless the stream gave exactly `len` bytes.
    async fn put_stream(
        &self,
        key: &str,
        len: u64,
        body: ByteStream,
        meta: &StreamMeta<'_>,
    ) -> Result<PutReceipt> {
        use futures_util::StreamExt as _;
        self.allow_write()?;
        let at = self.streams.borrow().len();
        self.streams.borrow_mut().push(StreamSeen {
            key: key.to_string(),
            len,
            pieces: Vec::new(),
            failed: false,
            stored: false,
        });
        let mut body = body;
        let mut bytes = Vec::new();
        let ended = |whole: bool| {
            if let Some(hook) = self.at_stream_end.borrow_mut().as_mut() {
                hook(whole);
            }
        };
        loop {
            let taken = self.streams.borrow()[at].pieces.len();
            if self.stop_stream_after.get().is_some_and(|n| taken >= n) {
                return Err(BridgeError::Blob("store down".into()));
            }
            match body.next().await {
                None => {
                    ended(true);
                    break;
                }
                Some(Err(e)) => {
                    self.streams.borrow_mut()[at].failed = true;
                    ended(false);
                    return Err(e);
                }
                Some(Ok(piece)) => {
                    self.streams.borrow_mut()[at].pieces.push(piece.len());
                    if let Some(hook) = self.on_piece.borrow_mut().as_mut() {
                        hook(piece.len());
                    }
                    bytes.extend_from_slice(&piece);
                }
            }
        }
        drop(body);
        let whole = futures_util::stream::iter([Ok(bytes)]).boxed_local();
        let receipt = put_stream_whole(self, key, len, whole, meta).await?;
        self.streams.borrow_mut()[at].stored = true;
        Ok(match self.false_receipt.get() {
            Some(lie) => lie(receipt),
            None => receipt,
        })
    }
    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        if self.fail_next_get.replace(false) {
            return Err(blob_down());
        }
        if self.get_delay_ms.get() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(self.get_delay_ms.get())).await;
        }
        self.read_turn().await;
        if let Some((failing, left)) = self.fail_gets.borrow_mut().as_mut() {
            if failing == key && *left > 0 {
                *left -= 1;
                return Err(BridgeError::Blob("store down".into()));
            }
        }
        let answer = self.trip.guard(blob_down, self.inner.get(key, span)).await;
        if self.lose_after_get.borrow().as_deref() == Some(key) {
            self.lose_after_get.borrow_mut().take();
            self.inner.lose(key);
        }
        answer
    }
    async fn get_for_read_ahead(
        &self,
        key: &str,
        reserve: impl FnOnce(u64) -> bool,
    ) -> Result<ReadAheadBlob> {
        self.read_turn().await;
        if let Some((failing, left)) = self.fail_gets.borrow_mut().as_mut() {
            if failing == key && *left > 0 {
                *left -= 1;
                return Err(BridgeError::Blob("store down".into()));
            }
        }
        let answer = self
            .trip
            .guard(blob_down, self.inner.get_for_read_ahead(key, reserve))
            .await;
        if matches!(answer, Ok(ReadAheadBlob::Body(_)))
            && self.lose_after_get.borrow().as_deref() == Some(key)
        {
            self.lose_after_get.borrow_mut().take();
            self.inner.lose(key);
        }
        answer
    }
    async fn head(&self, key: &str) -> Result<Option<u64>> {
        self.heads.set(self.heads.get() + 1);
        if self.fail_head.borrow().as_deref() == Some(key) {
            return Err(BridgeError::Blob("store: head failed".into()));
        }
        self.read_turn().await;
        self.trip.guard(blob_down, self.inner.head(key)).await
    }
    async fn head_identity(&self, key: &str) -> Result<Option<BlobIdentity>> {
        let answer = self
            .trip
            .guard(blob_down, self.inner.head_identity(key))
            .await;
        fire(&self.after_identity, key);
        answer
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.allow_write()?;
        fire(&self.before_delete, key);
        fire_async(&self.before_delete_async, key).await;
        if self.fail_delete.borrow().as_deref() == Some(key) {
            return Err(BridgeError::Blob("store down".into()));
        }
        if self.fail_deletes.get() > 0 {
            self.fail_deletes.set(self.fail_deletes.get() - 1);
            return Err(BridgeError::Blob("store down".into()));
        }
        self.trip.guard(blob_down, self.inner.delete(key)).await
    }
    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.allow_write()?;
        // The faults of `delete` hold for the delete of a record too.
        if self.fail_delete.borrow().as_deref() == Some(refused.key().as_str()) {
            return Err(BridgeError::Blob("store down".into()));
        }
        if self.fail_deletes.get() > 0 {
            self.fail_deletes.set(self.fail_deletes.get() - 1);
            return Err(BridgeError::Blob("store down".into()));
        }
        let left = self.fail_record_deletes.get();
        if left > 0 {
            self.fail_record_deletes.set(left - 1);
            return Err(BridgeError::Blob("store down".into()));
        }
        self.trip
            .guard(blob_down, self.inner.delete_record(refused))
            .await
    }
    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.listed.borrow_mut().push(prefix.to_string());
        if self.fail_list.get() {
            return Err(BridgeError::Blob("list failed".into()));
        }
        if !self.hold_list.take() {
            return self
                .trip
                .guard(blob_down, self.inner.list(prefix, start_after, limit))
                .await;
        }
        let early = match self.list_first.take() {
            true => Some(self.inner.list(prefix, start_after, limit).await),
            false => None,
        };
        self.list_held.set(true);
        self.list_changed.notify_waiters();
        // Bounded in time: a test that never lets go fails instead of
        // hanging, however long the other side takes.
        let released = async {
            loop {
                let changed = self.list_changed.notified();
                if !self.list_held.get() {
                    return;
                }
                changed.await;
            }
        };
        tokio::time::timeout(HOLD_TIMEOUT, released)
            .await
            .expect("the held list call was never let go");
        match early {
            Some(keys) => keys,
            None => self.inner.list(prefix, start_after, limit).await,
        }
    }
}

/// A database whose writes can be made to fail; reads keep working.
pub struct FailSql {
    pub inner: TestSql,
    pub cors_queries: Cell<u32>,
    pub upload_listing_rows: Cell<usize>,
    pub fail_writes: Cell<bool>,
    pub frozen: Cell<bool>,
    pub frozen_write_attempts: Cell<u32>,
    /// Fails the next batch that publishes a generation, once.
    pub fail_publish: Cell<Option<PublishFault>>,
    /// Refuses this many of the next batches that publish a generation,
    /// each by its guard.
    pub refuse_publishes: Cell<u32>,
    fail_next_batch: Cell<bool>,
    /// Fails every statement (read or write) whose text contains the
    /// string, after letting the given number of them through.
    pub fail_matching: RefCell<Option<(&'static str, u32)>>,
    /// Answers the next read whose text contains the string as the
    /// PostgreSQL adapter answers overload, once.
    pub overload_matching: Cell<Option<&'static str>>,
    /// Fails every read whose text contains the string and whose first
    /// parameter is this text.
    pub fail_read_for: RefCell<Option<(&'static str, String)>>,
    /// Stalls one matching write at the tripwire until the test releases it.
    pub stall_exec_matching: Cell<Option<&'static str>>,
    pub selected_exec: Tripwire,
    /// Stalls one read whose text contains the string, after letting the
    /// given number of such reads through, at the tripwire.
    pub stall_query_matching: Cell<Option<(&'static str, u32)>>,
    pub selected_query: Tripwire,
    /// Stalls one batch with a matching first text parameter.
    pub stall_batch_key: Cell<Option<&'static str>>,
    /// Runs one batch with a statement whose text contains the string,
    /// then answers it with an error: a commit whose reply was lost.
    pub lose_batch_matching: Cell<Option<&'static str>>,
    pub selected_batch: Tripwire,
    /// Runs the given SQL once, just before a read whose text contains
    /// the string, after letting the given number of such reads through:
    /// what another request commits between two reads of this one.
    pub before_matching: RefCell<Option<(&'static str, u32, String)>>,
    /// Fails this many batches, the next ones: a commit that does not
    /// go through while single statements still do.
    pub fail_batches: Cell<u32>,
    /// Answers this many statements, the next ones of any kind, the way
    /// D1 does after a large batch that did not commit ([`OVERLOADED`]).
    pub overloaded: Cell<u32>,
    /// Every call crosses it first.
    pub trip: Tripwire,
    /// Catalogue round trips: every `query`, `exec` and `batch` call.
    pub round_trips: Cell<u32>,
    /// Says the catalogue has no bucket versioning, as D1 does.
    pub no_versioning: Cell<bool>,
}

/// How a publication batch fails: D1 may answer with an error before it
/// wrote anything, or after it committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishFault {
    NotApplied,
    Applied,
    /// Not applied, and the batch after it fails as well.
    Down,
    /// Not applied, and D1 answers the given number of statements after
    /// it, reads included, with [`OVERLOADED`].
    Overloaded(u32),
    /// Run in full and refused by a guard at its end, and then as
    /// `Overloaded`: what D1 did after a large refused batch.
    RefusedOverloaded(u32),
    /// Not applied, answered as the PostgreSQL adapter answers overload.
    PgOverloaded,
}

/// What D1 answers while a database is over its budget of the last ten
/// seconds. A batch that is refused is charged in full, so the first
/// statement after a large one can get this.
pub const OVERLOADED: &str =
    "D1_ERROR: D1 DB is overloaded. Too many resources consumed within a 10 second window.";

impl FailSql {
    fn refused(&self, sql: &str) -> bool {
        let mut rule = self.fail_matching.borrow_mut();
        match rule.as_mut() {
            Some((text, pass)) if sql.contains(*text) => {
                let refuse = *pass == 0;
                *pass = pass.saturating_sub(1);
                refuse
            }
            _ => false,
        }
    }

    /// Commits what was set to happen before this read, if it is the one.
    fn interleave(&self, sql: &str) {
        let mut rule = self.before_matching.borrow_mut();
        let due = match rule.as_mut() {
            Some((text, pass, _)) if sql.contains(*text) => {
                let due = *pass == 0;
                *pass = pass.saturating_sub(1);
                due
            }
            _ => false,
        };
        if due {
            let (_, _, other) = rule.take().unwrap();
            self.inner.fixture_script(&other).unwrap();
        }
    }

    /// Whether this statement is one of those answered "overloaded".
    fn over_budget(&self) -> Result<()> {
        match self.overloaded.get() {
            0 => Ok(()),
            n => {
                self.overloaded.set(n - 1);
                Err(BridgeError::Sql(OVERLOADED.into()))
            }
        }
    }
}

impl std::ops::Deref for FailSql {
    type Target = RusqliteSql;
    fn deref(&self) -> &RusqliteSql {
        self.inner.sqlite()
    }
}

impl Sql for FailSql {
    fn is_frozen(&self) -> bool {
        self.frozen.get()
    }

    fn supports_bucket_versioning(&self) -> bool {
        !self.no_versioning.get()
    }

    fn dialect(&self) -> Dialect {
        self.inner.dialect()
    }

    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        self.round_trips.set(self.round_trips.get() + 1);
        if sql.contains("FROM bucket_cors") || sql.contains("JOIN bucket_cors") {
            self.cors_queries.set(self.cors_queries.get() + 1);
        }
        if self.frozen.get() {
            // Some writes use query for RETURNING, not exec or batch.
            let readonly = match &self.inner {
                TestSql::Sqlite(db) => db
                    .with_conn(|conn| conn.prepare(sql).map(|stmt| stmt.readonly()))
                    .map_err(|e| BridgeError::Sql(e.to_string()))?,
                #[cfg(feature = "testkit-pg")]
                TestSql::Postgres(_) => velmora_bridge::pg::is_postgres_read_only(sql),
            };
            if !readonly {
                self.frozen_write_attempts
                    .set(self.frozen_write_attempts.get() + 1);
                return Err(BridgeError::Sql("catalog: frozen".into()));
            }
        }
        self.over_budget()?;
        if self.refused(sql) {
            return Err(BridgeError::Sql("database down".into()));
        }
        if self
            .overload_matching
            .get()
            .is_some_and(|t| sql.contains(t))
        {
            self.overload_matching.set(None);
            return Err(BridgeError::Sql("pg: overloaded".into()));
        }
        let failed = matches!(
            (self.fail_read_for.borrow().as_ref(), params.first()),
            (Some((text, key)), Some(SqlValue::Text(first))) if sql.contains(*text) && first == key
        );
        if failed {
            return Err(BridgeError::Sql("database down".into()));
        }
        self.interleave(sql);
        let call = self.trip.guard(sql_down, self.inner.query(sql, params));
        if let Some((text, pass)) = self.stall_query_matching.get() {
            if sql.contains(text) {
                if pass == 0 {
                    self.stall_query_matching.set(None);
                    self.selected_query.arm(0, Trip::Stall);
                    return self.selected_query.guard(sql_down, call).await;
                }
                self.stall_query_matching.set(Some((text, pass - 1)));
            }
        }
        let rows = call.await?;
        if sql.starts_with("SELECT key, id, initiated_at FROM uploads") {
            self.upload_listing_rows
                .set(self.upload_listing_rows.get() + rows.len());
        }
        Ok(rows)
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        self.round_trips.set(self.round_trips.get() + 1);
        if self.frozen.get() {
            self.frozen_write_attempts
                .set(self.frozen_write_attempts.get() + 1);
            return Err(BridgeError::Sql("catalog: frozen".into()));
        }
        self.over_budget()?;
        if self.fail_writes.get() || self.refused(sql) {
            return Err(BridgeError::Sql("database down".into()));
        }
        let call = self.trip.guard(sql_down, self.inner.exec(sql, params));
        if self
            .stall_exec_matching
            .get()
            .is_some_and(|text| sql.contains(text))
        {
            self.stall_exec_matching.set(None);
            self.selected_exec.arm(0, Trip::Stall);
            return self.selected_exec.guard(sql_down, call).await;
        }
        call.await
    }
    async fn batch(&self, mut stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        self.round_trips.set(self.round_trips.get() + 1);
        if self.frozen.get() && !stmts.is_empty() {
            self.frozen_write_attempts
                .set(self.frozen_write_attempts.get() + 1);
            return Err(BridgeError::Sql("catalog: frozen".into()));
        }
        self.over_budget()?;
        if self.fail_writes.get() {
            return Err(BridgeError::Sql("database down".into()));
        }
        if self.fail_batches.get() > 0 {
            self.fail_batches.set(self.fail_batches.get() - 1);
            return Err(BridgeError::Sql("database down".into()));
        }
        if self.fail_next_batch.take() {
            return Err(BridgeError::Sql("no answer".into()));
        }
        let publishes = stmts
            .iter()
            .any(|(sql, _)| sql.starts_with("INSERT INTO generations"));
        if publishes {
            match self.fail_publish.take() {
                Some(PublishFault::NotApplied) => {
                    return Err(BridgeError::Sql("no answer".into()));
                }
                Some(PublishFault::Down) => {
                    self.fail_next_batch.set(true);
                    return Err(BridgeError::Sql("no answer".into()));
                }
                Some(PublishFault::Applied) => {
                    self.inner.batch(stmts).await?;
                    return Err(BridgeError::Sql("no answer".into()));
                }
                Some(PublishFault::Overloaded(n)) => {
                    self.overloaded.set(n);
                    return Err(BridgeError::Sql("no answer".into()));
                }
                Some(PublishFault::RefusedOverloaded(n)) => {
                    self.overloaded.set(n);
                    stmts.push(("INSERT INTO tx_guard(ok) VALUES (0)", vec![]));
                    return self.inner.fixture_batch(stmts).await;
                }
                Some(PublishFault::PgOverloaded) => {
                    return Err(BridgeError::Sql("pg: overloaded".into()));
                }
                None => {}
            }
            let refuse = self.refuse_publishes.get();
            if refuse > 0 {
                // Run in full and refused by a guard at its end.
                self.refuse_publishes.set(refuse - 1);
                stmts.push(("INSERT INTO tx_guard(ok) VALUES (0)", vec![]));
                return self.inner.batch(stmts).await;
            }
        }
        let lose = self
            .lose_batch_matching
            .get()
            .is_some_and(|text| stmts.iter().any(|(sql, _)| sql.contains(text)));
        if lose {
            self.lose_batch_matching.set(None);
            self.inner.batch(stmts).await?;
            return Err(BridgeError::Sql("no answer".into()));
        }
        let stall = self.stall_batch_key.get().is_some_and(|key| {
            stmts.iter().any(
                |(_, params)| matches!(params.first(), Some(SqlValue::Text(found)) if found == key),
            )
        });
        let call = self.trip.guard(sql_down, self.inner.batch(stmts));
        if stall {
            self.stall_batch_key.set(None);
            self.selected_batch.arm(0, Trip::Stall);
            return self.selected_batch.guard(sql_down, call).await;
        }
        call.await
    }
}

// ---------------------------------------------------------------------------
// Rig
// ---------------------------------------------------------------------------

pub fn config(providers: Vec<ProviderConfig>) -> BridgeConfig {
    BridgeConfig {
        environment: Environment::Dev,
        s3_host: HOST.to_string(),
        s3_hosts: Vec::new(),
        region: REGION.to_string(),
        max_extent_bytes: 16 * 1024 * 1024,
        max_put_bytes: 16 * 1024 * 1024,
        max_object_bytes: velmora_bridge::config::MAX_OBJECT_BYTES_LIMIT,
        slice_bytes: 8 * 1024 * 1024,
        multipart_slice_bytes: 8 * 1024 * 1024,
        max_object_extents: 10_000,
        intent_sweep: false,
        gc_orphans: false,
        defer_part_stamps: false,
        records: velmora_bridge::recovery::Layout::flat(),
        replay_read_ahead: false,
        packed_plans: false,
        parity: false,
        required_backbones: 1,
        safety_min_age_secs: 0,
        release_at_verify: false,
        verify_delay_secs: 30,
        post_sockets: 4,
        post_batch_size: 1,
        cold_sockets: 4,
        propagation_grace_secs: 21_600,
        newsgroups: vec!["alt.binaries.test".to_string()],
        kek_active: 1,
        inflight_budget_bytes: 48 * 1024 * 1024,
        job_budget_bytes: 48 * 1024 * 1024,
        gc_mode: GcMode::Disposable,
        hot_cap_bytes: velmora_bridge::config::DEFAULT_HOT_CAP_BYTES,
        hot_ctl: Default::default(),
        maintenance: Maintenance::Off,
        server_side_copy: true,
        get_fanout_bytes: None,
        grant_refusal_reasons: false,
        catalogue_id: "main".to_string(),
        dev_trust_http: false,
        verify: Default::default(),
        scrub: Default::default(),
        eviction_paused: false,
        cold_fill: velmora_bridge::config::ColdFill::Always,
        providers,
        admin_token: Secret::new("admin-token-fixture-admin-token-fixture".to_string()),
        admin_read_token: None,
        admin_host: None,
        metrics_sample: 10,
    }
}

pub struct Rig<N: NntpConnector + 'static = NoNntp> {
    pub bridge: Rc<TestBridge<N>>,
}

pub fn rig() -> Rig {
    rig_with(NoNntp, config(Vec::new()))
}

pub fn rig_with<N: NntpConnector + 'static>(nntp: N, cfg: BridgeConfig) -> Rig<N> {
    let budget = ByteBudget::new(cfg.inflight_budget_bytes);
    rig_with_budget(nntp, cfg, budget)
}

/// A rig whose byte budget is `budget` (for example one with a sleeper).
pub fn rig_with_budget<N: NntpConnector + 'static>(
    nntp: N,
    cfg: BridgeConfig,
    budget: ByteBudget,
) -> Rig<N> {
    rig_on(
        nntp,
        cfg,
        budget,
        TestSql::Sqlite(Box::new(RusqliteSql::with_schema().unwrap())),
        true,
    )
}

pub fn rig_selected() -> Rig {
    rig_with_selected(NoNntp, config(Vec::new()))
}

pub fn rig_with_selected<N: NntpConnector + 'static>(nntp: N, cfg: BridgeConfig) -> Rig<N> {
    let budget = ByteBudget::new(cfg.inflight_budget_bytes);
    rig_with_budget_selected(nntp, cfg, budget)
}

pub fn rig_with_budget_selected<N: NntpConnector + 'static>(
    nntp: N,
    cfg: BridgeConfig,
    budget: ByteBudget,
) -> Rig<N> {
    rig_on(nntp, cfg, budget, TestSql::with_schema().unwrap(), true)
}

/// A selected-backend rig deployed with `BUCKET_VERSIONING` off.
pub fn rig_selected_without_versioning_puts() -> Rig {
    let cfg = config(Vec::new());
    let budget = ByteBudget::new(cfg.inflight_budget_bytes);
    rig_on(NoNntp, cfg, budget, TestSql::with_schema().unwrap(), false)
}

fn rig_on<N: NntpConnector + 'static>(
    nntp: N,
    cfg: BridgeConfig,
    budget: ByteBudget,
    db: TestSql,
    versioning_puts: bool,
) -> Rig<N> {
    // One wire over the safety store and the database: a request is a
    // single sequence of calls to the two.
    let trip = Tripwire::default();
    let mut catalog = SqlCatalog::new(FailSql {
        trip: trip.clone(),
        inner: db,
        cors_queries: Cell::new(0),
        upload_listing_rows: Cell::new(0),
        fail_writes: Cell::new(false),
        frozen: Cell::new(false),
        frozen_write_attempts: Cell::new(0),
        fail_publish: Cell::new(None),
        refuse_publishes: Cell::new(0),
        fail_next_batch: Cell::new(false),
        fail_matching: RefCell::new(None),
        overload_matching: Cell::new(None),
        fail_read_for: RefCell::new(None),
        stall_exec_matching: Cell::new(None),
        selected_exec: Tripwire::default(),
        stall_query_matching: Cell::new(None),
        selected_query: Tripwire::default(),
        stall_batch_key: Cell::new(None),
        lose_batch_matching: Cell::new(None),
        selected_batch: Tripwire::default(),
        before_matching: RefCell::new(None),
        fail_batches: Cell::new(0),
        overloaded: Cell::new(0),
        round_trips: Cell::new(0),
        no_versioning: Cell::new(false),
    });
    if versioning_puts {
        catalog.enable_bucket_versioning().unwrap();
    }
    Rig {
        bridge: Rc::new(Bridge {
            catalog,
            safety: Blobs {
                trip,
                ..Blobs::default()
            },
            cache: Blobs::default(),
            nntp,
            jobs: Jobs::default(),
            kek: TestKek::new(),
            clock: FixedClock::new(T0),
            budget,
            cfg,
        }),
    }
}

impl<N: NntpConnector + 'static> Rig<N> {
    /// Creates a bucket with a fresh data key, owned by [`LEGACY_OWNER`].
    pub async fn bucket(&self, name: &str, disposable: bool) -> Bucket {
        self.bucket_owned(name, disposable, LEGACY_OWNER).await
    }

    /// [`Self::bucket`] with another `owner`.
    pub async fn bucket_owned(&self, name: &str, disposable: bool, owner: &str) -> Bucket {
        let mut rng = SystemRng;
        let seed = sha256(name.as_bytes());
        let id = BucketId::mint(seed[..8].try_into().unwrap());
        let bdk = DataKey::generate(&mut rng).unwrap();
        let (kek_version, wrapped) = wrap_bdk(&self.bridge.kek, &id, &bdk, &mut rng).unwrap();
        let bucket = Bucket {
            id,
            name: name.to_string(),
            owner: owner.to_string(),
            bdk_wrapped: wrapped.to_vec(),
            kek_version,
            disposable,
            created_at: T0,
        };
        assert_eq!(
            self.bridge.catalog.create_bucket(&bucket).await.unwrap(),
            Guard::Applied(())
        );
        bucket
    }

    /// Stores an access key of [`LEGACY_OWNER`] and returns its signer.
    pub async fn key(&self, akid: &str, secret: &str, status: KeyStatus) -> Signer {
        self.key_of(akid, secret, status, LEGACY_OWNER).await
    }

    /// [`Self::key`] with another `principal`.
    pub async fn key_of(
        &self,
        akid: &str,
        secret: &str,
        status: KeyStatus,
        principal: &str,
    ) -> Signer {
        let (kek_version, secret_wrapped) =
            wrap_secret(&self.bridge.kek, akid, secret.as_bytes(), &mut SystemRng).unwrap();
        self.bridge
            .catalog
            .create_access_key(&AccessKeyRow {
                access_key_id: akid.to_string(),
                principal: principal.to_string(),
                secret_wrapped,
                kek_version,
                status,
                created_at: T0,
            })
            .await
            .unwrap();
        Signer::new(akid, secret)
    }

    pub async fn grant(&self, akid: &str, bucket: &Bucket, perm: Perm) {
        self.bridge
            .catalog
            .put_grant(akid, &bucket.id, perm)
            .await
            .unwrap();
    }

    /// One disposable bucket and one read-write key on it.
    pub async fn standard(&self, bucket: &str) -> (Bucket, Signer) {
        let b = self.bucket(bucket, true).await;
        let signer = self.key(AKID, secret(), KeyStatus::Active).await;
        self.grant(AKID, &b, Perm::Rw).await;
        (b, signer)
    }

    pub fn now(&self) -> UnixMs {
        self.bridge.clock.now()
    }

    /// The wire over the safety store and the database.
    pub fn trip(&self) -> &Tripwire {
        &self.bridge.safety.trip
    }

    pub async fn send(&self, req: Req) -> Resp {
        let resp = Rc::clone(&self.bridge).handle(req.into_request()).await;
        Resp::collect(resp).await
    }

    /// Signs with `signer` at the rig's clock and sends.
    pub async fn call(
        &self,
        signer: &Signer,
        method: Method,
        raw_path: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Resp {
        self.send(signer.sign(self.now(), method, raw_path, query, headers, body.to_vec()))
            .await
    }

    pub async fn put(&self, signer: &Signer, bucket: &str, key: &str, body: &[u8]) -> Resp {
        self.call(signer, Method::Put, &path(bucket, key), &[], &[], body)
            .await
    }

    pub async fn head(&self, signer: &Signer, bucket: &str, key: &str) -> Resp {
        self.call(signer, Method::Head, &path(bucket, key), &[], &[], b"")
            .await
    }

    /// Sends `req` with a body that records whether it was ever polled.
    pub async fn send_watched(&self, req: Req) -> (Resp, bool) {
        let polled = Rc::new(Cell::new(false));
        let flag = Rc::clone(&polled);
        let declared_len = req
            .headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .and_then(|(_, v)| v.parse().ok());
        let body = req.body;
        let request = S3Request {
            method: req.method,
            raw_target: req.target,
            headers: req.headers,
            body: Body::Stream {
                declared_len,
                stream: stream::once(async move {
                    flag.set(true);
                    Ok(body)
                })
                .boxed_local(),
            },
        };
        let resp = Rc::clone(&self.bridge).handle(request).await;
        (Resp::collect(resp).await, polled.get())
    }

    /// The live generation and extents of a key, straight from the
    /// catalogue.
    pub async fn live(
        &self,
        bucket: &Bucket,
        key: &str,
    ) -> Option<(GenerationRow, Vec<ExtentRow>)> {
        self.bridge
            .catalog
            .live_object(&bucket.id, key)
            .await
            .unwrap()
    }

    /// Catalogue round trips made so far (`query`, `exec` and `batch`).
    pub fn round_trips(&self) -> u32 {
        self.bridge.catalog.sql.round_trips.get()
    }

    /// Rows in a catalogue table.
    pub fn count(&self, table: &str) -> i64 {
        let rows = self
            .bridge
            .catalog
            .sql
            .inner
            .fixture_query_now(&format!("SELECT COUNT(*) FROM {table}"), &[])
            .unwrap();
        let [SqlValue::Int(count)] = rows[0].as_slice() else {
            panic!("expected an integer count")
        };
        *count
    }
}

// ---------------------------------------------------------------------------
/// Arms an isolated replay fixture. Use the actual D1 runbook statement
/// on SQLite and the same row transition on the PostgreSQL baseline.
pub fn arm_restore_fixture(rig: &Rig) {
    const SQLITE: &str = include_str!("../../../../workers/s3-bridge/ops/restore-arm.sql");
    const PG: &str = "DO $$ BEGIN \
        IF to_regclass(current_schema() || '._velmora_import_incomplete') IS NOT NULL THEN \
            RAISE EXCEPTION 'fixture import incomplete'; END IF; END $$; \
        INSERT INTO restore_state(id,state,since_ms,started_at) VALUES (1,'replaying',-1,0) \
        ON CONFLICT(id) DO UPDATE SET \
          since_ms = CASE WHEN restore_state.state = 'complete' THEN -1 ELSE restore_state.since_ms END, \
          state = 'replaying', started_at = restore_state.started_at + 1, finished_at = NULL, \
          reached_phase = NULL, reached_after = NULL, reached_extent = NULL";
    let db = &rig.bridge.catalog.sql.inner;
    db.fixture_script(db.fixture(SQLITE, PG)).unwrap();
}

// ---------------------------------------------------------------------------
// SigV4 header signing (independent of the server's verifier)
// ---------------------------------------------------------------------------

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Deterministic bytes that do not repeat on a chunk boundary.
pub fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[seed as usize % 4] ^ seed)
        .collect()
}

/// Percent-encodes everything outside the RFC 3986 unreserved set
/// (uppercase hex); `/` is kept in paths.
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `/bucket/key` with the key percent-encoded as SDKs send it.
pub fn path(bucket: &str, key: &str) -> String {
    format!("/{bucket}/{}", uri_encode(key, true))
}

/// Days since 1970-01-01 to (year, month, day).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// A presigned GET of `raw_path`, signed at `now` and valid for an hour.
pub fn presign(signer: &Signer, now: UnixMs, raw_path: &str) -> Req {
    presign_for(signer, now, raw_path, HOST)
}

/// [`presign`] for another host: the URL is signed for, and sent to, `host`.
pub fn presign_for(signer: &Signer, now: UnixMs, raw_path: &str, host: &str) -> Req {
    presign_request(signer, now, Method::Get, raw_path, &[], host)
}

/// A presigned `method` of `raw_path` with the extra (decoded) query
/// pairs `extra`, signed at `now` for `host` and valid for an hour. The
/// payload is unsigned, as a browser upload sends it.
pub fn presign_request(
    signer: &Signer,
    now: UnixMs,
    method: Method,
    raw_path: &str,
    extra: &[(&str, &str)],
    host: &str,
) -> Req {
    presign_request_for_ttl(signer, now, method, raw_path, extra, host, 3600)
}

pub fn presign_request_for_ttl(
    signer: &Signer,
    now: UnixMs,
    method: Method,
    raw_path: &str,
    extra: &[(&str, &str)],
    host: &str,
    expires_s: u32,
) -> Req {
    let (stamp, scope, key) = signer.scope(now);
    let credential = format!("{}/{scope}", signer.akid);
    let expires = expires_s.to_string();
    let mut q: Vec<(String, String)> = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", credential.as_str()),
        ("X-Amz-Date", stamp.as_str()),
        ("X-Amz-Expires", expires.as_str()),
        ("X-Amz-SignedHeaders", "host"),
    ]
    .iter()
    .chain(extra)
    .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
    .collect();
    q.sort();
    let query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let verb = match method {
        Method::Get => "GET",
        Method::Put => "PUT",
        Method::Post => "POST",
        Method::Delete => "DELETE",
        Method::Head => "HEAD",
        _ => panic!("presign_request: unsupported method"),
    };
    let canonical = format!("{verb}\n{raw_path}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&sha256(canonical.as_bytes()))
    );
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    Req {
        method,
        target: format!("{raw_path}?{query}&X-Amz-Signature={signature}"),
        headers: vec![("host".to_string(), host.to_string())],
        body: Vec::new(),
    }
}

#[derive(Clone)]
pub struct Signer {
    pub akid: String,
    pub secret: String,
    pub region: String,
}

/// One request before it is handed to the bridge.
pub struct Req {
    pub method: Method,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn set_header(&mut self, name: &str, value: &str) {
        self.headers.retain(|(n, _)| n != name);
        self.headers.push((name.to_string(), value.to_string()));
    }

    pub fn into_request(self) -> S3Request {
        let declared_len = self
            .headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .and_then(|(_, v)| v.parse().ok());
        let body = if self.body.is_empty() && declared_len.is_none() {
            Body::Empty
        } else {
            Body::Stream {
                declared_len,
                stream: stream::iter(
                    self.body
                        .chunks(64 * 1024)
                        .map(|c| Ok(c.to_vec()))
                        .collect::<Vec<_>>(),
                )
                .boxed_local(),
            }
        };
        S3Request {
            method: self.method,
            raw_target: self.target,
            headers: self.headers,
            body,
        }
    }
}

impl Signer {
    pub fn new(akid: &str, secret: &str) -> Self {
        Signer {
            akid: akid.to_string(),
            secret: secret.to_string(),
            region: REGION.to_string(),
        }
    }

    /// Header-signs `method raw_path?query`. `raw_path` is sent and signed
    /// exactly as given; query pairs are given decoded. Every header in
    /// `extra` is signed. PUT always declares its length.
    pub fn sign(
        &self,
        now: UnixMs,
        method: Method,
        raw_path: &str,
        query: &[(&str, &str)],
        extra: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Req {
        self.sign_as(now, method, raw_path, query, extra, body, None)
            .0
    }

    /// The timestamp, the credential scope and the signing key at `now`:
    /// what a chunk-signature chain is built from.
    pub fn scope(&self, now: UnixMs) -> (String, String, Vec<u8>) {
        let secs = now.0.div_euclid(1000);
        let (y, mo, d) = civil(secs.div_euclid(86_400));
        let t = secs.rem_euclid(86_400);
        let date = format!("{y:04}{mo:02}{d:02}");
        let stamp = format!("{date}T{:02}{:02}{:02}Z", t / 3600, t % 3600 / 60, t % 60);
        let mut key = hmac(format!("AWS4{}", self.secret).as_bytes(), date.as_bytes());
        for part in [self.region.as_str(), "s3", "aws4_request"] {
            key = hmac(&key, part.as_bytes());
        }
        (
            stamp,
            format!("{date}/{}/s3/aws4_request", self.region),
            key,
        )
    }

    /// [`Self::sign`] with an explicit `x-amz-content-sha256`
    /// (`UNSIGNED-PAYLOAD` or a `STREAMING-*` value): the body is not
    /// hashed and no `Content-Length` is added. Returns the request and
    /// its signature, the seed of a chunk-signature chain.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_as(
        &self,
        now: UnixMs,
        method: Method,
        raw_path: &str,
        query: &[(&str, &str)],
        extra: &[(&str, &str)],
        body: Vec<u8>,
        payload: Option<&str>,
    ) -> (Req, String) {
        let mut q: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
            .collect();
        q.sort();
        let canonical_query = q
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        let target = if q.is_empty() {
            raw_path.to_string()
        } else {
            format!("{raw_path}?{canonical_query}")
        };

        let (stamp, scope, key) = self.scope(now);
        let explicit = payload.is_some();
        let payload = payload.map_or_else(|| hex(&sha256(&body)), str::to_string);
        let mut signed: BTreeMap<String, String> = BTreeMap::new();
        signed.insert("host".into(), HOST.into());
        signed.insert("x-amz-content-sha256".into(), payload.clone());
        signed.insert("x-amz-date".into(), stamp.clone());
        for (k, v) in extra {
            signed.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }
        let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let names = signed.keys().cloned().collect::<Vec<_>>().join(";");
        let canonical = format!(
            "{}\n{raw_path}\n{canonical_query}\n{canonical_headers}\n{names}\n{payload}",
            method.as_str()
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
            hex(&sha256(canonical.as_bytes()))
        );
        let signature = hex(&hmac(&key, to_sign.as_bytes()));

        let mut headers: Vec<(String, String)> = signed.into_iter().collect();
        headers.push((
            "authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
                self.akid
            ),
        ));
        if !explicit && (method == Method::Put || !body.is_empty()) {
            headers.push(("content-length".into(), body.len().to_string()));
        }
        (
            Req {
                method,
                target,
                headers,
                body,
            },
            signature,
        )
    }

    /// A signed aws-chunked body chained from `seed` (the signature of
    /// its request), with an optional signed trailer.
    pub fn signed_chunks(
        &self,
        now: UnixMs,
        seed: &str,
        data: &[u8],
        chunk: usize,
        trailer: Option<(&str, String)>,
    ) -> Vec<u8> {
        let (stamp, scope, key) = self.scope(now);
        let empty = hex(&sha256(b""));
        let mut previous = seed.to_owned();
        let mut out = Vec::with_capacity(data.len() + data.len() / chunk * 96 + 512);
        for c in data.chunks(chunk).chain([&b""[..]]) {
            let sts = format!(
                "AWS4-HMAC-SHA256-PAYLOAD\n{stamp}\n{scope}\n{previous}\n{empty}\n{}",
                hex(&sha256(c))
            );
            previous = hex(&hmac(&key, sts.as_bytes()));
            out.extend_from_slice(
                format!("{:x};chunk-signature={previous}\r\n", c.len()).as_bytes(),
            );
            if !c.is_empty() {
                out.extend_from_slice(c);
                out.extend_from_slice(b"\r\n");
            }
        }
        if let Some((name, value)) = trailer {
            let sts = format!(
                "AWS4-HMAC-SHA256-TRAILER\n{stamp}\n{scope}\n{previous}\n{}",
                hex(&sha256(format!("{name}:{value}\n").as_bytes()))
            );
            let sig = hex(&hmac(&key, sts.as_bytes()));
            out.extend_from_slice(
                format!("{name}:{value}\r\nx-amz-trailer-signature:{sig}\r\n").as_bytes(),
            );
        }
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// An unsigned aws-chunked body, the way aws-cli sends it. `trailer` is
/// one `name:value` line, or empty.
pub fn unsigned_chunks(data: &[u8], chunk: usize, trailer: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / chunk * 16 + 256);
    for c in data.chunks(chunk) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n");
    if !trailer.is_empty() {
        out.extend_from_slice(format!("{trailer}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// CRC-32C of `data`, base64: the value of `x-amz-checksum-crc32c`.
pub fn crc32c_b64(data: &[u8]) -> String {
    use base64::Engine as _;
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut c = !0u32;
    for b in data {
        c = table[((c ^ u32::from(*b)) & 0xff) as usize] ^ (c >> 8);
    }
    base64::engine::general_purpose::STANDARD.encode((!c).to_be_bytes())
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Set when a streamed body ended with an error.
    pub stream_error: Option<String>,
}

impl Resp {
    pub async fn collect(resp: S3Response) -> Resp {
        let mut body = Vec::new();
        let mut stream_error = None;
        match resp.body {
            RespBody::Empty => {}
            RespBody::Bytes(b) => body = b,
            // The buffered form: the document once it is done.
            RespBody::Deferred(d) => match d.settle(Box::pin(std::future::pending())).await {
                Ok(doc) => body = doc,
                Err(_) => unreachable!("the window never elapses"),
            },
            RespBody::Stream(mut s) => {
                while let Some(item) = s.next().await {
                    match item {
                        Ok(chunk) => body.extend_from_slice(&chunk),
                        Err(e) => {
                            stream_error = Some(e.to_string());
                            break;
                        }
                    }
                }
            }
            RespBody::Fanout(_) => panic!("a body in sub-ranges is collected by its own test"),
        }
        Resp {
            status: resp.status,
            headers: resp.headers,
            body,
            stream_error,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The `<Code>` of an S3 error body.
    pub fn code(&self) -> String {
        self.values("Code").into_iter().next().unwrap_or_default()
    }

    /// The `<Message>` of an S3 error body.
    pub fn message(&self) -> String {
        self.values("Message")
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    /// The text of every `<tag>…</tag>` in the body, in order.
    pub fn values(&self, tag: &str) -> Vec<String> {
        let text = self.text();
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        let mut out = Vec::new();
        let mut rest = text.as_str();
        while let Some(i) = rest.find(&open) {
            rest = &rest[i + open.len()..];
            let Some(j) = rest.find(&close) else { break };
            out.push(rest[..j].to_string());
            rest = &rest[j + close.len()..];
        }
        out
    }

    #[track_caller]
    pub fn expect(&self, status: u16) -> &Self {
        assert_eq!(self.status, status, "body: {}", self.text());
        self
    }

    #[track_caller]
    pub fn expect_error(&self, status: u16, code: &str) -> &Self {
        assert_eq!(
            (self.status, self.code().as_str()),
            (status, code),
            "body: {}",
            self.text()
        );
        self
    }

    /// The answer to a write while the catalogue is being restored. It
    /// does not say that an object cannot be read: no object was read.
    #[track_caller]
    pub fn expect_writes_refused(&self) -> &Self {
        self.expect_error(503, "ServiceUnavailable");
        assert_eq!(
            self.message(),
            "Writes are refused until the catalogue has been restored. Please try again later."
        );
        assert_eq!(self.header("retry-after"), Some("30"));
        self
    }
}
