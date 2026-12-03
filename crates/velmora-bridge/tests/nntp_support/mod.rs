//! Shared rig for the NNTP stage tests: the in-process fake server, a TCP
//! connector that counts live sessions, and a small in-memory `Catalog`
//! that models leases, article plans, verifications and provider permits.
//!
//! The in-memory catalogue exists so the stages are tested against the
//! `Catalog` trait alone; the SQL catalogue has its own tests.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use velmora::article::assemble_article;
use velmora::media::{FileKey, Profile, Sealer};
use velmora::nntp::{NntpClient, NntpConfig, PostOutcome};
use velmora::rng::SystemRng;
use velmora::transports::NativeTlsTransport;
use velmora::yenc::{encode_segment, SegmentParams};
use velmora_bridge::config::{Environment, GcMode, Maintenance};
use velmora_bridge::ingress::ByteBudget;
use velmora_bridge::recovery::Recorded;
use velmora_bridge::testkit::{FakeJobs, FixedClock, MemBlobStore, TestKek};
use velmora_bridge::*;
use velmora_test_nntp::{ServerConfig, TestNntpServer, UserConfig};

pub const T0: UnixMs = UnixMs(1_800_000_000_000);
/// Real-time budget for test interleavings involving the fake server.
pub const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
pub use velmora_bridge::LEASE_SECS;

thread_local! {
    /// What the job did, in the order it began: `connect`, `post`,
    /// `plan` (the plan stored in the catalogue) and `acquire` (a slot
    /// asked for). One log per test thread.
    static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

thread_local! {
    /// Every POST as it is sent: the provider and the Message-ID, with
    /// angle brackets.
    static POST_STARTS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    /// Asked before a POST is sent, with its provider and Message-ID: a
    /// flag returned here holds the POST back until it is set.
    static BEFORE_POST: RefCell<Option<BeforePost>> = const { RefCell::new(None) };
    static BEFORE_BODY: RefCell<Option<BeforeBody>> = const { RefCell::new(None) };
}

type BeforePost = Box<dyn FnMut(&str, &str) -> Option<Rc<Cell<bool>>>>;
type BodyWait = futures_util::future::LocalBoxFuture<'static, ()>;
type BeforeBody = Box<dyn FnMut(&str, &str) -> Option<BodyWait>>;

/// The POSTs sent so far in this test: provider and `<Message-ID>`.
pub fn post_starts() -> Vec<(String, String)> {
    POST_STARTS.with(|s| s.borrow().clone())
}

/// Runs `gate` before each POST of this test is sent; a flag it returns
/// holds that POST back until the flag is set.
pub fn before_post(gate: impl FnMut(&str, &str) -> Option<Rc<Cell<bool>>> + 'static) {
    BEFORE_POST.with(|g| *g.borrow_mut() = Some(Box::new(gate)));
}

/// Runs `gate` before each BODY of this test; awaits any future it returns.
pub fn before_body(gate: impl FnMut(&str, &str) -> Option<BodyWait> + 'static) {
    BEFORE_BODY.with(|g| *g.borrow_mut() = Some(Box::new(gate)));
}

fn bracketed(message_id: &str) -> String {
    format!(
        "<{}>",
        message_id.trim_start_matches('<').trim_end_matches('>')
    )
}

pub fn note_event(event: &'static str) {
    EVENTS.with(|e| e.borrow_mut().push(event));
}

/// The events of this test so far.
pub fn events() -> Vec<&'static str> {
    EVENTS.with(|e| e.borrow().clone())
}
pub const USER: &str = "testuser";
pub const PASS: &str = "testpass";

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// ---------------------------------------------------------------------------
// Connector
// ---------------------------------------------------------------------------

/// Dials the provider's host and port in plaintext and counts sessions.
#[derive(Default)]
pub struct TcpConnector {
    live: Rc<Cell<u32>>,
    peak: Rc<Cell<u32>>,
    connects: Cell<u32>,
    /// The provider of every session opened, in order.
    opened: RefCell<Vec<String>>,
    /// The provider of every connect tried, in order.
    dialed: RefCell<Vec<String>>,
    slow: Rc<RefCell<Option<Slow>>>,
    park: Rc<RefCell<Option<Rc<Cell<bool>>>>>,
    pub pipeline_bodies: Cell<bool>,
    /// Every pipeline of full reads is refused with `502` before it sends
    /// a command.
    pub break_pipelines: Cell<bool>,
}

/// Calls that take time on the test clock, and when each one started.
struct Slow {
    clock: FixedClock,
    ms: i64,
    calls: Vec<(&'static str, UnixMs)>,
    /// Only this many calls take `ms`; the ones after take no time.
    /// `None` = all of them.
    budget: Option<usize>,
}

fn begin(slow: &RefCell<Option<Slow>>, what: &'static str) {
    if let Some(slow) = slow.borrow_mut().as_mut() {
        slow.calls.push((what, slow.clock.now()));
    }
}

fn end(slow: &RefCell<Option<Slow>>) {
    if let Some(slow) = slow.borrow().as_ref() {
        if slow.budget.is_none_or(|n| slow.calls.len() <= n) {
            slow.clock.advance_ms(slow.ms);
        }
    }
}

impl TcpConnector {
    /// From now on every connect, lookup, read and POST takes `ms` on
    /// `clock`.
    pub fn slow(&self, clock: &FixedClock, ms: i64) {
        *self.slow.borrow_mut() = Some(Slow {
            clock: clock.clone(),
            ms,
            calls: Vec::new(),
            budget: None,
        });
    }
    /// As [`Self::slow`] for the next `calls` calls only: the ones after
    /// them take no time, so they end in the millisecond the last slow
    /// one ended.
    pub fn slow_for(&self, clock: &FixedClock, ms: i64, calls: usize) {
        self.slow(clock, ms);
        if let Some(slow) = self.slow.borrow_mut().as_mut() {
            slow.budget = Some(calls);
        }
    }
    /// The next POST to be answered does not return to the job until the
    /// flag is set: the call stays in flight for as long as a test wants.
    pub fn park_next_post(&self) -> Rc<Cell<bool>> {
        let release = Rc::new(Cell::new(false));
        *self.park.borrow_mut() = Some(Rc::clone(&release));
        release
    }
    /// The slow calls so far: what, and the time each started.
    pub fn calls(&self) -> Vec<(&'static str, UnixMs)> {
        let slow = self.slow.borrow();
        slow.as_ref().map(|s| s.calls.clone()).unwrap_or_default()
    }
    /// Most sessions ever open at once.
    pub fn peak(&self) -> u32 {
        self.peak.get()
    }
    pub fn live(&self) -> u32 {
        self.live.get()
    }
    /// Sessions opened so far.
    pub fn connects(&self) -> u32 {
        self.connects.get()
    }
    /// Sessions opened so far on provider `id`.
    pub fn connects_to(&self, id: &str) -> usize {
        self.opened.borrow().iter().filter(|p| *p == id).count()
    }
    /// Connects tried so far on provider `id`, counted before the dial:
    /// those the provider refused too.
    pub fn dials_to(&self, id: &str) -> usize {
        self.dialed.borrow().iter().filter(|p| *p == id).count()
    }
}

pub fn nntp_config(host: &str, port: u16, user: &str, pass: &str) -> NntpConfig {
    NntpConfig {
        host: host.to_string(),
        port,
        tls: false,
        allow_insecure_plaintext: true,
        username: Some(user.to_string()),
        password: Some(pass.to_string()),
        timeout: Duration::from_secs(5),
        max_article_bytes: 1024 * 1024,
        ..NntpConfig::default()
    }
}

pub async fn dial(cfg: &NntpConfig) -> Result<NntpClient<NativeTlsTransport>> {
    let transport = velmora::transports::tokio_tls::connect(cfg)
        .await
        .map_err(velmora::Error::Io)?;
    Ok(NntpClient::connect(transport, cfg).await?)
}

pub struct CountedSession {
    provider: String,
    inner: Option<NntpClient<NativeTlsTransport>>,
    live: Rc<Cell<u32>>,
    slow: Rc<RefCell<Option<Slow>>>,
    park: Rc<RefCell<Option<Rc<Cell<bool>>>>>,
    pipeline_bodies: bool,
    break_pipelines: bool,
}

impl Drop for CountedSession {
    fn drop(&mut self) {
        self.live.set(self.live.get() - 1);
    }
}

impl CountedSession {
    fn client(&mut self) -> &mut NntpClient<NativeTlsTransport> {
        self.inner.as_mut().expect("session in use after quit")
    }

    async fn wait_before_body(&self, message_id: &str) {
        let wait = BEFORE_BODY.with(|g| {
            g.borrow_mut()
                .as_mut()
                .and_then(|f| f(&self.provider, message_id))
        });
        if let Some(wait) = wait {
            wait.await;
        }
    }
}

impl NntpSession for CountedSession {
    async fn post(&mut self, message_id: &str, article: &[u8]) -> Result<PostOutcome> {
        self.post_observed(message_id, article, || {}).await
    }

    async fn post_observed(
        &mut self,
        message_id: &str,
        article: &[u8],
        written: impl FnOnce(),
    ) -> Result<PostOutcome> {
        note_event("post");
        let id = bracketed(message_id);
        let hold =
            BEFORE_POST.with(|g| g.borrow_mut().as_mut().and_then(|f| f(&self.provider, &id)));
        if let Some(go) = hold {
            let deadline = Instant::now() + WAIT_TIMEOUT;
            while !go.get() {
                assert!(Instant::now() < deadline, "the held POST was never started");
                tokio::task::yield_now().await;
            }
        }
        POST_STARTS.with(|s| s.borrow_mut().push((self.provider.clone(), id)));
        begin(&self.slow, "post");
        let posted = NntpSession::post_observed(self.client(), message_id, article, written).await;
        let parked = self.park.borrow_mut().take();
        if let Some(release) = parked {
            let deadline = Instant::now() + WAIT_TIMEOUT;
            while !release.get() {
                assert!(
                    Instant::now() < deadline,
                    "the parked POST was never released"
                );
                tokio::task::yield_now().await;
            }
        }
        end(&self.slow);
        posted
    }
    async fn stat(&mut self, message_id: &str) -> Result<bool> {
        begin(&self.slow, "stat");
        let found = NntpSession::stat(self.client(), message_id).await;
        end(&self.slow);
        found
    }
    async fn body(&mut self, message_id: &str, out: &mut Vec<u8>) -> Result<BodyOutcome> {
        note_event("body");
        begin(&self.slow, "body");
        self.wait_before_body(message_id).await;
        let found = NntpSession::body(self.client(), message_id, out).await;
        end(&self.slow);
        found
    }
    async fn body_many(
        &mut self,
        message_ids: &[&str],
        accept: impl FnMut(usize, Option<&[u8]>),
    ) -> Result<bool> {
        if !self.pipeline_bodies {
            return Ok(false);
        }
        note_event("body_many");
        if self.break_pipelines {
            // A `502`: not a provider fault for a single read.
            return Err(BridgeError::Nntp(velmora::Error::NoPermission(
                "502 injected pipeline refusal".into(),
            )));
        }
        self.client().body_many(message_ids, accept).await?;
        Ok(true)
    }
    async fn head_exists(&mut self, message_id: &str) -> Result<Option<bool>> {
        begin(&self.slow, "head");
        let found = NntpSession::head_exists(self.client(), message_id).await;
        end(&self.slow);
        found
    }
    async fn body_exists(&mut self, message_id: &str) -> Result<Option<bool>> {
        begin(&self.slow, "body");
        self.wait_before_body(message_id).await;
        let found = NntpSession::body_exists(self.client(), message_id).await;
        end(&self.slow);
        found
    }
    async fn size(&mut self, message_id: &str, how: SizeCommand) -> Result<SizeOutcome> {
        begin(&self.slow, "size");
        let found = NntpSession::size(self.client(), message_id, how).await;
        end(&self.slow);
        found
    }
    async fn ask_many(
        &mut self,
        message_ids: &[&str],
        how: Option<SizeCommand>,
    ) -> Result<Vec<SizeOutcome>> {
        note_event("ask_many");
        // Counted as the calls they stand for.
        for _ in message_ids {
            begin(&self.slow, if how.is_some() { "size" } else { "stat" });
            end(&self.slow);
        }
        NntpSession::ask_many(self.client(), message_ids, how).await
    }
    async fn quit(mut self) {
        if let Some(client) = self.inner.take() {
            NntpSession::quit(client).await;
        }
    }
}

impl NntpConnector for TcpConnector {
    type Session = CountedSession;

    async fn connect(&self, p: &ProviderConfig, _permit: &Permit) -> Result<CountedSession> {
        note_event("connect");
        self.dialed.borrow_mut().push(p.id.clone());
        if !p.proxies.is_empty() {
            // This connector has no proxy to go through, and a provider
            // with proxies is reached in no other way: what the Worker's
            // connector answers when every proxy is down.
            return Err(BridgeError::Nntp(velmora::Error::Io(
                velmora::socks5::proxy_failure(
                    std::io::ErrorKind::ConnectionRefused,
                    velmora::socks5::ERR_IO,
                ),
            )));
        }
        begin(&self.slow, "connect");
        let client = dial(&nntp_config(&p.host, p.port, &p.user, &p.pass)).await;
        end(&self.slow);
        let client = client?;
        self.connects.set(self.connects.get() + 1);
        self.opened.borrow_mut().push(p.id.clone());
        self.live.set(self.live.get() + 1);
        self.peak.set(self.peak.get().max(self.live.get()));
        Ok(CountedSession {
            provider: p.id.clone(),
            inner: Some(client),
            live: Rc::clone(&self.live),
            slow: Rc::clone(&self.slow),
            park: Rc::clone(&self.park),
            pipeline_bodies: self.pipeline_bodies.get(),
            break_pipelines: self.break_pipelines.get(),
        })
    }
}

// ---------------------------------------------------------------------------
// In-memory catalogue
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct OutboxRow {
    pub generation: GenerationId,
    pub stage: OutboxStage,
    pub attempts: u32,
    pub next_at: UnixMs,
    pub token: u64,
    pub lease_until: Option<UnixMs>,
    pub cursor: u32,
    pub last_error: Option<FailClass>,
    /// When the row was last claimed (`outbox.updated_at` at a claim).
    pub claimed_at: UnixMs,
}

pub struct Entry {
    pub job: JobExtent,
    pub outbox: OutboxRow,
    pub articles: Vec<ArticleRow>,
    /// The packed form of the plan in `articles`, kept only for a plan
    /// that was stored with a parity addendum: the addendum is read
    /// beside it.
    pub packed: Option<Vec<u8>>,
    /// The parity addendum of the plan, as it was stored.
    pub parity: Option<Vec<u8>>,
    /// Per parity article that is marked posted, by `idx`: the provider.
    pub parity_posted: BTreeMap<u32, String>,
    /// The `idx` of every parity article stamped as posted again.
    pub parity_reposted: Vec<u32>,
    pub verifications: Vec<VerificationRow>,
    /// The lease token each row was recorded under, by backbone and
    /// time (`verifications.lease_token`). A row pushed by a test has
    /// none: it is from no claim.
    pub recorded_under: BTreeMap<(String, UnixMs), u64>,
}

#[derive(Clone, Default)]
struct Slot {
    token: u64,
    until: i64,
    /// The pool the slot was last taken under.
    pool: Option<String>,
    /// Who took the slot last.
    holder: String,
    /// Whether a background job took it.
    background: bool,
}

/// A provider's strikes, as `provider_health` keeps them.
#[derive(Clone, Copy, Default)]
struct Health {
    failures: u32,
    cooldowns: u32,
    until: i64,
    fault: Option<ProviderFault>,
    /// The time of the last strike.
    at: i64,
}

/// A takeover injected at the catalogue write that marks one article
/// index posted (alone or in a batch).
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// Another job takes the lease before the write: the write is fenced.
    StealLeaseBefore(u32),
    /// Another job takes the lease right after the write.
    StealLeaseAfter(u32),
    /// The permit slot is taken over right after the write.
    RevokePermitAfter(u32),
}

#[derive(Default)]
pub struct MemCatalog {
    pub entries: RefCell<BTreeMap<ExtentId, Entry>>,
    slots: RefCell<BTreeMap<String, Vec<Slot>>>,
    health: RefCell<BTreeMap<String, Health>>,
    /// A cooldown that begins by itself: `(provider, from, until)`.
    later_cooldown: RefCell<Option<(String, i64, i64)>>,
    /// The next `n` `mark_posted` calls fail before writing (a job that
    /// dies between the POST and the catalogue write).
    pub fail_mark_posted: Cell<u32>,
    /// The next `n` `mark_reposted_many` calls fail before writing.
    pub fail_mark_reposted: Cell<u32>,
    pub fault: Cell<Option<Fault>>,
    /// `renew_all` calls so far (one per renewal tick of a post job).
    pub renewals: Cell<u32>,
    /// The time of each `renew_all`.
    pub renewed_at: RefCell<Vec<UnixMs>>,
    /// Permit renewals never come back.
    pub renew_hangs: Cell<bool>,
    /// Every permit renewal takes this long on the clock.
    pub renew_takes: RefCell<Option<(FixedClock, i64)>>,
    /// The time of each permit renewal that held.
    pub permit_renewed_at: RefCell<Vec<UnixMs>>,
    /// The time of each lease renewal on its own (not in `renew_all`).
    pub lease_renewed_at: RefCell<Vec<UnixMs>>,
    /// `mark_posted_many` calls so far.
    pub mark_batches: Cell<u32>,
    /// Most permits ever held at once, per provider.
    pub permit_peak: RefCell<BTreeMap<String, u32>>,
    /// Most holders ever live at once, per provider.
    pub holder_peak: RefCell<BTreeMap<String, u32>>,
    /// Every slot handed out: the provider and the holder's name.
    pub granted: RefCell<Vec<(String, String)>>,
    pub permit_refusals: Cell<u32>,
    /// Permits another holder gives back right after the next refusal.
    pub free_after_refusal: RefCell<Vec<Permit>>,
    /// Each slot request waits for the runtime once before it is
    /// answered, as a catalogue round trip does, so that requests made
    /// together are seen in flight together (`acquire_peak`).
    pub acquire_takes_a_turn: Cell<bool>,
    acquire_in_flight: Cell<u32>,
    /// Most slot requests ever in flight at once.
    pub acquire_peak: Cell<u32>,
    /// The next acquire takes this long on this clock.
    pub slow_next_acquire: RefCell<Option<(FixedClock, i64)>>,
    /// The next `renew_all` takes this long on this clock.
    pub slow_next_renewal: RefCell<Option<(FixedClock, i64)>>,
    /// `provider_failed` calls so far (strikes reported).
    pub failures_reported: Cell<u32>,
    loads: Cell<u32>,
    acquires: Cell<u32>,
    fail_asks: Cell<Option<(u32, bool)>>,
    /// The backbones read in full for a while, as `verify_escalations`.
    pub escalations: RefCell<Vec<VerifyEscalation>>,
    /// Extent, backbone and plan of each raise, as `verify_raises`.
    pub raises: RefCell<Vec<(ExtentId, String, u32)>>,
    /// The next this many `escalate_verify` calls fail and store nothing.
    pub fail_escalations: Cell<u32>,
    /// Another job takes the row over just before the next release is
    /// asked for: the lease of the job that asks is stale by then.
    pub take_over_at_release: Cell<bool>,
    /// The copy is found `releasing` when the next release is asked
    /// for, the lease intact: a state the job did not see when it
    /// loaded the extent.
    pub releasing_at_release: Cell<bool>,
}

impl MemCatalog {
    pub fn insert(&self, job: JobExtent, generation: GenerationId) {
        let outbox = OutboxRow {
            generation,
            stage: OutboxStage::Post,
            attempts: 0,
            next_at: T0,
            token: 0,
            lease_until: None,
            cursor: 0,
            last_error: None,
            claimed_at: T0,
        };
        self.entries.borrow_mut().insert(
            job.extent.id.clone(),
            Entry {
                job,
                outbox,
                articles: Vec::new(),
                packed: None,
                parity: None,
                parity_posted: BTreeMap::new(),
                parity_reposted: Vec::new(),
                verifications: Vec::new(),
                recorded_under: BTreeMap::new(),
            },
        );
    }

    pub fn outbox(&self, extent: &ExtentId) -> OutboxRow {
        self.entries.borrow()[extent].outbox.clone()
    }

    pub fn extent(&self, extent: &ExtentId) -> ExtentRow {
        self.entries.borrow()[extent].job.extent.clone()
    }

    pub fn verifications(&self, extent: &ExtentId) -> Vec<VerificationRow> {
        self.entries.borrow()[extent].verifications.clone()
    }

    /// How often the load of the providers was read, and how often a
    /// slot was asked for.
    pub fn slot_asks(&self) -> (u32, u32) {
        (self.loads.get(), self.acquires.get())
    }

    /// From the `n`th read of the providers' load on, that read fails
    /// (`acquire` false) or every ask for a slot after it does.
    pub fn fail_slot_asks(&self, n: u32, acquire: bool) {
        self.fail_asks.set(Some((n, acquire)));
    }

    /// Provider `id` reads as cooling until `until` from `from` on, as
    /// when another job's failures begin a cooldown at `from`.
    pub fn cool_from(&self, id: &str, from: UnixMs, until: UnixMs) {
        *self.later_cooldown.borrow_mut() = Some((id.to_string(), from.0, until.0));
    }

    /// Every held slot passes to someone else: its holder's permit is dead.
    pub fn revoke_permits(&self) {
        for slot in self.slots.borrow_mut().values_mut().flatten() {
            slot.token += 1;
            slot.holder = "someone else".into();
        }
    }

    pub fn edit(&self, extent: &ExtentId, f: impl FnOnce(&mut Entry)) {
        f(self.entries.borrow_mut().get_mut(extent).expect("extent"));
    }

    /// Every slot is taken away from its holder, as when it ran out and
    /// was given to another job.
    pub fn drop_permits(&self) {
        for slot in self.slots.borrow_mut().values_mut().flatten() {
            slot.token += 1;
        }
    }

    /// Another job takes the row over: every lease handed out before is
    /// stale from here on.
    pub fn take_over(&self, extent: &ExtentId) {
        let mut entries = self.entries.borrow_mut();
        entries.get_mut(extent).expect("seeded").outbox.token += 1;
    }

    /// Runs `f` on the entry only while the lease still holds.
    fn fenced<R>(&self, l: &Lease, f: impl FnOnce(&mut Entry) -> R) -> Option<R> {
        let mut entries = self.entries.borrow_mut();
        let e = entries.get_mut(&l.extent)?;
        let o = &e.outbox;
        (o.generation == l.generation && o.stage == l.stage && o.token == l.token).then(|| f(e))
    }

    fn statuses(e: &Entry) -> Vec<BackboneStatus> {
        Self::latest_rows(e, |_| true)
    }

    /// As the SQL catalogue: per backbone, the latest full read, pass
    /// or failure. `counts` only where it is a complete pass and no
    /// later check of that backbone failed; a later `STAT` pass does not
    /// hide it. Then the latest size check that found a wrong size, where
    /// no full read came after it (never `counts`).
    fn body_checks(e: &Entry) -> Vec<BackboneStatus> {
        let deciding = |v: &VerificationRow| v.kind.is_full() || v.result != VerifyResult::Ok;
        let on_record = Self::latest_rows(e, deciding);
        let mut rows = Self::latest_rows(e, |v| v.kind.is_full());
        for row in &mut rows {
            row.counts &= on_record
                .iter()
                .any(|s| s.backbone == row.backbone && s.kind.is_full() && s.counts);
        }
        let wrong_size =
            |v: &VerificationRow| v.kind == VerifyKind::Size && v.result == VerifyResult::Corrupt;
        for mut size in Self::latest_rows(e, wrong_size) {
            let read_since = |b: &BackboneStatus| {
                b.backbone == size.backbone && b.verified_at > size.verified_at
            };
            if !rows.iter().any(read_since) {
                size.counts = false;
                rows.push(size);
            }
        }
        rows.sort_by(|a, b| (&a.backbone, a.verified_at).cmp(&(&b.backbone, b.verified_at)));
        rows
    }

    /// The release guard, with the full check on record asked for or not.
    /// `whole` = the time of a release by a verify job, which is over in
    /// this one step; `None` = a release job, which marks the copy.
    #[allow(clippy::too_many_arguments)]
    fn release(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        need_full: bool,
        light: bool,
        whole: Option<UnixMs>,
    ) -> Result<Guard<()>> {
        // As the SQL: each of the two ways takes the lease of its own
        // stage and no other.
        let stage = match whole {
            None => OutboxStage::Release,
            Some(_) => OutboxStage::Verify,
        };
        if l.stage != stage || required == 0 {
            return Err(BridgeError::Invalid(
                "release under a lease of another stage",
            ));
        }
        if self.take_over_at_release.take() {
            self.take_over(&l.extent);
        }
        if self.releasing_at_release.take() {
            let mut entries = self.entries.borrow_mut();
            let e = entries.get_mut(&l.extent).expect("seeded");
            e.job.extent.safety_state = SafetyState::Releasing;
        }
        let raised = self.escalations.borrow().clone();
        let applied = self.fenced(l, |e| {
            // As the SQL guard: under the light check, the escalations
            // that had not ended when the extent was stored.
            let stored = e.job.extent.created_at;
            let escalated = |backbone: &str| {
                light
                    && raised
                        .iter()
                        .any(|r| r.backbone == backbone && r.until > stored)
            };
            let need_full = need_full || counting.iter().any(|name| escalated(name));
            // As the SQL guard: only rows recorded under this claim,
            // told by the token and not by the time.
            let token = |s: &BackboneStatus| {
                e.recorded_under
                    .get(&(s.backbone.clone(), s.verified_at))
                    .copied()
            };
            let statuses = Self::statuses(e);
            // A fresh pass is the full check only where a full read
            // is on record, and counts for nothing where the last check
            // of the bytes failed.
            let checks = Self::body_checks(e);
            // A full read of fewer articles than the plan has (the data
            // alone, as a version from before parity reads) failed too.
            let total = e.job.extent.article_count;
            let total = total.map(|data| data + e.job.parity_count.unwrap_or(0));
            let failed = |s: &BackboneStatus| {
                checks.iter().any(|b| {
                    b.backbone == s.backbone
                        && (b.result != VerifyResult::Ok
                            || b.articles_ok != b.articles_total
                            || Some(b.articles_total) != total)
                })
            };
            let full = |s: &BackboneStatus| {
                checks
                    .iter()
                    .any(|b| b.backbone == s.backbone && b.kind.is_full() && b.counts)
            };
            let passes = statuses
                .iter()
                .filter(|s| s.counts && token(s) == Some(l.token) && !failed(s))
                .filter(|s| !escalated(&s.backbone) || full(s))
                .map(|s| match full(s) {
                    true => (s.backbone.as_str(), VerifyKind::Body),
                    false => (s.backbone.as_str(), VerifyKind::Stat),
                });
            if !velmora_bridge::verify::release_rule(passes, counting, required, need_full) {
                return false;
            }
            // As the SQL guard: a release job takes a copy that is held
            // or that a job before it left `releasing`, the one write
            // of a verify job a held copy only.
            let takes = matches!(
                (whole, e.job.extent.safety_state),
                (_, SafetyState::Held) | (None, SafetyState::Releasing)
            );
            if !takes {
                return false;
            }
            e.job.extent.release_evidence = Some(evidence_json.to_string());
            match whole {
                None => e.job.extent.safety_state = SafetyState::Releasing,
                // As `finish_release`, in the same step.
                Some(now) => {
                    e.job.extent.safety_state = SafetyState::Released;
                    e.job.extent.released_at = Some(now);
                    e.outbox.stage = OutboxStage::Done;
                    e.outbox.lease_until = None;
                    e.outbox.cursor = 0;
                    e.outbox.last_error = None;
                }
            }
            true
        });
        Ok(if applied == Some(true) {
            Guard::Applied(())
        } else {
            Guard::Lost
        })
    }

    /// The latest row per backbone for the current plan among `rows`.
    fn latest_rows(e: &Entry, rows: impl Fn(&VerificationRow) -> bool) -> Vec<BackboneStatus> {
        let extent = &e.job.extent;
        let mut latest: BTreeMap<&str, &VerificationRow> = BTreeMap::new();
        for v in e
            .verifications
            .iter()
            .filter(|v| v.plan_rev == extent.plan_rev && rows(v))
        {
            match latest.get(v.backbone.as_str()) {
                Some(old) if old.verified_at > v.verified_at => {}
                _ => {
                    latest.insert(&v.backbone, v);
                }
            }
        }
        latest
            .values()
            .map(|v| BackboneStatus {
                backbone: v.backbone.clone(),
                provider_id: v.provider_id.clone(),
                verified_at: v.verified_at,
                plan_rev: v.plan_rev,
                articles_ok: v.articles_ok,
                articles_total: v.articles_total,
                result: v.result,
                kind: v.kind,
                // A complete pass is one of every article of the plan,
                // the parity articles of its addendum included.
                counts: v.result == VerifyResult::Ok
                    && v.articles_ok == v.articles_total
                    && Some(v.articles_total)
                        == extent
                            .article_count
                            .map(|data| data + e.job.parity_count.unwrap_or(0)),
            })
            .collect()
    }
}

fn unused<T>() -> Result<T> {
    Err(BridgeError::NotImplemented("not modelled by the stage rig"))
}

impl Catalog for MemCatalog {
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_create(
        &self,
        _recorded: &velmora_bridge::tenancy::TenantRecorded,
    ) -> Result<Option<TenantCreate>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_get(&self, _id: &str) -> Result<Option<Tenant>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_by_external_ref(&self, _external_ref: &str) -> Result<Option<Tenant>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn buckets_by_owner(
        &self,
        _owner: &str,
        _after_name: Option<&str>,
        _limit: u32,
    ) -> Result<Vec<Bucket>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_row_exists(&self, _sha256: &str) -> Result<bool> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_rows_present(&self, _sha256s: &[String]) -> Result<Vec<String>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenants_present(&self, _ids: &[String]) -> Result<Vec<(String, String)>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_disable(
        &self,
        _recorded: &velmora_bridge::tenancy::DisableRecorded,
    ) -> Result<()> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_find(
        &self,
        _scope: &velmora_bridge::idem::Scope,
    ) -> Result<Option<velmora_bridge::idem::IdemRow>> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn create_once(
        &self,
        _once: &velmora_bridge::idem::Once,
        _effect: velmora_bridge::idem::Effect,
    ) -> Result<velmora_bridge::idem::OnceOutcome> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn bucket_create_once(
        &self,
        _once: &velmora_bridge::idem::Once,
        _bucket: &Bucket,
    ) -> Result<velmora_bridge::idem::OnceOutcome> {
        unused()
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_sweep(&self, _limit: u32) -> Result<u64> {
        unused()
    }

    async fn claim(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
        stage: OutboxStage,
        _owner: &str,
        now: UnixMs,
    ) -> Result<Option<Lease>> {
        let mut entries = self.entries.borrow_mut();
        let Some(e) = entries.get_mut(extent) else {
            return Ok(None);
        };
        let o = &mut e.outbox;
        let free = o.lease_until.is_none_or(|until| until < now);
        if &o.generation != generation || o.stage != stage || o.next_at > now || !free {
            return Ok(None);
        }
        o.token += 1;
        o.attempts += 1;
        o.lease_until = Some(now.plus_secs(LEASE_SECS));
        o.claimed_at = now;
        Ok(Some(Lease {
            extent: extent.clone(),
            generation: generation.clone(),
            stage,
            token: o.token,
            attempts: o.attempts,
            cursor: o.cursor,
            claimed_at: now,
        }))
    }

    async fn renew(&self, l: &Lease, now: UnixMs) -> Result<bool> {
        self.lease_renewed_at.borrow_mut().push(now);
        Ok(self
            .fenced(l, |e| {
                e.outbox.lease_until = Some(now.plus_secs(LEASE_SECS))
            })
            .is_some())
    }

    async fn advance(
        &self,
        l: &Lease,
        to: OutboxStage,
        next_at: UnixMs,
        _: UnixMs,
    ) -> Result<bool> {
        Ok(self
            .fenced(l, |e| {
                e.outbox.stage = to;
                e.outbox.next_at = next_at;
                e.outbox.lease_until = None;
                // As the SQL catalogue: a new stage starts at its first step.
                e.outbox.cursor = 0;
            })
            .is_some())
    }

    async fn fail(&self, l: &Lease, class: FailClass, next_at: UnixMs, _: UnixMs) -> Result<bool> {
        Ok(self
            .fenced(l, |e| {
                e.outbox.last_error = Some(class);
                e.outbox.next_at = next_at;
                e.outbox.lease_until = None;
            })
            .is_some())
    }

    async fn set_cursor(&self, l: &Lease, cursor: u32, _: UnixMs) -> Result<bool> {
        Ok(self.fenced(l, |e| e.outbox.cursor = cursor).is_some())
    }

    async fn defer(&self, l: &Lease, next_at: UnixMs, _: UnixMs) -> Result<bool> {
        Ok(self
            .fenced(l, |e| {
                e.outbox.attempts -= 1;
                e.outbox.next_at = next_at;
                e.outbox.lease_until = None;
            })
            .is_some())
    }

    async fn job_extent(&self, extent: &ExtentId, _: &GenerationId) -> Result<Option<JobExtent>> {
        Ok(self.entries.borrow().get(extent).map(|e| e.job.clone()))
    }

    async fn plan_articles(
        &self,
        l: &Lease,
        rows: &[ArticleRow],
    ) -> Result<Option<Vec<ArticleRow>>> {
        note_event("plan");
        Ok(self.fenced(l, |e| {
            if e.articles.is_empty() {
                e.articles = rows.to_vec();
                e.job.extent.article_count = Some(rows.len() as u32);
                e.job.extent.plan_rev = 1;
            }
            e.articles.clone()
        }))
    }

    async fn plan_packed(
        &self,
        l: &Lease,
        cipher_size: u64,
        plan: &[u8],
        parity: Option<&[u8]>,
    ) -> Result<Option<velmora_bridge::plan::StoredPlan>> {
        // This catalogue keeps every plan as rows. A plan with a parity
        // addendum keeps its packed form too, and the addendum beside
        // it: both are stored with the rows or not at all.
        let rows = velmora_bridge::plan::expand(&l.extent, cipher_size, plan, None, None)?;
        let count = match parity {
            Some(addendum) => {
                let parity =
                    velmora_bridge::parity::expand(&l.extent, cipher_size, plan, addendum)?;
                Some(parity.articles.len() as u32)
            }
            None => None,
        };
        note_event("plan");
        let stored = self.fenced(l, |e| {
            if e.articles.is_empty() {
                e.articles = rows.to_vec();
                e.job.extent.article_count = Some(rows.len() as u32);
                e.job.extent.plan_rev = 1;
                if let Some(addendum) = parity {
                    e.packed = Some(plan.to_vec());
                    e.parity = Some(addendum.to_vec());
                    e.job.parity_count = count;
                }
            }
        });
        match stored {
            Some(()) => self.stored_plan(&l.extent).await.map(Some),
            None => Ok(None),
        }
    }

    async fn stored_plan(&self, extent: &ExtentId) -> Result<velmora_bridge::plan::StoredPlan> {
        let entries = self.entries.borrow();
        Ok(match entries.get(extent) {
            Some(e) => velmora_bridge::plan::StoredPlan {
                rows: e.articles.clone(),
                packed: e.packed.clone(),
                parity: e.parity.clone(),
            },
            None => Default::default(),
        })
    }

    async fn articles(&self, extent: &ExtentId) -> Result<Vec<ArticleRow>> {
        let entries = self.entries.borrow();
        Ok(entries
            .get(extent)
            .map(|e| e.articles.clone())
            .unwrap_or_default())
    }

    async fn mark_posted(&self, l: &Lease, idx: u32, provider: &str, now: UnixMs) -> Result<bool> {
        if self.fail_mark_posted.get() > 0 {
            self.fail_mark_posted.set(self.fail_mark_posted.get() - 1);
            return Err(BridgeError::Sql("injected mark_posted failure".into()));
        }
        let fault = self.fault.get();
        let steal = |e: &mut Entry| {
            e.outbox.token += 1;
            e.outbox.lease_until = Some(now.plus_secs(LEASE_SECS));
        };
        if matches!(fault, Some(Fault::StealLeaseBefore(i)) if i == idx) {
            self.fault.set(None);
            self.edit(&l.extent, steal);
        }
        let written = self
            .fenced(l, |e| {
                let a = &mut e.articles[idx as usize];
                a.state = ArticleState::Posted;
                a.provider_id = Some(provider.to_string());
                a.posted_at = Some(now);
            })
            .is_some();
        match fault {
            Some(Fault::StealLeaseAfter(i)) if i == idx => {
                self.fault.set(None);
                self.edit(&l.extent, steal);
            }
            Some(Fault::RevokePermitAfter(i)) if i == idx => {
                self.fault.set(None);
                for slot in self.slots.borrow_mut().values_mut().flatten() {
                    slot.token += 1;
                }
            }
            _ => {}
        }
        Ok(written)
    }

    async fn record_verification(&self, l: &Lease, v: &VerificationRow) -> Result<VerifyRecord> {
        // One row per extent, backbone and instant, as in the real table,
        // and the same rule for a second result at that instant: it
        // replaces a pass, but a `stat` pass never replaces a `body`
        // pass, and nothing replaces a failure.
        let stored = self.fenced(l, |e| {
            let taken =
                |o: &VerificationRow| o.backbone == v.backbone && o.verified_at == v.verified_at;
            let stored = match e.verifications.iter_mut().find(|o| taken(o)) {
                Some(old) => {
                    let stays = old.result != VerifyResult::Ok
                        || (old.kind.column() == "body"
                            && v.kind.column() == "stat"
                            && v.result == VerifyResult::Ok);
                    if !stays {
                        *old = v.clone();
                    }
                    !stays
                }
                None => {
                    e.verifications.push(v.clone());
                    true
                }
            };
            if stored {
                let at = (v.backbone.clone(), v.verified_at);
                e.recorded_under.insert(at, l.token);
            }
            // As the SQL catalogue: a full read of every article of
            // this plan, the parity articles included, and a later one.
            let extent = &mut e.job.extent;
            let total = extent.article_count;
            let total = total.map(|data| data + e.job.parity_count.unwrap_or(0));
            if v.result == VerifyResult::Ok
                && v.kind.is_full()
                && v.articles_ok == v.articles_total
                && Some(v.articles_total) == total
                && v.plan_rev == extent.plan_rev
                && extent.last_verified_at.is_none_or(|at| at < v.verified_at)
            {
                extent.last_verified_at = Some(v.verified_at);
            }
            stored
        });
        Ok(match stored {
            Some(true) => VerifyRecord::Stored,
            Some(false) => VerifyRecord::Kept,
            None => VerifyRecord::Fenced,
        })
    }

    async fn backbone_status(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>> {
        let entries = self.entries.borrow();
        Ok(entries.get(extent).map(Self::statuses).unwrap_or_default())
    }

    async fn body_checks(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>> {
        let entries = self.entries.borrow();
        let found = entries.get(extent).map(Self::body_checks);
        Ok(found.unwrap_or_default())
    }

    async fn begin_release(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        _: UnixMs,
    ) -> Result<Guard<()>> {
        self.release(l, required, counting, evidence_json, true, false, None)
    }

    async fn begin_release_light(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        _: UnixMs,
        need_full: bool,
    ) -> Result<Guard<()>> {
        self.release(l, required, counting, evidence_json, need_full, true, None)
    }

    async fn release_at_verify(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        light: Option<bool>,
    ) -> Result<Guard<()>> {
        let need_full = light.unwrap_or(true);
        let light = light.is_some();
        self.release(
            l,
            required,
            counting,
            evidence_json,
            need_full,
            light,
            Some(now),
        )
    }

    async fn escalate_verify(&self, e: &VerifyEscalation, plan_rev: u32) -> Result<()> {
        if self.fail_escalations.get() > 0 {
            self.fail_escalations.set(self.fail_escalations.get() - 1);
            return Err(BridgeError::Sql("injected escalate_verify failure".into()));
        }
        let key = (e.extent_id.clone(), e.backbone.clone(), plan_rev);
        let mut raises = self.raises.borrow_mut();
        if raises.contains(&key) {
            return Ok(());
        }
        raises.push(key);
        let mut all = self.escalations.borrow_mut();
        match all.iter_mut().find(|o| o.backbone == e.backbone) {
            Some(old) if e.until > old.until => *old = e.clone(),
            Some(_) => {}
            None => all.push(e.clone()),
        }
        Ok(())
    }

    async fn verify_raised(
        &self,
        extent: &ExtentId,
        backbone: &str,
        plan_rev: u32,
    ) -> Result<bool> {
        let key = (extent.clone(), backbone.to_string(), plan_rev);
        Ok(self.raises.borrow().contains(&key))
    }

    async fn verify_escalations(&self, now: UnixMs) -> Result<Vec<VerifyEscalation>> {
        let all = self.escalations.borrow();
        Ok(all.iter().filter(|e| e.until > now).cloned().collect())
    }

    async fn finish_release(&self, l: &Lease, now: UnixMs) -> Result<bool> {
        Ok(self
            .fenced(l, |e| {
                e.job.extent.safety_state = SafetyState::Released;
                e.job.extent.released_at = Some(now);
                e.outbox.stage = OutboxStage::Done;
                e.outbox.lease_until = None;
            })
            .is_some())
    }

    async fn reopen_release(&self, l: &Lease, _: UnixMs) -> Result<bool> {
        Ok(self
            .fenced(l, |e| {
                if e.job.extent.safety_state == SafetyState::Releasing {
                    e.job.extent.safety_state = SafetyState::Held;
                    e.job.extent.release_evidence = None;
                }
            })
            .is_some())
    }

    // The hot tier is tested on the SQL catalogue; here nothing is ever
    // evictable.
    async fn usage_counters(&self) -> Result<velmora_bridge::types::UsageCounters> {
        unused()
    }
    async fn usage_snapshot(&self, _: u32) -> Result<velmora_bridge::types::UsageSnapshot> {
        unused()
    }
    async fn usage_buckets(
        &self,
        _: &str,
        _: u32,
    ) -> Result<(bool, Vec<velmora_bridge::types::BucketUsage>)> {
        unused()
    }
    async fn usage_recount_start(&self, _: UnixMs, _: bool, _: bool, _: bool) -> Result<bool> {
        unused()
    }
    async fn usage_recount_step(
        &self,
        _: u32,
        _: UnixMs,
    ) -> Result<velmora_bridge::types::RecountStep> {
        unused()
    }
    async fn usage_recounts(
        &self,
    ) -> Result<(
        velmora_bridge::types::RecountState,
        Option<velmora_bridge::types::UsageRecount>,
    )> {
        unused()
    }
    async fn usage_off(&self) -> Result<()> {
        unused()
    }
    async fn hot_stats(&self) -> Result<HotStats> {
        Ok(HotStats::default())
    }
    async fn evictable_bytes(&self) -> Result<u64> {
        Ok(0)
    }
    async fn hot_shape(&self) -> Result<velmora_bridge::HotShape> {
        unused()
    }
    async fn hot_ghost(&self, _: &ExtentId, _: UnixMs) -> Result<()> {
        unused()
    }
    async fn hot_counters_add(&self, _: u64) -> Result<()> {
        unused()
    }
    async fn hot_ctl_load(&self, _: &[&str]) -> Result<Vec<Option<i64>>> {
        unused()
    }
    async fn hot_ctl_store(&self, _: Option<UnixMs>, _: &[(&str, i64)]) -> Result<bool> {
        unused()
    }
    async fn evict_candidates(&self, _: u32) -> Result<Vec<EvictCandidate>> {
        Ok(Vec::new())
    }
    async fn begin_evict(&self, _: &EvictCandidate) -> Result<bool> {
        Ok(false)
    }
    async fn finish_evict(&self, _: &EvictCandidate) -> Result<bool> {
        Ok(false)
    }
    async fn record_cache_fill(&self, _: &ExtentId, _: UnixMs) -> Result<()> {
        Ok(())
    }
    async fn touch_read(&self, _: &ExtentId, now: UnixMs, _: i64, _: bool) -> Result<UnixMs> {
        Ok(now)
    }
    async fn hot_check_due(&self, _: UnixMs, _: i64) -> Result<bool> {
        Ok(false)
    }
    async fn hot_checked(&self, _: UnixMs) -> Result<()> {
        Ok(())
    }
    async fn hot_drain_set(&self, _: u64) -> Result<()> {
        Ok(())
    }
    async fn hot_drain_claim(&self, _: u64) -> Result<bool> {
        Ok(false)
    }
    async fn hot_seq(&self, _: &ExtentId) -> Result<u64> {
        Ok(0)
    }
    async fn hot_forget(&self, _: &ExtentId, _: u64, _: bool, _: bool) -> Result<bool> {
        Ok(true)
    }

    async fn seed_permits(&self, providers: &[ProviderConfig]) -> Result<()> {
        let mut slots = self.slots.borrow_mut();
        for p in providers {
            slots
                .entry(p.id.clone())
                .or_insert_with(|| vec![Slot::default(); p.max_conns as usize]);
        }
        Ok(())
    }

    async fn acquire_permit(
        &self,
        p: &ProviderConfig,
        class: PermitClass,
        holder: &str,
        now: UnixMs,
    ) -> Result<Option<Permit>> {
        note_event("acquire");
        if let Some((clock, ms)) = self.slow_next_acquire.take() {
            clock.advance_ms(ms);
        }
        self.acquires.set(self.acquires.get() + 1);
        if matches!(self.fail_asks.get(), Some((n, true)) if self.loads.get() >= n) {
            return Err(BridgeError::Sql("injected acquire_permit failure".into()));
        }
        if self.acquire_takes_a_turn.get() {
            let in_flight = self.acquire_in_flight.get() + 1;
            self.acquire_in_flight.set(in_flight);
            self.acquire_peak
                .set(self.acquire_peak.get().max(in_flight));
            tokio::task::yield_now().await;
            self.acquire_in_flight.set(self.acquire_in_flight.get() - 1);
        }
        if class == PermitClass::Drill {
            // As in `sql::permits`: slots of their own, under another
            // name, outside every count of the provider's.
            let mut all = self.slots.borrow_mut();
            let slots = all
                .entry(p.drill_key())
                .or_insert_with(|| vec![Slot::default(); p.drill_conns as usize]);
            let Some(i) = (0..slots.len()).find(|&i| slots[i].until < now.0) else {
                return Ok(None);
            };
            slots[i].token += 1;
            slots[i].until = now.plus_secs(class.permit_secs()).0;
            slots[i].holder = holder.to_string();
            return Ok(Some(Permit {
                provider: p.id.clone(),
                slot: i as u32,
                token: slots[i].token,
                class,
            }));
        }
        self.seed_permits(core::slice::from_ref(p)).await?;
        let background = class == PermitClass::Background;
        let limit = |max: u32| max - u32::from(background && max >= 2);
        let conns = match class {
            PermitClass::Background => p.background_conns(),
            PermitClass::Read | PermitClass::Drill => p.max_conns,
        };
        let mut all = self.slots.borrow_mut();
        // Held slots of the whole pool count against its shared limit.
        let pool_full = match (&p.pool, p.pool_max_conns) {
            (Some(pool), Some(max)) => {
                let held = all
                    .values()
                    .flatten()
                    .filter(|s| s.pool.as_ref() == Some(pool) && s.until >= now.0)
                    .count();
                held >= limit(max) as usize
            }
            _ => false,
        };
        let slots = all.get_mut(&p.id).expect("seeded");
        // As in `sql::permits`: expired slots are freed first, a holder
        // with a live slot adds no address, and background holders have
        // a limit of their own.
        if p.max_ips.is_some() {
            for slot in slots.iter_mut().filter(|s| s.until < now.0) {
                slot.until = 0;
            }
        }
        let holders = |jobs_only: bool| -> std::collections::BTreeSet<&str> {
            slots
                .iter()
                .filter(|s| s.until >= now.0 && (s.background || !jobs_only))
                .map(|s| s.holder.as_str())
                .collect()
        };
        let (live, jobs) = (holders(false), holders(true));
        let address =
            live.contains(holder) || p.max_ips.is_none_or(|max| live.len() < max as usize);
        let job_address = !background
            || jobs.contains(holder)
            || p.background_ips()
                .is_none_or(|max| jobs.len() < max as usize);
        let no_address = !(address && job_address);
        let free = (0..conns as usize).find(|&i| slots[i].until < now.0);
        let Some(i) = free.filter(|_| !pool_full && !no_address) else {
            self.permit_refusals.set(self.permit_refusals.get() + 1);
            for freed in self.free_after_refusal.borrow_mut().drain(..) {
                let slot = &mut all.get_mut(&freed.provider).expect("seeded")[freed.slot as usize];
                if slot.token == freed.token {
                    slot.until = 0;
                }
            }
            return Ok(None);
        };
        slots[i].token += 1;
        slots[i].until = now.plus_secs(class.permit_secs()).0;
        slots[i].pool.clone_from(&p.pool);
        slots[i].holder = holder.to_string();
        slots[i].background = background;
        self.granted
            .borrow_mut()
            .push((p.id.clone(), holder.to_string()));
        let held = slots.iter().filter(|s| s.until >= now.0).count() as u32;
        let mut peak = self.permit_peak.borrow_mut();
        let peak = peak.entry(p.id.clone()).or_default();
        *peak = (*peak).max(held);
        let holders: std::collections::BTreeSet<&str> = slots
            .iter()
            .filter(|s| s.until >= now.0)
            .map(|s| s.holder.as_str())
            .collect();
        let mut peak = self.holder_peak.borrow_mut();
        let peak = peak.entry(p.id.clone()).or_default();
        *peak = (*peak).max(holders.len() as u32);
        Ok(Some(Permit {
            provider: p.id.clone(),
            slot: i as u32,
            token: slots[i].token,
            class,
        }))
    }

    async fn mark_reposted_many(&self, l: &Lease, idxs: &[u32], now: UnixMs) -> Result<bool> {
        if self.fail_mark_reposted.get() > 0 {
            self.fail_mark_reposted
                .set(self.fail_mark_reposted.get() - 1);
            return Err(BridgeError::Sql("injected mark_reposted failure".into()));
        }
        // All or nothing, like the fenced SQL batch.
        let written = self.fenced(l, |e| {
            for idx in idxs {
                // A parity article has no row: its `idx` is past them.
                match e.articles.get_mut(*idx as usize) {
                    Some(a) => a.reposted_at = a.reposted_at.max(Some(now)),
                    None => e.parity_reposted.push(*idx),
                }
            }
            // A packed plan has one stamp for all its articles, on the
            // extent's row: a repost of any of them is a repost of the
            // plan, as in the real catalogue.
            if e.packed.is_some() && !idxs.is_empty() {
                for a in &mut e.articles {
                    a.reposted_at = a.reposted_at.max(Some(now));
                }
            }
        });
        Ok(written.is_some())
    }

    async fn mark_posted_many(
        &self,
        l: &Lease,
        posted: &[(u32, &str)],
        now: UnixMs,
    ) -> Result<bool> {
        self.mark_batches.set(self.mark_batches.get() + 1);
        if self.fail_mark_posted.get() > 0 {
            self.fail_mark_posted.set(self.fail_mark_posted.get() - 1);
            return Err(BridgeError::Sql("injected mark_posted failure".into()));
        }
        let fault = self.fault.get();
        let has = |i: u32| posted.iter().any(|(idx, _)| *idx == i);
        let steal = |e: &mut Entry| {
            e.outbox.token += 1;
            e.outbox.lease_until = Some(now.plus_secs(LEASE_SECS));
        };
        if matches!(fault, Some(Fault::StealLeaseBefore(i)) if has(i)) {
            self.fault.set(None);
            self.edit(&l.extent, steal);
        }
        // All or nothing, like the fenced SQL batch. A plan with a
        // parity addendum is marked only as a whole, parity articles
        // included, as a packed plan is in the real catalogue.
        let written = self.fenced(l, |e| {
            let whole = e.articles.len() + e.job.parity_count.unwrap_or(0) as usize;
            let listed: std::collections::BTreeSet<u32> = posted
                .iter()
                .map(|(idx, _)| *idx)
                .filter(|idx| (*idx as usize) < whole)
                .collect();
            if e.parity.is_some() && listed.len() != whole {
                return false;
            }
            for (idx, provider) in posted {
                match e.articles.get_mut(*idx as usize) {
                    Some(a) => {
                        a.state = ArticleState::Posted;
                        a.provider_id = Some(provider.to_string());
                        a.posted_at = Some(now);
                    }
                    None => {
                        e.parity_posted.insert(*idx, provider.to_string());
                    }
                }
            }
            true
        });
        if written == Some(false) {
            return Err(BridgeError::Invalid(
                "a packed plan is marked posted only as a whole",
            ));
        }
        let written = written.is_some();
        match fault {
            Some(Fault::StealLeaseAfter(i)) if has(i) => {
                self.fault.set(None);
                self.edit(&l.extent, steal);
            }
            Some(Fault::RevokePermitAfter(i)) if has(i) => {
                self.fault.set(None);
                for slot in self.slots.borrow_mut().values_mut().flatten() {
                    slot.token += 1;
                }
            }
            _ => {}
        }
        Ok(written)
    }

    async fn renew_all(
        &self,
        l: &Lease,
        permits: &[Permit],
        now: UnixMs,
    ) -> Result<(bool, Vec<bool>)> {
        self.renewals.set(self.renewals.get() + 1);
        if let Some((clock, ms)) = self.slow_next_renewal.borrow_mut().take() {
            clock.advance_ms(ms);
        }
        self.renewed_at.borrow_mut().push(now);
        let lease = self.renew(l, now).await?;
        let mut held = Vec::new();
        for p in permits {
            held.push(self.renew_permit(p, now).await?);
        }
        Ok((lease, held))
    }

    async fn renew_permit(&self, p: &Permit, now: UnixMs) -> Result<bool> {
        if self.renew_hangs.get() {
            std::future::pending::<()>().await;
        }
        let mut slots = self.slots.borrow_mut();
        let slot = &mut slots.get_mut(&slot_key(p)).expect("seeded")[p.slot as usize];
        // A freed or expired slot is not extended, as in `sql::permits`.
        if slot.token != p.token || slot.until < now.0 {
            return Ok(false);
        }
        self.permit_renewed_at.borrow_mut().push(now);
        if let Some((clock, ms)) = self.renew_takes.borrow().as_ref() {
            clock.advance_ms(*ms);
        }
        // By the class the slot was taken for, as in `sql::permits`.
        let class = match slot.background {
            true => PermitClass::Background,
            false => PermitClass::Read,
        };
        slot.until = now.plus_secs(class.permit_secs()).0;
        Ok(true)
    }

    async fn release_permit(&self, p: &Permit) -> Result<()> {
        let mut slots = self.slots.borrow_mut();
        let slot = &mut slots.get_mut(&slot_key(p)).expect("seeded")[p.slot as usize];
        if slot.token == p.token {
            slot.until = 0;
        }
        Ok(())
    }

    // Not used by the post, verify, release or cold-read paths.
    async fn create_bucket(&self, _: &Bucket) -> Result<Guard<()>> {
        unused()
    }
    async fn create_access_key(&self, _: &AccessKeyRow) -> Result<()> {
        unused()
    }
    async fn put_grant(&self, _: &str, _: &BucketId, _: Perm) -> Result<()> {
        unused()
    }
    async fn put_grant_if_present(&self, _: &str, _: &BucketId, _: Perm) -> Result<GrantPut> {
        unused()
    }
    async fn bucket_by_name(&self, _: &str) -> Result<Option<Bucket>> {
        unused()
    }
    async fn buckets_for(&self, _: &str) -> Result<Vec<Bucket>> {
        unused()
    }
    async fn access_key(&self, _: &str) -> Result<Option<AccessKeyRow>> {
        unused()
    }
    async fn grant(&self, _: &str, _: &BucketId) -> Result<Option<Perm>> {
        unused()
    }
    async fn access_key_exists(&self, _: &str) -> Result<bool> {
        unused()
    }
    async fn list_access_keys(&self, _: &str, _: u32) -> Result<Vec<AccessKeySummary>> {
        unused()
    }
    async fn delete_access_keys(&self, _: &[String], _: UnixMs) -> Result<u64> {
        unused()
    }
    async fn access_key_owner(&self, _: &str) -> Result<Option<KeyOwnership>> {
        unused()
    }
    async fn owner_change_seq(&self) -> Result<i64> {
        unused()
    }
    async fn assign_owner(
        &self,
        _: &reassign::OwnerChangeRecorded,
        _: Option<u64>,
    ) -> Result<Guard<()>> {
        unused()
    }
    async fn owner_change_register(
        &self,
        _: &reassign::OwnerChangeRecorded,
        _: UnixMs,
    ) -> Result<()> {
        unused()
    }
    async fn owner_change_settle(
        &self,
        _: &reassign::OwnerChangeRecorded,
        _: UnixMs,
        _: Option<u64>,
    ) -> Result<Option<bool>> {
        unused()
    }
    async fn owner_change_logged(&self, _: &reassign::OwnerChangeRecorded) -> Result<bool> {
        unused()
    }
    async fn owner_change_voids(&self, _: &str, _: u32) -> Result<Vec<(String, UnixMs)>> {
        unused()
    }
    async fn owner_change_void_done(&self, _: &str) -> Result<()> {
        unused()
    }
    async fn owner_change_forget(&self, _: &str, _: Option<u64>) -> Result<()> {
        unused()
    }
    async fn replay_owner_change(&self, _: &reassign::OwnerChangeRecorded) -> Result<bool> {
        unused()
    }
    async fn live_object(
        &self,
        _: &BucketId,
        _: &str,
    ) -> Result<Option<(GenerationRow, Vec<ExtentRow>)>> {
        unused()
    }
    async fn live_generation(&self, _: &BucketId, _: &str) -> Result<Option<GenerationRow>> {
        unused()
    }
    async fn generation_by_id(
        &self,
        _: &BucketId,
        _: &GenerationId,
    ) -> Result<Option<(Bucket, GenerationRow)>> {
        unused()
    }
    async fn extents_in(&self, _: &GenerationId, _: u64, _: u64) -> Result<Vec<ExtentRow>> {
        unused()
    }
    async fn commit_generation(
        &self,
        _: &CommitGeneration,
        _: Option<&velmora_bridge::Precondition>,
        _: Recorded,
    ) -> Result<PublishOutcome> {
        unused()
    }
    async fn commit_sliced(
        &self,
        _: &CommitGeneration,
        _: &WriteId,
        _: Option<&velmora_bridge::Precondition>,
        _: Recorded,
    ) -> Result<PublishOutcome> {
        unused()
    }
    async fn open_intents(&self, _: &WriteId, _: &[ExtentId], _: UnixMs) -> Result<Guard<()>> {
        unused()
    }
    async fn intents_generation(
        &self,
        _: &WriteId,
        _: &GenerationId,
        _: usize,
    ) -> Result<Guard<()>> {
        unused()
    }
    async fn abandon_intents(&self, _: &WriteId) -> Result<()> {
        unused()
    }
    async fn due_intents(&self, _: UnixMs, _: u32) -> Result<Vec<WriteId>> {
        unused()
    }
    async fn fence_intents(&self, _: &WriteId, _: UnixMs, _: Option<u64>) -> Result<IntentFence> {
        unused()
    }
    async fn hold_intent_fence(&self, _: &WriteId, _: usize, _: Option<u64>) -> Result<bool> {
        unused()
    }
    async fn keep_intents(&self, _: &WriteId) -> Result<()> {
        unused()
    }
    async fn drop_intents(&self, _: &WriteId) -> Result<()> {
        unused()
    }
    async fn intent_stats(&self, _: UnixMs) -> Result<IntentStats> {
        unused()
    }
    async fn newest_id(&self, _: &BucketId, _: &str) -> Result<Option<GenerationId>> {
        unused()
    }
    async fn settle_floor(&self, _: &BucketId, _: &str, _: &GenerationId) -> Result<()> {
        unused()
    }
    async fn unpublished_floor(&self, _: &BucketId, _: &str) -> Result<Option<GenerationId>> {
        unused()
    }
    async fn raise_floor(&self, _: &BucketId, _: &str, _: &GenerationId, _: bool) -> Result<()> {
        unused()
    }
    async fn copy_generation(
        &self,
        _: &velmora_bridge::CopyGeneration,
        _: Option<&velmora_bridge::Precondition>,
        _: Recorded,
    ) -> Result<PublishOutcome> {
        unused()
    }
    async fn delete_object_before(
        &self,
        _: &BucketId,
        _: &str,
        _: &GenerationId,
        _: UnixMs,
    ) -> Result<bool> {
        unused()
    }
    async fn key_heads(&self, _: &BucketId, _: &[&str]) -> Result<Vec<velmora_bridge::KeyHead>> {
        unused()
    }
    async fn raise_floors(&self, _: &BucketId, _: &[(&str, &GenerationId)]) -> Result<()> {
        unused()
    }
    async fn settle_floors(&self, _: &BucketId, _: &[(&str, &GenerationId)]) -> Result<()> {
        unused()
    }
    async fn delete_objects_before(
        &self,
        _: &BucketId,
        _: &[(&str, &GenerationId, UnixMs)],
    ) -> Result<bool> {
        unused()
    }
    async fn delete_object_if(
        &self,
        _: &BucketId,
        _: &str,
        _: &GenerationId,
        _: &velmora_bridge::Precondition,
        _: UnixMs,
    ) -> Result<bool> {
        unused()
    }
    async fn upload_extents_held(&self, _: &UploadId, _: u16) -> Result<u64> {
        unimplemented!("multipart is not part of these tests")
    }
    async fn upload_extents(&self, _: &UploadTarget<'_>, _: u32) -> Result<Vec<PartExtent>> {
        unused()
    }
    async fn upload_extents_between(
        &self,
        _: &UploadTarget<'_>,
        _: u16,
        _: u16,
        _: u32,
    ) -> Result<Vec<PartExtent>> {
        unused()
    }
    async fn replay_probe(&self, _: &GenerationRow) -> Result<velmora_bridge::replay::ReplayProbe> {
        unused()
    }
    async fn replay_extents(
        &self,
        _: &Bucket,
        _: &[velmora_bridge::replay::ReplayExtent],
        _: UnixMs,
    ) -> Result<Vec<ExtentId>> {
        unused()
    }
    async fn held_extents(&self, _: &str, _: u32) -> Result<Vec<ExtentId>> {
        unused()
    }
    async fn restore_begin(
        &self,
        _: UnixMs,
        _: UnixMs,
    ) -> Result<std::result::Result<UnixMs, UnixMs>> {
        unused()
    }
    async fn restore_finish(
        &self,
        _: UnixMs,
        _: UnixMs,
        _: u64,
        _: Option<u64>,
        _: &str,
    ) -> Result<bool> {
        unused()
    }
    async fn stamp(&self, _: &str) -> Result<velmora_bridge::stamp::StampRow> {
        Ok(velmora_bridge::stamp::StampRow {
            counter: None,
            rolled_back: false,
        })
    }
    async fn stamp_advance(&self, _: Option<u64>, _: &str) -> Result<bool> {
        Ok(true)
    }
    async fn stamp_rolled_back(&self, _: Option<u64>, _: UnixMs, _: &str) -> Result<bool> {
        unused()
    }
    async fn restore_pending(&self) -> Result<bool> {
        Ok(false)
    }
    async fn restore_import_incomplete(&self) -> Result<bool> {
        Ok(false)
    }
    async fn restore_progress(
        &self,
        _: UnixMs,
    ) -> Result<Option<velmora_bridge::replay::RestoreProgress>> {
        unused()
    }
    async fn restore_advance(
        &self,
        _: UnixMs,
        _: &velmora_bridge::replay::ReplayMark,
    ) -> Result<()> {
        unused()
    }
    async fn replay_tombstone(
        &self,
        _: &BucketId,
        _: &str,
        _: &GenerationId,
        _: UnixMs,
    ) -> Result<bool> {
        unused()
    }
    async fn replay_damaged(&self, _: u32) -> Result<(u64, Vec<GenerationId>)> {
        unused()
    }
    async fn replay_publish(
        &self,
        _: &GenerationRow,
        _: &[velmora_bridge::ExtentPlacement],
        _: UnixMs,
    ) -> Result<velmora_bridge::replay::ReplayPublish> {
        unused()
    }
    async fn replay_twin(
        &self,
        _: &GenerationRow,
        _: &[velmora_bridge::ExtentPlacement],
    ) -> Result<Option<GenerationId>> {
        unused()
    }
    async fn list(&self, _: &BucketId, _: &ListQuery) -> Result<ListPage> {
        unused()
    }
    async fn list_heads(&self, _: &BucketId, _: &ListQuery) -> Result<Vec<ListEntry>> {
        unused()
    }
    async fn object_status(&self, _: &BucketId, _: &str) -> Result<Option<ObjectStatus>> {
        unused()
    }
    async fn set_safety_state(&self, _: &ExtentId, _: SafetyState, _: SafetyState) -> Result<bool> {
        unused()
    }
    async fn create_upload(&self, _: &UploadRow) -> Result<()> {
        unused()
    }
    async fn upload(
        &self,
        _: &UploadTarget<'_>,
    ) -> Result<Option<(UploadRow, Vec<UploadPartRow>)>> {
        unused()
    }
    async fn upload_status(&self, _: &UploadTarget<'_>) -> Result<Option<(UploadState, bool)>> {
        unused()
    }
    async fn list_uploads(&self, _: &BucketId, _: &UploadListQuery) -> Result<Vec<OpenUpload>> {
        unused()
    }
    async fn bucket_in_use(&self, _: &BucketId) -> Result<bool> {
        unused()
    }
    async fn delete_bucket(&self, _: &Bucket) -> Result<Guard<()>> {
        unused()
    }
    async fn put_upload_part(
        &self,
        _: &UploadTarget<'_>,
        _: &UploadPartRow,
        _: &ExtentRow,
        _: UnixMs,
    ) -> Result<Guard<()>> {
        unused()
    }
    async fn put_upload_part_sliced(
        &self,
        _: &UploadTarget<'_>,
        _: &UploadPartRow,
        _: &[ExtentRow],
        _: &WriteId,
        _: UnixMs,
    ) -> Result<Guard<()>> {
        unused()
    }
    async fn complete_upload(
        &self,
        _: &UploadTarget<'_>,
        _: u64,
        _: &[u8; 32],
        _: &CompleteUpload,
        _: Option<&velmora_bridge::Precondition>,
        _: Recorded,
    ) -> Result<PublishOutcome> {
        unused()
    }
    async fn complete_upload_parts(
        &self,
        _: &UploadTarget<'_>,
        _: u64,
        _: &[u8; 32],
        _: &velmora_bridge::CompleteUploadParts,
        _: Option<&velmora_bridge::Precondition>,
        _: Recorded,
    ) -> Result<PublishOutcome> {
        unused()
    }
    async fn abort_upload(&self, _: &UploadTarget<'_>, _: UnixMs) -> Result<Guard<()>> {
        unused()
    }
    async fn provider_load(&self, now: UnixMs) -> Result<Vec<ProviderLoad>> {
        self.loads.set(self.loads.get() + 1);
        if matches!(self.fail_asks.get(), Some((n, false)) if self.loads.get() >= n) {
            return Err(BridgeError::Sql("injected provider_load failure".into()));
        }
        let slots = self.slots.borrow();
        let health = self.health.borrow();
        let later = self.later_cooldown.borrow();
        let ids: std::collections::BTreeSet<&String> = slots
            .keys()
            .chain(health.keys())
            .chain(later.as_ref().map(|l| &l.0))
            .collect();
        Ok(ids
            .into_iter()
            .map(|id| {
                let s = slots.get(id).map(Vec::as_slice).unwrap_or_default();
                let mut h = health.get(id).copied().unwrap_or_default();
                if let Some((_, _, until)) = later
                    .as_ref()
                    .filter(|(p, from, _)| p == id.as_str() && *from <= now.0)
                {
                    h.until = *until;
                }
                ProviderLoad {
                    provider_id: id.clone(),
                    held: s.iter().filter(|s| s.until >= now.0).count() as u32,
                    holders: s
                        .iter()
                        .filter(|s| s.until >= now.0)
                        .map(|s| s.holder.as_str())
                        .collect::<std::collections::BTreeSet<_>>()
                        .len() as u32,
                    background_holders: s
                        .iter()
                        .filter(|s| s.until >= now.0 && s.background)
                        .map(|s| s.holder.as_str())
                        .collect::<std::collections::BTreeSet<_>>()
                        .len() as u32,
                    uses: s.iter().map(|s| s.token).sum(),
                    failures: h.failures,
                    cooldowns: h.cooldowns,
                    cooldown_until: UnixMs(h.until),
                    fault: h.fault,
                }
            })
            .collect())
    }

    async fn provider_failed(
        &self,
        provider: &str,
        fault: ProviderFault,
        now: UnixMs,
    ) -> Result<()> {
        self.failures_reported.set(self.failures_reported.get() + 1);
        let mut health = self.health.borrow_mut();
        let h = health.entry(provider.to_string()).or_default();
        if h.until > now.0 {
            return Ok(());
        }
        h.fault = Some(fault);
        h.at = now.0;
        let (max_ms, max_steps) = match fault {
            ProviderFault::LoginRefused => (6 * 3_600_000, 9),
            _ => (900_000, 4),
        };
        if h.failures + 1 >= 3 || h.cooldowns > 0 {
            h.until = now.0 + (60_000i64 << h.cooldowns).min(max_ms);
            h.cooldowns = (h.cooldowns + 1).min(max_steps);
            h.failures = 0;
        } else {
            h.failures += 1;
        }
        Ok(())
    }

    async fn provider_recovered(&self, provider: &str, now: UnixMs) -> Result<()> {
        if let Some(h) = self.health.borrow_mut().get_mut(provider) {
            if h.until <= now.0 {
                *h = Health::default();
            }
        }
        Ok(())
    }

    async fn providers_to_probe(
        &self,
        now: UnixMs,
        quiet_since: UnixMs,
        login_quiet_since: UnixMs,
    ) -> Result<Vec<String>> {
        Ok(self
            .health
            .borrow()
            .iter()
            .filter(|(_, h)| {
                let quiet = match h.fault {
                    Some(ProviderFault::LoginRefused) => h.at <= login_quiet_since.0,
                    _ => h.at.max(h.until) <= quiet_since.0,
                };
                (h.failures > 0 || h.cooldowns > 0) && h.until <= now.0 && quiet
            })
            .map(|(id, _)| id.clone())
            .collect())
    }

    async fn redrive_underverified(&self, _: &[String], _: u32, _: u32, _: UnixMs) -> Result<u64> {
        unused()
    }
    async fn revive_referenced(&self, _: u32, _: UnixMs) -> Result<u64> {
        unused()
    }
    async fn pack_plans(&self, _: u32) -> Result<velmora_bridge::plan::PackReport> {
        unused()
    }
    async fn due(&self, _: UnixMs, _: Resend, _: u32) -> Result<Vec<DueRow>> {
        unused()
    }
    async fn mark_sent(&self, _: &[ExtentId], _: UnixMs) -> Result<u64> {
        unused()
    }
    async fn unmark_sent(&self, _: &[Job], _: UnixMs) -> Result<u64> {
        Ok(0)
    }
    async fn bury_exhausted(&self, _: u32, _: UnixMs) -> Result<u64> {
        unused()
    }
    async fn record_dispatch(&self, _: UnixMs) -> Result<()> {
        unused()
    }
    async fn outbox_stats(&self) -> Result<OutboxStats> {
        unused()
    }
    async fn guard_selftest(&self) -> Result<bool> {
        unused()
    }
    async fn gc_enqueue_scrub_safety(&self, _: &ExtentId, _: UnixMs) -> Result<()> {
        unused()
    }
    async fn gc_due(&self, _: UnixMs, _: u32, _: bool) -> Result<Vec<GcRow>> {
        unused()
    }
    async fn gc_begin(&self, _: &GcRow, _: UnixMs) -> Result<GcStep> {
        unused()
    }
    async fn gc_done(&self, _: i64, _: UnixMs) -> Result<()> {
        unused()
    }
    async fn gc_orphans_due(&self, _: UnixMs) -> Result<bool> {
        unused()
    }
    async fn gc_orphans(&self, _: UnixMs, _: UnixMs, _: u32, _: u32) -> Result<Vec<GcRow>> {
        unused()
    }
    async fn gc_orphan_claim(&self, _: &[GcRow], _: UnixMs, _: UnixMs) -> (Vec<bool>, Result<()>) {
        (Vec::new(), unused())
    }
    async fn gc_orphan_done(&self, _: i64, _: UnixMs) -> Result<()> {
        unused()
    }
}

// ---------------------------------------------------------------------------
// Rig
// ---------------------------------------------------------------------------

pub type TestBridge = Bridge<MemCatalog, MemBlobStore, TcpConnector, FakeJobs, TestKek, FixedClock>;

/// One fake provider: its own server (its own spool) and backbone name.
pub struct Spec {
    pub backbone: &'static str,
    pub post: bool,
    pub max_conns: u32,
}

pub struct Rig {
    /// One server per provider, in provider order (`p0`, `p1`, …).
    pub servers: Vec<TestNntpServer>,
    pub bridge: TestBridge,
    /// The ports of the providers a test has unplugged, kept for as long
    /// as the rig.
    pub dead_ports: Vec<DeadPort>,
}

/// A local port nothing listens on, for as long as this value lives.
///
/// The socket is bound and never listens: a connect to the port is refused
/// at once, and the port stays taken, so no server or client of a test
/// running at the same time can be given it. A listener that is bound and
/// dropped frees the port, and the next bind may get it.
pub struct DeadPort {
    socket: tokio::net::TcpSocket,
}

impl DeadPort {
    pub fn reserve() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        Self { socket }
    }

    pub fn port(&self) -> u16 {
        self.socket.local_addr().unwrap().port()
    }
}

/// A recognisable plaintext: any leak into an article is easy to find.
pub const MARKER: &[u8] = b"PLAINTEXT-MARKER";

/// A bucket name that cannot appear in an article by chance.
pub const BUCKET_NAME: &str = "private-bucket-name";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn marked_plaintext(len: usize) -> Vec<u8> {
    MARKER.iter().copied().cycle().take(len).collect()
}

pub async fn rig(specs: &[Spec]) -> Rig {
    let mut servers = Vec::new();
    let mut providers = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        let mut config = ServerConfig::for_test();
        config.articles = Vec::new();
        config.missing_ids.clear();
        config.users.insert(
            USER.to_string(),
            UserConfig {
                password: PASS.to_string(),
                max_connections: spec.max_conns as usize,
            },
        );
        let server = TestNntpServer::spawn(config).await;
        providers.push(ProviderConfig {
            id: format!("p{i}"),
            host: server.addr().ip().to_string(),
            hosts: Vec::new(),
            host_select: Default::default(),
            port: server.addr().port(),
            tls: false,
            user: USER.to_string(),
            pass: PASS.to_string(),
            backbone: spec.backbone.to_string(),
            post: spec.post,
            read: true,
            max_conns: spec.max_conns,
            max_ips: None,
            drill_conns: 0,
            priority: 0,
            retention_days: None,
            pool: None,
            pool_max_conns: None,
            proxies: Vec::new(),
            enabled: true,
            release: true,
        });
        servers.push(server);
    }
    let cfg = BridgeConfig {
        environment: Environment::Dev,
        s3_host: "s3.test".to_string(),
        s3_hosts: Vec::new(),
        region: "auto".to_string(),
        max_extent_bytes: 16 * 1024 * 1024,
        max_put_bytes: 16 * 1024 * 1024,
        slice_bytes: 8 * 1024 * 1024,
        max_object_extents: 10_000,
        intent_sweep: false,
        gc_orphans: false,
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
        // One socket: the tests of the read path count connections and
        // calls. A test of several sockets sets its own number.
        cold_sockets: 1,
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
        providers,
        admin_token: Secret::new("admin-token-fixture-admin-token-fixture".to_string()),
        admin_read_token: None,
        admin_host: None,
        metrics_sample: 10,
    };
    let bridge = Bridge {
        catalog: MemCatalog::default(),
        safety: MemBlobStore::new(),
        cache: MemBlobStore::new(),
        nntp: TcpConnector::default(),
        jobs: FakeJobs::new(),
        kek: TestKek::new(),
        clock: FixedClock::new(T0),
        budget: ByteBudget::new(48 * 1024 * 1024),
        cfg,
    };
    Rig {
        servers,
        bridge,
        dead_ports: Vec::new(),
    }
}

impl Rig {
    /// The host has a timer from here on, as the Worker has: a job may
    /// wait, and each wait moves the rig's clock by its length.
    pub fn with_timer(&mut self) {
        let clock = self.bridge.clock.clone();
        self.bridge.budget = ByteBudget::new(48 * 1024 * 1024).with_sleeper(Rc::new(move |ms| {
            clock.advance_ms(i64::from(ms));
            Box::pin(async {})
        }));
    }

    /// Takes every background slot of provider `index` for another
    /// holder, as of `at`: they expire one permit lifetime after it.
    pub async fn take_slots(&self, index: usize, at: UnixMs) -> Vec<Permit> {
        let provider = &self.bridge.cfg.providers[index];
        let class = PermitClass::Background;
        let mut held = Vec::new();
        while let Some(permit) = self
            .bridge
            .catalog
            .acquire_permit(provider, class, "other", at)
            .await
            .unwrap()
        {
            held.push(permit);
        }
        assert!(!held.is_empty());
        held
    }
}

/// A single provider that posts and reads, two connections.
pub async fn simple_rig() -> Rig {
    rig(&[Spec {
        backbone: "bb0",
        post: true,
        max_conns: 2,
    }])
    .await
}

/// A well-formed article for `row` under its stored headers. With `flip`
/// one payload bit is wrong: the yEnc checksum still matches, the planned
/// SHA-256 does not.
pub fn render(plan: &[ArticleRow], row: &ArticleRow, cipher: &[u8], flip: bool) -> Vec<u8> {
    let start = row.cipher_offset as usize;
    let mut payload = cipher[start..start + row.cipher_len as usize].to_vec();
    if flip {
        payload[10] ^= 1;
    }
    let params = SegmentParams {
        name: "planted".to_string(),
        part: row.idx + 1,
        total: plan.len() as u32,
        begin: row.cipher_offset + 1,
        end: row.cipher_offset + row.cipher_len,
        file_size: cipher.len() as u64,
    };
    let mut body = Vec::new();
    encode_segment(&mut body, &params, &payload).unwrap();
    assemble_article(&row.headers, &body).unwrap()
}

/// Two backbones: `p0` posts and reads, `p1` only reads.
pub async fn two_backbone_rig() -> Rig {
    let mut rig = rig(&[
        Spec {
            backbone: "bb0",
            post: true,
            max_conns: 2,
        },
        Spec {
            backbone: "bb1",
            post: false,
            max_conns: 2,
        },
    ])
    .await;
    rig.bridge.cfg.required_backbones = 2;
    rig
}

/// Two providers on the same backbone: one copy, however many accounts.
pub async fn shared_backbone_rig() -> Rig {
    let mut rig = rig(&[
        Spec {
            backbone: "bb0",
            post: true,
            max_conns: 2,
        },
        Spec {
            backbone: "bb0",
            post: false,
            max_conns: 2,
        },
    ])
    .await;
    rig.bridge.cfg.required_backbones = 2;
    rig
}

/// A seeded extent: its ids and the sealed ciphertext held in the safety
/// store.
pub struct Seeded {
    pub extent: ExtentId,
    pub generation: GenerationId,
    pub cipher: Vec<u8>,
}

impl Rig {
    pub fn server(&self) -> &TestNntpServer {
        &self.servers[0]
    }

    /// Seals `plain` as one media stream, stores it in the safety store and
    /// adds the extent with an outbox row at the post stage.
    pub async fn seed(&self, n: u8, plain: &[u8]) -> Seeded {
        let key = FileKey::generate(&mut SystemRng).unwrap();
        let sealer = Sealer::random(&Profile::drive(), &key, &mut SystemRng).unwrap();
        let cipher = sealer.seal_to_vec(plain).unwrap();
        let bucket = Bucket {
            id: BucketId::mint([7; 8]),
            name: BUCKET_NAME.to_string(),
            owner: "owner".to_string(),
            bdk_wrapped: vec![0; 73],
            kek_version: 1,
            disposable: true,
            created_at: T0,
        };
        let generation = GenerationId::mint(T0, [n; 8]);
        let extent = ExtentRow {
            id: ExtentId::mint([n; 13]),
            bucket_id: bucket.id.clone(),
            generation_id: Some(generation.clone()),
            state: ExtentState::Committed,
            seq: Some(0),
            plain_offset: Some(0),
            plain_size: plain.len() as u64,
            cipher_size: cipher.len() as u64,
            media_header: cipher[..48].to_vec(),
            key_mode: 1,
            wrapped_file_key: Some(vec![0; 73]),
            plain_md5: sha256(plain)[..16].try_into().unwrap(),
            plain_sha256: sha256(plain),
            cipher_sha256: sha256(&cipher),
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: T0,
        };
        let meta = BlobMeta {
            bucket: &bucket.id,
            extent: &extent.id,
            cipher_sha256: &extent.cipher_sha256,
        };
        self.bridge
            .safety
            .put(&extent.id.safety_key(), cipher.clone(), &meta)
            .await
            .unwrap();
        let id = extent.id.clone();
        self.bridge.catalog.insert(
            JobExtent {
                extent,
                bucket,
                generation_state: GenerationState::Live,
                parity_count: None,
            },
            generation.clone(),
        );
        Seeded {
            extent: id,
            generation,
            cipher,
        }
    }

    pub async fn try_claim(&self, s: &Seeded, stage: OutboxStage) -> Option<Lease> {
        let now = self.bridge.clock.now();
        self.bridge
            .catalog
            .claim(&s.extent, &s.generation, stage, "test", now)
            .await
            .unwrap()
    }

    pub async fn claim(&self, s: &Seeded, stage: OutboxStage) -> Lease {
        self.try_claim(s, stage).await.expect("row is claimable")
    }

    pub async fn job(&self, s: &Seeded) -> JobExtent {
        let job = self
            .bridge
            .catalog
            .job_extent(&s.extent, &s.generation)
            .await;
        job.unwrap().expect("extent")
    }

    /// Claims the post stage and runs it once.
    pub async fn run_post(&self, s: &Seeded) -> JobOutcome {
        let lease = self.claim(s, OutboxStage::Post).await;
        let job = self.job(s).await;
        self.bridge.post_stage(&lease, &job).await
    }

    /// Claims the post stage and runs it; as soon as server `server`
    /// holds `stored` articles, `then` runs in the middle of the job.
    pub async fn run_post_and(
        &self,
        s: &Seeded,
        server: usize,
        stored: usize,
        then: impl AsyncFnOnce(),
    ) -> JobOutcome {
        let lease = self.claim(s, OutboxStage::Post).await;
        let job = self.job(s).await;
        // A job that ends before `stored` articles are there is returned
        // as it is: `then` does not run and nothing waits for ever.
        let done = Cell::new(false);
        let post = async {
            let outcome = self.bridge.post_stage(&lease, &job).await;
            done.set(true);
            outcome
        };
        let mid = async {
            // Bounded: a job that neither ends nor stores `stored`
            // articles fails the test instead of hanging it.
            let started = std::time::Instant::now();
            while self.servers[server].posted_count().await < stored {
                if done.get() {
                    return;
                }
                assert!(
                    started.elapsed().as_secs() < 120,
                    "the job neither ended nor stored {stored} articles"
                );
                tokio::task::yield_now().await;
            }
            then().await;
        };
        tokio::join!(post, mid).0
    }

    /// Claims `stage` and runs it once.
    pub async fn run(&self, s: &Seeded, stage: OutboxStage) -> JobOutcome {
        let lease = self.claim(s, stage).await;
        let job = self.job(s).await;
        match stage {
            OutboxStage::Post => self.bridge.post_stage(&lease, &job).await,
            OutboxStage::Verify => self.bridge.verify_stage(&lease, &job).await,
            OutboxStage::Release => self.bridge.release_stage(&lease, &job).await,
            other => panic!("no stage function for {other:?}"),
        }
    }

    /// Posts the extent and moves the clock to the start of verification.
    pub async fn post(&self, s: &Seeded) -> Vec<ArticleRow> {
        assert_eq!(self.run_post(s).await, JobOutcome::Ack);
        self.bridge
            .clock
            .advance_secs(self.bridge.cfg.verify_delay_secs);
        self.bridge.jobs.take();
        self.plan(s).await
    }

    /// Plans the extent, plants a well-formed article with the wrong
    /// payload under the planned message-id of article `idx`, then posts
    /// the rest. The provider keeps the planted copy (the stage's own POST
    /// of that id is answered as a duplicate).
    pub async fn post_with_planted_article(&self, s: &Seeded, idx: usize) -> Vec<ArticleRow> {
        self.server().set_posting_allowed(false).await;
        assert_ne!(self.run_post(s).await, JobOutcome::Ack);
        self.server().set_posting_allowed(true).await;
        let plan = self.plan(s).await;
        let row = &plan[idx];
        let article = render(&plan, row, &s.cipher, true);
        let mut client = self.raw_client(0).await;
        client
            .post_article(&row.message_id, &article)
            .await
            .unwrap();
        client.quit().await;
        self.bridge.clock.advance_secs(60);
        self.post(s).await
    }

    /// Copies every planned article from server `from` to server `to`
    /// (what peering between backbones does).
    pub async fn propagate(&self, s: &Seeded, from: usize, to: usize) {
        let mut src = self.raw_client(from).await;
        let mut dst = self.raw_client(to).await;
        for row in self.plan(s).await {
            let mut article = Vec::new();
            src.article_to(&row.message_id, &mut article).await.unwrap();
            dst.post_article(&row.message_id, &article).await.unwrap();
        }
        src.quit().await;
        dst.quit().await;
    }

    pub async fn plan(&self, s: &Seeded) -> Vec<ArticleRow> {
        self.bridge.catalog.articles(&s.extent).await.unwrap()
    }

    /// A direct client on server `i`, outside the permit gate (a second
    /// login, so it never competes for the provider's connection cap).
    pub async fn raw_client(&self, i: usize) -> NntpClient<NativeTlsTransport> {
        let addr = self.servers[i].addr();
        dial(&nntp_config(
            &addr.ip().to_string(),
            addr.port(),
            "otheruser",
            "otherpass",
        ))
        .await
        .unwrap()
    }
}

/// The name a permit's slot is kept under, as in `sql::permits`.
fn slot_key(p: &Permit) -> String {
    match p.class {
        PermitClass::Drill => format!("{}{}", p.provider, velmora_bridge::types::DRILL_KEY_SUFFIX),
        _ => p.provider.clone(),
    }
}
