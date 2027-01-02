//! Provider connection permits held in memory by a gate.
//!
//! The catalogue's permits ([`crate::sql`], table `provider_permits`) cost
//! database rows for every connection a job opens. A gate hands out the
//! same permits from memory: a long-lived object (a Durable Object on
//! Workers), asked over a request, with nothing written when a permit is
//! taken, renewed or given back.
//!
//! There is a gate per provider account, or per pool of accounts that
//! share a limit: what a limit covers is the smallest unit one gate can
//! keep it for. One object answers its requests in turn, so an account
//! busier than one object can serve is divided over several gates
//! ([`GateProvider::part`]): each takes the slots `n` with
//! `n % shards == shard` and the matching part of every limit, and the
//! parts add up to the account. A gate is named
//! `permits:<unit>:<shard>` ([`gate_name`]).
//!
//! A permit is a limit on connections and source addresses, not a
//! correctness fence. What a job may write is still decided by the lease
//! token of its outbox row and by nothing in here.
//!
//! # The same rules as the catalogue
//!
//! [`Core`] keeps numbered slots per provider and applies the rules of
//! the SQL statements one for one: `max_conns`, the slot kept back for
//! reads, the limit a pool of accounts shares, `max_ips` and the address
//! kept back for reads, a lifetime per class, a token per acquisition
//! that renew and release must name.
//!
//! # Sessions
//!
//! A holder talks to a gate over a **session**: a connection the object
//! keeps open without staying in memory (a hibernatable WebSocket on
//! Workers). The first request opens it, what follows are messages on
//! it, and its end, however it comes, frees its slots at once. The
//! slots of a session are kept with its connection ([`SessionState`]),
//! not in storage: the host hands them back when the object comes into
//! memory again ([`Gate::resume`]), so a pause between two messages
//! costs nothing and loses nothing.
//!
//! # Losing the memory
//!
//! What a pause does not lose, a deploy may: new code can cut every
//! session, and the object then starts with no slots while holders of
//! the old ones may still have connections open. Three things make that
//! safe:
//!
//! - **Tokens never repeat.** They start from the time of the start, so
//!   a holder from before cannot renew or free a slot handed out after.
//!   Its next renewal is refused and it drops its socket.
//! - **A horizon is stored before any slot is promised**: one small
//!   record ([`GateRecord`]) with the latest time a job's slot and a
//!   read's slot may still be held. It moves in steps of
//!   [`HORIZON_STEP_MS`], so it is written once per step under load and
//!   never otherwise.
//! - **The first start of new code inside the horizon waits it out.**
//!   The record names the code that last ran (`boot`). A start under
//!   another name that finds no session, inside the horizon, counts the
//!   places of each class as taken for one lifetime of the class (no
//!   old slot was renewed since), and stores that wait with the new
//!   name. Reads have short slots: after their wait, a read may use
//!   what jobs could never hold (the slot and the address kept back
//!   for reads) while the jobs' wait still runs. Every first start of
//!   new code also forgets which slot rows the gate had seized and
//!   asks the catalogue again: two writes per deploy, and one more
//!   for every further account or pool the gate serves.
//!
//! A start of the same code waits for nothing: its sessions are its
//! slots. What that leaves open is a reset that cuts sessions without a
//! deploy (the object crashed, its machine was lost) while their
//! holders live on: until such a holder's next renewal is refused (one
//! renewal interval) the gate may hand its place out again, and the
//! provider refuses a connection over its limit. Closing that needs a
//! write at the start and at the end of every busy period, which is
//! the cost this design removes.
//!
//! # Old and new side by side
//!
//! During a rollout some Workers still take permits from the catalogue
//! while others ask the gate. Both together must stay under the limits,
//! so the catalogue's slot rows stay the one arbiter of who owns a
//! connection:
//!
//! - The gate **seizes** the free slot rows of a provider: it takes them
//!   as an ordinary holder named after itself ([`gate_holder`]) with an
//!   expiry far in the future. A catalogue caller cannot take a seized
//!   row, and the gate cannot seize a row a catalogue caller holds.
//! - The gate hands out nothing on a provider until it owns **every**
//!   row of it and of every account that shares its pool. Until then the
//!   catalogue callers drain: they finish or expire, and find fewer and
//!   fewer free rows.
//! - Going back, the catalogue side asks the gate to **retire**. The
//!   gate stops handing out, waits for its own slots to end, and only
//!   then frees the rows.
//!
//! So at every moment each connection of an account is owned by exactly
//! one side. The seizure is written once, not per permit.
//!
//! The same holds between gates. A gate seizes only the rows of its own
//! part and hands out a slot only while its row is its own, so Workers
//! that divide an account differently (a rollout that changes the
//! number of gates) still cannot hold one connection twice. The shares
//! of `max_ips` and of a pool are tied to slots for the same reason.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use futures_util::future::{join_all, LocalBoxFuture};
use futures_util::lock::Mutex as AsyncMutex;
use serde::{Deserialize, Serialize};

use crate::ports::{Permit, PermitClass, Sql, SqlValue, PERMIT_SECS, READ_PERMIT_SECS};
use crate::types::{BridgeError, ProviderConfig, Result, UnixMs};

pub const GATE_HOLDER_PREFIX: &str = "do-gate:";

pub fn gate_holder(name: &str) -> String {
    format!("{GATE_HOLDER_PREFIX}{name}")
}

pub const GATE_IDLE_PREFIX: &str = "do-gate-idle:";

pub fn gate_idle_holder(name: &str) -> String {
    format!("{GATE_IDLE_PREFIX}{name}")
}

fn unit_prefix(name: &str) -> &str {
    name.rfind(':').map_or(name, |at| &name[..=at])
}

pub const SEIZED_UNTIL_MS: i64 = 4_102_444_800_000;

pub const HORIZON_STEP_MS: i64 = 600_000;

/// A Durable Object keeps 16,384 bytes per socket.
pub const SESSION_STATE_MAX: usize = 12_000;

pub const SESSION_IDLE_MS: i64 = 30_000;

/// Margin for the difference between the clocks of two machines the
/// object ran on, added to every wait after a start.
pub const SKEW_MS: i64 = 5_000;

pub const SEIZE_EVERY_MS: i64 = 2_000;

const fn ttl_ms(background: bool) -> i64 {
    match background {
        true => PERMIT_SECS as i64 * 1000,
        false => READ_PERMIT_SECS as i64 * 1000,
    }
}

fn reserve(max: u32) -> u32 {
    u32::from(max >= 2)
}

/// The limits of one provider account, as the caller's configuration
/// has them. No host and no credentials cross to the gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateProvider {
    pub id: String,
    pub max_conns: u32,
    #[serde(default)]
    pub max_ips: Option<u32>,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub pool_max_conns: Option<u32>,
    #[serde(default)]
    pub shard: u32,
    #[serde(default = "one_shard")]
    pub shards: u32,
}

fn one_shard() -> u32 {
    1
}

impl From<&ProviderConfig> for GateProvider {
    fn from(p: &ProviderConfig) -> Self {
        GateProvider {
            id: p.id.clone(),
            max_conns: p.max_conns,
            max_ips: p.max_ips,
            pool: p.pool.clone(),
            pool_max_conns: p.pool_max_conns,
            shard: 0,
            shards: 1,
        }
    }
}

impl GateProvider {
    pub fn background_conns(&self) -> u32 {
        let reserve = self.max_conns >= 2 && self.max_ips != Some(1);
        self.max_conns - u32::from(reserve)
    }

    pub fn background_ips(&self) -> Option<u32> {
        self.max_ips.map(|max| max - u32::from(max >= 2))
    }

    fn pool_limit(&self) -> Option<(&str, u32)> {
        match (&self.pool, self.pool_max_conns) {
            (Some(pool), Some(max)) => Some((pool.as_str(), max)),
            _ => None,
        }
    }

    pub fn part(&self, shard: u32, shards: u32) -> GateProvider {
        GateProvider {
            shard,
            shards,
            ..self.clone()
        }
    }

    fn whole(&self) -> bool {
        self.shards <= 1
    }

    fn has(&self, n: u32) -> bool {
        self.whole() || n % self.shards == self.shard
    }

    fn slots(&self) -> impl DoubleEndedIterator<Item = u32> + '_ {
        (0..self.max_conns).filter(|n| self.has(*n))
    }

    fn count(&self, slots: core::ops::Range<u32>) -> u32 {
        let n = slots.filter(|n| self.has(*n)).count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn part_name(&self) -> String {
        match self.whole() {
            true => self.id.clone(),
            false => format!("{}#{}/{}", self.id, self.shard, self.shards),
        }
    }

    fn ip_limits(&self) -> Option<(u32, u32)> {
        let max = self.max_ips?;
        let jobs = self.background_ips().unwrap_or(max);
        if self.whole() {
            return Some((max, jobs));
        }
        let max = max.min(self.max_conns);
        let low = self.max_conns - max;
        let jobs = jobs.min(max - reserve(max));
        Some((self.count(low..self.max_conns), self.count(low..low + jobs)))
    }

    fn pool_limits(&self, peers: &[GateProvider]) -> Option<(&str, u32, u32)> {
        let (pool, max) = self.pool_limit()?;
        let jobs = max - reserve(max);
        if self.whole() {
            return Some((pool, max, jobs));
        }
        let mut members: Vec<&GateProvider> = peers
            .iter()
            .filter(|q| q.id != self.id && q.pool.as_deref() == Some(pool))
            .chain(core::iter::once(self))
            .collect();
        members.sort_by(|a, b| a.id.cmp(&b.id));
        members.dedup_by(|a, b| a.id == b.id);
        let total = members
            .iter()
            .fold(0u32, |n, q| n.saturating_add(q.max_conns));
        let low = total - max.min(total);
        let job_end = low.saturating_add(jobs).min(total);
        let (mut all, mut for_jobs, mut at) = (0u32, 0u32, 0u32);
        for q in members {
            for n in q.slots() {
                let place = at.saturating_add(n);
                all += u32::from(place >= low);
                for_jobs += u32::from(place >= low && place < job_end);
            }
            at = at.saturating_add(q.max_conns);
        }
        Some((pool, all, for_jobs))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePermit {
    pub provider: String,
    pub slot: u32,
    pub token: u64,
}

impl From<&Permit> for GatePermit {
    fn from(p: &Permit) -> Self {
        GatePermit {
            provider: p.provider.clone(),
            slot: p.slot,
            token: p.token,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateOp {
    Acquire {
        provider: GateProvider,
        peers: Vec<GateProvider>,
        background: bool,
        holder: String,
    },
    Renew {
        permits: Vec<GatePermit>,
    },
    Release {
        permits: Vec<GatePermit>,
    },
    Load,
    Activate {
        providers: Vec<GateProvider>,
    },
    Retire,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateAnswer {
    Acquired(Option<GatePermit>),
    Renewed(Vec<bool>),
    Released,
    Load(Vec<GateLoad>),
    Activated(bool),
    Retired(bool),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateRequest {
    #[serde(default)]
    pub id: u64,
    pub gate: String,
    pub ops: Vec<GateOp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReply {
    #[serde(default)]
    pub id: u64,
    pub answers: Vec<GateAnswer>,
    #[serde(default)]
    pub load: Vec<GateLoad>,
    #[serde(default)]
    pub unowned: bool,
    #[serde(default)]
    pub failed: bool,
}

impl GateReply {
    pub fn failed(id: u64) -> Self {
        GateReply {
            id,
            answers: Vec::new(),
            load: Vec::new(),
            unowned: false,
            failed: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateLoad {
    pub provider: String,
    pub held: u32,
    pub holders: u32,
    pub background_holders: u32,
    pub uses: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    provider: String,
    slot: u32,
    token: u64,
    holder: String,
    background: bool,
    pool: Option<String>,
    until: i64,
    session: u64,
}

impl Held {
    fn is(&self, p: &GatePermit, session: u64) -> bool {
        self.session == session
            && self.provider == p.provider
            && self.slot == p.slot
            && self.token == p.token
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub id: u64,
    pub seen: i64,
    pub held: Vec<Held>,
}

impl SessionState {
    pub fn stale(&self, now: UnixMs) -> bool {
        self.held.iter().all(|h| h.until < now.0) && now.0 - self.seen >= SESSION_IDLE_MS
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warm {
    Done,
    Jobs,
    All,
}

#[derive(Debug)]
pub struct Core {
    held: Vec<Held>,
    next_token: u64,
    uses: BTreeMap<String, u64>,
}

impl Core {
    pub fn new(started: UnixMs) -> Self {
        Core::restored(started, Vec::new())
    }

    pub fn restored(started: UnixMs, sessions: Vec<SessionState>) -> Self {
        let ids = sessions.iter().map(|s| s.id);
        let held: Vec<Held> = sessions
            .iter()
            .flat_map(|s| s.held.iter().filter(|h| h.session == s.id).cloned())
            .collect();
        let from_time = u64::try_from(started.0).unwrap_or(0) << 20;
        let seen = ids.chain(held.iter().map(|h| h.token)).max().unwrap_or(0);
        Core {
            held,
            next_token: from_time.max(seen),
            uses: BTreeMap::new(),
        }
    }

    fn next(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    fn of_session(&mut self, session: u64, now: i64) -> Vec<Held> {
        self.prune(now);
        let mine = self.held.iter().filter(|h| h.session == session);
        mine.cloned().collect()
    }

    pub fn close(&mut self, session: u64) {
        self.held.retain(|h| h.session != session);
    }

    fn prune(&mut self, now: i64) {
        self.held.retain(|h| h.until >= now);
    }

    pub fn live(&mut self, now: UnixMs) -> usize {
        self.prune(now.0);
        self.held.len()
    }

    pub fn acquire(
        &mut self,
        p: &GateProvider,
        peers: &[GateProvider],
        background: bool,
        by: (&str, u64),
        now: UnixMs,
        warm: Warm,
    ) -> Option<GatePermit> {
        let (holder, session) = by;
        let slot = self.free(p, peers, background, holder, now, warm)?;
        let token = self.next();
        self.held.push(Held {
            provider: p.id.clone(),
            slot,
            token,
            holder: holder.to_string(),
            background,
            pool: p.pool_limit().map(|(pool, _)| pool.to_string()),
            until: now.0 + ttl_ms(background),
            session,
        });
        *self.uses.entry(p.id.clone()).or_insert(0) += 1;
        Some(GatePermit {
            provider: p.id.clone(),
            slot,
            token,
        })
    }

    pub fn free(
        &mut self,
        p: &GateProvider,
        peers: &[GateProvider],
        background: bool,
        holder: &str,
        now: UnixMs,
        warm: Warm,
    ) -> Option<u32> {
        self.prune(now.0);
        let old_jobs = match (warm, background) {
            (Warm::All, _) | (Warm::Jobs, true) => return None,
            (Warm::Jobs, false) => true,
            (Warm::Done, _) => false,
        };
        let here = |h: &&Held| h.provider == p.id;
        if let Some((pool, max, job_limit)) = p.pool_limits(peers) {
            let limit = if background { job_limit } else { max };
            let live = self
                .held
                .iter()
                .filter(|h| h.pool.as_deref() == Some(pool))
                .count();
            let live = u32::try_from(live).unwrap_or(u32::MAX);
            let old = if old_jobs { job_limit } else { 0 };
            if live.saturating_add(old) >= limit {
                return None;
            }
        }
        if let Some((max_ips, job_ips)) = p.ip_limits() {
            let mine = self.held.iter().filter(here).any(|h| h.holder == holder);
            let holders: BTreeSet<&str> = self
                .held
                .iter()
                .filter(here)
                .map(|h| h.holder.as_str())
                .collect();
            let known = u32::try_from(holders.len()).unwrap_or(u32::MAX);
            let old = if old_jobs { job_ips } else { 0 };
            if !(mine || known.saturating_add(old) < max_ips) {
                return None;
            }
            if background {
                let mine_job = self
                    .held
                    .iter()
                    .filter(here)
                    .any(|h| h.holder == holder && h.background);
                let jobs: BTreeSet<&str> = self
                    .held
                    .iter()
                    .filter(here)
                    .filter(|h| h.background)
                    .map(|h| h.holder.as_str())
                    .collect();
                if !(mine_job || u32::try_from(jobs.len()).unwrap_or(u32::MAX) < job_ips) {
                    return None;
                }
            }
        }
        let taken: BTreeSet<u32> = self.held.iter().filter(here).map(|h| h.slot).collect();
        match background {
            true => p
                .slots()
                .take_while(|s| *s < p.background_conns())
                .find(|s| !taken.contains(s)),
            false => {
                let floor = if old_jobs { p.background_conns() } else { 0 };
                p.slots()
                    .rev()
                    .take_while(|s| *s >= floor)
                    .find(|s| !taken.contains(s))
            }
        }
    }

    fn class_of(&self, p: &GatePermit, session: u64, now: i64) -> Option<bool> {
        self.held
            .iter()
            .find(|h| h.is(p, session))
            .filter(|h| h.until >= now)
            .map(|h| h.background)
    }

    pub fn renew(&mut self, p: &GatePermit, session: u64, now: UnixMs) -> bool {
        self.prune(now.0);
        match self.held.iter_mut().find(|h| h.is(p, session)) {
            Some(h) => {
                h.until = h.until.max(now.0 + ttl_ms(h.background));
                true
            }
            None => false,
        }
    }

    pub fn release(&mut self, p: &GatePermit, session: u64) {
        self.held.retain(|h| !h.is(p, session));
    }

    pub fn load(&mut self, now: UnixMs) -> Vec<GateLoad> {
        self.prune(now.0);
        let mut ids: BTreeSet<&str> = self.uses.keys().map(String::as_str).collect();
        ids.extend(self.held.iter().map(|h| h.provider.as_str()));
        ids.into_iter()
            .map(|id| {
                let mine = || self.held.iter().filter(move |h| h.provider == id);
                let holders: BTreeSet<&str> = mine().map(|h| h.holder.as_str()).collect();
                let jobs: BTreeSet<&str> = mine()
                    .filter(|h| h.background)
                    .map(|h| h.holder.as_str())
                    .collect();
                GateLoad {
                    provider: id.to_string(),
                    held: u32::try_from(mine().count()).unwrap_or(u32::MAX),
                    holders: u32::try_from(holders.len()).unwrap_or(u32::MAX),
                    background_holders: u32::try_from(jobs.len()).unwrap_or(u32::MAX),
                    uses: self.uses.get(id).copied().unwrap_or(0),
                }
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateMode {
    #[default]
    Unset,
    Active,
    Retired,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GateRecord {
    pub jobs_until: i64,
    pub reads_until: i64,
    pub mode: GateMode,
    pub seized: BTreeMap<String, u32>,
    pub boot: String,
    pub warm_jobs: i64,
    pub warm_reads: i64,
}

#[allow(async_fn_in_trait)]
pub trait GateStore {
    async fn load(&self) -> Result<Option<GateRecord>>;
    /// Returns once the record is durable.
    async fn save(&self, record: &GateRecord) -> Result<()>;
}

struct Inner {
    name: Option<String>,
    core: Core,
    record: GateRecord,
    saved: GateRecord,
    seize_tried: BTreeMap<String, i64>,
}

pub struct Gate<S: Sql, D: GateStore> {
    sql: S,
    store: D,
    boot: String,
    inner: RefCell<Option<Inner>>,
    saving: AsyncMutex<()>,
    owning: AsyncMutex<()>,
}

const SEED: &str = "INSERT OR IGNORE INTO provider_permits(provider_id, slot) \
     WITH RECURSIVE s(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM s WHERE n + 1 < ?2) \
     SELECT ?1, n FROM s WHERE n < ?2";

const SEIZE: &str = "UPDATE provider_permits \
     SET token = token + 1, holder = ?2, lease_until = ?3, pool = ?5, background = 0 \
     WHERE provider_id = ?1 AND lease_until < ?4 AND slot % ?6 = ?7";

const WAKE: &str = "UPDATE provider_permits SET holder = ?2 WHERE holder = ?1";

const OWNED: &str = "SELECT \
       COALESCE(SUM(CASE WHEN slot % ?4 = ?5 THEN 1 ELSE 0 END), 0), \
       COALESCE(SUM(CASE WHEN slot % ?4 = ?5 AND holder = ?2 AND lease_until >= ?3 \
                         THEN 1 ELSE 0 END), 0), \
       COUNT(*), \
       COALESCE(SUM(CASE WHEN lease_until >= ?3 AND (substr(holder, 1, length(?6)) = ?6 \
                           OR substr(holder, 1, length(?7)) = ?7) THEN 1 ELSE 0 END), 0) \
     FROM provider_permits WHERE provider_id = ?1";

const IDLE: &str = "UPDATE provider_permits SET holder = ?2 WHERE holder = ?1";

const HAND_BACK: &str = "UPDATE provider_permits \
     SET lease_until = 0, holder = NULL, pool = NULL \
     WHERE substr(holder, 1, length(?1)) = ?1 \
       AND NOT EXISTS (SELECT 1 FROM provider_permits \
                       WHERE substr(holder, 1, length(?2)) = ?2)";

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_string())
}

fn int(row: &[SqlValue], i: usize) -> Result<i64> {
    match row.get(i) {
        Some(SqlValue::Int(n)) => Ok(*n),
        _ => Err(BridgeError::Sql("gate: not an integer".into())),
    }
}

impl<S: Sql, D: GateStore> Gate<S, D> {
    /// `boot` names the code the object runs (on Workers the id of the
    /// deployed version): a start under another `boot` than the stored
    /// one is the first after a deploy.
    pub fn new(sql: S, store: D, boot: impl Into<String>) -> Self {
        Gate {
            sql,
            store,
            boot: boot.into(),
            inner: RefCell::new(None),
            saving: AsyncMutex::new(()),
            owning: AsyncMutex::new(()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let mut inner = self.inner.borrow_mut();
        f(inner.as_mut().expect("gate started"))
    }

    pub fn started(&self) -> bool {
        self.inner.borrow().is_some()
    }

    /// An object that was only put to sleep, or that took up new code after
    /// it slept, keeps every connection. A deploy that could not wait for
    /// the object to sleep cuts every connection, and so do other resets.
    pub async fn resume(&self, sessions: Vec<SessionState>, now: UnixMs) -> Result<()> {
        if self.started() {
            return Ok(());
        }
        let mut record = self.store.load().await?.unwrap_or_default();
        let saved = record.clone();
        if record.boot != self.boot {
            let wait = |until: i64, background: bool| match until + SKEW_MS > now.0 {
                true => until.min(now.0 + ttl_ms(background)) + SKEW_MS,
                false => 0,
            };
            record.warm_jobs = record.warm_jobs.max(wait(record.jobs_until, true));
            record.warm_reads = record.warm_reads.max(wait(record.reads_until, false));
            record.boot.clone_from(&self.boot);
            record.seized.clear();
        }
        {
            let mut inner = self.inner.borrow_mut();
            if inner.is_some() {
                return Ok(());
            }
            *inner = Some(Inner {
                name: None,
                core: Core::restored(now, sessions),
                saved,
                record,
                seize_tried: BTreeMap::new(),
            });
        }
        self.persist().await
    }

    pub async fn open(&self, now: UnixMs) -> Result<u64> {
        self.resume(Vec::new(), now).await?;
        Ok(self.with(|i| i.core.next()))
    }

    /// The session as the host keeps it with the connection. Written
    /// after every request on the session, before its reply leaves.
    pub fn session(&self, id: u64, now: UnixMs) -> SessionState {
        let held = match self.started() {
            true => self.with(|i| i.core.of_session(id, now.0)),
            false => Vec::new(),
        };
        SessionState {
            id,
            seen: now.0,
            held,
        }
    }

    pub fn close(&self, id: u64) {
        if self.started() {
            self.with(|i| i.core.close(id));
        }
    }

    async fn persist(&self) -> Result<()> {
        let _one = self.saving.lock().await;
        let record = self.with(|i| i.record.clone());
        if self.with(|i| i.saved == record) {
            return Ok(());
        }
        self.store.save(&record).await?;
        self.with(|i| i.saved = record);
        Ok(())
    }

    async fn cover(&self, background: bool, expiry: i64) -> Result<()> {
        let of = |r: &GateRecord| match background {
            true => r.jobs_until,
            false => r.reads_until,
        };
        while self.with(|i| of(&i.saved) < expiry || of(&i.record) < expiry) {
            self.with(|i| {
                let until = match background {
                    true => &mut i.record.jobs_until,
                    false => &mut i.record.reads_until,
                };
                if *until < expiry {
                    *until = expiry + HORIZON_STEP_MS;
                }
            });
            self.persist().await?;
        }
        Ok(())
    }

    fn warm(&self, now: UnixMs) -> Warm {
        let warm = |r: &GateRecord| (now.0 < r.warm_reads, now.0 < r.warm_jobs);
        self.with(|i| match warm(&i.record) {
            (true, _) => Warm::All,
            (false, true) => Warm::Jobs,
            (false, false) => Warm::Done,
        })
    }

    fn owned(&self, p: &GateProvider) -> bool {
        self.with(|i| i.owned(p))
    }

    async fn seize(&self, p: &GateProvider, now: UnixMs) -> Result<()> {
        let due = self.with(|i| {
            let due = i
                .seize_tried
                .get(&p.part_name())
                .is_none_or(|at| !now.within(UnixMs(*at), SEIZE_EVERY_MS));
            if due {
                i.seize_tried.insert(p.part_name(), now.0);
            }
            due
        });
        let Some(name) = self.with(|i| i.name.clone()).filter(|_| due) else {
            return Ok(());
        };
        let _one = self.owning.lock().await;
        if self.with(|i| i.record.mode != GateMode::Active) {
            return Ok(());
        }
        let (holder, idle) = (gate_holder(&name), gate_idle_holder(&name));
        let pool = match p.pool_limit() {
            Some((pool, _)) => text(pool),
            None => SqlValue::Null,
        };
        self.sql
            .batch(vec![
                (
                    self.sql.dialect().pick(SEED, SEED_PG),
                    vec![text(&p.id), SqlValue::Int(i64::from(p.max_conns))],
                ),
                (WAKE, vec![text(&idle), text(&holder)]),
                (
                    self.sql.dialect().pick(SEIZE, SEIZE_PG),
                    vec![
                        text(&p.id),
                        text(&holder),
                        SqlValue::Int(SEIZED_UNTIL_MS),
                        SqlValue::Int(now.0),
                        pool,
                        SqlValue::Int(i64::from(p.shards.max(1))),
                        SqlValue::Int(i64::from(p.shard)),
                    ],
                ),
            ])
            .await?;
        let rows = self
            .sql
            .query(
                OWNED,
                &[
                    text(&p.id),
                    text(&holder),
                    SqlValue::Int(now.0),
                    SqlValue::Int(i64::from(p.shards.max(1))),
                    SqlValue::Int(i64::from(p.shard)),
                    text(&gate_holder(unit_prefix(&name))),
                    text(&gate_idle_holder(unit_prefix(&name))),
                ],
            )
            .await?;
        let row = rows
            .first()
            .ok_or_else(|| BridgeError::Sql("gate: no count".into()))?;
        let (part, mine, all, gates) = (int(row, 0)?, int(row, 1)?, int(row, 2)?, int(row, 3)?);
        let whole = part == mine
            && part >= i64::from(p.count(0..p.max_conns))
            && all == gates
            && all >= i64::from(p.max_conns);
        // Under the lock still: a retirement has not come between.
        self.with(|i| match whole && i.record.mode == GateMode::Active {
            true => {
                let n = u32::try_from(part).unwrap_or(u32::MAX);
                i.record.seized.insert(p.part_name(), n);
            }
            false => {
                i.record.seized.remove(&p.part_name());
            }
        });
        Ok(())
    }

    async fn own(&self, p: &GateProvider, peers: &[GateProvider], now: UnixMs) -> Result<bool> {
        let mut all = true;
        for q in core::iter::once(p).chain(peers) {
            if !self.owned(q) {
                self.seize(q, now).await?;
                all &= self.owned(q);
            }
        }
        self.persist().await?;
        // Checked again as one step: a retirement may have come in
        // while the catalogue was asked.
        Ok(all && core::iter::once(p).chain(peers).all(|q| self.owned(q)))
    }

    async fn acquire(
        &self,
        p: &GateProvider,
        peers: &[GateProvider],
        background: bool,
        holder: &str,
        session: u64,
        now: UnixMs,
    ) -> Result<core::result::Result<Option<GatePermit>, Unowned>> {
        if core::iter::once(p)
            .chain(peers)
            .any(|q| q.shard >= q.shards.max(1))
        {
            return Err(BridgeError::Invalid("gate asked for a part that is none"));
        }
        match self.with(|i| i.record.mode) {
            GateMode::Retired => return Ok(Err(Unowned)),
            GateMode::Active => {}
            GateMode::Unset => self.with(|i| i.record.mode = GateMode::Active),
        }
        if !self.own(p, peers, now).await? {
            return Ok(Err(Unowned));
        }
        let warm = self.warm(now);
        let free = self.with(|i| i.core.free(p, peers, background, holder, now, warm));
        if free.is_none() {
            return Ok(Ok(None));
        }
        self.cover(background, now.0 + ttl_ms(background)).await?;
        let warm = self.warm(now);
        // One step, with nothing awaited: the mode, the ownership and
        // the horizon are those of this moment.
        Ok(self.with(|i| {
            let horizon = match background {
                true => i.saved.jobs_until.min(i.record.jobs_until),
                false => i.saved.reads_until.min(i.record.reads_until),
            };
            let owned = core::iter::once(p).chain(peers).all(|q| i.owned(q));
            if i.record.mode != GateMode::Active || !owned {
                return Err(Unowned);
            }
            if horizon < now.0 + ttl_ms(background) {
                return Ok(None);
            }
            let taken = i
                .core
                .acquire(p, peers, background, (holder, session), now, warm);
            let Some(permit) = taken else {
                return Ok(None);
            };
            let state = SessionState {
                id: session,
                seen: now.0,
                held: i.core.of_session(session, now.0),
            };
            // The host's limit is on the stored form, which may take
            // two bytes for each unit of a text that is not all ASCII.
            let fits = serde_json::to_string(&state).is_ok_and(|s| {
                let stored = match s.is_ascii() {
                    true => s.len(),
                    false => 2 * s.encode_utf16().count(),
                };
                stored <= SESSION_STATE_MAX
            });
            if !fits {
                i.core.release(&permit, session);
                return Ok(None);
            }
            Ok(Some(permit))
        }))
    }

    async fn renew(&self, permits: &[GatePermit], session: u64, now: UnixMs) -> Result<Vec<bool>> {
        for background in [true, false] {
            let any = self.with(|i| {
                permits
                    .iter()
                    .any(|p| i.core.class_of(p, session, now.0) == Some(background))
            });
            if any {
                self.cover(background, now.0 + ttl_ms(background)).await?;
            }
        }
        Ok(self.with(|i| {
            permits
                .iter()
                .map(|p| {
                    let class = i.core.class_of(p, session, now.0);
                    let covered = class.is_some_and(|background| {
                        let horizon = match background {
                            true => i.saved.jobs_until.min(i.record.jobs_until),
                            false => i.saved.reads_until.min(i.record.reads_until),
                        };
                        horizon >= now.0 + ttl_ms(background)
                    });
                    covered && i.core.renew(p, session, now)
                })
                .collect()
        }))
    }

    async fn activate(&self, providers: &[GateProvider], now: UnixMs) -> Result<bool> {
        self.with(|i| {
            if i.record.mode != GateMode::Active {
                i.record.mode = GateMode::Active;
                i.record.seized.clear();
                i.seize_tried.clear();
            }
        });
        for p in providers {
            self.seize(p, now).await?;
        }
        self.persist().await?;
        Ok(providers.iter().all(|p| self.owned(p)))
    }

    async fn retire(&self, now: UnixMs) -> Result<bool> {
        self.with(|i| i.record.mode = GateMode::Retired);
        self.persist().await?;
        let _one = self.owning.lock().await;
        let warm = self.warm(now);
        let idle = self.with(|i| {
            let idle =
                i.record.mode == GateMode::Retired && i.core.live(now) == 0 && warm == Warm::Done;
            if idle {
                i.record.seized.clear();
            }
            idle
        });
        let Some(name) = self.with(|i| i.name.clone()).filter(|_| idle) else {
            return Ok(false);
        };
        self.persist().await?;
        let unit = unit_prefix(&name);
        self.sql
            .batch(vec![
                (
                    IDLE,
                    vec![text(&gate_holder(&name)), text(&gate_idle_holder(&name))],
                ),
                (
                    HAND_BACK,
                    vec![text(&gate_idle_holder(unit)), text(&gate_holder(unit))],
                ),
            ])
            .await?;
        Ok(true)
    }

    pub async fn handle(
        &self,
        session: Option<u64>,
        request: GateRequest,
        now: UnixMs,
    ) -> Result<GateReply> {
        self.resume(Vec::new(), now).await?;
        self.with(|i| {
            i.name.get_or_insert(request.gate.clone());
        });
        if self.with(|i| i.name.as_deref() != Some(request.gate.as_str())) {
            return Err(BridgeError::Invalid("gate asked under another name"));
        }
        let (mut taken, mut unowned) = (Vec::new(), false);
        let answers = self
            .answer(session, &request.ops, now, &mut taken, &mut unowned)
            .await;
        if let (Err(_), Some(session)) = (&answers, session) {
            self.with(|i| taken.iter().for_each(|p| i.core.release(p, session)));
        }
        Ok(GateReply {
            id: request.id,
            answers: answers?,
            load: self.with(|i| i.core.load(now)),
            unowned,
            failed: false,
        })
    }

    async fn answer(
        &self,
        session: Option<u64>,
        ops: &[GateOp],
        now: UnixMs,
        taken: &mut Vec<GatePermit>,
        unowned: &mut bool,
    ) -> Result<Vec<GateAnswer>> {
        let mut answers = Vec::with_capacity(ops.len());
        for op in ops {
            answers.push(match op {
                GateOp::Acquire {
                    provider,
                    peers,
                    background,
                    holder,
                } => {
                    let session = session
                        .ok_or(BridgeError::Invalid("gate asked for a slot on no session"))?;
                    let permit = self
                        .acquire(provider, peers, *background, holder, session, now)
                        .await?
                        .unwrap_or_else(|Unowned| {
                            *unowned = true;
                            None
                        });
                    taken.extend(permit.clone());
                    GateAnswer::Acquired(permit)
                }
                GateOp::Renew { permits } => GateAnswer::Renewed(match session {
                    Some(session) => self.renew(permits, session, now).await?,
                    None => vec![false; permits.len()],
                }),
                GateOp::Release { permits } => {
                    if let Some(session) = session {
                        self.with(|i| permits.iter().for_each(|p| i.core.release(p, session)));
                    }
                    GateAnswer::Released
                }
                GateOp::Load => GateAnswer::Load(self.with(|i| i.core.load(now))),
                GateOp::Activate { providers } => {
                    GateAnswer::Activated(self.activate(providers, now).await?)
                }
                GateOp::Retire => GateAnswer::Retired(self.retire(now).await?),
            });
        }
        Ok(answers)
    }

    pub fn record(&self) -> Option<GateRecord> {
        self.inner.borrow().as_ref().map(|i| i.record.clone())
    }
}

struct Unowned;

impl Inner {
    fn owned(&self, p: &GateProvider) -> bool {
        self.record
            .seized
            .get(&p.part_name())
            .is_some_and(|n| *n >= p.count(0..p.max_conns))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermitMode {
    Catalog,
    Gate,
}

impl PermitMode {
    pub fn from_var(raw: Option<&str>) -> core::result::Result<Self, String> {
        match raw.map(str::trim) {
            None | Some("") | Some("d1") => Ok(PermitMode::Catalog),
            Some("do") => Ok(PermitMode::Gate),
            Some(_) => Err("PERMITS must be d1 or do".to_string()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateSharding {
    Account,
    One,
}

pub const MAX_GATE_SHARDS: u32 = 64;

pub fn shards_from_var(raw: Option<&str>) -> core::result::Result<u32, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok(1),
        Some(raw) => match raw.parse::<u32>() {
            Ok(n) if (1..=MAX_GATE_SHARDS).contains(&n) => Ok(n),
            _ => Err(format!("PERMIT_SHARDS must be 1 to {MAX_GATE_SHARDS}")),
        },
    }
}

impl GateSharding {
    pub fn from_var(raw: Option<&str>) -> core::result::Result<Self, String> {
        match raw.map(str::trim) {
            None | Some("") | Some("account") => Ok(GateSharding::Account),
            Some("one") => Ok(GateSharding::One),
            Some(_) => Err("PERMIT_GATES must be account or one".to_string()),
        }
    }

    pub fn unit_of(self, p: &GateProvider) -> String {
        match (self, p.pool_limit()) {
            (GateSharding::One, _) => "all".to_string(),
            (GateSharding::Account, Some((pool, _))) => format!("pool.{pool}"),
            (GateSharding::Account, None) => format!("account.{}", p.id),
        }
    }
}

pub fn gate_name(unit: &str, shard: u32) -> String {
    format!("permits:{unit}:{shard}")
}

fn first_shard(holder: &str, shards: u32) -> u32 {
    let hash = holder.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    u32::try_from(hash % u64::from(shards.max(1))).expect("remainder below shard count")
}

pub const HINT_MS: i64 = 30_000;

pub const LINK_IDLE_MS: i64 = PERMIT_SECS as i64 * 1000 + 30_000;

/// On Workers it is a WebSocket to the object, which costs a request to
/// open and a twentieth of one per message after.
#[allow(async_fn_in_trait)]
pub trait GateSession {
    async fn call(&self, request: GateRequest) -> Result<GateReply>;
    fn close(&self);
}

#[allow(async_fn_in_trait)]
pub trait GateTransport {
    type Session: GateSession;
    async fn open(&self, request: GateRequest) -> Result<(Self::Session, GateReply)>;
    async fn call(&self, request: GateRequest) -> Result<GateReply>;
}

pub trait PermitGate {
    fn active(&self) -> bool;
    fn acquire<'a>(
        &'a self,
        p: &'a ProviderConfig,
        class: PermitClass,
        holder: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<Permit>>>;
    fn renew<'a>(&'a self, permits: &'a [Permit]) -> LocalBoxFuture<'a, Result<Vec<bool>>>;
    fn release<'a>(&'a self, permit: &'a Permit) -> LocalBoxFuture<'a, Result<()>>;
    fn forget(&self, permit: &Permit);
    fn load(&self) -> LocalBoxFuture<'_, Result<Vec<GateLoad>>>;
    fn hint(&self, now: UnixMs) -> Vec<GateLoad>;
    fn unowned(&self) -> bool;
    fn sweep<'a>(&'a self, seized_by: &'a [String]) -> LocalBoxFuture<'a, Result<()>>;
}

#[derive(Default)]
struct Slot {
    answer: Option<Result<GateAnswer>>,
    lost: bool,
    gone: bool,
    waker: Option<core::task::Waker>,
}

type Waiting = (GateOp, Rc<RefCell<Slot>>);

struct Carried(Vec<Rc<RefCell<Slot>>>);

impl Carried {
    fn settle(&mut self, mut answer: impl FnMut() -> Option<Result<GateAnswer>>) {
        for slot in self.0.drain(..) {
            let mut slot = slot.borrow_mut();
            match answer() {
                Some(answer) => slot.answer = Some(answer),
                None => slot.lost = true,
            }
            if let Some(waker) = slot.waker.take() {
                waker.wake();
            }
        }
    }
}

impl Drop for Carried {
    fn drop(&mut self) {
        self.settle(|| None);
    }
}

type Channel = (String, Option<String>);

struct Link<S> {
    session: Option<Rc<S>>,
    tokens: BTreeSet<u64>,
    used: i64,
    turn: Rc<AsyncMutex<()>>,
}

type Links<S> = BTreeMap<(String, String), Link<S>>;

pub struct GateClient<T: GateTransport> {
    transport: T,
    clock: Box<dyn Fn() -> UnixMs>,
    mode: PermitMode,
    sharding: GateSharding,
    shards: u32,
    providers: Vec<GateProvider>,
    queue: RefCell<BTreeMap<Channel, Vec<Waiting>>>,
    links: RefCell<Links<T::Session>>,
    hints: RefCell<BTreeMap<String, (i64, Vec<GateLoad>)>>,
    unowned: core::cell::Cell<bool>,
    next_id: core::cell::Cell<u64>,
}

struct Asking(Rc<RefCell<Slot>>);

impl Drop for Asking {
    fn drop(&mut self) {
        self.0.borrow_mut().gone = true;
    }
}

// Resumes in the same round of the event loop it was awaited in: a
// batch is made of the calls one request started together, never of
// those of a later request.
struct YieldOnce(bool);

impl core::future::Future for YieldOnce {
    type Output = ();
    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<()> {
        if self.0 {
            return core::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        core::task::Poll::Pending
    }
}

fn sum_load(parts: Vec<GateLoad>) -> Vec<GateLoad> {
    let mut load: BTreeMap<String, GateLoad> = BTreeMap::new();
    for part in parts {
        match load.get_mut(&part.provider) {
            Some(sum) => {
                sum.held += part.held;
                sum.holders += part.holders;
                sum.background_holders += part.background_holders;
                sum.uses += part.uses;
            }
            None => {
                load.insert(part.provider.clone(), part);
            }
        }
    }
    load.into_values().collect()
}

fn unexpected() -> BridgeError {
    BridgeError::Sql("gate: unexpected answer".into())
}

fn refused() -> BridgeError {
    BridgeError::Sql("gate: request not answered".into())
}

impl<T: GateTransport> GateClient<T> {
    pub fn new(
        transport: T,
        clock: impl Fn() -> UnixMs + 'static,
        mode: PermitMode,
        sharding: GateSharding,
        shards: u32,
        providers: &[ProviderConfig],
    ) -> Self {
        GateClient {
            transport,
            clock: Box::new(clock),
            links: RefCell::new(BTreeMap::new()),
            hints: RefCell::new(BTreeMap::new()),
            unowned: core::cell::Cell::new(false),
            next_id: core::cell::Cell::new(0),
            mode,
            sharding,
            shards: shards.clamp(1, MAX_GATE_SHARDS),
            providers: providers.iter().map(GateProvider::from).collect(),
            queue: RefCell::new(BTreeMap::new()),
        }
    }

    pub fn into_gate(self) -> Rc<dyn PermitGate>
    where
        T: 'static,
    {
        Rc::new(self)
    }

    fn shards_of(&self, p: &GateProvider) -> u32 {
        let unit = self.sharding.unit_of(p);
        self.providers
            .iter()
            .filter(|q| self.sharding.unit_of(q) == unit)
            .flat_map(|q| [Some(q.max_conns), q.max_ips, q.pool_max_conns])
            .flatten()
            .map(|limit| limit - reserve(limit))
            .fold(self.shards, u32::min)
            .max(1)
    }

    fn gate_of_slot(&self, provider: &str, slot: u32) -> Result<String> {
        self.providers
            .iter()
            .find(|p| p.id == provider)
            .map(|p| gate_name(&self.sharding.unit_of(p), slot % self.shards_of(p)))
            .ok_or(BridgeError::Invalid("permit of an unknown provider"))
    }

    fn gates(&self) -> BTreeMap<String, Vec<GateProvider>> {
        let mut gates: BTreeMap<String, Vec<GateProvider>> = BTreeMap::new();
        for p in &self.providers {
            let (unit, shards) = (self.sharding.unit_of(p), self.shards_of(p));
            for shard in 0..shards {
                gates
                    .entry(gate_name(&unit, shard))
                    .or_default()
                    .push(p.part(shard, shards));
            }
        }
        gates
    }

    fn request(&self, gate: &str, ops: Vec<GateOp>) -> GateRequest {
        self.next_id.set(self.next_id.get().wrapping_add(1));
        GateRequest {
            id: self.next_id.get(),
            gate: gate.to_string(),
            ops,
        }
    }

    fn heard(&self, gate: &str, reply: &GateReply) {
        let now = (self.clock)().0;
        let mut hints = self.hints.borrow_mut();
        hints.insert(gate.to_string(), (now, reply.load.clone()));
        if reply.unowned {
            self.unowned.set(true);
        }
    }

    fn is_open(&self, key: &(String, String), session: &Rc<T::Session>) -> bool {
        let links = self.links.borrow();
        let now = links.get(key).and_then(|link| link.session.as_ref());
        now.is_some_and(|now| Rc::ptr_eq(now, session))
    }

    fn link_of(&self, permit: &Permit) -> Option<(String, String)> {
        let gate = self.gate_of_slot(&permit.provider, permit.slot).ok()?;
        let links = self.links.borrow();
        let mut held = links
            .iter()
            .filter(|((g, _), link)| *g == gate && link.tokens.contains(&permit.token));
        held.next().map(|(key, _)| key.clone())
    }

    async fn send(&self, channel: &Channel, ops: Vec<GateOp>) -> Result<Vec<GateAnswer>> {
        match channel {
            (gate, Some(holder)) => self.converse(gate, holder, ops).await,
            (gate, None) => {
                let n = ops.len();
                let reply = self.transport.call(self.request(gate, ops)).await?;
                self.heard(gate, &reply);
                match reply.answers.len() == n {
                    true => Ok(reply.answers),
                    false => Err(unexpected()),
                }
            }
        }
    }

    async fn converse(
        &self,
        gate: &str,
        holder: &str,
        ops: Vec<GateOp>,
    ) -> Result<Vec<GateAnswer>> {
        let key = (gate.to_string(), holder.to_string());
        let now = (self.clock)().0;
        let fresh = || Link {
            session: None,
            tokens: BTreeSet::new(),
            used: now,
            turn: Rc::new(AsyncMutex::new(())),
        };
        let turn = {
            let mut links = self.links.borrow_mut();
            // Not closed: a session of an invocation that has ended is
            // not this one's to touch, and ended with it.
            links
                .retain(|k, link| *k == key || UnixMs(now).within(UnixMs(link.used), LINK_IDLE_MS));
            let link = links.entry(key.clone()).or_insert_with(fresh);
            link.used = now;
            Rc::clone(&link.turn)
        };
        let _turn = turn.lock().await;
        let open = self
            .links
            .borrow()
            .get(&key)
            .and_then(|link| link.session.clone());
        let mut answers = None;
        if let Some(session) = open {
            match session.call(self.request(gate, ops.clone())).await {
                Ok(reply) if reply.failed => return Err(refused()),
                Ok(reply) if reply.answers.len() == ops.len() && self.is_open(&key, &session) => {
                    self.heard(gate, &reply);
                    answers = Some(reply.answers);
                }
                _ => {
                    session.close();
                    if let Some(link) = self.links.borrow_mut().get_mut(&key) {
                        link.session = None;
                        link.tokens.clear();
                    }
                }
            }
        }
        let answers = match answers {
            Some(answers) => answers,
            None => {
                let wanted = |op: &&GateOp| matches!(op, GateOp::Acquire { .. });
                let asked: Vec<GateOp> = ops.iter().filter(wanted).cloned().collect();
                let mut taken = Vec::new();
                if !asked.is_empty() {
                    let n = asked.len();
                    let (session, reply) = self.transport.open(self.request(gate, asked)).await?;
                    if reply.failed || reply.answers.len() != n {
                        session.close();
                        return Err(unexpected());
                    }
                    self.heard(gate, &reply);
                    let mut links = self.links.borrow_mut();
                    let link = links.entry(key.clone()).or_insert_with(fresh);
                    link.session = Some(Rc::new(session));
                    taken = reply.answers;
                }
                let mut taken = taken.into_iter();
                ops.iter()
                    .map(|op| match op {
                        GateOp::Acquire { .. } => taken.next().ok_or_else(unexpected),
                        GateOp::Renew { permits } => {
                            Ok(GateAnswer::Renewed(vec![false; permits.len()]))
                        }
                        GateOp::Release { .. } => Ok(GateAnswer::Released),
                        _ => Err(unexpected()),
                    })
                    .collect::<Result<Vec<GateAnswer>>>()?
            }
        };
        let mut links = self.links.borrow_mut();
        if let Some(link) = links.get_mut(&key) {
            for (op, answer) in ops.iter().zip(&answers) {
                match (op, answer) {
                    (_, GateAnswer::Acquired(Some(permit))) => {
                        link.tokens.insert(permit.token);
                    }
                    (GateOp::Release { permits }, _) => {
                        permits.iter().for_each(|p| {
                            link.tokens.remove(&p.token);
                        });
                    }
                    (GateOp::Renew { permits }, GateAnswer::Renewed(held)) => {
                        for (p, _) in permits.iter().zip(held).filter(|(_, held)| !**held) {
                            link.tokens.remove(&p.token);
                        }
                    }
                    _ => {}
                }
            }
            // An open socket can keep the invocation that opened it from
            // ending, so none is left for the gate to close.
            if link.tokens.is_empty() {
                if let Some(session) = link.session.take() {
                    session.close();
                }
                if Rc::strong_count(&link.turn) <= 2 {
                    links.remove(&key);
                }
            }
        }
        Ok(answers)
    }

    async fn ask(&self, gate: &Channel, op: GateOp) -> Result<GateAnswer> {
        let slot = Rc::new(RefCell::new(Slot::default()));
        self.queue
            .borrow_mut()
            .entry(gate.clone())
            .or_default()
            .push((op.clone(), slot.clone()));
        let _asking = Asking(slot.clone());
        YieldOnce(false).await;
        let mut batch = self.queue.borrow_mut().remove(gate).unwrap_or_default();
        batch.retain(|(op, slot)| !(slot.borrow().gone && matches!(op, GateOp::Acquire { .. })));
        if !batch.is_empty() {
            let (ops, slots): (Vec<GateOp>, Vec<_>) = batch.into_iter().unzip();
            let mut carried = Carried(slots);
            match self.send(gate, ops).await {
                Ok(answers) => {
                    let mut answers = answers.into_iter();
                    carried.settle(|| answers.next().map(Ok));
                }
                Err(e) => {
                    let text = e.to_string();
                    carried.settle(|| Some(Err(BridgeError::Sql(text.clone()))));
                }
            }
        }
        let answer = core::future::poll_fn(|cx| {
            let mut slot = slot.borrow_mut();
            match slot.answer.take() {
                Some(answer) => core::task::Poll::Ready(Some(answer)),
                None if slot.lost => core::task::Poll::Ready(None),
                None => {
                    slot.waker = Some(cx.waker().clone());
                    core::task::Poll::Pending
                }
            }
        })
        .await;
        match answer {
            Some(answer) => answer,
            None => self
                .send(gate, vec![op])
                .await?
                .pop()
                .ok_or_else(unexpected),
        }
    }
}

impl<T: GateTransport> PermitGate for GateClient<T> {
    fn active(&self) -> bool {
        self.mode == PermitMode::Gate
    }

    fn acquire<'a>(
        &'a self,
        p: &'a ProviderConfig,
        class: PermitClass,
        holder: &'a str,
    ) -> LocalBoxFuture<'a, Result<Option<Permit>>> {
        Box::pin(async move {
            let whole = GateProvider::from(p);
            let (unit, shards) = (self.sharding.unit_of(&whole), self.shards_of(&whole));
            let pool: Vec<&GateProvider> = match whole.pool_limit() {
                Some((pool, _)) => self
                    .providers
                    .iter()
                    .filter(|q| {
                        q.id != p.id && q.pool_limit().is_some_and(|(name, _)| name == pool)
                    })
                    .collect(),
                None => Vec::new(),
            };
            let first = first_shard(holder, shards);
            for step in 0..shards {
                let shard = (first + step) % shards;
                let op = GateOp::Acquire {
                    provider: whole.part(shard, shards),
                    peers: pool.iter().map(|q| q.part(shard, shards)).collect(),
                    background: class == PermitClass::Background,
                    holder: holder.to_string(),
                };
                let channel = (gate_name(&unit, shard), Some(holder.to_string()));
                match self.ask(&channel, op).await? {
                    GateAnswer::Acquired(Some(g)) => {
                        return Ok(Some(Permit {
                            provider: g.provider,
                            slot: g.slot,
                            token: g.token,
                            class,
                        }))
                    }
                    GateAnswer::Acquired(None) => {}
                    _ => return Err(unexpected()),
                }
            }
            Ok(None)
        })
    }

    fn renew<'a>(&'a self, permits: &'a [Permit]) -> LocalBoxFuture<'a, Result<Vec<bool>>> {
        Box::pin(async move {
            let mut by_link: BTreeMap<Channel, Vec<usize>> = BTreeMap::new();
            for (i, p) in permits.iter().enumerate() {
                if let Some((gate, holder)) = self.link_of(p) {
                    by_link.entry((gate, Some(holder))).or_default().push(i);
                }
            }
            let answers = join_all(by_link.iter().map(|(channel, at)| {
                let permits = at.iter().map(|i| GatePermit::from(&permits[*i])).collect();
                self.ask(channel, GateOp::Renew { permits })
            }))
            .await;
            let mut held = vec![false; permits.len()];
            for ((_, at), answer) in by_link.iter().zip(answers) {
                match answer? {
                    GateAnswer::Renewed(renewed) if renewed.len() == at.len() => {
                        for (i, ok) in at.iter().zip(renewed) {
                            held[*i] = ok;
                        }
                    }
                    _ => return Err(unexpected()),
                }
            }
            Ok(held)
        })
    }

    fn release<'a>(&'a self, permit: &'a Permit) -> LocalBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some((gate, holder)) = self.link_of(permit) else {
                return Ok(());
            };
            let op = GateOp::Release {
                permits: vec![GatePermit::from(permit)],
            };
            match self.ask(&(gate, Some(holder)), op).await? {
                GateAnswer::Released => Ok(()),
                _ => Err(unexpected()),
            }
        })
    }

    fn forget(&self, permit: &Permit) {
        let Some(key) = self.link_of(permit) else {
            return;
        };
        let Ok(mut links) = self.links.try_borrow_mut() else {
            return;
        };
        let Some(link) = links.get_mut(&key) else {
            return;
        };
        link.tokens.remove(&permit.token);
        if link.tokens.is_empty() {
            if let Some(session) = link.session.take() {
                session.close();
            }
            if Rc::strong_count(&link.turn) <= 1 {
                links.remove(&key);
            }
        }
    }

    fn load(&self) -> LocalBoxFuture<'_, Result<Vec<GateLoad>>> {
        Box::pin(async move {
            let gates = self.gates();
            let channels: Vec<Channel> = gates.into_keys().map(|gate| (gate, None)).collect();
            let answers = join_all(channels.iter().map(|c| self.ask(c, GateOp::Load))).await;
            let mut parts = Vec::new();
            for answer in answers {
                let GateAnswer::Load(part) = answer? else {
                    return Err(unexpected());
                };
                parts.extend(part);
            }
            Ok(sum_load(parts))
        })
    }

    fn hint(&self, now: UnixMs) -> Vec<GateLoad> {
        let hints = self.hints.borrow();
        let fresh = hints
            .values()
            .filter(|(at, _)| now.within(UnixMs(*at), HINT_MS));
        sum_load(fresh.flat_map(|(_, load)| load.iter().cloned()).collect())
    }

    fn unowned(&self) -> bool {
        self.unowned.replace(false)
    }

    fn sweep<'a>(&'a self, seized_by: &'a [String]) -> LocalBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mine = match self.mode {
                PermitMode::Gate => self.gates(),
                PermitMode::Catalog => BTreeMap::new(),
            };
            let mut first_error = Ok(());
            for gate in seized_by.iter().filter(|g| !mine.contains_key(*g)) {
                let alone = (gate.clone(), None);
                if let Err(e) = self.send(&alone, vec![GateOp::Retire]).await {
                    first_error = first_error.and(Err(e));
                }
            }
            for (gate, providers) in mine {
                let alone = (gate, None);
                let told = self.send(&alone, vec![GateOp::Activate { providers }]);
                if let Err(e) = told.await {
                    first_error = first_error.and(Err(e));
                }
            }
            first_error
        })
    }
}

const SEED_PG: &str = "INSERT INTO provider_permits(provider_id, slot) \
     WITH RECURSIVE s(n) AS (SELECT 0::bigint UNION ALL SELECT n + 1 FROM s WHERE n + 1 < ?2) \
     SELECT ?1, n FROM s WHERE n < ?2 ON CONFLICT DO NOTHING";

// In the order in which an acquire frees expired slots (`REAP_EXPIRED_PG`).
const SEIZE_PG: &str = "UPDATE provider_permits \
     SET token = token + 1, holder = ?2, lease_until = ?3, pool = ?5, background = 0 \
     WHERE provider_id = ?1 AND slot IN (SELECT slot FROM provider_permits \
       WHERE provider_id = ?1 AND lease_until < ?4 AND slot % ?6 = ?7 \
       ORDER BY slot FOR UPDATE)";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub(crate) fn pg_statements() -> Vec<(String, Vec<SqlValue>)> {
    const I: SqlValue = SqlValue::Int(0);
    const T: SqlValue = SqlValue::Text(String::new());
    vec![
        (SEED_PG.to_owned(), vec![T, I]),
        (SEIZE_PG.to_owned(), vec![T, T, I, I, T, I, I]),
        (WAKE.to_owned(), vec![T, T]),
        (OWNED.to_owned(), vec![T, T, I, I, I, T, T]),
        (HAND_BACK.to_owned(), vec![T, T]),
    ]
}

#[cfg(all(
    test,
    feature = "pg-test-record",
    feature = "testkit-pg",
    not(target_arch = "wasm32")
))]
pub(crate) mod pg_background_fixture {
    use std::path::{Path, PathBuf};
    use tokio_postgres::{Client, Transaction};

    pub(crate) async fn connect() -> Option<Client> {
        let url = std::env::var("VELMORA_TEST_PG_URL").ok()?;
        let config = url
            .parse()
            .unwrap_or_else(|_| panic!("invalid PostgreSQL test configuration"));
        let (db, _driver) = crate::testkit::connect_test_postgres(&config)
            .await
            .expect("connect to the Postgres test database");
        Some(db)
    }

    pub(crate) async fn transaction(db: &mut Client) -> Transaction<'_> {
        transaction_seeded(db, "").await
    }

    pub(crate) async fn transaction_seeded<'a>(db: &'a mut Client, seed: &str) -> Transaction<'a> {
        let migrations = std::env::var_os("VELMORA_TEST_PG_BASELINE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../workers/s3-bridge/pg")
            });
        let tx = db.transaction().await.unwrap();
        let pid: i32 = tx
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        let schema = format!("background_fixture_{pid}");
        tx.batch_execute(&format!(
            "CREATE SCHEMA {schema}; SET LOCAL search_path TO {schema}, pg_temp"
        ))
        .await
        .unwrap();
        let migration = |name: &str| std::fs::read_to_string(migrations.join(name)).unwrap();
        tx.batch_execute(&migration("0001_baseline_pre.sql"))
            .await
            .unwrap();
        tx.batch_execute("INSERT INTO usage_global(id) VALUES (1), (2)")
            .await
            .unwrap();
        if !seed.is_empty() {
            tx.batch_execute(seed).await.unwrap();
        }
        tx.batch_execute(&migration("0002_baseline_post.sql"))
            .await
            .unwrap();
        tx.batch_execute(&migration("0003_usage_statement_triggers.sql"))
            .await
            .unwrap();
        tx
    }

    pub(crate) fn sql(statement: &str) -> String {
        statement.replace('?', "$")
    }
}

#[cfg(all(
    test,
    feature = "pg-test-record",
    feature = "testkit-pg",
    not(target_arch = "wasm32")
))]
mod postgres_tests {
    use super::{pg_background_fixture as pg, HAND_BACK, IDLE, OWNED, SEED, SEED_PG, SEIZE, WAKE};
    use crate::testkit::RusqliteSql;
    use rusqlite::params;

    #[tokio::test]
    async fn gate_sql_matches_sqlite_and_postgres() {
        const ACTIVE: &str = "active:é:";
        const RETIRED: &str = "retired:é:";
        const HOLDER: &str = "active:é:a";
        const SIBLING: &str = "active:é:b";
        const IDLE_A: &str = "retired:é:a";
        const IDLE_B: &str = "retired:é:b";
        let sqlite = RusqliteSql::with_schema_unarmed().unwrap();
        sqlite.with_conn(|db| {
            assert_eq!(db.execute(SEED, params!["p", 4]).unwrap(), 4);
            for (shard, holder) in [(0_i64, HOLDER), (1, SIBLING)] {
                assert_eq!(
                    db.execute(SEIZE, params!["p", holder, 100, 10, "shared", 2, shard])
                        .unwrap(),
                    2
                );
            }
            let cols = db
                .query_row(
                    OWNED,
                    params!["p", HOLDER, 11, 2, 0, ACTIVE, RETIRED],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    },
                )
                .unwrap();
            assert_eq!(cols, (2, 2, 4, 4));
            assert_eq!(db.execute(IDLE, params![HOLDER, IDLE_A]).unwrap(), 2);
            assert_eq!(db.execute(HAND_BACK, params![RETIRED, ACTIVE]).unwrap(), 0);
            assert_eq!(db.execute(WAKE, params![IDLE_A, HOLDER]).unwrap(), 2);
            assert_eq!(db.execute(IDLE, params![HOLDER, IDLE_A]).unwrap(), 2);
            assert_eq!(db.execute(IDLE, params![SIBLING, IDLE_B]).unwrap(), 2);
            assert_eq!(db.execute(HAND_BACK, params![RETIRED, ACTIVE]).unwrap(), 4);
        });
        let Some(mut db) = pg::connect().await else {
            return;
        };
        let tx = pg::transaction(&mut db).await;
        assert_eq!(
            tx.execute(&pg::sql(SEED_PG), &[&"p", &4_i64])
                .await
                .unwrap(),
            4
        );
        for (shard, holder) in [(0_i64, HOLDER), (1, SIBLING)] {
            assert_eq!(
                tx.execute(
                    &pg::sql(SEIZE),
                    &[&"p", &holder, &100_i64, &10_i64, &"shared", &2_i64, &shard]
                )
                .await
                .unwrap(),
                2
            );
        }
        let owned = format!("SELECT mine::bigint,held::bigint,total,gate::bigint FROM ({}) AS owned(mine,held,total,gate)", pg::sql(OWNED));
        let row = tx
            .query_one(
                &owned,
                &[&"p", &HOLDER, &11_i64, &2_i64, &0_i64, &ACTIVE, &RETIRED],
            )
            .await
            .unwrap();
        assert_eq!(
            (0..4).map(|i| row.get::<_, i64>(i)).collect::<Vec<_>>(),
            [2, 2, 4, 4]
        );
        let idle = pg::sql(IDLE);
        let hand_back = pg::sql(HAND_BACK);
        assert_eq!(tx.execute(&idle, &[&HOLDER, &IDLE_A]).await.unwrap(), 2);
        assert_eq!(
            tx.execute(&hand_back, &[&RETIRED, &ACTIVE]).await.unwrap(),
            0
        );
        assert_eq!(
            tx.execute(&pg::sql(WAKE), &[&IDLE_A, &HOLDER])
                .await
                .unwrap(),
            2
        );
        assert_eq!(tx.execute(&idle, &[&HOLDER, &IDLE_A]).await.unwrap(), 2);
        assert_eq!(tx.execute(&idle, &[&SIBLING, &IDLE_B]).await.unwrap(), 2);
        assert_eq!(
            tx.execute(&hand_back, &[&RETIRED, &ACTIVE]).await.unwrap(),
            4
        );
        tx.rollback().await.unwrap();
    }
}
