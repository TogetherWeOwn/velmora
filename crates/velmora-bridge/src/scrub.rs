//! Scrub and repair (H5/H6): released extents are read back from Usenet
//! alone, on a schedule, and what has been lost is put back.
//!
//! # A run
//!
//! The cron dispatcher sends one [`Job::Scrub`](crate::types::Job) while
//! `SCRUB=on` and no run holds the scrub's lease. A run takes the lease
//! (one run at a time; every write it makes names the lease's token),
//! looks at a few due loss confirmations ([`CONFIRMS_PER_RUN`]), then
//! checks the extents that are due, the one due longest first, a page at
//! a time, and ends after `SCRUB_EXTENTS_PER_RUN` extents, after
//! `SCRUB_RUN_SECS`, when repair reconstruction has no slot, or when
//! the breaker trips. An unavailable copy check defers only that copy.
//! The lease lasts as long as a queue invocation can
//! ([`JOB_MAX_AGE_MS`]), so a run that died frees it by itself.
//!
//! # A check
//!
//! - Each counting backbone has separate STAT and full read-back clocks.
//!   STAT checks every article. A miss needs a 430 from HEAD on the same
//!   connection, or from BODY when HEAD is unsupported. A full check
//!   verifies every article and the assembled ciphertext on that backbone
//!   alone, including the hashes of any parity articles.
//! - Only a confirmed loss uses the multi-backbone cold reader to source
//!   repair bytes. That reconstruction never advances another copy's clock.
//!
//! # A loss
//!
//! - Seen once, it is recorded `suspect` and checked again after
//!   `SCRUB_CONFIRM_SECS`: a provider that answered `430` for a moment
//!   costs one more read, not a repair.
//! - Seen again, the extent is re-pinned ([`Catalog::scrub_repin`]): the
//!   verified ciphertext goes back to the safety store, the extent back
//!   to `held` and its outbox row back to `verify`. The verify stage
//!   posts what a backbone lacks under the stored message-ids and reads
//!   it back, and the release needs `REQUIRED_BACKBONES` and the minimum
//!   age again, as for any upload. The bytes come from Usenet (another
//!   backbone, or the extent's parity, which the reader rebuilds lost
//!   articles from), else from the cache copy, else from the safety copy
//!   if it is still in R2; each is checked against the extent's digest
//!   first.
//! - A loss is re-pinned only once its first sighting is at least
//!   [`REPIN_MIN_LOSS_AGE_MS`] old. Eviction keeps the safety copy of an
//!   extent with a loss on record, so an eviction that passed its check
//!   before the loss was recorded has ended (a queue invocation lasts at
//!   most [`JOB_MAX_AGE_MS`]) before the re-pin, and its delete cannot
//!   take the copy the re-pin keeps.
//! - Every safety copy the scrub writes after its last catalogue check
//!   (after the re-pin, or in the repair watch) is followed by a guarded
//!   GC row: garbage collection that ended before the PUT landed, or a
//!   PUT whose reply was lost, cannot leave the copy behind.
//! - No intact copy anywhere: `unrecoverable`, an alert line, and a
//!   check again after `SCRUB_CONFIRM_SECS` (a backbone that was down
//!   may come back).
//! - A re-pinned extent is looked at again when its repair should have
//!   ended ([`repair_bound_secs`]). Still pinned, it is `stalled`, with an
//!   alert line; a safety copy that is gone meanwhile is written again.
//!
//! # Valves
//!
//! - The breaker: if 8 or more extents and more than 12% of the checks
//!   of one kind on a backbone find loss, the run stops
//!   and repairs nothing more there. That is a backbone event (an outage,
//!   a purge, a provider answering `430` while throttled), not lost
//!   articles: re-pinning would copy the store back into R2. From then on
//!   at most one loss a run on that backbone is re-pinned
//!   ([`BLOCKED_REPINS_PER_RUN`]); the others stay `suspect`, until 8
//!   checks in a row, across runs, find nothing lacking there. A BODY
//!   incident requires clean BODY checks.
//! - At most `SCRUB_REPAIRS_PER_RUN` re-pins per run.
//!
//! # Schedules
//!
//! - `SCRUB_INTERVAL_DAYS`: the STAT check of every copy.
//! - `SCRUB_FULL_INTERVAL_DAYS`: the full read-back of every copy, or
//!   `off`: none on a schedule. A loss still gets its confirming read in
//!   full, and the age sample still reads its extents in full.
//! - `SCRUB_AGE_SAMPLE_PER_WEEK` (the age sample): each week, each
//!   counting backbone's copies of that many of the oldest live released
//!   extents by the newest post of their articles are read in full,
//!   through the same check as a scheduled full read-back, after the due
//!   checks of the run and within [`SAMPLE_RESERVE`] extents of its quota
//!   kept for it (fewer if the due checks would keep less than
//!   [`INCIDENT_MIN_EXTENTS`], none once the week's reads are done). That time is set on each copy when it is enrolled, the
//!   same for every plan kind, and never moves; a backbone with a copy
//!   enrolled before the key existed is refused.
//!   - Passed over, uncounted: a copy not enrolled or with no post time
//!     on record; one with a loss (full or STAT) on record, which its own
//!     deadline confirms, or a legacy recheck pending; an extent no
//!     longer released or not live; one re-posted (its fresh copy says
//!     nothing of retention); one whose plan or parity addendum cannot be
//!     read, or whose articles are not all posted.
//!   - The sample waits while extents wait for enrollment. A copy found
//!     lacking is an alert (`scrub-sample-miss`) and a loss on record,
//!     confirmed and repaired as any other. Each read is logged with the
//!     age of its newest post, and the week's counts are kept in
//!     `scan_cursors` (`scrub-sample:<backbone>`): the retention the
//!     backbones keep for this data, measured.
//!   - The count is taken before each read, so runs that die read no
//!     more. A backbone reads at most `SCRUB_AGE_SAMPLE_PER_WEEK` + 1
//!     times in a week: the extra one a read that began just past the
//!     week's turn and was counted against the old week. A run reads at
//!     most [`SCRUB_PAGE`] of them per backbone. 0 turns it off.

use std::collections::BTreeMap;

use futures_util::future::{select, Either};
use futures_util::stream::{FuturesUnordered, StreamExt};
use sha2::{Digest, Sha256};

use crate::fetch::ProviderSession;
use crate::fetch::{
    cold_step_bytes, read_articles, scrub_stat, ColdFetch, ColdReader, ColdStats, StatConfirms,
};
use crate::jobtable::JOB_MAX_AGE_MS;
use crate::plan::StoredPlan;
use crate::pool::Pool;
use crate::ports::{BlobMeta, BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::ports::{Guard, PermitClass};
use crate::post::Stop;
use crate::types::{
    ArticleRow, ArticleState, BridgeError, ExtentId, ExtentRow, JobOutcome, ProviderConfig, Result,
    SafetyState, ScrubCandidate, ScrubCheck, ScrubEnd, ScrubResult, ScrubRun, UnixMs,
};
use crate::verify::{release_backbones, MISSING_BACKOFF_SECS, REVERIFY_SECS};

pub const SCRUB_PAGE: u32 = 8;

#[expect(clippy::cast_possible_truncation, reason = "ASK_MANY is 32")]
const STAT_CONFIRM_COMMANDS_PER_RUN: u32 = 2 * crate::ports::ASK_MANY as u32;

/// The breaker trips when at least this many extents of a run lack
/// articles on one backbone...
pub const INCIDENT_MIN_EXTENTS: u32 = 8;
/// ...and they are more than this share, in percent, of the extents the
/// run checked. 1 % of articles lost everywhere hits 11.4 % of extents
/// of 12 articles (the repair-data design, section 5.4); beyond that the
/// cause is the backbone, not the articles.
pub const INCIDENT_PERCENT: u32 = 12;

/// Due loss confirmations a run completes at most before its other work.
/// Fewer than the breaker needs, so they alone never trip it.
pub const CONFIRMS_PER_RUN: u32 = 4;
const _: () = assert!(CONFIRMS_PER_RUN < INCIDENT_MIN_EXTENTS);

/// How old the first sighting of a loss must be before it is re-pinned:
/// two queue invocations. Eviction keeps the safety copy of an extent
/// with a loss on record (`EVICT_SAFETY_STILL_OK`), and an eviction
/// that passed its check before the loss was recorded deletes within
/// one invocation of that check. The second invocation covers the scrub
/// run that wrote the record after it saw the loss. Production confirm
/// intervals (at least an hour) are longer; this binds in dev only.
pub const REPIN_MIN_LOSS_AGE_MS: i64 = 2 * JOB_MAX_AGE_MS;

pub const RECONCILE_MAX: u32 = 256;

/// Re-pins a run makes at most for losses on a backbone under an
/// incident: one, the least that is not none. A loss that lasts on one
/// backbone (a takedown of one large object) trips the breaker again on
/// every run and would otherwise never be repaired; during a backbone
/// outage this costs at most one extent pinned and verified per run.
pub const BLOCKED_REPINS_PER_RUN: u32 = 1;

pub fn repair_bound_secs(safety_min_age_secs: u32, confirm_secs: u32) -> u64 {
    let waits: u64 = MISSING_BACKOFF_SECS.iter().map(|s| u64::from(*s)).sum();
    u64::from(safety_min_age_secs) + waits + u64::from(REVERIFY_SECS) + u64::from(confirm_secs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairSource {
    Usenet,
    Parity,
    Cache,
    Safety,
}

impl RepairSource {
    pub fn as_str(self) -> &'static str {
        match self {
            RepairSource::Usenet => "usenet",
            RepairSource::Parity => "parity",
            RepairSource::Cache => "cache",
            RepairSource::Safety => "safety",
        }
    }
}

fn rebuilt(before: &ColdStats, after: &ColdStats) -> u32 {
    after.rebuilt.saturating_sub(before.rebuilt)
}

enum Presence {
    Complete { intact: bool, bytes: u64 },
    Unknown,
    Unread,
}

const DAY_MS: i64 = 86_400_000;
pub const WEEK_MS: i64 = 7 * DAY_MS;

/// 2^53 - 1, exact wherever a number travels, and some 285,000 years away.
pub const NEVER_MS: i64 = (1 << 53) - 1;

/// The full phase of a deadline asked for once, under
/// `SCRUB_FULL_INTERVAL_DAYS=off`: a pending loss of a legacy result,
/// rechecked in full at enrollment. Read when due, then never again.
pub const RETRY_PHASE_MS: i64 = 0;

pub const SAMPLE_RESERVE: u32 = 2;

const SAMPLE_PAGES_PER_RUN: u32 = 8;

fn next_cadence(due: UnixMs, now: UnixMs, interval: i64) -> UnixMs {
    let elapsed = now.0.saturating_sub(due.0).rem_euclid(interval);
    now.plus_ms(interval - elapsed)
}

fn intervals(cfg: &crate::config::ScrubConfig) -> [i64; 2] {
    [
        i64::from(cfg.interval_days) * DAY_MS,
        cfg.full_interval_days
            .map_or(0, |days| i64::from(days) * DAY_MS),
    ]
}

fn after_interval(now: UnixMs, interval: i64) -> UnixMs {
    match interval {
        0 => UnixMs(NEVER_MS),
        _ => now.plus_ms(interval),
    }
}

struct Found {
    lacking: Vec<String>,
    cipher: Option<Vec<u8>>,
    rebuilt: u32,
    interrupted: bool,
    /// The bytes the read holds, charged until the check is done with.
    _charge: Option<crate::ingress::Charge>,
}

#[derive(Default)]
struct CopyChecks {
    lacking: Vec<String>,
    observed: Vec<Observation>,
    busy: bool,
    deferred: bool,
    prior_loss: Option<UnixMs>,
    confirmed: Vec<String>,
    /// Whether the extent was recorded `ok` with its checks; `None`: that
    /// is still to be decided.
    recorded_ok: Option<bool>,
}

/// What the run found waiting and what it answered, for its log line.
#[derive(Default)]
struct Waits {
    loss_visits: u32,
    loss_age_ms: i64,
    due_ms: i64,
    /// The due checks answered on each backbone, STAT and full.
    answered: BTreeMap<String, [u32; 2]>,
}

enum Halt {
    Busy,
    Deferred,
    Stopped,
}

impl From<crate::types::BridgeError> for Halt {
    fn from(_: crate::types::BridgeError) -> Halt {
        Halt::Stopped
    }
}

struct Walk<'w, 's, C: Catalog, N: NntpConnector, T: Clock> {
    token: u64,
    run: &'w mut ScrubRun,
    breaker: &'w mut Breaker,
    blocked: Vec<String>,
    body_blocked: Vec<String>,
    deferred_checks: bool,
    /// The extents of which a copy was answered for.
    completed_visits: u32,
    stats: &'w mut Vec<ProviderSession<'s, C, N, T>>,
    stat_confirms: StatConfirms,
    refused: Vec<String>,
    unavailable: Vec<String>,
    blocked_repins: u32,
    clean: Vec<(String, u64)>,
    retry: Option<(UnixMs, u64)>,
    sampling: bool,
    sampled: Option<(bool, Option<UnixMs>)>,
    sample_week: Option<i64>,
    waits: Waits,
}

struct Observation {
    backbone: String,
    full: bool,
    intact: bool,
}

#[derive(Default)]
struct Breaker {
    samples: Vec<(String, bool, u32, u32)>,
}

impl Breaker {
    fn note(&mut self, observed: &[Observation]) {
        for check in observed {
            let bad = u32::from(!check.intact);
            match self
                .samples
                .iter_mut()
                .find(|(b, full, _, _)| *b == check.backbone && *full == check.full)
            {
                Some((_, _, checked, lost)) => {
                    *checked += 1;
                    *lost += bad;
                }
                None => self
                    .samples
                    .push((check.backbone.clone(), check.full, 1, bad)),
            }
        }
    }

    fn tripped(&self) -> Vec<(String, bool, u32, u32)> {
        self.samples
            .iter()
            .filter(|(_, _, checked, lost)| breaker_trips(*lost, *checked))
            .cloned()
            .collect()
    }
}

pub fn breaker_trips(lacking: u32, checked: u32) -> bool {
    lacking >= INCIDENT_MIN_EXTENTS
        && u64::from(lacking) * 100 > u64::from(checked) * u64::from(INCIDENT_PERCENT)
}

fn evidence_names(extent: &ExtentRow, backbone: &str) -> bool {
    extent
        .release_evidence
        .as_deref()
        .and_then(|raw| crate::verify::evidence_passes(raw, extent.plan_rev))
        .is_some_and(|passes| {
            passes
                .iter()
                .any(|(b, _)| crate::verify::label(b) == backbone)
        })
}

fn digest_ok(extent: &ExtentRow, bytes: &[u8]) -> bool {
    bytes.len() as u64 == extent.cipher_size
        && <[u8; 32]>::from(Sha256::digest(bytes)) == extent.cipher_sha256
}

fn stat_presence(found: Option<bool>) -> Presence {
    match found {
        Some(intact) => Presence::Complete { intact, bytes: 0 },
        None => Presence::Unknown,
    }
}

/// How long before `now` the earliest of the page's checks lies, by the
/// time `at` reads from each; 0 when none has one.
fn longest_wait(
    page: &[ScrubCandidate],
    now: UnixMs,
    at: impl Fn(&ScrubCheck) -> Option<UnixMs>,
) -> i64 {
    page.iter()
        .flat_map(|candidate| &candidate.checks)
        .filter_map(at)
        .min()
        .map_or(0, |first| now.0.saturating_sub(first.0))
}

/// The providers of one backbone in the order a check asks them, the one
/// whose session is already open first.
fn ask_order<'p, C: Catalog, N: NntpConnector, T: Clock>(
    pool: &Pool<'_>,
    providers: &[&'p ProviderConfig],
    refused: &[String],
    open: &[ProviderSession<'_, C, N, T>],
    plan: &[ArticleRow],
    now: UnixMs,
) -> Vec<&'p ProviderConfig> {
    // A provider past its retention answers 430 for what it no longer
    // keeps, which is no loss of the backbone.
    let oldest = plan.iter().filter_map(|a| a.posted_at).min();
    let askable = providers
        .iter()
        .copied()
        .filter(|p| !refused.contains(&p.id));
    let (mut fresh, expired): (Vec<_>, Vec<_>) = askable.partition(|p| p.retains(oldest, now));
    if fresh.is_empty() {
        fresh = expired;
    }
    let mut order = pool.order(fresh, PermitClass::Background);
    let held = |p: &&ProviderConfig| open.iter().any(|s| s.provider.id == p.id);
    if let Some(at) = order.iter().position(held) {
        let kept = order.remove(at);
        order.insert(0, kept);
    }
    order
}

impl<C, B, N, J, K, T> Bridge<C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    /// The queue job of a scrub run. Always acked: the next cron run
    /// sends another when the lease is free, and an extent that was not
    /// recorded is due as it was.
    pub async fn run_scrub(&self) -> JobOutcome {
        if self.cfg.scrub.on {
            let _ = self.scrub_run().await;
        }
        JobOutcome::Ack
    }

    pub async fn scrub_run(&self) -> Result<Option<ScrubRun>> {
        let started = self.clock.now();
        let until = started.plus_ms(JOB_MAX_AGE_MS);
        let Some(token) = self.catalog.scrub_take(started, until).await? else {
            return Ok(None);
        };
        let begun = async {
            self.reconcile_put_intents(started).await?;
            let state = self.catalog.scrub_state().await?;
            let reader = self.scrub_reader(self.cfg.scrub.sockets)?;
            Ok::<_, crate::types::BridgeError>((state, reader))
        };
        let (state, mut reader) = match begun.await {
            Ok(begun) => begun,
            Err(e) => {
                let now = self.clock.now();
                let _ = self.catalog.scrub_free(token, now).await;
                crate::trace::scrub_run(|| {
                    "ended=stopped before the first extent stat_miss_head_hit=0".to_owned()
                });
                return Err(e);
            }
        };
        let blocked = state.blocked();
        let mut clean = state.incident_clean_by;
        let body_blocked = state.incident_body_by;
        if clean.is_empty()
            && blocked.len() == 1
            && body_blocked.is_empty()
            && state.incident_clean != 0
        {
            clean.push((blocked[0].clone(), state.incident_clean));
        }
        let mut run = ScrubRun::default();
        let mut breaker = Breaker::default();
        let mut stats = Vec::new();
        let mut walk = Walk {
            token,
            run: &mut run,
            breaker: &mut breaker,
            blocked,
            body_blocked,
            deferred_checks: false,
            completed_visits: 0,
            stats: &mut stats,
            stat_confirms: StatConfirms {
                remaining: STAT_CONFIRM_COMMANDS_PER_RUN.into(),
                deadline: started.plus_secs(self.cfg.scrub.run_secs),
                head_hits: Default::default(),
            },
            refused: Vec::new(),
            unavailable: Vec::new(),
            blocked_repins: 0,
            clean,
            retry: None,
            sampling: false,
            sampled: None,
            sample_week: None,
            waits: Waits::default(),
        };
        let ended = self.scrub_pages(started, &mut reader, &mut walk).await;
        let mut blocked = core::mem::take(&mut walk.blocked);
        let mut body_blocked = core::mem::take(&mut walk.body_blocked);
        let mut clean = core::mem::take(&mut walk.clean);
        let no_copy_progress = walk.completed_visits == 0 && walk.deferred_checks;
        let head_hits = walk.stat_confirms.head_hits.take();
        let waits = core::mem::take(&mut walk.waits);
        ProviderSession::close_all(stats).await;
        reader.close().await;
        run.ended = ended;
        if no_copy_progress || (run.checked == 0 && ended == ScrubEnd::Busy) {
            crate::trace::alert(|| format!("scrub-no-progress ended={} checked=0", ended.as_str()));
        }
        if run.incident.is_some() {
            clean.clear();
        } else {
            blocked.retain(|name| {
                !clean
                    .iter()
                    .any(|(b, n)| b == name && *n >= u64::from(INCIDENT_MIN_EXTENTS))
            });
            clean.retain(|(name, _)| blocked.contains(name));
        }
        run.incident_clean = if blocked.len() == 1 {
            clean.first().map_or(0, |(_, n)| *n)
        } else {
            0
        };
        body_blocked.retain(|name| blocked.contains(name));
        run.blocked = blocked;
        run.incident_clean_by = clean;
        run.incident_body_by = body_blocked;
        let now = self.clock.now();
        let _ = self.catalog.scrub_end(token, &run, now).await;
        crate::trace::scrub_run(|| {
            format!(
                "checked={} ok={} suspect={} repaired={} unrecoverable={} stalled={} \
                 bytes={} refetched={} ended={} ms={} loss_visits={} loss_age_ms={} \
                 due_wait_ms={} due_answered_by_backbone={:?} stat_miss_head_hit={} \
                 stat_miss_head_hit_by_backbone={head_hits:?}",
                run.checked,
                run.ok,
                run.suspect,
                run.repaired,
                run.unrecoverable,
                run.stalled,
                run.bytes_read,
                run.refetched,
                run.ended.as_str(),
                now.0 - started.0,
                waits.loss_visits,
                waits.loss_age_ms,
                waits.due_ms,
                waits.answered,
                head_hits.values().sum::<u32>(),
            )
        });
        Ok(Some(run))
    }

    async fn idle<'s, F: core::future::Future>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        stats: &mut Vec<ProviderSession<'s, C, N, T>>,
        f: F,
    ) -> F::Output {
        let limit = stats
            .iter()
            .map(ProviderSession::idle_ms)
            .chain(reader.idle_ms())
            .min();
        let mut f = core::pin::pin!(f);
        if let (Some(ms), Some(sleep)) = (limit, self.budget.sleeper()) {
            match select(f.as_mut(), sleep(ms)).await {
                Either::Left((out, _)) => return out,
                Either::Right(_) => {
                    ProviderSession::close_all(core::mem::take(stats)).await;
                    reader.hang_up().await;
                }
            }
        }
        f.await
    }

    async fn hang_up_all<'s>(
        reader: &mut ColdReader<'s, C, N, T>,
        stats: &mut Vec<ProviderSession<'s, C, N, T>>,
    ) {
        ProviderSession::close_all(core::mem::take(stats)).await;
        reader.hang_up().await;
    }

    async fn scrub_pages<'s>(
        &'s self,
        started: UnixMs,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
    ) -> ScrubEnd {
        let cfg = &self.cfg.scrub;
        let deadline = started.plus_secs(cfg.run_secs);
        let backbones = crate::verify::release_labels(&self.cfg.providers);
        let mut enrolled = false;
        for _ in 0..8 {
            if self.clock.now() >= deadline {
                return ScrubEnd::Time;
            }
            match self
                .catalog
                .scrub_enroll(walk.token, &backbones, started, intervals(cfg))
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    enrolled = true;
                    break;
                }
                Err(_) => return ScrubEnd::Stopped,
            }
        }
        let mut taken = 0u32;
        let reserve = match enrolled {
            true => match self.sample_reserve(reader, walk, &backbones).await {
                Ok(reserve) => reserve,
                Err(_) => return ScrubEnd::Stopped,
            },
            false => 0,
        };
        let due_quota = cfg.extents_per_run.saturating_sub(reserve);
        let mut ended = ScrubEnd::Idle;
        let mut seen: Vec<ExtentId> = Vec::new();
        let losses = self.scrub_losses(reader, walk, &backbones, (deadline, due_quota), &mut seen);
        let cut = match Box::pin(losses).await {
            Ok(cut) => {
                taken += walk.waits.loss_visits;
                cut
            }
            Err(ended) => return ended,
        };
        let mut first_page = true;
        'pages: loop {
            let left = due_quota.saturating_sub(taken);
            if left == 0 {
                ended = ScrubEnd::Quota;
                break 'pages;
            }
            let now = self.clock.now();
            if now >= deadline {
                return ScrubEnd::Time;
            }
            let available: Vec<_> = backbones
                .iter()
                .filter(|name| !walk.unavailable.contains(name))
                .cloned()
                .collect();
            let due = self
                .catalog
                .scrub_due(&available, now, left.min(SCRUB_PAGE));
            let page = match self.idle(reader, walk.stats, due).await {
                Ok(page) => page,
                Err(_) => return ScrubEnd::Stopped,
            };
            if core::mem::take(&mut first_page) {
                walk.waits.due_ms = longest_wait(&page, now, |check| Some(check.due_at));
            }
            let fresh: Vec<&ScrubCandidate> = page
                .iter()
                .filter(|c| !seen.contains(&c.extent.id))
                .collect();
            if fresh.is_empty() {
                break 'pages;
            }
            for candidate in fresh {
                seen.push(candidate.extent.id.clone());
                if self.clock.now() >= deadline {
                    return ScrubEnd::Time;
                }
                let unavailable = walk.unavailable.len();
                match self.scrub_one(reader, candidate, &backbones, walk).await {
                    Ok(observed) => taken += u32::from(observed),
                    Err(Halt::Busy) => return ScrubEnd::Busy,
                    Err(Halt::Stopped) => return ScrubEnd::Stopped,
                    Err(Halt::Deferred) => {}
                }
                if walk.run.incident.is_some() {
                    return ScrubEnd::Incident;
                }
                if walk.unavailable.len() != unavailable {
                    continue 'pages;
                }
            }
        }
        if enrolled {
            if let Some(sampled) = self
                .scrub_sample(reader, walk, &backbones, deadline, &mut taken)
                .await
            {
                return sampled;
            }
        }
        cut.unwrap_or(ended)
    }

    /// The run's share for due loss confirmations. It comes first so that the
    /// clean checks after it can still end an incident. A look that breaks off
    /// closes the share for its backbone alone. Returns how the run ends at best
    /// when a look or a lookup failed.
    async fn scrub_losses<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        backbones: &[String],
        (deadline, quota): (UnixMs, u32),
        broke_off: &mut Vec<ExtentId>,
    ) -> core::result::Result<Option<ScrubEnd>, ScrubEnd> {
        let share = (quota / 4).min(CONFIRMS_PER_RUN);
        let now = self.clock.now();
        let until = now
            .plus_ms(i64::from(self.cfg.scrub.run_secs) * 1000 / 4)
            .min(deadline);
        let mut cut = None;
        let mut order: Vec<&String> = backbones.iter().collect();
        let first = walk.token % (order.len() as u64).max(1);
        order.rotate_left(usize::try_from(first).expect("rotation below order length"));
        let mut queues = Vec::with_capacity(order.len());
        for backbone in order {
            let due = self
                .catalog
                .scrub_losses_due(backbone, backbones, now, SCRUB_PAGE);
            let Ok(page) = self.idle(reader, walk.stats, due).await else {
                cut = Some(ScrubEnd::Stopped);
                continue;
            };
            let age = longest_wait(&page, now, |check| check.loss_at);
            walk.waits.loss_age_ms = walk.waits.loss_age_ms.max(age);
            queues.push((backbone, page.into_iter()));
        }
        // The other work keeps half of the run's confirming commands.
        let kept_back = STAT_CONFIRM_COMMANDS_PER_RUN / 2;
        let commands = &walk.stat_confirms.remaining;
        commands.set(commands.get() - kept_back);
        let mut visited: Vec<ExtentId> = Vec::new();
        'share: loop {
            let mut idle = true;
            for (backbone, queue) in &mut queues {
                if walk.waits.loss_visits == share || self.clock.now() >= until {
                    break 'share;
                }
                if walk.unavailable.contains(*backbone) {
                    continue;
                }
                let Some(candidate) = queue.next() else {
                    continue;
                };
                idle = false;
                let id = &candidate.extent.id;
                if visited.contains(id) {
                    continue;
                }
                visited.push(id.clone());
                let (closed, completed) = (walk.unavailable.len(), walk.completed_visits);
                let halted = match self.scrub_one(reader, &candidate, backbones, walk).await {
                    Ok(observed) => {
                        walk.waits.loss_visits += u32::from(observed);
                        if walk.unavailable.len() == closed {
                            continue;
                        }
                        None
                    }
                    // It can fail after its checks were answered and counted.
                    Err(halt) => {
                        walk.waits.loss_visits += walk.completed_visits - completed;
                        Some(match halt {
                            Halt::Busy => ScrubEnd::Busy,
                            Halt::Deferred | Halt::Stopped => ScrubEnd::Stopped,
                        })
                    }
                };
                broke_off.push(id.clone());
                self.requeue_losses(reader, walk, &candidate).await?;
                if halted.is_some() {
                    cut = halted;
                    break 'share;
                }
            }
            if idle {
                break;
            }
        }
        walk.unavailable.clear();
        let commands = &walk.stat_confirms.remaining;
        commands.set(commands.get() + kept_back);
        Ok(cut)
    }

    /// Puts unanswered confirmations behind the other due ones, so that one
    /// that never answers cannot hold them up. A check that was answered, or
    /// whose loss a repair took over, stays as it is.
    async fn requeue_losses<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
    ) -> core::result::Result<(), ScrubEnd> {
        let now = self.clock.now();
        let (id, checks) = (&candidate.extent.id, &candidate.checks);
        let write = self.catalog.scrub_requeue(walk.token, id, checks, now);
        match self.idle(reader, walk.stats, write).await {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(ScrubEnd::Stopped),
        }
    }

    async fn sample_reserve<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        backbones: &[String],
    ) -> Result<u32> {
        let per_week = self.cfg.scrub.age_sample_per_week;
        if per_week == 0 {
            return Ok(0);
        }
        let week = self.clock.now().0.div_euclid(WEEK_MS);
        let mut left = 0u32;
        for backbone in backbones {
            let stored = self.catalog.scrub_sample_state(backbone);
            let taken = match self.idle(reader, walk.stats, stored).await? {
                Some(state) if state.week == week => state.taken,
                _ => 0,
            };
            left = left.saturating_add(per_week.saturating_sub(taken));
        }
        // Never below what the breaker needs to trip: the due checks keep
        // at least INCIDENT_MIN_EXTENTS of the quota, so a backbone-wide
        // loss is still an incident at the smallest quota.
        Ok(left.min(SAMPLE_RESERVE).min(
            self.cfg
                .scrub
                .extents_per_run
                .saturating_sub(INCIDENT_MIN_EXTENTS),
        ))
    }

    async fn scrub_sample<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        backbones: &[String],
        deadline: UnixMs,
        taken: &mut u32,
    ) -> Option<ScrubEnd> {
        let cfg = &self.cfg.scrub;
        let per_week = cfg.age_sample_per_week;
        if per_week == 0 {
            return None;
        }
        for backbone in backbones {
            // Fail closed: a copy with no age key (enrolled before the
            // catalogue had one) would never come up in the order, so the
            // sample of this backbone would quietly leave it out.
            let unkeyed = self.catalog.scrub_sample_unkeyed(backbone);
            match self.idle(reader, walk.stats, unkeyed).await {
                Ok(false) => {}
                Ok(true) => {
                    crate::trace::alert(|| {
                        format!(
                            "scrub-sample-unkeyed backbone={backbone}: a copy was enrolled before \
                             its age key existed; the sample skips this backbone"
                        )
                    });
                    continue;
                }
                Err(_) => return Some(ScrubEnd::Stopped),
            }
            let now = self.clock.now();
            let week = now.0.div_euclid(WEEK_MS);
            let stored = self.catalog.scrub_sample_state(backbone);
            let (mut state, mut saved) = match self.idle(reader, walk.stats, stored).await {
                Ok(stored) => {
                    let state = stored
                        .clone()
                        .filter(|s| s.week == week)
                        .unwrap_or_default();
                    (state, stored)
                }
                Err(_) => return Some(ScrubEnd::Stopped),
            };
            state.week = week;
            let mut read = 0u32;
            'pages: for _ in 0..SAMPLE_PAGES_PER_RUN {
                let want = (per_week - state.taken.min(per_week))
                    .min(SCRUB_PAGE - read)
                    .min(cfg.extents_per_run - *taken);
                if want == 0 || walk.unavailable.contains(backbone) {
                    break;
                }
                let page = self
                    .catalog
                    .scrub_sample_page(backbone, state.after.as_ref(), want);
                let page = match self.idle(reader, walk.stats, page).await {
                    Ok(page) => page,
                    Err(_) => return Some(ScrubEnd::Stopped),
                };
                let last = page.len() < want as usize;
                for (key, stat_loss, candidate) in page {
                    if self.clock.now() >= deadline {
                        if saved.as_ref() != Some(&state) {
                            let _ = self.save_sample(reader, walk, backbone, &state).await;
                        }
                        return Some(ScrubEnd::Time);
                    }
                    let extent = &candidate.extent;
                    let before = state.after.clone();
                    state.after = Some((key, extent.id.as_str().to_owned()));
                    if extent.safety_state != SafetyState::Released
                        || candidate.checks.is_empty()
                        || stat_loss
                        || candidate
                            .checks
                            .iter()
                            .any(|c| c.loss_at.is_some() || c.phase_at == UnixMs(RETRY_PHASE_MS))
                    {
                        continue;
                    }
                    let live = self.catalog.scrub_live(&extent.id);
                    match self.idle(reader, walk.stats, live).await {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(_) => return Some(ScrubEnd::Stopped),
                    }
                    let plan = self.catalog.stored_plan(&extent.id);
                    match self.idle(reader, walk.stats, plan).await {
                        Ok(plan)
                            if plan.rows.iter().all(|a| {
                                a.reposted_at.is_none() && a.state == ArticleState::Posted
                            }) && u32::try_from(plan.rows.len()).ok()
                                == extent.article_count
                                && plan.parity_plan(&extent.id, extent.cipher_size).is_ok() => {}
                        Ok(_) | Err(BridgeError::Invalid(_)) => continue,
                        Err(_) => return Some(ScrubEnd::Stopped),
                    }
                    if self.clock.now() >= deadline {
                        state.after = before;
                        if saved.as_ref() != Some(&state) {
                            let _ = self.save_sample(reader, walk, backbone, &state).await;
                        }
                        return Some(ScrubEnd::Time);
                    }
                    if self.clock.now().0.div_euclid(WEEK_MS) != state.week {
                        break 'pages;
                    }
                    state.taken += 1;
                    read += 1;
                    if let Some(ended) = self.save_sample(reader, walk, backbone, &state).await {
                        return Some(ended);
                    }
                    saved = Some(state.clone());
                    walk.sampling = true;
                    walk.sample_week = Some(state.week);
                    walk.sampled = None;
                    let checked = self.scrub_one(reader, &candidate, backbones, walk).await;
                    walk.sampling = false;
                    walk.sample_week = None;
                    match checked {
                        Ok(observed) => *taken += u32::from(observed),
                        Err(Halt::Busy) => return Some(ScrubEnd::Busy),
                        Err(Halt::Stopped) => return Some(ScrubEnd::Stopped),
                        Err(Halt::Deferred) => {}
                    }
                    if let Some((intact, posted)) = walk.sampled.take() {
                        let age = posted.map(|at| self.clock.now().0 - at.0);
                        let days = match age {
                            Some(age) => format!("{:.1}", age as f64 / DAY_MS as f64),
                            None => "unknown".to_owned(),
                        };
                        crate::trace::scrub_run(|| {
                            format!(
                                "sample {} backbone={backbone} posted_age_days={days} result={}",
                                extent.id.as_str(),
                                if intact { "intact" } else { "lacking" }
                            )
                        });
                        if age.is_none() {
                            state.unknown_age += 1;
                        }
                        if intact {
                            state.ok += 1;
                            state.oldest_ok_ms = state.oldest_ok_ms.max(age);
                        } else {
                            crate::trace::alert(|| {
                                format!(
                                    "scrub-sample-miss {} backbone={backbone} posted_age_days={days}: \
                                     confirmed and repaired as any loss",
                                    extent.id.as_str()
                                )
                            });
                            state.missing += 1;
                            state.youngest_missing_ms = match (state.youngest_missing_ms, age) {
                                (Some(known), Some(age)) => Some(known.min(age)),
                                (known, age) => known.or(age),
                            };
                        }
                        if let Some(ended) = self.save_sample(reader, walk, backbone, &state).await
                        {
                            return Some(ended);
                        }
                        saved = Some(state.clone());
                    }
                    if walk.run.incident.is_some() {
                        return Some(ScrubEnd::Incident);
                    }
                    if walk.unavailable.contains(backbone) {
                        break 'pages;
                    }
                }
                if last {
                    break;
                }
            }
            if saved.as_ref() != Some(&state) {
                if let Some(ended) = self.save_sample(reader, walk, backbone, &state).await {
                    return Some(ended);
                }
            }
        }
        None
    }

    async fn save_sample<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        backbone: &str,
        state: &crate::types::ScrubSampleState,
    ) -> Option<ScrubEnd> {
        let write = self.catalog.scrub_sample_save(walk.token, backbone, state);
        match self.idle(reader, walk.stats, write).await {
            Ok(true) => None,
            _ => Some(ScrubEnd::Stopped),
        }
    }

    async fn scrub_record_one<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        extent: &ExtentRow,
        (result, next): (ScrubResult, Option<UnixMs>),
    ) -> core::result::Result<(), Halt> {
        let token = walk.token;
        let now = self.clock.now();
        let next = next.or_else(|| {
            walk.retry
                .filter(|(_, repaired)| u64::from(walk.run.repaired) == *repaired)
                .map(|(at, _)| at)
        });
        let write = self
            .catalog
            .scrub_record(token, &extent.id, result, now, next);
        match self.idle(reader, walk.stats, write).await? {
            true => Ok(()),
            false => match self.catalog.scrub_state().await {
                Ok(state) if state.lease_token == token => Ok(()),
                _ => Err(Halt::Stopped),
            },
        }
    }

    async fn scrub_one<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        candidate: &ScrubCandidate,
        backbones: &[String],
        walk: &mut Walk<'_, 's, C, N, T>,
    ) -> core::result::Result<bool, Halt> {
        let cfg = &self.cfg.scrub;
        let token = walk.token;
        let extent = &candidate.extent;
        let confirm = i64::from(cfg.confirm_secs) * 1000;
        let now = self.clock.now();
        let watch_due = candidate.watch_at.is_some_and(|at| at <= now);
        if extent.safety_state == SafetyState::Deleted {
            let retire = self.catalog.scrub_retire(token, &extent.id);
            self.idle(reader, walk.stats, retire).await?;
            return Ok(false);
        }
        if extent.safety_state != SafetyState::Released {
            let (next_watch, watched) = if !watch_due {
                (candidate.watch_at, false)
            } else if matches!(
                extent.safety_state,
                SafetyState::Held | SafetyState::Releasing
            ) && matches!(
                candidate.last,
                Some(ScrubResult::Repairing | ScrubResult::Stalled | ScrubResult::Unrecoverable)
            ) {
                let plan = self.catalog.stored_plan(&extent.id);
                match self.idle(reader, walk.stats, plan).await {
                    Ok(plan) => {
                        let next = self.watch_repair(reader, walk, candidate, plan).await?;
                        (next, next.is_some())
                    }
                    Err(BridgeError::Invalid(what)) => {
                        Self::alert_bad_plan(extent, what);
                        let next = self.clock.now().plus_ms(confirm);
                        self.catalog.scrub_defer(token, &extent.id, next).await?;
                        (Some(next), false)
                    }
                    Err(e) => return Err(e.into()),
                }
            } else {
                self.catalog.scrub_drop(token, &extent.id).await?;
                (None, false)
            };
            let next = next_watch.unwrap_or_else(|| self.clock.now().plus_ms(confirm));
            let updates: Vec<_> = candidate
                .checks
                .iter()
                .map(|check| (check.clone(), next, check.loss_at))
                .collect();
            self.advance_checks(reader, walk, extent, &updates, None)
                .await?;
            return Ok(watched);
        }
        let reverify = watch_due && !self.releasable(extent, backbones);
        if watch_due && !reverify {
            // A completed repair (or an old extent-wide deadline) is not
            // evidence that any copy's scheduled read-back has passed.
            self.catalog.scrub_drop(token, &extent.id).await?;
        }
        if candidate.checks.is_empty() && !reverify {
            return Ok(false);
        }
        let live = self.catalog.scrub_live(&extent.id);
        let live = self.idle(reader, walk.stats, live).await?;
        let stored = if live {
            let load = self.catalog.stored_plan(&extent.id);
            match self.idle(reader, walk.stats, load).await {
                Ok(stored) => Some(stored),
                Err(BridgeError::Invalid(what)) => {
                    if reverify {
                        self.defer_watch(walk, extent).await?;
                    }
                    return self.defer_bad_plan(reader, walk, candidate, what).await;
                }
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };
        let Some(stored) = stored.filter(|plan| {
            !plan.rows.is_empty()
                && u32::try_from(plan.rows.len()).ok() == extent.article_count
                && plan.rows.iter().all(|a| a.state == ArticleState::Posted)
        }) else {
            let now = self.clock.now();
            let intervals = intervals(cfg);
            let updates: Vec<_> = candidate
                .checks
                .iter()
                .map(|check| {
                    let next = if live {
                        now.plus_ms(confirm)
                    } else {
                        match (intervals[usize::from(check.full)], check.full) {
                            (0, true)
                                if check.loss_at.is_some()
                                    || check.phase_at == UnixMs(RETRY_PHASE_MS) =>
                            {
                                now.plus_ms(intervals[0])
                            }
                            (interval, _) => after_interval(now, interval),
                        }
                    };
                    (check.clone(), next, check.loss_at)
                })
                .collect();
            self.advance_checks(reader, walk, extent, &updates, None)
                .await?;
            self.scrub_record_one(reader, walk, extent, (ScrubResult::Skipped, None))
                .await?;
            return Ok(false);
        };
        let parity = match stored.parity_plan(&extent.id, extent.cipher_size) {
            Ok(parity) => parity,
            Err(_) => {
                if reverify {
                    self.defer_watch(walk, extent).await?;
                }
                return self
                    .defer_bad_plan(reader, walk, candidate, "parity addendum")
                    .await;
            }
        };
        if candidate.checks.is_empty() {
            self.reverify(reader, walk, candidate, backbones, stored)
                .await?;
            return Ok(true);
        }
        let posted = stored
            .rows
            .iter()
            .map(ArticleRow::last_posted_at)
            .collect::<Option<Vec<_>>>()
            .and_then(|at| at.into_iter().max());
        let mut plan = stored.rows.clone();
        if let Some(parity) = parity {
            plan.extend(parity.articles);
        }
        let CopyChecks {
            lacking,
            observed,
            busy,
            deferred,
            prior_loss,
            confirmed,
            recorded_ok,
        } = self
            .check_copies(reader, walk, candidate, &plan, backbones)
            .await?;
        if walk.sampling {
            walk.sampled = observed
                .iter()
                .find(|check| check.full)
                .map(|check| (check.intact, posted));
        }
        let observed_any = !observed.is_empty();
        walk.deferred_checks |= busy || deferred;
        walk.completed_visits += u32::from(observed_any);
        walk.breaker.note(&observed);
        for backbone in &walk.blocked {
            let checks = || observed.iter().filter(|check| &check.backbone == backbone);
            if lacking.contains(backbone) {
                walk.clean.retain(|(name, _)| name != backbone);
            } else if checks().any(|check| check.full || !walk.body_blocked.contains(backbone)) {
                if let Some((_, n)) = walk.clean.iter_mut().find(|(name, _)| name == backbone) {
                    *n += 1;
                } else {
                    walk.clean.push((backbone.clone(), 1));
                }
            }
        }
        if lacking.is_empty() && (!observed_any || busy || deferred) {
            if let Some(at) = prior_loss {
                self.alert_deferred(extent, at);
            } else if deferred {
                if candidate.last == Some(ScrubResult::Deferred) {
                    crate::trace::alert(|| {
                        format!(
                            "scrub-deferred {} the read broke off twice in a row",
                            extent.id.as_str()
                        )
                    });
                }
                self.scrub_record_one(reader, walk, extent, (ScrubResult::Deferred, None))
                    .await?;
            }
            return Ok(observed_any);
        }
        walk.run.checked += 1;
        if let Some(ok) = recorded_ok {
            walk.run.ok += u32::from(ok);
            return Ok(true);
        }
        if lacking.is_empty() {
            let unresolved = self.catalog.scrub_has_loss(&extent.id, backbones);
            if prior_loss.is_none() && self.idle(reader, walk.stats, unresolved).await?.is_empty() {
                if self.releasable(extent, backbones) {
                    walk.run.ok += 1;
                    self.scrub_record_one(reader, walk, extent, (ScrubResult::Ok, None))
                        .await?;
                } else {
                    self.reverify(reader, walk, candidate, backbones, stored)
                        .await?;
                }
            }
            return Ok(true);
        }
        let tripped = walk.breaker.tripped();
        if !tripped.is_empty() {
            for (backbone, full, checked, lacking) in &tripped {
                crate::trace::alert(|| format!("scrub-incident {backbone} {lacking}/{checked}"));
                if !walk.blocked.contains(backbone) {
                    walk.blocked.push(backbone.clone());
                }
                if *full && !walk.body_blocked.contains(backbone) {
                    walk.body_blocked.push(backbone.clone());
                }
            }
            walk.run.incident = tripped.first().map(|(b, _, _, _)| b.clone());
            let _ = self
                .catalog
                .scrub_block(token, &walk.blocked, &walk.body_blocked)
                .await;
        }

        if confirmed.is_empty() {
            if extent.safety_state == SafetyState::Released {
                Self::hang_up_all(reader, walk.stats).await;
                self.protect_cache_fill(extent).await;
            }
            walk.run.suspect += 1;
            self.scrub_record_one(reader, walk, extent, (ScrubResult::Suspect, None))
                .await?;
            return Ok(true);
        }
        let under_incident = confirmed.iter().any(|l| walk.blocked.contains(l));
        let may_repin = tripped.is_empty()
            && (!under_incident || walk.blocked_repins < BLOCKED_REPINS_PER_RUN)
            && walk.run.repaired < cfg.repairs_per_run;
        let unresolved = self.catalog.scrub_has_loss(&extent.id, backbones);
        let mut unread = lacking;
        unread.extend(self.idle(reader, walk.stats, unresolved).await?);
        unread.sort_unstable();
        unread.dedup();
        let repaired = walk.run.repaired;
        let found = self
            .repair_read(reader, walk, extent, stored, unread)
            .await?;
        let mut loss = candidate.clone();
        loss.last_scrubbed_at = prior_loss;
        self.repair(reader, walk, &loss, found, may_repin).await?;
        if under_incident && walk.run.repaired > repaired {
            walk.blocked_repins += 1;
        }
        if walk.run.repaired == repaired && extent.safety_state == SafetyState::Released {
            Self::hang_up_all(reader, walk.stats).await;
            self.protect_cache_fill(extent).await;
        }
        Ok(true)
    }

    async fn reverify<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
        backbones: &[String],
        stored: StoredPlan,
    ) -> core::result::Result<(), Halt> {
        let extent = &candidate.extent;
        let cfg = &self.cfg.scrub;
        let mut unproven: Vec<String> = backbones
            .iter()
            .filter(|b| !evidence_names(extent, b))
            .cloned()
            .collect();
        if unproven.is_empty() {
            unproven.extend(backbones.first().cloned());
        }
        let may = walk.run.repaired < cfg.repairs_per_run
            && walk.run.incident.is_none()
            && walk.breaker.tripped().is_empty();
        if !may {
            return self.defer_watch(walk, extent).await.map(|_| ());
        }
        crate::trace::alert(|| {
            format!(
                "scrub-reverify {} unproven=[{}]: not releasable under the backbones that \
                 count now",
                extent.id.as_str(),
                unproven.join(",")
            )
        });
        let retry = self.defer_watch(walk, extent).await?;
        walk.retry = Some((retry, u64::from(walk.run.repaired)));
        let outcome = match self
            .repair_read(reader, walk, extent, stored, unproven)
            .await
        {
            Ok(found) => self.repair(reader, walk, candidate, found, true).await,
            Err(halt) => Err(halt),
        };
        walk.retry = None;
        outcome
    }

    /// Whether the extent is releasable under the backbones that count now,
    /// by the release rule over its stored evidence (the rule eviction
    /// applies too).
    fn releasable(&self, extent: &ExtentRow, backbones: &[String]) -> bool {
        crate::verify::evidence_releasable(
            extent.release_evidence.as_deref(),
            extent.plan_rev,
            backbones,
            self.cfg.required_backbones,
            self.cfg.verify.mode,
        )
    }

    async fn defer_watch(
        &self,
        walk: &mut Walk<'_, '_, C, N, T>,
        extent: &ExtentRow,
    ) -> core::result::Result<UnixMs, Halt> {
        let next = self
            .clock
            .now()
            .plus_ms(i64::from(self.cfg.scrub.confirm_secs) * 1000);
        self.catalog
            .scrub_defer(walk.token, &extent.id, next)
            .await?;
        Ok(next)
    }

    fn alert_bad_plan(extent: &ExtentRow, what: &str) {
        crate::trace::alert(|| {
            format!(
                "scrub-bad-plan {} its {what} cannot be read; looked at again after \
                 SCRUB_CONFIRM_SECS",
                extent.id.as_str()
            )
        });
    }

    async fn defer_bad_plan<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
        what: &str,
    ) -> core::result::Result<bool, Halt> {
        let extent = &candidate.extent;
        Self::alert_bad_plan(extent, what);
        let confirm = i64::from(self.cfg.scrub.confirm_secs) * 1000;
        let next = self.clock.now().plus_ms(confirm);
        let updates: Vec<_> = candidate
            .checks
            .iter()
            .map(|check| (check.clone(), next, check.loss_at))
            .collect();
        self.advance_checks(reader, walk, extent, &updates, None)
            .await?;
        Ok(false)
    }

    async fn advance_checks<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        extent: &ExtentRow,
        updates: &[(ScrubCheck, UnixMs, Option<UnixMs>)],
        verified: Option<UnixMs>,
    ) -> core::result::Result<(), Halt> {
        if !updates.is_empty() {
            let verified = verified.map(|at| (at, extent.plan_rev));
            let write = self
                .catalog
                .scrub_advance(walk.token, &extent.id, updates, verified);
            if !self.idle(reader, walk.stats, write).await? {
                return Err(Halt::Stopped);
            }
        }
        Ok(())
    }

    async fn check_copies<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
        plan: &[ArticleRow],
        backbones: &[String],
    ) -> core::result::Result<CopyChecks, Halt> {
        let extent = &candidate.extent;
        let holder = reader.holder().to_owned();
        let groups = release_backbones(&self.cfg.providers);
        let intervals = intervals(&self.cfg.scrub);
        let confirm = i64::from(self.cfg.scrub.confirm_secs) * 1000;
        let mut out = CopyChecks::default();
        let mut updates = Vec::with_capacity(candidate.checks.len());
        let mut verified = None;
        let together = self.stat_together(reader, walk, candidate, plan, &groups);
        let mut early = Box::pin(together).await?;
        for check in &candidate.checks {
            if walk.unavailable.contains(&check.backbone) {
                continue;
            }
            let Some((_, providers)) = groups.iter().find(|(name, _)| *name == check.backbone)
            else {
                continue;
            };
            if check.full
                && intervals[1] == 0
                && check.loss_at.is_none()
                && check.phase_at != UnixMs(RETRY_PHASE_MS)
                && !walk.sampling
            {
                let mut check = check.clone();
                check.phase_at = UnixMs(NEVER_MS);
                updates.push((check, UnixMs(NEVER_MS), None));
                continue;
            }
            let _charge = if check.full {
                let bytes = cold_step_bytes(extent.cipher_size, 1);
                let charged = self.budget.charge_job(bytes);
                match self.idle(reader, walk.stats, charged).await {
                    Ok(charge) => Some(charge),
                    Err(_) => {
                        out.busy = true;
                        out.prior_loss = out.prior_loss.into_iter().chain(check.loss_at).min();
                        walk.unavailable.push(check.backbone.clone());
                        continue;
                    }
                }
            } else {
                None
            };
            let full = check.full.then_some((extent, walk.sample_week));
            let asked = early
                .iter()
                .position(|(name, _)| !check.full && *name == check.backbone);
            let answer = match asked {
                Some(at) => Ok(early.swap_remove(at).1),
                None => self.presence(&holder, walk, plan, providers, full).await,
            };
            let now = self.clock.now();
            match answer {
                Ok(Presence::Complete { intact, bytes }) => {
                    walk.run.bytes_read += bytes;
                    if check.due_at <= now {
                        let answered = &mut walk.waits.answered;
                        let kinds = answered.entry(check.backbone.clone()).or_default();
                        kinds[usize::from(check.full)] += 1;
                    }
                    out.observed.push(Observation {
                        backbone: check.backbone.clone(),
                        full: check.full,
                        intact,
                    });
                    if intact {
                        if check.full {
                            verified = Some(now);
                        }
                        let interval = intervals[usize::from(check.full)];
                        let next = match interval {
                            0 => UnixMs(NEVER_MS),
                            _ if check.phase_at == UnixMs(RETRY_PHASE_MS) => now.plus_ms(interval),
                            _ => next_cadence(check.phase_at, now, interval),
                        };
                        let mut check = check.clone();
                        check.phase_at = next;
                        updates.push((check, next, None));
                    } else {
                        if !out.lacking.contains(&check.backbone) {
                            out.lacking.push(check.backbone.clone());
                        }
                        let settled = check
                            .loss_at
                            .is_some_and(|at| at.plus_ms(REPIN_MIN_LOSS_AGE_MS) <= now);
                        if settled && !out.confirmed.contains(&check.backbone) {
                            out.confirmed.push(check.backbone.clone());
                        }
                        out.prior_loss = out.prior_loss.into_iter().chain(check.loss_at).min();
                        updates.push((
                            check.clone(),
                            now.plus_ms(confirm),
                            Some(check.loss_at.unwrap_or(now)),
                        ));
                    }
                }
                Ok(Presence::Unread) => {}
                Ok(Presence::Unknown) => {
                    out.busy = true;
                    out.prior_loss = out.prior_loss.into_iter().chain(check.loss_at).min();
                    walk.unavailable.push(check.backbone.clone());
                }
                Err(Halt::Deferred) => {
                    out.deferred = true;
                    out.prior_loss = out.prior_loss.into_iter().chain(check.loss_at).min();
                    walk.unavailable.push(check.backbone.clone());
                }
                Err(halt) => return Err(halt),
            }
        }
        let passed = !out.observed.is_empty()
            && out.lacking.is_empty()
            && !out.busy
            && !out.deferred
            && self.releasable(extent, backbones);
        if !passed {
            self.advance_checks(reader, walk, extent, &updates, verified)
                .await?;
            return Ok(out);
        }
        let write = self.catalog.scrub_advance_ok(
            walk.token,
            &extent.id,
            &updates,
            verified.map(|at| (at, extent.plan_rev)),
            (backbones, self.clock.now()),
        );
        match self.idle(reader, walk.stats, write).await? {
            Guard::Applied(ok) => out.recorded_ok = Some(ok),
            Guard::Lost => return Err(Halt::Stopped),
        }
        Ok(out)
    }

    /// The presence checks due on two or more backbones whose sessions are
    /// already open, asked at the same time, with no permit added. A session
    /// that is done waits in `walk.stats`, which ends it before its permit
    /// does. A backbone with no answer is left to [`Self::presence`].
    async fn stat_together<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
        plan: &[ArticleRow],
        groups: &[(String, Vec<&'s ProviderConfig>)],
    ) -> core::result::Result<Vec<(String, Presence)>, Halt> {
        let open = |stats: &[ProviderSession<'s, C, N, T>], providers: &[&ProviderConfig]| {
            stats
                .iter()
                .any(|s| providers.iter().any(|p| p.id == s.provider.id))
        };
        let due: Vec<_> = candidate
            .checks
            .iter()
            .filter(|check| !check.full && !walk.unavailable.contains(&check.backbone))
            .filter_map(|check| groups.iter().find(|(name, _)| *name == check.backbone))
            .filter(|(_, providers)| open(walk.stats, providers))
            .collect();
        if due.len() < 2 {
            return Ok(Vec::new());
        }
        let now = self.clock.now();
        let load = Pool::load(&self.catalog, &self.cfg.providers, now);
        let pool = self.idle(reader, walk.stats, load).await?;
        let mut asked = Vec::with_capacity(due.len());
        for (name, providers) in due {
            let order = ask_order(&pool, providers, &walk.refused, walk.stats, plan, now);
            let held = order
                .first()
                .and_then(|p| walk.stats.iter().position(|s| s.provider.id == p.id));
            if let Some(at) = held {
                asked.push((name.clone(), walk.stats.swap_remove(at)));
            }
        }
        let rows: Vec<&ArticleRow> = plan.iter().collect();
        let (rows, confirms) = (&rows, &walk.stat_confirms);
        let ask = |(name, mut session): (String, ProviderSession<'s, C, N, T>)| async move {
            match scrub_stat(&mut session, rows, confirms, &self.budget).await {
                Ok(found) => (name, Ok((session, stat_presence(found)))),
                Err(stop) => {
                    let id = session.provider.id.clone();
                    session.close().await;
                    (name, Err((id, stop)))
                }
            }
        };
        let mut asks: FuturesUnordered<_> = asked.into_iter().map(ask).collect();
        let mut out = Vec::with_capacity(asks.len());
        let mut stopped = false;
        while let Some((name, answer)) = self.idle(reader, walk.stats, asks.next()).await {
            match answer {
                Ok((session, found)) => {
                    walk.stats.push(session);
                    out.push((name, found));
                }
                Err((_, Stop::NoPermit)) => {}
                Err((id, Stop::Refused)) => walk.refused.push(id),
                Err((_, Stop::Catalog)) => stopped = true,
                Err(_) => out.push((name, Presence::Unknown)),
            }
        }
        match stopped {
            true => Err(Halt::Stopped),
            false => Ok(out),
        }
    }

    async fn repair_read<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        extent: &ExtentRow,
        plan: StoredPlan,
        lacking: Vec<String>,
    ) -> core::result::Result<Found, Halt> {
        Self::hang_up_all(reader, walk.stats).await;
        let bytes = cold_step_bytes(extent.cipher_size, reader.sockets());
        let charge = self
            .budget
            .charge_job(bytes)
            .await
            .map_err(|_| Halt::Busy)?;
        let before = reader.stats();
        let read = reader.fetch_planned(extent, plan, self.clock.now()).await?;
        let after = reader.stats();
        let interrupted = matches!(read, ColdFetch::Interrupted);
        let cipher = match read {
            ColdFetch::Filled(cipher) => {
                walk.run.bytes_read += extent.cipher_size;
                Some(cipher)
            }
            ColdFetch::Unavailable | ColdFetch::Unrecoverable | ColdFetch::Interrupted => None,
            ColdFetch::Busy => return Err(Halt::Busy),
        };
        walk.run.refetched += after.refetched.saturating_sub(before.refetched);
        Ok(Found {
            lacking,
            cipher,
            rebuilt: rebuilt(&before, &after),
            interrupted,
            _charge: Some(charge),
        })
    }

    async fn presence<'s>(
        &'s self,
        holder: &str,
        walk: &mut Walk<'_, 's, C, N, T>,
        plan: &[ArticleRow],
        providers: &[&'s ProviderConfig],
        full: Option<(&ExtentRow, Option<i64>)>,
    ) -> core::result::Result<Presence, Halt> {
        let Walk {
            stats,
            refused,
            stat_confirms,
            ..
        } = walk;
        let stats = &mut **stats;
        let now = self.clock.now();
        let pool = {
            let limit = stats.iter().map(ProviderSession::idle_ms).min();
            let mut load = core::pin::pin!(Pool::load(&self.catalog, &self.cfg.providers, now));
            match (limit, self.budget.sleeper()) {
                (Some(ms), Some(sleep)) => match select(load.as_mut(), sleep(ms)).await {
                    Either::Left((out, _)) => out,
                    Either::Right(_) => {
                        ProviderSession::close_all(core::mem::take(stats)).await;
                        load.await
                    }
                },
                _ => load.await,
            }
        }?;
        let rows: Vec<&ArticleRow> = plan.iter().collect();
        let order = ask_order(&pool, providers, refused, stats, plan, now);
        let (mine, parked): (Vec<_>, Vec<_>) = core::mem::take(stats)
            .into_iter()
            .partition(|s| providers.iter().any(|p| p.id == s.provider.id));
        *stats = mine;
        let first = order.first().map(|p| p.id.clone());
        let (stale, keep): (Vec<_>, Vec<_>) = core::mem::take(stats).into_iter().partition(|s| {
            providers.iter().any(|p| p.id == s.provider.id)
                && first.as_deref() != Some(s.provider.id.as_str())
        });
        *stats = keep;
        ProviderSession::close_all(stale).await;
        let limit = parked.iter().map(ProviderSession::idle_ms).min();
        let parked = core::cell::RefCell::new(parked);
        let end_parked = || async {
            let gone: Vec<_> = parked.borrow_mut().drain(..).collect();
            ProviderSession::close_all(gone).await;
        };
        let answer = {
            let ask = async {
                for provider in order {
                    let kept = stats.iter().position(|s| s.provider.id == provider.id);
                    let mut tries = 0;
                    loop {
                        tries += 1;
                        let reused = kept.is_some() && tries == 1;
                        let held = !stats.is_empty() || !parked.borrow().is_empty();
                        let mut session = match kept.filter(|_| reused) {
                            Some(at) => Some(stats.swap_remove(at)),
                            None => self.check_session(provider, holder, full.is_some()).await?,
                        };
                        if session.is_none() && held {
                            let blocks = |s: &ProviderSession<'s, C, N, T>| {
                                s.provider.id == provider.id
                                    || provider
                                        .pool
                                        .as_ref()
                                        .is_some_and(|pool| s.provider.pool.as_ref() == Some(pool))
                            };
                            let (mut released, keep): (Vec<_>, Vec<_>) =
                                core::mem::take(stats).into_iter().partition(blocks);
                            *stats = keep;
                            {
                                let mut sessions = parked.borrow_mut();
                                let (mine, keep): (Vec<_>, Vec<_>) =
                                    core::mem::take(&mut *sessions)
                                        .into_iter()
                                        .partition(blocks);
                                *sessions = keep;
                                released.extend(mine);
                            }
                            if !released.is_empty() {
                                ProviderSession::close_all(released).await;
                                session =
                                    self.check_session(provider, holder, full.is_some()).await?;
                            }
                        }
                        let Some(mut session) = session else {
                            break;
                        };
                        if full
                            .and_then(|(_, week)| week)
                            .is_some_and(|week| self.clock.now().0.div_euclid(WEEK_MS) != week)
                        {
                            stats.push(session);
                            return Ok(Presence::Unread);
                        }
                        let checked = match full {
                            None => scrub_stat(&mut session, &rows, stat_confirms, &self.budget)
                                .await
                                .map(stat_presence),
                            Some((extent, _)) => Self::body_copy(&mut session, extent, &rows)
                                .await
                                .map(|(intact, bytes)| Presence::Complete { intact, bytes }),
                        };
                        match checked {
                            Ok(presence) => {
                                stats.push(session);
                                return Ok(presence);
                            }
                            Err(Stop::NoPermit) if reused => {
                                session.close().await;
                                continue;
                            }
                            Err(Stop::Refused) => {
                                session.close().await;
                                refused.push(provider.id.clone());
                                break;
                            }
                            Err(Stop::Catalog) => {
                                session.close().await;
                                return Err(Halt::Stopped);
                            }
                            Err(Stop::NoPermit) => {
                                session.close().await;
                                break;
                            }
                            Err(_) => {
                                session.close().await;
                                return if full.is_some() {
                                    Err(Halt::Deferred)
                                } else {
                                    Ok(Presence::Unknown)
                                };
                            }
                        }
                    }
                }
                Ok(Presence::Unknown)
            };
            let mut ask = core::pin::pin!(ask);
            match (limit, self.budget.sleeper()) {
                (Some(ms), Some(sleep)) => match select(ask.as_mut(), sleep(ms)).await {
                    Either::Left((out, _)) => out,
                    Either::Right(_) => {
                        end_parked().await;
                        ask.await
                    }
                },
                _ => ask.await,
            }
        };
        stats.extend(parked.into_inner());
        answer
    }

    async fn body_copy<'s>(
        session: &mut ProviderSession<'s, C, N, T>,
        extent: &ExtentRow,
        rows: &[&ArticleRow],
    ) -> core::result::Result<(bool, u64), Stop> {
        let size = usize::try_from(extent.cipher_size).map_err(|_| Stop::Catalog)?;
        let mut cipher = vec![0; size];
        let mut bytes = 0u64;
        let count = extent.article_count.unwrap_or(0);
        let mut valid_spans = true;
        let tally = read_articles(session, None, rows, |row, payload| {
            bytes += payload.len() as u64;
            if row.idx < count {
                let start = usize::try_from(row.cipher_offset).ok();
                let target = start
                    .and_then(|start| cipher.get_mut(start..start.saturating_add(payload.len())));
                match target {
                    Some(target) => target.copy_from_slice(&payload),
                    None => valid_spans = false,
                }
            }
        })
        .await?;
        Ok((
            tally.ok as usize == rows.len() && valid_spans && digest_ok(extent, &cipher),
            bytes,
        ))
    }

    async fn check_session<'s>(
        &'s self,
        provider: &'s ProviderConfig,
        holder: &str,
        full: bool,
    ) -> Result<Option<ProviderSession<'s, C, N, T>>> {
        let spare =
            (full && provider.drill_conns != 0) || provider.drill_conns > self.cfg.scrub.sockets;
        let classes: &[PermitClass] = match spare {
            false => &[PermitClass::Background],
            true => &[PermitClass::Drill, PermitClass::Background],
        };
        for class in classes {
            let opened = ProviderSession::open(
                &self.catalog,
                &self.nntp,
                &self.clock,
                provider,
                *class,
                holder,
            )
            .await?;
            if let Some(session) = opened {
                return Ok(Some(session.with_timer(self.budget.sleeper())));
            }
        }
        Ok(None)
    }

    fn alert_deferred(&self, extent: &ExtentRow, since: UnixMs) {
        if since.plus_secs(self.cfg.scrub.confirm_secs.saturating_mul(2)) < self.clock.now() {
            crate::trace::alert(|| {
                format!(
                    "scrub-deferred {} a loss seen before: its looks keep breaking off",
                    extent.id.as_str()
                )
            });
        }
    }

    pub(crate) fn posts_to(&self, name: &str) -> bool {
        self.cfg
            .providers
            .iter()
            .any(|p| p.post && p.enabled && crate::verify::label(&p.backbone) == name)
    }

    async fn repair<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
        found: Found,
        may_repin: bool,
    ) -> core::result::Result<(), Halt> {
        let extent = &candidate.extent;
        let cfg = &self.cfg.scrub;
        let token = walk.token;
        let confirm = u64::from(cfg.confirm_secs);
        let lacking = found.lacking.join(",");
        Self::hang_up_all(reader, walk.stats).await;
        let read = found.cipher.is_some();
        let (source, cipher) = match found.cipher {
            Some(cipher) if found.rebuilt > 0 => (RepairSource::Parity, Some(cipher)),
            Some(cipher) => (RepairSource::Usenet, Some(cipher)),
            None => match self.stored_copy(extent).await {
                Ok(stored) => stored,
                Err(()) => {
                    if let Some(since) = candidate.last_scrubbed_at {
                        self.alert_deferred(extent, since);
                    }
                    return Ok(());
                }
            },
        };
        let Some(cipher) = cipher else {
            if found.interrupted {
                if let Some(since) = candidate.last_scrubbed_at {
                    self.alert_deferred(extent, since);
                }
                return Ok(());
            }
            walk.run.unrecoverable += 1;
            crate::trace::alert(|| {
                format!(
                    "scrub-unrecoverable {} lacking=[{lacking}] no intact copy on Usenet, \
                     in the cache or in the safety store",
                    extent.id.as_str()
                )
            });
            return self
                .scrub_record_one(reader, walk, extent, (ScrubResult::Unrecoverable, None))
                .await;
        };
        let counting = crate::verify::release_labels(&self.cfg.providers);
        let unpostable: Vec<&String> = found.lacking.iter().filter(|l| !self.posts_to(l)).collect();
        if !unpostable.is_empty() {
            let names = unpostable
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(",");
            crate::trace::alert(|| {
                format!(
                    "scrub-unpostable {} lacking=[{names}]: no provider posts to it; \
                     a fresh article plan is the repair",
                    extent.id.as_str()
                )
            });
        }
        if !may_repin {
            walk.run.suspect += 1;
            return self
                .scrub_record_one(reader, walk, extent, (ScrubResult::Suspect, None))
                .await;
        }
        let now = self.clock.now();
        let bound = repair_bound_secs(self.cfg.safety_min_age_secs, cfg.confirm_secs);
        let next = now.plus_ms(i64::try_from(bound * 1000).unwrap_or(i64::MAX));
        // No provider served the bytes: every backbone that counts gets a
        // failed full read, so
        // verify reads each in full and none counts toward the release
        // before it has passed one, whatever `STAT` says (it says
        // "present" for a body no provider serves).
        let unread: Vec<String> = match read {
            true => found.lacking.clone(),
            false => counting,
        };
        let key = extent.id.safety_key();
        if source == RepairSource::Cache && !self.put_safety(extent, cipher.clone()).await {
            self.collect_if_unreferenced(extent).await?;
            walk.run.suspect += 1;
            return self
                .scrub_record_one(reader, walk, extent, (ScrubResult::Suspect, None))
                .await;
        }
        let repinned = match self
            .catalog
            .scrub_repin(token, &extent.id, (now, next), &unread)
            .await
        {
            Ok(repinned) => repinned,
            Err(e) => {
                // The batch may have committed with its reply lost. One
                // point read tells: re-pinned by this very batch, it goes
                // on as after any re-pin (the copy written and checked,
                // the watch moved up if it is not there). Not known either
                // way, the copy is written all the same. A copy written
                // here or above is not to outlive an extent GC collects.
                match self.catalog.scrub_repin_landed(&extent.id, now).await {
                    Ok(true) => true,
                    Ok(false) => {
                        let _ = self.collect_if_unreferenced(extent).await;
                        return Err(e.into());
                    }
                    Err(_) => {
                        let _ = self.put_safety(extent, cipher.clone()).await;
                        let _ = self.collect_if_unreferenced(extent).await;
                        return Err(e.into());
                    }
                }
            }
        };
        if repinned {
            let in_r2 = matches!(source, RepairSource::Safety | RepairSource::Cache);
            let mut there = in_r2 && matches!(self.safety.head(&key).await, Ok(Some(_)));
            let mut wrote = false;
            for _ in 0..2 {
                if there {
                    break;
                }
                wrote = true;
                there = self.put_safety(extent, cipher.clone()).await
                    && matches!(self.safety.head(&key).await, Ok(Some(_)));
            }
            let collected = match wrote {
                true => self.collect_if_unreferenced(extent).await,
                false => Ok(()),
            };
            walk.run.repaired += 1;
            crate::trace::alert(|| {
                format!(
                    "scrub-repair {} source={} lacking=[{lacking}]",
                    extent.id.as_str(),
                    source.as_str()
                )
            });
            if !there {
                // Pinned without its copy: verify cannot post from it. The
                // watch looks again after the confirm interval, not at the
                // bound. An object left under the key that is not the
                // extent's (never read on a Usenet repair) goes, or a
                // catalogue replay would take it for a pinned copy: the
                // repair holds the verified bytes.
                if let Ok(Some(bytes)) = self.safety.get(&key, None).await {
                    if !digest_ok(extent, &bytes) {
                        self.drop_wrong_safety(extent, true).await;
                    }
                }
                crate::trace::alert(|| {
                    format!(
                        "scrub-repair-copy-missing {} the safety copy could not be written",
                        extent.id.as_str()
                    )
                });
                let next = self
                    .clock
                    .now()
                    .plus_ms(i64::try_from(confirm * 1000).unwrap_or(i64::MAX));
                self.catalog.scrub_defer(token, &extent.id, next).await?;
            }
            collected?;
            return Ok(());
        }
        // A refusal or a failed safety GET is not permission to delete:
        // another run may need this copy. Only GC may remove the write,
        // and only if the catalogue proves the extent is unreferenced.
        if source == RepairSource::Cache {
            self.catalog
                .gc_enqueue_scrub_safety(&extent.id, self.clock.now())
                .await?;
        }
        walk.run.suspect += 1;
        self.scrub_record_one(reader, walk, extent, (ScrubResult::Suspect, None))
            .await
    }

    async fn stored_copy(
        &self,
        extent: &ExtentRow,
    ) -> core::result::Result<(RepairSource, Option<Vec<u8>>), ()> {
        let safety_answered = match self.safety.get(&extent.id.safety_key(), None).await {
            Ok(Some(bytes)) if digest_ok(extent, &bytes) => {
                return Ok((RepairSource::Safety, Some(bytes)));
            }
            Ok(Some(_)) => self.drop_wrong_safety(extent, false).await,
            Ok(None) => true,
            Err(_) => false,
        };
        match self.cache.get(&extent.id.cache_key(), None).await {
            Ok(Some(bytes)) if digest_ok(extent, &bytes) => Ok((RepairSource::Cache, Some(bytes))),
            Ok(_) if safety_answered => Ok((RepairSource::Usenet, None)),
            _ => Err(()),
        }
    }

    async fn protect_cache_fill(&self, extent: &ExtentRow) {
        match self.safety.head_identity(&extent.id.safety_key()).await {
            Ok(Some(blob)) if blob.is(extent.cipher_size, &extent.cipher_sha256) => return,
            Ok(_) => {}
            Err(_) => return,
        }
        let Ok(_charge) = self.budget.charge_job(extent.cipher_size).await else {
            return;
        };
        let Ok(Some(cipher)) = self.cache.get(&extent.id.cache_key(), None).await else {
            return;
        };
        if !self.put_safety(extent, cipher).await {
            let _ = self.collect_if_unreferenced(extent).await;
            return;
        }
        let _ = self.collect_if_unreferenced(extent).await;
        if self.catalog.safety_copy_written(&extent.id).await.is_ok() {
            crate::trace::alert(|| {
                format!(
                    "scrub-protect {} a loss is on record; its checked cache fill is now its \
                     safety copy",
                    extent.id.as_str()
                )
            });
        }
    }

    /// A safety object whose bytes are not the extent's, unless the store
    /// checked them as the extent's when they were stored: no longer
    /// counted, and, with `delete`, deleted. Eviction takes only a checked
    /// blob for a pinned extent's copy, so the two never meet on one blob.
    ///
    /// `delete` only where the scrub holds verified bytes of the extent (a
    /// repair, which read them). Elsewhere the object may be the last
    /// readable bytes: each chunk is authenticated on its own, so a range
    /// read of an intact chunk still serves verified bytes. It stays
    /// where it is, uncounted, until a verified write replaces it or GC
    /// takes it with the extent.
    ///
    /// The catalogue goes first, as one compare-and-set on the sequence
    /// read before the check: the object is no longer counted and the
    /// sequence moves, so an eviction that claimed the row before finds it
    /// moved and deletes nothing. If anything changed the row since the
    /// check (a cold fill that counted the copy it wrote, an eviction),
    /// nothing is uncounted and nothing is deleted. Only then, with
    /// `delete`, is the object deleted. A fill whose write lands after the check but is counted
    /// after the compare-and-set loses its copy to the delete. Its bytes
    /// came from Usenet, which still has them, so the next read fills
    /// again. `false`: the object is still counted, or (with `delete`) it
    /// was not deleted.
    async fn drop_wrong_safety(&self, extent: &ExtentRow, delete: bool) -> bool {
        let key = extent.id.safety_key();
        let Ok(seq) = self.catalog.hot_seq(&extent.id).await else {
            return false;
        };
        match self.safety.head_identity(&key).await {
            Ok(Some(blob)) if blob.is(extent.cipher_size, &extent.cipher_sha256) => {
                crate::trace::alert(|| {
                    format!(
                        "scrub-bad-safety-copy {} read back other than the store checked it; kept",
                        extent.id.as_str()
                    )
                });
                return false;
            }
            Ok(_) => {}
            Err(_) => return false,
        }
        let outcome = match self.catalog.hot_forget(&extent.id, seq, true, false).await {
            Ok(true) if !delete => "uncounted; kept, no verified bytes to replace it",
            Ok(true) => match self.safety.delete(&key).await {
                Ok(()) => "uncounted and deleted",
                Err(_) => "uncounted; the delete failed",
            },
            Ok(false) => "changed since the check; kept, still counted",
            Err(_) => "the count failed; kept",
        };
        crate::trace::alert(|| {
            format!(
                "scrub-bad-safety-copy {} its bytes are not the extent's; {outcome}",
                extent.id.as_str()
            )
        });
        match delete {
            true => outcome == "uncounted and deleted",
            false => outcome == "uncounted; kept, no verified bytes to replace it",
        }
    }

    /// The PUT intents whose PUT can no longer land (the invocation that
    /// sent it has ended, [`JOB_MAX_AGE_MS`]): each gets the guarded GC
    /// enqueue, a no-op while the extent is referenced, then goes. At most
    /// [`SCRUB_PAGE`] a run; an intent that fails stays for the next.
    pub(crate) async fn reconcile_put_intents(&self, now: UnixMs) -> Result<()> {
        let page = SCRUB_PAGE
            .max(self.cfg.scrub.repairs_per_run.saturating_mul(4))
            .min(RECONCILE_MAX);
        let deadline = now.plus_secs(self.cfg.scrub.run_secs);
        for (key, extent) in self.catalog.scrub_put_intents_due(now, page).await? {
            if self.clock.now() >= deadline {
                break;
            }
            self.catalog.gc_enqueue_scrub_safety(&extent, now).await?;
            self.catalog.scrub_drop_put_intent(&key).await?;
        }
        Ok(())
    }

    async fn collect_if_unreferenced(&self, extent: &ExtentRow) -> Result<()> {
        self.catalog
            .gc_enqueue_scrub_safety(&extent.id, self.clock.now())
            .await
    }

    async fn put_safety(&self, extent: &ExtentRow, cipher: Vec<u8>) -> bool {
        if !digest_ok(extent, &cipher) {
            return false;
        }
        let until = self.clock.now().plus_ms(JOB_MAX_AGE_MS);
        if self
            .catalog
            .scrub_put_intent(&extent.id, until)
            .await
            .is_err()
        {
            return false;
        }
        let meta = BlobMeta {
            bucket: &extent.bucket_id,
            extent: &extent.id,
            cipher_sha256: &extent.cipher_sha256,
        };
        self.safety
            .put(&extent.id.safety_key(), cipher, &meta)
            .await
            .is_ok()
    }

    async fn watch_repair<'s>(
        &'s self,
        reader: &mut ColdReader<'s, C, N, T>,
        walk: &mut Walk<'_, 's, C, N, T>,
        candidate: &ScrubCandidate,
        plan: StoredPlan,
    ) -> core::result::Result<Option<UnixMs>, Halt> {
        let extent = &candidate.extent;
        let cfg = &self.cfg.scrub;
        let bound = repair_bound_secs(self.cfg.safety_min_age_secs, cfg.confirm_secs);
        let after = |secs: u64| {
            self.clock
                .now()
                .plus_ms(i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX))
        };
        let deadline = candidate
            .last_scrubbed_at
            .map(|at| at.plus_ms(i64::try_from(bound * 1000).unwrap_or(i64::MAX)));
        let early = candidate.last == Some(ScrubResult::Repairing)
            && deadline.is_some_and(|d| self.clock.now() < d);
        Self::hang_up_all(reader, walk.stats).await;
        if !self.catalog.scrub_live(&extent.id).await? {
            self.catalog.scrub_drop(walk.token, &extent.id).await?;
            return Ok(None);
        }
        // One charge for all this holds at once: the safety copy read
        // back, or a read from Usenet and the copy written from it.
        let bytes = cold_step_bytes(extent.cipher_size, reader.sockets());
        let Ok(_charge) = self.budget.charge_job(bytes).await else {
            return Err(Halt::Busy);
        };
        let mut bad_kept = false;
        let (kept, mut unknown) = match self.safety.get(&extent.id.safety_key(), None).await {
            Ok(Some(bytes)) if digest_ok(extent, &bytes) => (true, false),
            Ok(Some(_)) => {
                bad_kept = true;
                (false, !self.drop_wrong_safety(extent, false).await)
            }
            Ok(None) => (false, false),
            Err(_) => (false, true),
        };
        let mut rewrote = false;
        if !kept {
            let read = reader.fetch_planned(extent, plan, self.clock.now()).await;
            let (cipher, interrupted) = match read? {
                ColdFetch::Filled(cipher) => {
                    walk.run.bytes_read += extent.cipher_size;
                    (Some(cipher), false)
                }
                ColdFetch::Unavailable | ColdFetch::Unrecoverable => (None, false),
                ColdFetch::Busy => return Err(Halt::Busy),
                ColdFetch::Interrupted => (None, true),
            };
            reader.hang_up().await;
            let cipher = match cipher {
                Some(cipher) => Some(cipher),
                None => match self.cache.get(&extent.id.cache_key(), None).await {
                    Ok(Some(bytes)) if digest_ok(extent, &bytes) => Some(bytes),
                    Ok(_) => None,
                    Err(_) => {
                        unknown = true;
                        None
                    }
                },
            };
            if cipher.is_none() && (interrupted || unknown) {
                let next = after(u64::from(cfg.confirm_secs));
                self.catalog
                    .scrub_defer(walk.token, &extent.id, next)
                    .await?;
                return Ok(Some(next));
            }
            match cipher {
                Some(cipher) => {
                    rewrote = self.put_safety(extent, cipher).await;
                    self.collect_if_unreferenced(extent).await?;
                }
                None => {
                    walk.run.unrecoverable += 1;
                    crate::trace::alert(|| {
                        format!(
                            "scrub-unrecoverable {} re-pinned, {} and no intact copy is on \
                             Usenet or in the cache",
                            extent.id.as_str(),
                            match bad_kept {
                                true =>
                                    "no intact safety copy (one that is not the extent's \
                                         is kept, uncounted)",
                                false => "its safety copy is gone",
                            }
                        )
                    });
                    let next = Some(after(u64::from(cfg.confirm_secs)));
                    self.scrub_record_one(reader, walk, extent, (ScrubResult::Unrecoverable, next))
                        .await?;
                    return Ok(next);
                }
            }
        }
        if early {
            let next = match (kept || rewrote, deadline) {
                (true, Some(deadline)) => deadline,
                _ => {
                    crate::trace::alert(|| {
                        format!(
                            "scrub-repair-copy-missing {} the safety copy could not be written",
                            extent.id.as_str()
                        )
                    });
                    after(u64::from(cfg.confirm_secs))
                }
            };
            self.catalog
                .scrub_defer(walk.token, &extent.id, next)
                .await?;
            return Ok(Some(next));
        }
        walk.run.stalled += 1;
        crate::trace::alert(|| {
            format!(
                "scrub-stalled {} still pinned at its repair bound; safety copy {}",
                extent.id.as_str(),
                match (kept, rewrote) {
                    (true, _) => "intact",
                    (false, true) => "written again",
                    (false, false) => "missing, not written",
                }
            )
        });
        let next = Some(after(if kept || rewrote {
            bound
        } else {
            u64::from(cfg.confirm_secs)
        }));
        self.scrub_record_one(reader, walk, extent, (ScrubResult::Stalled, next))
            .await?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_breaker_needs_both_a_count_and_a_share() {
        assert!(!breaker_trips(7, 7));
        assert!(!breaker_trips(8, 96));
        assert!(!breaker_trips(12, 100));
        assert!(breaker_trips(13, 100));
        assert!(breaker_trips(8, 8));
        assert!(breaker_trips(8, 66));
        assert!(!breaker_trips(8, 67));
    }

    #[test]
    fn the_repair_bound_is_the_sum_of_what_it_waits_for() {
        assert_eq!(
            repair_bound_secs(86_400, 3600),
            86_400 + 25_920 + 21_600 + 3600
        );
        assert_eq!(repair_bound_secs(0, 1), 25_920 + 21_600 + 1);
    }

    #[test]
    fn the_breaker_counts_each_backbone_and_kind_apart() {
        let mut b = Breaker::default();
        let observation = |name: &str, full, intact| Observation {
            backbone: name.into(),
            full,
            intact,
        };
        for _ in 0..60 {
            b.note(&[observation("b", true, true), observation("a", false, true)]);
        }
        for _ in 0..7 {
            b.note(&[observation("a", true, false)]);
        }
        assert!(b.tripped().is_empty());
        b.note(&[observation("a", true, false)]);
        assert_eq!(b.tripped(), [("a".into(), true, 8, 8)]);
    }
}
