//! - Seen once, it is recorded `suspect` and checked again after
//!   `SCRUB_CONFIRM_SECS`: a provider that answered `430` for a moment
//!   costs one more read, not a repair.
//! - The breaker: if 8 or more extents and more than 12% of the checks
//!   of one kind on a backbone find loss, the run stops
//!   and repairs nothing more there. That is a backbone event (an outage,
//!   a purge, a provider answering `430` while throttled), not lost
//!   articles: re-pinning would copy the store back into R2.

use futures_util::future::{select, Either};
use sha2::{Digest, Sha256};

use crate::fetch::ProviderSession;
use crate::fetch::{
    cold_step_bytes, read_articles, scrub_stat, ColdFetch, ColdReader, ColdStats, StatConfirms,
};
use crate::jobtable::JOB_MAX_AGE_MS;
use crate::plan::StoredPlan;
use crate::pool::Pool;
use crate::ports::PermitClass;
use crate::ports::{BlobMeta, BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::post::Stop;
use crate::types::{
    ArticleRow, ArticleState, BridgeError, ExtentRow, JobOutcome, ProviderConfig, Result,
    SafetyState, ScrubCandidate, ScrubEnd, ScrubResult, ScrubRun, UnixMs,
};
use crate::verify::{release_backbones, MISSING_BACKOFF_SECS, REVERIFY_SECS};

pub const SCRUB_PAGE: u32 = 8;

const STAT_CONFIRM_COMMANDS_PER_RUN: u32 = 2 * crate::ports::ASK_MANY as u32;

pub const INCIDENT_MIN_EXTENTS: u32 = 8;
pub const INCIDENT_PERCENT: u32 = 12;

pub const REPIN_MIN_LOSS_AGE_MS: i64 = 2 * JOB_MAX_AGE_MS;

pub const RECONCILE_MAX: u32 = 256;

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
    completed_checks: bool,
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

impl<C, B, N, J, K, T> Bridge<C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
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
            completed_checks: false,
            stats: &mut stats,
            stat_confirms: StatConfirms {
                remaining: STAT_CONFIRM_COMMANDS_PER_RUN,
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
        };
        let ended = self.scrub_pages(started, &mut reader, &mut walk).await;
        let mut blocked = core::mem::take(&mut walk.blocked);
        let mut body_blocked = core::mem::take(&mut walk.body_blocked);
        let mut clean = core::mem::take(&mut walk.clean);
        let no_copy_progress = !walk.completed_checks && walk.deferred_checks;
        let head_hits = core::mem::take(&mut walk.stat_confirms.head_hits);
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
                 bytes={} refetched={} ended={} ms={} stat_miss_head_hit={} \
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
        let mut seen: Vec<crate::types::ExtentId> = Vec::new();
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
        ended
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
        } = self.check_copies(reader, walk, candidate, &plan).await?;
        if walk.sampling {
            walk.sampled = observed
                .iter()
                .find(|check| check.full)
                .map(|check| (check.intact, posted));
        }
        let observed_any = !observed.is_empty();
        walk.deferred_checks |= busy || deferred;
        walk.completed_checks |= observed_any;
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
        updates: &[(crate::types::ScrubCheck, UnixMs, Option<UnixMs>)],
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
    ) -> core::result::Result<CopyChecks, Halt> {
        let extent = &candidate.extent;
        let holder = reader.holder().to_owned();
        let groups = release_backbones(&self.cfg.providers);
        let intervals = intervals(&self.cfg.scrub);
        let confirm = i64::from(self.cfg.scrub.confirm_secs) * 1000;
        let mut out = CopyChecks::default();
        let mut updates = Vec::with_capacity(candidate.checks.len());
        let mut verified = None;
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
            let answer = self.presence(&holder, walk, plan, providers, full).await;
            let now = self.clock.now();
            match answer {
                Ok(Presence::Complete { intact, bytes }) => {
                    walk.run.bytes_read += bytes;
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
        self.advance_checks(reader, walk, extent, &updates, verified)
            .await?;
        Ok(out)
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
        // A provider past its retention answers 430 for what it no longer
        // keeps, which is no loss of the backbone.
        let oldest = plan.iter().filter_map(|a| a.posted_at).min();
        let askable: Vec<&ProviderConfig> = providers
            .iter()
            .copied()
            .filter(|p| !refused.contains(&p.id))
            .collect();
        let (mut fresh, expired): (Vec<_>, Vec<_>) =
            askable.into_iter().partition(|p| p.retains(oldest, now));
        if fresh.is_empty() {
            fresh = expired;
        }
        let (mine, parked): (Vec<_>, Vec<_>) = core::mem::take(stats)
            .into_iter()
            .partition(|s| providers.iter().any(|p| p.id == s.provider.id));
        *stats = mine;
        let mut order = pool.order(fresh, PermitClass::Background);
        if let Some(at) = order
            .iter()
            .position(|p| stats.iter().any(|s| s.provider.id == p.id))
        {
            let kept = order.remove(at);
            order.insert(0, kept);
        }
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
                                .map(|found| match found {
                                    Some(intact) => Presence::Complete { intact, bytes: 0 },
                                    None => Presence::Unknown,
                                }),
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

    fn posts_to(&self, name: &str) -> bool {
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
            Err(e) => match self.catalog.scrub_repin_landed(&extent.id, now).await {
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
            },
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
