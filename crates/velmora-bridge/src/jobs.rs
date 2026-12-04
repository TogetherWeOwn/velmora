//! Queue jobs (`run_job`: post, verify, release, gc) and the cron
//! dispatcher.
//!
//! The `outbox` row is the obligation; a queue message is only a hint that
//! a row may be due. So:
//! - `run_job` claims the row before it does anything. A duplicate, early,
//!   stale or unknown message claims nothing and is acked.
//! - `dispatch` sends a message for every due row that no job holds,
//!   which covers lost messages, expired retries and restarts. It marks
//!   each row it sent and leaves a marked row alone for [`RESEND_SECS`],
//!   and for longer while its queues still hold messages from before
//!   the mark ([`resend_secs`]), so a row waiting in a queue is not
//!   sent again. It
//!   reads the catalogue, writes that mark and sends to the queue; it
//!   never claims a lease, opens a socket, touches a blob store (but for
//!   the rollback stamp) or runs crypto.
//! - A job that is due further out than a queue delay reaches (a release
//!   after the minimum age) travels as a `Wake` message, which is sent
//!   on until its time has come. So a release does not wait for the
//!   dispatcher, whose run is bounded.
//! - The GC job deletes a blob only when the catalogue hands it the key
//!   (`gc_begin`), and only in the mode `GC_MODE` allows. With
//!   `GC_ORPHANS` it also deletes the safety copies of upload parts
//!   that left their upload and never became part of an object, in
//!   every bucket and only after the catalogue recorded the delete
//!   against its proof (`gc_orphan_claim`).
//! - The eviction job keeps R2 a bounded hot tier. It deletes R2 copies
//!   of extents that Usenet is proven to hold, never a catalogue row and
//!   never a pinned copy, so it is not data deletion and `GC_MODE` does
//!   not apply to it. The only keys it can name are an extent's
//!   `x/<extent>` and `c/<extent>`. The one write it makes is the safety
//!   copy of a released extent it keeps for want of a release, from the
//!   extent's verified cache fill, so that the cache's lifecycle rule
//!   cannot take the extent's last R2 copy.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use sha2::{Digest, Sha256};

use crate::config::{GcMode, HotCtlMode, Maintenance, ORPHAN_GRACE_MS};
use crate::hotctl::{self, Counters, Rates, Reason, Sample, Signals, State, Step};
use crate::ports::{
    BlobMeta, BlobStore, Bridge, Catalog, Clock, JobSink, Kek, Lease, NntpConnector,
    MAX_QUEUE_DELAY_SECS, PERMIT_SECS,
};
use crate::post::{settle, Stop, POST_SOCKET_BYTES};
use crate::recovery::delete_blob;
use crate::stamp::Advance;
use crate::types::{
    BlobStoreKind, DispatchReport, EvictCandidate, EvictCheck, EvictCursor, EvictRule, ExtentId,
    FailClass, GcRow, GcStep, GenerationId, HotCtlMax, HotCtlRates, HotCtlReport, HotShape, Job,
    JobOutcome, Oldest, OutboxStage, Resend, Result, UnixMs, JOB_VERSION,
};
use crate::verify::release_labels;

const HOT_CTL_EVERY_MS: i64 = 3_600_000;
const HOT_CTL_STALE_MS: i64 = 2 * HOT_CTL_EVERY_MS;
const HOT_CAP_KEYS: [&str; 2] = ["hot_cap_target", "hot_ctl_applied_cap"];
const HOT_EFFECTIVE_CAP_KEYS: [&str; 3] = [HOT_CAP_KEYS[0], HOT_CAP_KEYS[1], "hot_ctl_at"];
const HOT_REPORT_KEYS: [&str; 11] = [
    "hot_ctl_at",
    "hot_ctl_cap_before",
    "hot_ctl_target_before",
    "hot_ctl_reason",
    "hot_ctl_step",
    "hot_ctl_tau",
    "hot_ctl_rho",
    "hot_ctl_hit",
    "hot_ctl_breach",
    "hot_ctl_reads",
    "hot_ctl_saving",
];
const HOT_STATE_KEYS: [&str; 4] = [
    "hot_ctl_grow_at",
    "hot_ctl_shrink_at",
    "hot_ctl_sample_at",
    "hot_ctl_has_rates",
];
const HOT_SNAPSHOT_KEYS: [&str; 1 + hotctl::MISS_BUCKETS] = [
    "hot_ctl_snap_hit",
    "hot_ctl_snap_1h",
    "hot_ctl_snap_3h",
    "hot_ctl_snap_6h",
    "hot_ctl_snap_12h",
    "hot_ctl_snap_24h",
    "hot_ctl_snap_48h",
    "hot_ctl_snap_72h",
    "hot_ctl_snap_7d",
    "hot_ctl_snap_14d",
    "hot_ctl_snap_30d",
    "hot_ctl_snap_older",
    "hot_ctl_snap_first",
];
const HOT_RATE_KEYS: [&str; 1 + hotctl::MISS_BUCKETS] = [
    "hot_ctl_rate_hit",
    "hot_ctl_rate_1h",
    "hot_ctl_rate_3h",
    "hot_ctl_rate_6h",
    "hot_ctl_rate_12h",
    "hot_ctl_rate_24h",
    "hot_ctl_rate_48h",
    "hot_ctl_rate_72h",
    "hot_ctl_rate_7d",
    "hot_ctl_rate_14d",
    "hot_ctl_rate_30d",
    "hot_ctl_rate_older",
    "hot_ctl_rate_first",
];
// Append new labels; indexes are persisted in meta.
const HOT_REASONS: [Reason; 12] = [
    Reason::Fixed,
    Reason::HoldErr,
    Reason::Idle,
    Reason::FirstRead,
    Reason::GrowCx,
    Reason::GrowCost,
    Reason::Shrink,
    Reason::Hold,
    Reason::CappedAtMax,
    Reason::MaxLowered,
    Reason::UnlimitedNeedsCounters,
    Reason::NeedsCounters,
];
const HOT_STEPS: [Step; 3] = [Step::Hold, Step::Grow, Step::Shrink];
// D1 returns numbers through JS. Keep report fixed-point values within
// the exact integer range, reserving one sentinel for absent values.
const HOT_SCALE: f64 = 1_000_000.;
const HOT_NONE: i64 = -9_007_199_254_740_991;
type HotRows = BTreeMap<&'static str, i64>;

fn hot_unsigned(rows: &HotRows, key: &str) -> Option<u64> {
    rows.get(key).and_then(|&value| u64::try_from(value).ok())
}

fn hot_time(rows: &HotRows, key: &str) -> Option<UnixMs> {
    rows.get(key).copied().filter(|&at| at >= 0).map(UnixMs)
}

fn hot_label<T: Copy>(rows: &HotRows, key: &str, labels: &[T]) -> Option<T> {
    let index = usize::try_from(*rows.get(key)?).ok()?;
    labels.get(index).copied()
}

fn hot_decimal(rows: &HotRows, key: &str) -> Option<f64> {
    rows.get(key)
        .copied()
        .filter(|&value| value != HOT_NONE)
        .map(|value| value as f64 / HOT_SCALE)
}

fn hot_counters(rows: &HotRows, hit: &str, misses: &[&str], new: bool) -> Option<Counters> {
    let count = |key| match rows.get(key) {
        Some(&value) => u64::try_from(value).ok(),
        None => new.then_some(0),
    };
    let mut counters = Counters {
        hit: count(hit)?,
        ..Counters::default()
    };
    for (slot, &key) in counters.miss.iter_mut().zip(misses) {
        *slot = count(key)?;
    }
    Some(counters)
}

fn hot_sample(rows: &HotRows, observed_at: UnixMs) -> Option<Sample> {
    let counters = hot_counters(rows, HOT_SNAPSHOT_KEYS[0], &HOT_SNAPSHOT_KEYS[1..], false)?;
    let rates = match rows.get("hot_ctl_has_rates").copied()? {
        0 => None,
        1 => {
            let r = hot_counters(rows, HOT_RATE_KEYS[0], &HOT_RATE_KEYS[1..], false)?;
            Some(Rates {
                hit: r.hit as f64,
                miss: r.miss.map(|n| n as f64),
            })
        }
        _ => return None,
    };
    Some(Sample {
        observed_at,
        counters,
        rates,
    })
}

fn hot_encode(decision: &hotctl::Decision, now: UnixMs) -> Vec<(&'static str, i64)> {
    let decimal = |value: Option<f64>| {
        value.filter(|v| v.is_finite()).map_or(HOT_NONE, |v| {
            ((v * HOT_SCALE).round() as i64).clamp(HOT_NONE + 1, -HOT_NONE)
        })
    };
    let millis = |at: Option<UnixMs>| at.map_or(-1, |at| at.0);
    let mut rows = vec![
        ("hot_ctl_at", now.0),
        (
            "hot_ctl_reason",
            HOT_REASONS
                .iter()
                .position(|&r| r == decision.reason)
                .unwrap_or(HOT_REASONS.len()) as i64,
        ),
        (
            "hot_ctl_step",
            HOT_STEPS
                .iter()
                .position(|&s| s == decision.step)
                .unwrap_or(0) as i64,
        ),
        ("hot_ctl_tau", decimal(decision.tau_h)),
        ("hot_ctl_rho", decimal(decision.rho_gib_h)),
        ("hot_ctl_hit", decimal(decision.hit_ratio)),
        ("hot_ctl_breach", i64::from(decision.hit_floor_breached)),
        ("hot_ctl_reads", decimal(decision.reads_day)),
        ("hot_ctl_saving", decimal(decision.save_usd_mo)),
        ("hot_ctl_grow_at", millis(decision.next.last_grow_at)),
        ("hot_ctl_shrink_at", millis(decision.next.last_shrink_at)),
        (
            "hot_ctl_sample_at",
            millis(decision.next.sample.map(|sample| sample.observed_at)),
        ),
    ];
    if let Some(sample) = decision.next.sample {
        rows.extend(
            HOT_SNAPSHOT_KEYS
                .into_iter()
                .zip(
                    [sample.counters.hit]
                        .into_iter()
                        .chain(sample.counters.miss),
                )
                .map(|(k, v)| (k, v as i64)),
        );
        rows.push(("hot_ctl_has_rates", i64::from(sample.rates.is_some())));
        if let Some(rates) = sample.rates {
            rows.extend(
                HOT_RATE_KEYS
                    .into_iter()
                    .zip([rates.hit].into_iter().chain(rates.miss))
                    .map(|(k, v)| (k, (v.round() as i64).clamp(0, -HOT_NONE))),
            );
        }
    }
    rows
}

/// Recount steps one cron run takes: 5 chunks of 4,000 rows, about
/// 5.7 million table rows a day.
pub const RECOUNT_STEPS: u32 = 5;
/// A recount of the usage counters starts this long after the last one
/// ended: a week.
pub const RECOUNT_EVERY_MS: i64 = 7 * 24 * 3600 * 1000;

/// Jobs in one queue batch of the dispatcher (the bound of
/// [`JobSink::send_many`]).
pub const DISPATCH_BATCH: u32 = 100;
/// Queue batches one dispatcher run sends at most.
pub const DISPATCH_BATCHES: u32 = 20;
/// Outbox rows one dispatcher run sends at most: 2,000, which at a run
/// every five minutes is 576,000 a day.
///
/// What bounds it is the calls a single invocation may make. A run with
/// this many rows makes three catalogue reads for them (one per stage),
/// and per batch one catalogue write (the marks) and one queue call per
/// bound queue: with the most queues a deployment may bind (8 of each
/// kind, and the one of the jobs without an extent) that is at most
/// 3 + 20 + 20 * 17 = 363 calls, and one more per queue of an extent's
/// jobs to ask what it holds (16), beside the two dozen of the rest of
/// the run. The platform allows 1,000.
pub const DISPATCH_LIMIT: u32 = DISPATCH_BATCH * DISPATCH_BATCHES;
/// How long the dispatcher leaves a row alone after it sent a job for
/// it, unless a job claimed the row meanwhile or its due time moved.
///
/// Until a job claims the row, the job the dispatcher sent is taken to
/// be waiting in its queue; sending another on every run would only add
/// duplicates, each one a queue delivery and a claim that finds nothing.
/// A message that was really lost (dropped after its retries, say) costs
/// its row this long, or longer while its queues are behind
/// ([`resend_secs`]). Nothing but time is at stake: the outbox row
/// stays, and a release that is late only keeps its safety copy longer.
pub const RESEND_SECS: u32 = 3600;
/// The longest the dispatcher leaves a sent row alone, whatever its
/// queues hold: a job whose message was lost is sent again within this
/// time and one dispatcher run.
///
/// A queue that is more than this behind gets a second message for a
/// row that waits in it, at most one per row in this time.
pub const RESEND_MAX_SECS: u32 = 86_400;
/// How much older than the oldest message in its queues a mark must be
/// before its message counts as gone.
///
/// A mark carries the time its dispatcher run began, the time of the
/// commit that made the row, or the due time a handler gave the row
/// before it sent the job itself. The message carries the time the
/// queue took it, later in that run or request: that takes well under
/// this, so a message still in a queue is never newer than its row's
/// mark by this much. It also covers a clock of the queues that
/// is not this one, and a message that was delivered and whose job has
/// not claimed its row yet.
pub const RESEND_SLACK_SECS: u32 = 600;

/// The oldest a message in a queue can be: the longest a queue keeps
/// one (14 days). A queue that names an older time for its oldest
/// message is not believed.
pub const QUEUE_RETENTION_MAX_SECS: u32 = 14 * 86_400;

/// How long the dispatcher leaves a sent row alone at `now`, given the
/// oldest message its queues still hold.
///
/// A queue hands its messages out oldest first, near enough. While it
/// holds one from before a row's mark (less [`RESEND_SLACK_SECS`]), the
/// row's own message may wait behind it, and sending another would only
/// make the queue longer. Once every message left is from after the
/// mark and the row is still unclaimed, its message is gone. So the
/// wait is the age of the oldest message plus the slack, never under
/// [`RESEND_SECS`] and never over [`RESEND_MAX_SECS`].
///
/// The oldest message may be one that waits out a delay or a retry and
/// holds nothing up. Then the wait is longer than it had to be, within
/// the same bound.
///
/// An empty queue, one that does not say, and one that names a time no
/// message of its can have (older than [`QUEUE_RETENTION_MAX_SECS`])
/// give [`RESEND_SECS`]: as before there was anything to ask.
pub fn resend_secs(now: UnixMs, oldest: Oldest) -> u32 {
    let Oldest::At(at) = oldest else {
        return RESEND_SECS;
    };
    // Rounded up, and a time ahead of `now` is no age at all.
    let age_secs = now.0.saturating_sub(at.0).max(0).saturating_add(999) / 1000;
    if age_secs > i64::from(QUEUE_RETENTION_MAX_SECS) {
        return RESEND_SECS;
    }
    let wait = age_secs.saturating_add(i64::from(RESEND_SLACK_SECS));
    u32::try_from(wait)
        .unwrap_or(RESEND_MAX_SECS)
        .clamp(RESEND_SECS, RESEND_MAX_SECS)
}
/// Held extents one dispatcher run checks for the re-drive.
pub const REDRIVE_LIMIT: u32 = 500;
/// Extents with article rows one dispatcher run looks at to pack their
/// plans. A run packs at most this many: each is one read, and a share
/// of a write that deletes its rows.
pub const PACK_LIMIT: u32 = 50;
/// Claims after which the dispatcher moves an unleased row to `dead`.
pub const MAX_ATTEMPTS: u32 = 50;
/// GC rows one GC job handles before it re-enqueues itself.
pub const GC_BATCH: u32 = 50;
/// Open `gc` rows one run of the scan for orphaned upload parts reads.
/// Most of them are rows of deleted objects, which it steps over.
pub const ORPHAN_SCAN: u32 = 500;
/// Orphaned parts one GC job deletes: the claims of all of them in a
/// few batches, then a blob delete and a close each, which keeps a job
/// well inside its subrequests.
pub const ORPHAN_BATCH: u32 = 100;
/// Extents one eviction job handles before it re-enqueues itself.
pub const EVICT_BATCH: u32 = 50;

/// Rows of the eviction order one step reads at most before it filters
/// them ([`Catalog::evict_window`]): the bound on a step's reads when
/// many rows in a row may not go.
pub const EVICT_WINDOW: u32 = 200;
/// Least time between two totals of the evictable bytes by the
/// dispatcher. The total reads one index entry per evictable extent, so
/// it is not taken on every run; the tier may sit over the cap for this
/// long before a drain starts.
pub const EVICT_CHECK_SECS: u32 = 1800;
/// Retry delay when the catalogue, a blob store or the queue failed before
/// anything could be recorded.
pub const INFRA_RETRY_SECS: u32 = 60;
/// Working memory of a job besides the extent itself: one article on the
/// wire and one decoded.
pub(crate) const JOB_OVERHEAD_BYTES: u64 = 2 * 1024 * 1024;

/// What a job of `stage` charges to the isolate's byte budget for an
/// extent of `cipher_size` bytes. Only the post stage holds the whole
/// extent, and a rendered article and its copy on the wire per socket
/// ([`POST_SOCKET_BYTES`]); verify and release hold
/// one article at a time (a repost charges for itself).
pub fn job_bytes(stage: OutboxStage, cipher_size: u64, post_sockets: u32) -> u64 {
    match stage {
        OutboxStage::Post => cipher_size
            .saturating_add(JOB_OVERHEAD_BYTES.max(u64::from(post_sockets) * POST_SOCKET_BYTES)),
        _ => JOB_OVERHEAD_BYTES,
    }
}

/// What a job that holds the parity shards of an extent charges on top:
/// the `parity` shards themselves, and two more that the codec works in
/// while it computes them (`velmora::rs::encode` builds the shards in
/// place, beside one data shard and the shard it is converting). Each is
/// as long as the extent's longest article. Nothing for an extent without
/// parity. Measured on a deployed Worker, a post job with parity held
/// 2.8 MiB more than one without: its 4 shards.
pub fn parity_job_bytes(cipher_size: u64, parity: usize) -> u64 {
    let shard = match (parity, crate::parity::stripe_of(cipher_size)) {
        (0, _) | (_, None) => return 0,
        (_, Some((_, shard))) => u64::from(shard),
    };
    (parity as u64).saturating_add(2).saturating_mul(shard)
}

/// Where a drain stops: 90 % of the cap, so that a tier sitting at the
/// cap is not evicted a little on every run.
pub fn low_watermark(cap: u64) -> u64 {
    cap - cap / 10
}

/// How long after its claim a job that finds no provider slot still
/// waits for one, where it used to give its row back at once and be
/// delivered again 15 to 60 s later (a claim, a put-off and a queue
/// delivery each time).
///
/// One permit lifetime: a slot whose holder is gone without releasing
/// it frees when its permit expires, so by then every slot has been
/// released, renewed by a job that is still at work, or freed. A job
/// that has seen none come free in that time gives its row back as
/// before. Counted from the claim, so it bounds the waits of one job
/// together, whatever the number of backbones it asks: with the
/// longest invocation that succeeded in a day of production (393 s) the
/// job still ends well before its invocation gives it up
/// ([`JOB_WAIT_MS`](crate::jobtable::JOB_WAIT_MS)).
pub const SLOT_WAIT_MS: i64 = PERMIT_SECS as i64 * 1000;
const _: () = assert!(SLOT_WAIT_MS + 393_000 < crate::jobtable::JOB_WAIT_MS);
/// How long a job that waits for a slot sleeps at least before it asks
/// again. A slot is held for a second or more by the shortest job there
/// is (a connect, a login and one pass of a light check), so asking
/// more often than this finds little.
pub const SLOT_POLL_MS: u32 = 2_000;
/// Catalogue calls the asks of one wait may make together, after the
/// first ask (the one a job always made). D1 allows 1,000 queries per
/// invocation, and a job that ran out of them could not even hand its
/// claim back: the wait gets half, the job's own work the rest (a drill
/// job made 13 calls on average). One ask is a read of the pool and at
/// most three calls per provider (the sweep of expired permits, the
/// take, the seeding of missing slots), so a job that asks many
/// providers sleeps longer between asks ([`slot_poll_ms`]).
pub const SLOT_WAIT_CALLS: i64 = 500;

/// The sleep before the next ask of `providers` providers: at least
/// [`SLOT_POLL_MS`], and long enough that the asks that follow such
/// sleeps make no more than [`SLOT_WAIT_CALLS`] calls in
/// [`SLOT_WAIT_MS`]: as many asks as fit in the calls, spread over the
/// wait.
pub fn slot_poll_ms(providers: usize) -> u32 {
    let asks = (SLOT_WAIT_CALLS / (1 + 3 * providers as i64)).max(1);
    let ms = (SLOT_WAIT_MS + asks - 1) / asks;
    u32::try_from(ms).unwrap_or(u32::MAX).max(SLOT_POLL_MS)
}

pub(crate) const RETRY: JobOutcome = JobOutcome::Retry {
    delay_secs: INFRA_RETRY_SECS,
};

/// Verify wakes to send once the post envelope has run. Each row keeps
/// its own due time and send mark for independent dispatcher recovery.
#[doc(hidden)]
#[derive(Default)]
pub struct VerifyWakes(pub(crate) RefCell<Vec<(Lease, UnixMs)>>);

impl<C, B, N, J, K, T> Bridge<C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    /// Runs one queue job to an outcome. Never panics on a stale job.
    pub async fn run_job(&self, job: &Job) -> JobOutcome {
        self.deliver_job(job, self.clock.now(), |job, wakes| async move {
            self.run_attempt(&job, wakes.as_deref()).await
        })
        .await
    }

    /// Runs an envelope through the adapter's per-extent event handler.
    #[doc(hidden)]
    pub async fn deliver_job<F, Fut>(&self, job: &Job, started: UnixMs, mut run: F) -> JobOutcome
    where
        F: FnMut(Job, Option<Rc<VerifyWakes>>) -> Fut,
        Fut: core::future::Future<Output = JobOutcome>,
    {
        if job.is_wake_group() && self.wake_early(job).is_some() {
            // Forward a wake that came early as one message.
            return self.run_attempt(job, None).await;
        }
        let wakes = job.groups_posts().then(|| Rc::new(VerifyWakes::default()));
        let start_before = started.plus_ms(crate::jobtable::JOB_GROUP_START_MS);
        let outcome = job
            .deliver(
                || self.clock.now() < start_before,
                |job| run(job, wakes.clone()),
            )
            .await;
        if let Some(wakes) = wakes {
            let queued = wakes.0.take();
            self.send_verify_wakes(queued).await;
        }
        outcome
    }

    #[doc(hidden)]
    pub async fn run_attempt(&self, job: &Job, wakes: Option<&VerifyWakes>) -> JobOutcome {
        if self.cfg.maintenance == Maintenance::Restore {
            // The outbox keeps the obligation; the dispatcher re-sends it
            // once maintenance has ended and the row's mark has aged.
            return JobOutcome::Ack;
        }
        // A wake-up that came before its time is sent on for the rest
        // of the wait, before anything is read: no catalogue call. A
        // new message rather than a retry of this one, so that a long
        // wait does not use up the deliveries a message is allowed. If
        // the send fails, the retry is the fallback.
        if let Some(delay_secs) = self.wake_early(job) {
            return match self.jobs.send(job, delay_secs).await {
                Ok(()) => JobOutcome::Ack,
                Err(_) => JobOutcome::Retry { delay_secs },
            };
        }
        // The same while a replay of the recovery records is not
        // finished: the catalogue holds only a part of them, and a job
        // could release or delete what a record still to come needs.
        match self.catalog.restore_pending().await {
            Ok(false) => {}
            Ok(true) => return JobOutcome::Ack,
            Err(e) => {
                // The other kinds of job show in the outbox figures; a
                // sweep that never gets past this check shows nowhere.
                // With the switch off a sweep job does nothing, so
                // nothing of it failed.
                if self.cfg.intent_sweep && matches!(job, Job::Sweep { .. }) {
                    crate::intents::job_failed(&e);
                }
                return RETRY;
            }
        }
        match job {
            Job::Extent {
                v,
                extent,
                generation,
                stage,
            } if *v == JOB_VERSION => self.run_extent(extent, generation, *stage, wakes).await,
            Job::Wake {
                v,
                extent,
                generation,
                stage,
                ..
            } if *v == JOB_VERSION => self.run_extent(extent, generation, *stage, wakes).await,
            Job::Gc { v } if *v == JOB_VERSION => self.run_gc().await,
            Job::Evict { v, remaining } if *v == JOB_VERSION => {
                match self.evict_batch(*remaining).await {
                    Ok(_) => JobOutcome::Ack,
                    // Every step is idempotent, so the batch simply runs again.
                    Err(_) => RETRY,
                }
            }
            Job::Sweep { v, write } if *v == JOB_VERSION => self.sweep_write(write).await,
            Job::Scrub { v } if *v == JOB_VERSION => self.run_scrub().await,
            // Run by the adapter that holds the recovery store
            // (`crate::copy`), never here: one that arrives all the same
            // is dropped, and the next pass does its work.
            Job::RecoveryCopy { .. } => JobOutcome::Ack,
            // A message from another version: its outbox row is re-sent in
            // the current format.
            _ => JobOutcome::Ack,
        }
    }

    /// The wait still ahead of a `Wake` job that was delivered before
    /// its time, as a queue delay. `None` for any other job, and once
    /// the time has come. Rounded up to a second: a job that arrives
    /// early cannot claim its row.
    fn wake_early(&self, job: &Job) -> Option<u32> {
        let Job::Wake { v, at, .. } = job else {
            return None;
        };
        if *v != JOB_VERSION {
            return None;
        }
        let ahead_ms = at.0.saturating_sub(self.clock.now().0);
        if ahead_ms <= 0 {
            return None;
        }
        let secs = ahead_ms.saturating_add(999).div_euclid(1000);
        Some(u32::try_from(secs).map_or(MAX_QUEUE_DELAY_SECS, |s| s.min(MAX_QUEUE_DELAY_SECS)))
    }

    async fn run_extent(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
        stage: OutboxStage,
        wakes: Option<&VerifyWakes>,
    ) -> JobOutcome {
        if !matches!(
            stage,
            OutboxStage::Post | OutboxStage::Verify | OutboxStage::Release
        ) {
            return JobOutcome::Ack;
        }
        let owner = format!("job:{stage}");
        let started = self.clock.now();
        let lease = match self
            .catalog
            .claim(extent, generation, stage, &owner, self.clock.now())
            .await
        {
            Ok(Some(lease)) => lease,
            // Duplicate delivery, not yet due, leased by a running job,
            // cancelled or already advanced.
            Ok(None) => return JobOutcome::Ack,
            Err(_) => return RETRY,
        };
        crate::trace::job_note(|t| {
            use crate::trace::JobKind;
            t.kind = match stage {
                OutboxStage::Post => Some(JobKind::Post),
                OutboxStage::Verify => Some(JobKind::Verify),
                OutboxStage::Release => Some(JobKind::Release),
                _ => None,
            };
        });
        if stage != OutboxStage::Post {
            return self
                .run_leased(&lease, extent, generation, stage, wakes)
                .await;
        }
        crate::trace::begin(extent, started);
        let outcome = self
            .run_leased(&lease, extent, generation, stage, wakes)
            .await;
        crate::trace::finish(extent, self.clock.now());
        outcome
    }

    /// The part of [`Self::run_extent`] after a successful claim.
    async fn run_leased(
        &self,
        lease: &Lease,
        extent: &ExtentId,
        generation: &GenerationId,
        stage: OutboxStage,
        wakes: Option<&VerifyWakes>,
    ) -> JobOutcome {
        let row = match self.catalog.job_extent(extent, generation).await {
            Ok(Some(row)) => row,
            Ok(None) => {
                let stop = Stop::fail(FailClass::Internal);
                return settle(&self.catalog, &self.clock, lease, stop).await;
            }
            Err(e) => return settle(&self.catalog, &self.clock, lease, e.into()).await,
        };
        crate::trace::job_note(|t| t.payload_bytes = Some(row.extent.plain_size));
        let bytes = job_bytes(stage, row.extent.cipher_size, self.cfg.post_sockets);
        // A post job computes the parity shards of its extent and holds
        // them next to it: those of the stored plan, or of the plan it
        // is about to draw.
        let parity = match (stage, row.parity_count, row.extent.article_count) {
            (OutboxStage::Post, Some(parity), _) => parity as usize,
            (OutboxStage::Post, None, None) if self.cfg.packed_plans && self.cfg.parity => {
                crate::parity::parity_count(
                    crate::articles::article_spans(row.extent.cipher_size).len(),
                )
            }
            _ => 0,
        };
        let bytes = bytes.saturating_add(parity_job_bytes(row.extent.cipher_size, parity));
        // A job larger than the whole budget still has to run: alone.
        let bytes = bytes.min(self.budget.job_capacity());
        let waited_from = self.clock.now();
        let charged = self.budget.charge_job(bytes).await;
        let wait_ms = self.clock.now().0 - waited_from.0;
        crate::trace::note(extent, |t| t.wait_ms = wait_ms);
        let Ok(_charge) = charged else {
            // No memory right now is not a failure of the extent: give the
            // lease back without spending an attempt.
            crate::trace::job_note(|t| t.result = crate::trace::JobResult::Budget);
            return settle(&self.catalog, &self.clock, lease, Stop::NoPermit).await;
        };
        match stage {
            OutboxStage::Post => self.post_with_wakes(lease, &row, wakes).await,
            OutboxStage::Verify => self.verify_stage(lease, &row).await,
            _ => self.release_stage(lease, &row).await,
        }
    }

    /// For a job that just found no slot on `providers` providers:
    /// sleeps [`slot_poll_ms`] and says the job may ask again, while its
    /// claim is younger than [`SLOT_WAIT_MS`]. `false`, with nothing
    /// awaited, once it is not, and on a host without a timer: the job
    /// is put off as before. The lease is not renewed here: a job that
    /// connects after a wait renews it first, as after any wait
    /// ([`Lease::fresh_at`]).
    pub(crate) async fn slot_wait(&self, lease: &Lease, providers: usize) -> bool {
        let age = self.clock.now().0 - lease.claimed_at.0;
        match self.budget.sleeper() {
            Some(sleep) if (0..SLOT_WAIT_MS).contains(&age) => {
                crate::trace::job_note(|t| t.slot_waiting(self.clock.now()));
                sleep(slot_poll_ms(providers)).await;
                crate::trace::job_note(|t| t.slot_wait_finished(self.clock.now()));
                true
            }
            _ => false,
        }
    }

    /// Handles up to [`GC_BATCH`] due `gc` rows in the mode `GC_MODE`
    /// allows, and one window of orphaned upload parts with `GC_ORPHANS`.
    async fn run_gc(&self) -> JobOutcome {
        // Every step of both is idempotent, so a failed job simply runs
        // again.
        let mut outcome = JobOutcome::Ack;
        let rows = match self.cfg.gc_mode {
            GcMode::Off => Ok(()),
            GcMode::Disposable => self.gc_batch(true).await,
            GcMode::Full => self.gc_full_batch().await,
        };
        if rows.is_err() {
            outcome = RETRY;
        }
        if self.cfg.gc_orphans && self.orphan_batch().await.is_err() {
            outcome = RETRY;
        }
        outcome
    }

    async fn gc_batch(&self, disposable_only: bool) -> Result<()> {
        // Nothing is deleted on a catalogue that is behind its stamp:
        // its rows may name as garbage what a later commit used. A check
        // that could not be made retries the job.
        if self.catalogue_rolled_back().await? {
            return Ok(());
        }
        let now = self.clock.now();
        let rows = self.catalog.gc_due(now, GC_BATCH, disposable_only).await?;
        // One row that fails must not hold up the rows behind it. The row
        // stays due, and the first error makes the job retry.
        let mut failed = None;
        for row in &rows {
            if let Err(e) = self.gc_row(row).await {
                failed.get_or_insert(e);
            }
        }
        if rows.len() >= GC_BATCH as usize {
            // More may be due. If this send is lost, the dispatcher sends
            // the next one.
            self.jobs.send(&Job::Gc { v: JOB_VERSION }, 0).await?;
        }
        failed.map_or(Ok(()), Err)
    }

    /// One `gc` row: the catalogue re-checks that no live generation uses
    /// the extent and names the one blob that may go.
    async fn gc_row(&self, row: &GcRow) -> Result<()> {
        match self.catalog.gc_begin(row, self.clock.now()).await? {
            GcStep::DeleteBlob { store, key } => {
                match store {
                    BlobStoreKind::Safety => delete_blob(&self.safety, &key).await?,
                    BlobStoreKind::Cache => delete_blob(&self.cache, &key).await?,
                }
                self.catalog.gc_done(row.id, self.clock.now()).await
            }
            GcStep::Done | GcStep::Skipped => Ok(()),
        }
    }

    /// One window of the scan for orphaned upload parts: deletes the
    /// safety copies of the parts it finds (the rule is in `sql/gc.rs`).
    /// The scan has already moved past the window, so a job that runs
    /// again after an error reads the next one, and the rows that failed
    /// wait for the next pass.
    async fn orphan_batch(&self) -> Result<()> {
        // As in `gc_batch`: nothing is deleted on a catalogue that is
        // behind its stamp.
        if self.catalogue_rolled_back().await? {
            return Ok(());
        }
        let now = self.clock.now();
        let cutoff = now.plus_ms(-ORPHAN_GRACE_MS);
        let rows = self
            .catalog
            .gc_orphans(now, cutoff, ORPHAN_SCAN, ORPHAN_BATCH)
            .await?;
        // The scan read the rows a moment ago; the claim proves each
        // again in the batch that records its delete, and only then
        // does a blob go. Claims that an error cut short still granted
        // what they granted: those blobs go now, and the job fails
        // after.
        let (granted, claimed) = self.catalog.gc_orphan_claim(&rows, now, cutoff).await;
        let mut failed = claimed.err();
        for (row, _) in rows.iter().zip(granted).filter(|(_, granted)| *granted) {
            if let Err(e) = self.orphan_row(row).await {
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// One orphaned part whose claim was granted.
    async fn orphan_row(&self, row: &GcRow) -> Result<()> {
        delete_blob(&self.safety, &row.extent_id.safety_key()).await?;
        self.catalog.gc_orphan_done(row.id, self.clock.now()).await
    }

    /// One bounded step of the hot-tier drain; returns the bytes it freed.
    ///
    /// `remaining == 0` starts a drain: the job totals the evictable
    /// bytes and, if they exceed the cap, has the excess over the low
    /// watermark to evict. Otherwise `remaining` is what an earlier step
    /// left, and nothing is totalled. Least recently read extents go
    /// first, until the excess is gone or the batch is used up; then the
    /// rest is handed to the next step.
    ///
    /// The safety copy of a pinned extent is never deleted: `begin_evict`
    /// claims it only for an extent that is not pinned in the very
    /// statement that makes the claim.
    ///
    /// A later step acts only once, however often its job is delivered:
    /// it must claim what the step before it recorded. So a duplicate, or
    /// the retry of a later step that failed part way, does nothing, and
    /// the dispatcher starts a new drain if the tier is still over the
    /// cap. Only a first step that is retried after an error totals the
    /// tier again and goes on from there.
    pub async fn evict_batch(&self, remaining: u64) -> Result<u64> {
        // Paused (`EVICTION=paused`): a step that was queued before does
        // nothing, so no eviction decided under an earlier configuration
        // deletes under a later one.
        if self.cfg.eviction_paused {
            return Ok(0);
        }
        // As in garbage collection: no delete on a catalogue that is
        // behind its stamp.
        if self.catalogue_rolled_back().await? {
            return Ok(0);
        }
        // Safety writes (eviction's and the scrub's) whose invocation
        // ended before their collection guard: collected if unreferenced,
        // whatever `SCRUB` says.
        self.reconcile_put_intents(self.clock.now()).await?;
        // Kept fills still to be written: from an earlier step that ran
        // out of its share when the tier was no longer over its cap, or a
        // sweep of the whole order after the rule changed. A sweep begun
        // under another rule than the one now starts over.
        let stored = self.catalog.evict_cursor().await?;
        let fingerprint = self.rule_fingerprint();
        let (pending, sweep) = match &stored {
            EvictCursor::Promote(inner) => (Some((**inner).clone()), None),
            EvictCursor::Sweep(fp, inner) if *fp == fingerprint => {
                (Some((**inner).clone()), Some(fingerprint.clone()))
            }
            EvictCursor::Sweep(..) => (Some(EvictCursor::Start), Some(fingerprint.clone())),
            _ => (None, None),
        };
        let marker = |resume: EvictCursor| match &sweep {
            Some(fp) => EvictCursor::Sweep(fp.clone(), Box::new(resume)),
            None => EvictCursor::Promote(Box::new(resume)),
        };
        let mut excess = remaining;
        // A marker's step writes fills and evicts nothing: it does not
        // total the tier (an aggregate over the whole eviction order, on
        // every step of a sweep). The fresh drain it queues at its end
        // totals it.
        if excess == 0 {
            if pending.is_none() {
                let cap = self.effective_cap().await?;
                let total = self.catalog.evictable_bytes().await?;
                if total <= cap {
                    return Ok(0);
                }
                excess = total - low_watermark(cap);
            }
        } else if !self.catalog.hot_drain_claim(remaining).await? {
            // A second delivery of a step that already ran, or a step of
            // a drain that another one replaced: its `remaining` is stale.
            return Ok(0);
        }
        let mut freed = 0u64;
        // A new drain starts at the head of the order; its later steps go
        // on where the step before left the listing. Each step reads one
        // bounded window, however many rows in it may not go, and moves
        // the cursor past it even when none could.
        // A step that writes the fills a marker names evicts nothing: its
        // window starts at the marker, not where the oldest copies are.
        let promote_only = pending.is_some();
        let cursor = match (pending, remaining) {
            (Some(inner), _) => inner,
            (None, 0) => EvictCursor::Start,
            (None, _) => stored,
        };
        let (rule, counting) = self.evict_rule();
        let window = self
            .catalog
            // A marker's step evicts nothing: the whole window is its, not
            // only as far as a batch of rows that may go.
            .evict_window(
                &cursor,
                EVICT_WINDOW,
                if promote_only {
                    EVICT_WINDOW
                } else {
                    EVICT_BATCH
                },
                &rule,
            )
            .await?;
        // Kept for want of a release under the backbones that count now.
        // A cache fill that is the extent's only R2 copy is written to the
        // safety store now, from its verified bytes: the cache bucket's
        // lifecycle rule expires fills by age, whatever eviction decides,
        // and the safety store has no such rule. The cursor moves past a
        // kept fill only once it is written: past the step's share, or
        // with no memory to spare now, the next step reads it again.
        let mut promoted = 0;
        let mut again = None;
        // Write-ahead: while kept fills may still be written, a marker at
        // the first of them is on record, so a step that fails part way
        // (a store or catalogue error) leaves them to a later step, even
        // with the tier under its cap. The step's own cursor write at its
        // end replaces it.
        if let Some(first) = window.unproven.iter().find(|kept| {
            kept.promote
                && kept.row.cache_bytes > 0
                && (kept.row.safety_bytes == 0 || sweep.is_some())
        }) {
            self.catalog
                .set_evict_cursor(&marker(first.resume.clone()))
                .await?;
        }
        // Whether each kept fill is still in the cache: HEADs, a few at a
        // time rather than one after another, and only as far as the step
        // gets.
        'chunks: for chunk in window.unproven.chunks(EVICT_HEADS_AT_ONCE) {
            let heads = chunk.iter().map(|kept| async move {
                match kept.row.cache_bytes {
                    0 => Ok(true),
                    _ => self
                        .cache
                        .head(&kept.row.extent.cache_key())
                        .await
                        .map(|head| head.is_some()),
                }
            });
            let present = futures_util::future::join_all(heads).await;
            for (kept, present) in chunk.iter().zip(present) {
                if kept.row.cache_bytes == 0 {
                    continue;
                }
                // A fill the cache's lifecycle rule took is no longer
                // counted, and its bytes are no longer part of what this
                // drain has to free: they would make it take other copies.
                if !present? {
                    excess = excess.saturating_sub(self.forget_gone_fill(&kept.row).await?);
                    continue;
                }
                if !kept.promote {
                    continue;
                }
                // A counted safety copy is taken at its word, but by a
                // sweep, which looks: a count can outlive its copy (a
                // finish that lost its compare-and-set after the deletes).
                if kept.row.safety_bytes > 0
                    && (sweep.is_none()
                        || self
                            .safety
                            .head(&kept.row.extent.safety_key())
                            .await?
                            .is_some())
                {
                    continue;
                }
                if promoted == EVICT_PROMOTE_PER_STEP {
                    again = Some((kept.resume.clone(), 0));
                    break 'chunks;
                }
                match self.promote_cache_fill(&kept.row).await? {
                    Promoted::Written => promoted += 1,
                    // Nothing to write (no fill left, other bytes, not
                    // released): not the step's share, and not waited for.
                    Promoted::Nothing => {}
                    Promoted::Busy => {
                        again = Some((kept.resume.clone(), EVICT_PROMOTE_BUSY_SECS));
                        break 'chunks;
                    }
                }
            }
        }
        if rule.scrub && !window.unproven.is_empty() {
            // And the scrub looks at them soon: its re-verify records a
            // release under the backbones that count now.
            let kept: Vec<ExtentId> = window
                .unproven
                .iter()
                .filter(|x| x.promote)
                .map(|x| x.row.extent.clone())
                .collect();
            self.catalog
                .scrub_watch_soon(&kept, self.clock.now())
                .await?;
        }
        if let Some((resume, delay)) = again {
            // Nothing is evicted in this step; the next one goes on from
            // the first fill not yet written. With nothing left to free,
            // the cursor itself says so, and the next step starts as a
            // drain does but writes those fills first.
            let next = if excess == 0 || promote_only {
                self.catalog.set_evict_cursor(&marker(resume)).await?;
                Job::Evict {
                    v: JOB_VERSION,
                    remaining: 0,
                }
            } else {
                self.catalog.set_evict_cursor(&resume).await?;
                self.catalog.hot_drain_set(excess).await?;
                Job::Evict {
                    v: JOB_VERSION,
                    remaining: excess,
                }
            };
            self.jobs.send(&next, delay).await?;
            return Ok(0);
        }
        if let Some(fp) = &sweep {
            if window.more {
                // The sweep goes on with the next window.
                self.catalog
                    .set_evict_cursor(&EvictCursor::Sweep(
                        fp.clone(),
                        Box::new(window.next.clone()),
                    ))
                    .await?;
                let next = Job::Evict {
                    v: JOB_VERSION,
                    remaining: 0,
                };
                self.jobs.send(&next, 0).await?;
                return Ok(0);
            }
            // The whole order is swept under this rule.
            self.catalog.set_evict_rule_seen(fp).await?;
            crate::trace::alert(|| format!("evict-sweep-done rule={fp}"));
        }
        if promote_only {
            // The fills the marker named are written. Eviction itself
            // starts over at the head of the order, so that the oldest
            // copies go first: a fresh drain, if the tier is over its cap.
            self.catalog.set_evict_cursor(&EvictCursor::Start).await?;
            let next = Job::Evict {
                v: JOB_VERSION,
                remaining: 0,
            };
            self.jobs.send(&next, 0).await?;
            return Ok(0);
        }
        self.catalog.set_evict_cursor(&window.next).await?;
        let rows = window.rows;
        let mut more = window.more;
        // One extent that fails must not hold up the ones behind it. It
        // stays counted, and the first error makes the job retry.
        let mut failed = None;
        for row in &rows {
            if excess == 0 {
                break;
            }
            match self.evict_one(row, counting.as_deref()).await {
                Ok(Evicted::Freed(bytes)) => {
                    freed = freed.saturating_add(bytes);
                    excess = excess.saturating_sub(bytes);
                }
                // Kept on purpose: the extents behind it still go, or a
                // kept extent at the head of the order would end every
                // drain there.
                Ok(Evicted::Kept) => {}
                // Another eviction job is at work on the same list, or a
                // read just refilled the extent. Stop here rather than
                // evict past the low watermark together; if the tier is
                // still over the cap, the dispatcher starts a new drain.
                Ok(Evicted::Contended) => {
                    more = false;
                    break;
                }
                Err(e) => {
                    failed.get_or_insert(e);
                }
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        if excess > 0 && more {
            // The next step runs once: it has to claim this record. If the
            // send is lost, the dispatcher starts a new drain once the
            // cap is exceeded.
            self.catalog.hot_drain_set(excess).await?;
            let next = Job::Evict {
                v: JOB_VERSION,
                remaining: excess,
            };
            self.jobs.send(&next, 0).await?;
        }
        Ok(freed)
    }

    /// Evicts one extent's evictable R2 copies: the bytes it freed,
    /// [`Evicted::Kept`] when a copy may be the one a repair needs
    /// (nothing is deleted), or [`Evicted::Contended`] when something else
    /// changed the extent meanwhile: either the catalogue refused the
    /// eviction (nothing was deleted), or it could not be finished as
    /// begun.
    /// With the scrub on, the backbones whose losses fence eviction: the
    /// ones the scrub checks (`verify::release_labels`).
    fn scrub_counting(&self) -> Option<Vec<String>> {
        self.cfg
            .scrub
            .on
            .then(|| crate::verify::release_labels(&self.cfg.providers))
    }

    /// A fingerprint of the release rule's inputs: which backbones count,
    /// `REQUIRED_BACKBONES`, `VERIFY_MODE`, and `SCRUB` (which decides
    /// whether a loss on record keeps a row from promotion). A change of any of them
    /// can make a released extent unreleasable, so the eviction order is
    /// swept once under the new one.
    pub fn rule_fingerprint(&self) -> String {
        let mut labels = crate::verify::release_labels(&self.cfg.providers);
        labels.sort();
        labels.dedup();
        let mode = match self.cfg.verify.mode {
            crate::config::VerifyMode::Body => "body",
            crate::config::VerifyMode::Light => "light",
        };
        // `SCRUB` decides whether a loss on record keeps a row from the
        // sweep's promotion, so a toggle sweeps too.
        let digest = Sha256::digest(format!(
            "{}|{}|{mode}|scrub={}",
            labels.join(","),
            self.cfg.required_backbones,
            self.cfg.scrub.on
        ));
        digest[..12].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The rule eviction applies, and with the scrub on the backbones
    /// whose losses fence it. One for the drain and `/_admin/evict`.
    pub(crate) fn evict_rule(&self) -> (EvictRule, Option<Vec<String>>) {
        let counting = self.scrub_counting();
        let rule = EvictRule {
            counting: crate::verify::release_labels(&self.cfg.providers),
            required: self.cfg.required_backbones,
            scrub: counting.is_some(),
            mode: self.cfg.verify.mode,
        };
        (rule, counting)
    }

    /// Whether the safety store holds the extent's copy: a blob whose size
    /// and digest, as the store checked them when it was stored, are the
    /// ones the catalogue records. A blob that is only there (a streamed
    /// put, whose digest the store never checked, or other bytes) is not.
    pub(crate) async fn safety_in_place(&self, extent: &ExtentId) -> Result<bool> {
        match self.catalog.extent_cipher(extent).await? {
            Some(cipher) => self.safety_holds(extent, &cipher).await,
            None => Ok(false),
        }
    }

    /// [`Self::safety_in_place`], with the ciphertext already read.
    pub(crate) async fn safety_holds(
        &self,
        extent: &ExtentId,
        cipher: &crate::types::ExtentCipher,
    ) -> Result<bool> {
        Ok(self
            .safety
            .head_identity(&extent.safety_key())
            .await?
            .is_some_and(|blob| blob.is(cipher.size, &cipher.sha256)))
    }

    /// Writes the verified cache fill of a released extent that eviction
    /// keeps for want of a release to the safety store, and counts it.
    /// Bytes that are not the extent's are never written, and nothing is
    /// written for an extent that is not released (pinned or deleted).
    /// The write takes its share of the jobs' memory first, and leaves a
    /// write-ahead intent, as the scrub's do: an invocation that ends
    /// between the write and the collection guard leaves the copy to the
    /// next reconciliation, by eviction or the scrub.
    async fn promote_cache_fill(&self, kept: &EvictCandidate) -> Result<Promoted> {
        let Some(cipher) = self.catalog.extent_cipher(&kept.extent).await? else {
            return Ok(Promoted::Nothing);
        };
        if !cipher.released {
            return Ok(Promoted::Nothing);
        }
        let Ok(_charge) = self.budget.charge_job(cipher.size).await else {
            return Ok(Promoted::Busy);
        };
        let Some(bytes) = self.cache.get(&kept.extent.cache_key(), None).await? else {
            // The lifecycle rule took it: no longer counted.
            self.catalog
                .hot_forget(&kept.extent, kept.seq, false, true)
                .await?;
            return Ok(Promoted::Nothing);
        };
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if bytes.len() as u64 != cipher.size || digest != cipher.sha256 {
            crate::trace::alert(|| {
                format!(
                    "evict-promote-refused {} its cache fill is not its ciphertext",
                    kept.extent.as_str()
                )
            });
            return Ok(Promoted::Nothing);
        }
        let until = self.clock.now().plus_ms(crate::jobtable::JOB_MAX_AGE_MS);
        self.catalog.scrub_put_intent(&kept.extent, until).await?;
        let meta = BlobMeta {
            bucket: &cipher.bucket,
            extent: &kept.extent,
            cipher_sha256: &cipher.sha256,
        };
        self.safety
            .put(&kept.extent.safety_key(), bytes, &meta)
            .await?;
        // A copy written after the extent stopped being referenced is
        // collected (a no-op while it is referenced).
        self.catalog
            .gc_enqueue_scrub_safety(&kept.extent, self.clock.now())
            .await?;
        if self.catalog.evict_promoted(kept).await? {
            crate::trace::alert(|| {
                format!(
                    "evict-promote {} kept for want of a release; its verified cache fill is \
                     now its safety copy",
                    kept.extent.as_str()
                )
            });
        }
        Ok(Promoted::Written)
    }

    /// A kept fill that is gone from the cache (the lifecycle rule took
    /// it) is no longer counted, if the row is as listed. The bytes no
    /// longer counted (0 when the row moved).
    async fn forget_gone_fill(&self, kept: &EvictCandidate) -> Result<u64> {
        Ok(
            match self
                .catalog
                .hot_forget(&kept.extent, kept.seq, false, true)
                .await?
            {
                true => kept.cache_bytes,
                false => 0,
            },
        )
    }

    async fn evict_one(
        &self,
        row: &EvictCandidate,
        counting: Option<&[String]>,
    ) -> Result<Evicted> {
        if !self.catalog.begin_evict(row).await? {
            return Ok(Evicted::Contended);
        }
        if row.pinned {
            // The cache fill of a pinned extent may be its only R2 copy
            // until its safety copy is in place (a repair that could not
            // write it yet, or other bytes under the key): checked after
            // the claim, by what the store checked at the put, and then
            // the claim again. The scrub moves the sequence before it
            // deletes a safety object, and never deletes one whose digest
            // the store checked, so the copy found here is still there
            // when the fill goes.
            if !self.safety_in_place(&row.extent).await? {
                return Ok(Evicted::Kept);
            }
            if self.catalog.evict_safety_still_ok(row, None).await? == EvictCheck::Moved {
                return Ok(Evicted::Contended);
            }
        }
        // Both keys go whatever the counts say, so a copy the catalogue
        // did not count goes too. The one exception is the safety copy of
        // a pinned extent, which is not part of the claim.
        // The safety copy only if nothing pinned the extent again since
        // the begin (the scrub re-pins a released extent and puts its
        // copy back) and, with the scrub on, no loss of it is on record.
        if !row.pinned {
            // Re-pinned since the begin, or, with the scrub on, a loss of
            // the extent was recorded after the listing: either R2 copy
            // may be what the repair needs (the cache fill can be the
            // only one left). Nothing is deleted and nothing is finished:
            // the counts stand, and the next listing leaves the extent
            // out while the loss is on record. A moved sequence (a re-pin,
            // a refill, another job) ends the drain as a refused claim
            // does; a loss alone is passed over.
            match self.catalog.evict_safety_still_ok(row, counting).await? {
                EvictCheck::Delete => {}
                EvictCheck::Keep => return Ok(Evicted::Kept),
                EvictCheck::Moved => return Ok(Evicted::Contended),
            }
        }
        if !row.pinned {
            delete_blob(&self.safety, &row.extent.safety_key()).await?;
        }
        delete_blob(&self.cache, &row.extent.cache_key()).await?;
        // `false`: a cold read refilled the cache, or another eviction
        // took the extent, since `begin_evict`. The counts stand, and
        // what this drain still has to evict is no longer known.
        Ok(match self.catalog.finish_evict(row).await? {
            true => Evicted::Freed(row.evictable_bytes()),
            false => Evicted::Contended,
        })
    }

    /// The effective eviction cap. Fixed and shadow keep the exact old
    /// threshold without reading controller state.
    async fn effective_cap(&self) -> Result<u64> {
        if self.cfg.hot_ctl.mode != HotCtlMode::Adaptive {
            return Ok(self.cfg.hot_cap_bytes);
        }
        // An unreadable cap is not a missing row: starting a drain at
        // the fixed cap could discard the active cache after a grow.
        let rows = self.hot_ctl_rows(&HOT_EFFECTIVE_CAP_KEYS).await?;
        Ok(self.hot_ctl_cap(&rows, self.clock.now()).0)
    }

    fn hot_ctl_cap(&self, rows: &HotRows, now: UnixMs) -> (u64, &'static str) {
        let cfg = self.cfg.hot_ctl;
        let max = cfg
            .max_bytes
            .unwrap_or(hotctl::MEASURABLE_MAX_BYTES)
            .min(hotctl::MEASURABLE_MAX_BYTES);
        let stale = hot_time(rows, "hot_ctl_at")
            .is_some_and(|at| now.0.saturating_sub(at.0) > HOT_CTL_STALE_MS);
        if cfg.mode == HotCtlMode::Adaptive && (rows.get(HOT_CAP_KEYS[1]) == Some(&0) || stale) {
            // A stale decision may mean fixed mode or an adaptive outage.
            // Seed from the fixed threshold within the current bounds.
            // Only a previously applied cap can exceed a lowered maximum;
            // zero provenance marks shadow, which never applied its target.
            let seed = self.cfg.hot_cap_bytes.clamp(cfg.min_bytes, max);
            let applied = hot_unsigned(rows, HOT_CAP_KEYS[1]).filter(|&applied| {
                applied > 0
                    && applied <= hotctl::MEASURABLE_MAX_BYTES
                    && hot_unsigned(rows, HOT_CAP_KEYS[0]) == Some(applied)
            });
            return (applied.map_or(seed, |cap| cap.max(seed)), "mode_switch");
        }
        let Some(target) = hot_unsigned(rows, HOT_CAP_KEYS[0]).filter(|&target| target > 0) else {
            return (
                self.cfg.hot_cap_bytes.clamp(cfg.min_bytes, max),
                "fixed_fallback",
            );
        };
        if target < cfg.min_bytes {
            (cfg.min_bytes, "clamped_min")
        } else if target > max {
            // Only an already applied, measurable cap can temporarily
            // exceed a newly lowered bound. A bare target cannot.
            if target <= hotctl::MEASURABLE_MAX_BYTES
                && hot_unsigned(rows, HOT_CAP_KEYS[1]) == Some(target)
            {
                (target, "max_lowered")
            } else {
                (max, "clamped_max")
            }
        } else {
            (target, "stored")
        }
    }

    async fn hot_ctl_rows(&self, keys: &[&'static str]) -> Result<HotRows> {
        Ok(keys
            .iter()
            .copied()
            .zip(self.catalog.hot_ctl_load(keys).await?)
            .filter_map(|(key, value)| value.map(|value| (key, value)))
            .collect())
    }

    fn hot_ctl_report(&self, rows: &HotRows, actual: u64) -> HotCtlReport {
        let (target, cap_reason) = self.hot_ctl_cap(rows, self.clock.now());
        let (mode, target, reason, cap_reason) = match self.cfg.hot_ctl.mode {
            HotCtlMode::Fixed => ("fixed", self.cfg.hot_cap_bytes, "fixed", "fixed"),
            mode => (
                if mode == HotCtlMode::Shadow {
                    "shadow"
                } else {
                    "adaptive"
                },
                target,
                hot_label(rows, "hot_ctl_reason", &HOT_REASONS)
                    .unwrap_or(Reason::HoldErr)
                    .as_str(),
                cap_reason,
            ),
        };
        let cap = if self.cfg.hot_ctl.mode == HotCtlMode::Adaptive {
            target
        } else {
            self.cfg.hot_cap_bytes
        };
        HotCtlReport {
            mode,
            cap_before: hot_unsigned(rows, "hot_ctl_cap_before").unwrap_or(cap),
            cap_after: cap,
            target_before: hot_unsigned(rows, "hot_ctl_target_before").unwrap_or(target),
            target,
            max: self
                .cfg
                .hot_ctl
                .max_bytes
                .map_or(HotCtlMax::Unbounded("none"), HotCtlMax::Bytes),
            reason,
            cap_reason,
            step: hot_label(rows, "hot_ctl_step", &HOT_STEPS)
                .unwrap_or(Step::Hold)
                .as_str(),
            at: hot_time(rows, "hot_ctl_at").map(|at| at.0),
            actual_evictable_bytes: actual,
            tau_h: hot_decimal(rows, "hot_ctl_tau"),
            rho_gib_h: hot_decimal(rows, "hot_ctl_rho"),
            hit_ratio: hot_decimal(rows, "hot_ctl_hit"),
            hit_floor_breached: rows.get("hot_ctl_breach") == Some(&1),
            reads_day: hot_decimal(rows, "hot_ctl_reads"),
            save_usd_mo: hot_decimal(rows, "hot_ctl_saving"),
            input_rates: None,
        }
    }

    async fn hot_ctl_diagnostics_unavailable(&self, actual: u64) -> Result<HotCtlReport> {
        // Diagnostic data is optional, but status must not invent a cap.
        let rows = if self.cfg.hot_ctl.mode == HotCtlMode::Adaptive {
            self.hot_ctl_rows(&HOT_EFFECTIVE_CAP_KEYS).await?
        } else {
            HotRows::new()
        };
        let mut report = self.hot_ctl_report(&rows, actual);
        report.reason = "diagnostics_unavailable";
        Ok(report)
    }

    pub(crate) async fn hot_ctl_status(&self, actual: u64) -> Result<HotCtlReport> {
        if self.cfg.hot_ctl.mode == HotCtlMode::Fixed {
            return Ok(self.hot_ctl_report(&HotRows::new(), actual));
        }
        let keys: Vec<_> = HOT_CAP_KEYS.into_iter().chain(HOT_REPORT_KEYS).collect();
        match self.hot_ctl_rows(&keys).await {
            Ok(rows) => Ok(self.hot_ctl_report(&rows, actual)),
            Err(_) => self.hot_ctl_diagnostics_unavailable(actual).await,
        }
    }

    async fn hot_ctl_check(&self, now: UnixMs, shape: HotShape) -> Option<HotCtlReport> {
        if self.cfg.hot_ctl.mode == HotCtlMode::Fixed {
            return None;
        }
        let recent = |rows: &HotRows| {
            hot_time(rows, "hot_ctl_at")
                .is_some_and(|at| at <= now && now.0.saturating_sub(at.0) < HOT_CTL_EVERY_MS)
        };
        match self.hot_ctl_rows(&["hot_ctl_at"]).await {
            Ok(rows) if recent(&rows) => return None,
            Ok(_) => {}
            Err(_) => {
                return self
                    .hot_ctl_diagnostics_unavailable(shape.evictable_bytes)
                    .await
                    .ok()
            }
        }
        let keys: Vec<_> = HOT_CAP_KEYS
            .into_iter()
            .chain(HOT_REPORT_KEYS)
            .chain(HOT_STATE_KEYS)
            .chain(HOT_SNAPSHOT_KEYS)
            .chain(HOT_RATE_KEYS)
            .chain([hotctl::HIT_KEY])
            .chain(hotctl::MISS_KEYS)
            .collect();
        let rows = match self.hot_ctl_rows(&keys).await {
            Ok(rows) => rows,
            Err(_) => {
                return self
                    .hot_ctl_diagnostics_unavailable(shape.evictable_bytes)
                    .await
                    .ok()
            }
        };
        // A concurrent invocation may have committed since the point read.
        if recent(&rows) {
            return None;
        }
        let (cap, cap_reason) = self.hot_ctl_cap(&rows, now);
        let mode_switched = cap_reason == "mode_switch";
        let last_step = |key| {
            if mode_switched {
                None
            } else {
                hot_time(&rows, key)
            }
        };
        let mut state = State {
            cap: Some(cap),
            last_grow_at: last_step("hot_ctl_grow_at"),
            last_shrink_at: last_step("hot_ctl_shrink_at"),
            sample: None,
        };
        let sample_at = hot_time(&rows, "hot_ctl_sample_at");
        if let Some(observed_at) = sample_at {
            state.sample = hot_sample(&rows, observed_at);
        }
        let signals = if sample_at.is_none() || state.sample.is_some() {
            hot_counters(&rows, hotctl::HIT_KEY, &hotctl::MISS_KEYS, true)
                .map(|counters| Signals { shape, counters })
        } else {
            None
        };
        let decision = hotctl::decide(
            hotctl::Inputs { now, signals },
            &state,
            &hotctl::Params {
                fixed_cap: self.cfg.hot_cap_bytes,
                config: self.cfg.hot_ctl,
            },
        );
        let mut report = self.hot_ctl_report(&rows, shape.evictable_bytes);
        report.cap_before = report.cap_after;
        report.target_before = cap;
        report.reason = decision.reason.as_str();
        report.step = decision.step.as_str();
        report.cap_reason = cap_reason;
        if signals.is_none() {
            return Some(report);
        }
        let mut entries = hot_encode(&decision, now);
        entries.extend([
            ("hot_ctl_cap_before", report.cap_before as i64),
            ("hot_ctl_target_before", report.target_before as i64),
        ]);
        let target = decision.target as i64;
        let applied = if self.cfg.hot_ctl.mode == HotCtlMode::Adaptive {
            target
        } else {
            0
        };
        if rows.get(HOT_CAP_KEYS[0]) != Some(&target) || rows.get(HOT_CAP_KEYS[1]) != Some(&applied)
        {
            entries.extend([(HOT_CAP_KEYS[0], target), (HOT_CAP_KEYS[1], applied)]);
        }
        let expected_at = rows.get("hot_ctl_at").copied().map(UnixMs);
        match self.catalog.hot_ctl_store(expected_at, &entries).await {
            Ok(true) => {}
            Ok(false) => return None, // A competing tick saved first.
            Err(_) => {
                report.reason = "hold_err";
                report.step = "hold";
                return Some(report);
            }
        }
        report.target = decision.target;
        if self.cfg.hot_ctl.mode == HotCtlMode::Adaptive {
            report.cap_after = decision.target;
        }
        report.input_rates = decision
            .next
            .sample
            .and_then(|s| s.rates)
            .map(|rates| HotCtlRates {
                hit_bytes_day: rates.hit,
                miss_bytes_day: rates.miss,
            });
        report.at = Some(now.0);
        report.tau_h = decision.tau_h;
        report.rho_gib_h = decision.rho_gib_h;
        report.hit_ratio = decision.hit_ratio;
        report.hit_floor_breached = decision.hit_floor_breached;
        report.reads_day = decision.reads_day;
        report.save_usd_mo = decision.save_usd_mo;
        Some(report)
    }

    /// The dispatcher's hot-tier check: at most one total per
    /// [`EVICT_CHECK_SECS`], and an eviction job if it exceeds the cap or
    /// kept fills are still to be written (a promotion marker). `true`
    /// when it sent one. `GC_MODE` does not gate it: eviction removes no
    /// data.
    async fn evict_check(&self, now: UnixMs, report: &mut DispatchReport) -> Result<bool> {
        let every_ms = i64::from(EVICT_CHECK_SECS) * 1000;
        if !self.catalog.hot_check_due(now, every_ms).await? {
            return Ok(false);
        }
        let shape = self.catalog.hot_shape().await?;
        report.hot_ctl = self.hot_ctl_check(now, shape).await;
        let over = shape.evictable_bytes > self.effective_cap().await?;
        // Over the cap, or with kept fills still to be written (a step
        // that came during a pause left its marker): a drain starts.
        // A change of the rule's inputs starts a promote-only sweep of the
        // whole order, whatever the cap.
        let cursor = self.catalog.evict_cursor().await?;
        let mut marked = matches!(cursor, EvictCursor::Promote(_) | EvictCursor::Sweep(..));
        if !self.cfg.eviction_paused && !matches!(cursor, EvictCursor::Sweep(..)) {
            let fingerprint = self.rule_fingerprint();
            match self.catalog.evict_rule_seen().await? {
                Some(seen) if seen == fingerprint => {}
                // A rule no sweep has covered yet, the first one included:
                // a sweep depends on no count made before it.
                _ => {
                    self.catalog
                        .set_evict_cursor(&EvictCursor::Sweep(
                            fingerprint.clone(),
                            Box::new(EvictCursor::Start),
                        ))
                        .await?;
                    crate::trace::alert(|| format!("evict-sweep-start rule={fingerprint}"));
                    marked = true;
                }
            }
        }
        let started = !self.cfg.eviction_paused && (over || marked);
        if started {
            let job = Job::Evict {
                v: JOB_VERSION,
                remaining: 0,
            };
            self.jobs.send(&job, 0).await?;
        }
        // Safety writes whose invocation ended before their collection
        // guard are reconciled here too, whether or not a drain runs or
        // the scrub is on (catalogue writes only).
        self.reconcile_put_intents(now).await?;
        // Recorded last: a check that failed is due again on the next run.
        self.catalog.hot_checked(now).await?;
        Ok(started)
    }

    /// The whole cron handler: bounded catalogue reads and queue sends,
    /// plus the rollback stamp (one list call of one key and one small
    /// put in the safety bucket).
    pub async fn dispatch(&self) -> Result<DispatchReport> {
        let mut report = DispatchReport::default();
        if self.cfg.maintenance == Maintenance::Restore {
            return Ok(report);
        }
        if self.catalog.restore_pending().await? {
            // Said on every run until the replay has ended. Checked
            // against the bucket here too: a catalogue that was restored
            // to a point where a replay ran is found now, not only by
            // the last step of that replay.
            report.rolled_back = self.catalogue_rolled_back().await?;
            return Ok(report);
        }
        // The rollback stamp, before anything else: on a catalogue that
        // was restored to an earlier point this run must send no job. A
        // check that could not be made ends the run as well.
        match self.stamp_advance(false).await? {
            Advance::RolledBack => {
                report.rolled_back = true;
                return Ok(report);
            }
            // The check passed. A stamp object that could not be put is
            // made up for by the next run.
            Advance::Raised(counter) => {
                report.stamp_failed = self.stamp_store(counter).await.is_err();
            }
            // The check passed and a write raised the stamp meanwhile:
            // the run goes on without a raise of its own.
            Advance::Checked => {}
        }
        let now = self.clock.now();

        self.catalog.seed_permits(&self.cfg.providers).await?;
        report.permits_seeded = true;

        // Buried first, so an exhausted row is not sent once more.
        report.buried = self.catalog.bury_exhausted(MAX_ATTEMPTS, now).await?;

        // A cancelled posting of an extent that a live generation
        // references is armed again: an older Worker can leave one after
        // a rollback. The rows moved here are due at once and sent below.
        // Like the re-drive that follows, an extra that must not stop
        // the send.
        match self.catalog.revive_referenced(REDRIVE_LIMIT, now).await {
            Ok(n) => report.redriven = n,
            Err(_) => report.redrive_failed = true,
        }

        // A `done` extent whose safety copy is held was short of backbones
        // when it was verified. Once enough are configured it is verified
        // again; the rows moved here are due at once and sent below.
        // Only the backbones that count toward a release are asked for.
        let labels = release_labels(&self.cfg.providers);
        let required = self.cfg.required_backbones;
        report.release_paused = self.cfg.release_paused().is_some();
        if self.cfg.verify.mode == crate::config::VerifyMode::Light {
            // Read fresh: the report is how an operator learns of it.
            // A failed read here leaves the list empty, not the run.
            if let Ok(raised) = self.catalog.verify_escalations(now).await {
                report.verify_escalated = raised
                    .into_iter()
                    .map(|e| crate::verify::label(&e.backbone))
                    .filter(|name| labels.contains(name))
                    .collect();
            }
        }
        if !report.release_paused {
            // The re-drive is an extra: its failure must not keep the
            // due rows below from being sent.
            let redriven =
                self.catalog
                    .redrive_underverified(&labels, required, REDRIVE_LIMIT, now);
            match redriven.await {
                Ok(n) => report.redriven += n,
                Err(_) => report.redrive_failed = true,
            }
        }

        // Every due row that no job holds and that has no fresh mark,
        // oldest first, in queue batches. A batch is marked as soon as
        // it is sent, so the next run does not send it again. A send
        // that fails ends the sending: the rows not yet sent stay
        // unmarked, the checks below still run, and then the run fails
        // unrecorded. A mark that fails ends nothing: its batch is sent
        // again by the next run, and a duplicate job only finds its row
        // claimed.
        //
        // How long a mark counts as fresh depends on what the queues
        // still hold: a row is not sent again while its message can be
        // waiting behind older ones.
        let mut send_failed = None;
        let backlog = self.jobs.backlog().await;
        let resend = Resend {
            post_secs: resend_secs(now, backlog.post),
            verify_secs: resend_secs(now, backlog.verify),
        };
        report.resend_post_secs = resend.post_secs;
        report.resend_verify_secs = resend.verify_secs;
        let due = self.catalog.due(now, resend, DISPATCH_LIMIT).await?;
        for rows in due.chunks(DISPATCH_BATCH as usize) {
            let jobs: Vec<Job> = rows
                .iter()
                .map(|row| Job::Extent {
                    v: JOB_VERSION,
                    extent: row.extent_id.clone(),
                    generation: row.generation_id.clone(),
                    stage: row.stage,
                })
                .collect();
            if let Err(e) = self.jobs.send_many(&jobs).await {
                send_failed = Some(e);
                break;
            }
            report.enqueued += u32::try_from(jobs.len()).unwrap_or(u32::MAX);
            let sent: Vec<ExtentId> = rows.iter().map(|row| row.extent_id.clone()).collect();
            if self.catalog.mark_sent(&sent, now).await.is_err() {
                report.mark_failed = true;
            }
        }

        let gc_due = match self.cfg.gc_mode {
            GcMode::Off => false,
            GcMode::Disposable => !self.catalog.gc_due(now, 1, true).await?.is_empty(),
            GcMode::Full => self.gc_full_due(now).await?,
        };
        // One window of orphaned parts per run, until a pass is through.
        let orphans_due = self.cfg.gc_orphans && self.catalog.gc_orphans_due(now).await?;
        if gc_due || orphans_due {
            self.jobs.send(&Job::Gc { v: JOB_VERSION }, 0).await?;
            report.gc_enqueued = true;
        }

        // The hot-tier check is an extra, like the re-drive: its failure
        // must not keep the run from being recorded.
        match self.evict_check(now, &mut report).await {
            Ok(sent) => report.evict_enqueued = sent,
            Err(_) => report.evict_failed = true,
        }

        // Unpublished sliced writes whose slices are due for deletion.
        self.sweep_check(now, &mut report).await;

        // Plans from before packed plans are packed a few at a time,
        // once the switch says that every Worker reads a packed plan.
        // An extra, like the checks above.
        if self.cfg.packed_plans {
            match self.catalog.pack_plans(PACK_LIMIT).await {
                Ok(packed) => report.plans_packed = packed.packed,
                Err(_) => report.pack_failed = true,
            }
        }

        // The usage counters are checked against the tables a few
        // bounded chunks at a time. An extra, like the checks above.
        if self.recount_check(now, &mut report).await.is_err() {
            report.recount_failed = true;
        }

        // A scrub run, when none holds the lease. An extra, like the
        // checks above.
        if self.cfg.scrub.on {
            match self.scrub_check(now).await {
                Ok(sent) => report.scrub_enqueued = sent,
                Err(_) => report.scrub_failed = true,
            }
        }

        if let Some(e) = send_failed {
            return Err(e);
        }

        self.catalog.record_dispatch(now).await?;
        Ok(report)
    }

    /// Sends a scrub run ([`crate::scrub`]) if no run holds the lease.
    /// One a cron run at most: runs are under the cron interval
    /// (`SCRUB_RUN_SECS`), so they do not overlap.
    async fn scrub_check(&self, now: UnixMs) -> Result<bool> {
        let state = self.catalog.scrub_state().await?;
        if state.lease_until.is_some_and(|until| until >= now) {
            return Ok(false);
        }
        self.jobs.send(&Job::Scrub { v: JOB_VERSION }, 0).await?;
        Ok(true)
    }

    /// Goes on with a recount of the usage counters, or starts the
    /// weekly one. The first recount, which switches the counters on, is
    /// started by an operator (`POST /_admin/usage/recount`), never here.
    async fn recount_check(&self, now: UnixMs, report: &mut DispatchReport) -> Result<()> {
        let (state, last) = self.catalog.usage_recounts().await?;
        if !state.running {
            // Only a catalogue whose counters a recount switched on has
            // a last one: nothing is started before the operator's.
            let due = last.is_some_and(|l| now.0 - l.finished_at.0 >= RECOUNT_EVERY_MS);
            // Started only while the counters are on, which the
            // statement that starts it checks: not after an `off`.
            if !due
                || !self
                    .catalog
                    .usage_recount_start(now, false, false, true)
                    .await?
            {
                return Ok(());
            }
        }
        for _ in 0..RECOUNT_STEPS {
            let step = self
                .catalog
                .usage_recount_step(crate::sql::usage::RECOUNT_CHUNK_MAX, now)
                .await?;
            report.recount_rows += step.rows;
            if let Some(done) = step.finished {
                report.recount_drift = Some(done.drift);
            }
            if step.idle || report.recount_drift.is_some() {
                break;
            }
        }
        Ok(())
    }
}

/// At most this many kept cache fills are written to the safety store per
/// eviction step (each one a read and a write of up to one extent); the
/// next step goes on from the first one not written.
const EVICT_PROMOTE_PER_STEP: usize = 8;

/// Cache HEADs of kept fills a step has in flight at once.
const EVICT_HEADS_AT_ONCE: usize = 16;

/// The next step's delay when the jobs' memory had no room for a write.
const EVICT_PROMOTE_BUSY_SECS: u32 = 60;

/// What one promotion did (`promote_cache_fill`).
enum Promoted {
    /// The copy was written.
    Written,
    /// Nothing to write.
    Nothing,
    /// No memory to spare now: tried again in a later step.
    Busy,
}

/// What one eviction did (`evict_one`).
enum Evicted {
    /// The bytes it freed.
    Freed(u64),
    /// Kept on purpose, nothing deleted: the drain goes on past it.
    Kept,
    /// Another job or a read changed the extent: the drain stops.
    Contended,
}
