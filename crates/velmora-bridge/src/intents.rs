use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::recovery::{delete_blob, generation_recorded};
use crate::types::{
    BridgeError, DispatchReport, IntentFence, Job, JobOutcome, Result, UnixMs, WriteId, JOB_VERSION,
};

/// How long the `open` rows of a write wait before the sweep takes them.
/// A request lives minutes; the distance to [`WRITER_MAX_AGE_MS`] is the
/// time a writer that passed its age check may still take to publish.
pub const SWEEP_GRACE_MS: i64 = 24 * 60 * 60 * 1000;

/// A sliced write older than this does not write a recovery record any
/// more: it gives up and leaves its rows to the sweep.
pub const WRITER_MAX_AGE_MS: i64 = 12 * 60 * 60 * 1000;

pub const SWEEP_BATCH: u32 = 20;

pub(crate) fn job_failed(e: &BridgeError) {
    let class = match e {
        BridgeError::Sql(_) | BridgeError::GuardFailed => "catalog",
        BridgeError::Blob(_) => "blob",
        BridgeError::Crypto(_) => "crypto",
        _ => "internal",
    };
    crate::trace::alert(|| format!("intent sweep: a job failed and is tried again: class={class}"));
}

pub fn open_before(now: UnixMs) -> UnixMs {
    UnixMs(now.0.saturating_sub(SWEEP_GRACE_MS))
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
    async fn sweep_allowed(&self) -> std::result::Result<Option<u64>, JobOutcome> {
        match self.stamp_checked().await {
            Ok(Some(counter)) => Ok(counter),
            Ok(None) => Err(JobOutcome::Ack),
            // The check could not be made: the same as a rollback for
            // this run.
            Err(e) => {
                job_failed(&e);
                Err(crate::jobs::RETRY)
            }
        }
    }

    pub(crate) async fn sweep_write(&self, write: &WriteId) -> JobOutcome {
        if !self.cfg.intent_sweep {
            return JobOutcome::Ack;
        }
        match self.sweep(write).await {
            Ok(outcome) => outcome,
            Err(e) => {
                job_failed(&e);
                crate::jobs::RETRY
            }
        }
    }

    async fn sweep(&self, write: &WriteId) -> Result<JobOutcome> {
        let stamp = match self.sweep_allowed().await {
            Ok(stamp) => stamp,
            Err(outcome) => return Ok(outcome),
        };
        let fence = self
            .catalog
            .fence_intents(write, open_before(self.clock.now()), stamp)
            .await?;
        let IntentFence::Fenced {
            generation,
            extents,
        } = fence
        else {
            return Ok(JobOutcome::Ack);
        };
        if let Some(generation) = &generation {
            if generation_recorded(&self.safety, generation).await? {
                self.catalog.keep_intents(write).await?;
                return Ok(JobOutcome::Ack);
            }
        }
        // The checks once more, as late as possible: a restore of the
        // catalogue or a replay may have started since the fence.
        let stamp = match self.sweep_allowed().await {
            Ok(stamp) => stamp,
            Err(outcome) => return Ok(outcome),
        };
        if !self
            .catalog
            .hold_intent_fence(write, extents.len(), stamp)
            .await?
        {
            return Ok(JobOutcome::Ack);
        }
        for extent in &extents {
            delete_blob(&self.safety, &extent.safety_key()).await?;
        }
        self.catalog.drop_intents(write).await?;
        Ok(JobOutcome::Ack)
    }

    pub(crate) async fn sweep_check(&self, now: UnixMs, report: &mut DispatchReport) {
        if !self.cfg.intent_sweep {
            return;
        }
        let sent = async {
            let due = self
                .catalog
                .due_intents(open_before(now), SWEEP_BATCH)
                .await?;
            let jobs: Vec<Job> = due
                .into_iter()
                .map(|write| Job::Sweep {
                    v: JOB_VERSION,
                    write,
                })
                .collect();
            if !jobs.is_empty() {
                self.jobs.send_many(&jobs).await?;
            }
            Ok::<_, crate::types::BridgeError>(u32::try_from(jobs.len()).unwrap_or(u32::MAX))
        };
        match sent.await {
            Ok(n) => report.sweeps_enqueued = n,
            Err(_) => report.sweep_failed = true,
        }
    }
}
