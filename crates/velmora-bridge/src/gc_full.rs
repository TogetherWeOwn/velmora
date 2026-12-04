//! Candidate planning for full R2 garbage collection. The admin report
//! and the collector both use the same read-only planner.

use serde::Serialize;

use crate::config::{Maintenance, FULL_GC_GRACE_MS};
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::recovery::{delete_blob, read_tombstone, tombstone_id, Layout};
use crate::types::{
    BridgeError, BucketId, GcAction, GcRow, GenerationId, GenerationState, Job, Result, UnixMs,
    JOB_VERSION,
};

pub(crate) const WINDOW: u32 = 16;
pub(crate) const MAX_REFERENCES: u32 = 4;
const MAX_TOMBSTONES_PER_PREFIX: u32 = 4;
const REST_MS: i64 = 24 * 60 * 60 * 1000;
const PAGE_DELAY_SECS: u32 = 15;

/// A position in the open GC queue, ordered by due time and row id.
pub type Position = (i64, i64);
pub(crate) const START: Position = (0, 0);

/// The scan moves past a page even when every row on it is held. A
/// later pass revisits holds and rows that were inserted behind it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scan {
    After(Position),
    RestUntil(i64),
}

impl Scan {
    pub(crate) fn decode(value: &str) -> Option<Self> {
        if let Some(at) = value.strip_prefix("rest:") {
            return Some(Self::RestUntil(at.parse().ok()?));
        }
        let (due, id) = value.split_once('.')?;
        let due = due.parse().ok()?;
        let id = id.parse().ok()?;
        (due >= 0 && id >= 0).then_some(Self::After((due, id)))
    }

    pub(crate) fn encode(self) -> String {
        match self {
            Self::After((due, id)) => format!("{due}.{id}"),
            Self::RestUntil(at) => format!("rest:{at}"),
        }
    }

    fn position(self, now: UnixMs) -> Option<Position> {
        match self {
            Self::After(pos) => Some(pos),
            Self::RestUntil(at) if now.0 >= at => Some(START),
            Self::RestUntil(_) => None,
        }
    }
}

/// A generation referencing the extent, including retired copy aliases.
#[derive(Debug)]
pub struct Reference {
    pub generation: GenerationId,
    pub bucket: BucketId,
    pub key: String,
    pub state: GenerationState,
    pub created_at: UnixMs,
    pub retired_at: Option<UnixMs>,
    pub deleted_by: Option<GenerationId>,
}

/// Catalogue evidence for a GC row's extent.
#[derive(Debug)]
pub struct ExtentEvidence {
    pub origin: Option<GenerationId>,
    pub open_upload: bool,
    pub references: Vec<Reference>,
}

/// A planned deletion and the catalogue references its proof covered.
pub struct Claim {
    pub row: GcRow,
    pub references: Vec<(GenerationId, UnixMs)>,
}

#[derive(Serialize)]
pub(crate) struct TombstoneProof {
    generation_id: String,
    retired_at_ms: i64,
    tombstone_id: String,
    tombstone_at_ms: i64,
}

#[derive(Serialize)]
pub(crate) struct Candidate {
    row_id: i64,
    key: String,
    queued_at_ms: i64,
    present: bool,
    tombstones: Vec<TombstoneProof>,
}

#[derive(Serialize)]
pub(crate) struct Held {
    row_id: i64,
    reason: &'static str,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Block {
    RestoreOrRollback,
    VersioningConfigured,
    UnsettledRecoveryRecords,
    InvalidQueueCandidate,
    MissingExtent,
}

#[derive(Serialize)]
pub(crate) struct Report {
    gc_mode: &'static str,
    cutoff_ms: i64,
    scanned: usize,
    next: Option<String>,
    blocked: Option<Block>,
    candidates: Vec<Candidate>,
    held: Vec<Held>,
}

impl Report {
    pub(crate) fn blocked(&self) -> bool {
        self.blocked.is_some()
    }
}

struct Plan {
    report: Report,
    claims: Vec<Claim>,
}

impl<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>
    Bridge<C, B, N, J, K, T>
{
    pub(crate) async fn gc_full_report(&self, after: Position) -> Result<Report> {
        Ok(self.gc_full_plan(after, self.clock.now()).await?.report)
    }

    pub(crate) async fn gc_full_due(&self, now: UnixMs) -> Result<bool> {
        let saved = self.catalog.gc_full_cursor().await?;
        let Some(after) = scan(&saved)?.position(now) else {
            return Ok(false);
        };
        // A full final window has a continuation even when the next
        // window is empty. Run it once to put the pass to rest.
        if after != START {
            return Ok(true);
        }
        let cutoff = now.plus_ms(-FULL_GC_GRACE_MS);
        Ok(!self
            .catalog
            .gc_full_window(after, cutoff, 1)
            .await?
            .is_empty())
    }

    pub(crate) async fn gc_full_batch(&self) -> Result<()> {
        let now = self.clock.now();
        let saved = self.catalog.gc_full_cursor().await?;
        let Some(after) = scan(&saved)?.position(now) else {
            return Ok(());
        };
        let plan = self.gc_full_plan(after, now).await?;
        match plan.report.blocked {
            // These are normal hold states. Leave the cursor in place
            // so the next dispatcher pass can try again without DLQs.
            Some(
                Block::RestoreOrRollback
                | Block::VersioningConfigured
                | Block::UnsettledRecoveryRecords,
            ) => return Ok(()),
            Some(Block::InvalidQueueCandidate | Block::MissingExtent) => {
                return Err(BridgeError::Invalid("full GC safety check failed"));
            }
            None => {}
        }
        if !plan.claims.is_empty() {
            // Validate the entire page on the write path before the
            // first DELETE. The claim never uses the legacy collector's
            // rules or performs a catalogue-only action.
            let cutoff = UnixMs(plan.report.cutoff_ms);
            let Some(stamp) = self.stamp_read_checked().await? else {
                return Err(BridgeError::GuardFailed);
            };
            self.catalog
                .gc_full_claim(&plan.claims, cutoff, stamp)
                .await?;
            for Claim { row, .. } in plan.claims {
                match row.action {
                    GcAction::DeleteSafety => {
                        delete_blob(&self.safety, &row.extent_id.safety_key()).await?
                    }
                    GcAction::DeleteCache => {
                        delete_blob(&self.cache, &row.extent_id.cache_key()).await?
                    }
                    _ => return Err(BridgeError::Invalid("full GC action")),
                }
                self.catalog.gc_done(row.id, self.clock.now()).await?;
            }
        }
        let more = plan.report.next.is_some();
        let next = match plan.report.next {
            Some(next) => next,
            None => Scan::RestUntil(now.plus_ms(REST_MS).0).encode(),
        };
        let advanced = self
            .catalog
            .gc_full_save_cursor(saved.as_deref(), &next)
            .await?;
        if more && advanced {
            self.jobs
                .send(&Job::Gc { v: JOB_VERSION }, PAGE_DELAY_SECS)
                .await?;
        }
        Ok(())
    }

    async fn gc_full_plan(&self, after: Position, now: UnixMs) -> Result<Plan> {
        let cutoff = now.plus_ms(-FULL_GC_GRACE_MS);
        let mut plan = Plan {
            report: Report {
                gc_mode: self.cfg.gc_mode.as_str(),
                cutoff_ms: cutoff.0,
                scanned: 0,
                next: None,
                blocked: None,
                candidates: Vec::new(),
                held: Vec::new(),
            },
            claims: Vec::new(),
        };
        if self.cfg.maintenance != Maintenance::Off
            || self.stamp_read_checked().await?.is_none()
            || self.catalog.gc_full_replay_blocks(cutoff).await?
        {
            plan.report.blocked = Some(Block::RestoreOrRollback);
            return Ok(plan);
        }

        let rows = self.catalog.gc_full_window(after, cutoff, WINDOW).await?;
        plan.report.scanned = rows.len();
        if let Some(last) = rows.last().filter(|_| rows.len() == WINDOW as usize) {
            plan.report.next = Some(Scan::After((last.due_at.0, last.id)).encode());
        }
        let mut recovery_checked = false;
        for row in rows {
            let store = match row.action {
                GcAction::DeleteSafety => (&self.safety, row.extent_id.safety_key()),
                GcAction::DeleteCache => (&self.cache, row.extent_id.cache_key()),
                _ => continue,
            };
            if row.due_at.0 <= 0
                || row.due_at > cutoff
                || !valid_id(row.extent_id.as_str(), "x_", 26)
            {
                plan.report.blocked = Some(Block::InvalidQueueCandidate);
                break;
            }
            let Some(evidence) = self.catalog.gc_full_references(&row.extent_id).await? else {
                plan.report.blocked = Some(Block::MissingExtent);
                break;
            };
            let tombstones = match self.gc_full_prove(&evidence, cutoff).await? {
                Ok(proofs) => proofs,
                Err(reason) => {
                    plan.report.held.push(Held {
                        row_id: row.id,
                        reason,
                    });
                    continue;
                }
            };
            if !recovery_checked {
                // Replay interprets a tombstone as a delete marker in a
                // versioned bucket. A copy record on a different bucket
                // could then retain a version despite a settled floor.
                if self.catalog.gc_full_versioning().await? {
                    plan.report.blocked = Some(Block::VersioningConfigured);
                    break;
                }
                // A failed CopyObject can leave a recovery record on
                // another key whose generation has no catalogue row.
                // Until its floor is settled we cannot rule out a replay
                // publishing a reference to any of these extents.
                if self.catalog.gc_full_unpublished().await? {
                    plan.report.blocked = Some(Block::UnsettledRecoveryRecords);
                    break;
                }
                recovery_checked = true;
            }
            let (store, key) = store;
            let present = store.head(&key).await?.is_some();
            let references = tombstones
                .iter()
                .map(|proof| {
                    (
                        GenerationId::new(proof.generation_id.clone()),
                        UnixMs(proof.retired_at_ms),
                    )
                })
                .collect();
            plan.report.candidates.push(Candidate {
                row_id: row.id,
                key,
                queued_at_ms: row.due_at.0,
                present,
                tombstones,
            });
            plan.claims.push(Claim { row, references });
        }
        if plan.report.blocked() {
            plan.report.candidates.clear();
            plan.report.next = None;
            plan.claims.clear();
        }
        Ok(plan)
    }

    async fn gc_full_prove(
        &self,
        evidence: &ExtentEvidence,
        cutoff: UnixMs,
    ) -> Result<std::result::Result<Vec<TombstoneProof>, &'static str>> {
        let Some(origin) = evidence.origin.as_ref() else {
            return Ok(Err("no_published_generation"));
        };
        if evidence.open_upload {
            return Ok(Err("open_upload"));
        }
        if evidence.references.len() > MAX_REFERENCES as usize {
            return Ok(Err("reference_limit"));
        }
        if !evidence.references.iter().any(|r| r.generation == *origin) {
            return Ok(Err("missing_origin_reference"));
        }
        let mut proofs = Vec::with_capacity(evidence.references.len());
        for reference in &evidence.references {
            let Some(retired_at) = reference.retired_at.filter(|at| {
                reference.state == GenerationState::Deleted
                    && at.0 > 0
                    && *at >= reference.created_at
                    && *at <= cutoff
            }) else {
                return Ok(Err("generation_not_deleted_past_grace"));
            };
            let Some(proof) = self
                .gc_full_tombstone(reference, retired_at, cutoff)
                .await?
            else {
                return Ok(Err("owner_tombstone_unproven"));
            };
            proofs.push(proof);
        }
        Ok(Ok(proofs))
    }

    /// The retirement time stored by a client delete is also the time
    /// inside its tombstone. Look at that mint-time prefix (advanced
    /// past the generation clock if needed), in both deployed layouts.
    /// A legacy/replayed retirement for which this bounded lookup cannot
    /// prove an exact tombstone stays held.
    async fn gc_full_tombstone(
        &self,
        reference: &Reference,
        retired_at: UnixMs,
        cutoff: UnixMs,
    ) -> Result<Option<TombstoneProof>> {
        if !valid_id(reference.generation.as_str(), "g_", 29) {
            return Ok(None);
        }
        if let Some(id) = &reference.deleted_by {
            if !valid_id(id.as_str(), "g_", 29) {
                return Ok(None);
            }
            for layout in Layout::all() {
                let name = layout.tombstone_key(id);
                if let Some(proof) = self
                    .gc_full_open_proof(&name, reference, retired_at, cutoff)
                    .await?
                {
                    return Ok(Some(proof));
                }
            }
            return Ok(None);
        }
        let first = tombstone_id(retired_at, &reference.generation, [0; 8]);
        for layout in Layout::all() {
            let prefix = format!("{}{}", layout.tombstone_prefix(), &first.as_str()[2..15]);
            let names = self
                .safety
                .list(&prefix, &prefix, MAX_TOMBSTONES_PER_PREFIX + 1)
                .await?;
            if names.len() > MAX_TOMBSTONES_PER_PREFIX as usize {
                continue;
            }
            for name in names {
                if let Some(proof) = self
                    .gc_full_open_proof(&name, reference, retired_at, cutoff)
                    .await?
                {
                    return Ok(Some(proof));
                }
            }
        }
        Ok(None)
    }

    async fn gc_full_open_proof(
        &self,
        name: &str,
        reference: &Reference,
        retired_at: UnixMs,
        cutoff: UnixMs,
    ) -> Result<Option<TombstoneProof>> {
        let t = match read_tombstone(&self.safety, &self.kek, name).await {
            Ok(Some(t)) => t,
            Err(error @ BridgeError::Blob(_)) => return Err(error),
            Ok(None) | Err(_) => return Ok(None),
        };
        if t.bucket_id != reference.bucket.as_str()
            || t.key != reference.key
            || t.id.as_str() <= reference.generation.as_str()
            || t.deleted_at != retired_at.0
            || t.deleted_at > cutoff.0
        {
            return Ok(None);
        }
        Ok(Some(TombstoneProof {
            generation_id: reference.generation.as_str().to_owned(),
            retired_at_ms: retired_at.0,
            tombstone_id: t.id,
            tombstone_at_ms: t.deleted_at,
        }))
    }
}

fn scan(saved: &Option<String>) -> Result<Scan> {
    match saved {
        None => Ok(Scan::After(START)),
        Some(value) => Scan::decode(value).ok_or(BridgeError::Invalid("full GC scan cursor")),
    }
}

fn valid_id(id: &str, prefix: &str, hex_len: usize) -> bool {
    id.strip_prefix(prefix).is_some_and(|hex| {
        hex.len() == hex_len
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
