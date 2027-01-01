//! Catalogue restore: replays the recovery records in `SAFETY` into the
//! catalogue (DESIGN §A.8). It runs only while `MAINTENANCE=restore`,
//! when no request and no job changes the catalogue.
//!
//! With the tenancy catalogue a replay begins with the tenant state:
//! every token disable (`m/td/`), then every tenant (`m/tc/`), a page of
//! names per call, inserting what the catalogue lacks
//! ([`crate::tenancy`]). Then the objects:
//!
//! The catalogue after a replay is the fold of the records in id order:
//! the live generation of a key is its newest manifest, unless a newer
//! tombstone exists. Manifests go first, oldest first, then tombstones.
//! The records of both layouts ([`Layout`]) are read, as one list in id
//! order: where a record is stored says nothing about its place in it.
//! Every step is idempotent, so a replay can be repeated, resumed from
//! its cursor, or run over a catalogue that already holds some or all of
//! the records.
//!
//! One call does a bounded amount of work and returns a cursor, because a
//! Worker invocation has a subrequest limit. A generation with many
//! extents spans several calls; it is published by the call that
//! finishes its last extent.
//!
//! The time of a replay is the time of its reads of the store, so a
//! call asks the store ahead of its step and for several things at
//! once: the records it listed and what the store has of their
//! extents. Only the reads are moved. The step itself is unchanged: it
//! takes one record after the other in id order, writes the catalogue
//! in that order, and decides on an answer the store gave in the same
//! call. A read that failed ahead is made again by the step.
//!
//! A segmented record ([`GenerationHead`]) is replayed the same way,
//! with its extents read from its segments: a call reads the head and
//! the segment its cursor is in. Before the first extent of such a
//! record is restored, and again in the call that publishes it, every
//! segment is read, one at a time, and held to the head. A record with
//! a segment that is missing, does not open or is not the one its head
//! names is unreadable as a whole: its names are reported, and nothing
//! of it is published.
//!
//! What a replay cannot bring back: access keys and grants (re-issue them
//! through the admin API), uploads that were in progress, and an extent
//! with neither a pinned copy nor an article plan record. A generation
//! with such an extent is published all the same, so that a read of it
//! fails loudly instead of answering "no such key"; the last call of a
//! replay reports the live ones as `damaged`. The one exception: such a
//! generation is not published on a key that has an older generation,
//! live or deleted. It is the record of a write that was never
//! acknowledged far more often than the loss of an acknowledged one, so
//! the key stays as the older records leave it and the record is
//! reported as `damaged_unpublished`. Those entries carry the name of
//! the bucket and the object key beside the id; no other list does.

use std::collections::{HashMap, HashSet};
use std::pin::pin;
use std::sync::Mutex;

use futures_util::future::{self, Either, FutureExt};
use futures_util::stream::{self, StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};

use crate::ports::{
    BlobEntry, BlobMeta, BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector,
    ReadAheadBlob,
};
use crate::recovery::{
    decide_tombstone, read_article_plan, read_segment, read_stored_generation,
    read_tombstone_record, record_name, start_after, ExtentRecord, GenerationHead, HeldTombstone,
    Layout, PlanRead, StoredGeneration, TombstoneRecord, Unpublished, GENERATION_PREFIX,
    MAX_SEGMENTS, OWNER_CHANGE_PREFIX, TOMBSTONE_PREFIX,
};
use crate::types::{
    ArticleRow, ArticleState, BridgeError, BucketId, ByteSpan, ExtentId, ExtentPlacement,
    ExtentRow, GenerationDelete, GenerationId, Result, UnixMs,
};

/// How much one call does. A record costs two blob reads (the record,
/// and, with read-ahead on, whether it is still there when the step
/// comes to it) and up to seven catalogue calls, an extent two blob reads (three when its
/// plan is looked for in a second layout) and a share of a catalogue
/// batch. With the default that is about 3,500 blob reads and 2,000
/// catalogue calls, a little over half of a Worker invocation's
/// subrequest limit (10,000). The most a call can come to is higher:
/// the extents asked ahead are no more than `extents`, but those of a
/// record the step then leaves out (it belongs to a bucket made again
/// under the same name) were asked for nothing, and the step asks for
/// as many again: up to 3,000 blob reads more with the default, which
/// is still below the limit.
#[derive(Clone, Copy, Debug)]
pub struct ReplayLimits {
    pub records: u32,
    pub extents: usize,
}

/// Extents a call asks the blob store about ahead at the same time.
/// An extent is two reads at once (its pinned copy and its article
/// plan), so that is twelve reads, beside the ones of the step itself.
/// A Worker invocation holds six connections open at most and queues
/// the rest, so more than that is not faster there.
pub const STORE_READS: usize = 6;

/// Where the pinned copies are stored: [`ExtentId::safety_key`].
const PINNED_PREFIX: &str = "x/";
const HELD_PAGE: u32 = 1000;
const HELD_PAGES: u32 = 4;

const DAMAGED_LISTED: u32 = 100;
const OTHER_BUCKET_LISTED: usize = 100;
const HELD_MISSING_LISTED: usize = 100;

impl Default for ReplayLimits {
    fn default() -> Self {
        ReplayLimits {
            records: 50,
            extents: 100,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayProbe {
    Absent,
    /// The generation row exists: it was published in full.
    Present,
    Superseded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayPublish {
    Published,
    /// Already present, a newer generation of the key is live, or the
    /// extents do not tile it. Nothing was written.
    Refused,
    Damaged,
}

#[derive(Clone, Debug)]
pub struct ReplayExtent {
    pub row: ExtentRow,
    pub plan: Option<Vec<ArticleRow>>,
    /// `plan` in its packed form ([`crate::plan`]), when the catalogue
    /// is to hold it that way: it is then stored on the extent's row,
    /// and no article row is written.
    pub packed: Option<Vec<u8>>,
    pub parity: Option<Vec<u8>>,
    pub safety_present: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldExtent {
    pub id: ExtentId,
    pub live: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplayPhase {
    Disables,
    Tenants,
    Manifests,
    Tombstones,
    Held,
}

/// Whether any recovery record opened across all calls so far. The last
/// phase checks pinned copies and opens no records of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayRecords {
    Empty,
    // Older cursors carry no evidence that the key worked.
    #[default]
    AllUnreadable,
    Opened,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayCursor {
    pub since_ms: i64,
    pub phase: ReplayPhase,
    pub after: String,
    pub extent: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// The replay this cursor belongs to, as the restore route recorded
    /// it when the replay started. Only that replay is ended by it.
    #[serde(default)]
    pub run_ms: i64,
    #[serde(default)]
    pub records: ReplayRecords,
    /// Live held extents whose pinned copy was missing on earlier pages.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub held_unchecked: u64,
}

/// A place in a replay, in the order the replay goes through the
/// records: the phase, then the blob key, then the extent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReplayMark {
    /// -2 = disables, -1 = tenants, 0 = manifests, 1 = tombstones,
    /// 2 = held extents. The phases of tenant state came after the
    /// others and run before them, so they take the numbers below 0: a
    /// mark of every earlier build keeps its place.
    pub phase: i16,
    pub after: String,
    pub extent: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreProgress {
    pub since: UnixMs,
    pub reached: Option<ReplayMark>,
    /// The replay has ended: the catalogue no longer refuses writes or
    /// orphan claims for it.
    pub ended: bool,
    /// Started by a Worker that may not write ([`crate::read_only`]). It
    /// steps over held records, so no other replay goes on from it.
    pub read_only: bool,
}

impl ReplayCursor {
    pub fn mark(&self) -> ReplayMark {
        ReplayMark {
            phase: match self.phase {
                ReplayPhase::Disables => -2,
                ReplayPhase::Tenants => -1,
                ReplayPhase::Manifests => 0,
                ReplayPhase::Tombstones => 1,
                ReplayPhase::Held => 2,
            },
            after: self.after.clone(),
            extent: self.extent,
        }
    }

    fn run(&self) -> UnixMs {
        UnixMs(self.run_ms)
    }

    pub fn follows(&self, progress: &RestoreProgress) -> bool {
        let reached = match &progress.reached {
            Some(mark) => mark.clone(),
            None => ReplayCursor::start(progress.since).mark(),
        };
        self.since_ms == progress.since.0 && self.mark() <= reached
    }

    /// A replay of every record minted at or after `since`. With the
    /// tenancy catalogue it begins with the tenant state: every disable
    /// and every tenant record, whatever its age.
    pub fn start(since: UnixMs) -> Self {
        #[cfg(feature = "tenancy-catalogue")]
        {
            ReplayCursor {
                phase: ReplayPhase::Disables,
                after: crate::recovery::TOKEN_DISABLED_PREFIX.to_owned(),
                ..Self::objects(since)
            }
        }
        #[cfg(not(feature = "tenancy-catalogue"))]
        {
            Self::objects(since)
        }
    }

    fn objects(since: UnixMs) -> Self {
        ReplayCursor {
            since_ms: since.0,
            phase: ReplayPhase::Manifests,
            after: start_after(GENERATION_PREFIX, since),
            extent: 0,
            name: String::new(),
            run_ms: 0,
            records: ReplayRecords::Empty,
            held_unchecked: 0,
        }
    }
}

pub const ERR_NO_TENANT_STATE: BridgeError =
    BridgeError::Invalid("this build does not replay tenant state");

fn tenant_phase_supported(phase: ReplayPhase, tenancy: bool) -> Result<()> {
    if !tenancy && matches!(phase, ReplayPhase::Disables | ReplayPhase::Tenants) {
        Err(ERR_NO_TENANT_STATE)
    } else {
        Ok(())
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RecordRef {
    pub id: String,
    pub bucket: String,
    pub key: String,
}

/// What one call did. Lists hold generation ids or blob keys, never
/// object keys; `damaged_unpublished` is the exception.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReplayReport {
    pub manifests: u32,
    pub published: u32,
    pub present: u32,
    pub superseded: u32,
    pub extents: u32,
    pub article_plans: u32,
    pub safety_missing: u32,
    pub tombstones: u32,
    pub deleted: u32,
    /// Held records that a replay which may not write left as they are. Each
    /// is a delete that is not decided, so the catalogue stays closed.
    #[serde(skip_serializing_if = "is_zero")]
    pub undecided_deletes: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub owner_changes: u32,
    /// Refused, and nothing is missing: a newer live generation of the
    /// key holds the same extents in the same order. A Complete that
    /// was sent again after an unanswered one leaves two records of one
    /// object. Replayed together they are published one over the other,
    /// and the object stands under the id of the later one.
    pub duplicate: u32,
    pub unpublishable: Vec<String>,
    pub damaged_unpublished: Vec<RecordRef>,
    pub other_bucket_total: u32,
    pub other_bucket: Vec<String>,
    pub held_checked: u32,
    /// Of those, the ones whose pinned copy is gone: the catalogue is
    /// older than their release, and this replay did not reach their
    /// records. A replay from 0 repairs them. `held_missing` holds the
    /// first extent ids of each call. The last call adds what no replay
    /// repairs: the lost parts of open uploads ([`Catalog::lost_parts`]).
    pub held_missing_total: u32,
    pub held_missing: Vec<String>,
    /// Of those whose copy is gone, the parts that left their upload and
    /// that nothing can need again ([`Catalog::dropped_parts`]), most
    /// often because `GC_ORPHANS` took their copies after the restore
    /// point. However the copy went, no object, copy, open upload or
    /// unresolved write can read it. Not counted in
    /// `held_missing_total`. Left out of the report while 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub held_dropped_total: u32,
    pub damaged_total: u64,
    pub damaged: Vec<String>,
    /// Extents of the versions in service with no pinned copy, whenever
    /// their records were replayed. A plan record is written before the
    /// first POST, so it does not show that their articles exist. Only
    /// the last call counts them; no other may read as 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unchecked_total: Option<u64>,
    pub twins: Vec<String>,
    pub unreadable: Vec<String>,
    /// An authenticated record counts even if it changes no catalogue row.
    #[serde(skip)]
    pub opened_record: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub disables: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub tenants: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tenant_conflicts: Vec<String>,
    pub next: Option<ReplayCursor>,
}

// Damage is reported per record. A failed store read or a missing key
// version must stop this call before it advances the replay.
fn record_error(error: BridgeError) -> Result<()> {
    match error {
        BridgeError::Blob(_) | BridgeError::Crypto(crate::crypto::KEK_VERSION_UNAVAILABLE) => {
            Err(error)
        }
        _ => Ok(()),
    }
}

impl<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>
    Bridge<C, B, N, J, K, T>
{
    /// One bounded step of a replay. A blob store or catalogue failure
    /// is an error and changes nothing that the same cursor would not
    /// redo.
    pub async fn replay_step(&self, cursor: ReplayCursor) -> Result<ReplayReport> {
        let limits = if self.cfg.replay_read_ahead {
            ReplayLimits {
                records: 250,
                extents: 1_000,
            }
        } else {
            ReplayLimits::default()
        };
        self.replay_step_within(cursor, limits).await
    }

    pub async fn replay_step_within(
        &self,
        cursor: ReplayCursor,
        limits: ReplayLimits,
    ) -> Result<ReplayReport> {
        let limits = ReplayLimits {
            records: limits.records.max(1),
            extents: limits.extents.max(1),
        };
        let mut report = ReplayReport::default();
        let cursor = match self
            .replay_tenant_state(cursor, limits, &mut report)
            .await?
        {
            Ok(objects) => objects,
            Err(next) => {
                report.next = Some(next);
                return Ok(report);
            }
        };
        let next = match cursor.phase {
            ReplayPhase::Disables | ReplayPhase::Tenants => {
                unreachable!("tenant state is replayed above")
            }
            ReplayPhase::Manifests => self.replay_manifests(cursor, limits, &mut report).await?,
            ReplayPhase::Tombstones => self.replay_tombstones(cursor, limits, &mut report).await?,
            ReplayPhase::Held => self.replay_held(cursor, limits, &mut report).await?,
        };
        report.next = next;
        Ok(report)
    }

    async fn replay_tenant_state(
        &self,
        cursor: ReplayCursor,
        limits: ReplayLimits,
        report: &mut ReplayReport,
    ) -> Result<std::result::Result<ReplayCursor, ReplayCursor>> {
        tenant_phase_supported(cursor.phase, cfg!(feature = "tenancy-catalogue"))?;
        #[cfg(not(feature = "tenancy-catalogue"))]
        {
            let _ = (limits, report);
            Ok(Ok(cursor))
        }
        #[cfg(feature = "tenancy-catalogue")]
        {
            use crate::recovery::TENANT_CREATED_PREFIX;
            use crate::tenancy::{replay_disables_page, replay_tenants_page};
            let objects = |c: &ReplayCursor| ReplayCursor {
                run_ms: c.run_ms,
                records: c.records,
                ..ReplayCursor::objects(UnixMs(c.since_ms))
            };
            let mut cursor = cursor;
            let mut left = limits.records;
            if cursor.phase == ReplayPhase::Disables {
                let page = replay_disables_page(
                    &self.catalog,
                    &self.safety,
                    &self.kek,
                    &cursor.after,
                    left,
                )
                .await?;
                report.disables += page.inserted;
                report.opened_record |= page.opened;
                left = left.saturating_sub(page.listed);
                cursor = match page.next {
                    Some(after) => return Ok(Err(ReplayCursor { after, ..cursor })),
                    None => ReplayCursor {
                        phase: ReplayPhase::Tenants,
                        after: TENANT_CREATED_PREFIX.to_owned(),
                        ..cursor
                    },
                };
                if left == 0 {
                    return Ok(Err(cursor));
                }
            }
            if cursor.phase == ReplayPhase::Tenants {
                let page = replay_tenants_page(
                    &self.catalog,
                    &self.safety,
                    &self.kek,
                    &cursor.after,
                    left,
                )
                .await?;
                report.tenants += page.inserted;
                report.opened_record |= page.opened;
                if !page.conflicts.is_empty() {
                    report.tenant_conflicts = page.conflicts;
                    return Ok(Err(cursor));
                }
                left = left.saturating_sub(page.listed);
                cursor = match page.next {
                    Some(after) => return Ok(Err(ReplayCursor { after, ..cursor })),
                    None => objects(&cursor),
                };
                if left < limits.records {
                    return Ok(Err(cursor));
                }
            }
            Ok(Ok(cursor))
        }
    }

    async fn replay_manifests(
        &self,
        mut cursor: ReplayCursor,
        limits: ReplayLimits,
        report: &mut ReplayReport,
    ) -> Result<Option<ReplayCursor>> {
        let names = self
            .listed(GENERATION_PREFIX, &cursor.after, limits.records, report)
            .await?;
        let store = &Ahead::new(&self.safety);
        let mut call = Call {
            budget: limits.extents,
            reads: 0,
            buckets: HashMap::new(),
        };
        let more = if self.cfg.replay_read_ahead {
            self.replay_runs_ahead(store, &names, &mut cursor, &mut call, report)
                .await?
        } else {
            self.replay_run(store, &names, &mut cursor, &mut call, report)
                .await?
        };
        if more || names.len() as u64 == u64::from(limits.records) {
            return Ok(Some(cursor));
        }
        Ok(Some(ReplayCursor {
            phase: ReplayPhase::Tombstones,
            after: start_after(TOMBSTONE_PREFIX, UnixMs(cursor.since_ms)),
            extent: 0,
            name: String::new(),
            ..cursor
        }))
    }

    async fn replay_runs_ahead(
        &self,
        store: &Ahead<'_, B>,
        names: &[Listed],
        cursor: &mut ReplayCursor,
        call: &mut Call,
        report: &mut ReplayReport,
    ) -> Result<bool> {
        let extents = call.budget;
        let mut asked = self
            .ahead_manifests(
                store,
                names.get(..AHEAD_RECORDS.min(names.len())).unwrap_or(&[]),
                Some(cursor),
                extents,
            )
            .await;
        for (run, next) in names
            .chunks(AHEAD_RECORDS)
            .zip(names.chunks(AHEAD_RECORDS).skip(1).map(Some).chain([None]))
        {
            let left = extents.saturating_sub(asked);
            let (more, ahead) = {
                let step = pin!(self.replay_run(store, run, cursor, call, report));
                let ahead = pin!(async move {
                    match next {
                        Some(next) if left > 0 => {
                            self.ahead_manifests(store, next, None, left).await
                        }
                        _ => 0,
                    }
                });
                match future::select(step, ahead).await {
                    Either::Left((more, ahead)) => {
                        let more = more?;
                        (more, if more { 0 } else { ahead.await })
                    }
                    Either::Right((ahead, step)) => (step.await?, ahead),
                }
            };
            asked += ahead;
            if more {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn replay_run(
        &self,
        store: &Ahead<'_, B>,
        run: &[Listed],
        cursor: &mut ReplayCursor,
        call: &mut Call,
        report: &mut ReplayReport,
    ) -> Result<bool> {
        for listed in run {
            let flat = &listed.flat;
            let named = std::mem::take(&mut cursor.name);
            let mut skip = listed.names().any(|(name, _)| *name == named);
            let owner = if named.is_empty() {
                listed.name.clone()
            } else {
                named.clone()
            };
            for (name, layout) in listed.names() {
                if skip && *name != owner {
                    continue;
                }
                skip = false;
                if *name != owner {
                    cursor.extent = 0;
                }
                let record = match read_stored_generation(store, &self.kek, name).await {
                    Ok(Some(record)) => record,
                    Ok(None) => continue,
                    Err(error) => {
                        record_error(error)?;
                        report.unreadable.push(name.clone());
                        continue;
                    }
                };
                report.opened_record = true;
                let segmented = matches!(record, StoredGeneration::Segmented(_));
                if segmented && named.is_empty() {
                    cursor.extent = 0;
                }
                cursor.name.clone_from(name);
                match self
                    .replay_manifest(store, &record, layout, cursor, call, report)
                    .await?
                {
                    Replayed::Done => {
                        report.manifests += 1;
                        break;
                    }
                    Replayed::More => return Ok(true),
                    Replayed::Gone => {
                        cursor.extent = 0;
                        cursor.name.clear();
                    }
                    Replayed::Unreadable(segment) => {
                        for unread in [segment, name.clone()] {
                            if !report.unreadable.contains(&unread) {
                                report.unreadable.push(unread);
                            }
                        }
                        cursor.extent = 0;
                        cursor.name.clear();
                    }
                }
            }
            *cursor = finished(cursor.clone(), flat);
        }
        Ok(false)
    }

    async fn ahead_manifests(
        &self,
        store: &Ahead<'_, B>,
        names: &[Listed],
        cursor: Option<&ReplayCursor>,
        extents: usize,
    ) -> usize {
        let keep = &store.keeping();
        let records: Vec<Vec<ExtentId>> = stream::iter(names.iter().map(|listed| async move {
            let record = read_stored_generation(keep, &self.kek, &listed.name).await;
            let Ok(Some(StoredGeneration::Single(m))) = record else {
                return Vec::new();
            };
            let superseded = match m.generation() {
                Ok(generation) => matches!(
                    self.catalog.replay_probe(&generation).await,
                    Ok(ReplayProbe::Superseded)
                ),
                Err(_) => true,
            };
            if superseded {
                return Vec::new();
            }
            m.extents
                .iter()
                .map(|e| ExtentId::new(e.id.clone()))
                .collect()
        }))
        .buffered(STORE_READS)
        .take_while(|_| std::future::ready(!store.full()))
        .collect()
        .await;
        let skip = match (cursor, names.first()) {
            (Some(cursor), Some(first)) if cursor.name.is_empty() || cursor.name == first.name => {
                cursor.extent as usize
            }
            _ => 0,
        };
        let wanted = records
            .iter()
            .enumerate()
            .flat_map(|(at, ids)| ids.iter().skip(if at == 0 { skip } else { 0 }))
            .take(extents);
        // Each answer is kept by `keep` and dropped inside its read, so
        // the ordered queue holds nothing outside the byte budget.
        stream::iter(wanted.map(|id| self.probe_replay_extent(keep, id).map(drop)))
            .buffered(STORE_READS)
            .take_while(|_| std::future::ready(!store.full()))
            .count()
            .await
    }

    async fn read_segments(
        &self,
        store: &Ahead<'_, B>,
        head: &GenerationHead,
        layout: &Layout,
        placed: bool,
    ) -> Result<std::result::Result<Vec<ExtentPlacement>, String>> {
        let mut placements = Vec::new();
        for index in 0..head.segments.len() {
            match read_segment(store, &self.kek, layout, head, index).await {
                Ok(extents) if placed => {
                    if index == 0 {
                        placements.reserve_exact(head.extent_count() as usize);
                    }
                    placements.extend(extents.iter().map(placement));
                }
                Ok(_) => {}
                Err(error) => {
                    record_error(error)?;
                    return Ok(Err(head.segment_key(layout, index)));
                }
            }
        }
        Ok(Ok(placements))
    }

    async fn probe_replay_extent<S: BlobStore>(
        &self,
        store: &S,
        extent: &ExtentId,
    ) -> Result<(bool, PlanRead)> {
        let key = extent.safety_key();
        if !self.cfg.replay_read_ahead {
            let pinned = store.head(&key).await?.is_some();
            let plan = read_article_plan(store, &self.kek, extent).await?;
            return Ok((pinned, plan));
        }
        let (pinned, plan) = future::try_join(
            store.head(&key),
            read_article_plan(store, &self.kek, extent),
        )
        .await?;
        Ok((pinned.is_some(), plan))
    }

    async fn replay_manifest(
        &self,
        store: &Ahead<'_, B>,
        record: &StoredGeneration,
        layout: &Layout,
        cursor: &mut ReplayCursor,
        call: &mut Call,
        report: &mut ReplayReport,
    ) -> Result<Replayed> {
        let Call {
            budget,
            reads,
            buckets,
        } = call;
        let (generation, bucket) = match record {
            StoredGeneration::Single(m) => (m.generation()?, m.bucket()),
            StoredGeneration::Segmented(head) => (head.generation(), head.bucket()),
        };
        let probe = if self.cfg.replay_read_ahead {
            let (probe, there) = future::join(
                self.catalog.replay_probe(&generation),
                self.safety.head(&cursor.name),
            )
            .await;
            if let Ok(None) = there {
                return Ok(Replayed::Gone);
            }
            let probe = probe?;
            match there {
                Err(_) if probe == ReplayProbe::Present => {}
                Err(e) => return Err(e),
                Ok(_) => {}
            }
            probe
        } else {
            self.catalog.replay_probe(&generation).await?
        };
        if probe == ReplayProbe::Superseded {
            report.superseded += 1;
            return Ok(Replayed::Done);
        }
        let named = match buckets.get(&bucket.name) {
            Some(id) => Some(id.clone()),
            None => {
                let named = self.catalog.bucket_by_name(&bucket.name).await?;
                let id = named.map(|b| b.id);
                if self.cfg.replay_read_ahead {
                    if let Some(id) = &id {
                        buckets.insert(bucket.name.clone(), id.clone());
                    }
                }
                id
            }
        };
        if let Some(named) = named {
            if named != bucket.id {
                report.other_bucket_total += 1;
                if report.other_bucket.len() < OTHER_BUCKET_LISTED {
                    report.other_bucket.push(generation.id.as_str().to_owned());
                }
                return Ok(Replayed::Done);
            }
        }
        // The presence answer above does not fence the removal of a
        // refused record after it; main has the same window after its
        // record GET.
        let now = self.clock.now();
        let total = generation.extent_count as usize;
        let mut at = cursor.extent as usize;
        if let StoredGeneration::Segmented(head) = record {
            // Before the first row of the record is written: a record
            // that cannot be read when the replay comes to it leaves
            // nothing behind. (One that loses a segment after that
            // leaves extent rows of no generation. Nothing reads them
            // and no sweep removes them; a replay of the record, once
            // it reads again, writes the same rows.)
            if at == 0 {
                if *budget == 0 || !fits(reads, head.segments.len()) {
                    return Ok(Replayed::More);
                }
                if let Err(segment) = self.read_segments(store, head, layout, false).await? {
                    return Ok(Replayed::Unreadable(segment));
                }
            }
        }
        let mut held: Option<(usize, Vec<ExtentRecord>)> = None;
        while at < total {
            if *budget == 0 {
                return Ok(Replayed::More);
            }
            let (first, run): (usize, &[ExtentRecord]) = match record {
                StoredGeneration::Single(m) => (0, &m.extents),
                StoredGeneration::Segmented(head) => {
                    let seq = u32::try_from(at).unwrap_or(u32::MAX);
                    let Some(index) = head.segment_of(seq) else {
                        return Err(BridgeError::Invalid("recovery record is malformed"));
                    };
                    if held.as_ref().is_none_or(|(i, _)| *i != index) {
                        drop(held.take());
                        if !fits(reads, 1) {
                            return Ok(Replayed::More);
                        }
                        match read_segment(store, &self.kek, layout, head, index).await {
                            Ok(extents) => held = Some((index, extents)),
                            Err(error) => {
                                record_error(error)?;
                                return Ok(Replayed::Unreadable(head.segment_key(layout, index)));
                            }
                        }
                    }
                    let extents = held.as_ref().map_or(&[][..], |(_, e)| e);
                    (head.segments[index].seq as usize, extents)
                }
            };
            let end = total.min(at + *budget).min(first + run.len());
            // Take results in record order and stage the chunk only
            // after every answer. With read-ahead off, validate and
            // read each extent before starting the next one.
            let reads_at_once = if self.cfg.replay_read_ahead {
                STORE_READS
            } else {
                1
            };
            let mut probes = pin!(stream::iter((at..end).map(|index| async move {
                let row = match record {
                    StoredGeneration::Single(m) => m.extent(index),
                    StoredGeneration::Segmented(head) => head.extent(&run[index - first]),
                }?;
                let found = self.probe_replay_extent(store, &row.id).await?;
                Ok::<_, BridgeError>((row, found))
            }))
            .buffered(reads_at_once));
            let mut chunk = Vec::with_capacity(end - at);
            while let Some((mut row, (safety_present, read))) = probes.try_next().await? {
                // A plan in an existing catalogue row is kept; this one
                // fills the gap when the row or its plan is missing.
                let state = if safety_present {
                    ArticleState::Planned
                } else {
                    ArticleState::Posted
                };
                // A plan record that does not open must not stop the
                // replay: it is reported and the extent is restored
                // without a plan. A store that cannot be reached still
                // fails the call, so that the caller retries.
                // The plan may be in the other layout than the record:
                // an extent is posted after its object is published,
                // and a copy names the extents of an older object.
                if read.missing_kek_version {
                    return Err(BridgeError::Crypto(crate::crypto::KEK_VERSION_UNAVAILABLE));
                }
                let mut unopened = read.unreadable;
                let record = read.record;
                let mut packed = None;
                let mut parity = None;
                let plan = match record {
                    Some(record) => match record.rows(state) {
                        Ok(rows) => {
                            row.plan_rev = record.plan_rev;
                            if self.cfg.packed_plans {
                                packed = crate::plan::repack(
                                    &row.id,
                                    row.cipher_size,
                                    &rows,
                                    record.packed.as_deref(),
                                );
                                parity = record.parity.filter(|_| packed.is_some());
                            }
                            Some(rows)
                        }
                        Err(_) => {
                            unopened.extend(read.name);
                            None
                        }
                    },
                    None => None,
                };
                for name in unopened {
                    if !report.unreadable.contains(&name) {
                        report.unreadable.push(name);
                    }
                }
                report.extents += 1;
                report.article_plans += u32::from(plan.is_some());
                report.safety_missing += u32::from(!safety_present);
                chunk.push(crate::replay::ReplayExtent {
                    row,
                    plan,
                    packed,
                    parity,
                    safety_present,
                });
            }
            let run = cursor.run();
            for extent in self
                .catalog
                .replay_extents(run, &bucket, &chunk, now)
                .await?
            {
                let named = Layout::all().iter().any(|l| {
                    let name = l.article_key(&extent);
                    report.unreadable.contains(&name)
                });
                if !named {
                    report.unreadable.push(layout.article_key(&extent));
                }
            }
            *budget -= end - at;
            at = end;
            cursor.extent = u32::try_from(at).unwrap_or(u32::MAX);
        }
        let id = generation.id.as_str().to_owned();
        match probe {
            ReplayProbe::Present => report.present += 1,
            _ => {
                drop(held);
                let placements: Vec<ExtentPlacement> = match record {
                    StoredGeneration::Single(m) => m.extents.iter().map(placement).collect(),
                    StoredGeneration::Segmented(head) => {
                        if !fits(reads, head.segments.len()) {
                            return Ok(Replayed::More);
                        }
                        match self.read_segments(store, head, layout, true).await? {
                            Ok(placements) => placements,
                            Err(segment) => return Ok(Replayed::Unreadable(segment)),
                        }
                    }
                };
                match self
                    .catalog
                    .replay_publish(cursor.run(), &generation, &placements, now)
                    .await?
                {
                    ReplayPublish::Published => report.published += 1,
                    ReplayPublish::Damaged => {
                        // Its id stays the floor of the key, as after a
                        // write that failed: whatever is acknowledged
                        // on the key from now on sorts after the record,
                        // also if its data is found again.
                        self.catalog
                            .replay_floor(
                                cursor.run(),
                                &generation.bucket_id,
                                &generation.key,
                                &generation.id,
                            )
                            .await?;
                        report.damaged_unpublished.push(RecordRef {
                            id,
                            bucket: bucket.name.clone(),
                            key: generation.key.clone(),
                        });
                    }
                    // The extents of an object can be shared, so a second
                    // record of one object is published like any other
                    // manifest, over the first. What is refused and has a
                    // live twin was published before: by an earlier run,
                    // or because a newer record of the object is live.
                    ReplayPublish::Refused => {
                        match self.catalog.replay_twin(&generation, &placements).await? {
                            Some(_) => report.duplicate += 1,
                            None => report.unpublishable.push(id),
                        }
                    }
                }
            }
        }
        Ok(Replayed::Done)
    }

    async fn replay_tombstones(
        &self,
        mut cursor: ReplayCursor,
        limits: ReplayLimits,
        report: &mut ReplayReport,
    ) -> Result<Option<ReplayCursor>> {
        // The owner changes follow the tombstones in the same phase:
        // their names sort after every tombstone name.
        if cursor.after.as_str() >= OWNER_CHANGE_PREFIX {
            return self
                .replay_owner_changes(cursor, limits.records, report)
                .await;
        }
        let names = self
            .listed(TOMBSTONE_PREFIX, &cursor.after, limits.records, report)
            .await?;
        let now = self.clock.now();
        let store = &Ahead::new(&self.safety);
        if self.cfg.replay_read_ahead {
            read_whole_ahead(store, names.iter().map(|listed| listed.name.as_str())).await;
        }
        for listed in &names {
            let flat = &listed.flat;
            let mut opened = None;
            for (name, _) in listed.names() {
                match read_tombstone_record(store, &self.kek, name).await {
                    Ok(Some(TombstoneRecord::Held(_))) if self.cfg.safety_read_only => {
                        // Read ahead of the step: it may have ended since.
                        opened = read_tombstone_record(&self.safety, &self.kek, name).await?;
                        break;
                    }
                    Ok(Some(t)) => {
                        opened = Some(t);
                        break;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        record_error(error)?;
                        report.unreadable.push(name.clone());
                    }
                }
            }
            report.opened_record |= opened.is_some();
            let applies = match opened {
                Some(TombstoneRecord::Applies(t)) => Some((t.bucket_id, t.key, t.id, t.deleted_at)),
                // Whose catalogue holds the delete is the one that ends it.
                Some(TombstoneRecord::Held(_)) if self.cfg.safety_read_only => {
                    report.undecided_deletes += 1;
                    None
                }
                Some(TombstoneRecord::Held(t)) => self
                    .end_held_tombstone(cursor.run(), &t)
                    .await?
                    .then_some((t.bucket_id, t.key, t.id, t.deleted_at)),
                Some(TombstoneRecord::Void) | None => None,
            };
            if let Some((bucket, key, id, deleted_at)) = applies {
                let (bucket, id) = (BucketId::new(bucket), GenerationId::new(id));
                let deleted = self
                    .catalog
                    .replay_tombstone(cursor.run(), &bucket, &key, &id, UnixMs(deleted_at), now)
                    .await?;
                report.tombstones += 1;
                report.deleted += u32::from(deleted);
            }
            cursor = finished(cursor, flat);
        }
        if names.len() as u64 == u64::from(limits.records) {
            return Ok(Some(cursor));
        }
        let cursor = ReplayCursor {
            after: OWNER_CHANGE_PREFIX.to_owned(),
            extent: 0,
            name: String::new(),
            ..cursor
        };
        let left = limits.records - names.len() as u32;
        self.replay_owner_changes(cursor, left, report).await
    }

    /// A delete whose request ended, or still runs, between its batch and
    /// its tombstone: the record applies only if the catalogue this replay
    /// fills holds it, or else the object is back and the record is void. No
    /// batch guards this write, so a replay that is over is refused first.
    async fn end_held_tombstone(&self, run: UnixMs, t: &HeldTombstone) -> Result<bool> {
        let id = GenerationId::new(t.id.clone());
        let applies = self.catalog.generation_deletes_enabled() && {
            let delete = GenerationDelete {
                bucket: BucketId::new(t.bucket_id.clone()),
                key: t.key.clone(),
                generation: GenerationId::new(t.generation.clone()),
                copy: None,
            };
            let seen = self.catalog.generation_delete_state(&delete).await?;
            seen.deleted.is_some_and(|(by, _)| by == id)
        };
        let progress = self.catalog.restore_progress(run).await?;
        if progress.is_none_or(|now| now.ended) {
            return Err(BridgeError::ReplayOver);
        }
        decide_tombstone(&self.safety, &self.kek, &id, applies).await
    }

    async fn replay_owner_changes(
        &self,
        mut cursor: ReplayCursor,
        limit: u32,
        report: &mut ReplayReport,
    ) -> Result<Option<ReplayCursor>> {
        let names = self
            .safety
            .list(OWNER_CHANGE_PREFIX, &cursor.after, limit)
            .await?;
        let held = self.catalog.owner_change_seq().await?;
        for name in &names {
            let below =
                crate::reassign::parse_record_name(name).is_some_and(|(seq, _)| seq <= held);
            if !below {
                match crate::reassign::read_owner_change(&self.safety, &self.kek, name).await {
                    Ok(Some(change)) => {
                        report.opened_record = true;
                        if self
                            .catalog
                            .replay_owner_change(cursor.run(), &change)
                            .await?
                        {
                            report.owner_changes += 1;
                        }
                    }
                    Ok(None) => {}
                    // The call ends here, with it reported: no record
                    // after it is applied in this call. A call that fails
                    // after a later record raised the sequence number
                    // would otherwise be sent again with that number
                    // above this record, which would then be skipped
                    // unread, and not reported.
                    Err(error) => {
                        record_error(error)?;
                        report.unreadable.push(name.clone());
                        return Ok(Some(finished(cursor, name)));
                    }
                }
            }
            cursor = finished(cursor, name);
        }
        if names.len() as u64 == u64::from(limit) {
            return Ok(Some(cursor));
        }
        Ok(Some(ReplayCursor {
            phase: ReplayPhase::Held,
            after: String::new(),
            extent: 0,
            held_unchecked: 0,
            ..cursor
        }))
    }

    /// The next records of one kind after `after`, at most `limit`, from
    /// every layout, in the order of their ids. `prefix` and `after` are
    /// keys of the flat layout ([`GENERATION_PREFIX`] or
    /// [`TOMBSTONE_PREFIX`], and the place of the cursor).
    ///
    /// Each layout is listed from the same place, `limit` keys at most.
    /// The first `limit` of them all together are then the next ones:
    /// none of them sorts after the last key of a listing that was cut,
    /// so no record that was not listed lies before one that is
    /// answered. Fewer than `limit` = the records have ended.
    async fn listed(
        &self,
        prefix: &str,
        after: &str,
        limit: u32,
        report: &mut ReplayReport,
    ) -> Result<Vec<Listed>> {
        let mut all: Vec<Listed> = Vec::new();
        for layout in Layout::all() {
            let names = self
                .safety
                .list(&layout.of_flat(prefix), &layout.of_flat(after), limit)
                .await?;
            for name in names {
                let flat = match record_name(&name) {
                    Some(parsed) => parsed.flat(),
                    None => format!(
                        "{}{}",
                        crate::recovery::RECORD_PREFIX,
                        &name[layout.root().len().min(name.len())..]
                    ),
                };
                all.push(Listed {
                    name,
                    flat,
                    layout: layout.clone(),
                    twin: None,
                });
            }
        }
        all.sort_by(|a, b| a.flat.cmp(&b.flat));
        let mut next: Vec<Listed> = Vec::new();
        for record in all {
            let full = next.len() as u64 == u64::from(limit);
            match next.last_mut() {
                Some(last) if last.flat == record.flat => {
                    report.twins.push(record.name.clone());
                    last.twin = Some((record.name, record.layout));
                }
                _ if full => break,
                _ => next.push(record),
            }
        }
        Ok(next)
    }

    /// A replay from a restore point does not read the records of older
    /// extents. If the catalogue is older than the release of one of
    /// them, its row still says `held` while the pinned copy is gone,
    /// and the pipeline would wait for a copy that never comes. This
    /// finds them; it changes nothing.
    async fn replay_held(
        &self,
        mut cursor: ReplayCursor,
        limits: ReplayLimits,
        report: &mut ReplayReport,
    ) -> Result<Option<ReplayCursor>> {
        let limit = u32::try_from(limits.extents).unwrap_or(u32::MAX);
        let page = self.catalog.held_extents(&cursor.after, limit).await?;
        // The pinned copies are listed over the span of the ids, in the
        // order of both: one call of the store for a thousand of them.
        // A copy the listing names is there. One it does not name is
        // asked for by its own key: only that answer says it is
        // missing, as before. So a listing that ends early, because
        // copies of extents the catalogue does not hold lie in between,
        // costs time and changes nothing.
        let mut listed: HashSet<String> = HashSet::new();
        if let Some(last) = page
            .last()
            .filter(|_| self.cfg.replay_read_ahead)
            .map(|h| h.id.safety_key())
        {
            let mut at = ExtentId::new(cursor.after.clone()).safety_key();
            for _ in 0..HELD_PAGES {
                let Ok(keys) = self.safety.list(PINNED_PREFIX, &at, HELD_PAGE).await else {
                    break;
                };
                let end = (keys.len() as u64) < u64::from(HELD_PAGE);
                if let Some(key) = keys.last() {
                    at.clone_from(key);
                }
                listed.extend(keys);
                if end || at >= last {
                    break;
                }
            }
        }
        let listed = &listed;
        let reads_at_once = if self.cfg.replay_read_ahead {
            STORE_READS
        } else {
            1
        };
        let present: Vec<bool> = stream::iter(page.iter().map(|h| async move {
            let key = h.id.safety_key();
            Ok::<_, BridgeError>(listed.contains(&key) || self.safety.head(&key).await?.is_some())
        }))
        .buffered(reads_at_once)
        .try_collect()
        .await?;
        let gone: Vec<ExtentId> = page
            .iter()
            .zip(&present)
            .filter(|(_, present)| !**present)
            .map(|(h, _)| h.id.clone())
            .collect();
        let dropped: HashSet<ExtentId> = self
            .catalog
            .dropped_parts(&gone)
            .await?
            .into_iter()
            .collect();
        for (held, present) in page.iter().zip(present) {
            report.held_checked += 1;
            if !present && dropped.contains(&held.id) {
                report.held_dropped_total += 1;
            } else if !present {
                report.held_missing_total += 1;
                if report.held_missing.len() < HELD_MISSING_LISTED {
                    report.held_missing.push(held.id.as_str().to_owned());
                }
                if held.live {
                    cursor.held_unchecked = cursor.held_unchecked.saturating_add(1);
                }
            }
            cursor.after = held.id.as_str().to_owned();
        }
        if page.len() as u64 == u64::from(limit) {
            return Ok(Some(cursor));
        }
        // A record whose generation was not published can have marked the
        // parts of an open upload `deleted`: no page above holds those.
        let (lost, parts) = self.catalog.lost_parts(HELD_MISSING_LISTED as u32).await?;
        report.held_missing_total += lost;
        let room = HELD_MISSING_LISTED - report.held_missing.len();
        let parts = parts.iter().take(room).map(|id| id.as_str().to_owned());
        report.held_missing.extend(parts);
        let (total, ids) = self.catalog.replay_damaged(DAMAGED_LISTED).await?;
        report.damaged_total = total;
        report.damaged = ids.iter().map(|id| id.as_str().to_owned()).collect();
        let deleted = self.catalog.replay_unchecked().await?;
        report.unchecked_total = Some(deleted.saturating_add(cursor.held_unchecked));
        Ok(None)
    }
}

/// The most segments one call of a replay reads: twice the most a head
/// names. Each is one read of the blob store, and a call has a bounded
/// number of those.
///
/// This bounds a call, not a restore. Over the calls of a restore a
/// segment of an unpublished record is read three times (before the
/// first row, for its extents, and to publish), and once more for each
/// call that stops inside it, which the next call reads again.
pub const SEGMENT_READS: usize = 2 * MAX_SEGMENTS;

fn fits(reads: &mut usize, all: usize) -> bool {
    if *reads > 0 && *reads + all > SEGMENT_READS {
        return false;
    }
    *reads += all;
    true
}

const AHEAD_RECORDS: usize = 16;

struct Call {
    budget: usize,
    reads: usize,
    buckets: HashMap<String, BucketId>,
}

/// Aggregate budget for retained and in-flight speculative bodies.
/// Reserve against response metadata before reading bytes. A response
/// that will not fit is left for the ordered replay step.
const AHEAD_BYTES: usize = 8 * 1024 * 1024;

/// The blob store of one replay call, with the answers the call asked
/// for ahead of their use. What is read through [`Ahead::keeping`] is
/// kept: the answer to a `get` of a whole blob or to a `head`. What
/// the step reads through the store itself is answered from what is
/// kept, once, when the answer is there, and by the store otherwise.
/// So an answer the step works with is one the store gave earlier in
/// the same call. A call that failed is not kept: the step asks again
/// and fails as it would have. A write through this one drops what is
/// kept, and what was asked before it is not kept after it. The store can
/// change behind it: a request that was under way still ends its record.
/// So a held record is asked for again, past this one, before it is ended.
struct Ahead<'a, B> {
    store: &'a B,
    kept: Mutex<Kept>,
}

struct Keeping<'s, 'a, B>(&'s Ahead<'a, B>);

#[derive(Default)]
struct Kept {
    gets: HashMap<String, Option<Vec<u8>>>,
    heads: HashMap<String, Option<u64>>,
    bytes: usize,
    reserved: usize,
    writes: u64,
}

impl Kept {
    fn drop_get(&mut self, key: &str) -> Option<Option<Vec<u8>>> {
        let answer = self.gets.remove(key)?;
        self.bytes -= answer.as_ref().map_or(0, Vec::len);
        Some(answer)
    }

    fn written(&mut self) {
        *self = Kept {
            writes: self.writes + 1,
            reserved: self.reserved,
            ..Kept::default()
        };
    }
}

/// Release a reservation on error, completion, or cancellation of the
/// speculative future. No lock is held across the adapter's await.
struct Reservation<'a> {
    kept: &'a Mutex<Kept>,
    bytes: usize,
}

impl Reservation<'_> {
    fn claim(&mut self, size: u64) -> bool {
        // Reserve the body, its cached copy, and a byte for the R2 EOF
        // check. The caller uses the returned body before yielding again.
        let Some(bytes) = usize::try_from(size)
            .ok()
            .and_then(|n| n.checked_mul(2))
            .and_then(|n| n.checked_add(1))
        else {
            return false;
        };
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        if bytes > AHEAD_BYTES - (kept.bytes + kept.reserved) {
            return false;
        }
        kept.reserved += bytes;
        self.bytes = bytes;
        true
    }

    fn release(&mut self, kept: &mut Kept) {
        kept.reserved -= std::mem::take(&mut self.bytes);
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.bytes != 0 {
            let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            self.release(&mut kept);
        }
    }
}

impl<'a, B: BlobStore> Ahead<'a, B> {
    fn new(store: &'a B) -> Self {
        Ahead {
            store,
            kept: Mutex::new(Kept::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn full(&self) -> bool {
        let kept = self.lock();
        kept.bytes + kept.reserved >= AHEAD_BYTES
    }

    fn keeping(&self) -> Keeping<'_, 'a, B> {
        Keeping(self)
    }
}

impl<B: BlobStore> BlobStore for Ahead<'_, B> {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.lock().written();
        self.store.put(key, bytes, meta).await
    }

    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        if span.is_none() {
            if let Some(answer) = self.lock().drop_get(key) {
                return Ok(answer);
            }
        }
        self.store.get(key, span).await
    }

    async fn head(&self, key: &str) -> Result<Option<u64>> {
        let kept = self.lock().heads.remove(key);
        match kept {
            Some(answer) => Ok(answer),
            None => self.store.head(key).await,
        }
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.lock().written();
        self.store.delete(key).await
    }

    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.lock().written();
        self.store.delete_record(refused).await
    }

    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.store.list(prefix, start_after, limit).await
    }

    async fn list_entries(
        &self,
        prefix: &str,
        start_after: &str,
        limit: u32,
    ) -> Result<Vec<BlobEntry>> {
        self.store.list_entries(prefix, start_after, limit).await
    }
}

impl<B: BlobStore> BlobStore for Keeping<'_, '_, B> {
    async fn put(&self, key: &str, bytes: Vec<u8>, meta: &BlobMeta<'_>) -> Result<()> {
        self.0.put(key, bytes, meta).await
    }

    async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
        if span.is_some() {
            return Ok(None);
        }
        let writes = {
            let kept = self.0.lock();
            if let Some(answer) = kept.gets.get(key) {
                let size = answer.as_ref().map_or(0, Vec::len);
                return if size <= AHEAD_BYTES - (kept.bytes + kept.reserved) {
                    Ok(answer.clone())
                } else {
                    Ok(None)
                };
            }
            kept.writes
        };
        let mut reservation = Reservation {
            kept: &self.0.kept,
            bytes: 0,
        };
        let answer = match self
            .0
            .store
            .get_for_read_ahead(key, |size| reservation.claim(size))
            .await?
        {
            ReadAheadBlob::Missing => None,
            // Only a genuine miss belongs in the cache.
            ReadAheadBlob::Skipped => return Ok(None),
            ReadAheadBlob::Body(bytes) => Some(bytes),
        };
        let mut kept = self.0.lock();
        if kept.writes == writes && !kept.gets.contains_key(key) {
            kept.bytes += answer.as_ref().map_or(0, Vec::len);
            kept.gets.insert(key.to_owned(), answer.clone());
        }
        reservation.release(&mut kept);
        Ok(answer)
    }

    async fn head(&self, key: &str) -> Result<Option<u64>> {
        let writes = {
            let kept = self.0.lock();
            if let Some(answer) = kept.heads.get(key) {
                return Ok(*answer);
            }
            kept.writes
        };
        let answer = self.0.store.head(key).await?;
        let mut kept = self.0.lock();
        if kept.writes == writes {
            kept.heads.insert(key.to_owned(), answer);
        }
        Ok(answer)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(key).await
    }

    async fn delete_record(&self, refused: &Unpublished) -> Result<()> {
        self.0.delete_record(refused).await
    }

    async fn list(&self, prefix: &str, start_after: &str, limit: u32) -> Result<Vec<String>> {
        self.0.store.list(prefix, start_after, limit).await
    }

    async fn list_entries(
        &self,
        prefix: &str,
        start_after: &str,
        limit: u32,
    ) -> Result<Vec<BlobEntry>> {
        self.0.store.list_entries(prefix, start_after, limit).await
    }
}

async fn read_whole_ahead<'k, B: BlobStore>(
    store: &Ahead<'_, B>,
    keys: impl Iterator<Item = &'k str>,
) {
    let keep = &store.keeping();
    stream::iter(keys.map(|key| async move {
        drop(keep.get(key, None).await);
    }))
    .buffered(STORE_READS)
    .take_while(|()| std::future::ready(!store.full()))
    .for_each(|()| std::future::ready(()))
    .await;
}

enum Replayed {
    Done,
    More,
    Unreadable(String),
    Gone,
}

fn placement(e: &ExtentRecord) -> ExtentPlacement {
    ExtentPlacement {
        extent_id: crate::types::ExtentId::new(e.id.clone()),
        seq: e.seq,
        plain_offset: e.plain_offset,
    }
}

struct Listed {
    name: String,
    flat: String,
    layout: Layout,
    twin: Option<(String, Layout)>,
}

impl Listed {
    fn names(&self) -> impl Iterator<Item = (&String, &Layout)> {
        std::iter::once((&self.name, &self.layout))
            .chain(self.twin.as_ref().map(|(name, layout)| (name, layout)))
    }
}

fn finished(cursor: ReplayCursor, flat: &str) -> ReplayCursor {
    ReplayCursor {
        after: flat.to_owned(),
        extent: 0,
        name: String::new(),
        ..cursor
    }
}

#[cfg(test)]
mod tenant_phase_tests {
    use super::*;

    #[test]
    fn a_build_without_tenancy_refuses_a_tenant_state_cursor() {
        for phase in [ReplayPhase::Disables, ReplayPhase::Tenants] {
            assert!(matches!(
                tenant_phase_supported(phase, false),
                Err(BridgeError::Invalid(
                    "this build does not replay tenant state"
                ))
            ));
            assert!(tenant_phase_supported(phase, true).is_ok());
        }
        for phase in [
            ReplayPhase::Manifests,
            ReplayPhase::Tombstones,
            ReplayPhase::Held,
        ] {
            assert!(tenant_phase_supported(phase, false).is_ok());
        }
    }
}

#[cfg(test)]
mod segment_reads {
    use super::*;

    #[test]
    fn a_call_reads_a_bounded_number_of_segments() {
        let mut reads = 0;
        assert!(fits(&mut reads, MAX_SEGMENTS));
        assert!(fits(&mut reads, MAX_SEGMENTS));
        assert_eq!(reads, SEGMENT_READS);
        assert!(!fits(&mut reads, 1));
        assert_eq!(reads, SEGMENT_READS);

        let mut reads = 1;
        assert!(!fits(&mut reads, SEGMENT_READS));
        assert!(fits(&mut reads, SEGMENT_READS - 1));

        let mut reads = 0;
        assert!(fits(&mut reads, SEGMENT_READS + 1));
    }
}

#[cfg(test)]
pub(crate) mod heap {

    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    pub struct Counting;

    fn moved(by: isize) {
        let _ = LIVE.try_with(|live| {
            let now = live.get() + by;
            live.set(now);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
        });
    }

    // SAFETY: every call goes to the system allocator unchanged; the
    // counters are plain thread-local cells that allocate nothing.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            moved(layout.size() as isize);
            System.alloc(layout)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            moved(-(layout.size() as isize));
            System.dealloc(ptr, layout)
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            moved(new_size as isize - layout.size() as isize);
            System.realloc(ptr, layout, new_size)
        }
    }

    pub fn mark() -> isize {
        let now = LIVE.with(Cell::get);
        PEAK.with(|peak| peak.set(now));
        now
    }

    pub fn peak() -> isize {
        PEAK.with(Cell::get)
    }

    #[global_allocator]
    static HEAP: Counting = Counting;
}

#[cfg(test)]
mod ahead {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Slow {
        blobs: RefCell<BTreeMap<String, Vec<u8>>>,
        asked: RefCell<Vec<String>>,
        flying: Cell<usize>,
        most: Cell<usize>,
        fail: Cell<bool>,
        late: RefCell<BTreeMap<String, usize>>,
    }

    impl Slow {
        fn with(blobs: &[(&str, usize)]) -> Self {
            let slow = Slow::default();
            for (key, size) in blobs {
                slow.blobs
                    .borrow_mut()
                    .insert((*key).to_owned(), vec![7; *size]);
            }
            slow
        }

        async fn turn(&self, what: &str, key: &str) -> Result<()> {
            self.asked.borrow_mut().push(format!("{what} {key}"));
            self.flying.set(self.flying.get() + 1);
            self.most.set(self.most.get().max(self.flying.get()));
            tokio::task::yield_now().await;
            let late = self.late.borrow().get(key).copied().unwrap_or(0);
            for _ in 0..late {
                tokio::task::yield_now().await;
            }
            self.flying.set(self.flying.get() - 1);
            if self.fail.get() {
                return Err(BridgeError::Blob("down".into()));
            }
            Ok(())
        }

        fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    impl BlobStore for Slow {
        async fn put(&self, key: &str, bytes: Vec<u8>, _: &BlobMeta<'_>) -> Result<()> {
            self.turn("put", key).await?;
            self.blobs.borrow_mut().insert(key.to_owned(), bytes);
            Ok(())
        }

        async fn get(&self, key: &str, span: Option<ByteSpan>) -> Result<Option<Vec<u8>>> {
            self.turn(if span.is_some() { "range" } else { "get" }, key)
                .await?;
            Ok(self.blobs.borrow().get(key).cloned())
        }

        async fn get_for_read_ahead(
            &self,
            key: &str,
            reserve: impl FnOnce(u64) -> bool,
        ) -> Result<ReadAheadBlob> {
            let size = self.blobs.borrow().get(key).map(Vec::len);
            let accepted = size.map(|n| reserve(n as u64));
            self.turn("get", key).await?;
            Ok(match accepted {
                Some(true) => ReadAheadBlob::Body(self.blobs.borrow()[key].clone()),
                Some(false) => ReadAheadBlob::Skipped,
                None => ReadAheadBlob::Missing,
            })
        }

        async fn head(&self, key: &str) -> Result<Option<u64>> {
            self.turn("head", key).await?;
            Ok(self.blobs.borrow().get(key).map(|b| b.len() as u64))
        }

        async fn delete(&self, key: &str) -> Result<()> {
            self.turn("delete", key).await?;
            self.blobs.borrow_mut().remove(key);
            Ok(())
        }

        async fn delete_record(&self, _: &Unpublished) -> Result<()> {
            Ok(())
        }

        async fn list(&self, _: &str, _: &str, _: u32) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_answer_kept_is_given_once() {
        let slow = Slow::with(&[("a", 3)]);
        let ahead = Ahead::new(&slow);
        let keep = ahead.keeping();
        assert_eq!(keep.get("a", None).await.unwrap(), Some(vec![7; 3]));
        assert_eq!(keep.get("none", None).await.unwrap(), None);
        assert_eq!(keep.head("a").await.unwrap(), Some(3));
        assert_eq!(keep.head("none").await.unwrap(), None);
        assert_eq!(keep.get("a", None).await.unwrap(), Some(vec![7; 3]));
        assert_eq!(keep.head("a").await.unwrap(), Some(3));
        let once = ["get a", "get none", "head a", "head none"];
        assert_eq!(slow.asked(), once);

        assert_eq!(ahead.get("a", None).await.unwrap(), Some(vec![7; 3]));
        assert_eq!(ahead.get("none", None).await.unwrap(), None);
        assert_eq!(ahead.head("a").await.unwrap(), Some(3));
        assert_eq!(ahead.head("none").await.unwrap(), None);
        assert_eq!(slow.asked(), once, "the step is answered from what is kept");
        assert_eq!(ahead.lock().bytes, 0);

        slow.blobs.borrow_mut().remove("a");
        assert_eq!(ahead.get("a", None).await.unwrap(), None);
        assert_eq!(ahead.head("a").await.unwrap(), None);
        assert_eq!(ahead.get("a", None).await.unwrap(), None);
        assert_eq!(slow.asked().len(), once.len() + 3);
        assert!(ahead.lock().gets.is_empty() && ahead.lock().heads.is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_call_is_not_kept() {
        let slow = Slow::with(&[("a", 3)]);
        let ahead = Ahead::new(&slow);
        let keep = ahead.keeping();
        slow.fail.set(true);
        assert!(matches!(
            keep.get("a", None).await,
            Err(BridgeError::Blob(_))
        ));
        assert!(matches!(keep.head("a").await, Err(BridgeError::Blob(_))));
        assert!(matches!(
            ahead.get("a", None).await,
            Err(BridgeError::Blob(_))
        ));
        assert!(matches!(ahead.head("a").await, Err(BridgeError::Blob(_))));
        slow.fail.set(false);
        assert_eq!(ahead.get("a", None).await.unwrap(), Some(vec![7; 3]));
        assert_eq!(ahead.head("a").await.unwrap(), Some(3));
        assert_eq!(slow.asked().len(), 6);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_damaged_48_mib_record_is_not_buffered_ahead() {
        let key = "m/g_0000018bcfe5680000000000000000ff";
        let size = 48 * 1024 * 1024;
        let slow = Slow::with(&[(key, size)]);
        let ahead = Ahead::new(&slow);
        let answer = ahead.keeping().get(key, None).await.unwrap();
        assert_eq!(
            answer.as_ref().map(Vec::len),
            None,
            "oversized speculative answer"
        );
        assert_eq!(ahead.lock().bytes, 0);
        let read = read_stored_generation(&ahead, &crate::testkit::TestKek::new(), key).await;
        assert!(matches!(
            read,
            Err(BridgeError::Crypto(_)) | Err(BridgeError::Invalid(_))
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn what_is_kept_is_bounded() {
        let slow = Slow::with(&[("big", AHEAD_BYTES), ("b", 5), ("c", 5)]);
        let ahead = Ahead::new(&slow);
        let keep = ahead.keeping();
        keep.get("b", None).await.unwrap();
        assert!(!ahead.full());
        assert!(keep.get("big", None).await.unwrap().is_none());
        assert!(!ahead.lock().gets.contains_key("big"));
        keep.get("c", None).await.unwrap();
        assert_eq!(ahead.lock().bytes, 10);
        let span = ByteSpan { start: 0, len: 2 };
        assert!(keep.get("b", Some(span)).await.unwrap().is_none());
        ahead.get("b", Some(span)).await.unwrap();
        assert_eq!(slow.asked().last().unwrap(), "range b");

        let (bucket, extent) = (BucketId::new("b".to_owned()), ExtentId::new("x".to_owned()));
        let meta = BlobMeta {
            bucket: &bucket,
            extent: &extent,
            cipher_sha256: &[0; 32],
        };
        let (old, old_head, put) = future::join3(
            keep.get("b", None),
            keep.head("c"),
            ahead.put("b", vec![1], &meta),
        )
        .await;
        put.unwrap();
        assert_eq!(old.unwrap(), Some(vec![7; 5]));
        assert_eq!(old_head.unwrap(), Some(5));
        assert_eq!(ahead.lock().bytes, 0);
        assert!(ahead.lock().gets.is_empty() && ahead.lock().heads.is_empty());
        assert_eq!(ahead.get("b", None).await.unwrap(), Some(vec![1]));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn in_flight_reads_share_the_byte_budget_and_release_on_cancel() {
        let part = AHEAD_BYTES / 3;
        let slow = Slow::with(&[("a", part), ("b", part)]);
        let ahead = Ahead::new(&slow);
        let keep = ahead.keeping();
        {
            let mut pending = pin!(keep.get("a", None));
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(pending.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert_eq!(ahead.lock().reserved, 2 * part + 1);
            assert!(keep.get("b", None).await.unwrap().is_none());
        }
        assert_eq!(ahead.lock().reserved, 0);
        let answer = keep.get("b", None).await.unwrap();
        assert_eq!(answer.as_ref().map(Vec::len), Some(part));
        assert_eq!(ahead.lock().reserved, 0);
        assert_eq!(ahead.lock().bytes, part);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_read_holds_no_bodies_outside_the_budget() {
        const SIZE: usize = 780 * 1024;
        let keys: Vec<String> = (0..12).map(|i| format!("t{i:02}")).collect();
        let blobs: Vec<(&str, usize)> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.as_str(), if i == 1 { 1024 } else { SIZE }))
            .collect();
        let slow = Slow::with(&blobs);
        slow.late.borrow_mut().insert(keys[1].clone(), 50);
        let ahead = Ahead::new(&slow);
        let before = heap::mark();
        read_whole_ahead(&ahead, keys.iter().map(String::as_str)).await;
        let held = heap::peak() - before;
        assert!(ahead.lock().gets.contains_key("t06"), "{:?}", slow.asked());
        assert!(
            held <= AHEAD_BYTES as isize,
            "{held} bytes held at once, budget {AHEAD_BYTES}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reads_ahead_run_several_at_a_time() {
        let keys: Vec<String> = (0..40).map(|i| format!("k{i:02}")).collect();
        let slow = Slow::default();
        let ahead = Ahead::new(&slow);
        let keep = ahead.keeping();
        stream::iter(keys.iter().map(|key| keep.get(key, None)))
            .buffered(STORE_READS)
            .for_each(|_| std::future::ready(()))
            .await;
        assert_eq!(slow.most.get(), STORE_READS);
        assert_eq!(slow.asked().len(), 40);
        assert_eq!(ahead.lock().gets.len(), 40);
    }
}
