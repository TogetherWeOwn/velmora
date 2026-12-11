mod held;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use futures_util::future::FutureExt;
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use sha2::{Digest, Sha256};
use velmora_s3_proto::sign::Listed;

use crate::config::Maintenance;
use crate::crypto::open_manifest;
use crate::ports::{BlobEntry, BlobMeta, BlobStore, Clock, JobSink, Kek, ReadAheadBlob};
use crate::recovery::{
    article_key, extent_plan_id, other_plan_key, plan_keys, read_segment, record_name,
    record_version, segment_plan_keys, start_after, GenerationHead, Layout, RecordKind,
    MAX_SEGMENTS, RECORD_PREFIX, SEGMENTED_VERSION, TENANT_DIR, TENANT_KEY_PREFIX,
};
use crate::remote::{md5_hex, HttpSend, RemoteError, S3Remote, MAX_KEY_BYTES};
use crate::types::{
    BridgeError, BucketId, ExtentId, Job, JobOutcome, OutboxStage, Result, UnixMs, JOB_VERSION,
};

pub const PASS_INTERVAL_MS: i64 = 15 * 60 * 1000;
pub const START_WINDOW_MS: i64 = 5 * 60 * 1000;
pub const MIN_AGE_MS: i64 = 2 * 60 * 1000;
pub const FRESH_MS: i64 = 60 * 60 * 1000;
pub const SWEEP_MS: i64 = 10 * 60 * 1000;
pub const WALK_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
pub const WALK_SOON_MS: i64 = 3 * 60 * 60 * 1000;
pub const WALK_KEY: &str = "rc/walk";
pub const WALKED_KEY: &str = "rc/walk-ended";
pub const BEGAN_KEY: &str = "rc/walk-began";
pub const WANT_KEY: &str = "rc/walk-wanted";
pub const DOWN_KEY: &str = "rc/down";
pub const SWEPT_KEY: &str = "rc/swept";
pub const HINT_RETRY_MS: i64 = 10 * 60 * 1000;
pub const HINT_RETRY_SECS: u32 = 120;
pub const HINT_PAUSE_MS: i64 = 5 * 60 * 1000;
pub const STORE_KEY: &str = "rc/store";
const TIME_BYTES: usize = 20;
pub const SWEEP_KEY: &str = "rc/sweep";
pub const SWEEP_RECORDS: usize = 1000;
const SWEEP_BYTES: usize = 1024 * 1024;
pub const JOB_COPIES: usize = 250;
pub const JOB_PAGES: u32 = 40;
pub const JOB_MS: i64 = 20_000;
pub const CONCURRENCY: usize = 6;
pub const HEAD_SEGMENTS: usize = JOB_COPIES - 2 * CONCURRENCY;
const _: () = assert!(MAX_SEGMENTS <= HEAD_SEGMENTS);
pub const PAGE: u32 = 1000;
pub const RETRY_WINDOW_MS: i64 = 10 * 60 * 1000;
pub const RETRY_SECS: u32 = 60;
pub const SWEEP_RETRY_MS: i64 = 5 * 60 * 1000;
pub const LIST_PAGES: u32 = 10;
pub const OUTAGE_MIN: usize = 3;

const TOMBSTONES_END: &str = "m/del0";
const GENERATIONS_END: &str = "m/g`";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CopyCounts {
    pub records: u64,
    pub bytes: u64,
    pub same: u64,
    pub copied: u64,
    pub failed: u64,
    pub refused: u64,
    pub source_unreadable: u64,
    pub young: u64,
    pub pending: u64,
    pub plan_blocked: u64,
    pub extra: u64,
    pub foreign: u64,
}

impl CopyCounts {
    pub fn clean(&self) -> bool {
        self.failed == 0 && self.refused == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyStep {
    pub counts: CopyCounts,
    pub next: Option<String>,
    pub outage: bool,
    pub walk: Option<String>,
    pub began: bool,
    pub ended: bool,
    pub swept: bool,
    pub late: bool,
    pub unsaved: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    Source,
    Store(RemoteError),
    Queue,
    Expired,
    Mark,
    Hint,
}

#[derive(Debug, Default, Serialize)]
pub struct JobTiming {
    pub job_ms: u64,
    pub plan_checks: u64,
    pub plan_waits: u64,
    pub plan_ms: u64,
    pub generation_reads: u64,
    pub generation_writes: u64,
    pub generation_ms: u64,
    pub queue_sends: u64,
    pub queue_ms: u64,
}

#[derive(Debug, Default)]
pub struct JobReport {
    pub timing: JobTiming,
    pub counts: Option<CopyCounts>,
    pub error: Option<StepError>,
    pub swept: bool,
    pub walk_ended: bool,
    pub outage: bool,
}

impl JobReport {
    pub fn problems(&self) -> u64 {
        self.counts.as_ref().map_or(0, |c| c.refused)
            + u64::from(
                self.outage || matches!(self.error, Some(StepError::Source | StepError::Store(_))),
            )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Held,
    Tombstones,
    Generations,
    TenantTombstones,
    TenantGenerations,
    Low,
    High,
    TenantLow,
    TenantHigh,
    Tail,
    Plan,
}

const PHASES: [(Phase, &str); 11] = [
    (Phase::Held, "r"),
    (Phase::Tombstones, "d"),
    (Phase::Generations, "g"),
    (Phase::TenantTombstones, "e"),
    (Phase::TenantGenerations, "h"),
    (Phase::Low, "a"),
    (Phase::High, "b"),
    (Phase::TenantLow, "c"),
    (Phase::TenantHigh, "f"),
    (Phase::Tail, "z"),
    (Phase::Plan, "x"),
];

impl Phase {
    fn walking(self) -> bool {
        use Phase::*;
        matches!(self, Low | High | TenantLow | TenantHigh | Tail)
    }

    fn layout(self) -> Layout {
        use Phase::*;
        match self {
            TenantTombstones | TenantGenerations | TenantLow | TenantHigh | Tail => {
                Layout::default_tenant()
            }
            Held | Tombstones | Generations | Low | High | Plan => Layout::flat(),
        }
    }

    fn first(self, pass: UnixMs) -> String {
        use Phase::*;
        let layout = self.layout();
        match self {
            Tombstones | TenantTombstones => fresh(&layout.tombstone_prefix(), pass),
            Generations | TenantGenerations => fresh(&layout.generation_prefix(), pass),
            Held | Low | Plan => String::new(),
            TenantLow => TENANT_DIR.to_string(),
            High | TenantHigh => layout.of_flat(TOMBSTONES_END),
            Tail => layout.of_flat(GENERATIONS_END),
        }
    }

    fn then(self) -> Option<Phase> {
        use Phase::*;
        match self {
            Held => Some(Tombstones),
            Tombstones => Some(Generations),
            Generations => Some(TenantTombstones),
            TenantTombstones => Some(TenantGenerations),
            Low => Some(High),
            High => Some(TenantLow),
            TenantLow => Some(TenantHigh),
            TenantHigh => Some(Tail),
            TenantGenerations | Tail | Plan => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    phase: Phase,
    key: String,
    generation: String,
    plans: u32,
    destination: String,
    made: i64,
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

impl Place {
    fn at(phase: Phase, key: String) -> Place {
        Place {
            phase,
            key,
            generation: String::new(),
            plans: 0,
            destination: String::new(),
            made: 0,
        }
    }

    fn parse(cursor: &str) -> Option<Place> {
        let value: serde_json::Value = serde_json::from_str(cursor).ok()?;
        let object = value.as_object()?;
        let name = object.get("p")?.as_str()?;
        let phase = PHASES.iter().find(|(_, p)| *p == name)?.0;
        let key = object.get("k")?.as_str()?.to_string();
        let generation = match object.get("g") {
            Some(generation) => generation.as_str()?.to_string(),
            None => String::new(),
        };
        let plans = match object.get("n") {
            Some(plans) => u32::try_from(plans.as_u64()?).ok()?,
            None => 0,
        };
        let made = match object.get("t") {
            Some(made) => made.as_i64()?,
            None => 0,
        };
        Some(Place {
            phase,
            key,
            generation,
            plans,
            destination: object
                .get("d")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            made,
        })
    }

    fn cursor(&self) -> String {
        let name = PHASES.iter().find(|(p, _)| *p == self.phase);
        let name = name.map_or("", |(_, name)| name);
        let mut out = format!("{{\"p\":\"{name}\",\"k\":{}", quoted(&self.key));
        if !self.generation.is_empty() {
            out.push_str(",\"g\":");
            out.push_str(&quoted(&self.generation));
        }
        for (name, number) in [("n", i64::from(self.plans)), ("t", self.made)] {
            if number != 0 {
                out.push_str(&format!(",\"{name}\":{number}"));
            }
        }
        if !self.destination.is_empty() {
            out.push_str(",\"d\":");
            out.push_str(&quoted(&self.destination));
        }
        out.push('}');
        out
    }

    fn walking(&self) -> bool {
        self.phase.walking()
    }

    fn start(pass: UnixMs) -> Place {
        Place::first(Phase::Tombstones, pass)
    }

    fn first(phase: Phase, pass: UnixMs) -> Place {
        Place::at(phase, phase.first(pass))
    }
}

struct Span {
    until: Option<String>,
    plans: bool,
    since: i64,
    last: String,
}

fn fresh(prefix: &str, pass: UnixMs) -> String {
    start_after(prefix, UnixMs(pass.0 - FRESH_MS))
}

fn span(phase: Phase, pass: UnixMs) -> Span {
    let layout = phase.layout();
    let until = match phase {
        Phase::Tombstones | Phase::TenantTombstones => Some(layout.of_flat(TOMBSTONES_END)),
        Phase::Generations => Some(TENANT_DIR.to_string()),
        Phase::TenantGenerations => Some(layout.of_flat(GENERATIONS_END)),
        Phase::Low | Phase::TenantLow => Some(fresh(&layout.tombstone_prefix(), pass)),
        Phase::High | Phase::TenantHigh => Some(fresh(&layout.generation_prefix(), pass)),
        Phase::Tail => None,
        Phase::Held | Phase::Plan => Some(String::new()),
    };
    Span {
        until,
        plans: matches!(
            phase,
            Phase::Held | Phase::Generations | Phase::TenantGenerations
        ),
        since: pass.0 - FRESH_MS,
        last: start_after(
            &layout.generation_prefix(),
            UnixMs(pass.0 - FRESH_MS + PASS_INTERVAL_MS),
        ),
    }
}

fn walk_from(saved: String, pass: UnixMs) -> Place {
    use Phase::*;
    let part = [Tail, TenantHigh, TenantLow, High, Low]
        .into_iter()
        .find(|part| saved >= part.first(pass));
    match part {
        Some(part) if span(part, pass).until.is_none_or(|until| saved < until) => {
            Place::at(part, saved)
        }
        _ => Place::at(Low, String::new()),
    }
}

struct Budget<'a> {
    started: UnixMs,
    copies: usize,
    copy_limit: usize,
    pages: u32,
    timing: &'a mut JobTiming,
}

#[derive(Default)]
struct Known {
    loaded: bool,
    changed: bool,
    unread: bool,
    walk_requested: bool,
    mark_failed: bool,
    destination: Option<String>,
    plans: BTreeMap<String, u32>,
}

impl Known {
    fn destination_tag(&self) -> Option<String> {
        self.destination
            .as_ref()
            .map(|digest| format!("d:{digest}"))
    }

    fn keep(&mut self, key: &str, n: usize, of: usize) {
        let prefix = wait_prefix(key);
        let waited = (self.plans.range(prefix.clone()..).next())
            .filter(|(entry, _)| entry.starts_with(&prefix))
            .map(|(_, n)| *n);
        self.unwait(key);
        if let Some(waited) = waited.filter(|n| *n > 0) {
            self.plans.entry(key.to_string()).or_insert(waited);
        }
        let room = self.slots() < SWEEP_RECORDS || self.plans.contains_key(key);
        if n == 0 || n >= of || !room || self.plans.get(key) == Some(&(n as u32)) {
            return;
        }
        self.plans.insert(key.to_string(), n as u32);
        self.changed = true;
    }

    fn confirmed(&self, place: &Place, key: &str, named: &Named) -> usize {
        let of = named.extents();
        let believed = |n: u32| {
            let n = n as usize;
            (n < of || (n == of && matches!(named, Named::Segments(_)))).then_some(n)
        };
        let belongs = self
            .destination
            .as_ref()
            .is_none_or(|digest| *digest == place.destination);
        let counted = believed(place.plans).filter(|_| belongs && place.generation == key);
        let saved = self.plans.get(key).copied().or_else(|| {
            let prefix = wait_prefix(key);
            let (entry, n) = self.plans.range(prefix.clone()..).next()?;
            entry.starts_with(&prefix).then_some(*n)
        });
        let saved = saved.and_then(believed);
        counted.max(saved).unwrap_or(0)
    }

    fn keep_for_retry(&mut self, key: &str, n: usize, of: usize) {
        self.keep(key, n.min(of.saturating_sub(1)), of);
    }

    fn forget(&mut self, key: &str) {
        self.changed |= self.plans.remove(key).is_some();
        self.unwait(key);
    }

    fn waiting(&self, key: &str) -> Option<&str> {
        let prefix = wait_prefix(key);
        let (entry, _) = self.plans.range(prefix.clone()..).next()?;
        entry.strip_prefix(&prefix).filter(|plan| plan_name(plan))
    }

    fn wait(&mut self, key: &str, plan: &str, n: usize) {
        let entry = format!("{}{plan}", wait_prefix(key));
        if self.plans.get(&entry) == Some(&(n as u32)) && !self.plans.contains_key(key) {
            return;
        }
        self.changed |= self.plans.remove(key).is_some();
        self.unwait(key);
        let held = self.plans.contains_key(&format!("h:{key}"));
        if held || self.slots() < SWEEP_RECORDS {
            self.plans.insert(entry, n as u32);
            self.changed = true;
        }
    }

    fn slots(&self) -> usize {
        let riding = self
            .plans
            .range(WAIT_PREFIX.to_string()..)
            .take_while(|(entry, _)| entry.starts_with(WAIT_PREFIX))
            .filter(|(entry, _)| {
                waiting_record(entry).is_some_and(|r| self.plans.contains_key(&format!("h:{r}")))
            })
            .count();
        self.plans.len() - riding
    }

    fn unwait(&mut self, key: &str) {
        let prefix = wait_prefix(key);
        let entries: Vec<String> = self
            .plans
            .range(prefix.clone()..)
            .take_while(|(entry, _)| entry.starts_with(&prefix))
            .map(|(entry, _)| entry.clone())
            .collect();
        for entry in entries {
            self.plans.remove(&entry);
            self.changed = true;
        }
    }
}

const WAIT_PREFIX: &str = "w:";

fn wait_prefix(key: &str) -> String {
    format!("{WAIT_PREFIX}{key}\n")
}

fn waiting_record(entry: &str) -> Option<&str> {
    Some(entry.strip_prefix(WAIT_PREFIX)?.split_once('\n')?.0)
}

fn plan_name(key: &str) -> bool {
    key.len() <= MAX_KEY_BYTES
        && record_name(key)
            .is_some_and(|n| n.kind == RecordKind::ArticlePlan && extent_plan_id(n.id))
        && other_plan_key(key).is_some()
}

fn valid_wait(entry: &str) -> bool {
    entry
        .strip_prefix(WAIT_PREFIX)
        .and_then(|rest| rest.split_once('\n'))
        .is_some_and(|(record, plan)| generation(record) && plan_name(plan))
}

#[derive(PartialEq, Eq)]
enum Walked {
    End,
    More,
    Outage,
}

#[derive(Default)]
struct Range {
    copies: Vec<Listed>,
    foreign: Vec<String>,
    cut: Option<String>,
}

fn page_end(last: &str) -> String {
    if last.starts_with(TENANT_KEY_PREFIX) {
        format!("{}0", TENANT_KEY_PREFIX.trim_end_matches('/'))
    } else {
        last.to_string()
    }
}

enum What<'a> {
    Young,
    Same,
    Copy(Option<&'a Listed>),
}

struct Item<'a> {
    entry: &'a BlobEntry,
    what: What<'a>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Copied {
    Done,
    Same,
    Gone,
    Unreadable,
    Failed,
    Down,
    Refused,
    Held,
}

enum Read {
    Is(Copied),
    GenerationWrite(Copied),
    Generation { bytes: Vec<u8>, named: Named },
    Waiting,
}

enum Named {
    Plans(Vec<String>),
    Segments(Box<GenerationHead>),
}

impl Named {
    fn extents(&self) -> usize {
        match self {
            Named::Plans(keys) => keys.len(),
            Named::Segments(head) => head.extent_count() as usize,
        }
    }
}

struct PlanScan<'a> {
    key: &'a str,
    named: &'a Named,
    confirmed: usize,
    stopped: bool,
    absent: Option<String>,
    unread: Option<Copied>,
    segment: Option<(usize, Vec<String>)>,
}

impl PlanScan<'_> {
    fn done(&self) -> bool {
        self.stopped || self.unread.is_some() || self.confirmed == self.named.extents()
    }

    fn next_plans(&self) -> &[String] {
        match self.named {
            Named::Plans(keys) => &keys[self.confirmed..],
            Named::Segments(head) => self.segment.as_ref().map_or(&[], |(at, keys)| {
                self.confirmed
                    .checked_sub(head.segments[*at].seq as usize)
                    .and_then(|offset| keys.get(offset..))
                    .unwrap_or_default()
            }),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Plan {
    There,
    Sent,
    Absent,
    Unreadable,
    Failed,
    Down,
    Refused,
}

struct ReadChunk<'a> {
    items: &'a [Item<'a>],
    records: Vec<(usize, Read)>,
}

struct Chunk {
    finished: usize,
    outage: bool,
}

fn all_down(asked: usize, down: usize) -> bool {
    asked >= OUTAGE_MIN && down == asked
}

fn asked_store(copied: Copied) -> bool {
    !matches!(copied, Copied::Gone | Copied::Unreadable | Copied::Same)
}

pub fn pass_due(now: UnixMs) -> bool {
    now.0.rem_euclid(PASS_INTERVAL_MS) < START_WINDOW_MS
}

pub fn plan_hint(job: &Job, outcome: &JobOutcome, now: UnixMs) -> Option<Job> {
    let extent = posted(job, outcome)?;
    let mut place = Place::at(Phase::Plan, article_key(extent));
    place.made = now.0;
    Some(Job::RecoveryCopy {
        v: JOB_VERSION,
        pass: UnixMs(0),
        cursor: place.cursor(),
    })
}

pub fn posted<'j>(job: &'j Job, outcome: &JobOutcome) -> Option<&'j ExtentId> {
    match job {
        Job::Extent {
            extent,
            stage: OutboxStage::Post,
            ..
        } if *outcome == JobOutcome::Ack => Some(extent),
        _ => None,
    }
}

pub async fn send_hint<B: BlobStore, J: JobSink>(
    safety: &B,
    jobs: &J,
    job: &Job,
    outcome: &JobOutcome,
    now: UnixMs,
) -> bool {
    let Some(hint) = plan_hint(job, outcome, now) else {
        return false;
    };
    let sent = jobs.send(&hint, 0).await.is_ok();
    if !sent {
        let _ = put_mark(safety, WANT_KEY, now.0.to_string().into_bytes()).await;
    }
    sent
}

async fn put_mark<B: BlobStore>(safety: &B, key: &str, body: Vec<u8>) -> Result<()> {
    let sha: [u8; 32] = Sha256::digest(&body).into();
    let meta = BlobMeta {
        bucket: &BucketId::new("-"),
        extent: &ExtentId::new("recovery-copy"),
        cipher_sha256: &sha,
    };
    safety.put(key, body, &meta).await
}

enum Bounded {
    Absent,
    Over,
    Body(Vec<u8>),
}

fn saved_time(bytes: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn generation(key: &str) -> bool {
    record_name(key).is_some_and(|n| n.kind == RecordKind::Generation)
}

fn minted_ms(key: &str) -> Option<i64> {
    let name = record_name(key).filter(|n| n.kind == RecordKind::Generation)?;
    let hex = name.id.strip_prefix("g_")?.get(..13)?;
    i64::from_str_radix(hex, 16).ok()
}

fn young(key: &str, now: UnixMs) -> bool {
    minted_ms(key).is_some_and(|ms| ms > now.0 - MIN_AGE_MS)
}

fn equal(copy: Option<&Listed>, size: u64, md5: &str) -> bool {
    copy.is_some_and(|c| c.size == size && c.etag.eq_ignore_ascii_case(md5))
}

pub struct Copier<'a, B: BlobStore, K: Kek, T: Clock, H: HttpSend> {
    pub safety: &'a B,
    pub kek: &'a K,
    pub clock: &'a T,
    pub remote: &'a S3Remote<H>,
    pub maintenance: Maintenance,
}

impl<B: BlobStore, K: Kek, T: Clock, H: HttpSend> Copier<'_, B, K, T, H> {
    pub async fn start_pass<J: JobSink>(&self, jobs: &J, scheduled: UnixMs) -> Result<bool> {
        if self.maintenance == Maintenance::Restore || !pass_due(scheduled) {
            return Ok(false);
        }
        let first = Job::RecoveryCopy {
            v: JOB_VERSION,
            pass: scheduled,
            cursor: String::new(),
        };
        jobs.send(&first, 0).await?;
        Ok(true)
    }

    pub async fn run_job<J: JobSink>(
        &self,
        jobs: &J,
        pass: UnixMs,
        cursor: &str,
    ) -> (JobOutcome, Option<CopyCounts>, Option<StepError>) {
        let (outcome, report) = self.run_job_report(jobs, pass, cursor).await;
        (outcome, report.counts, report.error)
    }

    pub async fn run_job_report<J: JobSink>(
        &self,
        jobs: &J,
        pass: UnixMs,
        cursor: &str,
    ) -> (JobOutcome, JobReport) {
        let mut report = JobReport::default();
        if self.maintenance == Maintenance::Restore {
            return (JobOutcome::Ack, report);
        }
        let place = Place::parse(cursor);
        if let Some(hint) = place.as_ref().filter(|p| p.phase == Phase::Plan) {
            let (outcome, counts, error) = self.run_hint(hint).await;
            report.counts = counts;
            report.error = error;
            return (outcome, report);
        }
        let started = self.clock.now();
        let (outcome, counts, why) = self.run_step(jobs, pass, cursor, place, &mut report).await;
        let undone = why.is_some() || counts.as_ref().is_some_and(|c| !c.clean());
        if undone && outcome == JobOutcome::Ack {
            self.want_walk().await;
        }
        report.timing.job_ms = self.elapsed_ms(started);
        report.counts = counts;
        report.error = why;
        (outcome, report)
    }

    async fn run_step<J: JobSink>(
        &self,
        jobs: &J,
        pass: UnixMs,
        cursor: &str,
        place: Option<Place>,
        report: &mut JobReport,
    ) -> (JobOutcome, Option<CopyCounts>, Option<StepError>) {
        let age = self.clock.now().0 - pass.0;
        if age >= PASS_INTERVAL_MS {
            let walking = place.as_ref().is_some_and(|p| p.walking());
            let why = (!walking).then_some(StepError::Expired);
            return (JobOutcome::Ack, None, why);
        }
        let again = if age < RETRY_WINDOW_MS {
            JobOutcome::Retry {
                delay_secs: RETRY_SECS,
            }
        } else {
            JobOutcome::Ack
        };
        if place.is_none() {
            let last = self.read_time(SWEPT_KEY).await;
            if !matches!(last, Ok(Some(at)) if (0..=PASS_INTERVAL_MS).contains(&(pass.0 - at))) {
                let asked = self.read_time(WANT_KEY).await;
                let later = pass.0..pass.0 + PASS_INTERVAL_MS;
                if !matches!(asked, Ok(Some(at)) if later.contains(&at)) {
                    let _ = self.save_time(WANT_KEY, UnixMs(pass.0 - 1)).await;
                }
            }
        }
        let mut counts = CopyCounts::default();
        let step = match self
            .step_counted(pass, cursor, &mut counts, &mut report.timing)
            .await
        {
            Ok(step) => step,
            Err(e) => {
                return (
                    again,
                    (counts != CopyCounts::default()).then_some(counts),
                    Some(e),
                )
            }
        };
        report.outage = step.outage;
        let hold = if step.walk.is_some() {
            RETRY_WINDOW_MS
        } else {
            SWEEP_RETRY_MS
        };
        if step.outage && age < hold {
            let down = StepError::Store(RemoteError::Unavailable);
            return (again, Some(step.counts), Some(down));
        }
        let mut why = step.late.then_some(StepError::Expired);
        if step.unsaved {
            why = why.or(Some(StepError::Mark));
        }
        if step.swept {
            report.swept = self.save_time(SWEPT_KEY, pass).await.is_ok();
        }
        let mut saved = true;
        if step.began {
            saved &= self.save_walk("").await.is_ok();
            saved = saved && self.save_time(BEGAN_KEY, pass).await.is_ok();
            let store = self.remote.place().into_bytes();
            saved = saved && put_mark(self.safety, STORE_KEY, store).await.is_ok();
        }
        let started = saved;
        if step.ended {
            report.walk_ended = self.save_time(WALKED_KEY, pass).await.is_ok();
            saved &= report.walk_ended;
        }
        if let Some(at) = step.walk.as_ref().filter(|_| started) {
            saved &= self.save_walk(at).await.is_ok();
        }
        if !saved {
            why = why.or(Some(StepError::Mark));
        }
        if let Some(cursor) = step.next {
            let next = Job::RecoveryCopy {
                v: JOB_VERSION,
                pass,
                cursor,
            };
            let delay = if step.outage { RETRY_SECS } else { 0 };
            let started = self.clock.now();
            let sent = jobs.send(&next, delay).await;
            report.timing.queue_sends += 1;
            report.timing.queue_ms += self.elapsed_ms(started);
            if sent.is_err() {
                return (again, Some(step.counts), Some(StepError::Queue));
            }
        }
        (JobOutcome::Ack, Some(step.counts), why)
    }

    fn spent(&self, started: UnixMs) -> bool {
        self.clock.now().0 - started.0 >= JOB_MS
    }

    fn elapsed_ms(&self, started: UnixMs) -> u64 {
        self.clock.now().0.saturating_sub(started.0).max(0) as u64
    }

    pub async fn step(
        &self,
        pass: UnixMs,
        cursor: &str,
    ) -> std::result::Result<CopyStep, StepError> {
        self.step_counted(
            pass,
            cursor,
            &mut CopyCounts::default(),
            &mut JobTiming::default(),
        )
        .await
    }

    async fn step_counted(
        &self,
        pass: UnixMs,
        cursor: &str,
        counts: &mut CopyCounts,
        timing: &mut JobTiming,
    ) -> std::result::Result<CopyStep, StepError> {
        let mut budget = Budget {
            started: self.clock.now(),
            copies: 0,
            copy_limit: JOB_COPIES,
            pages: 0,
            timing,
        };
        let mut known = Known::default();
        let parallel = self.remote.parallel_fresh();
        if !parallel && cursor.is_empty() {
            self.load_known(&mut known, &span(Phase::Tombstones, pass))
                .await;
        }
        let place = Place::parse(cursor)
            .filter(|place| parallel || place.phase != Phase::Held)
            .unwrap_or_else(|| {
                if parallel {
                    Place::first(Phase::Held, pass)
                } else {
                    Place::start(pass)
                }
            });
        let hint = place.phase == Phase::Plan;
        let late = !hint && !place.walking() && budget.started.0 - pass.0 >= SWEEP_MS;
        let (mut began, mut ended, mut swept) = (false, false, false);
        let mut turn = (!hint).then_some(place);
        if late {
            turn = self.enter_walk(pass, &mut began).await?;
        }
        let mut walk = None;
        let (next, outage) = loop {
            let Some(mut place) = turn.take() else {
                break (None, false);
            };
            let phase = span(place.phase, pass);
            let walked = if place.phase == Phase::Held {
                self.retry_held(pass, &phase, &mut budget, counts, &mut known)
                    .await
            } else {
                self.walk(&phase, &mut place, &mut budget, counts, &mut known)
                    .await?
            };
            if place.walking() {
                walk = Some(place.key.clone());
            }
            if walked != Walked::End {
                break (Some(place.cursor()), walked == Walked::Outage);
            }
            turn = match (place.phase, place.phase.then()) {
                (_, Some(then)) => Some(Place::first(then, pass)),
                (Phase::TenantGenerations, None) => {
                    swept = true;
                    self.enter_walk(pass, &mut began).await?
                }
                (Phase::Tail, None) => {
                    walk = Some(String::new());
                    ended = true;
                    None
                }
                (_, None) => None,
            };
        };
        let mark_failed = known.mark_failed;
        Ok(CopyStep {
            counts: std::mem::take(counts),
            walk,
            began,
            ended,
            swept,
            next,
            outage,
            late,
            unsaved: !self.save_known(known).await || mark_failed,
        })
    }

    async fn enter_walk(
        &self,
        pass: UnixMs,
        began: &mut bool,
    ) -> std::result::Result<Option<Place>, StepError> {
        let here = self.remote.place().into_bytes();
        let marks = [
            (WALK_KEY, MAX_KEY_BYTES),
            (WALKED_KEY, TIME_BYTES),
            (BEGAN_KEY, TIME_BYTES),
            (STORE_KEY, here.len()),
        ];
        let mut read = [None, None, None, None];
        for (slot, (key, max)) in read.iter_mut().zip(marks) {
            let mark = self.read_mark(key, max).await;
            *slot = mark.map_err(|_| StepError::Source)?;
        }
        let [left, ended, start, store] = read;
        let left = left.and_then(|bytes| String::from_utf8(bytes).ok());
        let left = left.unwrap_or_default();
        let stale = !left.is_empty();
        let place = walk_from(left, pass);
        let same = store == Some(here);
        let time = |mark: Option<Vec<u8>>| {
            let at = mark.and_then(|bytes| saved_time(&bytes));
            at.filter(|at| same && *at < pass.0 + PASS_INTERVAL_MS)
        };
        let (ended, start) = (time(ended), time(start));
        let under_way = start.is_some_and(|at| ended.is_none_or(|ended| at > ended));
        if under_way && (place.phase != Phase::Low || !place.key.is_empty()) {
            return Ok(Some(place));
        }
        if !under_way && !self.walk_due(pass, ended, start).await {
            if stale {
                let _ = self.save_walk("").await;
            }
            return Ok(None);
        }
        *began = true;
        Ok(Some(Place::at(Phase::Low, String::new())))
    }

    async fn walk_due(&self, pass: UnixMs, ended: Option<i64>, began: Option<i64>) -> bool {
        let Some(ended) = ended else {
            return true;
        };
        let rested = pass.0 - ended;
        if rested <= -PASS_INTERVAL_MS || rested >= WALK_INTERVAL_MS {
            return true;
        }
        if rested < WALK_SOON_MS {
            return false;
        }
        let want = match self.read_time(WANT_KEY).await {
            Ok(Some(want)) => want,
            Ok(None) => return false,
            Err(_) => return true,
        };
        if want >= pass.0 + PASS_INTERVAL_MS {
            return false;
        }
        began.is_none_or(|began| want >= began)
    }

    fn read_time<'s>(&'s self, key: &'s str) -> impl Future<Output = Result<Option<i64>>> + 's {
        self.read_mark(key, TIME_BYTES)
            .map(|read| read.map(|bytes| bytes.and_then(|bytes| saved_time(&bytes))))
    }

    async fn read_mark(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>> {
        Ok(match self.read_bounded(key, max).await? {
            Bounded::Body(bytes) => Some(bytes),
            Bounded::Absent | Bounded::Over => None,
        })
    }

    async fn read_bounded(&self, key: &str, max: usize) -> Result<Bounded> {
        let asked = std::cell::Cell::new(false);
        let fits = |size: u64| {
            asked.set(true);
            size <= max as u64
        };
        match self.safety.get_for_read_ahead(key, fits).await? {
            ReadAheadBlob::Missing => return Ok(Bounded::Absent),
            ReadAheadBlob::Body(bytes) if bytes.len() <= max => return Ok(Bounded::Body(bytes)),
            ReadAheadBlob::Body(_) => return Ok(Bounded::Over),
            ReadAheadBlob::Skipped if asked.get() => return Ok(Bounded::Over),
            ReadAheadBlob::Skipped => {}
        }
        match self.safety.head(key).await? {
            None => return Ok(Bounded::Absent),
            Some(size) if size > max as u64 => return Ok(Bounded::Over),
            Some(_) => {}
        }
        Ok(match self.safety.get(key, None).await? {
            None => Bounded::Absent,
            Some(bytes) if bytes.len() > max => Bounded::Over,
            Some(bytes) => Bounded::Body(bytes),
        })
    }

    fn save_time<'s>(&'s self, key: &'s str, at: UnixMs) -> impl Future<Output = Result<()>> + 's {
        put_mark(self.safety, key, at.0.to_string().into_bytes())
    }

    fn want_walk(&self) -> impl Future<Output = ()> + '_ {
        self.save_time(WANT_KEY, self.clock.now()).map(|_| ())
    }

    pub async fn hint<J: JobSink>(&self, jobs: &J, job: &Job, outcome: &JobOutcome) -> bool {
        if self.maintenance == Maintenance::Restore {
            return false;
        }
        send_hint(self.safety, jobs, job, outcome, self.clock.now()).await
    }

    async fn run_hint(&self, hint: &Place) -> (JobOutcome, Option<CopyCounts>, Option<StepError>) {
        let key = hint.key.as_str();
        let plan = record_name(key).is_some_and(|n| n.kind == RecordKind::ArticlePlan)
            && key.len() <= MAX_KEY_BYTES;
        if !plan {
            return (JobOutcome::Ack, None, None);
        }
        let now = self.clock.now().0;
        let young = (0..HINT_RETRY_MS).contains(&now.saturating_sub(hint.made));
        let down = StepError::Store(RemoteError::Unavailable);
        let paused = matches!(
            self.read_time(DOWN_KEY).await,
            Ok(Some(at)) if (0..HINT_PAUSE_MS).contains(&(now - at))
        );
        let mut counts = CopyCounts::default();
        let why = if paused {
            Some(down)
        } else {
            match self.plan(key).await {
                Plan::There => {
                    counts.same = 1;
                    None
                }
                Plan::Sent => {
                    counts.copied = 1;
                    None
                }
                Plan::Absent => None,
                Plan::Unreadable => {
                    counts.source_unreadable = 1;
                    None
                }
                Plan::Refused => {
                    counts.refused = 1;
                    None
                }
                Plan::Failed => {
                    counts.failed = 1;
                    Some(StepError::Hint)
                }
                Plan::Down => {
                    counts.failed = 1;
                    let _ = self.save_time(DOWN_KEY, self.clock.now()).await;
                    Some(down)
                }
            }
        };
        let counts = (!paused).then_some(counts);
        if why.is_some() && young {
            let again = JobOutcome::Retry {
                delay_secs: HINT_RETRY_SECS,
            };
            return (again, counts, why);
        }
        if why.is_some() || counts.as_ref().is_some_and(|c| !c.clean()) {
            self.want_walk().await;
        }
        (JobOutcome::Ack, counts, why)
    }

    async fn load_known(&self, known: &mut Known, span: &Span) {
        if known.loaded {
            return;
        }
        known.loaded = true;
        let parallel = self.remote.parallel_fresh();
        known.destination = parallel.then(|| self.remote.place());
        let mut saved: BTreeMap<String, u32> = match self.read_bounded(SWEEP_KEY, SWEEP_BYTES).await
        {
            Ok(Bounded::Over) => return,
            Ok(Bounded::Body(bytes)) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Ok(Bounded::Absent) => BTreeMap::new(),
            Err(_) => {
                known.unread = true;
                return;
            }
        };
        if !parallel && held::has_hold(&saved) && !self.ask_for_held_walk(known).await {
            known.unread = true;
        }
        let matches = known
            .destination_tag()
            .is_none_or(|tag| saved.remove(&tag) == Some(0));
        let before = saved.len();
        let mut waits = BTreeSet::new();
        saved.retain(|entry, _| {
            !entry.starts_with(WAIT_PREFIX)
                || (valid_wait(entry)
                    && waiting_record(entry).is_some_and(|r| waits.insert(r.to_string())))
        });
        known.plans = held::retain(saved, span.since, parallel, matches);
        known.changed = !matches || known.plans.len() < before;
    }

    async fn save_known(&self, mut known: Known) -> bool {
        if !known.changed {
            return true;
        }
        if known.unread {
            return false;
        }
        if let Some(tag) = known.destination_tag() {
            known.plans.insert(tag, 0);
        }
        let mut body = serde_json::to_vec(&known.plans).unwrap_or_default();
        if body.len() > SWEEP_BYTES {
            known
                .plans
                .retain(|entry, _| !entry.starts_with(WAIT_PREFIX));
            body = serde_json::to_vec(&known.plans).unwrap_or_default();
        }
        put_mark(self.safety, SWEEP_KEY, body).await.is_ok()
    }

    fn save_walk(&self, at: &str) -> impl Future<Output = Result<()>> + '_ {
        put_mark(self.safety, WALK_KEY, at.as_bytes().to_vec())
    }

    async fn walk(
        &self,
        span: &Span,
        place: &mut Place,
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
        known: &mut Known,
    ) -> std::result::Result<Walked, StepError> {
        let inside = |key: &str| span.until.iter().all(|until| key <= until.as_str());
        loop {
            if budget.pages >= JOB_PAGES
                || budget.copies >= JOB_COPIES
                || self.spent(budget.started)
            {
                return Ok(Walked::More);
            }
            budget.pages += 1;
            let mut source = self
                .safety
                .list_entries(RECORD_PREFIX, &place.key, PAGE)
                .await
                .map_err(|_| StepError::Source)?;
            source.retain(|e| inside(&e.key));
            let Some(last) = source.last().map(|e| page_end(&e.key)) else {
                let rest = self.listed(&place.key, span.until.as_ref()).await?;
                counts.extra += rest.copies.iter().filter(|o| inside(&o.key)).count() as u64;
                counts.foreign += rest.foreign.iter().filter(|k| inside(k)).count() as u64;
                return Ok(Walked::End);
            };
            let range = self.listed(&place.key, Some(&last)).await?;
            let end = match range.cut {
                Some(cut) => {
                    source.retain(|e| e.key <= cut);
                    cut
                }
                None => last,
            };
            let there: BTreeMap<&str, &Listed> =
                range.copies.iter().map(|o| (o.key.as_str(), o)).collect();
            let names: BTreeSet<&str> = source.iter().map(|e| e.key.as_str()).collect();
            let now = self.clock.now();
            let items: Vec<Item> = source
                .iter()
                .filter(|e| !e.key.starts_with(TENANT_KEY_PREFIX))
                .map(|entry| {
                    let copy = there.get(entry.key.as_str()).copied();
                    let what = if young(&entry.key, now) {
                        What::Young
                    } else if equal(copy, entry.size, &entry.md5) {
                        What::Same
                    } else {
                        What::Copy(copy)
                    };
                    Item { entry, what }
                })
                .collect();

            let mut done = 0;
            let mut outage = false;
            while done < items.len() {
                let room = CONCURRENCY.min(budget.copy_limit.saturating_sub(budget.copies));
                let mut to = done;
                let mut copies = 0;
                while to < items.len() {
                    if matches!(items[to].what, What::Copy(_)) {
                        if copies == room {
                            break;
                        }
                        copies += 1;
                    }
                    to += 1;
                }
                budget.copies += copies;
                let chunk = self
                    .copy_chunk(&items[done..to], span, place, budget, counts, known)
                    .await;
                done += chunk.finished;
                outage = chunk.outage;
                if done < to || outage || budget.copies >= JOB_COPIES || self.spent(budget.started)
                {
                    break;
                }
            }
            let upto = if done == items.len() {
                end
            } else if done == 0 {
                place.key.clone()
            } else {
                items[done - 1].entry.key.clone()
            };
            counts.extra += there
                .keys()
                .filter(|k| **k <= upto.as_str() && !names.contains(*k))
                .count() as u64;
            counts.foreign += range.foreign.iter().filter(|k| **k <= upto).count() as u64;
            place.key = upto;
            if outage {
                return Ok(Walked::Outage);
            }
            if done < items.len() {
                return Ok(Walked::More);
            }
        }
    }

    async fn copy_chunk(
        &self,
        chunk: &[Item<'_>],
        span: &Span,
        place: &mut Place,
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
        known: &mut Known,
    ) -> Chunk {
        let plans = span.plans;
        let parallel = plans && self.remote.parallel_fresh();
        let gated = |key: &str| plans && (parallel || key > span.last.as_str());
        let to_read =
            |item: &Item<'_>| matches!(item.what, What::Copy(_)) && generation(&item.entry.key);
        if chunk
            .iter()
            .any(|item| to_read(item) && gated(&item.entry.key))
        {
            self.load_known(known, span).await;
        }
        let waits: &Known = known;
        let work = chunk
            .iter()
            .enumerate()
            .filter_map(|(i, item)| match item.what {
                What::Copy(copy) => Some((i, item.entry, copy)),
                _ => None,
            });
        let read: Vec<_> = stream::iter(work)
            .map(|(i, entry, copy)| async move {
                if generation(&entry.key) {
                    let waiting = waits.waiting(&entry.key).filter(|_| gated(&entry.key));
                    if let Some(plan) = waiting {
                        if self.arrived(plan).await == Some(false) {
                            return (i, Read::Waiting, None);
                        }
                    }
                    let start = self.clock.now().0;
                    let record = self.read_generation(&entry.key, copy, plans).await;
                    (i, record, Some((start, self.clock.now().0)))
                } else {
                    (i, Read::Is(self.copy_one(&entry.key, copy).await), None)
                }
            })
            .buffer_unordered(CONCURRENCY)
            .collect()
            .await;
        let mut intervals: Vec<_> = read
            .iter()
            .filter_map(|(_, _, interval)| *interval)
            .collect();
        intervals.sort_unstable();
        budget.timing.generation_reads += intervals.len() as u64;
        let mut through = i64::MIN;
        for (start, end) in intervals {
            let from = start.max(through);
            budget.timing.generation_ms += end.saturating_sub(from).max(0) as u64;
            through = from.max(end);
        }
        let input = ReadChunk {
            items: chunk,
            records: read.into_iter().map(|(i, read, _)| (i, read)).collect(),
        };
        self.copy_read_chunk(input, span, place, budget, counts, known)
            .await
    }

    async fn copy_read_chunk(
        &self,
        input: ReadChunk<'_>,
        span: &Span,
        place: &mut Place,
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
        known: &mut Known,
    ) -> Chunk {
        let ReadChunk {
            items: chunk,
            records,
        } = input;
        let plans = span.plans;
        let mut result: Vec<Option<Copied>> = vec![None; chunk.len()];
        let mut generations: BTreeMap<usize, (Vec<u8>, Named)> = BTreeMap::new();
        let (mut asked, mut down) = (0, 0);
        let mut waiting = Vec::new();
        for (i, read) in records {
            budget.timing.generation_writes += u64::from(matches!(read, Read::GenerationWrite(_)));
            match read {
                Read::Is(copied) | Read::GenerationWrite(copied) => {
                    asked += usize::from(asked_store(copied));
                    down += usize::from(copied == Copied::Down);
                    result[i] = Some(copied);
                }
                Read::Generation { bytes, named } => {
                    generations.insert(i, (bytes, named));
                }
                Read::Waiting => {
                    result[i] = Some(Copied::Held);
                    waiting.push(i);
                }
            }
        }
        let mut outage = all_down(asked, down);
        if plans && !generations.is_empty() {
            self.load_known(known, span).await;
        }

        let parallel = plans && self.remote.parallel_fresh();
        for &i in &waiting {
            budget.timing.plan_waits += 1;
            if parallel {
                self.remember_hold(known, &chunk[i].entry.key).await;
            }
        }
        let mut scans: BTreeMap<usize, PlanScan<'_>> = generations
            .iter()
            .map(|(&i, (_, named))| {
                let key = &chunk[i].entry.key;
                let confirmed = if plans {
                    known.confirmed(place, key, named)
                } else {
                    named.extents()
                };
                (
                    i,
                    PlanScan {
                        key,
                        named,
                        confirmed,
                        stopped: false,
                        absent: None,
                        unread: None,
                        segment: None,
                    },
                )
            })
            .collect();
        let mut finished = chunk.len();
        let mut ready: Vec<usize> = Vec::new();
        let mut silent = 0;
        for (&i, (bytes, named)) in &generations {
            let key = &chunk[i].entry.key;
            if outage && !plans {
                finished = i;
                break;
            }
            if outage {
                if scans[&i].stopped {
                    counts.plan_blocked += 1;
                    if parallel {
                        self.remember_hold(known, key).await;
                    }
                }
                result[i] = Some(Copied::Held);
                continue;
            }
            let width = if parallel { CONCURRENCY } else { 1 };
            self.check_plans(&mut scans, i, width, budget, counts, &mut silent)
                .await;
            outage = silent >= OUTAGE_MIN;
            let PlanScan {
                confirmed: n,
                stopped,
                unread,
                ..
            } = scans[&i];
            let of = named.extents();
            if let Some(copied) = unread {
                result[i] = Some(copied);
                continue;
            }
            if parallel && stopped {
                self.remember_hold(known, key).await;
            }
            match scans[&i].absent.as_deref().filter(|_| plans && stopped) {
                Some(plan) => known.wait(key, plan, n),
                None => known.keep(key, n, of),
            }
            let more = if n == of || (!parallel && stopped && !outage && *key <= span.last) {
                match named {
                    Named::Plans(_) => {
                        ready.push(i);
                        false
                    }
                    Named::Segments(head) => {
                        let layout = record_name(key).map_or_else(Layout::flat, |n| n.layout);
                        let started = self.clock.now();
                        let copied = self
                            .send_segmented(key, bytes, head, &layout, budget, counts)
                            .await;
                        budget.timing.generation_ms += self.elapsed_ms(started);
                        match copied {
                            Some(copied) => {
                                if copied == Copied::Done {
                                    known.forget(key);
                                    if parallel {
                                        known.forget_hold(key);
                                    }
                                }
                                if copied == Copied::Down {
                                    silent += 1;
                                } else if asked_store(copied) {
                                    silent = 0;
                                }
                                outage = silent >= OUTAGE_MIN;
                                result[i] = Some(copied);
                                false
                            }
                            None => true,
                        }
                    }
                }
            } else if stopped || outage {
                if stopped {
                    counts.plan_blocked += 1;
                }
                result[i] = Some(Copied::Held);
                false
            } else {
                true
            };
            if more {
                if plans {
                    place.generation = key.clone();
                    place.plans = n as u32;
                    place.destination = if n > 0 {
                        known.destination.clone().unwrap_or_default()
                    } else {
                        String::new()
                    };
                }
                if parallel {
                    for (_, later) in scans.range(i + 1..) {
                        if later.stopped {
                            self.remember_hold(known, later.key).await;
                        }
                        known.keep_for_retry(later.key, later.confirmed, later.named.extents());
                    }
                }
                finished = i;
                break;
            }
        }

        let started = self.clock.now();
        let sent: Vec<(usize, Copied)> = stream::iter(ready)
            .map(|i| {
                let bytes = &generations[&i].0;
                async move { (i, self.send(&chunk[i].entry.key, bytes).await) }
            })
            .buffer_unordered(CONCURRENCY)
            .collect()
            .await;
        let (asked, mut down) = (sent.len(), 0);
        if asked != 0 {
            budget.timing.generation_writes += asked as u64;
            budget.timing.generation_ms += self.elapsed_ms(started);
        }
        for (i, copied) in sent {
            down += usize::from(copied == Copied::Down);
            if copied == Copied::Done {
                let key = &chunk[i].entry.key;
                known.forget(key);
                if parallel {
                    known.forget_hold(key);
                }
            }
            result[i] = Some(copied);
        }
        outage |= all_down(asked, down);

        counts.plan_blocked += waiting.iter().filter(|&&i| i < finished).count() as u64;
        for (item, copied) in chunk.iter().zip(result).take(finished) {
            let copied = match item.what {
                What::Young => {
                    counts.young += 1;
                    None
                }
                What::Same => Some(Copied::Same),
                What::Copy(_) => copied,
            };
            match copied {
                Some(Copied::Gone) => continue,
                Some(Copied::Done) => counts.copied += 1,
                Some(Copied::Same) => counts.same += 1,
                Some(Copied::Unreadable) => counts.source_unreadable += 1,
                Some(Copied::Failed | Copied::Down) => counts.failed += 1,
                Some(Copied::Refused) => counts.refused += 1,
                Some(Copied::Held) => counts.pending += 1,
                None => {}
            }
            counts.records += 1;
            counts.bytes += item.entry.size;
        }
        Chunk { finished, outage }
    }

    async fn prepare_plan_scan(&self, scan: &mut PlanScan<'_>) {
        let Named::Segments(head) = scan.named else {
            return;
        };
        let Some(at) = head.segment_of(scan.confirmed as u32) else {
            scan.unread = Some(Copied::Unreadable);
            return;
        };
        if scan.segment.as_ref().map(|(index, _)| *index) != Some(at) {
            scan.segment = None;
            let layout = record_name(scan.key).map_or_else(Layout::flat, |n| n.layout);
            match self.segment_plans(head, &layout, at).await {
                Ok(keys) => scan.segment = Some((at, keys)),
                Err(copied) => scan.unread = Some(copied),
            }
        }
        if scan.unread.is_none() && scan.next_plans().is_empty() {
            scan.unread = Some(Copied::Unreadable);
        }
    }

    async fn check_plans(
        &self,
        scans: &mut BTreeMap<usize, PlanScan<'_>>,
        first: usize,
        width: usize,
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
        silent: &mut usize,
    ) {
        while !scans[&first].done() && *silent < OUTAGE_MIN {
            let room = CONCURRENCY.min(budget.copy_limit.saturating_sub(budget.copies));
            if room == 0 || self.spent(budget.started) {
                break;
            }
            let scan = scans.get_mut(&first).expect("the first scan exists");
            if matches!(scan.named, Named::Segments(_)) {
                let started = self.clock.now();
                self.prepare_plan_scan(scan).await;
                budget.timing.plan_ms += self.elapsed_ms(started);
                if scan.done() || (width > 1 && self.spent(budget.started)) {
                    break;
                }
            }
            let mut available: Vec<_> = scans
                .range(first..)
                .take(width)
                .filter_map(|(&i, scan)| {
                    let keys = scan.next_plans();
                    (!scan.done() && !keys.is_empty()).then(|| (i, keys.iter()))
                })
                .take(room)
                .collect();
            let mut work = Vec::with_capacity(room);
            while work.len() < room {
                let before = work.len();
                for (i, keys) in &mut available {
                    if let Some(key) = keys.next() {
                        work.push((*i, key));
                    }
                    if work.len() == room {
                        break;
                    }
                }
                if work.len() == before {
                    break;
                }
            }
            let mut keys = Vec::with_capacity(work.len());
            let mut uses = Vec::with_capacity(work.len());
            for (i, key) in work {
                let at = (width > 1)
                    .then(|| keys.iter().position(|other| *other == key))
                    .flatten()
                    .unwrap_or_else(|| {
                        keys.push(key);
                        keys.len() - 1
                    });
                uses.push((i, at));
            }
            budget.copies += keys.len();
            budget.timing.plan_checks += keys.len() as u64;
            let started = self.clock.now();
            let keys: Vec<String> = keys.into_iter().cloned().collect();
            let looked: Vec<_> = stream::iter(&keys)
                .map(|key| self.plan(key))
                .buffered(CONCURRENCY)
                .collect()
                .await;
            budget.timing.plan_ms += self.elapsed_ms(started);
            let (mut asked, mut down) = (0, 0);
            for &plan in &looked {
                asked += usize::from(!matches!(plan, Plan::Absent | Plan::Unreadable));
                match plan {
                    Plan::There | Plan::Absent => {}
                    Plan::Sent => counts.copied += 1,
                    Plan::Unreadable => counts.source_unreadable += 1,
                    Plan::Failed => counts.failed += 1,
                    Plan::Down => {
                        counts.failed += 1;
                        down += 1;
                    }
                    Plan::Refused => counts.refused += 1,
                }
            }
            for (i, at) in uses {
                let scan = scans
                    .get_mut(&i)
                    .expect("the batch only takes plans from scans");
                if !scan.stopped && looked[at] == Plan::Absent {
                    scan.absent = Some(keys[at].clone());
                }
                scan.stopped |= !matches!(looked[at], Plan::There | Plan::Sent);
                scan.confirmed += usize::from(!scan.stopped);
            }
            if asked > 0 {
                *silent = if down == asked { *silent + down } else { 0 };
            }
        }
    }

    async fn listed(
        &self,
        after: &str,
        upto: Option<&String>,
    ) -> std::result::Result<Range, StepError> {
        let mut range = Range::default();
        let mut after = after.to_string();
        for pages in 1..=LIST_PAGES {
            let page = self
                .remote
                .list(self.clock, RECORD_PREFIX, &after)
                .await
                .map_err(StepError::Store)?;
            let Some(last) = page.last else {
                break;
            };
            range.copies.extend(page.objects);
            range.foreign.extend(page.foreign);
            if !page.truncated || upto.is_some_and(|u| last.as_str() >= u.as_str()) {
                break;
            }
            if pages == LIST_PAGES {
                range.cut = upto.map(|_| last);
                return Ok(range);
            }
            after = last;
        }
        Ok(range)
    }

    async fn read_generation(&self, key: &str, copy: Option<&Listed>, plans: bool) -> Read {
        let bytes = match self.safety.get(key, None).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Read::Is(Copied::Gone),
            Err(_) => return Read::Is(Copied::Failed),
        };
        let Ok(plain) = open_manifest(self.kek, key, &bytes) else {
            return Read::Is(Copied::Unreadable);
        };
        // The listing may name another digest than the MD5 of the bytes;
        // an equal copy is not sent again.
        if equal(copy, bytes.len() as u64, &md5_hex(&bytes)) {
            return Read::Is(Copied::Same);
        }
        if record_version(&plain) == Some(SEGMENTED_VERSION) {
            return match GenerationHead::parse(key, &plain) {
                Ok(head) => Read::Generation {
                    bytes,
                    named: Named::Segments(Box::new(head)),
                },
                Err(_) => Read::Is(Copied::Unreadable),
            };
        }
        if !plans {
            return Read::GenerationWrite(self.send(key, &bytes).await);
        }
        let layout = record_name(key).map_or_else(Layout::flat, |n| n.layout);
        match plan_keys(&plain, &layout) {
            Some(plans) => Read::Generation {
                bytes,
                named: Named::Plans(plans),
            },
            None => Read::Is(Copied::Unreadable),
        }
    }

    async fn segment_plans(
        &self,
        head: &GenerationHead,
        layout: &Layout,
        index: usize,
    ) -> std::result::Result<Vec<String>, Copied> {
        match read_segment(self.safety, self.kek, layout, head, index).await {
            Ok(extents) => segment_plan_keys(&extents, layout).ok_or(Copied::Unreadable),
            Err(BridgeError::Blob(_)) => Err(Copied::Failed),
            Err(_) => Err(Copied::Unreadable),
        }
    }

    async fn send_segmented(
        &self,
        key: &str,
        bytes: &[u8],
        head: &GenerationHead,
        layout: &Layout,
        budget: &mut Budget<'_>,
        counts: &mut CopyCounts,
    ) -> Option<Copied> {
        let segments = head.segments.len();
        if budget.copy_limit.saturating_sub(budget.copies) < segments {
            return None;
        }
        budget.copies += segments;
        let mut sent = 0;
        for index in 0..segments {
            let name = head.segment_key(layout, index);
            let sealed = match self.safety.get(&name, None).await {
                Ok(Some(sealed)) => sealed,
                Ok(None) => return Some(Copied::Unreadable),
                Err(_) => return Some(Copied::Failed),
            };
            if head.open_segment(self.kek, layout, index, &sealed).is_err() {
                return Some(Copied::Unreadable);
            }
            match self.remote.head(self.clock, &name).await {
                Ok(copy) if equal(copy.as_ref(), sealed.len() as u64, &md5_hex(&sealed)) => {
                    continue
                }
                Ok(_) => {}
                Err(RemoteError::Refused(_) | RemoteError::Unsignable) => {
                    return Some(Copied::Refused)
                }
                Err(RemoteError::Unavailable) => return Some(Copied::Down),
                Err(_) => return Some(Copied::Failed),
            }
            if sent > 0 && self.spent(budget.started) {
                return None;
            }
            match self.send(&name, &sealed).await {
                Copied::Done => {
                    sent += 1;
                    counts.copied += 1;
                }
                other => return Some(other),
            }
        }
        budget.timing.generation_writes += 1;
        Some(self.send(key, bytes).await)
    }

    async fn plan(&self, key: &str) -> Plan {
        let plan = self.plan_at(key).await;
        if !matches!(plan, Plan::Absent | Plan::Unreadable) {
            return plan;
        }
        match other_plan_key(key) {
            Some(other) => match self.plan_at(&other).await {
                Plan::Absent => plan,
                found => found,
            },
            None => plan,
        }
    }

    async fn arrived(&self, key: &str) -> Option<bool> {
        for name in std::iter::once(key.to_owned()).chain(other_plan_key(key)) {
            match self.remote.head(self.clock, &name).await {
                Ok(Some(_)) => return Some(true),
                Ok(None) => {}
                Err(_) => return None,
            }
        }
        Some(false)
    }

    async fn plan_at(&self, key: &str) -> Plan {
        let bytes = match self.safety.get(key, None).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Plan::Absent,
            Err(_) => return Plan::Failed,
        };
        if open_manifest(self.kek, key, &bytes).is_err() {
            return Plan::Unreadable;
        }
        match self.remote.head(self.clock, key).await {
            Ok(copy) if equal(copy.as_ref(), bytes.len() as u64, &md5_hex(&bytes)) => {
                return Plan::There
            }
            Ok(_) => {}
            Err(RemoteError::Refused(_) | RemoteError::Unsignable) => return Plan::Refused,
            Err(RemoteError::Unavailable) => return Plan::Down,
            Err(_) => return Plan::Failed,
        }
        match self.send(key, &bytes).await {
            Copied::Done => Plan::Sent,
            Copied::Refused => Plan::Refused,
            Copied::Down => Plan::Down,
            _ => Plan::Failed,
        }
    }

    async fn copy_one(&self, key: &str, copy: Option<&Listed>) -> Copied {
        let bytes = match self.safety.get(key, None).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Copied::Gone,
            Err(_) => return Copied::Failed,
        };
        if open_manifest(self.kek, key, &bytes).is_err() {
            return Copied::Unreadable;
        }
        // The listing may name another digest than the MD5 of the bytes;
        // an equal copy is not sent again.
        if equal(copy, bytes.len() as u64, &md5_hex(&bytes)) {
            return Copied::Same;
        }
        self.send(key, &bytes).await
    }

    async fn send(&self, key: &str, bytes: &[u8]) -> Copied {
        match self.remote.put(self.clock, key, bytes).await {
            Ok(()) => Copied::Done,
            Err(RemoteError::Refused(_) | RemoteError::Unsignable) => Copied::Refused,
            Err(RemoteError::Unavailable) => Copied::Down,
            Err(_) => Copied::Failed,
        }
    }
}
