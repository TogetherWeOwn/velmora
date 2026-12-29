//! A second article plan for a scrub repair that no provider can post (#519):
//! the same sealed bytes under message-ids no network has seen, by the
//! providers that do post. The extent keeps its plan until the new one was
//! read in full from `REQUIRED_BACKBONES` networks (ops/README.md, Scrub).

use serde::{Deserialize, Serialize};
use velmora::rng::SystemRng;

use crate::fetch::job_holder;
use crate::jobs::{parity_job_bytes, JOB_OVERHEAD_BYTES};
use crate::parity::{parity_count, ParityPlan};
use crate::plan::{expand, plan_seeded, repack, StoredPlan};
use crate::pool::Pool;
use crate::ports::{
    BlobStore, Bridge, Catalog, Clock, JobSink, Kek, Lease, NntpConnector, PermitClass,
};
use crate::post::{
    payload_of, sha256, stored_shards, OnRecord, Record, Round, Stop, POST_SOCKET_BYTES,
};
use crate::recovery::{b64, opt_b64, ArticleManifest};
use crate::types::{
    ArticleState, BridgeError, ExtentId, ExtentRow, FailClass, GenerationId, OutboxStage,
    ProviderConfig, Result, SafetyState, UnixMs, VerifyKind, VerifyResult,
};
use crate::verify::{
    label, release_backbones, release_labels, result_of, Staged, CURSOR_STEPS, MISSING_BACKOFF_SECS,
};

/// Verify cursors from here on are at the replacement plan, counted like
/// the ones below. A Worker from before this finds no backbone at such a
/// cursor, ends the round and starts over from the first one.
pub const CURSOR: u32 = 1 << 16;

const RECORD_VERSION: u32 = 1;

/// An article plan as the extent's row holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanForm {
    pub rev: u32,
    pub articles: u32,
    #[serde(with = "b64")]
    pub packed: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub parity: Option<Vec<u8>>,
    pub parity_articles: Option<u32>,
    pub posted_at: Option<i64>,
    pub reposted_at: Option<i64>,
}

impl PlanForm {
    pub fn total(&self) -> u32 {
        self.articles
            .saturating_add(self.parity_articles.unwrap_or(0))
    }

    /// The same articles; a repost moves only the times.
    fn same(&self, other: &PlanForm) -> bool {
        (self.rev, &self.packed, &self.parity) == (other.rev, &other.packed, &other.parity)
    }

    fn stored(&self, extent: &ExtentRow) -> Result<(StoredPlan, Option<ParityPlan>)> {
        let (id, size) = (&extent.id, extent.cipher_size);
        let plan = StoredPlan {
            rows: expand(id, size, &self.packed, self.posted_at, self.reposted_at)?,
            packed: Some(self.packed.clone()),
            parity: self.parity.clone(),
        };
        let parity = plan.parity_plan(id, size)?;
        Ok((plan, parity))
    }

    /// With its parity articles counted.
    fn counted(mut self, extent: &ExtentRow) -> Option<PlanForm> {
        let (_, parity) = self.stored(extent).ok()?;
        self.parity_articles = match parity {
            Some(parity) => Some(u32::try_from(parity.articles.len()).ok()?),
            None => None,
        };
        Some(self)
    }

    /// The plan of a recovery record, when it is one of these bytes.
    fn recorded(
        extent: &ExtentRow,
        record: ArticleManifest,
        cipher: &[u8],
        now: UnixMs,
    ) -> Option<PlanForm> {
        let (id, size) = (&extent.id, extent.cipher_size);
        let rows = record.rows(ArticleState::Posted).ok()?;
        let of_cipher =
            |a| payload_of(cipher, &[], a).is_some_and(|p| sha256(p) == a.payload_sha256);
        let plan = PlanForm {
            rev: record.plan_rev,
            articles: u32::try_from(rows.len()).ok()?,
            packed: repack(id, size, &rows, record.packed.as_deref())?,
            parity: record.parity,
            parity_articles: None,
            // The record has no times.
            posted_at: Some(now.0),
            reposted_at: Some(now.0),
        };
        plan.counted(extent).filter(|_| rows.iter().all(of_cipher))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    /// Nothing drawn yet.
    Armed,
    /// Drawn, and on record before any article of it is sent: a job after
    /// a dead one sends the same message-ids, each asked for first.
    Planned(PlanForm),
    /// Every article was accepted.
    Posted(PlanForm),
    /// It is the extent's plan.
    Live(PlanForm),
    /// It was, and the plan before it is again.
    Undone(PlanForm),
}

impl Step {
    pub fn name(&self) -> &'static str {
        match self {
            Step::Armed => "armed",
            Step::Planned(_) => "planned",
            Step::Posted(_) => "posted",
            Step::Live(_) => "live",
            Step::Undone(_) => "undone",
        }
    }
}

/// The record of a replacement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replan {
    v: u32,
    #[serde(with = "b64")]
    cipher_sha256: Vec<u8>,
    /// The plan that is replaced.
    pub old: PlanForm,
    pub step: Step,
    /// Set on a row an operator armed: the attempts it was dead with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead: Option<u32>,
    /// When the plan of `Live` or `Undone` became the extent's. An undo
    /// names it, so that one sent again undoes no later turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live_at: Option<i64>,
    /// When the record was last written.
    at: i64,
}

impl Replan {
    fn read(raw: &str) -> Option<Replan> {
        let found: Replan = serde_json::from_str(raw).ok()?;
        (found.v == RECORD_VERSION).then_some(found)
    }

    fn text(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|_| BridgeError::Invalid("replacement record"))
    }
}

/// What the catalogue says of one extent and its replacement.
#[derive(Clone, Debug)]
pub struct ReplanFacts {
    pub generation: GenerationId,
    pub stage: OutboxStage,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub lease_until: Option<UnixMs>,
    /// A live generation references the extent.
    pub live: bool,
    pub safety_state: SafetyState,
    /// The scrub pinned the extent again, and says it is not repaired.
    pub repairing: bool,
    /// The last release, also of an extent that was pinned again since.
    pub released_at: Option<UnixMs>,
    pub cipher_size: u64,
    pub cipher_sha256: [u8; 32],
    pub rev: u32,
    /// The extent's plan, when it is packed.
    pub plan: Option<PlanForm>,
    /// The record for the plan the extent has, as stored; empty: none.
    pub record: String,
    /// The record for the plan before it.
    pub before: String,
}

impl ReplanFacts {
    /// Whether `replan` is of a repair that ended: neither its arming nor
    /// its undo is for a loss found after that.
    fn released_since(&self, replan: &Replan) -> bool {
        self.released_at.is_some_and(|at| at.0 >= replan.at)
    }

    fn posted_plan(&self) -> Option<&PlanForm> {
        self.plan.as_ref().filter(|plan| plan.posted_at.is_some())
    }
}

/// The replacement of `from` by `to`, for one guarded batch.
pub struct ReplanCut<'a> {
    pub from: &'a PlanForm,
    pub to: &'a PlanForm,
    pub cipher_sha256: &'a [u8; 32],
    /// For a scrub repair: the networks that count, and how many of them
    /// must have read all of `to`. `None`: `to` was on record already.
    pub proof: Option<(&'a [String], u32)>,
    pub was: &'a str,
    pub is: &'a str,
}

/// An operator's change to a row that no job holds: from stage `from` to
/// `to`, with the record `was` replaced by `is`. The extent's plan must be
/// `plan`; `restore` becomes its plan.
pub struct ReplanMove<'a> {
    pub generation: &'a GenerationId,
    pub from: OutboxStage,
    pub to: OutboxStage,
    pub attempts: u32,
    pub last_error: Option<&'a str>,
    pub rev: u32,
    pub plan: &'a PlanForm,
    pub cipher_sha256: &'a [u8; 32],
    pub restore: Option<&'a PlanForm>,
    pub was: &'a str,
    pub is: &'a str,
}

/// One row an operator names, as they last saw it. `plan_rev` is that of
/// the plan that lost its article, also for a row that has its
/// replacement.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub extent: ExtentId,
    pub generation: GenerationId,
    pub plan_rev: u32,
    pub cipher_sha256: String,
    /// For `Undo`: the `live_at` that `Inspect` reported.
    pub live_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Says what `Arm` would do, and changes nothing.
    Inspect,
    /// Gives a dead row its attempts again, for its replacement plan.
    Arm,
    /// Puts the replaced plan back and the row to `dead`.
    Undo,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RowReport {
    pub extent: ExtentId,
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<OutboxStage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_rev: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_at: Option<i64>,
}

/// A replacement a job may work on, and its record as stored.
struct Open {
    was: String,
    replan: Replan,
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
    fn posters(&self) -> Vec<&ProviderConfig> {
        let providers = self.cfg.providers.iter();
        providers.filter(|p| p.post && p.enabled).collect()
    }

    /// The replacement of the extent's plan, when this job may work on it.
    /// A record that cannot be read, or that is of another plan or other
    /// bytes than the extent has, is left alone.
    async fn replan_open(&self, extent: &ExtentRow) -> Staged<Option<Open>> {
        let cfg = &self.cfg.scrub;
        if !cfg.replan && cfg.replan_recovery == 0 {
            return Ok(None);
        }
        let Some(facts) = self.catalog.replan_facts(&extent.id).await? else {
            return Ok(None);
        };
        let ready = facts.live && facts.repairing && facts.safety_state == SafetyState::Held;
        let Some(plan) = facts.posted_plan().filter(|_| ready).cloned() else {
            return Ok(None);
        };
        let mut replan = match facts.record.is_empty() {
            true => Some(Replan {
                v: RECORD_VERSION,
                cipher_sha256: extent.cipher_sha256.to_vec(),
                old: plan.clone(),
                step: Step::Armed,
                dead: None,
                live_at: None,
                at: self.clock.now().0,
            }),
            false => Replan::read(&facts.record),
        };
        if let Some(replan) = replan.as_mut().filter(|r| facts.released_since(r)) {
            replan.dead = None;
        }
        let open = replan.filter(|r| {
            (cfg.replan || (cfg.replan_recovery > 0 && r.dead.is_some()))
                && r.old.same(&plan)
                && r.cipher_sha256 == extent.cipher_sha256
                && !matches!(r.step, Step::Live(_) | Step::Undone(_))
        });
        Ok(open.map(|replan| Open {
            was: facts.record,
            replan: Replan {
                old: plan,
                ..replan
            },
        }))
    }

    /// Whether a replacement is on record that this job may go on with: the
    /// loss was waited for before it was begun.
    pub(crate) async fn replan_begun(&self, extent: &ExtentRow) -> Staged<bool> {
        let open = self.replan_open(extent).await?;
        Ok(open.is_some_and(|o| !o.was.is_empty()))
    }

    /// The end of a verify round in which a backbone that nobody posts to
    /// lacked an article, or the next step of one that came this far. There
    /// is one replacement per revision: a round that does not prove it
    /// starts over with the same one. `reached` is where the next job resumes.
    pub(crate) async fn replan_round(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        reached: &mut Option<u32>,
    ) -> Staged<()> {
        let Some(mut open) = self.replan_open(extent).await? else {
            return self
                .start_over(lease, FailClass::MissingPending, reached)
                .await;
        };
        if let Step::Posted(next) = open.replan.step.clone() {
            return self
                .prove_replacement(lease, extent, open, next, reached)
                .await;
        }
        let Some(sealed) = self.sealed_copy(extent, &open.replan.old).await? else {
            return self.start_over(lease, FailClass::BlobError, reached).await;
        };
        let next = match &open.replan.step {
            Step::Planned(next) => next.clone(),
            _ => {
                let next = self
                    .draw_replacement(extent, &open.replan.old, &sealed)
                    .ok_or(Stop::fail(FailClass::Internal))?;
                let step = Step::Planned(next.clone());
                self.save(lease, &mut open, step).await?;
                next
            }
        };
        *reached = Some(CURSOR);
        self.post_replacement(lease, extent, &sealed, &next, reached)
            .await?;
        let posted_at = Some(self.clock.now().0);
        let step = Step::Posted(PlanForm { posted_at, ..next });
        self.save(lease, &mut open, step).await?;
        let wait = self.cfg.verify_delay_secs.max(1);
        Err(Stop::Fail(FailClass::MissingPending, Some(wait)))
    }

    async fn start_over(
        &self,
        lease: &Lease,
        class: FailClass,
        reached: &mut Option<u32>,
    ) -> Staged<()> {
        *reached = None;
        self.round_failed(lease, class).await
    }

    async fn save(&self, lease: &Lease, open: &mut Open, step: Step) -> Staged<()> {
        let now = self.clock.now();
        (open.replan.step, open.replan.at) = (step, now.0);
        let is = open.replan.text()?;
        let rev = open.replan.old.rev;
        let texts = (open.was.as_str(), is.as_str());
        if !self.catalog.replan_save(lease, rev, texts, now).await? {
            return Err(Stop::Fenced);
        }
        open.was = is;
        Ok(())
    }

    /// The extent's sealed bytes from its safety copy; `None` when the copy
    /// is gone or holds anything else.
    async fn sealed_copy(&self, extent: &ExtentRow, plan: &PlanForm) -> Staged<Option<Sealed>> {
        let shards = match self.cfg.parity || plan.parity.is_some() {
            true => parity_count(plan.articles as usize),
            false => 0,
        };
        let room = self
            .budget
            .job_capacity()
            .saturating_sub(JOB_OVERHEAD_BYTES);
        let bytes = extent
            .cipher_size
            .saturating_add(u64::from(self.cfg.post_sockets) * POST_SOCKET_BYTES)
            .saturating_add(parity_job_bytes(extent.cipher_size, shards))
            .min(room);
        let Ok(charge) = self.budget.charge_job(bytes).await else {
            crate::trace::job_note(|t| t.result = crate::trace::JobResult::Budget);
            return Err(Stop::NoPermit);
        };
        let copy = self.safety.get(&extent.id.safety_key(), None).await?;
        let intact =
            |c: &Vec<u8>| c.len() as u64 == extent.cipher_size && sha256(c) == extent.cipher_sha256;
        Ok(copy.filter(intact).map(|cipher| Sealed {
            cipher,
            _charge: charge,
        }))
    }

    fn draw_replacement(
        &self,
        extent: &ExtentRow,
        old: &PlanForm,
        sealed: &Sealed,
    ) -> Option<PlanForm> {
        let groups: Vec<&str> = self.cfg.newsgroups.iter().map(String::as_str).collect();
        let now_secs = self.clock.now().secs().0;
        let cipher = sealed.cipher.as_slice();
        let (id, size) = (&extent.id, extent.cipher_size);
        let (packed, rows) = plan_seeded(&mut SystemRng, now_secs, &groups, id, size, |span| {
            let start = usize::try_from(span.start).ok()?;
            let end = usize::try_from(span.end()).ok()?;
            cipher.get(start..end).map(sha256)
        })
        .ok()?;
        let parity = match self.cfg.parity || old.parity.is_some() {
            true => Some(
                self.draw_parity(extent, cipher, &packed, &groups, now_secs)?
                    .addendum,
            ),
            false => None,
        };
        let next = PlanForm {
            rev: old.rev.checked_add(1)?,
            articles: u32::try_from(rows.len()).ok()?,
            packed,
            parity,
            parity_articles: None,
            posted_at: None,
            reposted_at: None,
        };
        next.counted(extent)
    }

    /// Sends every article of `next`, each asked for first, to the first
    /// tier of the providers that post. `Ok`: all of them were accepted.
    async fn post_replacement(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        sealed: &Sealed,
        next: &PlanForm,
        reached: &mut Option<u32>,
    ) -> Staged<()> {
        let pool = Pool::load(&self.catalog, &self.cfg.providers, self.clock.now()).await?;
        let posters = self.posters();
        let order = pool.order(posters.clone(), PermitClass::Background);
        let Some(tier) = order.chunk_by(|a, b| a.priority == b.priority).next() else {
            return match pool.cooling_until(&posters) {
                Some(until) => Err(Stop::Cooling(until)),
                None => {
                    self.start_over(lease, FailClass::MissingPending, reached)
                        .await
                }
            };
        };
        let (plan, parity) = next.stored(extent)?;
        let mut rows = plan.rows;
        let mut shards = Vec::new();
        if let Some(parity) = parity {
            shards =
                stored_shards(&sealed.cipher, &parity).ok_or(Stop::fail(FailClass::Corrupt))?;
            rows.extend(parity.articles);
        }
        crate::trace::job_note(|t| {
            t.kind = Some(crate::trace::JobKind::Repost);
            t.articles = next.total();
        });
        let probing = pool.refusing(tier);
        let holder = job_holder(lease);
        let (sessions, _) = self
            .open_sessions(tier, &holder, rows.len(), &probing)
            .await?;
        if sessions.is_empty() {
            return Err(Stop::NoPermit);
        }
        let (catalog, clock) = (&self.catalog, &self.clock);
        let round = Round::new(catalog, clock, lease, extent, &sealed.cipher, &rows);
        let todo = (0..rows.len()).map(|at| (at, true));
        let ended = round
            .parity(&shards)
            .run(sessions, todo, Record::Posted)
            .await;
        match ended.stop {
            Some(stop) => Err(stop),
            None if ended.accepted.iter().all(Option::is_some) => Ok(()),
            None => Err(Stop::fail(FailClass::Internal)),
        }
    }

    /// Reads the replacement back in full from every backbone that counts,
    /// from where the lease's cursor is on, and makes it the extent's plan
    /// once enough of them have all of it. The row goes back to `post`,
    /// whose job stores the recovery record before the row can be released.
    async fn prove_replacement(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        mut open: Open,
        next: PlanForm,
        reached: &mut Option<u32>,
    ) -> Staged<()> {
        let at = lease.cursor.saturating_sub(CURSOR);
        let candidate = ExtentRow {
            plan_rev: next.rev,
            article_count: Some(next.articles),
            ..extent.clone()
        };
        let (plan, parity) = next.stored(extent)?;
        let mut rows = plan.rows;
        rows.extend(parity.into_iter().flat_map(|p| p.articles));
        let groups = release_backbones(&self.cfg.providers);
        let first = at / CURSOR_STEPS;
        for (index, (_, providers)) in (0u32..).zip(&groups).skip(first as usize) {
            let (provider, tally) = self
                .read_backbone(lease, &rows, providers, VerifyKind::Body)
                .await?;
            let here = CURSOR + index * CURSOR_STEPS;
            let retries = if index == first { at % CURSOR_STEPS } else { 0 };
            if result_of(&tally) == VerifyResult::Missing {
                if let Some(&wait) = MISSING_BACKOFF_SECS.get(retries as usize) {
                    *reached = Some(here + retries + 1);
                    return Err(Stop::Fail(FailClass::MissingPending, Some(wait)));
                }
            }
            let kind = VerifyKind::Body;
            self.record(lease, &candidate, provider, &tally, kind, next.total())
                .await?;
            *reached = Some(here + CURSOR_STEPS);
        }
        let counting = release_labels(&self.cfg.providers);
        let required = self.cfg.required_backbones.max(1);
        let passed = self.catalog.replan_passes(&extent.id, &next, &counting);
        if passed.await? < required {
            // The next round asks the providers that post for each article
            // again, and sends the ones they turn out to lack.
            self.save(lease, &mut open, Step::Planned(next)).await?;
            return self
                .start_over(lease, FailClass::MissingPending, reached)
                .await;
        }
        let to = PlanForm {
            reposted_at: next.posted_at,
            ..next
        };
        let now = self.clock.now();
        let live = Replan {
            step: Step::Live(to.clone()),
            live_at: Some(now.0),
            at: now.0,
            ..open.replan.clone()
        };
        let cut = ReplanCut {
            from: &open.replan.old,
            to: &to,
            cipher_sha256: &extent.cipher_sha256,
            proof: Some((&counting, required)),
            was: &open.was,
            is: &live.text()?,
        };
        if !self.catalog.replan_cut_over(lease, &cut, now).await? {
            return self
                .start_over(lease, FailClass::MissingPending, reached)
                .await;
        }
        self.notify_at(lease, OutboxStage::Post, now).await;
        Ok(())
    }

    /// Stores the recovery record of the extent's `plan` for a post job. A
    /// catalogue restored from before a replacement finds the replacement
    /// there, which was proven before it was stored: the extent takes it
    /// back, and the next job goes on with that.
    pub(crate) async fn put_on_record(
        &self,
        lease: &Lease,
        extent: &ExtentRow,
        plan: &StoredPlan,
        cipher: &[u8],
    ) -> Staged<()> {
        let record = match self.record_plan(extent, plan, extent.plan_rev).await? {
            OnRecord::Stored => return Ok(()),
            OnRecord::Changed => return Err(Stop::Fenced),
            OnRecord::Newer(record) => record,
        };
        let facts = self.catalog.replan_facts(&extent.id).await?;
        let facts = facts.ok_or(Stop::Fenced)?;
        if let Some(Step::Undone(next)) = Replan::read(&facts.record).map(|replan| replan.step) {
            // It was undone here, and that call ended before its record.
            if record.packed.as_ref() == Some(&next.packed) {
                return match self.record_plan(extent, plan, next.rev).await? {
                    OnRecord::Stored => Ok(()),
                    _ => Err(Stop::Fenced),
                };
            }
        }
        let now = self.clock.now();
        let from = facts.plan.ok_or(Stop::fail(FailClass::Internal))?;
        let to = PlanForm::recorded(extent, record, cipher, now)
            .ok_or(Stop::fail(FailClass::Corrupt))?;
        let live = Replan {
            v: RECORD_VERSION,
            cipher_sha256: extent.cipher_sha256.to_vec(),
            old: from.clone(),
            step: Step::Live(to.clone()),
            dead: None,
            live_at: Some(now.0),
            at: now.0,
        };
        let cut = ReplanCut {
            from: &from,
            to: &to,
            cipher_sha256: &extent.cipher_sha256,
            proof: None,
            was: &facts.record,
            is: &live.text()?,
        };
        if self.catalog.replan_cut_over(lease, &cut, now).await? {
            self.notify_at(lease, OutboxStage::Post, now).await;
        }
        Err(Stop::Fenced)
    }

    /// Stores the recovery record of `old`, the extent's plan again after
    /// `undone` was. `false`: it is not by now.
    async fn record_undone(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
        old: &PlanForm,
        undone: &PlanForm,
    ) -> Result<bool> {
        let Some(job) = self.catalog.job_extent(extent, generation).await? else {
            return Ok(false);
        };
        let row = ExtentRow {
            plan_rev: old.rev,
            ..job.extent
        };
        let (plan, _) = old.stored(&row)?;
        let on = self.record_plan(&row, &plan, undone.rev).await?;
        Ok(!matches!(on, OnRecord::Changed))
    }

    /// One named row. Everything is read again and checked against what
    /// the operator saw; a second call for a row that is on its way or done
    /// says so and changes nothing.
    pub async fn replan_row(&self, action: Action, target: &Target) -> Result<RowReport> {
        let facts = self.catalog.replan_facts(&target.extent).await?;
        let mut report = RowReport {
            extent: target.extent.clone(),
            outcome: "unknown-extent",
            stage: None,
            attempts: None,
            plan_rev: None,
            step: None,
            live_at: None,
        };
        let Some(facts) = facts else {
            return Ok(report);
        };
        let replaced = facts.rev == target.plan_rev.saturating_add(1);
        let raw = match replaced {
            true => &facts.before,
            false => &facts.record,
        };
        let replan = Replan::read(raw);
        report.stage = Some(facts.stage);
        report.attempts = Some(facts.attempts);
        report.plan_rev = Some(facts.rev);
        report.step = replan.as_ref().map(|r| r.step.name());
        report.live_at = replan.as_ref().and_then(|r| r.live_at);
        report.outcome = if facts.generation != target.generation {
            "another-generation"
        } else if hex(&facts.cipher_sha256) != target.cipher_sha256 {
            "another-digest"
        } else if facts.rev != target.plan_rev && !(replaced && replan.is_some()) {
            "another-plan"
        } else if replan.is_none() && !raw.is_empty() {
            "record-unreadable"
        } else {
            match (action, replaced) {
                (Action::Undo, _) => self.undo_row(target, &facts, replan).await?,
                (_, true) => "replaced",
                (_, false) => self.arm_row(action, target, &facts, replan).await?,
            }
        };
        Ok(report)
    }

    async fn arm_row(
        &self,
        action: Action,
        target: &Target,
        facts: &ReplanFacts,
        replan: Option<Replan>,
    ) -> Result<&'static str> {
        let now = self.clock.now();
        if facts.stage != OutboxStage::Dead {
            let armed = |r: Replan| r.dead.is_some() && !facts.released_since(&r);
            let running = replan.is_some_and(armed);
            return Ok(if running { "running" } else { "not-dead" });
        }
        let pending = FailClass::MissingPending.as_str();
        let refused = if facts.last_error.as_deref() != Some(pending) {
            Some("another-error")
        } else if !facts.live {
            Some("not-in-service")
        } else if facts.safety_state != SafetyState::Held {
            Some("not-held")
        } else if !facts.repairing {
            Some("not-a-scrub-repair")
        } else if self.posters().is_empty() {
            Some("no-provider-posts")
        } else {
            None
        };
        if let Some(refused) = refused {
            return Ok(refused);
        }
        let Some(plan) = facts.posted_plan() else {
            return Ok("no-packed-plan");
        };
        let counting = release_labels(&self.cfg.providers);
        let mut status = self.catalog.backbone_status(&target.extent).await?;
        status.retain(|s| counting.contains(&label(&s.backbone)));
        if status.iter().any(|s| s.result == VerifyResult::Corrupt) {
            return Ok("corrupt");
        }
        if !self.lacks_unpostable(&status) {
            return Ok("no-unpostable-loss");
        }
        let copy = self.safety.head(&target.extent.safety_key()).await?;
        if copy != Some(facts.cipher_size) {
            return Ok("no-safety-copy");
        }
        if action == Action::Inspect {
            return Ok("ready");
        }
        let step = match replan.map(|r| r.step) {
            // The plan that was undone was posted and proven once: it is
            // proven again, not drawn again. The undo may have ended before
            // it stored the plan record.
            Some(Step::Undone(next)) => {
                let recorded = self.record_undone(&target.extent, &facts.generation, plan, &next);
                if !recorded.await? {
                    return Ok("changed");
                }
                Step::Posted(next)
            }
            Some(step) => step,
            None => Step::Armed,
        };
        let armed = Replan {
            v: RECORD_VERSION,
            cipher_sha256: facts.cipher_sha256.to_vec(),
            old: plan.clone(),
            step,
            dead: Some(facts.attempts),
            live_at: None,
            at: now.0,
        };
        let row = ReplanMove {
            generation: &facts.generation,
            from: OutboxStage::Dead,
            to: OutboxStage::Verify,
            attempts: 0,
            last_error: None,
            rev: plan.rev,
            plan,
            cipher_sha256: &facts.cipher_sha256,
            restore: None,
            was: &facts.record,
            is: &armed.text()?,
        };
        let moved = self.catalog.replan_move(&target.extent, &row, now).await?;
        Ok(if moved { "armed" } else { "changed" })
    }

    async fn undo_row(
        &self,
        target: &Target,
        facts: &ReplanFacts,
        replan: Option<Replan>,
    ) -> Result<&'static str> {
        let (Some(mut replan), Some(plan)) = (replan, &facts.plan) else {
            return Ok("not-replaced");
        };
        if replan.live_at != target.live_at {
            return Ok("another-activation");
        }
        let undone = match replan.step.clone() {
            Step::Undone(_) | Step::Live(_) if facts.safety_state != SafetyState::Held => {
                return Ok("released");
            }
            Step::Undone(next) => next,
            Step::Live(next) if next.same(plan) => {
                let now = self.clock.now();
                if !facts.repairing || facts.released_since(&replan) {
                    return Ok("released");
                }
                if facts.lease_until.is_some_and(|until| until >= now) {
                    return Ok("leased");
                }
                (replan.step, replan.at) = (Step::Undone(next.clone()), now.0);
                let row = ReplanMove {
                    generation: &facts.generation,
                    from: facts.stage,
                    to: OutboxStage::Dead,
                    attempts: replan.dead.unwrap_or(facts.attempts),
                    last_error: Some(FailClass::MissingPending.as_str()),
                    rev: replan.old.rev,
                    plan,
                    cipher_sha256: &facts.cipher_sha256,
                    restore: Some(&replan.old),
                    was: &facts.before,
                    is: &replan.text()?,
                };
                if !self.catalog.replan_move(&target.extent, &row, now).await? {
                    return Ok("changed");
                }
                next
            }
            _ => return Ok("not-replaced"),
        };
        // The recovery record last: until it is written it names the plan
        // that was undone, which was proven. A call that ends before that
        // is finished by the next one, or by `arm`.
        let (row, old) = (&target.extent, &replan.old);
        let recorded = self.record_undone(row, &facts.generation, old, &undone);
        Ok(match recorded.await? {
            true => "undone",
            false => "changed",
        })
    }
}

struct Sealed {
    cipher: Vec<u8>,
    _charge: crate::ingress::Charge,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
