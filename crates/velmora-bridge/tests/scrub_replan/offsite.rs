//! The recovery copy after a plan was replaced: what a catalogue rebuilt
//! from the records of the other store alone has and reads.

use tokio::sync::oneshot;
use velmora_bridge::config::Maintenance;
use velmora_bridge::copy::{plan_hint, Copier, PASS_INTERVAL_MS, WALK_INTERVAL_MS};
use velmora_bridge::remote::{
    md5_hex, HttpRequest, HttpResponse, HttpSend, RemoteConfig, S3Remote, TransportError,
};
use velmora_bridge::testkit::FakeJobs;

use super::records::{dead_under, layouts, Late, Under};
use super::*;

const PREFIX: &str = "drill-1/";

/// The other store, in memory.
#[derive(Default)]
struct OffSite {
    records: RefCell<Records>,
    gate: RefCell<Option<Gate>>,
    /// The late put is stored and its sender still waits.
    unanswered: Cell<bool>,
}

/// A put of a plan that is on its way to the other store.
struct Gate {
    skip: u32,
    held: Rc<Cell<bool>>,
    open: oneshot::Receiver<()>,
    /// Whether a sender still waits for the answer, or is gone by then.
    answered: bool,
}

impl HttpSend for &OffSite {
    async fn send(
        &self,
        request: &HttpRequest,
    ) -> std::result::Result<HttpResponse, TransportError> {
        let target = request.url.strip_prefix("https://e2.test/records").unwrap();
        let (status, headers, body) = match (request.method, target.split_once('?')) {
            ("GET", Some((_, query))) => (200, vec![], self.list(query).into_bytes()),
            ("PUT", None) => {
                let name = target[1..].strip_prefix(PREFIX).unwrap().to_owned();
                let late = self.waits(&name);
                let answered = match late {
                    Some(late) => {
                        late.open.await.unwrap();
                        late.answered
                    }
                    None => true,
                };
                self.records.borrow_mut().insert(name, request.body.clone());
                if !answered {
                    self.unanswered.set(true);
                    std::future::pending::<()>().await;
                }
                (200, vec![], vec![])
            }
            ("HEAD", None) => match self
                .records
                .borrow()
                .get(target[1..].strip_prefix(PREFIX).unwrap())
            {
                None => (404, vec![], vec![]),
                Some(bytes) => {
                    let etag = format!("\"{}\"", md5_hex(bytes));
                    let size = bytes.len().to_string();
                    let fields = [("content-length", size), ("etag", etag)];
                    (200, fields.map(|(k, v)| (k.into(), v)).into(), vec![])
                }
            },
            other => panic!("{other:?} sent to the recovery store"),
        };
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn pause(&self, _: u64) {}
}

impl OffSite {
    #[expect(clippy::disallowed_methods)]
    fn list(&self, query: &str) -> String {
        let field = |name: &str| {
            let mut fields = query.split('&').filter_map(|f| f.split_once('='));
            let found = fields.find(|(k, _)| *k == name)?.1;
            Some(found.replace("%2F", "/").replace("%60", "`"))
        };
        let own = |name: &str| field(name).map(|v| v.strip_prefix(PREFIX).unwrap().to_owned());
        let (prefix, after) = (
            own("prefix").unwrap(),
            own("start-after").unwrap_or_default(),
        );
        let most: usize = field("max-keys").unwrap().parse().unwrap();
        let records = self.records.borrow();
        let listed = records
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix) && **k > after);
        let listed: Vec<_> = listed.collect();
        assert!(listed.len() <= most, "one page is enough here");
        let rows = listed.into_iter().map(|(name, bytes)| {
            let (md5, size) = (md5_hex(bytes), bytes.len());
            format!("<Contents><Key>{PREFIX}{name}</Key><ETag>&quot;{md5}&quot;</ETag><Size>{size}</Size></Contents>")
        });
        let rows: String = rows.collect();
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{rows}</ListBucketResult>")
    }

    fn records(&self) -> Records {
        self.records.borrow().clone()
    }

    /// The put of a plan that comes after `skip` others waits on its way,
    /// and its sender gets no answer unless `answered`.
    fn hold(&self, skip: u32, answered: bool) -> Late {
        let held = Rc::new(Cell::new(false));
        let (go, open) = oneshot::channel();
        self.gate.replace(Some(Gate {
            skip,
            held: Rc::clone(&held),
            open,
            answered,
        }));
        Late { held, go }
    }

    fn waits(&self, name: &str) -> Option<Gate> {
        let mut gate = self.gate.borrow_mut();
        let next = gate.as_mut().filter(|_| is_plan_record(name))?;
        if next.skip > 0 {
            next.skip -= 1;
            return None;
        }
        next.held.set(true);
        gate.take()
    }

    /// Runs `job` until its put of a plan is on its way, as in `hold`, then
    /// `change` to its end, and then the put arrives. A job whose Worker is
    /// gone by then is delivered again.
    async fn overtaken(
        &self,
        r: &Relayed,
        job: Job,
        skip: u32,
        answered: bool,
        change: impl Future,
    ) {
        let late = self.hold(skip, answered);
        let mut stale = Box::pin(self.run(r, job.clone()));
        assert!(!ended(stale.as_mut(), || late.held.get()).await);
        change.await;
        self.unanswered.set(false);
        late.go.send(()).unwrap();
        let ends = ended(stale.as_mut(), || self.unanswered.get()).await;
        assert_eq!(ends, answered);
        drop(stale);
        if !answered {
            self.run(r, job).await;
        }
    }

    /// Whether the plans of `o` over there are the records of here.
    fn equal(&self, r: &Relayed, o: &Obj) -> bool {
        let (here, there) = (r.records(), self.records());
        let mut names = Layout::all().map(|l| l.article_key(&o.extent)).into_iter();
        names.all(|name| here.get(&name) == there.get(&name))
    }

    /// The plans sent before never arrived.
    fn lose_plans(&self) {
        self.records.borrow_mut().retain(|n, _| !is_plan_record(n));
    }

    /// Runs `job` of the recovery copy and the ones it sends, all to their
    /// end. The records that were sent.
    async fn run(&self, r: &Relayed, job: Job) -> u64 {
        let (copied, unreadable) = self.counted(r, job).await;
        assert_eq!(unreadable, 0);
        copied
    }

    /// `run`, and how many records of here did not open.
    async fn counted(&self, r: &Relayed, job: Job) -> (u64, u64) {
        let vars = |name: &str| {
            let value = match name {
                "RECOVERY_COPY" => "on",
                "E2_ENDPOINT" => "https://e2.test",
                "E2_REGION" => "us-west-1",
                "E2_BUCKET" => "records",
                "RECOVERY_PREFIX" => PREFIX,
                "E2_ACCESS_KEY" => "AKTESTTESTTESTTEST00",
                "E2_SECRET_KEY" => "synthetic-secret-for-a-test-only-0000000",
                _ => return None,
            };
            Some(value.to_owned())
        };
        let remote = S3Remote::new(RemoteConfig::from_vars(vars).unwrap().unwrap(), self);
        let (b, jobs) = (r.w.bridge(), FakeJobs::new());
        let copier = Copier {
            safety: &b.safety.inner,
            kek: &b.kek,
            clock: &b.clock,
            remote: &remote,
            maintenance: Maintenance::Off,
        };
        let (mut next, mut copied, mut unreadable) = (Some(job), 0, 0);
        while let Some(job) = next {
            let Job::RecoveryCopy { pass, cursor, .. } = job else {
                panic!("{job:?}");
            };
            let (outcome, counts, why) = copier.run_job(&jobs, pass, &cursor).await;
            assert_eq!((outcome, why), (JobOutcome::Ack, None));
            let counts = counts.unwrap();
            assert!(counts.clean(), "{counts:?}");
            copied += counts.copied;
            unreadable += counts.source_unreadable;
            next = jobs.take().pop().map(|sent| sent.job);
        }
        (copied, unreadable)
    }

    async fn pass(&self, r: &Relayed) -> u64 {
        self.run(r, pass(r)).await
    }
}

/// The first job of a pass that starts now.
fn pass(r: &Relayed) -> Job {
    Job::RecoveryCopy {
        v: JOB_VERSION,
        pass: r.w.bridge().clock.now(),
        cursor: String::new(),
    }
}

/// The hint of the row's `post` job.
fn hint(r: &Relayed, o: &Obj) -> Job {
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: o.extent.clone(),
        generation: o.generation.clone(),
        stage: OutboxStage::Post,
    };
    let now = r.w.bridge().clock.now();
    plan_hint(&job, &JobOutcome::Ack, now).unwrap()
}

/// An object whose records are all in the copy, with a loss that needs a
/// fresh plan. `both`: its plan is on record in both layouts, as after the
/// setting was changed between two of its `post` jobs.
async fn copied([stored, now]: &Under, both: bool, seed: u8) -> (Relayed, Obj, OffSite) {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    cfg_mut(&mut r.w).records = stored.clone();
    let o = r.uploaded("a", seed).await;
    if both {
        r.recorded_twice(&o, stored).await;
    }
    r.release(&o).await;
    let plans = Layout::all().map(|l| r.records().contains_key(&l.article_key(&o.extent)));
    assert_eq!(plans.iter().filter(|p| **p).count(), 1 + usize::from(both));
    r.lose_on_beta(std::slice::from_ref(&o)).await;
    cfg_mut(&mut r.w).records = now.clone();
    let store = OffSite::default();
    store.pass(&r).await;
    (r, o, store)
}

/// Every network loses the articles `old`.
async fn gone(r: &Relayed, old: &[String]) {
    for server in &r.w.servers {
        for id in old {
            server.hide(id).await;
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_delivered_hint_brings_a_replaced_plan_to_the_copy_in_every_layout() {
    for under in layouts() {
        for both in [false, true] {
            let case = format!("{under:?}, both on record: {both}");
            let (r, o, store) = copied(&under, both, 240).await;
            let (old, all) = (ids(&r.w.plan(&o).await), ids(&r.w.all_articles(&o).await));
            let before = r.restored(&store.records(), &o).await;
            assert_eq!(before, (old.clone(), true), "{case}");
            r.replaced(&o).await;
            let fresh = ids(&r.w.plan(&o).await);
            let sent = hint(&r, &o);
            gone(&r, &all).await;
            let before = r.restored(&store.records(), &o).await;
            assert_eq!(before, (old, false), "{case}");

            store.run(&r, sent.clone()).await;
            let after = r.restored(&store.records(), &o).await;
            assert_eq!(after, (fresh.clone(), true), "{case}");
            assert_eq!(store.run(&r, sent).await, 0, "{case}: it is there");
            assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
            r.recovers(&o, &fresh, &case).await;
        }
    }
}

/// No pass of the copy sends the plan again before the walk of the next day.
#[tokio::test(flavor = "current_thread")]
async fn a_lost_hint_leaves_a_replaced_plan_to_the_walk() {
    for under in layouts() {
        let case = format!("{under:?}");
        let (r, o, store) = copied(&under, true, 241).await;
        let (old, all) = (ids(&r.w.plan(&o).await), ids(&r.w.all_articles(&o).await));
        let walked = r.w.bridge().clock.now();
        r.replaced(&o).await;
        let fresh = ids(&r.w.plan(&o).await);
        assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
        gone(&r, &all).await;
        let clock = &r.w.bridge().clock;
        let last = WALK_INTERVAL_MS / PASS_INTERVAL_MS;
        assert!(clock.now().0 < walked.0 + WALK_INTERVAL_MS, "{case}");
        for pass in 1..last {
            clock.set(UnixMs(walked.0 + pass * PASS_INTERVAL_MS));
            assert_eq!(store.pass(&r).await, 0, "{case}: pass {pass}");
        }
        let before = r.restored(&store.records(), &o).await;
        assert_eq!(before, (old, false), "{case}");
        clock.set(UnixMs(walked.0 + WALK_INTERVAL_MS));
        store.pass(&r).await;
        let after = r.restored(&store.records(), &o).await;
        assert_eq!(after, (fresh.clone(), true), "{case}");
        assert_eq!(store.run(&r, hint(&r, &o)).await, 0, "{case}");
        r.recovers(&o, &fresh, &case).await;
    }
}

/// An undo sends no hint. The copy has the plan that was undone until the
/// walk, and the object reads back through either.
#[tokio::test(flavor = "current_thread")]
async fn a_replacement_that_is_taken_back_reads_from_the_copy_all_the_way() {
    for under in layouts() {
        let case = format!("{under:?}");
        let (mut r, o) = dead_under(&under, 242).await;
        let store = OffSite::default();
        store.pass(&r).await;
        let old = ids(&r.w.plan(&o).await);
        let target = [r.target(&o).await];
        assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
        r.replaced(&o).await;
        let fresh = ids(&r.w.plan(&o).await);
        store.run(&r, hint(&r, &o)).await;
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (fresh.clone(), true), "{case}: live");

        let undo = [r.live(&o).await];
        r.switch(&[]);
        assert_eq!(r.admin("undo", &undo).await, ["undone"], "{case}");
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (fresh.clone(), true), "{case}: undone");
        r.w.advance_secs(DAY_SECS);
        store.pass(&r).await;
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (old, true), "{case}: undone, and walked");

        r.switch(&[("SCRUB_REPLAN_RECOVERY", "1")]);
        assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
        r.replaced(&o).await;
        assert_eq!(ids(&r.w.plan(&o).await), fresh, "{case}");
        store.run(&r, hint(&r, &o)).await;
        let copy = r.restored(&store.records(), &o).await;
        assert_eq!(copy, (fresh, true), "{case}: live again");
    }
}

/// The jobs that may read a plan too early: a hint, and a pass that walks.
fn jobs(r: &Relayed, o: &Obj) -> [(&'static str, Job); 2] {
    [("hint", hint(r, o)), ("walk", pass(r))]
}

/// A job of the copy has read the plan just before the record of the
/// replacement is stored. That one goes over in full, and then the put of
/// the first job arrives.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_sent_late_does_not_stay_over_the_one_that_replaced_it() {
    let mut wrong = Vec::new();
    for under in layouts() {
        for (both, skip, by, answered) in [
            (false, 0, 0, true),
            (false, 0, 1, true),
            (true, 0, 0, true),
            (true, 1, 0, true),
            (true, 0, 1, true),
            (true, 1, 1, true),
            (true, 0, 0, false),
            (true, 1, 1, false),
        ] {
            let (r, o, store) = copied(&under, both, 245).await;
            let old = ids(&r.w.plan(&o).await);
            r.w.advance_secs(DAY_SECS);
            store.lose_plans();
            r.swapped(&o).await;
            let fresh = ids(&r.w.plan(&o).await);
            let (by, job) = jobs(&r, &o)[by].clone();
            let case = format!("{under:?}, both: {both}, {by} {skip}, answered: {answered}");
            let replaced = async {
                r.replaced(&o).await;
                store.run(&r, hint(&r, &o)).await;
                r.serve(&fresh, &old).await;
                let copy = r.restored(&store.records(), &o).await;
                assert_eq!(copy, (fresh.clone(), true), "{case}: delivered");
            };
            store.overtaken(&r, job, skip, answered, replaced).await;
            let copy = r.restored(&store.records(), &o).await;
            if copy != (fresh, true) || !store.equal(&r, &o) {
                wrong.push(format!("{case}: reads back: {}", copy.1));
            }
        }
    }
    assert!(wrong.is_empty(), "{} cases: {wrong:#?}", wrong.len());
}

/// The same around an undo, which only the walk brings over, and around the
/// replacement that goes live again after it.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_sent_late_does_not_stay_over_the_one_an_undo_put_back() {
    let mut wrong = Vec::new();
    for under in layouts() {
        for (skip, by) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            let (r, o) = dead_under(&under, 246).await;
            let store = OffSite::default();
            store.pass(&r).await;
            let old = ids(&r.w.plan(&o).await);
            let target = [r.target(&o).await];
            assert_eq!(r.admin("arm", &target).await, ["armed"]);
            r.replaced(&o).await;
            let fresh = ids(&r.w.plan(&o).await);
            let live = [r.live(&o).await];
            r.w.advance_secs(DAY_SECS);

            let (name, job) = jobs(&r, &o)[by].clone();
            let case = format!("{under:?}, {name} {skip}");
            let undone = async {
                assert_eq!(r.admin("undo", &live).await, ["undone"]);
                store.pass(&r).await;
                r.serve(&old, &fresh).await;
                let copy = r.restored(&store.records(), &o).await;
                assert_eq!(copy, (old.clone(), true), "{case}: undone");
            };
            store.overtaken(&r, job, skip, true, undone).await;
            let copy = r.restored(&store.records(), &o).await;
            if copy != (old.clone(), true) || !store.equal(&r, &o) {
                wrong.push(format!("{case}, undone: reads back: {}", copy.1));
            }

            r.serve(&fresh, &old[..1]).await;
            r.w.servers[0].unhide(&old[0]).await;
            r.w.advance_secs(DAY_SECS);
            store.lose_plans();
            assert_eq!(r.admin("arm", &target).await, ["armed"]);
            r.swapped(&o).await;
            let (_, job) = jobs(&r, &o)[by].clone();
            let again = async {
                r.replaced(&o).await;
                store.run(&r, hint(&r, &o)).await;
                r.serve(&fresh, &old).await;
            };
            store.overtaken(&r, job, skip, true, again).await;
            let copy = r.restored(&store.records(), &o).await;
            if copy != (fresh, true) || !store.equal(&r, &o) {
                wrong.push(format!("{case}, live again: reads back: {}", copy.1));
            }
        }
    }
    assert!(wrong.is_empty(), "{} cases: {wrong:#?}", wrong.len());
}

/// The record of `o` under `layout` in the safety store no longer opens.
fn damage(r: &Relayed, o: &Obj, layout: &Layout) {
    let flip = |bytes: &mut Vec<u8>| *bytes.last_mut().unwrap() ^= 1;
    let name = layout.article_key(&o.extent);
    assert!(r.w.bridge().safety.inner.corrupt(&name, flip));
}

/// Whether the copy has `plan` for every reader, and reads back through it.
async fn gives(r: &Relayed, store: &OffSite, o: &Obj, plan: &[String]) -> bool {
    let records = store.records();
    let firsts = Layout::all().map(|first| r.recorded_in(&records, o, &first));
    let restored = r.restored(&records, o).await;
    firsts.iter().all(|found| found == plan) && restored == (plan.to_vec(), true)
}

/// A record is damaged after a plan was replaced or put back and before
/// the copy has it. A rebuild from the records of here then takes the plan
/// of the other layout, and so does one from the copy.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_whose_record_is_damaged_here_reads_the_same_from_the_copy() {
    let mut wrong = Vec::new();
    for under in layouts() {
        for damaged in Layout::all() {
            for (both, by) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
                let (r, o, store) = copied(&under, both, 247).await;
                let old = ids(&r.w.plan(&o).await);
                r.replaced(&o).await;
                let fresh = ids(&r.w.plan(&o).await);
                damage(&r, &o, &damaged);
                r.w.advance_secs(DAY_SECS);
                r.serve(&fresh, &old).await;
                let (name, job) = jobs(&r, &o)[by].clone();
                let case = format!("{under:?}, {damaged:?}, both: {both}, {name}");
                let here = r.restored(&r.records(), &o).await;
                assert_eq!(here, (fresh.clone(), true), "{case}: here");

                let (_, unreadable) = store.counted(&r, job).await;
                assert!(unreadable > 0, "{case}: the damage is counted");
                if !gives(&r, &store, &o, &fresh).await {
                    wrong.push(case);
                }
            }

            let (r, o) = dead_under(&under, 248).await;
            let store = OffSite::default();
            let old = ids(&r.w.plan(&o).await);
            assert_eq!(r.admin("arm", &[r.target(&o).await]).await, ["armed"]);
            r.replaced(&o).await;
            store.pass(&r).await;
            let fresh = ids(&r.w.plan(&o).await);
            assert_eq!(r.admin("undo", &[r.live(&o).await]).await, ["undone"]);
            damage(&r, &o, &damaged);
            r.w.advance_secs(DAY_SECS);
            r.serve(&old, &fresh).await;
            store.counted(&r, pass(&r)).await;
            if !gives(&r, &store, &o, &old).await {
                wrong.push(format!("{under:?}, {damaged:?}, undone"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} cases: {wrong:#?}", wrong.len());
}

/// A job of the copy found the flat record damaged and sends the tenant
/// one in its place. The plan is replaced before that put arrives.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_sent_for_a_damaged_record_does_not_stay_over_the_next_one() {
    for under in layouts() {
        for by in [0, 1] {
            let (r, o, store) = copied(&under, true, 249).await;
            let old = ids(&r.w.plan(&o).await);
            r.swapped(&o).await;
            let fresh = ids(&r.w.plan(&o).await);
            damage(&r, &o, &Layout::flat());
            r.w.advance_secs(DAY_SECS);
            store.lose_plans();
            let (name, job) = jobs(&r, &o)[by].clone();
            let case = format!("{under:?}, {name}");

            let late = store.hold(0, true);
            let mut stale = Box::pin(store.counted(&r, job));
            assert!(!ended(stale.as_mut(), || late.held.get()).await, "{case}");
            r.replaced(&o).await;
            store.run(&r, hint(&r, &o)).await;
            late.go.send(()).unwrap();
            stale.await;
            r.serve(&fresh, &old).await;
            let copy = r.restored(&store.records(), &o).await;
            assert_eq!(copy, (fresh, true), "{case}");
            assert!(store.equal(&r, &o), "{case}");
        }
    }
}
