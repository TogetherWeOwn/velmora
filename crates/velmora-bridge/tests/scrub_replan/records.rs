//! What the recovery records say of a plan that is replaced or put back:
//! the plan the catalogue has, also when a job or a call writes late.

use futures_util::FutureExt as _;
use tokio::sync::oneshot;
use velmora_bridge::crypto::open_manifest;
use velmora_bridge::recovery::{write_stored_plan, ArticleManifest};

use super::*;

/// The layout at the upload, and the one new records get at the repair.
pub(super) type Under = [Layout; 2];

pub(super) fn layouts() -> [Under; 4] {
    let [flat, tenant] = Layout::all();
    [
        [flat.clone(), flat.clone()],
        [tenant.clone(), tenant.clone()],
        [flat.clone(), tenant.clone()],
        [tenant, flat],
    ]
}

async fn lost_under([stored, now]: &Under, set: &[(&str, &str)], seed: u8) -> (Relayed, Obj) {
    let mut r = relayed(set).await;
    cfg_mut(&mut r.w).records = stored.clone();
    let o = r.lost_on_beta(&[("a", seed)]).await.remove(0);
    cfg_mut(&mut r.w).records = now.clone();
    (r, o)
}

pub(super) async fn dead_under(under: &Under, seed: u8) -> (Relayed, Obj) {
    let (r, o) = lost_under(under, &[("SCRUB_REPLAN_RECOVERY", "1")], seed).await;
    assert_eq!(r.finish(&o, &[0, 1]).await, "dead");
    (r, o)
}

impl Relayed {
    /// The plan in the recovery records for a Worker from before `replan`:
    /// that of the first record it finds, the layout `first` before the other.
    pub(super) fn recorded(&self, o: &Obj, first: &Layout) -> Vec<String> {
        self.recorded_in(&self.records(), o, first)
    }

    pub(super) fn recorded_in(&self, records: &Records, o: &Obj, first: &Layout) -> Vec<String> {
        let mut layouts = Layout::all();
        layouts.sort_by_key(|l| l != first);
        let mut names = layouts.iter().map(|l| l.article_key(&o.extent));
        let name = names.find(|name| records.contains_key(name)).unwrap();
        let plain = open_manifest(&self.w.bridge().kek, &name, &records[&name]).unwrap();
        let record: ArticleManifest = serde_json::from_slice(&plain).unwrap();
        ids(&record.rows(ArticleState::Posted).unwrap())
    }

    /// The records say `plan`, a catalogue rebuilt from them has it, and
    /// the object reads back through that one from the networks alone.
    pub(super) async fn recovers(&self, o: &Obj, plan: &[String], case: &str) {
        for first in Layout::all() {
            assert_eq!(self.recorded(o, &first), plan, "{case}: {first:?}");
        }
        let restored = self.restored(&self.records(), o).await;
        assert_eq!(restored, (plan.to_vec(), true), "{case}");
    }
}

/// Runs `sql` when the next recovery record of a plan is written.
fn change_at_record(bridge: &Rc<TestBridge<TcpConnector>>, sql: String) {
    let to = Rc::clone(bridge);
    let hook = move |name: &str| match is_plan_record(name) {
        true => to.catalog.sql.inner.fixture_script(&sql).unwrap(),
        false => change_at_record(&to, sql),
    };
    bridge.safety.before_put.replace(Some(Box::new(hook)));
}

/// A write of a plan record that is on its way to the store.
pub(super) struct Late {
    pub(super) held: Rc<Cell<bool>>,
    pub(super) go: oneshot::Sender<()>,
}

/// Holds the plan record write that comes after `skip` others.
pub(super) fn hold_record(r: &Relayed, skip: u32) -> Late {
    fn hold(
        bridge: &Rc<TestBridge<TcpConnector>>,
        skip: u32,
        held: Rc<Cell<bool>>,
        gate: oneshot::Receiver<()>,
    ) {
        let to = Rc::clone(bridge);
        let hook = move |name: String| {
            let found = is_plan_record(&name);
            if !found || skip > 0 {
                hold(&to, skip - u32::from(found), held, gate);
                return async {}.boxed_local();
            }
            held.set(true);
            async { gate.await.unwrap() }.boxed_local()
        };
        bridge.safety.before_put_async.replace(Some(Box::new(hook)));
    }
    let held = Rc::new(Cell::new(false));
    let (go, gate) = oneshot::channel();
    hold(&r.w.rig.bridge, skip, Rc::clone(&held), gate);
    Late { held, go }
}

#[tokio::test(flavor = "current_thread")]
async fn a_plan_the_catalogue_refused_is_in_no_recovery_record() {
    let taken = "UPDATE outbox SET lease_token = lease_token + 1";
    for under in layouts() {
        for at_record in [true, false] {
            let case = format!("{under:?}, lease lost at the record: {at_record}");
            let (r, o) = lost_under(&under, &[("SCRUB_REPLAN", "on")], 220).await;
            let old = ids(&r.w.plan(&o).await);
            match at_record {
                true => change_at_record(&r.w.rig.bridge, taken.to_owned()),
                false => change_at_swap(&r, taken),
            }
            let b = r.w.bridge();
            loop {
                r.step(&o).await;
                let swap = b.catalog.sql.before_matching.borrow().is_some();
                if !swap && b.safety.before_put.borrow().is_none() {
                    break;
                }
                r.carry(0).await;
                r.carry(1).await;
            }
            let plan = ids(&r.w.plan(&o).await);
            assert!(at_record || plan == old, "{case}: the swap was refused");
            assert_eq!(r.w.safety_state(&o).await, "held");
            r.recovers(&o, &plan, &case).await;
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_undo_cut_off_anywhere_is_finished_by_the_next_call() {
    let [flat, tenant] = Layout::all();
    let mixed = [[flat.clone(), tenant.clone()], [tenant, flat]];
    for (trip, next) in [
        (Trip::Fail, ["undo", "undone"]),
        (Trip::Lost, ["undo", "undone"]),
        (Trip::Fail, ["arm", "armed"]),
        (Trip::Lost, ["arm", "armed"]),
    ] {
        let under = &mixed[usize::from(trip == Trip::Fail)];
        let (r, o) = dead_under(under, 215).await;
        let target = [r.target(&o).await];
        let old = ids(&r.w.plan(&o).await);
        let wire = r.w.rig.trip();
        for after in 0.. {
            let case = format!("{trip:?} {after}, then {}", next[0]);
            if r.w.stage(&o).await == "dead" {
                assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
            }
            r.replaced(&o).await;
            let undo = [r.live(&o).await];
            wire.arm(after, trip);
            let said = r.admin("undo", &undo).await;
            let cut = wire.tripped();
            wire.disarm();
            if !cut {
                assert_eq!(said, ["undone"]);
                break;
            }
            if r.plan_rev(&o).await == "1" {
                let again = if next[0] == "undo" { &undo } else { &target };
                assert_eq!(r.admin(next[0], again).await, [next[1]], "{case}");
                assert_eq!(ids(&r.w.plan(&o).await), old, "{case}");
            }
            let plan = ids(&r.w.plan(&o).await);
            r.recovers(&o, &plan, &case).await;
        }
        assert_eq!(r.plan_rev(&o).await, "1");
        r.recovers(&o, &old, "no call was cut off").await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_upload_that_writes_late_leaves_the_plan_that_replaced_its_own_on_record() {
    for records in Layout::all() {
        let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
        cfg_mut(&mut r.w).records = records.clone();
        let o = r.uploaded("a", 223).await;
        let late = hold_record(&r, 0);
        let mut job = Box::pin(r.w.run(&o, OutboxStage::Post));
        assert!(!ended(job.as_mut(), || late.held.get()).await);
        r.due(&o).await;
        r.release(&o).await;
        r.lose_on_beta(std::slice::from_ref(&o)).await;
        assert_eq!(r.finish(&o, &[0, 1]).await, "done");
        assert_eq!(r.plan_rev(&o).await, "2");

        late.go.send(()).unwrap();
        job.await;
        let plan = ids(&r.w.plan(&o).await);
        r.recovers(&o, &plan, &format!("{records:?}")).await;
    }
}

/// The Worker of an upload is gone when its first plan record is on its way
/// to one layout. The next one runs with the other layout.
#[tokio::test(flavor = "current_thread")]
async fn a_first_record_that_arrives_late_in_the_other_layout_is_refused() {
    let [flat, tenant] = Layout::all();
    for (stored, now) in [(&flat, &tenant), (&tenant, &flat)] {
        for at_the_put in [false, true] {
            let case = format!("{stored:?} then {now:?}, at the put there: {at_the_put}");
            let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
            cfg_mut(&mut r.w).records = stored.clone();
            let o = r.uploaded("a", 227).await;
            let sent = hold_record(&r, 0);
            let mut job = Box::pin(r.w.run(&o, OutboxStage::Post));
            assert!(!ended(job.as_mut(), || sent.held.get()).await);
            drop(job);
            let catalogue = &r.w.bridge().catalog;
            let first = catalogue.stored_plan(&o.extent).await.unwrap();
            let row = catalogue.job_extent(&o.extent, &o.generation).await;
            let row = row.unwrap().unwrap().extent;

            cfg_mut(&mut r.w).records = now.clone();
            r.due(&o).await;
            r.release(&o).await;
            r.lose_on_beta(std::slice::from_ref(&o)).await;
            let to = Rc::clone(&r.w.rig.bridge);
            let layout = stored.clone();
            let arrives = async move || {
                let (safety, kek) = (&to.safety.inner, &to.kek);
                write_stored_plan(safety, kek, &layout, &row, &first, None).await
            };
            if at_the_put {
                before_record(&r.w.rig.bridge, stored.article_key(&o.extent), move || {
                    assert!(arrives().now_or_never().unwrap().unwrap());
                });
                assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
            } else {
                assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
                arrives().await.unwrap();
            }
            assert_eq!(r.plan_rev(&o).await, "2");
            let plan = ids(&r.w.plan(&o).await);
            r.recovers(&o, &plan, &case).await;
        }
    }
}

/// Runs `then` right before the next put of the record `name`.
fn before_record(
    bridge: &Rc<TestBridge<TcpConnector>>,
    name: String,
    then: impl FnOnce() + 'static,
) {
    let to = Rc::clone(bridge);
    let hook = move |put: &str| match put == name {
        true => then(),
        false => before_record(&to, name, then),
    };
    bridge.safety.before_put.replace(Some(Box::new(hook)));
}

#[tokio::test(flavor = "current_thread")]
async fn an_undo_that_writes_late_leaves_the_plan_released_since_on_record() {
    for (at, under) in layouts().into_iter().enumerate() {
        for (skip, again) in [(0, at % 2 == 0), (1, at % 2 == 1)] {
            let case = format!("{under:?}, write {skip}, a second undo: {again}");
            let (r, o) = dead_under(&under, 221).await;
            let target = [r.target(&o).await];
            assert_eq!(r.admin("arm", &target).await, ["armed"]);
            r.replaced(&o).await;
            let fresh = ids(&r.w.plan(&o).await);

            let live = [r.live(&o).await];
            let late = hold_record(&r, skip);
            let mut undo = Box::pin(r.admin("undo", &live));
            assert!(!ended(undo.as_mut(), || late.held.get()).await, "{case}");
            assert_eq!(r.plan_rev(&o).await, "1");
            if again {
                assert_eq!(r.admin("undo", &live).await, ["undone"]);
            }
            assert_eq!(r.admin("arm", &target).await, ["armed"]);
            assert_eq!(r.finish(&o, &[0, 1]).await, "done");
            assert_eq!(r.w.safety_state(&o).await, "released");
            assert_eq!(ids(&r.w.plan(&o).await), fresh);

            late.go.send(()).unwrap();
            let said = undo.await;
            r.recovers(&o, &fresh, &case).await;
            assert_eq!(said, ["changed"], "{case}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_job_that_writes_late_leaves_the_plan_put_back_since_on_record() {
    for under in layouts() {
        for skip in [0, 1] {
            let case = format!("{under:?}, write {skip}");
            let (r, o) = dead_under(&under, 222).await;
            let target = [r.target(&o).await];
            let old = ids(&r.w.plan(&o).await);
            assert_eq!(r.admin("arm", &target).await, ["armed"]);

            let late = hold_record(&r, skip);
            let job = loop {
                let mut job = Box::pin(r.step(&o));
                if !ended(job.as_mut(), || late.held.get()).await {
                    break job;
                }
                r.carry(0).await;
                r.carry(1).await;
            };
            r.replaced(&o).await;
            assert_eq!(r.admin("undo", &[r.live(&o).await]).await, ["undone"]);

            late.go.send(()).unwrap();
            job.await;
            assert_eq!(r.w.stage(&o).await, "dead");
            assert_eq!(ids(&r.w.plan(&o).await), old, "{case}");
            r.recovers(&o, &old, &case).await;
        }
    }
}

/// The undo, or the job right after the swap, waits at each of its calls to
/// the catalogue and the stores in turn, while others change the plan.
#[tokio::test(flavor = "current_thread")]
async fn a_call_overtaken_anywhere_leaves_the_plan_of_the_others_on_record() {
    let [flat, tenant] = Layout::all();
    for (undo, under) in [
        (true, [flat.clone(), tenant.clone()]),
        (false, [tenant, flat]),
    ] {
        let (r, o) = dead_under(&under, 225).await;
        let target = [r.target(&o).await];
        for at in 0.. {
            let case = format!("undo: {undo}, waits at call {at}");
            assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
            while r.plan_rev(&o).await == "1" {
                r.step(&o).await;
                r.carry(0).await;
                r.carry(1).await;
            }
            if undo {
                r.replaced(&o).await;
            }
            r.due(&o).await;
            let live = [r.live(&o).await];
            let wire = r.w.rig.trip();
            let mut late = Box::pin(async {
                match undo {
                    true => drop(r.admin("undo", &live).await),
                    false => drop(r.job(&o).await),
                }
            });
            wire.arm(at, Trip::Stall);
            if ended(late.as_mut(), || wire.tripped()).await {
                assert!(at > 5, "{case}: there are more calls");
                break;
            }
            r.due(&o).await;
            assert_eq!(r.admin("undo", &live).await, ["undone"], "{case}");
            if undo {
                assert_eq!(r.admin("arm", &target).await, ["armed"], "{case}");
                r.replaced(&o).await;
            }
            let plan = ids(&r.w.plan(&o).await);
            wire.release();
            late.await;
            assert_eq!(ids(&r.w.plan(&o).await), plan, "{case}");
            r.recovers(&o, &plan, &case).await;
            if undo {
                let undone = r.admin("undo", &[r.live(&o).await]).await;
                assert_eq!(undone, ["undone"], "{case}");
            }
        }
    }
}

/// Another call stores the plan record between the look at it and the put,
/// `times` times.
fn outrun(bridge: &Rc<TestBridge<TcpConnector>>, times: u32) {
    let to = Rc::clone(bridge);
    let hook = move |name: &str| {
        let found = is_plan_record(name);
        if found {
            assert!(to.safety.inner.corrupt(name, |b| b.push(0)));
        }
        let left = times - u32::from(found);
        if left > 0 {
            outrun(&to, left);
        }
    };
    bridge.safety.before_put.replace(Some(Box::new(hook)));
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_that_others_write_too_is_written_again_and_else_by_the_next_job() {
    for (times, stage) in [(1, "verify"), (3, "verify"), (4, "post")] {
        let (r, o) = lost_under(&layouts()[0], &[("SCRUB_REPLAN", "on")], 224).await;
        while r.w.stage(&o).await != "post" {
            assert_eq!(r.w.stage(&o).await, "verify");
            r.step(&o).await;
            r.carry(0).await;
            r.carry(1).await;
        }
        outrun(&r.w.rig.bridge, times);
        assert_eq!(r.step(&o).await, stage, "outrun {times} times");
        assert!(r.w.has_safety(&o));
        if stage == "post" {
            assert_eq!(r.outbox(&o, "last_error").await, "blob-error");
            assert_eq!(r.step(&o).await, "verify");
        }
        let plan = ids(&r.w.plan(&o).await);
        assert_eq!(r.plan_rev(&o).await, "2");
        r.recovers(&o, &plan, "written in the end").await;
    }
}

impl Relayed {
    /// Runs `call` until it has stored the plan the catalogue has by then
    /// in one of the two layouts, where its Worker is gone. The record in
    /// the other one opens and still says `before`.
    async fn cut_between_layouts(&self, o: &Obj, call: impl Future, before: &[String]) {
        let second = hold_record(self, 1);
        let mut call = Box::pin(call);
        assert!(!ended(call.as_mut(), || second.held.get()).await);
        drop(call);
        let mut said = Vec::new();
        for layout in Layout::all() {
            let mut alone = self.records();
            assert!(alone.remove(&layout.article_key(&o.extent)).is_some());
            let other = self.rebuilt(&alone).await;
            let plan = other.bridge.catalog.articles(&o.extent).await.unwrap();
            said.push(ids(&plan));
        }
        let plan = ids(&self.w.plan(o).await);
        assert!(said.contains(&plan) && said.contains(&before.to_vec()));
    }

    /// Runs the row until the fresh plan is its plan and on no record.
    pub(super) async fn swapped(&self, o: &Obj) {
        while self.plan_rev(o).await == "1" {
            let stage = self.step(o).await;
            assert!(stage == "verify" || stage == "post", "{stage}");
            self.carry(0).await;
            self.carry(1).await;
        }
        assert_eq!(self.w.stage(o).await, "post");
        self.due(o).await;
    }
}

/// The catalogue and every safety copy are lost between the two puts of a
/// plan's record, and the networks have the articles of that plan only.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_stored_in_one_of_two_layouts_is_the_one_a_rebuild_reads() {
    let mut wrong = Vec::new();
    for [stored, now] in layouts() {
        let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
        cfg_mut(&mut r.w).records = stored.clone();
        let o = r.uploaded("a", 243).await;
        r.recorded_twice(&o, &stored).await;
        r.release(&o).await;
        r.lose_on_beta(std::slice::from_ref(&o)).await;
        cfg_mut(&mut r.w).records = now.clone();
        assert_eq!(r.finish(&o, &[0, 1]).await, "dead");
        let target = [r.target(&o).await];
        let old = ids(&r.w.plan(&o).await);
        let mut rebuilt_to = async |plan: &[String], lost: &[String], step: &str| {
            r.serve(plan, lost).await;
            let restored = r.restored(&r.records(), &o).await;
            if restored != (plan.to_vec(), true) {
                let case = format!("{step}: uploaded under {stored:?}, now {now:?}");
                wrong.push(format!("{case}: reads back: {}", restored.1));
            }
            r.serve(lost, &[]).await;
            r.w.servers[1].hide(&old[0]).await;
        };

        assert_eq!(r.admin("arm", &target).await, ["armed"]);
        r.swapped(&o).await;
        let fresh = ids(&r.w.plan(&o).await);
        r.cut_between_layouts(&o, r.job(&o), &old).await;
        rebuilt_to(&fresh, &old, "replaced").await;

        r.replaced(&o).await;
        let live = [r.live(&o).await];
        r.cut_between_layouts(&o, r.admin("undo", &live), &fresh)
            .await;
        rebuilt_to(&old, &fresh, "undone").await;

        assert_eq!(r.admin("undo", &live).await, ["undone"]);
        assert_eq!(r.admin("arm", &target).await, ["armed"]);
        r.swapped(&o).await;
        assert_eq!(ids(&r.w.plan(&o).await), fresh);
        r.cut_between_layouts(&o, r.job(&o), &old).await;
        rebuilt_to(&fresh, &old, "replaced again").await;
    }
    assert!(wrong.is_empty(), "{} cases: {wrong:#?}", wrong.len());
}
