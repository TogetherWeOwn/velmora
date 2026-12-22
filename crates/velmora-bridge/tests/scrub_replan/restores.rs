//! A catalogue restored from before a plan was replaced, beside the recovery
//! records of after it (ops/README.md, "Restore"): what its jobs and an
//! operator do next leaves the newer plan where a rebuild finds it.

use super::records::{dead_under, hold_record, layouts};
use super::*;
use crate::intent_support::{restore_from, rollback, snapshot};

impl Relayed {
    /// Keeps the catalogue as it is now. The restore point of that copy.
    fn save(&self) -> i64 {
        snapshot(&self.w.rig);
        self.w.bridge().clock.now().0
    }

    /// The catalogue is lost: the kept copy, and a replay from `since` on.
    async fn restore(&mut self, since: i64) {
        rollback(&self.w.rig);
        restore_from(&mut self.w.rig, since).await;
    }

    /// Uploads an object, keeps the catalogue while the first post job has
    /// its plan and has sent nothing, and goes on to the replaced plan.
    async fn saved_before_the_post(&mut self, stored: &Layout, seed: u8) -> (Obj, i64) {
        cfg_mut(&mut self.w).records = stored.clone();
        let o = self.uploaded("a", seed).await;
        let first = hold_record(self, 0);
        let mut job = Box::pin(self.w.run(&o, OutboxStage::Post));
        assert!(!ended(job.as_mut(), || first.held.get()).await);
        let saved = self.save();
        first.go.send(()).unwrap();
        job.await;
        self.release(&o).await;
        self.lose_on_beta(std::slice::from_ref(&o)).await;
        self.replaced(&o).await;
        (o, saved)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_post_job_of_a_restored_catalogue_goes_on_with_the_plan_on_record() {
    for (at, [stored, now]) in layouts().into_iter().enumerate() {
        let released = at > 1;
        let case = format!("{stored:?} then {now:?}, released: {released}");
        let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
        let (o, saved) = r.saved_before_the_post(&stored, 230).await;
        if released {
            assert_eq!(r.finish(&o, &[0, 1]).await, "done");
        }
        let fresh = ids(&r.w.plan(&o).await);
        let posted = r.relay.posted_count().await;

        cfg_mut(&mut r.w).records = now;
        r.switch(&[]);
        r.restore(if at % 2 == 0 { 0 } else { saved }).await;
        assert_eq!(r.w.stage(&o).await, "post");
        assert_eq!(r.plan_rev(&o).await, "1");
        assert!(r.w.has_safety(&o));
        while r.w.stage(&o).await == "post" {
            r.step(&o).await;
            assert_eq!(r.rebuilt_plan(&o).await, fresh, "{case}: on record");
        }
        assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
        assert_eq!(ids(&r.w.plan(&o).await), fresh, "{case}");
        assert_eq!(r.relay.posted_count().await, posted, "nothing sent again");
        r.recovers(&o, &fresh, &case).await;
    }
}

/// An undo is sent again to a catalogue restored from right after it. The
/// plan went live again and was released since: its record is all there is.
#[tokio::test(flavor = "current_thread")]
async fn an_undo_sent_again_after_a_restore_leaves_the_released_plan_on_record() {
    let (mut r, o) = dead_under(&layouts()[0], 231).await;
    let target = [r.target(&o).await];
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    r.replaced(&o).await;
    let undo = [r.live(&o).await];
    assert_eq!(r.admin("undo", &undo).await, ["undone"]);
    r.save();
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    assert_eq!(r.finish(&o, &[0, 1]).await, "done");
    let fresh = ids(&r.w.plan(&o).await);
    // An eviction takes the released copy.
    assert!(r.w.bridge().safety.lose(&o.extent.safety_key()));

    r.restore(0).await;
    assert_eq!(r.plan_rev(&o).await, "1");
    let said = r.admin("undo", &undo).await;
    r.recovers(&o, &fresh, "released since").await;
    assert_eq!(said, ["released"]);
}
