//! A catalogue restored from before a plan was replaced, beside the recovery
//! records of after it (ops/README.md, "Restore"): what its jobs and an
//! operator do next leaves the newer plan where a rebuild finds it.

use velmora_bridge::recovery::write_stored_plan;
use velmora_bridge::replan::Replan;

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
        let old = r.w.bridge().catalog.stored_plan(&o.extent).await;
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
        let kept = "SELECT v FROM scan_cursors WHERE k = 'replan:' || ?1 || ':1'";
        let kept = r.w.scalar(kept, &o.extent).await;
        let kept: Replan = serde_json::from_str(&kept).unwrap();
        assert_eq!(Some(kept.old.packed), old.unwrap().packed, "{case}");
        r.recovers(&o, &fresh, &case).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_restored_job_cut_off_at_any_call_leaves_the_newer_plan_on_record() {
    for trip in [Trip::Stall, Trip::Lost] {
        let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
        let (o, saved) = r.saved_before_the_post(&Layout::flat(), 232).await;
        let fresh = ids(&r.w.plan(&o).await);
        let posted = r.relay.posted_count().await;
        r.restore(saved).await;
        let (mut cuts, mut after) = (0, 0);
        while r.w.stage(&o).await == "post" {
            r.change("UPDATE outbox SET attempts = 0");
            r.due(&o).await;
            after = match run_until_cut(&r, &o, after, trip).await {
                true => 0,
                false => after + 1,
            };
            cuts += u32::from(after > 0);
            assert!(cuts < 500, "the job does not end");
            assert_eq!(r.rebuilt_plan(&o).await, fresh, "{trip:?}: {cuts}");
        }
        assert!(cuts > 10, "{trip:?}: the job was cut off {cuts} times");
        assert_eq!(r.finish(&o, &[0, 1]).await, "done");
        assert_eq!(ids(&r.w.plan(&o).await), fresh);
        assert_eq!(r.relay.posted_count().await, posted);
    }
}

/// The catalogue is lost while the job after the swap has stored the record
/// in one of the two layouts. New records may get the other one since.
#[tokio::test(flavor = "current_thread")]
async fn a_replacement_recorded_in_one_layout_only_is_found_from_the_other() {
    for (at, [stored, now]) in layouts().into_iter().enumerate() {
        for after in &Layout::all() {
            let case = format!("{stored:?}, {now:?}, then {after:?}");
            let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
            cfg_mut(&mut r.w).records = stored.clone();
            let o = r.uploaded("a", 237).await;
            let first = hold_record(&r, 0);
            let mut job = Box::pin(r.w.run(&o, OutboxStage::Post));
            assert!(!ended(job.as_mut(), || first.held.get()).await);
            let saved = r.save();
            first.go.send(()).unwrap();
            job.await;
            r.release(&o).await;
            r.lose_on_beta(std::slice::from_ref(&o)).await;
            cfg_mut(&mut r.w).records = now.clone();
            while r.w.stage(&o).await != "post" {
                r.step(&o).await;
                r.carry(0).await;
                r.carry(1).await;
            }
            let fresh = ids(&r.w.plan(&o).await);
            let second = hold_record(&r, 1);
            r.due(&o).await;
            let mut job = Box::pin(r.job(&o));
            assert!(!ended(job.as_mut(), || second.held.get()).await);
            drop(job);

            cfg_mut(&mut r.w).records = after.clone();
            r.restore(if at % 2 == 0 { 0 } else { saved }).await;
            assert_eq!(r.plan_rev(&o).await, "1");
            assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
            assert_eq!(ids(&r.w.plan(&o).await), fresh, "{case}");
            r.recovers(&o, &fresh, &case).await;
        }
    }
}

/// The plan taken from the record is the newest, one or two replacements
/// on. The restored catalogue has no loss to put the older one back for.
#[tokio::test(flavor = "current_thread")]
async fn a_plan_taken_from_the_record_is_not_undone() {
    for (rev, outcome) in [("2", "released"), ("3", "another-plan")] {
        let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
        let (o, saved) = r.saved_before_the_post(&Layout::flat(), 238).await;
        if rev == "3" {
            assert_eq!(r.finish(&o, &[0, 1]).await, "done");
            r.w.align_clocks(&o).await;
            r.lose_on_beta(std::slice::from_ref(&o)).await;
            while r.plan_rev(&o).await != rev || r.w.stage(&o).await != "verify" {
                r.step(&o).await;
                r.carry(0).await;
                r.carry(1).await;
            }
        }
        let fresh = ids(&r.w.plan(&o).await);
        r.restore(saved).await;
        let mut target = r.target(&o).await;
        assert_eq!(r.step(&o).await, "post");
        assert_eq!(r.plan_rev(&o).await, rev);
        assert_eq!(r.w.safety_state(&o).await, "held");

        let taken = r.rows(&o).await;
        let said = r.answer("inspect", std::slice::from_ref(&target)).await.1;
        target["live_at"] = said["rows"][0]["live_at"].clone();
        assert_eq!(r.admin("undo", &[target]).await, [outcome]);
        assert_eq!(r.rows(&o).await, taken);
        assert_eq!(r.finish(&o, &[0, 1]).await, "done");
        r.recovers(&o, &fresh, rev).await;
    }
}

/// The restored row is from before `PACKED_PLANS`: a replacement needs a
/// packed plan, so its job ends without a plan or a record changed.
#[tokio::test(flavor = "current_thread")]
async fn a_restored_row_whose_plan_is_not_packed_leaves_the_newer_plan_on_record() {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    cfg_mut(&mut r.w).packed_plans = false;
    let o = r.uploaded("a", 239).await;
    let first = hold_record(&r, 0);
    let mut job = Box::pin(r.w.run(&o, OutboxStage::Post));
    assert!(!ended(job.as_mut(), || first.held.get()).await);
    let saved = r.save();
    first.go.send(()).unwrap();
    job.await;
    r.release(&o).await;
    cfg_mut(&mut r.w).packed_plans = true;
    let packed = r.w.bridge().catalog.pack_plans(10).await.unwrap();
    assert_eq!(packed.packed, 1);
    r.lose_on_beta(std::slice::from_ref(&o)).await;
    r.replaced(&o).await;
    let fresh = ids(&r.w.plan(&o).await);
    let posted = r.relay.posted_count().await;

    r.restore(saved).await;
    let old = ids(&r.w.plan(&o).await);
    assert_eq!(r.finish(&o, &[0, 1]).await, "dead");
    assert_eq!(r.outbox(&o, "last_error").await, "internal");
    assert_eq!(ids(&r.w.plan(&o).await), old);
    assert!(r.w.has_safety(&o));
    assert_eq!(r.relay.posted_count().await, posted);
    r.recovers(&o, &fresh, "not packed").await;
}

/// The catalogue is of the moment the first replacement went live, and the
/// extent was replaced once more since.
#[tokio::test(flavor = "current_thread")]
async fn a_catalogue_restored_to_one_replacement_keeps_the_next_on_record() {
    for undo in [false, true] {
        let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
        let objs = r.lost_on_beta(&[("a", 233)]).await;
        let o = &objs[0];
        while r.w.stage(o).await != "post" {
            assert_eq!(r.w.stage(o).await, "verify");
            r.step(o).await;
            r.carry(0).await;
            r.carry(1).await;
        }
        let saved = r.save();
        assert_eq!(r.finish(o, &[0, 1]).await, "done");
        r.w.align_clocks(o).await;
        r.lose_on_beta(&objs).await;
        assert_eq!(r.finish(o, &[0, 1]).await, "done");
        assert_eq!(r.plan_rev(o).await, "3");
        let newest = ids(&r.w.plan(o).await);

        r.restore(saved).await;
        assert_eq!(r.plan_rev(o).await, "2");
        if undo {
            assert_eq!(r.admin("undo", &[r.live(o).await]).await, ["undone"]);
            assert_eq!(r.plan_rev(o).await, "1");
        } else {
            assert_eq!(r.finish(o, &[0, 1]).await, "done");
            assert_eq!(ids(&r.w.plan(o).await), newest);
        }
        r.recovers(o, &newest, &format!("undo: {undo}")).await;
    }
}

/// The catalogue is from between a swap and its `post` job, and the undo of
/// after it is lost with the catalogue. The records then look as they do at
/// any swap, so the proven plan goes live again, and an undo works again.
#[tokio::test(flavor = "current_thread")]
async fn an_undo_that_a_restore_lost_can_be_made_again() {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let o = r.lost_on_beta(&[("a", 237)]).await.remove(0);
    let old = ids(&r.w.plan(&o).await);
    while r.w.stage(&o).await != "post" {
        r.step(&o).await;
        r.carry(0).await;
        r.carry(1).await;
    }
    let fresh = ids(&r.w.plan(&o).await);
    let saved = r.save();
    r.step(&o).await;
    assert_eq!(r.admin("undo", &[r.live(&o).await]).await, ["undone"]);
    r.recovers(&o, &old, "undone").await;

    r.switch(&[]);
    r.restore(saved).await;
    r.step(&o).await;
    assert_eq!(ids(&r.w.plan(&o).await), fresh);
    assert!(r.w.has_safety(&o));
    r.recovers(&o, &fresh, "restored").await;
    assert_eq!(r.admin("undo", &[r.live(&o).await]).await, ["undone"]);
    r.recovers(&o, &old, "undone again").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_restored_row_past_its_post_job_leaves_the_newer_plan_on_record() {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let o = r.uploaded("a", 236).await;
    r.w.run(&o, OutboxStage::Post).await;
    r.carry(0).await;
    r.carry(1).await;
    let old = ids(&r.w.plan(&o).await);
    let saved = r.save();
    r.release(&o).await;
    r.lose_on_beta(std::slice::from_ref(&o)).await;
    r.replaced(&o).await;
    let fresh = ids(&r.w.plan(&o).await);
    let posted = r.relay.posted_count().await;

    r.restore(saved).await;
    assert_eq!(r.w.stage(&o).await, "verify");
    assert_eq!(r.finish(&o, &[0, 1]).await, "dead");
    assert_eq!(ids(&r.w.plan(&o).await), old);
    assert!(r.w.has_safety(&o));
    assert_eq!(r.relay.posted_count().await, posted);
    r.recovers(&o, &fresh, "past its post job").await;
}

/// An undo ended before it stored the record, and its row comes back to
/// `post`, as one of a deleted object that is live again does.
#[tokio::test(flavor = "current_thread")]
async fn a_post_job_finishes_an_undo_that_was_cut_off() {
    let (r, o) = dead_under(&layouts()[0], 234).await;
    let old = ids(&r.w.plan(&o).await);
    assert_eq!(r.admin("arm", &[r.target(&o).await]).await, ["armed"]);
    r.replaced(&o).await;
    let undo = [r.live(&o).await];
    let late = hold_record(&r, 0);
    let mut call = Box::pin(r.admin("undo", &undo));
    assert!(!ended(call.as_mut(), || late.held.get()).await);
    drop(call);
    assert_eq!(r.plan_rev(&o).await, "1");
    assert_ne!(r.rebuilt_plan(&o).await, old);

    r.change("UPDATE outbox SET stage = 'cancelled'");
    let now = r.w.bridge().clock.now();
    let revived = r.w.bridge().catalog.revive_referenced(100, now).await;
    assert_eq!(revived.unwrap(), 1);
    assert_eq!(r.step(&o).await, "verify");
    assert_eq!(ids(&r.w.plan(&o).await), old);
    r.recovers(&o, &old, "undone").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_restored_row_takes_the_plan_on_record_only_under_its_lease_and_for_its_bytes() {
    let mut r = relayed(&[("SCRUB_REPLAN", "on")]).await;
    let (o, saved) = r.saved_before_the_post(&Layout::flat(), 235).await;
    let fresh = ids(&r.w.plan(&o).await);
    r.restore(saved).await;
    let old = ids(&r.w.plan(&o).await);
    let posted = r.relay.posted_count().await;

    let id = o.extent.as_str();
    let record =
        |v: &str| format!("INSERT INTO scan_cursors(k, v) VALUES ('replan:{id}:1', '{v}')");
    let extent = |set: &str| format!("UPDATE extents SET {set} WHERE id = '{id}'");
    for (change, back) in [
        (
            "UPDATE outbox SET lease_token = lease_token + 1".to_owned(),
            String::new(),
        ),
        (
            "UPDATE outbox SET lease_until = 1".to_owned(),
            String::new(),
        ),
        (
            extent("safety_state = 'released'"),
            extent("safety_state = 'held'"),
        ),
        (extent("plan_rev = 7"), extent("plan_rev = 1")),
        (
            record("{}"),
            "DELETE FROM scan_cursors WHERE k LIKE 'replan:%'".to_owned(),
        ),
    ] {
        change_at_swap(&r, &change);
        r.due(&o).await;
        assert_eq!(r.job(&o).await, "post", "{change}");
        assert!(r.w.bridge().catalog.sql.before_matching.borrow().is_none());
        r.change(&back);
        assert_eq!(ids(&r.w.plan(&o).await), old, "{change}");
        assert_eq!(r.plan_rev(&o).await, "1", "{change}");
    }

    // The record is of another plan's bytes: nothing is taken or sent.
    let b = r.w.bridge();
    let name = Layout::flat().article_key(&o.extent);
    let kept = b.safety.stored(&name).unwrap();
    let mut row = b
        .catalog
        .job_extent(&o.extent, &o.generation)
        .await
        .unwrap()
        .unwrap()
        .extent;
    row.plan_rev = 2;
    let mut other = b.catalog.stored_plan(&o.extent).await.unwrap();
    other.packed = None;
    other.rows[0].payload_sha256[0] ^= 1;
    let tag = b.safety.tag(&name).await.unwrap();
    let (safety, kek, flat) = (&b.safety.inner, &b.kek, Layout::flat());
    let put = write_stored_plan(safety, kek, &flat, &row, &other, tag.as_deref());
    assert!(put.await.unwrap());
    r.due(&o).await;
    assert_eq!(r.job(&o).await, "post");
    assert_eq!(r.outbox(&o, "last_error").await, "corrupt");
    assert_eq!(ids(&r.w.plan(&o).await), old);
    let meta = BlobMeta {
        bucket: &kept.bucket,
        extent: &kept.extent,
        cipher_sha256: &kept.cipher_sha256,
    };
    b.safety.inner.put(&name, kept.bytes, &meta).await.unwrap();

    assert_eq!(r.relay.posted_count().await, posted);
    assert_eq!(r.finish(&o, &[0, 1]).await, "done");
    r.recovers(&o, &fresh, "the row's own again").await;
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

/// The whole catalogue is lost while an undo has stored the record in one of
/// the two layouts. The row of the rebuilt one has a `post` job to run.
#[tokio::test(flavor = "current_thread")]
async fn a_rebuilt_row_keeps_the_plan_an_undo_put_back_before_it_was_cut_off() {
    for [stored, now] in layouts() {
        let case = format!("{stored:?}, then {now:?}");
        let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
        r.save();
        cfg_mut(&mut r.w).records = stored;
        let o = r.lost_on_beta(&[("a", 244)]).await.remove(0);
        cfg_mut(&mut r.w).records = now;
        assert_eq!(r.finish(&o, &[0, 1]).await, "dead");
        let old = ids(&r.w.plan(&o).await);
        assert_eq!(r.admin("arm", &[r.target(&o).await]).await, ["armed"]);
        r.replaced(&o).await;
        let undo = [r.live(&o).await];
        let second = hold_record(&r, 1);
        let mut call = Box::pin(r.admin("undo", &undo));
        assert!(!ended(call.as_mut(), || second.held.get()).await);
        drop(call);

        r.restore(0).await;
        assert_eq!(ids(&r.w.plan(&o).await), old, "{case}: rebuilt");
        assert_eq!(r.w.stage(&o).await, "post");
        assert_eq!(r.step(&o).await, "verify", "{case}");
        assert_eq!(ids(&r.w.plan(&o).await), old, "{case}: posted");
        let restored = r.restored(&r.records(), &o).await;
        assert_eq!(restored, (old, true), "{case}: rebuilt again");
    }
}
