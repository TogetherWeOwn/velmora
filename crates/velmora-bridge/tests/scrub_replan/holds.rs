//! A minimum age that holds every safety copy for a time: which copies
//! stay, what an operator can do with a replaced plan until it is over,
//! and how it ends (ops/README.md, "Holding every safety copy").

use super::*;

const HOLD_SECS: u32 = 30 * DAY_SECS;

impl Relayed {
    fn hold_copies(&mut self, secs: u32) {
        cfg_mut(&mut self.w).safety_min_age_secs = secs;
    }

    /// Runs the row until it waits for its release. When that is due.
    async fn waits(&self, o: &Obj) -> i64 {
        while self.w.stage(o).await != "release" {
            let stage = self.step(o).await;
            assert!(stage != "done" && stage != "dead", "{stage}");
            self.carry(0).await;
            self.carry(1).await;
        }
        self.release_due(o).await
    }

    async fn release_due(&self, o: &Obj) -> i64 {
        self.outbox(o, "next_at").await.parse().unwrap()
    }

    /// `secs` after the newest article of `o` was posted.
    async fn after_posting(&self, o: &Obj, secs: u32) -> i64 {
        let plan = self.w.plan(o).await;
        let newest = plan.iter().filter_map(ArticleRow::last_posted_at).max();
        newest.unwrap().plus_secs(secs).0
    }

    /// The scrub and the dispatcher run at `at`, and the row's own message
    /// arrives, early or not. The stage it is in then.
    async fn release_job(&self, o: &Obj, at: i64) -> String {
        self.w.bridge().clock.set(UnixMs(at));
        self.w.scrub().await;
        self.w.bridge().dispatch().await.unwrap();
        self.w.run(o, OutboxStage::Release).await;
        self.w.stage(o).await
    }

    /// The steps of an eviction, the sweep before it included.
    async fn evicts(&self) {
        for _ in 0..4 {
            self.w.bridge().evict_batch(0).await.unwrap();
        }
    }

    /// The copy of `o` is pinned and in the store.
    async fn holds(&self, o: &Obj, case: &str) {
        assert_eq!(self.w.safety_state(o).await, "held", "{case}");
        assert!(self.w.has_safety(o), "{case}");
    }

    /// The object reads back whole from Usenet, as the drill of the
    /// operator says.
    #[expect(clippy::disallowed_types)]
    async fn drilled(&self, key: &str, o: &Obj, case: &str) {
        let token = self.w.bridge().cfg.admin_token.expose().to_string();
        let sent = self.w.rig.send(Req {
            method: Method::Post,
            target: format!("/_admin/drill/{BUCKET}/{key}"),
            headers: vec![("authorization".to_owned(), format!("Bearer {token}"))],
            body: Vec::new(),
        });
        let answer = sent.await;
        let said: Value = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(answer.status, 200, "{case}: {said}");
        assert_eq!(said["match"], true, "{case}: {said}");
        let sha256 = hex(&Sha256::digest(&o.plain));
        assert_eq!(said["plaintext_sha256"], json!(sha256), "{case}");
    }

    #[expect(clippy::disallowed_methods)]
    async fn inspected(&self, o: &Obj) -> [String; 2] {
        let said = self.answer("inspect", &[self.target(o).await]).await.1;
        ["outcome", "stage"].map(|f| said["rows"][0][f].as_str().unwrap().to_owned())
    }
}

/// With a minimum age of 0 the row is `done` and the copy released before
/// an operator read anything back. With a hold it waits at `release`.
#[tokio::test(flavor = "current_thread")]
async fn a_held_copy_outlasts_the_drill_of_a_replaced_plan() {
    for at_verify in [false, true] {
        for hold in [0, HOLD_SECS] {
            let case = format!("release at verify: {at_verify}, hold: {hold}");
            let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
            let o = r.dead(&[("a", 250)]).await.remove(0);
            r.holds(&o, &case).await;
            let old = ids(&r.w.plan(&o).await);
            cfg_mut(&mut r.w).release_at_verify = at_verify;
            r.hold_copies(hold);
            assert_eq!(r.admin("arm", &[r.target(&o).await]).await, ["armed"]);
            if hold == 0 {
                assert_eq!(r.finish(&o, &[0, 1]).await, "done", "{case}");
                assert_eq!(r.inspected(&o).await, ["replaced", "done"], "{case}");
                assert_eq!(r.w.safety_state(&o).await, "released", "{case}");
                let undo = [r.live(&o).await];
                assert_eq!(r.admin("undo", &undo).await, ["released"], "{case}");
                continue;
            }

            let due = r.waits(&o).await;
            assert_eq!(due, r.after_posting(&o, hold).await, "{case}");
            assert_eq!(r.inspected(&o).await, ["replaced", "release"], "{case}");
            r.serve(&ids(&r.w.plan(&o).await), &old).await;
            r.holds(&o, &case).await;
            r.drilled("a", &o, &case).await;
            let said = alerts().len();
            let waiting = r.release_job(&o, due - 1).await;
            assert_eq!(waiting, "release", "{case}");
            r.holds(&o, &case).await;
            for alert in &alerts()[said..] {
                assert!(alert.starts_with("scrub-stalled"), "{case}: {alert}");
                assert!(alert.ends_with("safety copy intact"), "{case}: {alert}");
            }

            assert_eq!(r.release_job(&o, due).await, "done", "{case}");
            assert_eq!(r.w.safety_state(&o).await, "released", "{case}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_replaced_plan_is_put_back_at_any_time_of_a_hold() {
    let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let o = r.dead(&[("a", 251)]).await.remove(0);
    r.hold_copies(HOLD_SECS);
    let target = [r.target(&o).await];
    let old = ids(&r.w.plan(&o).await);
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    let due = r.waits(&o).await;
    let fresh = ids(&r.w.plan(&o).await);
    r.w.bridge().clock.set(UnixMs(due - 1));
    assert_eq!(r.admin("undo", &[r.live(&o).await]).await, ["undone"]);
    assert_eq!(r.w.stage(&o).await, "dead");
    assert_eq!(ids(&r.w.plan(&o).await), old);
    r.holds(&o, "undone").await;
    r.w.servers[0].hide(&old[0]).await;
    r.w.bridge().cache.inner.lose(&o.extent.cache_key());
    r.w.read_back("a", &o).await;
    r.w.servers[0].unhide(&old[0]).await;

    assert_eq!(r.release_job(&o, due + 1).await, "dead");
    r.holds(&o, "dead").await;
    r.switch(&[]);
    r.hold_copies(0);
    let year = due + 365 * i64::from(DAY_SECS) * 1000;
    assert_eq!(r.release_job(&o, year).await, "dead", "with all of it off");
    r.holds(&o, "dead for a year").await;

    r.switch(&[("SCRUB_REPLAN_RECOVERY", "1")]);
    assert_eq!(r.admin("arm", &target).await, ["armed"]);
    assert_eq!(r.finish(&o, &[0, 1]).await, "done");
    assert_eq!(ids(&r.w.plan(&o).await), fresh);
}

/// A hold that begins while rows are on their way keeps the copies that are
/// not released yet and whose newest article is younger than the hold. The
/// others stay as long as eviction is paused.
#[tokio::test(flavor = "current_thread")]
async fn a_hold_keeps_the_copies_not_yet_released_and_a_paused_eviction_the_others() {
    let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let mut objs = r.dead(&[("a", 252), ("e", 217)]).await;
    let (o, healed) = (objs.remove(0), objs.remove(0));
    assert_eq!(r.admin("arm", &[r.target(&o).await]).await, ["armed"]);
    let at_once = r.waits(&o).await;
    let gone = r.uploaded("b", 253).await;
    r.release(&gone).await;
    let sent = r.uploaded("c", 254).await;
    r.w.run(&sent, OutboxStage::Post).await;

    r.hold_copies(HOLD_SECS);
    cfg_mut(&mut r.w).eviction_paused = true;
    cfg_mut(&mut r.w).hot_cap_bytes = 1;
    let fresh = r.uploaded("d", 255).await;
    let now = r.w.bridge().clock.now().0;
    let stage = r.release_job(&o, now.max(at_once)).await;
    assert_eq!(stage, "release", "it was due before the hold");
    for (key, o) in [("a", &o), ("c", &sent), ("d", &fresh)] {
        let due = r.waits(o).await;
        assert_eq!(due, r.after_posting(o, HOLD_SECS).await, "{key}");
        r.holds(o, key).await;
        r.drilled(key, o, key).await;
    }
    let back = r.w.plan(&healed).await[0].message_id.clone();
    r.w.servers[1].unhide(&back).await;
    assert_eq!(r.admin("arm", &[r.target(&healed).await]).await, ["armed"]);
    assert_eq!(r.finish(&healed, &[]).await, "done", "beta has it again");
    assert_eq!(r.plan_rev(&healed).await, "1");
    assert_eq!(r.inspected(&healed).await, ["not-dead", "done"]);
    r.w.advance_secs(DAY_SECS);
    r.evicts().await;
    for o in [&gone, &healed] {
        assert_eq!(r.w.safety_state(o).await, "released");
        assert!(r.w.has_safety(o), "eviction is paused");
    }

    cfg_mut(&mut r.w).eviction_paused = false;
    r.evicts().await;
    for o in [&gone, &healed] {
        assert!(!r.w.has_safety(o), "the age does not hold it");
    }
    for (key, o) in [("a", &o), ("c", &sent), ("d", &fresh)] {
        r.holds(o, key).await;
    }
}

/// A longer minimum age counts for the rows that wait already. A shorter
/// one does not: they are released when the longer one is over.
#[tokio::test(flavor = "current_thread")]
async fn a_hold_can_be_made_longer_for_waiting_rows_and_not_shorter() {
    let mut r = relayed(&[("SCRUB_REPLAN_RECOVERY", "1")]).await;
    let o = r.dead(&[("a", 215)]).await.remove(0);
    r.hold_copies(HOLD_SECS);
    assert_eq!(r.admin("arm", &[r.target(&o).await]).await, ["armed"]);
    let first = r.waits(&o).await;
    r.hold_copies(2 * HOLD_SECS);
    assert_eq!(r.release_job(&o, first).await, "release");
    let second = r.after_posting(&o, 2 * HOLD_SECS).await;
    assert_eq!(r.release_due(&o).await, second);
    r.holds(&o, "longer").await;

    r.hold_copies(0);
    let early = second - i64::from(DAY_SECS) * 1000;
    assert_eq!(r.release_job(&o, early).await, "release");
    let later = r.uploaded("b", 1).await;
    r.release(&later).await;
    r.holds(&o, "the next upload is released at once").await;
    assert!(r.w.bridge().clock.now().0 < second);
    assert_eq!(r.release_job(&o, second).await, "done");
    assert_eq!(r.w.safety_state(&o).await, "released");
}
