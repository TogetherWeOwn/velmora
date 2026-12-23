//! Due loss confirmations behind a routine backlog.

use super::*;

const TICK_SECS: u32 = 300;

#[tokio::test(flavor = "current_thread")]
async fn due_confirmations_are_answered_within_a_few_runs_of_a_multi_day_backlog() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let bad = w.original("bad", 2).await;
    w.hide(1, &bad, 1).await;
    let now = w.now_ms();
    let due = w.backlog(&good).await;
    let lost = w
        .clones(&bad, "lost", (5, 1), &[confirmation("beta", now - 60_000)])
        .await;
    let healed = w
        .clones(&good, "healed", (2, 1), &[confirmation("beta", now)])
        .await;
    let early = w
        .clones(
            &bad,
            "early",
            (1, 1),
            &[confirmation("beta", now + HOUR_MS)],
        )
        .await;

    let mut routine = 0;
    for _ in 0..4 {
        let run = w.scrub().await;
        assert_eq!((run.ended, &run.incident), (ScrubEnd::Quota, &None));
        routine += 24 - run.repaired;
        w.advance_secs(TICK_SECS);
    }

    for o in &lost {
        assert_eq!(w.safety_state(o).await, "held", "confirmed and re-pinned");
    }
    assert_eq!(w.results(&healed).await, ["ok", "ok"]);
    for o in &healed {
        assert_eq!(w.loss_at(o, "beta").await, None);
    }
    assert_eq!(w.safety_state(&early[0]).await, "released", "never early");
    assert_eq!(w.loss_at(&early[0], "beta").await, Some(now));
    let routine = routine as usize - healed.len();
    let results = w.results(&due[..routine + 1]).await;
    assert!(
        results[..routine].iter().all(|r| r == "ok") && results[routine] == "NULL",
        "the rest of every run is the routine work, oldest first"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn many_due_confirmations_leave_most_of_a_run_to_routine_work_and_trip_nothing() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 40).await;
    let good = w.original("good", 1).await;
    let bad = w.original("bad", 2).await;
    w.hide(1, &bad, 1).await;
    let now = w.now_ms();
    let due = w.backlog(&good).await;
    let lost = w
        .clones(&bad, "lost", (30, 1), &[confirmation("beta", now - 60_000)])
        .await;

    let run = w.scrub().await;

    assert_eq!((run.ended, &run.incident), (ScrubEnd::Quota, &None));
    assert!(matches!(run.repaired, 1..=4), "{run:?}");
    assert_eq!(run.ok, 40 - run.repaired);
    assert_eq!(
        w.results(&due[..run.ok as usize]).await,
        vec!["ok"; run.ok as usize]
    );
    let confirmed = run.repaired as usize;
    let results = w.results(&lost).await;
    assert!(results[..confirmed].iter().all(|r| r == "repairing"));
    assert!(w.state().await.blocked().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_network_that_is_down_holds_up_neither_the_other_networks_confirmations_nor_its_work() {
    let mut w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    let due = w.backlog(&good).await;
    let down = w
        .clones(
            &good,
            "down",
            (20, 1),
            &[confirmation("beta", now - HOUR_MS)],
        )
        .await;
    let healed = w
        .clones(
            &good,
            "healed",
            (2, 1),
            &[confirmation("alpha", now - 60_000)],
        )
        .await;
    let beta = std::mem::replace(&mut w.servers[1], server().await);
    drop(beta);

    let run = w.scrub().await;

    assert_eq!(w.results(&healed).await, ["ok", "ok"], "{run:?}");
    for o in &healed {
        assert_eq!(w.loss_at(o, "alpha").await, None, "alpha's confirmations");
    }
    assert!(w.clocks(&due[10], "alpha").await.0 .0 > now, "alpha's work");
    assert!(
        w.clocks(&due[0], "beta").await.0 .0 < now,
        "beta's stays due"
    );
    for o in &down {
        assert_eq!(w.loss_at(o, "beta").await, Some(now - 2 * HOUR_MS));
        assert!(w.clocks(o, "beta").await.0 .0 <= w.now_ms(), "still due");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_confirmation_that_keeps_breaking_off_holds_up_no_other_work() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let asked = Rc::new(Cell::new(0u32));
    let count = asked.clone();
    nntp_support::before_body(move |provider, _| {
        count.set(count.get() + u32::from(provider == "p1"));
        None
    });
    w.servers[1].drop_next_bodies(usize::MAX).await;
    let now = w.now_ms();
    let full = Due {
        full: true,
        ..confirmation("beta", now - HOUR_MS)
    };
    let due = w.backlog(&good).await;
    let stuck = w.clones(&good, "stuck", (3, 1), &[full]).await;
    let healed = w
        .clones(
            &good,
            "healed",
            (2, 1),
            &[confirmation("beta", now - 60_000)],
        )
        .await;

    for _ in 0..4 {
        let run = w.scrub().await;
        assert_eq!(run.ended, ScrubEnd::Quota);
        w.advance_secs(TICK_SECS);
    }

    assert_eq!(
        w.results(&healed).await,
        ["ok", "ok"],
        "behind the stuck ones"
    );
    assert!(
        w.clocks(&due[60], "beta").await.0 .0 > now,
        "beta's routine work"
    );
    for o in &stuck {
        assert_eq!(w.loss_at(o, "beta").await, Some(now - 2 * HOUR_MS));
    }
    let before = asked.get();
    w.scrub().await;
    assert!(asked.get() > before, "a stuck one is still tried");
}

#[tokio::test(flavor = "current_thread")]
async fn a_run_that_dies_in_a_confirmation_leaves_it_to_the_next_lease() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let bad = w.original("bad", 2).await;
    w.hide(1, &bad, 1).await;
    let now = w.now_ms();
    w.backlog(&good).await;
    let lost = w
        .clones(&bad, "lost", (1, 1), &[confirmation("beta", now)])
        .await;
    let sql = &w.bridge().catalog.sql;
    sql.hang_exec_matching.set(Some("SET stat_at = "));
    {
        let run = w.bridge().scrub_run();
        tokio::pin!(run);
        let hangs = async {
            while sql.hanging_execs.get() == 0 {
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            () = hangs => {}
            _ = &mut run => panic!("the run ended"),
        }
    }
    sql.hang_exec_matching.set(None);
    assert!(
        w.bridge().scrub_run().await.unwrap().is_none(),
        "the dead run's lease still holds"
    );
    assert_eq!(w.loss_at(&lost[0], "beta").await, Some(now - HOUR_MS));

    w.advance_secs(u32::try_from(velmora_bridge::jobtable::JOB_MAX_AGE_MS / 1000).unwrap() + 1);
    assert_eq!(w.scrub().await.repaired, 1);
    assert_eq!(w.safety_state(&lost[0]).await, "held");
}

#[tokio::test(flavor = "current_thread")]
async fn a_confirmation_the_catalogue_cannot_read_does_not_end_every_run_before_its_work() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    let due = w.backlog(&good).await;
    let bad = w
        .clones(&good, "bad", (1, 1), &[confirmation("beta", now - HOUR_MS)])
        .await;
    let healed = w
        .clones(
            &good,
            "healed",
            (1, 1),
            &[confirmation("beta", now - 60_000)],
        )
        .await;
    *w.bridge().catalog.sql.fail_read_for.borrow_mut() =
        Some(("SELECT 0 AS packed", bad[0].extent.as_str().to_owned()));

    let run = w.scrub().await;
    assert_eq!((run.ok, run.ended), (24, ScrubEnd::Stopped));
    assert_eq!(w.results(&due[..24]).await, vec!["ok"; 24]);
    w.advance_secs(TICK_SECS);
    w.scrub().await;

    assert_eq!(
        w.results(&healed).await,
        ["ok"],
        "behind the unreadable one"
    );
    assert_eq!(w.loss_at(&bad[0], "beta").await, Some(now - 2 * HOUR_MS));
}

#[tokio::test(flavor = "current_thread")]
async fn a_network_that_drops_out_mid_run_keeps_its_checks_due_and_the_other_goes_on() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    let due = w.backlog(&good).await;
    let drop_beta = async {
        while w.result(&due[3]).await != "ok" {
            tokio::task::yield_now().await;
        }
        w.servers[1].drop_next_stats(usize::MAX).await;
    };

    let (run, ()) = tokio::join!(w.scrub(), drop_beta);

    // The piece the connection broke on is not counted as checked.
    assert_eq!((run.ended, run.checked), (ScrubEnd::Quota, 23), "{run:?}");
    let mut moved = Vec::new();
    for o in &due[..24] {
        assert!(w.clocks(o, "alpha").await.0 .0 > now, "alpha answered");
        moved.push(w.clocks(o, "beta").await.0 .0 > now);
    }
    let both = moved.iter().take_while(|moved| **moved).count();
    assert!(matches!(both, 4..=23), "{moved:?}");
    assert!(moved[both..].iter().all(|moved| !moved), "{moved:?}");
    assert_eq!(run.suspect, 0, "a broken connection is no loss");
}
