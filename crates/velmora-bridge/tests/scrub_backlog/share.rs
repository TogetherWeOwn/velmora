//! Which due confirmations the share of a run picks, and what a look that
//! goes wrong leaves behind.

use super::*;

const TICK_SECS: u32 = 300;

fn full(due: Due) -> Due {
    Due { full: true, ..due }
}

#[tokio::test(flavor = "current_thread")]
async fn a_routine_check_that_is_due_does_not_pass_for_a_confirmation_that_is_not() {
    for real_is_full in [false, true] {
        let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
        let good = w.original("good", 1).await;
        let now = w.now_ms();
        w.backlog(&good).await;
        let kind = |full: bool, due: Due| Due { full, ..due };
        let decoy = [
            kind(real_is_full, presence("beta", now - 2 * HOUR_MS)),
            Due {
                loss_ms: Some(now - 9 * HOUR_MS),
                ..kind(!real_is_full, presence("beta", now + HOUR_MS))
            },
        ];
        let decoys = w.clones(&good, "decoy", (8, 1), &decoy).await;
        let real = kind(real_is_full, confirmation("beta", now - 60_000));
        let real = w.clones(&good, "real", (1, 1), &[real]).await;

        let found = w
            .bridge()
            .catalog
            .scrub_losses_due("beta", &["beta".into()], UnixMs(now), 8)
            .await
            .unwrap();
        let ids: Vec<&str> = found.iter().map(|c| c.extent.id.as_str()).collect();
        assert_eq!(ids, [real[0].extent.as_str()], "full={real_is_full}");
        let losses: Vec<_> = found[0].checks.iter().filter_map(|c| c.loss_at).collect();
        assert_eq!(losses, [UnixMs(now - 60_000 - HOUR_MS)]);

        w.scrub().await;
        assert_eq!(w.loss_at(&real[0], "beta").await, None, "answered");
        for o in &decoys {
            assert_eq!(w.loss_at(o, "beta").await, Some(now - 9 * HOUR_MS));
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn both_kinds_of_confirmation_are_taken_in_the_order_of_their_own_deadlines() {
    let w = backlog_world(|_| {}).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    let stat = confirmation("beta", now - 3_000);
    let early = full(confirmation("beta", now - 4_000));
    let late = full(confirmation("beta", now - 1_000));
    w.clones(&good, "stat", (1, 1), &[stat]).await;
    w.clones(&good, "early", (1, 1), &[early]).await;
    w.clones(&good, "late", (1, 1), &[late]).await;
    w.clones(
        &good,
        "both",
        (1, 1),
        &[confirmation("beta", now - 2_000), late],
    )
    .await;

    let page = |limit| {
        let catalog = &w.bridge().catalog;
        async move {
            let counted = ["beta".to_owned()];
            let page = catalog.scrub_losses_due("beta", &counted, UnixMs(now), limit);
            let page = page.await.unwrap();
            let ids = page.iter().map(|c| c.extent.id.as_str()[..4].to_owned());
            (ids.collect::<Vec<_>>(), page.last().unwrap().checks.len())
        }
    };
    assert_eq!(page(8).await.0, ["earl", "stat", "both", "late"]);
    assert_eq!(
        page(3).await,
        (vec!["earl".into(), "stat".into(), "both".into()], 2)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn more_networks_than_the_share_has_looks_all_get_their_turn() {
    const EXTRA: [&str; 3] = ["gamma", "delta", "epsilon"];
    let extra = [server().await, server().await, server().await];
    let mut w = backlog_world(|cfg| {
        cfg.scrub.extents_per_run = 24;
        for (i, name) in EXTRA.into_iter().enumerate() {
            let mut p = provider(&format!("p{}", i + 2), name, &extra[i]);
            p.enabled = false;
            cfg.providers.push(p);
        }
    })
    .await;
    let good = w.original("good", 1).await;
    for p in &mut cfg_mut(&mut w).providers {
        p.enabled = true;
    }
    let now = w.now_ms();
    w.backlog(&good).await;
    let mut waiting = Vec::new();
    for name in ["alpha", "beta"].into_iter().chain(EXTRA) {
        let due = [confirmation(name, now - 60_000)];
        waiting.push((name, w.clones(&good, name, (8, 1), &due).await));
    }

    for _ in 0..5 {
        let run = w.scrub().await;
        assert_eq!((run.ended, &run.incident), (ScrubEnd::Quota, &None));
        w.advance_secs(TICK_SECS);
    }

    let mut answered = Vec::new();
    for (name, objs) in &waiting {
        let mut n = 0;
        for o in objs {
            n += u32::from(w.loss_at(o, name).await.is_none());
        }
        answered.push((*name, n));
    }
    assert!(
        answered.iter().all(|(_, n)| *n == 4),
        "4 looks a run over 5 runs, shared by 5 networks: {answered:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_look_that_fails_after_its_check_still_spends_the_quota() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let bad = w.original("bad", 2).await;
    w.hide(1, &bad, 1).await;
    let now = w.now_ms();
    w.backlog(&good).await;
    let lost = w
        .clones(&bad, "lost", (1, 1), &[confirmation("beta", now)])
        .await;
    *w.bridge().catalog.sql.fail_read_for.borrow_mut() =
        Some(("SELECT s.backbone FROM", lost[0].extent.as_str().to_owned()));

    let run = w.scrub().await;

    assert_eq!((run.checked, run.ok), (24, 23), "{run:?}");
    assert_eq!(w.loss_at(&lost[0], "beta").await, Some(now - HOUR_MS));
}

#[tokio::test(flavor = "current_thread")]
async fn a_lookup_that_fails_stops_neither_routine_work_nor_the_other_networks_share() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    w.backlog(&good).await;
    let healed = w
        .clones(&good, "healed", (1, 1), &[confirmation("beta", now)])
        .await;
    *w.bridge().catalog.sql.fail_read_for.borrow_mut() = Some(("first_due", "alpha".to_owned()));

    let run = w.scrub().await;

    assert_eq!((run.checked, run.ended), (24, ScrubEnd::Stopped));
    assert_eq!(w.loss_at(&healed[0], "beta").await, None);
}

#[tokio::test(flavor = "current_thread")]
async fn a_loss_that_a_repair_took_over_is_not_put_back_by_the_look_that_broke_off() {
    let w = backlog_world(|_| {}).await;
    let good = w.original("good", 1).await;
    let bad = w.original("bad", 2).await;
    w.hide(0, &bad, 1).await;
    w.scrub().await;
    let now = w.now_ms();
    let both = [confirmation("alpha", now), confirmation("beta", now)];
    let lost = w.clones(&bad, "lost", (1, 1), &both).await;
    w.clones(&good, "warm", (1, 1), &[presence("beta", now)])
        .await;
    w.servers[1].drop_next_stats(usize::MAX).await;

    let run = w.scrub().await;

    assert_eq!(run.repaired, 1, "{run:?}");
    assert_eq!(w.safety_state(&lost[0]).await, "held");
    assert_eq!(w.loss_at(&lost[0], "alpha").await, None);
    assert_eq!(w.loss_at(&lost[0], "beta").await, None, "verify has it now");
}

#[tokio::test(flavor = "current_thread")]
async fn a_session_that_answered_first_ends_before_its_slot_does_while_the_other_still_asks() {
    let clock: Rc<RefCell<Option<velmora_bridge::testkit::FixedClock>>> = Rc::default();
    let sleeper: velmora_bridge::ingress::Sleeper = {
        let clock = clock.clone();
        Rc::new(move |ms| {
            let clock = clock.borrow().clone().expect("the rig's clock");
            let until = clock.now().0 + i64::from(ms);
            Box::pin(async move {
                while clock.now().0 < until {
                    tokio::task::yield_now().await;
                }
            })
        })
    };
    let w = world_sleeping(sleeper).await;
    *clock.borrow_mut() = Some(w.bridge().clock.clone());
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    let due = [presence("alpha", now), presence("beta", now)];
    let objs = w.clones(&good, "due", (2, 1), &due).await;
    w.advance_secs(1);
    let (waits, go) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
    let mut asked = 0;
    let (gate_waits, gate_go) = (waits.clone(), go.clone());
    nntp_support::before_ask(move |provider| {
        asked += u32::from(provider == "p1");
        (provider == "p1" && asked == 2).then(|| {
            let (waits, go) = (gate_waits.clone(), gate_go.clone());
            Box::pin(async move {
                waits.set(true);
                while !go.get() {
                    tokio::task::yield_now().await;
                }
            }) as futures_util::future::LocalBoxFuture<'static, ()>
        })
    });
    let live = || w.bridge().nntp.live();
    let run = w.scrub();
    tokio::pin!(run);
    let drive = async {
        while !waits.get() {
            tokio::task::yield_now().await;
        }
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        assert_eq!(live(), 2, "both sessions are open");
        w.advance_secs(PERMIT_SECS + 60);
        let ended = async {
            while live() != 1 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(HOLD_TIMEOUT, ended)
            .await
            .expect("the session that answered is ended while the other asks");
        go.set(true);
    };
    tokio::select! {
        () = drive => {}
        _ = &mut run => panic!("the run ended with a request held back"),
    }
    assert_eq!(run.await.ok, 2);
    assert_eq!(w.results(&objs).await, ["ok", "ok"]);
}

#[tokio::test(flavor = "current_thread")]
async fn the_run_line_counts_visits_and_single_checks_apart() {
    let w = backlog_world(|_| {}).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    let two = [confirmation("beta", now - 60_000), presence("alpha", now)];
    w.clones(&good, "two", (1, 1), &two).await;
    let half_an_hour = now - HOUR_MS / 2;
    w.clones(&good, "stat", (1, 1), &[presence("beta", half_an_hour)])
        .await;
    w.clones(&good, "full", (1, 1), &[full(confirmation("alpha", now))])
        .await;
    velmora_bridge::trace::log_scrub_runs(|line| {
        RUN_LOG.with(|log| line.clone_into(&mut log.borrow_mut()))
    });

    let run = w.scrub().await;

    assert_eq!((run.checked, run.ok), (3, 3), "{run:?}");
    let log = RUN_LOG.with(|log| log.borrow().clone());
    for field in [
        "loss_visits=2 loss_age_ms=3660000 due_wait_ms=1800000 ",
        r#"due_answered_by_backbone={"alpha": [1, 1], "beta": [2, 0]} "#,
    ] {
        assert!(log.contains(field), "{log}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_run_that_cannot_requeue_still_reports_the_visits_it_completed() {
    let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
    let good = w.original("good", 1).await;
    let now = w.now_ms();
    w.backlog(&good).await;
    let first = [confirmation("alpha", now - 2_000)];
    let first = w.clones(&good, "first", (1, 1), &first).await;
    let half = [confirmation("alpha", now - 1_000), presence("beta", now)];
    let half = w.clones(&good, "half", (1, 1), &half).await;
    w.servers[1].drop_next_stats(usize::MAX).await;
    let requeue = Some("AND stat_at = ?3 AND stat_loss_at = ?5");
    w.bridge().catalog.sql.lose_batch_matching.set(requeue);
    velmora_bridge::trace::log_scrub_runs(|line| {
        RUN_LOG.with(|log| line.clone_into(&mut log.borrow_mut()))
    });

    let run = w.scrub().await;

    assert_eq!((run.checked, run.ended), (1, ScrubEnd::Stopped), "{run:?}");
    for o in [&first[0], &half[0]] {
        assert_eq!(w.loss_at(o, "alpha").await, None, "answered");
    }
    let log = RUN_LOG.with(|log| log.borrow().clone());
    for field in [
        "loss_visits=2 ",
        r#"due_answered_by_backbone={"alpha": [2, 0]} "#,
    ] {
        assert!(log.contains(field), "{log}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn confirmation_rotation_interleaves_per_run_and_rolls_unused_share_across_asymmetric_queues()
{
    let gamma = server().await;
    let w = backlog_world(|cfg| {
        cfg.scrub.extents_per_run = 24;
        cfg.providers.push(provider("p2", "gamma", &gamma));
    })
    .await;
    let good = w.released_on(&[&gamma], "good", 1).await;
    w.scrub().await;
    w.bridge().catalog.pack_plans(100).await.unwrap();
    let now = w.now_ms();
    let minute = 60_000;
    let alpha_due = w
        .clones(
            &good,
            "adue",
            (40, minute),
            &[presence("alpha", now - 96 * HOUR_MS)],
        )
        .await;
    let beta_due = w
        .clones(
            &good,
            "bdue",
            (40, minute),
            &[presence("beta", now - 72 * HOUR_MS)],
        )
        .await;
    let gamma_due = w
        .clones(
            &good,
            "gdue",
            (40, minute),
            &[presence("gamma", now - 48 * HOUR_MS)],
        )
        .await;
    let queues = [
        (
            "alpha",
            w.clones(
                &good,
                "acnf",
                (10, 1),
                &[confirmation("alpha", now - minute)],
            )
            .await,
        ),
        (
            "beta",
            w.clones(&good, "bcnf", (6, 1), &[confirmation("beta", now - minute)])
                .await,
        ),
        (
            "gamma",
            w.clones(
                &good,
                "gcnf",
                (4, 1),
                &[confirmation("gamma", now - minute)],
            )
            .await,
        ),
    ];

    let mut answered = [0usize; 3];
    let mut leaders = Vec::new();
    for step in 0..5 {
        let run = w.scrub().await;
        assert_eq!(
            (run.ended, &run.incident, run.checked, run.ok),
            (ScrubEnd::Quota, &None, 24, 24),
            "run {step}: {run:?}"
        );
        let mut delta = [0usize; 3];
        for (i, (name, objs)) in queues.iter().enumerate() {
            let mut flags = Vec::with_capacity(objs.len());
            for o in objs {
                flags.push(w.loss_at(o, name).await.is_none());
            }
            let prefix = flags.iter().take_while(|done| **done).count();
            assert!(
                flags[prefix..].iter().all(|done| !*done),
                "run {step} {name}: confirmations answered out of deadline order: {flags:?}"
            );
            delta[i] = prefix - answered[i];
            answered[i] = prefix;
        }
        match step {
            0..=2 => {
                assert_eq!(delta.iter().sum::<usize>(), 4, "run {step}: {delta:?}");
                assert!(
                    delta.iter().all(|&n| n >= 1),
                    "run {step} must interleave every network: {delta:?}"
                );
                let leader = delta.iter().position(|&n| n == 2).expect("one leader");
                leaders.push(leader);
            }
            3 => assert_eq!(delta, [2, 2, 0], "run {step} rolls gamma share"),
            4 => assert_eq!(
                delta,
                [4, 0, 0],
                "run {step} rolls remaining share to alpha"
            ),
            _ => unreachable!(),
        }
        w.advance_secs(TICK_SECS);
    }

    leaders.sort_unstable();
    assert_eq!(leaders, [0, 1, 2], "every network leads once in three runs");
    assert_eq!(answered, [10, 6, 4]);
    assert_eq!(w.results(&alpha_due).await, ["ok"; 40]);
    assert_eq!(w.results(&beta_due).await, ["ok"; 40]);
    assert_eq!(w.results(&gamma_due[..20]).await, ["ok"; 20]);
    assert_eq!(w.result(&gamma_due[20]).await, "NULL");
}

#[tokio::test(flavor = "current_thread")]
async fn requeue_after_repair_takeover_preserves_cleared_loss_and_repair_clocks_for_stat_and_full()
{
    for beta_full in [false, true] {
        let w = backlog_world(|cfg| cfg.scrub.extents_per_run = 24).await;
        let good = w.original("good", 1).await;
        let bad = w.original("bad", 2).await;
        w.hide(0, &bad, 1).await;
        let t0 = w.now_ms();
        let t1 = t0 + i64::from(TICK_SECS) * 1000;
        w.backlog(&good).await;
        let beta_due = Due {
            full: beta_full,
            ..confirmation("beta", t0 - 2 * HOUR_MS)
        };
        let alpha_due = confirmation("alpha", t1);
        let lost = &w.clones(&bad, "lost", (1, 1), &[alpha_due, beta_due]).await[0];
        let orig_beta_loss = Some(t0 - 3 * HOUR_MS);

        if beta_full {
            w.servers[1].drop_next_bodies(3).await;
        } else {
            w.servers[1].drop_next_stats(4).await;
        }
        w.scrub().await;
        assert_eq!(w.safety_state(lost).await, "released", "full={beta_full}");
        assert_eq!(w.loss_at(lost, "beta").await, orig_beta_loss);
        let beta_clock = |clocks: (UnixMs, UnixMs)| if beta_full { clocks.1 } else { clocks.0 };
        assert_eq!(
            beta_clock(w.clocks(lost, "beta").await),
            UnixMs(t0),
            "full={beta_full}"
        );

        w.advance_secs(TICK_SECS);
        if beta_full {
            w.servers[1].drop_next_bodies(3).await;
        } else {
            w.servers[1].drop_next_stats(usize::MAX).await;
        }
        let run2 = w.scrub().await;
        assert_eq!(run2.repaired, 1, "full={beta_full}: {run2:?}");
        assert_eq!(w.safety_state(lost).await, "held", "full={beta_full}");
        assert_eq!(w.result(lost).await, "repairing", "full={beta_full}");
        assert_eq!(w.loss_at(lost, "alpha").await, None, "full={beta_full}");
        assert_eq!(w.loss_at(lost, "beta").await, None, "full={beta_full}");
        assert_eq!(
            beta_clock(w.clocks(lost, "beta").await),
            UnixMs(t0),
            "requeue after repair takeover must not move beta clock: full={beta_full}"
        );

        w.advance_secs(TICK_SECS);
        w.servers[1].drop_next_stats(0).await;
        w.servers[1].drop_next_bodies(0).await;
        let run3 = w.scrub().await;
        assert_eq!(
            (run3.ended, run3.ok, run3.repaired),
            (ScrubEnd::Quota, 24, 0),
            "full={beta_full}: {run3:?}"
        );
        assert_eq!(w.safety_state(lost).await, "held", "full={beta_full}");
        assert_eq!(w.result(lost).await, "repairing", "full={beta_full}");
        assert_eq!(w.loss_at(lost, "alpha").await, None, "full={beta_full}");
        assert_eq!(w.loss_at(lost, "beta").await, None, "full={beta_full}");
        assert_eq!(
            beta_clock(w.clocks(lost, "beta").await),
            UnixMs(t0),
            "repaired extent must stay out of confirmation queue: full={beta_full}"
        );
    }
}
