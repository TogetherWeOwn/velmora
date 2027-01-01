//! Whether the backlog shrinks at a day's rate of arrivals, in virtual time.
//! Production got through 46 pieces a run, 5.2 s each of the run's 240 s.
//! Which calls take the 5.2 s is not known, so the backlog has to shrink
//! under each split of them.

use super::*;

/// 1,381,791 enrolled pieces, each due every 90 days.
const ARRIVALS_PER_DAY: i64 = 15_353;
const RUNS: usize = 5;
const TICK_MS: i64 = 300_000;

async fn overdue(w: &World) -> i64 {
    let sql = "SELECT COUNT(*) FROM scrub_copies WHERE backbone = 'alpha' AND stat_at <= ?1";
    let db = &w.bridge().catalog.sql.inner;
    let rows = db
        .fixture_query(sql, &[SqlValue::Int(w.now_ms())])
        .await
        .unwrap();
    match &rows[0][..] {
        [SqlValue::Int(n)] => *n,
        other => panic!("{other:?}"),
    }
}

/// The backlog under a delay for each catalogue call and each network pass.
async fn the_backlog_shrinks(bound: &str, catalogue_ms: i64, network_ms: i64) {
    let w = backlog_world(|_| {}).await;
    let good = w.original("good", 1).await;
    w.backlog(&good).await;
    let started = w.now_ms();
    let step = 24 * HOUR_MS / ARRIVALS_PER_DAY;
    let arriving = (RUNS as i64 * TICK_MS / step) as usize;
    let next = [
        presence("alpha", started + step),
        presence("beta", started + step),
    ];
    w.clones(&good, "next", (arriving, step), &next).await;
    let before = overdue(&w).await;
    let delays = Delays::new(&w.bridge().clock, catalogue_ms, network_ms);
    *w.bridge().catalog.sql.delays.borrow_mut() = Some(delays.clone());
    *w.bridge().nntp.delays.borrow_mut() = Some(delays);
    let calls = w.rig.round_trips();
    let mut checked = 0;
    for tick in 1..=RUNS as i64 {
        let run = w.scrub().await;
        assert_eq!(run.ok, run.checked);
        assert!(run.checked <= 96, "the quota holds: {run:?}");
        checked += i64::from(run.checked);
        let took = w.now_ms() - (started + (tick - 1) * TICK_MS);
        assert!(took < 250_000, "the time limit holds: {took} ms");
        w.bridge().clock.set(UnixMs(started + tick * TICK_MS));
    }
    let calls = w.rig.round_trips() - calls;
    let after = overdue(&w).await;
    let arrived = after - before + checked;
    eprintln!(
        "{bound}: {RUNS} runs checked {checked} ({} a run, {} a day), {arrived} came due, \
         overdue {before} -> {after}, {:.2} catalogue calls a piece",
        checked / RUNS as i64,
        checked * 288 / RUNS as i64,
        f64::from(calls) / checked as f64,
    );
    assert!(
        checked * 4 >= arrived * 5,
        "{bound}: {checked} checked, less than 1.25 x the {arrived} that came due"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_backlog_shrinks_when_the_time_goes_to_the_catalogue() {
    the_backlog_shrinks("catalogue", 700, 0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_backlog_shrinks_when_the_time_goes_to_both() {
    the_backlog_shrinks("both", 350, 1_300).await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_backlog_shrinks_when_the_time_goes_to_the_networks() {
    the_backlog_shrinks("network", 0, 2_600).await;
}
