//! How many pieces a run gets through, in virtual time.
//!
//! Production recorded 13,210 pieces in a day of 288 runs, 46 a run
//! against a quota of 96, while 15,353 became due. At that pace a piece
//! takes 5.2 s of the run's 240 s. Which calls take it is not known, so
//! each split of the 5.2 s has to fit the day's arrivals.

use super::*;

const RUNS_PER_DAY: u32 = 288;
/// 1,381,791 enrolled pieces, each due every 90 days.
const ARRIVALS_PER_DAY: u32 = 15_353;
const MEASURED_PER_RUN: u32 = 46;

/// (what the time goes to, ms per catalogue call, ms per network pass)
const SPLITS: [(&str, i64, i64); 3] = [
    ("catalogue", 700, 0),
    ("both", 350, 1_300),
    ("network", 0, 2_600),
];

async fn pieces_a_run(catalogue_ms: i64, network_ms: i64) -> (ScrubRun, u32) {
    let w = backlog_world(|_| {}).await;
    let good = w.original("good", 1).await;
    w.backlog(&good).await;
    let delays = Delays::new(&w.bridge().clock, catalogue_ms, network_ms);
    *w.bridge().catalog.sql.delays.borrow_mut() = Some(delays.clone());
    *w.bridge().nntp.delays.borrow_mut() = Some(delays);
    let calls = w.rig.round_trips();
    let run = w.scrub().await;
    (run, w.rig.round_trips() - calls)
}

#[tokio::test(flavor = "current_thread")]
async fn a_day_of_runs_gets_through_more_than_a_day_of_arrivals() {
    let mut short = Vec::new();
    for (bound, catalogue_ms, network_ms) in SPLITS {
        let (run, calls) = pieces_a_run(catalogue_ms, network_ms).await;
        assert_eq!(run.ok, run.checked);
        let day = run.checked * RUNS_PER_DAY;
        eprintln!(
            "{bound}: {} pieces a run, ended {}, {:.2} catalogue calls a piece, {day} a day \
             ({:.2} x arrivals), 5.2 s a piece gives {MEASURED_PER_RUN}",
            run.checked,
            run.ended.as_str(),
            f64::from(calls) / f64::from(run.checked),
            f64::from(day) / f64::from(ARRIVALS_PER_DAY),
        );
        if day < ARRIVALS_PER_DAY * 5 / 4 {
            short.push((bound, day));
        }
    }
    assert!(short.is_empty(), "no lasting catch-up: {short:?}");
}
