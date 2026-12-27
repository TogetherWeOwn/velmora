mod intent_support;
mod service_support;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use intent_support::*;
use service_support::*;
use velmora_bridge::ports::Catalog;
use velmora_bridge::*;

const KEY: &str = "k";
const SLICES: usize = 5;
const DAY_MS: i64 = 25 * HOUR_MS;

struct Setup {
    rig: Rig,
    bucket: Bucket,
    signer: Signer,
    old: Vec<u8>,
    new: Vec<u8>,
}

async fn setup_with(cfg: config::BridgeConfig) -> Setup {
    let rig = rig_with_selected(NoNntp, cfg);
    let (bucket, signer) = rig.standard(BUCKET).await;
    let old = pattern(9, 100);
    rig.put(&signer, BUCKET, KEY, &old).await.expect(200);
    rig.bridge.clock.advance_ms(1000);
    Setup {
        rig,
        bucket,
        signer,
        old,
        new: pattern(1, SLICES * SLICE),
    }
}

async fn setup() -> Setup {
    setup_with(small_config()).await
}

impl Setup {
    fn put(&self) -> Running<'static, Resp> {
        self.put_to(KEY, &self.new)
    }

    fn put_to(&self, key: &str, body: &[u8]) -> Running<'static, Resp> {
        let req = mode_req(&self.rig, &self.signer, key, body, Mode::Literal);
        start(&self.rig, req)
    }

    async fn put_stopped(&self, at: impl Fn(&Point) -> bool) -> Running<'static, Resp> {
        step_to(&self.rig, self.put(), |rig| at(&point(rig)))
            .await
            .stalled()
    }

    async fn body(&self) -> Vec<u8> {
        get(&self.rig, &self.signer, KEY)
            .await
            .expect(200)
            .body
            .clone()
    }

    fn write(&self) -> String {
        let rows = intents(&self.rig);
        assert!(rows.iter().all(|i| i.write == rows[0].write));
        rows[0].write.clone()
    }

    async fn sweep(&self, write: &str) -> JobOutcome {
        self.rig.bridge.run_job(&sweep_job(write)).await
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Point {
    rows: usize,
    named: bool,
    blobs: usize,
    counter: i64,
    stamps: usize,
    record: bool,
    published: bool,
}

fn point(rig: &Rig) -> Point {
    let rows = intents(rig);
    Point {
        rows: rows.len(),
        named: rows.iter().any(|i| i.generation.is_some()),
        blobs: blobs(rig).len() - 1,
        counter: number(
            rig,
            "SELECT COALESCE((SELECT counter FROM rollback_stamp), 0)",
        ),
        stamps: stamps(rig).len(),
        record: records(rig).len() == 2,
        published: rig.count("generations") == 2,
    }
}

fn unpublished(rig: &Rig) -> Vec<String> {
    let have = column(rig, "SELECT id FROM generations");
    records(rig)
        .into_iter()
        .filter(|id| !have.contains(id))
        .collect()
}

async fn sweep_out(rig: &Rig) {
    for _ in 0..4 {
        if sweep_tick(rig).await == 0 {
            return;
        }
    }
    panic!("the sweep does not come to an end: {:?}", intents(rig));
}

fn kept(rig: &Rig) -> bool {
    states(rig) == [("kept".to_string(), SLICES)]
}

#[tokio::test(flavor = "current_thread")]
async fn a_sliced_write_goes_through_its_steps_in_one_order() {
    let mut seen: Vec<Point> = Vec::new();
    let mut n = 0;
    let answer = loop {
        let s = setup().await;
        let ran = run_until(&s.rig, s.put(), n, Trip::Stall).await;
        let at = point(&s.rig);
        if seen.last() != Some(&at) {
            seen.push(at);
        }
        if let Ran::Done(r) = ran {
            break r;
        }
        n += 1;
    };
    answer.expect(200);

    let mut at = Point {
        rows: 0,
        named: false,
        blobs: 0,
        counter: 0,
        stamps: 0,
        record: false,
        published: false,
    };
    let mut expected = vec![at.clone()];
    let mut then = |change: &dyn Fn(&mut Point)| {
        change(&mut at);
        expected.push(at.clone());
    };
    then(&|p| p.rows = SLICES);
    for _ in 0..SLICES {
        then(&|p| p.blobs += 1);
    }
    then(&|p| p.named = true);
    then(&|p| p.counter = 1);
    then(&|p| p.stamps = 1);
    then(&|p| p.record = true);
    then(&|p| {
        p.published = true;
        p.rows = 0;
        p.named = false;
    });
    then(&|p| p.counter = 2);
    then(&|p| p.stamps = 2);
    assert_eq!(seen, expected);
}

async fn settles(mut s: Setup, answered: Option<u16>, what: &str) {
    let rig = &s.rig;
    assert!(broken(rig).is_empty(), "{what}");
    let all = records(rig);

    sweep_tick(rig).await;
    assert_eq!(records(rig), all, "{what}");
    assert!(broken(rig).is_empty(), "{what}");
    if answered == Some(200) {
        assert!(s.body().await == s.new, "{what}");
    }

    rig.bridge.clock.advance_ms(DAY_MS);
    sweep_out(rig).await;
    assert_eq!(records(rig), all, "{what}: the sweep deletes no record");
    assert!(broken(rig).is_empty(), "{what}");
    let pending = unpublished(rig);
    let rows = intents(rig);
    let stats = intent_status(rig).await;
    if pending.is_empty() {
        assert!(rows.is_empty(), "{what}: {rows:?}");
        assert!(orphans(rig).is_empty(), "{what}");
        assert_eq!(stats["anomalies"], 0, "{what}");
    } else {
        assert_eq!(pending.len(), 1, "{what}");
        assert!(kept(rig), "{what}: {rows:?}");
        assert!(
            rows.iter()
                .all(|i| i.generation.as_deref() == Some(pending[0].as_str())),
            "{what}"
        );
        let named: Vec<String> = rows.iter().map(|i| i.extent.clone()).collect();
        assert_eq!(orphans(rig), named, "{what}");
        assert_eq!(stats["anomalies"], 1, "{what}");
        assert_eq!(stats["kept_writes"], 1, "{what}");
        assert_eq!(stats["kept_slices"], SLICES, "{what}");
    }
    assert_eq!(stats["waiting_writes"], 0, "{what}");
    let now = s.body().await;
    assert!(now == s.old || now == s.new, "{what}");
    if answered == Some(200) {
        assert!(now == s.new, "{what}");
    }

    let expect_new = now == s.new || !pending.is_empty();
    restore(&mut s.rig).await;
    let after = s.body().await;
    assert!(
        after
            == if expect_new {
                s.new.clone()
            } else {
                s.old.clone()
            },
        "{what}"
    );
    assert!(broken(&s.rig).is_empty(), "{what}");
    assert!(unpublished(&s.rig).is_empty(), "{what}");
    assert!(intents(&s.rig).is_empty(), "{what}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_that_stops_at_any_call_leaves_nothing_broken() {
    for trip in [Trip::Stall, Trip::Fail, Trip::Lost] {
        let mut n = 0;
        loop {
            let s = setup().await;
            let ran = run_until(&s.rig, s.put(), n, trip).await;
            let reached = s.rig.trip().tripped();
            s.rig.trip().disarm();
            let answered = ran.done().map(|r| r.status);
            if !reached {
                assert_eq!(answered, Some(200));
                assert!(n > 18, "the request made {n} calls");
                break;
            }
            settles(s, answered, &format!("{trip:?} at call {n}")).await;
            n += 1;
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_killed_after_slice_k_is_swept_after_the_grace_period() {
    for k in 0..=SLICES {
        let s = setup().await;
        drop(s.put_stopped(|p| p.rows == SLICES && p.blobs == k).await);
        s.rig.trip().disarm();
        assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
        assert_eq!(orphans(&s.rig).len(), k);

        s.rig.bridge.clock.advance_ms(24 * HOUR_MS);
        assert_eq!(sweep_tick(&s.rig).await, 0);
        assert_eq!(s.sweep(&s.write()).await, JobOutcome::Ack);
        assert_eq!(orphans(&s.rig).len(), k, "a job sent early deletes nothing");
        assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
        let stats = intent_status(&s.rig).await;
        assert_eq!(
            (&stats["open_writes"], &stats["waiting_writes"]),
            (&1.into(), &0.into())
        );

        s.rig.bridge.clock.advance_ms(1);
        let stats = intent_status(&s.rig).await;
        assert_eq!(
            (&stats["open_writes"], &stats["waiting_writes"]),
            (&0.into(), &1.into())
        );
        assert_eq!(stats["oldest_waiting_at"], intents(&s.rig)[0].created_at);
        assert_eq!(sweep_tick(&s.rig).await, 1);
        assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
        assert_eq!(blobs(&s.rig).len(), 1);
        assert!(s.body().await == s.old);
        assert_eq!(intent_status(&s.rig).await["anomalies"], 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn killed_between_record_and_publish_everything_is_kept_and_a_replay_publishes_it() {
    let mut s = setup().await;
    drop(s.put_stopped(|p| p.record).await);
    s.rig.trip().disarm();
    assert!(!point(&s.rig).published);
    let record = unpublished(&s.rig);
    assert_eq!(record.len(), 1);
    assert_eq!(sweep_tick(&s.rig).await, 0, "the rows are open");

    s.rig.bridge.clock.advance_ms(DAY_MS);
    let late = start_job(&s.rig, sweep_job(&s.write()));
    let late = step_to(&s.rig, late, |rig| {
        states(rig) == [("sweeping".to_string(), SLICES)]
    })
    .await
    .stalled();
    let late = resume_until(&s.rig, late, 1, Trip::Stall).await.stalled();
    assert_eq!(states(&s.rig), [("sweeping".to_string(), SLICES)]);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(kept(&s.rig));
    assert_eq!(intent_status(&s.rig).await["anomalies"], 1);
    assert_eq!(resume(&s.rig, late).await, JobOutcome::Ack);
    assert_eq!(unpublished(&s.rig), record);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    let first = intent_status(&s.rig).await;
    assert_eq!(first["kept_writes"], 1);
    assert_eq!(first["kept_slices"], SLICES);
    assert_eq!(first["anomalies"], 1);
    assert_eq!(first["waiting_writes"], 0);

    assert_eq!(sweep_tick(&s.rig).await, 0);
    assert_eq!(s.sweep(&s.write()).await, JobOutcome::Ack);
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 0);
    assert_eq!(intent_status(&s.rig).await, first);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    assert!(s.body().await == s.old);

    restore(&mut s.rig).await;
    assert!(s.body().await == s.new);
    assert!(orphans(&s.rig).is_empty() && broken(&s.rig).is_empty());
    assert!(intents(&s.rig).is_empty());
    assert_eq!(intent_status(&s.rig).await["kept_writes"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_of_the_tenant_layout_keeps_its_slices_from_the_sweep() {
    use velmora_bridge::recovery::Layout;

    let tenant = Layout::default_tenant();
    let in_tenant = |rig: &Rig| keys_under(rig, &tenant.generation_prefix()).len();
    let mut cfg = small_config();
    cfg.records = tenant.clone();
    let mut s = setup_with(cfg).await;
    assert_eq!((in_tenant(&s.rig), records(&s.rig).len()), (1, 0));
    drop(
        step_to(&s.rig, s.put(), |rig| in_tenant(rig) == 2)
            .await
            .stalled(),
    );
    s.rig.trip().disarm();
    assert_eq!(s.rig.count("generations"), 1, "not published");
    assert!(records(&s.rig).is_empty(), "no record of the flat layout");

    Rc::get_mut(&mut s.rig.bridge)
        .expect("no request is under way")
        .cfg
        .records = Layout::flat();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(kept(&s.rig));
    assert_eq!(intent_status(&s.rig).await["anomalies"], 1);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 0);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    assert!(s.body().await == s.old);

    restore(&mut s.rig).await;
    assert!(s.body().await == s.new);
    assert!(orphans(&s.rig).is_empty() && broken(&s.rig).is_empty());
    assert!(intents(&s.rig).is_empty());
    assert_eq!(in_tenant(&s.rig), 2);
}

fn refuse_publishes(s: &Setup, times: u32) -> Rc<Cell<u32>> {
    fn install(bridge: Rc<TestBridge<NoNntp>>, bucket: String, left: Rc<Cell<u32>>) {
        let again = Rc::clone(&bridge);
        let hook =
            move |key: &str| {
                match key.strip_prefix("m/g_") {
                    Some(rest) if left.get() > 0 => {
                        left.set(left.get() - 1);
                        let ms = i64::from_str_radix(&rest[..13], 16).unwrap();
                        let floor = format!("g_{:013x}{}", ms + 1, &rest[13..]);
                        again.catalog.sql.inner.fixture_query_now(
                        "INSERT INTO key_floors(bucket_id, key, floor_id) VALUES (?1, ?2, ?3) \
                         ON CONFLICT(bucket_id, key) DO UPDATE SET floor_id = excluded.floor_id",
                        &[
                            velmora_bridge::SqlValue::Text(bucket.as_str().into()),
                            velmora_bridge::SqlValue::Text(KEY.into()),
                            velmora_bridge::SqlValue::Text(floor),
                        ],
                    ).unwrap();
                    }
                    _ => {}
                }
                if left.get() > 0 {
                    install(Rc::clone(&again), bucket, left);
                }
            };
        bridge.safety.before_put.replace(Some(Box::new(hook)));
    }
    let left = Rc::new(Cell::new(times));
    install(
        Rc::clone(&s.rig.bridge),
        s.bucket.id.as_str().to_string(),
        Rc::clone(&left),
    );
    left
}

#[tokio::test(flavor = "current_thread")]
async fn a_publish_refused_once_is_tried_again_under_a_later_id() {
    let s = setup().await;
    let left = refuse_publishes(&s, 1);
    s.put().await.expect(200);
    assert_eq!(left.get(), 0);
    assert!(s.body().await == s.new);
    assert!(unpublished(&s.rig).is_empty(), "the refused record went");
    assert!(intents(&s.rig).is_empty() && orphans(&s.rig).is_empty());
    assert_eq!(stamps(&s.rig).len(), 3);
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 0);
    assert!(s.body().await == s.new);
}

#[tokio::test(flavor = "current_thread")]
async fn a_publish_refused_to_the_end_removes_its_record_and_gives_the_slices_up() {
    let s = setup().await;
    let left = refuse_publishes(&s, 100);
    s.put().await.expect_error(503, "SlowDown");
    assert_eq!(left.get(), 96, "four tries");
    s.rig.bridge.safety.before_put.replace(None);
    assert!(unpublished(&s.rig).is_empty());
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);
    assert_eq!(orphans(&s.rig).len(), SLICES);

    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
    assert!(s.body().await == s.old);
    assert_eq!(intent_status(&s.rig).await["anomalies"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_publish_whose_record_cannot_be_removed_keeps_everything() {
    let s = setup().await;
    refuse_publishes(&s, 1);
    s.rig.bridge.safety.fail_record_deletes.set(3);
    s.put().await.expect_error(500, "InternalError");
    assert_eq!(unpublished(&s.rig).len(), 1);
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    assert_eq!(sweep_tick(&s.rig).await, 0);

    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(kept(&s.rig));
    assert_eq!(unpublished(&s.rig).len(), 1);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    assert_eq!(intent_status(&s.rig).await["anomalies"], 1);
    assert!(s.body().await == s.old);
}

#[tokio::test(flavor = "current_thread")]
async fn an_unanswered_publish_that_committed_stays_readable() {
    let s = setup().await;
    s.rig
        .bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::Applied));
    s.put().await.expect_error(500, "InternalError");
    assert!(intents(&s.rig).is_empty());
    assert!(s.body().await == s.new);
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 0);
    assert!(s.body().await == s.new);
    assert!(broken(&s.rig).is_empty() && orphans(&s.rig).is_empty());
    assert_eq!(intent_status(&s.rig).await["anomalies"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn an_unanswered_publish_that_did_not_commit_is_kept() {
    let mut s = setup().await;
    s.rig
        .bridge
        .catalog
        .sql
        .fail_publish
        .set(Some(PublishFault::NotApplied));
    s.put().await.expect_error(500, "InternalError");
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    assert_eq!(unpublished(&s.rig).len(), 1);
    assert_eq!(sweep_tick(&s.rig).await, 0);

    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(kept(&s.rig));
    assert_eq!(unpublished(&s.rig).len(), 1);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    assert_eq!(intent_status(&s.rig).await["anomalies"], 1);
    assert!(s.body().await == s.old);
    restore(&mut s.rig).await;
    assert!(s.body().await == s.new);
}

#[tokio::test(flavor = "current_thread")]
async fn a_writer_older_than_twelve_hours_gives_up_before_its_record() {
    let s = setup().await;
    let fut = s.put_stopped(|p| p.blobs == SLICES - 1).await;
    s.rig
        .bridge
        .clock
        .advance_ms(intents::WRITER_MAX_AGE_MS + 1);
    resume(&s.rig, fut).await.expect_error(503, "SlowDown");
    assert!(unpublished(&s.rig).is_empty());
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);
    assert!(stamps(&s.rig).is_empty());
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());

    let s = setup().await;
    let fut = s.put_stopped(|p| p.blobs == SLICES - 1).await;
    s.rig.bridge.clock.advance_ms(intents::WRITER_MAX_AGE_MS);
    resume(&s.rig, fut).await.expect(200);
    assert!(s.body().await == s.new);
}

#[tokio::test(flavor = "current_thread")]
async fn the_sweep_first_then_the_publish_publishes_nothing() {
    let s = setup().await;
    let fut = s.put_stopped(|p| p.stamps == 1).await;
    assert!(!point(&s.rig).record);
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
    let r = resume(&s.rig, fut).await;
    assert!(r.status >= 500, "{}", r.text());
    assert_eq!(s.rig.count("generations"), 1);
    assert!(
        unpublished(&s.rig).is_empty(),
        "the writer removed its record"
    );
    assert!(broken(&s.rig).is_empty());
    assert!(s.body().await == s.old);

    let s = setup().await;
    let fut = s.put_stopped(|p| p.record).await;
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(kept(&s.rig));
    let r = resume(&s.rig, fut).await;
    assert!(r.status >= 500, "{}", r.text());
    assert_eq!(s.rig.count("generations"), 1);
    assert!(broken(&s.rig).is_empty());
    assert_eq!(orphans(&s.rig).len(), SLICES);
    assert!(s.body().await == s.old);

    let s = setup().await;
    let fut = s.put_stopped(|p| p.record).await;
    let write = s.write();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    let job = step_to(&s.rig, start_job(&s.rig, sweep_job(&write)), |rig| {
        states(rig) == [("sweeping".to_string(), SLICES)]
    })
    .await
    .stalled();
    let r = resume(&s.rig, fut).await;
    assert!(r.status >= 500, "{}", r.text());
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(s.rig.count("generations"), 1);
    assert!(broken(&s.rig).is_empty());
    assert!(s.body().await == s.old);
}

#[tokio::test(flavor = "current_thread")]
async fn the_publish_first_then_the_sweep_deletes_nothing() {
    let s = setup().await;
    let fut = s.put_stopped(|p| p.record).await;
    let write = s.write();
    resume(&s.rig, fut).await.expect(200);
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(s.sweep(&write).await, JobOutcome::Ack);
    assert!(s.body().await == s.new);
    assert!(broken(&s.rig).is_empty());
    assert_eq!(intent_status(&s.rig).await["anomalies"], 0);

    let s = setup().await;
    let fut = s.put_stopped(|p| p.record).await;
    let write = s.write();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    let calls = s.rig.trip().calls();
    let job = run_until(&s.rig, start_job(&s.rig, sweep_job(&write)), 2, Trip::Stall)
        .await
        .stalled();
    assert_eq!(s.rig.trip().calls(), calls + 3);
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    resume(&s.rig, fut).await.expect(200);
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert!(s.body().await == s.new);
    assert!(broken(&s.rig).is_empty() && orphans(&s.rig).is_empty());

    let s = setup().await;
    let fut = s.put_stopped(|p| p.record).await;
    snapshot(&s.rig);
    resume(&s.rig, fut).await.expect(200);
    sql(
        &s.rig,
        "INSERT INTO write_intents SELECT * FROM snap_write_intents; \
         UPDATE write_intents SET state = 'abandoned';",
    );
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(intents(&s.rig).is_empty());
    assert_eq!(intent_status(&s.rig).await["anomalies"], 1);
    assert!(broken(&s.rig).is_empty());
    assert!(s.body().await == s.new);
}

fn slice_puts(rig: &Rig) -> Vec<(String, [u8; 32])> {
    let puts = rig.bridge.safety.puts.borrow();
    puts.iter()
        .filter(|(key, _)| key.starts_with("x/"))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn a_slice_put_that_fails_is_sent_again_with_the_same_bytes() {
    for trip in [Trip::Fail, Trip::Lost] {
        for k in [1, 2, SLICES - 1] {
            let s = setup().await;
            let before = slice_puts(&s.rig).len();
            let fut = s
                .put_stopped(|p| p.rows == SLICES && p.blobs == k - 1)
                .await;
            let what = format!("{trip:?} at slice {k}");
            let answer = resume_until(&s.rig, fut, 0, trip).await.done();
            answer.expect(&what).expect(200);

            let puts = slice_puts(&s.rig).split_off(before);
            assert_eq!(puts.len(), SLICES + 1, "{what}");
            assert_eq!(puts[k], puts[k + 1], "{what}: the same key and bytes");
            let keys: BTreeSet<&String> = puts.iter().map(|(key, _)| key).collect();
            assert_eq!(keys.len(), SLICES, "{what}");
            assert!(s.body().await == s.new, "{what}");
            assert!(broken(&s.rig).is_empty() && orphans(&s.rig).is_empty());
            assert!(intents(&s.rig).is_empty(), "{what}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_slice_put_that_keeps_failing_ends_the_write_after_three_attempts() {
    let s = setup().await;
    let before = slice_puts(&s.rig).len();
    *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("x/".into());
    s.put().await.expect_error(500, "InternalError");
    *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = None;

    let puts = slice_puts(&s.rig).split_off(before);
    assert_eq!(puts.len(), 3);
    assert!(puts.iter().all(|put| put == &puts[0]));
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);
    assert!(stamps(&s.rig).is_empty() && unpublished(&s.rig).is_empty());
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
    assert!(s.body().await == s.old);
}

#[tokio::test(flavor = "current_thread")]
async fn a_publish_whose_intents_name_other_extents_is_refused() {
    let s = setup().await;
    let fut = s.put_stopped(|p| p.record).await;
    sql(
        &s.rig,
        "UPDATE write_intents SET extent_id = extent_id || 'z'",
    );
    let r = resume(&s.rig, fut).await;
    assert!(r.status >= 500, "{}", r.text());
    assert_eq!(s.rig.count("generations"), 1);
    assert_eq!(s.rig.count("extents"), 1);
    assert!(unpublished(&s.rig).is_empty(), "the record was removed");
    assert_eq!(s.rig.count("write_intents"), SLICES as i64);
    assert!(s.body().await == s.old);
}

#[tokio::test(flavor = "current_thread")]
async fn a_writer_whose_rows_are_not_open_writes_no_record() {
    for tamper in [
        "UPDATE write_intents SET state = 'sweeping'",
        "UPDATE write_intents SET state = 'kept'",
        "UPDATE write_intents SET state = 'sweeping' \
          WHERE extent_id = (SELECT MIN(extent_id) FROM write_intents)",
        "DELETE FROM write_intents WHERE extent_id = (SELECT MIN(extent_id) FROM write_intents)",
        "DELETE FROM write_intents",
    ] {
        let s = setup().await;
        let fut = s.put_stopped(|p| p.blobs == SLICES).await;
        sql(&s.rig, tamper);
        let rows = intents(&s.rig);
        let r = resume(&s.rig, fut).await;
        assert!(r.status >= 500, "{tamper}: {}", r.text());
        let at = point(&s.rig);
        assert_eq!((at.counter, at.stamps), (0, 0), "{tamper}");
        assert!(!at.named && !at.record && !at.published, "{tamper}");
        let after = intents(&s.rig);
        assert_eq!(after.len(), rows.len(), "{tamper}");
        for (was, is) in rows.iter().zip(&after) {
            let expected = match was.state.as_str() {
                "open" => "abandoned",
                other => other,
            };
            assert_eq!(is.state, expected, "{tamper}");
        }
        assert!(s.body().await == s.old, "{tamper}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn giving_up_changes_open_rows_only() {
    let s = setup().await;
    drop(s.put_stopped(|p| p.blobs == SLICES).await);
    s.rig.trip().disarm();
    let write = WriteId::new(s.write());
    let catalog = &s.rig.bridge.catalog;
    for state in ["sweeping", "kept", "abandoned"] {
        sql(
            &s.rig,
            &format!("UPDATE write_intents SET state = '{state}'"),
        );
        catalog.abandon_intents(&write).await.unwrap();
        assert_eq!(states(&s.rig), [(state.to_string(), SLICES)]);
    }
    sql(&s.rig, "UPDATE write_intents SET state = 'open'");
    catalog.abandon_intents(&write).await.unwrap();
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_write_without_an_answer_leaves_the_rows_open() {
    let s = setup().await;
    let calls = s.rig.trip().calls();
    drop(s.put_stopped(|p| p.record).await);
    let skip = s.rig.trip().calls() - calls - 2;

    for trip in [Trip::Fail, Trip::Lost] {
        let mut s = setup().await;
        let ran = run_until(&s.rig, s.put(), skip, trip).await;
        assert!(s.rig.trip().tripped());
        ran.done()
            .expect("an answer")
            .expect_error(500, "InternalError");
        let at = point(&s.rig);
        assert_eq!(at.stamps, 1, "{trip:?}: the call was the put of the record");
        assert_eq!(at.record, trip == Trip::Lost, "{trip:?}");
        assert!(at.named && !at.published, "{trip:?}");
        assert_eq!(states(&s.rig), [("open".to_string(), SLICES)], "{trip:?}");
        assert_eq!(sweep_tick(&s.rig).await, 0, "{trip:?}");

        s.rig.bridge.clock.advance_ms(DAY_MS);
        assert_eq!(sweep_tick(&s.rig).await, 1, "{trip:?}");
        if trip == Trip::Lost {
            assert!(kept(&s.rig));
            assert_eq!(orphans(&s.rig).len(), SLICES);
            restore(&mut s.rig).await;
            assert!(s.body().await == s.new);
        } else {
            assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
            assert!(s.body().await == s.old);
        }
        assert!(broken(&s.rig).is_empty(), "{trip:?}");
    }
}

fn guard_rows(s: &Setup, state: &str, names: &str) -> WriteId {
    let rows = match names {
        "extent" => format!(
            "INSERT INTO write_intents(extent_id, write_id, state, created_at) \
             SELECT id, 'w_guard', '{state}', 0 FROM extents"
        ),
        "generation" => format!(
            "INSERT INTO write_intents(extent_id, write_id, state, created_at, generation_id) \
             SELECT 'x_none', 'w_guard', '{state}', 0, id FROM generations"
        ),
        _ => format!(
            "INSERT INTO write_intents(extent_id, write_id, state, created_at) \
             VALUES ('x_none', 'w_guard', '{state}', 0)"
        ),
    };
    sql(&s.rig, "DELETE FROM write_intents");
    sql(&s.rig, &rows);
    WriteId::new("w_guard")
}

#[expect(clippy::disallowed_methods)]
#[tokio::test(flavor = "current_thread")]
async fn a_write_with_a_catalogue_row_is_neither_fenced_nor_held() {
    let s = setup().await;
    let catalog = &s.rig.bridge.catalog;
    let all = blobs(&s.rig);
    let now = s.rig.now();
    for names in ["extent", "generation"] {
        let before = intent_status(&s.rig).await["anomalies"].as_u64().unwrap();
        let write = guard_rows(&s, "abandoned", names);
        assert_eq!(
            catalog.fence_intents(&write, now, None).await.unwrap(),
            IntentFence::Published,
            "{names}"
        );
        assert_eq!(s.rig.count("write_intents"), 0, "{names}");
        assert_eq!(
            intent_status(&s.rig).await["anomalies"],
            before + 1,
            "{names}"
        );

        let write = guard_rows(&s, "sweeping", names);
        assert!(
            !catalog.hold_intent_fence(&write, 1, None).await.unwrap(),
            "{names}"
        );
        let write = guard_rows(&s, "sweeping", "nothing");
        assert!(catalog.hold_intent_fence(&write, 1, None).await.unwrap());
        let write = guard_rows(&s, "sweeping", names);
        assert_eq!(s.sweep(write.as_str()).await, JobOutcome::Ack, "{names}");
        assert_eq!(blobs(&s.rig), all, "{names}");
        assert!(s.body().await == s.old, "{names}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn under_a_replay_no_intent_batch_goes_through() {
    let s = setup().await;
    let catalog = &s.rig.bridge.catalog;
    let now = s.rig.now();
    catalog
        .restore_begin(UnixMs(0), now)
        .await
        .unwrap()
        .unwrap();

    let write = guard_rows(&s, "sweeping", "nothing");
    assert!(!catalog.hold_intent_fence(&write, 1, None).await.unwrap());
    for names in ["extent", "generation"] {
        let write = guard_rows(&s, "abandoned", names);
        assert_eq!(
            catalog.fence_intents(&write, now, None).await.unwrap(),
            IntentFence::Refused,
            "{names}"
        );
        assert_eq!(states(&s.rig), [("abandoned".to_string(), 1)], "{names}");
    }
    assert_eq!(
        number(
            &s.rig,
            "SELECT COUNT(*) FROM meta WHERE k = 'intent_anomalies'"
        ),
        0
    );
}

#[tokio::test(flavor = "current_thread")]
async fn only_fenced_rows_are_dropped_and_they_count_as_waiting() {
    let s = setup().await;
    let catalog = &s.rig.bridge.catalog;
    for state in ["open", "abandoned", "kept"] {
        let write = guard_rows(&s, state, "nothing");
        catalog.drop_intents(&write).await.unwrap();
        assert_eq!(states(&s.rig), [(state.to_string(), 1)]);
    }
    let write = guard_rows(&s, "sweeping", "nothing");
    let stats = intent_status(&s.rig).await;
    assert_eq!(stats["waiting_writes"], 1);
    assert_eq!(stats["oldest_waiting_at"], 0);
    assert_eq!(stats["open_writes"], 0);
    catalog.drop_intents(&write).await.unwrap();
    assert_eq!(s.rig.count("write_intents"), 0);
    assert_eq!(intent_status(&s.rig).await["waiting_writes"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn the_oldest_kept_write_is_the_earliest_kept_row_only() {
    let s = setup().await;
    sql(&s.rig, "DELETE FROM write_intents");
    sql(
        &s.rig,
        "INSERT INTO write_intents(extent_id, write_id, state, created_at) VALUES \
           ('x_a', 'w_a_late', 'kept', 500), \
           ('x_b', 'w_b_early', 'kept', 300), \
           ('x_c', 'w_b_early', 'kept', 300), \
           ('x_d', 'w_c_older', 'abandoned', 100)",
    );
    let stats = intent_status(&s.rig).await;
    assert_eq!(stats["kept_writes"], 2);
    assert_eq!(stats["kept_slices"], 3);
    assert_eq!(stats["oldest_kept_at"], 300);
    assert_eq!(stats["waiting_writes"], 1);
    assert_eq!(stats["oldest_waiting_at"], 100);

    sql(
        &s.rig,
        "DELETE FROM write_intents WHERE write_id = 'w_b_early'",
    );
    assert_eq!(intent_status(&s.rig).await["oldest_kept_at"], 500);
    sql(&s.rig, "DELETE FROM write_intents WHERE state = 'kept'");
    let stats = intent_status(&s.rig).await;
    assert!(stats["oldest_kept_at"].is_null());
    assert_eq!(stats["oldest_waiting_at"], 100);
}

#[tokio::test(flavor = "current_thread")]
async fn the_fence_and_the_hold_fail_below_the_counter_that_was_compared() {
    let s = setup().await;
    s.put_to("other", &s.new).await.expect(200);
    let counter = u64::try_from(point(&s.rig).counter).unwrap();
    assert_eq!(counter, 2);
    let catalog = &s.rig.bridge.catalog;
    let now = s.rig.now();

    let write = guard_rows(&s, "abandoned", "nothing");
    let ahead = Some(counter + 1);
    assert_eq!(
        catalog.fence_intents(&write, now, ahead).await.unwrap(),
        IntentFence::Refused
    );
    assert_eq!(states(&s.rig), [("abandoned".to_string(), 1)]);
    for seen in [Some(counter), Some(counter - 1), None] {
        let write = guard_rows(&s, "abandoned", "nothing");
        let fence = catalog.fence_intents(&write, now, seen).await.unwrap();
        assert!(matches!(fence, IntentFence::Fenced { .. }), "{seen:?}");
        assert!(!catalog.hold_intent_fence(&write, 1, ahead).await.unwrap());
        assert_eq!(states(&s.rig), [("sweeping".to_string(), 1)]);
        assert!(catalog.hold_intent_fence(&write, 1, seen).await.unwrap());
    }
    sql(&s.rig, "DELETE FROM rollback_stamp");
    let write = guard_rows(&s, "abandoned", "nothing");
    assert_eq!(
        catalog.fence_intents(&write, now, Some(1)).await.unwrap(),
        IntentFence::Refused
    );
    let write = guard_rows(&s, "sweeping", "nothing");
    assert!(!catalog.hold_intent_fence(&write, 1, Some(1)).await.unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_restore_between_the_rollback_check_and_its_batch_stops_the_job() {
    let recorded = |s: &Setup| {
        number(
            &s.rig,
            "SELECT COUNT(*) FROM rollback_stamp WHERE rolled_back_at IS NOT NULL",
        )
    };

    let s = setup().await;
    drop(s.put_stopped(|p| p.blobs == SLICES).await);
    s.rig.trip().disarm();
    let write = s.write();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    snapshot(&s.rig);
    s.put_to("other", &s.new).await.expect(200);
    let job = run_until(&s.rig, start_job(&s.rig, sweep_job(&write)), 2, Trip::Stall)
        .await
        .stalled();
    rollback(&s.rig);
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    assert_eq!(orphans(&s.rig).len(), 2 * SLICES, "nothing was deleted");
    assert_eq!(recorded(&s), 0, "the batch refused, not a second check");

    let s = setup().await;
    drop(s.put_stopped(|p| p.blobs == SLICES).await);
    s.rig.trip().disarm();
    let write = s.write();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    let job = step_to(&s.rig, start_job(&s.rig, sweep_job(&write)), |rig| {
        states(rig) == [("sweeping".to_string(), SLICES)]
    })
    .await
    .stalled();
    snapshot(&s.rig);
    resume(&s.rig, s.put_to("other", &s.new)).await.expect(200);
    let calls = s.rig.trip().calls();
    let job = resume_until(&s.rig, job, 2, Trip::Stall).await.stalled();
    assert_eq!(s.rig.trip().calls(), calls + 3);
    rollback(&s.rig);
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(states(&s.rig), [("sweeping".to_string(), SLICES)]);
    assert_eq!(orphans(&s.rig).len(), 2 * SLICES, "nothing was deleted");
    assert_eq!(recorded(&s), 0, "the batch refused, not a second check");
}

async fn kept_write(s: &Setup) -> (String, i64) {
    drop(s.put_stopped(|p| p.record).await);
    s.rig.trip().disarm();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(kept(&s.rig));
    let record = unpublished(&s.rig);
    assert_eq!(record.len(), 1);
    let minted = i64::from_str_radix(&record[0][2..15], 16).unwrap();
    (record[0].clone(), minted)
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_starts_after_a_kept_record_leaves_its_rows() {
    let mut s = setup().await;
    let (record, minted) = kept_write(&s).await;
    let oldest = intents(&s.rig)[0].created_at;
    assert!(oldest <= minted);
    let first = intent_status(&s.rig).await;
    assert_eq!(first["kept_writes"], 1);
    assert_eq!(first["oldest_kept_at"], oldest);

    let fut = step_to(&s.rig, s.put_to("other", &s.new), |rig| {
        records(rig).len() == 3
    })
    .await
    .stalled();
    drop(fut);
    s.rig.trip().disarm();
    assert_eq!(
        states(&s.rig),
        [("kept".to_string(), SLICES), ("open".to_string(), SLICES)]
    );

    for (since, unread) in [(s.rig.now().0 + 1, 2), (minted + 1, 1)] {
        restore_from(&mut s.rig, since).await;
        assert!(kept(&s.rig), "since {since}: only the kept rows stay");
        assert_eq!(intent_status(&s.rig).await["kept_writes"], 1);
        assert_eq!(intent_status(&s.rig).await["oldest_kept_at"], oldest);
        let left = unpublished(&s.rig);
        assert_eq!(left.len(), unread, "since {since}");
        assert!(left.contains(&record), "since {since}");
        assert_eq!(orphans(&s.rig).len(), unread * SLICES, "since {since}");
        assert!(s.body().await == s.old, "since {since}");
    }

    restore_from(&mut s.rig, minted).await;
    assert!(s.body().await == s.new);
    assert!(intents(&s.rig).is_empty());
    let last = intent_status(&s.rig).await;
    assert_eq!(last["kept_writes"], 0);
    assert!(last["oldest_kept_at"].is_null());
    assert!(unpublished(&s.rig).is_empty() && orphans(&s.rig).is_empty());
    assert!(broken(&s.rig).is_empty());

    let mut s = setup().await;
    kept_write(&s).await;
    let oldest = intents(&s.rig)[0].created_at;
    restore_from(&mut s.rig, oldest).await;
    assert!(s.body().await == s.new);
    assert!(intents(&s.rig).is_empty() && broken(&s.rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn two_begins_at_once_get_two_marks() {
    let s = setup().await;
    let catalog = &s.rig.bridge.catalog;
    let now = s.rig.now();
    let mark = || number(&s.rig, "SELECT started_at FROM restore_state");
    for round in 0..2 {
        let first = run_until(
            &s.rig,
            catalog.restore_begin(UnixMs(500), now),
            1,
            Trip::Stall,
        )
        .await
        .stalled();
        let second = catalog.restore_begin(UnixMs(500), now).await.unwrap();
        let second = second.unwrap();
        assert_eq!(mark(), second.0, "round {round}");
        let first = resume(&s.rig, first).await.unwrap().unwrap();
        assert!(first > second, "round {round}: {first:?} after {second:?}");
        assert_eq!(mark(), first.0, "round {round}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_begin_does_not_move_an_unfinished_replay_to_a_later_point() {
    let s = setup().await;
    let catalog = &s.rig.bridge.catalog;
    let now = s.rig.now();
    let run = catalog.restore_begin(UnixMs(100), now).await.unwrap();
    let run = run.unwrap();
    snapshot(&s.rig);
    sql(
        &s.rig,
        &format!(
            "UPDATE restore_state SET state = 'complete', finished_at = {}",
            now.0
        ),
    );

    let later = run_until(
        &s.rig,
        catalog.restore_begin(UnixMs(500), now),
        1,
        Trip::Stall,
    )
    .await
    .stalled();
    rollback(&s.rig);
    assert_eq!(resume(&s.rig, later).await.unwrap(), Err(UnixMs(100)));
    assert_eq!(
        column(
            &s.rig,
            "SELECT state || ' ' || since_ms || ' ' || started_at FROM restore_state"
        ),
        [format!("replaying 100 {}", run.0)]
    );

    let s = setup().await;
    let catalog = &s.rig.bridge.catalog;
    let later = run_until(
        &s.rig,
        catalog.restore_begin(UnixMs(500), now),
        1,
        Trip::Stall,
    )
    .await
    .stalled();
    catalog
        .restore_begin(UnixMs(100), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resume(&s.rig, later).await.unwrap(), Err(UnixMs(100)));
    assert_eq!(number(&s.rig, "SELECT since_ms FROM restore_state"), 100);
}

#[tokio::test(flavor = "current_thread")]
async fn a_sweep_job_that_stops_at_any_call_is_finished_by_the_next_tick() {
    for keeps in [false, true] {
        for trip in [Trip::Stall, Trip::Fail, Trip::Lost] {
            let mut n = 0;
            loop {
                let s = setup().await;
                drop(
                    s.put_stopped(|p| if keeps { p.record } else { p.blobs == SLICES })
                        .await,
                );
                s.rig.trip().disarm();
                s.rig.bridge.clock.advance_ms(DAY_MS);
                let all = records(&s.rig);
                let jobs = sweep_jobs(&s.rig).await;
                assert_eq!(jobs.len(), 1);

                let job = start_job(&s.rig, jobs[0].clone());
                let ran = run_until(&s.rig, job, n, trip).await;
                let reached = s.rig.trip().tripped();
                s.rig.trip().disarm();
                let what = format!("keeps={keeps} {trip:?} at call {n}");
                match ran.done() {
                    Some(outcome) if !reached => assert_eq!(outcome, JobOutcome::Ack, "{what}"),
                    Some(JobOutcome::Ack) => assert_eq!(trip, Trip::Fail, "{what}"),
                    _ => {}
                }
                assert!(broken(&s.rig).is_empty(), "{what}");

                sweep_out(&s.rig).await;
                assert_eq!(records(&s.rig), all, "{what}");
                assert!(s.body().await == s.old, "{what}");
                let stats = intent_status(&s.rig).await;
                if keeps {
                    assert!(kept(&s.rig), "{what}: {:?}", states(&s.rig));
                    assert_eq!(orphans(&s.rig).len(), SLICES, "{what}");
                    assert_eq!(stats["anomalies"], 1, "{what}");
                    assert_eq!(stats["kept_writes"], 1, "{what}");
                } else {
                    assert!(intents(&s.rig).is_empty(), "{what}");
                    assert!(orphans(&s.rig).is_empty(), "{what}");
                    assert_eq!(stats["anomalies"], 0, "{what}");
                }
                assert_eq!(stats["waiting_writes"], 0, "{what}");
                if !reached {
                    assert!(n >= 4, "the job made {n} calls");
                    break;
                }
                n += 1;
            }
        }
    }
}

thread_local! {
    static ALERTS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn take_alerts() -> Vec<String> {
    ALERTS.with(|a| a.take())
}

#[tokio::test(flavor = "current_thread")]
async fn a_sweep_job_that_fails_says_so_once_with_the_class_of_the_error() {
    const LINE: &str = "intent sweep: a job failed and is tried again: class=";
    trace::log_alerts(|line| ALERTS.with(|a| a.borrow_mut().push(line.to_string())));
    let mut classes = BTreeSet::new();
    for trip in [Trip::Fail, Trip::Lost] {
        let mut n = 0;
        loop {
            let s = setup().await;
            drop(s.put_stopped(|p| p.blobs == SLICES).await);
            s.rig.trip().disarm();
            s.rig.bridge.clock.advance_ms(DAY_MS);
            let write = s.write();
            let jobs = sweep_jobs(&s.rig).await;
            assert_eq!(jobs.len(), 1);
            take_alerts();

            let job = start_job(&s.rig, jobs[0].clone());
            let ran = run_until(&s.rig, job, n, trip).await;
            let reached = s.rig.trip().tripped();
            s.rig.trip().disarm();
            let what = format!("{trip:?} at call {n}");
            let lines = take_alerts();
            match ran.done().expect("a failed call answers") {
                JobOutcome::Ack => assert_eq!(lines, [""; 0], "{what}"),
                JobOutcome::Retry { delay_secs } => {
                    assert!(reached, "{what}");
                    assert_eq!(delay_secs, jobs::INFRA_RETRY_SECS, "{what}");
                    assert_eq!(lines.len(), 1, "{what}: {lines:?}");
                    let class = lines[0].strip_prefix(LINE).expect(&what).to_string();
                    assert!(
                        ["catalog", "blob"].contains(&class.as_str()),
                        "{what}: {class}"
                    );
                    assert!(!lines[0].contains(write.as_str()), "{what}");
                    classes.insert(class);
                }
            }
            sweep_out(&s.rig).await;
            assert!(
                intents(&s.rig).is_empty() && orphans(&s.rig).is_empty(),
                "{what}"
            );
            assert_eq!(take_alerts(), [""; 0], "{what}");
            if !reached {
                assert!(n >= 4, "the job made {n} calls");
                break;
            }
            n += 1;
        }
    }
    assert_eq!(classes.into_iter().collect::<Vec<_>>(), ["blob", "catalog"]);

    // A named generation must be probed before its slices can be kept or swept.
    for (fail_head, expected_outcome, expected_alerts) in [
        (false, JobOutcome::Ack, vec![]),
        (
            true,
            JobOutcome::Retry {
                delay_secs: jobs::INFRA_RETRY_SECS,
            },
            vec![format!("{LINE}blob")],
        ),
    ] {
        let s = setup().await;
        drop(s.put_stopped(|p| p.record).await);
        s.rig.trip().disarm();
        s.rig.bridge.clock.advance_ms(DAY_MS);
        let write = s.write();
        let generation = GenerationId::new(unpublished(&s.rig)[0].clone());
        if fail_head {
            *s.rig.bridge.safety.fail_head.borrow_mut() =
                Some(recovery::generation_key(&generation));
        }
        take_alerts();
        for attempt in 0..2 {
            let what = format!("record HEAD fails={fail_head}, attempt {attempt}");
            assert_eq!(s.sweep(&write).await, expected_outcome, "{what}");
            assert_eq!(take_alerts(), expected_alerts, "{what}");
        }
        *s.rig.bridge.safety.fail_head.borrow_mut() = None;
        assert_eq!(s.sweep(&write).await, JobOutcome::Ack);
        assert_eq!(take_alerts(), [""; 0], "a recovered probe is silent");
    }

    let mut cfg = small_config();
    cfg.intent_sweep = false;
    let s = setup_with(cfg).await;
    drop(s.put_stopped(|p| p.blobs == SLICES).await);
    s.rig.trip().disarm();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    take_alerts();
    assert_eq!(s.sweep(&s.write()).await, JobOutcome::Ack);
    assert_eq!(take_alerts(), [""; 0]);
    s.rig.trip().arm(0, Trip::Fail);
    assert_eq!(
        s.sweep(&s.write()).await,
        JobOutcome::Retry {
            delay_secs: jobs::INFRA_RETRY_SECS
        }
    );
    assert!(s.rig.trip().tripped());
    s.rig.trip().disarm();
    assert_eq!(take_alerts(), [""; 0]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_tick_hands_over_twenty_writes_oldest_first_and_the_switch_stops_it() {
    let mut cfg = small_config();
    cfg.intent_sweep = false;
    let mut s = setup_with(cfg).await;
    drop(s.put_stopped(|p| p.blobs == SLICES).await);
    s.rig.trip().disarm();
    let killed = s.write();
    for i in 0..24 {
        sql(
            &s.rig,
            &format!(
                "INSERT INTO write_intents(extent_id, write_id, state, created_at) \
                 VALUES ('x_gone{i:02}', 'w_gone{i:02}', 'abandoned', {})",
                T0.0 - 1000 + i
            ),
        );
    }
    s.rig.bridge.clock.advance_ms(DAY_MS);

    assert_eq!(sweep_jobs(&s.rig).await.len(), 0);
    assert_eq!(s.sweep(&killed).await, JobOutcome::Ack);
    assert_eq!(s.rig.count("write_intents"), 24 + SLICES as i64);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    let stats = intent_status(&s.rig).await;
    assert_eq!(stats["sweep"], "off");
    assert_eq!(stats["waiting_writes"], 25);
    assert_eq!(stats["oldest_waiting_at"], T0.0 - 1000);

    std::rc::Rc::get_mut(&mut s.rig.bridge)
        .unwrap()
        .cfg
        .intent_sweep = true;
    assert_eq!(intent_status(&s.rig).await["sweep"], "on");
    let jobs = sweep_jobs(&s.rig).await;
    let sent: Vec<String> = jobs
        .iter()
        .map(|j| match j {
            Job::Sweep { write, .. } => write.as_str().to_string(),
            other => panic!("{other:?}"),
        })
        .collect();
    let expected: Vec<String> = (0..20).map(|i| format!("w_gone{i:02}")).collect();
    assert_eq!(sent, expected);
    for job in &jobs {
        assert_eq!(s.rig.bridge.run_job(job).await, JobOutcome::Ack);
    }
    assert_eq!(s.rig.count("write_intents"), 4 + SLICES as i64);
    assert_eq!(sweep_tick(&s.rig).await, 5);
    assert!(intents(&s.rig).is_empty() && orphans(&s.rig).is_empty());
    assert!(s.body().await == s.old);
}

#[tokio::test(flavor = "current_thread")]
async fn a_catalogue_restored_into_an_upload_without_maintenance_loses_nothing() {
    for last_raise_fails in [false, true] {
        restored_into_an_upload(last_raise_fails).await;
    }
}

async fn restored_into_an_upload(last_raise_fails: bool) {
    let mut s = setup().await;
    let fut = s.put_stopped(|p| p.blobs == 2).await;
    snapshot(&s.rig);
    if last_raise_fails {
        let fut = step_to(&s.rig, fut, |rig| point(rig).published)
            .await
            .stalled();
        *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("rs/".into());
        resume(&s.rig, fut).await.expect(200);
        *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
        assert_eq!(point(&s.rig).stamps, 1);
    } else {
        resume(&s.rig, fut).await.expect(200);
        assert_eq!(point(&s.rig).stamps, 2);
    }
    assert!(s.body().await == s.new);
    let all = (blobs(&s.rig), records(&s.rig));

    s.rig.bridge.clock.advance_ms(DAY_MS);
    rollback(&s.rig);
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    assert!(intents(&s.rig).iter().all(|i| i.generation.is_none()));
    let write = s.write();

    assert_eq!(s.sweep(&write).await, JobOutcome::Ack);
    assert_eq!((blobs(&s.rig), records(&s.rig)), all);
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    let report = s.rig.bridge.dispatch().await.unwrap();
    assert!(report.rolled_back);
    assert_eq!(report.sweeps_enqueued, 0);
    assert_eq!(status(&s.rig).await["catalogue_rolled_back"], true);
    s.rig
        .put(&s.signer, BUCKET, "other", b"x")
        .await
        .expect_writes_refused();
    s.put().await.expect_writes_refused();
    assert_eq!(s.sweep(&write).await, JobOutcome::Ack);
    assert_eq!((blobs(&s.rig), records(&s.rig)), all);

    restore(&mut s.rig).await;
    assert!(s.body().await == s.new);
    assert!(intents(&s.rig).is_empty());
    assert!(broken(&s.rig).is_empty() && orphans(&s.rig).is_empty());
    assert_eq!(sweep_tick(&s.rig).await, 0);
    assert_eq!(blobs(&s.rig), all.0);
}

#[tokio::test(flavor = "current_thread")]
async fn the_raise_before_the_record_has_to_succeed() {
    let s = setup().await;
    *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("rs/".into());
    s.put().await.expect_error(503, "SlowDown");
    *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    assert!(
        unpublished(&s.rig).is_empty(),
        "no record without its stamp"
    );
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
    assert!(s.body().await == s.old);
}

#[tokio::test(flavor = "current_thread")]
async fn a_commit_without_its_stamp_is_kept_after_a_restore_and_replayed() {
    for killed in [true, false] {
        let mut s = setup().await;
        let fut = s.put_stopped(|p| p.stamps == 1).await;
        snapshot(&s.rig);
        if killed {
            let fut = step_to(&s.rig, fut, |rig| point(rig).published)
                .await
                .stalled();
            assert_eq!(point(&s.rig).stamps, 1);
            drop(fut);
            s.rig.trip().disarm();
        } else {
            *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("rs/".into());
            resume(&s.rig, fut).await.expect(200);
            *s.rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
            assert_eq!(point(&s.rig).stamps, 1);
        }
        assert!(s.body().await == s.new);
        let all = (blobs(&s.rig), records(&s.rig));

        rollback(&s.rig);
        assert!(!s.rig.bridge.catalogue_rolled_back().await.unwrap());
        assert!(s.body().await == s.old);
        assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
        assert!(intents(&s.rig).iter().all(|i| i.generation.is_some()));

        s.rig.bridge.clock.advance_ms(DAY_MS);
        assert_eq!(sweep_tick(&s.rig).await, 1, "killed={killed}");
        assert!(kept(&s.rig), "killed={killed}");
        assert_eq!((blobs(&s.rig), records(&s.rig)), all, "killed={killed}");
        assert_eq!(intent_status(&s.rig).await["anomalies"], 1);

        restore(&mut s.rig).await;
        assert!(s.body().await == s.new, "killed={killed}");
        assert!(broken(&s.rig).is_empty() && orphans(&s.rig).is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_counter_behind_the_newest_stamp_or_missing_refuses_the_sweep() {
    for tamper in [
        "UPDATE rollback_stamp SET counter = counter - 1",
        "DELETE FROM rollback_stamp",
    ] {
        let s = setup().await;
        s.put_to("other", &s.new).await.expect(200);
        drop(s.put_stopped(|p| p.blobs == SLICES + 5).await);
        s.rig.trip().disarm();
        let write = s.write();
        s.rig.bridge.clock.advance_ms(DAY_MS);
        let all = blobs(&s.rig);

        sql(&s.rig, tamper);
        assert_eq!(s.sweep(&write).await, JobOutcome::Ack, "{tamper}");
        assert_eq!(blobs(&s.rig), all, "{tamper}");
        assert_eq!(states(&s.rig), [("open".to_string(), SLICES)], "{tamper}");
        assert!(s.rig.bridge.catalogue_rolled_back().await.unwrap());
        assert_eq!(sweep_jobs(&s.rig).await.len(), 0, "{tamper}");
        assert_eq!(blobs(&s.rig), all, "{tamper}");
    }

    let s = setup().await;
    s.put_to("other", &s.new).await.expect(200);
    drop(s.put_stopped(|p| p.blobs == SLICES + 5).await);
    s.rig.trip().disarm();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_started_replay_empties_the_intents_and_refuses_every_step() {
    let mut s = setup().await;
    drop(s.put_stopped(|p| p.blobs == SLICES).await);
    s.rig.trip().disarm();
    s.rig.bridge.clock.advance_ms(DAY_MS);
    snapshot(&s.rig);
    let write = WriteId::new(s.write());
    let all = blobs(&s.rig);
    let again = "INSERT INTO write_intents SELECT * FROM snap_write_intents; \
                 UPDATE write_intents SET state = 'abandoned';";
    let catalog = &s.rig.bridge.catalog;

    let point = UnixMs(1_000);
    for (i, since) in [point, point, UnixMs(0)].into_iter().enumerate() {
        if i > 0 {
            sql(&s.rig, again);
            assert_eq!(s.rig.count("write_intents"), SLICES as i64);
        }
        s.rig.bridge.clock.advance_ms(1);
        let begun = catalog.restore_begin(since, s.rig.now()).await.unwrap();
        assert!(begun.is_ok(), "begin {i}");
        assert_eq!(s.rig.count("write_intents"), 0, "begin {i}");
    }
    sql(&s.rig, again);
    let refused = catalog.restore_begin(point, s.rig.now()).await.unwrap();
    assert_eq!(refused, Err(UnixMs(0)));
    assert_eq!(s.rig.count("write_intents"), SLICES as i64);
    sql(&s.rig, "DELETE FROM write_intents");

    sql(&s.rig, again);
    let open_before = s.rig.now();
    assert_eq!(
        catalog
            .fence_intents(&write, open_before, None)
            .await
            .unwrap(),
        IntentFence::Refused
    );
    assert!(!catalog
        .hold_intent_fence(&write, SLICES, None)
        .await
        .unwrap());
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);
    sql(&s.rig, "UPDATE write_intents SET state = 'open'");
    let id = GenerationId::new("g_0000000000001aaaaaaaaaaaaaaaa");
    assert_eq!(
        catalog
            .intents_generation(&write, &id, SLICES)
            .await
            .unwrap(),
        Guard::Lost
    );
    let fresh = [ExtentId::new("x_fresh")];
    assert_eq!(
        catalog
            .open_intents(&WriteId::new("w_fresh"), &fresh, s.rig.now())
            .await
            .unwrap(),
        Guard::Lost
    );
    assert_eq!(s.rig.count("write_intents"), SLICES as i64);
    sql(&s.rig, "UPDATE write_intents SET state = 'abandoned'");
    assert_eq!(s.sweep(write.as_str()).await, JobOutcome::Ack);
    assert_eq!(sweep_jobs(&s.rig).await.len(), 0);
    s.put().await.expect_error(503, "ServiceUnavailable");
    assert_eq!(blobs(&s.rig), all);
    assert_eq!(states(&s.rig), [("abandoned".to_string(), SLICES)]);

    restore(&mut s.rig).await;
    assert_eq!(s.rig.count("write_intents"), 0);
    s.put().await.expect(200);
    assert!(s.body().await == s.new);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_starts_under_a_writer_publishes_nothing_of_it() {
    for at in [2, SLICES] {
        let s = setup().await;
        let fut = s.put_stopped(|p| p.blobs == at).await;
        s.rig
            .bridge
            .catalog
            .restore_begin(UnixMs(0), s.rig.now())
            .await
            .unwrap()
            .unwrap();
        resume(&s.rig, fut).await.expect_writes_refused();
        assert_eq!(s.rig.count("generations"), 1);
        assert_eq!(s.rig.count("write_intents"), 0);
        assert!(unpublished(&s.rig).is_empty());
        assert!(broken(&s.rig).is_empty());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_restore_between_the_fence_and_the_delete_stops_the_job() {
    async fn fenced(s: &Setup, before: impl FnOnce(&Setup)) -> Running<'static, JobOutcome> {
        drop(s.put_stopped(|p| p.blobs == SLICES).await);
        s.rig.trip().disarm();
        s.rig.bridge.clock.advance_ms(DAY_MS);
        before(s);
        let job = start_job(&s.rig, sweep_job(&s.write()));
        step_to(&s.rig, job, |rig| {
            states(rig) == [("sweeping".to_string(), SLICES)]
        })
        .await
        .stalled()
    }

    let s = setup().await;
    let job = fenced(&s, |_| {}).await;
    s.rig
        .bridge
        .catalog
        .restore_begin(UnixMs(0), s.rig.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(orphans(&s.rig).len(), SLICES);

    let s = setup().await;
    let job = fenced(&s, |s| snapshot(&s.rig)).await;
    resume(&s.rig, s.put_to("other", &s.new)).await.expect(200);
    let job = step_to(&s.rig, job, |_| true).await.stalled();
    rollback(&s.rig);
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(orphans(&s.rig).len(), 2 * SLICES, "nothing was deleted");
    assert!(s.rig.bridge.catalogue_rolled_back().await.unwrap());
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);

    let s = setup().await;
    let job = fenced(&s, |s| snapshot(&s.rig)).await;
    let job = resume_until(&s.rig, job, 0, Trip::Stall).await.stalled();
    rollback(&s.rig);
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(orphans(&s.rig).len(), SLICES);
    assert_eq!(states(&s.rig), [("open".to_string(), SLICES)]);
    assert_eq!(sweep_tick(&s.rig).await, 1);
    assert!(orphans(&s.rig).is_empty() && intents(&s.rig).is_empty());

    let s = setup().await;
    let job = fenced(&s, |_| {}).await;
    let job = resume_until(&s.rig, job, 0, Trip::Stall).await.stalled();
    snapshot(&s.rig);
    resume(&s.rig, s.put_to("other", &s.new)).await.expect(200);
    rollback(&s.rig);
    assert_eq!(states(&s.rig), [("sweeping".to_string(), SLICES)]);
    assert_eq!(resume(&s.rig, job).await, JobOutcome::Ack);
    assert_eq!(orphans(&s.rig).len(), 2 * SLICES, "nothing was deleted");
    assert_eq!(states(&s.rig), [("sweeping".to_string(), SLICES)]);
    assert_eq!(sweep_tick(&s.rig).await, 0, "and no tick sends a job");
}

struct Rand(u64);

impl Rand {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len() as u64) as usize]
    }
}

struct Paused {
    fut: Running<'static, Resp>,
    key: &'static str,
    body: Vec<u8>,
    waited_ms: i64,
}

struct World {
    rig: Rig,
    signer: Signer,
    rand: Rand,
    sent: BTreeMap<&'static str, Vec<Vec<u8>>>,
    allowed: BTreeMap<&'static str, Vec<Vec<u8>>>,
    acknowledged: BTreeSet<&'static str>,
    paused: Option<Paused>,
    snapshot: bool,
    writes: BTreeSet<String>,
    bodies: u8,
    checked: u64,
    swept: u64,
}

const KEYS: [&str; 3] = ["a", "b", "c"];

impl World {
    async fn new(seed: u64) -> World {
        let rig = small_rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        World {
            rig,
            signer,
            rand: Rand(seed),
            sent: BTreeMap::new(),
            allowed: BTreeMap::new(),
            acknowledged: BTreeSet::new(),
            paused: None,
            snapshot: false,
            writes: BTreeSet::new(),
            bodies: 0,
            checked: 0,
            swept: 0,
        }
    }

    fn request(&mut self) -> (&'static str, Vec<u8>, Running<'static, Resp>) {
        let key = self.rand.pick(&KEYS);
        let len = self
            .rand
            .pick(&[100, EXTENT, EXTENT + 1, 3 * SLICE, 5 * SLICE + 7]);
        self.bodies = self.bodies.wrapping_add(1);
        let body = pattern(self.bodies, len);
        let mode = self.rand.pick(&MODES);
        let req = mode_req(&self.rig, &self.signer, key, &body, mode);
        self.sent.entry(key).or_default().push(body.clone());
        (key, body.clone(), start(&self.rig, req))
    }

    fn ended(&mut self, key: &'static str, body: Vec<u8>, answer: Option<&Resp>) {
        match answer.map(|r| r.status) {
            Some(200) => {
                self.allowed.insert(key, vec![body]);
                self.acknowledged.insert(key);
            }
            Some(503) if !self.acknowledged.contains(key) && !self.allowed.contains_key(key) => {
                self.allowed.entry(key).or_default().push(body);
            }
            _ => self.allowed.entry(key).or_default().push(body),
        }
    }

    fn trip(&mut self) -> (u64, Trip) {
        (
            self.rand.below(45),
            self.rand.pick(&[Trip::Stall, Trip::Fail, Trip::Lost]),
        )
    }

    async fn step(&mut self) {
        match self.rand.below(12) {
            0 | 1 => {
                let (key, body, fut) = self.request();
                let r = fut.await;
                self.ended(key, body, Some(&r));
            }
            2 | 3 => {
                let (key, body, fut) = self.request();
                let (skip, trip) = self.trip();
                let ran = run_until(&self.rig, fut, skip, trip).await;
                self.rig.trip().disarm();
                self.ended(key, body, ran.done().as_ref());
            }
            4 if self.paused.is_none() => {
                let (key, body, fut) = self.request();
                let skip = self.rand.below(45);
                match run_until(&self.rig, fut, skip, Trip::Stall).await {
                    Ran::Stalled(fut) => {
                        self.paused = Some(Paused {
                            fut,
                            key,
                            body,
                            waited_ms: 0,
                        })
                    }
                    Ran::Done(r) => self.ended(key, body, Some(&r)),
                }
                self.rig.trip().disarm();
            }
            4 | 5 => {
                let Some(p) = self.paused.take() else { return };
                let (skip, trip) = match self.rand.below(4) {
                    0 => (u64::MAX, Trip::Stall),
                    1 => {
                        self.ended(p.key, p.body, None);
                        return;
                    }
                    _ => self.trip(),
                };
                match resume_until(&self.rig, p.fut, skip, trip).await {
                    Ran::Stalled(fut) => self.paused = Some(Paused { fut, ..p }),
                    Ran::Done(r) => self.ended(p.key, p.body, Some(&r)),
                }
                self.rig.trip().disarm();
            }
            6 | 7 => {
                let mut ms = self
                    .rand
                    .pick(&[1000, HOUR_MS, 5 * HOUR_MS, 13 * HOUR_MS, DAY_MS]);
                if let Some(p) = &mut self.paused {
                    ms = ms.min(11 * HOUR_MS - p.waited_ms);
                    p.waited_ms += ms;
                }
                self.rig.bridge.clock.advance_ms(ms);
            }
            8 | 9 => {
                let mut jobs = sweep_jobs(&self.rig).await;
                if !self.writes.is_empty() && self.rand.below(2) == 0 {
                    let all: Vec<&str> = self.writes.iter().map(String::as_str).collect();
                    jobs.push(sweep_job(self.rand.pick(&all)));
                }
                for job in jobs {
                    let records = records(&self.rig);
                    let fut = start_job(&self.rig, job);
                    if self.rand.below(3) == 0 {
                        let (skip, trip) = self.trip();
                        drop(run_until(&self.rig, fut, skip % 14, trip).await);
                        self.rig.trip().disarm();
                    } else {
                        fut.await;
                    }
                    self.swept += 1;
                    assert_eq!(
                        records,
                        self::records(&self.rig),
                        "the sweep deleted a record"
                    );
                    self.check().await;
                }
            }
            10 => {
                if !self.snapshot || self.rand.below(3) == 0 {
                    snapshot(&self.rig);
                    self.snapshot = true;
                } else {
                    rollback(&self.rig);
                }
            }
            _ => {
                if let Some(p) = self.paused.take() {
                    self.ended(p.key, p.body, None);
                }
                restore(&mut self.rig).await;
            }
        }
    }

    async fn check(&mut self) {
        let rig = &self.rig;
        for i in intents(rig) {
            self.writes.insert(i.write);
        }
        assert_eq!(broken(rig), Vec::<String>::new());
        let have: BTreeSet<String> = blobs(rig).into_iter().collect();
        for id in records(rig) {
            let name = recovery::generation_key(&GenerationId::new(id.clone()));
            let record = recovery::read_generation(&rig.bridge.safety, &rig.bridge.kek, &name)
                .await
                .unwrap()
                .unwrap();
            assert!(!record.extents.is_empty());
            for extent in &record.extents {
                assert!(
                    have.contains(&extent.id),
                    "record {id} lost its slice {}",
                    extent.id
                );
            }
            self.checked += 1;
        }
    }

    async fn read(&self) {
        for key in KEYS {
            let r = get(&self.rig, &self.signer, key).await;
            match r.status {
                200 => assert!(
                    self.sent[key].contains(&r.body),
                    "{key} reads something that was never sent"
                ),
                404 | 503 => {}
                other => panic!("{key}: {other} {}", r.text()),
            }
        }
    }

    #[expect(clippy::disallowed_methods)]
    async fn finish(mut self) -> (u64, u64) {
        if let Some(p) = self.paused.take() {
            self.ended(p.key, p.body, None);
        }
        self.rig.bridge.clock.advance_ms(DAY_MS);
        restore(&mut self.rig).await;
        self.check().await;
        self.rig.bridge.clock.advance_ms(DAY_MS);
        sweep_out(&self.rig).await;
        self.check().await;
        for key in KEYS {
            let r = get(&self.rig, &self.signer, key).await;
            let allowed = self.allowed.get(key).cloned().unwrap_or_default();
            match r.status {
                200 => assert!(allowed.contains(&r.body), "{key}"),
                404 => assert!(!self.acknowledged.contains(key), "{key} is gone"),
                other => panic!("{key}: {other} {}", r.text()),
            }
        }
        assert!(intents(&self.rig).is_empty());
        (self.checked, self.swept)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn random_writers_sweeps_rollbacks_and_replays_lose_nothing() {
    let (mut checked, mut swept) = (0, 0);
    let postgres = velmora_bridge::testkit::TestSql::postgres_selected();
    let (seeds, steps) = if postgres { (6, 24) } else { (60, 80) };
    for seed in 0..seeds {
        let mut world = World::new(seed).await;
        for step in 0..steps {
            world.rig.bridge.clock.advance_ms(1000);
            let what = format!("seed {seed} step {step}");
            let guard = PanicNote(what);
            world.step().await;
            world.check().await;
            world.read().await;
            std::mem::forget(guard);
        }
        let guard = PanicNote(format!("seed {seed} at the end"));
        let (c, s) = world.finish().await;
        std::mem::forget(guard);
        checked += c;
        swept += s;
    }
    assert!(
        checked > if postgres { 0 } else { 1000 },
        "{checked} records checked"
    );
    assert!(swept > if postgres { 0 } else { 100 }, "{swept} sweep jobs");
}

struct PanicNote(String);

impl Drop for PanicNote {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("failed at {}", self.0);
        }
    }
}
