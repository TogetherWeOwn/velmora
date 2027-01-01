//! `SAFETY_READ_ONLY`: the store refuses every change, and the restore
//! route neither writes a record nor opens the catalogue.

mod intent_support;
mod service_support;

use std::rc::Rc;

use base64::Engine as _;
use futures_util::StreamExt as _;
use intent_support::*;
use serde_json::{json, Value};
use service_support::*;
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::ports::StreamMeta;
use velmora_bridge::read_only::{Guarded, ERR_READ_ONLY};
use velmora_bridge::replay::{ReplayCursor, ReplayMark, ReplayPhase, RestoreProgress};
use velmora_bridge::testkit::{MemBlobStore, StoredBlob};
use velmora_bridge::*;

#[tokio::test(flavor = "current_thread")]
async fn a_read_only_store_refuses_every_change_and_serves_every_read() {
    let bucket = BucketId::new("b_0123456789abcdef");
    let extent = ExtentId::new("e_00112233445566778899aabbccddeeff");
    let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let (old, new) = (digest(b"old"), digest(b"new"));
    let meta = |cipher_sha256| BlobMeta {
        bucket: &bucket,
        extent: &extent,
        cipher_sha256,
    };
    let stream = StreamMeta {
        bucket: &bucket,
        extent: &extent,
    };
    for read_only in [true, false] {
        let mem = MemBlobStore::new();
        mem.put("x/a", b"old".to_vec(), &meta(&old)).await.unwrap();
        let store = Guarded::new(mem.same_bucket(), read_only);
        let tag = store.tag("x/a").await.unwrap().unwrap();
        let body = futures_util::stream::iter([Ok(b"new".to_vec())]).boxed_local();
        let answers = [
            store.put("x/b", b"new".to_vec(), &meta(&new)).await,
            store
                .put_new("x/c", b"new".to_vec(), &meta(&new))
                .await
                .map(drop),
            store
                .put_over("x/a", b"new".to_vec(), &meta(&new), &tag)
                .await
                .map(drop),
            store.put_stream("x/d", 3, body, &stream).await.map(drop),
            store.delete("x/b").await,
        ];
        for (n, answer) in answers.iter().enumerate() {
            assert_eq!(answer.is_err(), read_only, "change {n}: {answer:?}");
            if let Err(error) = answer {
                assert_eq!(error.to_string(), ERR_READ_ONLY.to_string());
            }
        }
        let (keys, held): (&[&str], _) = if read_only {
            (&["x/a"], b"old")
        } else {
            (&["x/a", "x/c", "x/d"], b"new")
        };
        assert_eq!(mem.keys(), keys);
        assert_eq!(store.list("x/", "", 9).await.unwrap(), keys);
        assert_eq!(store.get("x/a", None).await.unwrap().unwrap(), held);
        for (span, expected) in [
            (ByteSpan { start: 0, len: 3 }, &held[..]),
            (ByteSpan { start: 1, len: 2 }, &held[1..3]),
        ] {
            let mut stream = store.get_stream("x/a", span).await.unwrap().unwrap();
            let mut got = Vec::new();
            while let Some(chunk) = stream.next().await {
                got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, expected);
        }
        assert!(store
            .get_stream("x/missing", ByteSpan { start: 0, len: 1 })
            .await
            .unwrap()
            .is_none());
        assert_eq!(store.head("x/a").await.unwrap(), Some(3));
        assert!(store.head_identity("x/a").await.unwrap().is_some());
        let entries = store.list_entries("x/", "", 9).await.unwrap();
        assert_eq!(entries.len(), keys.len());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn same_bucket_handles_share_digest_validity_with_separate_counters() {
    let bucket = BucketId::new("b_0123456789abcdef");
    let extent = ExtentId::new("e_00112233445566778899aabbccddeeff");
    let good: [u8; 32] = Sha256::digest(b"good").into();
    let meta = BlobMeta {
        bucket: &bucket,
        extent: &extent,
        cipher_sha256: &good,
    };
    let a = MemBlobStore::new();
    let b = a.same_bucket();
    let guarded = Guarded::new(a.same_bucket(), true);
    a.put("x/k", b"good".to_vec(), &meta).await.unwrap();
    let checked = Some(BlobIdentity {
        size: 4,
        sha256: Some(good),
    });
    assert_eq!(a.head_identity("x/k").await.unwrap(), checked);
    assert_eq!(b.head_identity("x/k").await.unwrap(), checked);
    assert_eq!(guarded.head_identity("x/k").await.unwrap(), checked);

    assert!(a.corrupt("x/k", |bytes| bytes[0] ^= 1));
    let unchecked = Some(BlobIdentity {
        size: 4,
        sha256: None,
    });
    assert_eq!(a.head_identity("x/k").await.unwrap(), unchecked);
    assert_eq!(b.head_identity("x/k").await.unwrap(), unchecked);
    assert_eq!(guarded.head_identity("x/k").await.unwrap(), unchecked);

    b.put("x/k", b"good".to_vec(), &meta).await.unwrap();
    assert_eq!(a.head_identity("x/k").await.unwrap(), checked);
    assert_eq!(b.head_identity("x/k").await.unwrap(), checked);

    assert!(a.forget_digest("x/k"));
    assert_eq!(a.head_identity("x/k").await.unwrap(), unchecked);
    assert_eq!(b.head_identity("x/k").await.unwrap(), unchecked);

    b.get("x/k", None).await.unwrap().unwrap();
    assert_eq!(b.gets(), 1);
    assert_eq!(a.gets(), 0);
}

async fn replay(rig: &Rig, read_only: bool) -> (u16, u64, Value) {
    let ask = |mut body: Value| {
        if read_only {
            body["read_only"] = true.into();
        }
        body
    };
    let (mut body, mut undecided) = (ask(json!({ "since_ms": 0 })), 0);
    loop {
        let sent = body.to_string().into_bytes();
        let answer = admin(rig, Method::Post, "/restore", &sent).await;
        let report: Value = serde_json::from_slice(&answer.body).unwrap();
        undecided += report["undecided_deletes"].as_u64().unwrap_or(0);
        if answer.status != 200 || report["next"].is_null() {
            return (answer.status, undecided, report);
        }
        assert_eq!(report["read_only"].as_bool(), read_only.then_some(true));
        body = ask(json!({ "cursor": report["next"] }));
    }
}

fn restore_state(rig: &Rig) -> Vec<String> {
    column(rig, "SELECT state FROM restore_state")
}

/// Where the replay is, as the catalogue has it.
fn place(rig: &Rig) -> Vec<String> {
    let row = "state || started_at || reached_phase || reached_after || reached_extent";
    column(rig, &format!("SELECT {row} FROM restore_state"))
}

/// Signs a delete of `a` by the `Generation` that is live now.
async fn delete_req(rig: &Rig, signer: &Signer) -> Req {
    let head = rig.head(signer, BUCKET, "a").await;
    let id = head.header("x-kofra-generation").unwrap().to_owned();
    let document =
        format!("<Delete><Object><Key>a</Key><Generation>{id}</Generation></Object></Delete>");
    let md5 = md5::compute(document.as_bytes()).0;
    let md5 = base64::engine::general_purpose::STANDARD.encode(md5);
    let headers = [("content-md5", md5.as_str())];
    let (target, query) = (format!("/{BUCKET}"), [("delete", "")]);
    let body = document.into_bytes();
    signer.sign(rig.now(), Method::Post, &target, &query, &headers, body)
}

/// A delete of a `Generation` that stopped with its record held, and an
/// older catalogue on the same bucket that does not hold that delete.
struct Pending {
    drill: Rig,
    bucket: MemBlobStore,
    signer: Signer,
    before: Vec<Option<StoredBlob>>,
    granted: bool,
    _source: Rig,
}

impl Pending {
    async fn new() -> Self {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
        let delete = delete_req(&rig, &signer).await;
        for n in 0..40 {
            let ran = run_until(&rig, start(&rig, delete.clone()), n, Trip::Stall).await;
            assert!(matches!(ran, Ran::Stalled(_)), "no record was held");
            drop(ran);
            rig.trip().disarm();
            if keys_under(&rig, "m/del/").len() == 1 {
                break;
            }
        }
        let mut cfg = config(Vec::new());
        cfg.maintenance = Maintenance::Restore;
        let mut s = Pending {
            drill: rig_with_selected(NoNntp, cfg),
            bucket: rig.bridge.safety.inner.same_bucket(),
            signer,
            before: Vec::new(),
            granted: false,
            _source: rig,
        };
        s.before = s.blobs();
        s
    }

    /// Another Worker on the drill's catalogue.
    fn deploy(&mut self, read_only: bool, maintenance: Maintenance) {
        let bridge = Rc::get_mut(&mut self.drill.bridge).expect("no request in flight");
        bridge.cfg.safety_read_only = read_only;
        bridge.cfg.maintenance = maintenance;
        bridge.safety.inner = self.bucket.same_bucket();
    }

    fn blobs(&self) -> Vec<Option<StoredBlob>> {
        let keys = self.bucket.keys().into_iter();
        keys.map(|key| self.bucket.stored(&key)).collect()
    }

    /// The status of a PUT with maintenance off.
    async fn write(&mut self) -> u16 {
        self.deploy(false, Maintenance::Off);
        let drill = &self.drill;
        if !std::mem::replace(&mut self.granted, true) {
            drill.key(AKID, secret(), KeyStatus::Active).await;
            let bucket = drill.bridge.catalog.bucket_by_name(BUCKET).await;
            let bucket = bucket.unwrap().unwrap();
            drill.grant(AKID, &bucket, Perm::Rw).await;
        }
        drill.put(&self.signer, BUCKET, "b", b"two").await.status
    }

    async fn step(&self, body: Value) -> (u16, Value) {
        let body = body.to_string().into_bytes();
        let answer = admin(&self.drill, Method::Post, "/restore", &body).await;
        (answer.status, serde_json::from_slice(&answer.body).unwrap())
    }
}

/// The drill's catalogue can only be opened by a replay that settles the
/// delete it left, and that one then holds against the request.
#[tokio::test(flavor = "current_thread")]
async fn a_read_only_replay_leaves_the_catalogue_closed_until_a_restore_ends() {
    let mut s = Pending::new().await;
    s.deploy(true, Maintenance::Restore);
    let (status, _, report) = replay(&s.drill, false).await;
    assert_eq!(status, 409, "{report}");
    assert!(restore_state(&s.drill).is_empty(), "a refused replay began");
    let (status, undecided, report) = replay(&s.drill, true).await;
    assert_eq!((status, undecided), (200, 1), "{report}");
    assert_eq!(report["read_only"], true);
    assert_eq!(restore_state(&s.drill), ["replaying"]);
    assert!(s.drill.bridge.safety.puts.borrow().is_empty());
    assert!(s.blobs() == s.before, "a drill changed the bucket");
    assert_eq!(s.write().await, 503);

    s.deploy(false, Maintenance::Restore);
    let (status, _, report) = replay(&s.drill, true).await;
    assert_eq!(status, 409, "{report}");
    let (status, undecided, report) = replay(&s.drill, false).await;
    assert_eq!((status, undecided), (200, 0), "{report}");
    assert_eq!(restore_state(&s.drill), ["complete"]);
    assert!(s.blobs() != s.before, "the restore settled nothing");
    assert_eq!(s.write().await, 200);
}

/// The catalogue knows what kind of replay it is in, whatever the request
/// and the Worker say: a drill skips held records, so none of its places
/// may be one that a restore goes on from.
#[tokio::test(flavor = "current_thread")]
async fn a_restore_never_goes_on_from_a_place_of_a_drill() {
    let mut s = Pending::new().await;
    s.deploy(true, Maintenance::Restore);
    let mut cursors = Vec::new();
    let mut body = json!({ "since_ms": 0, "read_only": true });
    loop {
        let (status, report) = s.step(body).await;
        assert_eq!(status, 200, "{report}");
        if report["next"].is_null() {
            break;
        }
        cursors.push(report["next"].clone());
        body = json!({ "cursor": report["next"], "read_only": true });
    }
    assert!(cursors.len() > 1, "{cursors:?}");
    let last = cursors.last().unwrap().clone();
    let reached = place(&s.drill);

    for round in 0..2 {
        s.deploy(false, Maintenance::Restore);
        for cursor in cursors.iter().rev() {
            for _retry in 0..2 {
                let (status, report) = s.step(json!({ "cursor": cursor })).await;
                assert_eq!(status, 409, "round {round}, {cursor}: {report}");
            }
        }
        assert_eq!(place(&s.drill), reached);
        assert!(s.blobs() == s.before, "a refused step changed the bucket");
        assert_eq!(s.write().await, 503, "the catalogue was opened");
        // The drill itself can send its last call again.
        s.deploy(true, Maintenance::Restore);
        let again = json!({ "cursor": last, "read_only": true });
        let (status, report) = s.step(again).await;
        assert_eq!((status, &report["next"]), (200, &Value::Null), "{report}");
        assert_eq!(restore_state(&s.drill), ["replaying"]);
    }

    s.deploy(false, Maintenance::Restore);
    let (status, undecided, report) = replay(&s.drill, false).await;
    assert_eq!((status, undecided), (200, 0), "{report}");
    assert_eq!(restore_state(&s.drill), ["complete"]);
    let settled = s.blobs();
    assert!(settled != s.before, "the restore settled nothing");
    for read_only in [false, true] {
        s.deploy(read_only, Maintenance::Restore);
        let late = json!({ "cursor": last, "read_only": read_only });
        assert_eq!(s.step(late).await.0, 409, "read_only: {read_only}");
    }
    assert_eq!(restore_state(&s.drill), ["complete"]);
    assert!(s.blobs() == settled);
    assert_eq!(s.write().await, 200);
}

/// The other way round it would be as bad: the drill steps over the held
/// record, and the restore ends behind it.
#[tokio::test(flavor = "current_thread")]
async fn a_drill_never_moves_a_restore_on() {
    let mut s = Pending::new().await;
    s.deploy(false, Maintenance::Restore);
    let mut body = json!({ "since_ms": 0 });
    let mut refused = 0;
    loop {
        let (status, report) = s.step(body).await;
        assert_eq!(status, 200, "{report}");
        if report["next"].is_null() {
            break;
        }
        s.deploy(true, Maintenance::Restore);
        let ask = json!({ "cursor": report["next"], "read_only": true });
        let (status, answer) = s.step(ask).await;
        assert_eq!(status, 409, "{answer}");
        refused += 1;
        s.deploy(false, Maintenance::Restore);
        body = json!({ "cursor": report["next"] });
    }
    assert!(refused > 1, "{refused} steps");
    assert_eq!(restore_state(&s.drill), ["complete"]);
    assert!(s.blobs() != s.before, "the restore settled nothing");
    assert_eq!(s.write().await, 200);
}

/// Below the route: the catalogue itself ends and moves only what it was
/// told to at the start, and a build from before the mode, which reads the
/// place as it is, finds every cursor ahead of it.
#[tokio::test(flavor = "current_thread")]
async fn the_catalogue_keeps_what_a_replay_was_started_as() {
    let rig = rig_selected();
    let catalog = &rig.bridge.catalog;
    let since = UnixMs(5);
    let run = catalog.restore_begin_read_only(since, rig.now()).await;
    let run = run.unwrap().unwrap();
    let cursor = |phase| ReplayCursor {
        phase,
        run_ms: run.0,
        ..ReplayCursor::start(since)
    };
    let known = |phase: i16, after: &str, extent, read_only| RestoreProgress {
        since,
        reached: Some(ReplayMark {
            phase,
            after: after.to_owned(),
            extent,
        }),
        ended: false,
        read_only,
    };
    let start = ReplayCursor::start(since);
    let first = known(start.mark().phase, &start.after, start.extent, true);
    assert_eq!(catalog.restore_progress(run).await.unwrap(), Some(first));
    for phase in [
        ReplayPhase::Manifests,
        ReplayPhase::Tombstones,
        ReplayPhase::Held,
    ] {
        let mark = cursor(phase).mark();
        catalog.restore_advance(run, &mark, true).await.unwrap();
        let reached = catalog.restore_progress(run).await.unwrap().unwrap();
        assert!(reached.read_only && cursor(phase).follows(&reached));

        let stored = column(&rig, "SELECT '' || reached_phase FROM restore_state");
        let old = known(stored[0].parse().unwrap(), &mark.after, mark.extent, false);
        for asked in [
            ReplayPhase::Disables,
            ReplayPhase::Tenants,
            ReplayPhase::Manifests,
            phase,
        ] {
            assert!(!cursor(asked).follows(&old), "{asked:?} from {stored:?}");
        }
        // A step of the other kind moves nothing, and the end ends nothing.
        let ahead = ReplayMark { extent: 7, ..mark };
        catalog.restore_advance(run, &ahead, false).await.unwrap();
        let ended = catalog
            .restore_finish(run, rig.now(), 1, None, "main")
            .await;
        assert!(!ended.unwrap(), "{phase:?}");
        assert_eq!(catalog.restore_progress(run).await.unwrap(), Some(reached));
        assert_eq!(
            column(&rig, "SELECT '' || counter FROM rollback_stamp"),
            [""; 0]
        );
        assert!(catalog.restore_pending().await.unwrap());
    }

    // What the drill has reached bounds the restore that follows it.
    let later = catalog.restore_begin(UnixMs(6), rig.now()).await.unwrap();
    assert_eq!(later, Err(since));
    let real = catalog
        .restore_begin(since, rig.now())
        .await
        .unwrap()
        .unwrap();
    assert!(real > run);
    assert_eq!(catalog.restore_progress(run).await.unwrap(), None);
    let progress = catalog.restore_progress(real).await.unwrap().unwrap();
    assert!(!progress.read_only && progress.reached.is_none());
    let ahead = cursor(ReplayPhase::Held).mark();
    catalog.restore_advance(real, &ahead, true).await.unwrap();
    assert_eq!(
        catalog.restore_progress(real).await.unwrap(),
        Some(progress)
    );
    let ended = catalog
        .restore_finish(real, rig.now(), 1, None, "main")
        .await;
    assert!(ended.unwrap());
    assert!(!catalog.restore_pending().await.unwrap());
}

/// All of the catalogue that decides which objects are seen or which bytes
/// are used, and the replay it is in.
fn catalogue(rig: &Rig) -> Vec<Vec<Row>> {
    [
        "SELECT * FROM generation_extents ORDER BY generation_id, seq",
        "SELECT * FROM generations ORDER BY id",
        "SELECT * FROM objects ORDER BY bucket_id, key",
        "SELECT * FROM key_floors ORDER BY bucket_id, key",
        "SELECT * FROM extents ORDER BY id",
        "SELECT * FROM buckets ORDER BY id",
        "SELECT * FROM restore_state",
    ]
    .map(|sql| {
        let db = &rig.bridge.catalog.sql.inner;
        db.fixture_query_now(sql, &[]).unwrap()
    })
    .to_vec()
}

/// Wherever a call waits while a newer replay starts: it writes nothing to
/// the catalogue, a drill nothing to the bucket, and a restore settles no
/// delete there. No transaction spans both stores, so the last holds only up
/// to the requests that settle it.
#[tokio::test(flavor = "current_thread")]
async fn an_overtaken_replay_writes_neither_to_the_catalogue_nor_to_the_bucket() {
    const SETTLING: usize = 3;
    for (read_only, newer_reads_only) in
        [(true, false), (true, true), (false, true), (false, false)]
    {
        let (mut stops, mut settled) = (0, 0);
        for n in 0.. {
            let what = format!("read_only {read_only}, then {newer_reads_only}, call {n}");
            let mut s = Pending::new().await;
            s.deploy(read_only, Maintenance::Restore);
            let (rig, call) = (&s.drill, replay(&s.drill, read_only));
            let Ran::Stalled(call) = run_until(rig, call, n, Trip::Stall).await else {
                rig.trip().disarm();
                break;
            };
            if restore_state(rig) != ["replaying"] {
                continue;
            }
            stops += 1;
            rig.trip().disarm();
            let catalog = &rig.bridge.catalog;
            let begun = if newer_reads_only {
                catalog.restore_begin_read_only(UnixMs(0), rig.now()).await
            } else {
                catalog.restore_begin(UnixMs(0), rig.now()).await
            };
            begun.unwrap().unwrap();
            let (rows, blobs) = (catalogue(rig), s.blobs());

            let (status, _, report) = call.await;
            assert_eq!(status, 409, "{what}: {report}");
            let told = report["message"].as_str().unwrap();
            assert!(told.contains("of an earlier replay"), "{what}: {told}");
            assert!(catalogue(rig) == rows, "{what}: wrote to the catalogue");
            if read_only {
                assert!(s.blobs() == s.before, "{what}: wrote to the bucket");
            }
            settled += usize::from(s.blobs() != blobs);
        }
        assert!(stops > 10, "{stops} stops");
        assert!(settled <= SETTLING, "{settled} late calls settled a delete");
    }
}

/// The write fence holds for a delete of a `Generation` too, which stores
/// its record before its batch: it is in the look that follows the fence,
/// or it is refused and the object stays.
#[tokio::test(flavor = "current_thread")]
async fn a_generation_delete_is_in_the_look_under_a_fence_or_refused() {
    let (mut in_look, mut refused) = (0, 0);
    for n in 0.. {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        rig.put(&signer, BUCKET, "a", b"one").await.expect(200);
        let delete = delete_req(&rig, &signer).await;
        let ran = run_until(&rig, start(&rig, delete.clone()), n, Trip::Stall).await;
        rig.trip().disarm();
        let Ran::Stalled(request) = ran else {
            break;
        };
        let live = || column(&rig, "SELECT generation_id FROM objects");
        let fence = rig.bridge.raise_write_fence().await.unwrap().unwrap();
        let look = live();
        let answer = request.await;
        assert_eq!(live(), look, "call {n}: {}", answer.text());
        let deleted = answer.status == 200 && answer.text().contains("<Deleted>");
        assert_eq!(deleted, look.is_empty(), "call {n}: {}", answer.text());
        assert!(rig.bridge.lift_write_fence(fence).await.unwrap());
        if deleted {
            in_look += 1;
            continue;
        }
        refused += 1;
        let read = get(&rig, &signer, "a").await;
        assert_eq!(read.expect(200).body, b"one", "call {n}");
        let again = rig.send(delete.clone()).await;
        assert!(again.expect(200).text().contains("<Deleted>"), "call {n}");
        assert!(live().is_empty(), "call {n}");
    }
    assert!(in_look > 0 && refused > 0, "{in_look} and {refused}");
}

/// A drill ends a fence as a restore does, says so to `lift`, and lets no
/// new one stand: it never ends by itself, so neither does its closure.
#[tokio::test(flavor = "current_thread")]
async fn a_drill_ends_a_fence_and_keeps_the_catalogue_closed() {
    async fn fence(rig: &Rig, body: Value) -> (u16, Value) {
        let body = body.to_string().into_bytes();
        let answer = admin(rig, Method::Post, "/write-fence", &body).await;
        (answer.status, serde_json::from_slice(&answer.body).unwrap())
    }
    let mut s = Pending::new().await;
    s.deploy(true, Maintenance::Restore);
    let raise = json!({ "action": "raise" });
    let (status, raised) = fence(&s.drill, raise.clone()).await;
    assert_eq!(status, 200, "{raised}");
    let (status, undecided, report) = replay(&s.drill, true).await;
    assert_eq!((status, undecided), (200, 1), "{report}");
    let lift = json!({ "action": "lift", "fence": raised["fence"] });
    for (body, code) in [(lift, "WriteFenceLost"), (raise, "WriteFenceRefused")] {
        let (status, answer) = fence(&s.drill, body).await;
        assert_eq!((status, answer["error"].as_str()), (409, Some(code)));
    }
    assert_eq!(restore_state(&s.drill), ["replaying"]);
    assert!(s.blobs() == s.before, "the bucket was changed");
    assert_eq!(s.write().await, 503);
}
