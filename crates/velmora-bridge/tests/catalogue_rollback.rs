//! One synthetic catalogue, set back to an earlier copy of itself and brought
//! forward again. Each step compares the checksums of what is served, what
//! every key may do, and how damage and refusals are answered.

mod intent_support;
mod service_support;

use std::collections::BTreeMap;
use std::rc::Rc;

use intent_support::{admin, column, rollback, snapshot, status, BUCKET};
use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::config::Maintenance;
use velmora_bridge::testkit::TestKek;
use velmora_bridge::*;

const OWNER: &str = "AKVLOWNER00000000001";
const READER: &str = "AKVLREADER0000000001";
/// Active in the copy, revoked after it.
const REVOKED: &str = "AKVLREVOKED000000001";
/// Issued after the copy.
const LATER: &str = "AKVLLATER00000000001";

const BODIES: [&str; 8] = [
    "kept-0",
    "kept-1",
    "changed-1",
    "changed-2",
    "deleted-1",
    "added-1",
    "lost-1",
    "damaged-1",
];
const FILES: [&str; 6] = ["kept", "changed", "deleted", "added", "lost", "damaged"];

const BEFORE: &str = "\
catalogue: level
owner: read, write
reader: read
revoked: refused
later: read, write
wrong secret: 403 SignatureDoesNotMatch
kept: kept-1
changed: changed-2
deleted: 404 NoSuchKey
added: added-1
lost: 503 ServiceUnavailable
damaged: 503 ServiceUnavailable
";

/// Nothing in the copy says that it is one until a job checks, so the
/// revoked key works again. The runbook says to arm the copy for this reason.
const UNNOTICED: &str = "\
catalogue: level
owner: read, write
reader: read
revoked: read, write
later: refused
wrong secret: 403 SignatureDoesNotMatch
kept: kept-1
changed: changed-1
deleted: deleted-1
added: 404 NoSuchKey
lost: 503 ServiceUnavailable
damaged: 503 ServiceUnavailable
";

const CLOSED: &str = "\
catalogue: rolled back, replay unfinished
owner: read, writes closed
reader: read
revoked: refused
later: refused
wrong secret: 403 SignatureDoesNotMatch
kept: kept-1
changed: changed-1
deleted: deleted-1
added: 404 NoSuchKey
lost: 503 ServiceUnavailable
damaged: 503 ServiceUnavailable
";

const WRONG_KEK: &str = "\
catalogue: rolled back, replay unfinished
owner: 500 InternalError
reader: 500 InternalError
revoked: refused
later: refused
wrong secret: 500 InternalError
kept: 500 InternalError
changed: 500 InternalError
deleted: 500 InternalError
added: 500 InternalError
lost: 500 InternalError
damaged: 500 InternalError
";

const STOPPED: &str = "\
catalogue: rolled back, replay unfinished
owner: read, writes closed
reader: read
revoked: refused
later: refused
wrong secret: 403 SignatureDoesNotMatch
kept: kept-1
changed: changed-2
deleted: deleted-1
added: 404 NoSuchKey
lost: 503 ServiceUnavailable
damaged: 503 ServiceUnavailable
";

const REPLAYED: &str = "\
catalogue: level
owner: read, write
reader: read
revoked: refused
later: refused
wrong secret: 403 SignatureDoesNotMatch
kept: kept-1
changed: changed-2
deleted: 404 NoSuchKey
added: added-1
lost: 503 ServiceUnavailable
damaged: 503 ServiceUnavailable
";

fn body(name: &str) -> Vec<u8> {
    let at = BODIES.iter().position(|b| *b == name).unwrap();
    pattern(at as u8 + 1, 20_000 + at)
}

/// The write whose SHA-256 and ETag the answer has.
fn served(resp: &Resp) -> String {
    if resp.status != 200 {
        return format!("{} {}", resp.status, resp.code());
    }
    let digest = sha256(&resp.body);
    let name = BODIES.iter().find(|name| sha256(&body(name)) == digest);
    let name = name.expect("the bytes are those of one write");
    let etag = intent_support::md5_etag(&body(name));
    assert_eq!(resp.header("etag"), Some(etag.as_str()), "{name}");
    (*name).to_owned()
}

fn bridge(rig: &mut Rig) -> &mut TestBridge<NoNntp> {
    Rc::get_mut(&mut rig.bridge).expect("no request is running")
}

async fn request(rig: &Rig, signer: &Signer, method: Method, key: &str, body: &[u8]) -> Resp {
    rig.bridge.clock.advance_ms(1_000);
    let target = path(BUCKET, key);
    rig.call(signer, method, &target, &[], &[], body).await
}

/// Reads and writes with `signer`. The write names a wrong MD5, so a key that
/// may write is answered `BadDigest` and nothing is stored.
async fn may(rig: &Rig, signer: &Signer) -> String {
    let read = request(rig, signer, Method::Get, "kept", b"").await;
    let wrong = [("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")];
    let target = path(BUCKET, "probe");
    let write = rig.call(signer, Method::Put, &target, &[], &wrong, b"x");
    let write = write.await;
    match (served(&read).as_str(), served(&write).as_str()) {
        ("kept-1", "400 BadDigest") => "read, write".to_owned(),
        ("kept-1", "403 AccessDenied") => "read".to_owned(),
        ("kept-1", "503 ServiceUnavailable") => "read, writes closed".to_owned(),
        ("403 InvalidAccessKeyId", "403 InvalidAccessKeyId") => "refused".to_owned(),
        (one, other) if one == other => one.to_owned(),
        other => panic!("{}: {other:?}", signer.akid),
    }
}

async fn view(rig: &Rig) -> String {
    for key in rig.bridge.cache.keys() {
        rig.bridge.cache.lose(&key);
    }
    let state = status(rig).await;
    let mut said = Vec::new();
    for (field, text) in [
        ("catalogue_rolled_back", "rolled back"),
        ("replay_unfinished", "replay unfinished"),
    ] {
        if state[field].as_bool().unwrap() {
            said.push(text);
        }
    }
    if said.is_empty() {
        said.push("level");
    }
    let mut out = format!("catalogue: {}\n", said.join(", "));
    let wrong: String = secret().chars().rev().collect();
    for (who, id, key) in [
        ("owner", OWNER, secret()),
        ("reader", READER, secret()),
        ("revoked", REVOKED, secret()),
        ("later", LATER, secret()),
        ("wrong secret", OWNER, wrong.as_str()),
    ] {
        let may = may(rig, &Signer::new(id, key)).await;
        out += &format!("{who}: {may}\n");
    }
    let owner = Signer::new(OWNER, secret());
    for key in FILES {
        let resp = request(rig, &owner, Method::Get, key, b"").await;
        out += &format!("{key}: {}\n", served(&resp));
    }
    out
}

/// The SHA-256 of every record and pinned copy. A rollback cannot reach them,
/// and no step here may change one.
fn protected(rig: &Rig) -> BTreeMap<String, [u8; 32]> {
    let safety = &rig.bridge.safety;
    let kept = safety.keys().into_iter().filter(|k| !k.starts_with("rs/"));
    kept.map(|k| {
        let digest = sha256(&safety.stored(&k).unwrap().bytes);
        (k, digest)
    })
    .collect()
}

async fn write(rig: &Rig, owner: &Signer, name: &str) {
    let (key, _) = name.split_once('-').unwrap();
    let done = request(rig, owner, Method::Put, key, &body(name)).await;
    done.expect(200);
}

fn pinned_copy(rig: &Rig, key: &str) -> String {
    let ids = column(
        rig,
        &format!(
            "SELECT x.extent_id FROM generation_extents x \
             JOIN generations g ON g.id = x.generation_id WHERE g.key = '{key}'"
        ),
    );
    let [id] = &ids[..] else {
        panic!("{key} has one extent, not {ids:?}")
    };
    format!("x/{id}")
}

/// A copy is taken halfway through the writes; the catalogue goes on.
async fn world() -> Rig {
    let rig = rig_selected();
    let bucket = rig.bucket(BUCKET, true).await;
    let owner = rig.key(OWNER, secret(), KeyStatus::Active).await;
    rig.grant(OWNER, &bucket, Perm::Rw).await;
    rig.key(READER, secret(), KeyStatus::Active).await;
    rig.grant(READER, &bucket, Perm::Ro).await;
    rig.key(REVOKED, secret(), KeyStatus::Active).await;
    rig.grant(REVOKED, &bucket, Perm::Rw).await;
    for name in [
        "kept-0",
        "kept-1",
        "changed-1",
        "deleted-1",
        "lost-1",
        "damaged-1",
    ] {
        write(&rig, &owner, name).await;
    }
    assert!(rig.bridge.safety.lose(&pinned_copy(&rig, "lost")));
    let damaged = pinned_copy(&rig, "damaged");
    assert!(rig.bridge.safety.corrupt(&damaged, |b| b[100] ^= 1));
    rig.bridge.dispatch().await.unwrap();
    snapshot(&rig);

    write(&rig, &owner, "changed-2").await;
    write(&rig, &owner, "added-1").await;
    let gone = request(&rig, &owner, Method::Delete, "deleted", b"").await;
    gone.expect(204);
    let revoke = format!("/keys/{REVOKED}");
    admin(&rig, Method::Delete, &revoke, b"").await.expect(204);
    issue_later(&rig).await;
    rig.bridge.dispatch().await.unwrap();
    rig
}

async fn issue_later(rig: &Rig) {
    let bucket = rig.bridge.catalog.bucket_by_name(BUCKET).await;
    rig.key(LATER, secret(), KeyStatus::Active).await;
    rig.grant(LATER, &bucket.unwrap().unwrap(), Perm::Rw).await;
}

async fn clean_up(rig: &Rig) {
    let done = rig.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await;
    assert_eq!(done, JobOutcome::Ack);
}

#[derive(Debug, Default, PartialEq)]
struct Replayed {
    unreadable: usize,
    damaged: Vec<String>,
}

/// `Err` holds the last request and the refusal.
async fn replay(rig: &Rig, mut body: Value) -> std::result::Result<Replayed, (Value, Resp)> {
    let mut found = Replayed::default();
    loop {
        let sent = body.to_string();
        let resp = admin(rig, Method::Post, "/restore", sent.as_bytes()).await;
        if resp.status != 200 {
            return Err((body, resp));
        }
        let mut step: Value = serde_json::from_slice(&resp.body).unwrap();
        found.unreadable += step["unreadable"].as_array().unwrap().len();
        if step["next"].is_null() {
            found.damaged = serde_json::from_value(step["damaged"].take()).unwrap();
            assert_eq!(step["damaged_total"], found.damaged.len());
            return Ok(found);
        }
        body = json!({ "cursor": step["next"] });
    }
}

fn from_the_start() -> Value {
    json!({ "since_ms": 0 })
}

#[tokio::test(flavor = "current_thread")]
async fn checksums_keys_and_failures_are_the_same_after_a_rollback_and_its_replay() {
    let mut rig = world().await;
    let kept = protected(&rig);
    let retired = column(
        &rig,
        "SELECT 'x/' || extent_id FROM generation_extents WHERE generation_id NOT IN \
         (SELECT generation_id FROM objects) ORDER BY extent_id",
    );
    let added = column(&rig, "SELECT id FROM generations WHERE key = 'added'").remove(0);
    let lost = column(&rig, "SELECT id FROM generations WHERE key = 'lost'").remove(0);
    assert_eq!(view(&rig).await, BEFORE, "before");

    rollback(&rig);
    assert_eq!(view(&rig).await, UNNOTICED, "set back");
    assert_eq!(protected(&rig), kept, "set back");

    // The older of two "kept" files is due in the copy too. The clean-up comes
    // before the cron run, so its own check has to find the rollback.
    rig.bridge.clock.advance_secs(30 * 86_400);
    clean_up(&rig).await;
    assert_eq!(protected(&rig), kept, "found by the clean-up");
    assert_eq!(view(&rig).await, CLOSED, "found by the clean-up");
    rig.bridge.jobs.inner.take();
    let report = rig.bridge.dispatch().await.unwrap();
    assert!(report.rolled_back, "{report:?}");
    assert_eq!(
        rig.bridge.jobs.inner.take(),
        [],
        "the cron run sends no job"
    );

    bridge(&mut rig).cfg.maintenance = Maintenance::Restore;
    bridge(&mut rig).kek = TestKek::with_versions(1, &[(1, [0x33; 32])]);
    let (_, refused) = replay(&rig, from_the_start()).await.unwrap_err();
    refused.expect(409);
    assert_eq!(view(&rig).await, WRONG_KEK, "replayed with a wrong KEK");
    bridge(&mut rig).kek = TestKek::new();
    bridge(&mut rig).cfg.maintenance = Maintenance::Off;
    assert_eq!(
        view(&rig).await,
        CLOSED,
        "the right KEK alone cannot reopen writes"
    );
    assert_eq!(protected(&rig), kept, "replayed with a wrong KEK");

    bridge(&mut rig).cfg.maintenance = Maintenance::Restore;
    let store = &rig.bridge.safety;
    store.fail_gets.replace(Some((format!("m/{added}"), 1)));
    let (stopped, failure) = replay(&rig, from_the_start()).await.unwrap_err();
    failure.expect(500);
    assert_eq!(view(&rig).await, STOPPED, "stopped partway");
    assert_eq!(protected(&rig), kept, "stopped partway");
    let found = replay(&rig, stopped).await.unwrap();
    let only_the_lost_copy = Replayed {
        unreadable: 0,
        damaged: vec![lost],
    };
    assert_eq!(found, only_the_lost_copy);
    bridge(&mut rig).cfg.maintenance = Maintenance::Off;
    assert_eq!(view(&rig).await, REPLAYED, "replayed");
    assert_eq!(protected(&rig), kept, "replayed");

    issue_later(&rig).await;
    assert_eq!(view(&rig).await, BEFORE, "the later key is issued again");
    let report = rig.bridge.dispatch().await.unwrap();
    assert!(!report.rolled_back, "{report:?}");
    rig.bridge.clock.advance_secs(30 * 86_400);
    clean_up(&rig).await;
    assert_eq!(view(&rig).await, BEFORE, "a month after the replay");
    let left = protected(&rig);
    let cleaned: Vec<_> = kept.keys().filter(|k| !left.contains_key(*k)).collect();
    assert!(!retired.is_empty());
    assert_eq!(cleaned, retired.iter().collect::<Vec<_>>());
}

#[tokio::test(flavor = "current_thread")]
async fn a_reader_gets_the_bytes_and_etag_of_the_version_in_the_catalogue() {
    let rig = world().await;
    let reader = Signer::new(READER, secret());
    let newest = intent_support::get(&rig, &reader, "changed").await;
    assert_eq!(served(&newest), "changed-2");
    rollback(&rig);
    let earlier = intent_support::get(&rig, &reader, "changed").await;
    assert_eq!(served(&earlier), "changed-1");
}

#[tokio::test(flavor = "current_thread")]
async fn only_the_owner_is_told_to_retry_a_valid_put_while_closed() {
    let rig = world().await;
    rollback(&rig);
    clean_up(&rig).await;
    let put = async |id| {
        let signer = Signer::new(id, secret());
        rig.put(&signer, BUCKET, "probe", b"x").await
    };
    put(OWNER).await.expect_writes_refused();
    put(READER).await.expect_error(403, "AccessDenied");
}

#[tokio::test(flavor = "current_thread")]
async fn replay_names_lost_generations_written_on_either_side_of_the_snapshot() {
    let mut rig = world().await;
    assert!(rig.bridge.safety.lose(&pinned_copy(&rig, "added")));
    let lost = column(
        &rig,
        "SELECT id FROM generations WHERE key IN ('lost', 'added') ORDER BY id",
    );
    rollback(&rig);
    bridge(&mut rig).cfg.maintenance = Maintenance::Restore;
    let mut found = replay(&rig, from_the_start()).await.unwrap();
    found.damaged.sort();
    assert_eq!(found.damaged, lost);
}

#[tokio::test(flavor = "current_thread")]
async fn a_saved_cursor_cannot_forget_the_only_unreadable_overwrite() {
    let mut rig = rig_selected();
    let (_, owner) = rig.standard(BUCKET).await;
    write(&rig, &owner, "changed-1").await;
    snapshot(&rig);
    write(&rig, &owner, "changed-2").await;
    let start = json!({"since_ms": rig.now().0, "margin_ms": 0});
    rollback(&rig);
    bridge(&mut rig).cfg.maintenance = Maintenance::Restore;
    bridge(&mut rig).kek = TestKek::with_versions(1, &[(1, [0x33; 32])]);
    let first = admin(&rig, Method::Post, "/restore", start.to_string().as_bytes()).await;
    let page: Value = serde_json::from_slice(&first.expect(200).body).unwrap();
    assert_eq!(page["unreadable"].as_array().unwrap().len(), 1);
    let next = &page["next"];
    assert_eq!(next["phase"], "tombstones");
    // A response saved by the original Worker at this same position.
    let saved = json!({"cursor": {
        "after": next["after"], "extent": 0, "phase": "tombstones",
        "run_ms": next["run_ms"], "since_ms": next["since_ms"],
    }});
    bridge(&mut rig).kek = TestKek::new();
    let result = replay(&rig, saved).await;
    bridge(&mut rig).cfg.maintenance = Maintenance::Off;
    let unfinished = status(&rig).await["replay_unfinished"].clone();
    let put = rig.put(&owner, BUCKET, "probe", b"test").await;
    let (_, refused) = result.unwrap_err();
    refused.expect(409);
    assert!(String::from_utf8_lossy(&refused.body).contains("KEK"));
    assert_eq!(unfinished, true);
    put.expect_writes_refused();

    bridge(&mut rig).cfg.maintenance = Maintenance::Restore;
    replay(&rig, start).await.unwrap();
    bridge(&mut rig).cfg.maintenance = Maintenance::Off;
    assert_eq!(
        served(&request(&rig, &owner, Method::Get, "changed", b"").await),
        "changed-2"
    );
    rig.put(&owner, BUCKET, "probe", b"test").await.expect(200);
}
