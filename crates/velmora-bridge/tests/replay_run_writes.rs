//! Every write of a replay names the replay it belongs to, and the batch
//! that writes checks that this replay is the one under way
//! (`replay_batch` in `sql/replay.rs`). Here each write is called
//! directly. `replay_run.rs` has the same by the restore route.

mod service_support;

use service_support::*;
use velmora_bridge::reassign::OwnerChangeRecorded;
use velmora_bridge::recovery::id_after;
use velmora_bridge::replay::{ReplayExtent, ReplayPublish};
use velmora_bridge::*;

const BUCKET: &str = "vault";
const RUN: UnixMs = UnixMs(570);

#[derive(Clone, Copy, Debug)]
enum Write {
    Extents,
    Publish,
    Floor,
    Tombstone,
    OwnerChange,
}

const WRITES: [Write; 5] = [
    Write::Extents,
    Write::Publish,
    Write::Floor,
    Write::Tombstone,
    Write::OwnerChange,
];

/// What `restore_state` says when the write of the replay `RUN` comes.
const NOT_UNDER_WAY: [(&str, &str); 4] = [
    ("no replay was ever started", ""),
    ("the replay has ended", "'complete', 0, 570, 571"),
    ("a later replay is under way", "'replaying', 0, 571, NULL"),
    ("a later replay has ended", "'complete', 0, 571, 572"),
];
const UNDER_WAY: &str = "'replaying', 0, 570, NULL";

fn set_state(rig: &Rig, values: &str) {
    let mut script = "DELETE FROM restore_state;".to_owned();
    if !values.is_empty() {
        script.push_str(&format!(
            "INSERT INTO restore_state(id, state, since_ms, started_at, finished_at) \
             VALUES (1, {values});"
        ));
    }
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_script(&script)
        .unwrap();
}

/// All rows of all tables that a write of a replay changes.
fn all_rows(rig: &Rig) -> Vec<Vec<Row>> {
    [
        "SELECT * FROM generations ORDER BY id",
        "SELECT * FROM generation_extents ORDER BY generation_id, seq",
        "SELECT * FROM objects ORDER BY bucket_id, key",
        "SELECT * FROM key_floors ORDER BY bucket_id, key",
        "SELECT * FROM extents ORDER BY id",
        "SELECT * FROM articles ORDER BY extent_id, idx",
        "SELECT * FROM outbox ORDER BY extent_id",
        "SELECT * FROM gc ORDER BY id",
        "SELECT * FROM buckets ORDER BY id",
        "SELECT * FROM access_keys ORDER BY access_key_id",
        "SELECT * FROM grants ORDER BY access_key_id, bucket_id",
        "SELECT * FROM meta ORDER BY k",
        "SELECT * FROM restore_state",
    ]
    .map(|all| {
        let db = &rig.bridge.catalog.sql.inner;
        db.fixture_query_now(all, &[]).unwrap()
    })
    .to_vec()
}

async fn site(versioned: bool) -> (Rig, Bucket) {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    if versioned {
        let body = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        let on = [("versioning", "")];
        rig.call(&signer, Method::Put, &format!("/{BUCKET}"), &on, &[], body)
            .await
            .expect(200);
    }
    rig.put(&signer, BUCKET, "doc", b"doc").await.expect(200);
    rig.bridge.clock.advance_secs(1);
    (rig, bucket)
}

async fn do_write(rig: &Rig, bucket: &Bucket, write: Write) -> Result<()> {
    let catalog = &rig.bridge.catalog;
    let (doc, extents) = rig.live(bucket, "doc").await.unwrap();
    let now = rig.now();
    let id = id_after(now, Some(&doc.id), [9; 8]);
    let done = match write {
        Write::Extents => {
            let mut row = extents[0].clone();
            row.id = ExtentId::new(format!("{}-new", row.id.as_str()));
            let new = ReplayExtent {
                row,
                plan: None,
                packed: None,
                parity: None,
                safety_present: true,
            };
            let lost = catalog.replay_extents(RUN, bucket, &[new], now).await?;
            lost.is_empty()
        }
        Write::Publish => {
            let placements: Vec<ExtentPlacement> = extents
                .iter()
                .map(|e| ExtentPlacement {
                    extent_id: e.id.clone(),
                    seq: e.seq.unwrap(),
                    plain_offset: e.plain_offset.unwrap(),
                })
                .collect();
            let new = GenerationRow {
                id,
                key: "late".into(),
                ..doc
            };
            let done = catalog.replay_publish(RUN, &new, &placements, now).await?;
            done == ReplayPublish::Published
        }
        Write::Floor => {
            catalog.replay_floor(RUN, &bucket.id, "doc", &id).await?;
            true
        }
        Write::Tombstone => {
            catalog
                .replay_tombstone(RUN, &bucket.id, "doc", &id, now, now)
                .await?
        }
        Write::OwnerChange => {
            let change =
                OwnerChangeRecorded::for_test(7, "t_new", &[bucket.id.as_str()], &[AKID], false);
            catalog.replay_owner_change(RUN, &change).await?
        }
    };
    assert!(done, "{write:?} had something to do");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn a_write_of_a_replay_that_is_not_under_way_is_refused() {
    for versioned in [false, true] {
        for write in WRITES {
            for (case, state) in NOT_UNDER_WAY {
                let (rig, bucket) = site(versioned).await;
                set_state(&rig, state);
                let before = all_rows(&rig);
                let answer = do_write(&rig, &bucket, write).await;
                let case = format!("{write:?}, versioned={versioned}, {case}");
                assert!(
                    matches!(answer, Err(BridgeError::ReplayOver)),
                    "{case}: {answer:?}"
                );
                assert_eq!(all_rows(&rig), before, "{case}");
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn control_a_write_of_the_replay_under_way_is_made() {
    for versioned in [false, true] {
        for write in WRITES {
            let (rig, bucket) = site(versioned).await;
            set_state(&rig, UNDER_WAY);
            let before = all_rows(&rig);
            do_write(&rig, &bucket, write).await.unwrap();
            assert_ne!(all_rows(&rig), before, "{write:?}, versioned={versioned}");
        }
    }
}

/// A record that another guard refuses is not taken for one of a replay
/// that is over: the replay goes on past it.
#[tokio::test(flavor = "current_thread")]
async fn control_the_other_refusals_stay_what_they_are() {
    for versioned in [false, true] {
        let (rig, bucket) = site(versioned).await;
        set_state(&rig, UNDER_WAY);
        let catalog = &rig.bridge.catalog;
        let (doc, _) = rig.live(&bucket, "doc").await.unwrap();
        let before = all_rows(&rig);
        let empty = GenerationRow {
            extent_count: 0,
            ..doc.clone()
        };
        let again = catalog.replay_publish(RUN, &empty, &[], rig.now()).await;
        assert_eq!(again.unwrap(), ReplayPublish::Refused);
        assert_eq!(all_rows(&rig), before);

        // A tombstone from before the object retires nothing.
        let old = id_after(UnixMs(1), None, [3; 8]);
        let deleted = catalog
            .replay_tombstone(RUN, &bucket.id, "doc", &old, rig.now(), rig.now())
            .await;
        assert!(!deleted.unwrap());
        assert!(rig.live(&bucket, "doc").await.is_some());

        let change = OwnerChangeRecorded::for_test(7, "t_new", &[bucket.id.as_str()], &[], false);
        assert!(catalog.replay_owner_change(RUN, &change).await.unwrap());
        assert!(!catalog.replay_owner_change(RUN, &change).await.unwrap());
    }
}

/// The extents of a large object are written in several batches, and the
/// floor of a tombstone before the delete. Each batch checks for itself.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_ends_between_two_batches_writes_no_more() {
    let end = "UPDATE restore_state SET state = 'complete', finished_at = 571";
    let (rig, bucket) = site(true).await;
    set_state(&rig, UNDER_WAY);
    let (_, extents) = rig.live(&bucket, "doc").await.unwrap();
    let many: Vec<ReplayExtent> = (0..350)
        .map(|n| {
            let mut row = extents[0].clone();
            row.id = ExtentId::new(format!("{}-{n:03}", row.id.as_str()));
            ReplayExtent {
                row,
                plan: None,
                packed: None,
                parity: None,
                safety_present: true,
            }
        })
        .collect();
    let before = rig.count("extents");
    let sql = &rig.bridge.catalog.sql;
    let hook = ("INTO extents(id, bucket_id", 299, end.to_owned());
    sql.before_matching.replace(Some(hook));
    let answer = rig
        .bridge
        .catalog
        .replay_extents(RUN, &bucket, &many, rig.now())
        .await;
    assert!(sql.before_matching.borrow().is_none(), "two batches");
    assert!(matches!(answer, Err(BridgeError::ReplayOver)), "{answer:?}");
    let written = rig.count("extents") - before;
    assert_eq!(written, 299, "the first batch of two");

    for versioned in [false, true] {
        let (rig, bucket) = site(versioned).await;
        set_state(&rig, UNDER_WAY);
        let sql = &rig.bridge.catalog.sql;
        let hook = ("DELETE FROM objects", 0, end.to_owned());
        sql.before_matching.replace(Some(hook));
        let answer = do_write(&rig, &bucket, Write::Tombstone).await;
        assert!(sql.before_matching.borrow().is_none());
        assert!(matches!(answer, Err(BridgeError::ReplayOver)), "{answer:?}");
        assert!(rig.live(&bucket, "doc").await.is_some());
    }
}
