//! The one-statement lookups of a read (`Catalog::read_lookup`,
//! `Catalog::pinned_read`) answer what the single reads they stand for
//! answer, for every key, bucket, object and window, on SQLite and on
//! PostgreSQL.

mod service_support;

use service_support::*;
use velmora::media::PLAIN_CHUNK_SIZE;
use velmora_bridge::*;

const CHUNK: u64 = PLAIN_CHUNK_SIZE;

fn extents(found: &[ReadExtent]) -> Vec<(&ExtentRow, Option<R2Copies>)> {
    found.iter().map(|e| (&e.row, e.copies)).collect()
}

fn active(authority: &Authority) -> Option<&str> {
    authority
        .key
        .as_ref()
        .filter(|key| key.status == KeyStatus::Active)
        .map(|key| key.access_key_id.as_str())
}

/// The lookup of `q`, in one round trip, checked against the single
/// reads.
async fn same(rig: &Rig, akid: &str, bucket: &str, q: &ReadQuery<'_>) -> Option<LiveRead> {
    let catalog = &rig.bridge.catalog;
    let what = format!("{akid:?} {bucket:?} {q:?}");
    let before = rig.round_trips();
    let one = catalog.read_lookup(akid, bucket, q).await.unwrap();
    assert_eq!(rig.round_trips() - before, 1, "{what}");
    let parts = read_lookup_by_parts(catalog, akid, bucket, q)
        .await
        .unwrap();
    assert_eq!(active(&one.authority), active(&parts.authority), "{what}");
    assert_eq!(one.authority.bucket, parts.authority.bucket, "{what}");
    assert_eq!(one.authority.perm, parts.authority.perm, "{what}");
    let one = one.live.map(Result::unwrap);
    let parts = parts.live.map(Result::unwrap);
    assert_eq!(one.is_some(), parts.is_some(), "{what}");
    if let (Some(one), Some(parts)) = (&one, &parts) {
        assert_eq!(one.generation, parts.generation, "{what}");
        assert_eq!(extents(&one.extents), extents(&parts.extents), "{what}");
    }
    one
}

#[tokio::test(flavor = "current_thread")]
async fn one_statement_answers_what_the_single_reads_answer() {
    let mut cfg = config(Vec::new());
    cfg.max_extent_bytes = 2 * CHUNK;
    cfg.slice_bytes = 2 * CHUNK;
    let rig = rig_with_selected(NoNntp, cfg);
    let (bucket, signer) = rig.standard("bkt-one").await;
    let other = rig.bucket("bkt-two", true).await;
    rig.key("AKIDTESTKEY000000002", secret(), KeyStatus::Disabled)
        .await;
    rig.grant("AKIDTESTKEY000000002", &bucket, Perm::Rw).await;
    rig.key("AKIDTESTKEY000000003", secret(), KeyStatus::Active)
        .await;
    rig.grant("AKIDTESTKEY000000003", &other, Perm::Ro).await;

    let size = 7 * CHUNK + 4321;
    let body = pattern(21, size as usize);
    rig.put(&signer, "bkt-one", "big", &body).await.expect(200);
    rig.put(&signer, "bkt-one", "small", b"x").await.expect(200);
    rig.put(&signer, "bkt-one", "empty", b"").await.expect(200);

    let edges = [
        0,
        1,
        CHUNK,
        2 * CHUNK - 1,
        2 * CHUNK,
        2 * CHUNK + 1,
        6 * CHUNK,
        size - 1,
        size,
        size + 1,
        u64::MAX,
    ];
    let mut windows = vec![ReadWindow::Nothing];
    for start in edges {
        for end in edges {
            windows.push(ReadWindow::Span { start, end });
        }
        windows.push(ReadWindow::Tail { len: start });
    }
    let mut with_extents = 0;
    for akid in [
        AKID,
        "AKIDTESTKEY000000002",
        "AKIDTESTKEY000000003",
        "AKIDUNKNOWN",
        "",
    ] {
        for name in ["bkt-one", "bkt-two", "bkt-none", ""] {
            for key in ["big", "small", "empty", "absent"] {
                for window in &windows {
                    for max_len in [0, 1, 2 * CHUNK, size - 1, size, u64::MAX] {
                        let q = ReadQuery {
                            key,
                            window: *window,
                            max_len,
                        };
                        let found = same(&rig, akid, name, &q).await;
                        let granted = (akid == AKID && name == "bkt-one")
                            || (akid == "AKIDTESTKEY000000003" && name == "bkt-two");
                        assert_eq!(found.is_some(), granted, "{akid} {name} {q:?}");
                        with_extents +=
                            usize::from(found.is_some_and(|found| !found.extents.is_empty()));
                    }
                }
            }
        }
    }
    assert!(with_extents > 100, "{with_extents}");

    // A whole read of the object: every extent, in order.
    let q = ReadQuery {
        key: "big",
        window: ReadWindow::Span {
            start: 0,
            end: u64::MAX,
        },
        max_len: u64::MAX,
    };
    let found = same(&rig, AKID, "bkt-one", &q).await.unwrap();
    let (generation, rows) = rig.live(&bucket, "big").await.unwrap();
    assert_eq!(found.generation.as_ref(), Some(&generation));
    let got: Vec<&ExtentRow> = found.extents.iter().map(|e| &e.row).collect();
    assert_eq!(got, rows.iter().collect::<Vec<_>>());
    assert_eq!(rows.len(), 4);

    // The read pinned to a generation.
    let catalog = &rig.bridge.catalog;
    for start in edges {
        for end in edges {
            if start > i64::MAX as u64 || end > i64::MAX as u64 {
                continue;
            }
            let before = rig.round_trips();
            let one = catalog
                .pinned_read(&bucket.id, &generation.id, start, end)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rig.round_trips() - before, 1);
            let parts = pinned_read_by_parts(catalog, &bucket.id, &generation.id, start, end)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(one.0, parts.0);
            assert_eq!(one.1, parts.1);
            assert_eq!(extents(&one.2), extents(&parts.2), "{start} {end}");
        }
    }
    // A generation is found only in its own bucket.
    for found in [
        catalog
            .pinned_read(&other.id, &generation.id, 0, size)
            .await
            .unwrap(),
        pinned_read_by_parts(catalog, &other.id, &generation.id, 0, size)
            .await
            .unwrap(),
    ] {
        assert!(found.is_none());
    }
}

/// An extent read within the hour comes with its stamp, so that the
/// read does not stamp it again.
#[tokio::test(flavor = "current_thread")]
async fn an_extent_comes_with_its_read_stamp() {
    let rig = rig_selected();
    let (_, signer) = rig.standard("bkt-one").await;
    rig.put(&signer, "bkt-one", "obj", b"stamped body")
        .await
        .expect(200);
    let q = ReadQuery {
        key: "obj",
        window: ReadWindow::Span {
            start: 0,
            end: u64::MAX,
        },
        max_len: u64::MAX,
    };
    let lookup = rig.bridge.catalog.read_lookup(AKID, "bkt-one", &q);
    let found = lookup.await.unwrap().live.unwrap().unwrap();
    assert_eq!(found.extents.len(), 1);
    let extent = &found.extents[0].row.id;
    let at = rig
        .bridge
        .catalog
        .touch_read(extent, rig.bridge.clock.now(), 3_600_000, true)
        .await
        .unwrap();
    let lookup = rig.bridge.catalog.read_lookup(AKID, "bkt-one", &q);
    let found = lookup.await.unwrap().live.unwrap().unwrap();
    assert_eq!(found.extents[0].last_read_at, Some(at));
}
