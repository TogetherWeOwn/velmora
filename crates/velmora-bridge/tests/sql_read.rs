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
            let granted = (akid == AKID && name == "bkt-one")
                || (akid == "AKIDTESTKEY000000003" && name == "bkt-two");
            // Every window only where the object is read; a refused
            // lookup joins nothing whatever the window, so a few do.
            let (windows, max_lens): (&[ReadWindow], &[u64]) = match granted {
                true => (&windows, &[0, 1, 2 * CHUNK, size - 1, size, u64::MAX]),
                false => (&windows[..3], &[u64::MAX]),
            };
            for key in ["big", "small", "empty", "absent"] {
                for window in windows {
                    for &max_len in max_lens {
                        let q = ReadQuery {
                            key,
                            window: *window,
                            max_len,
                        };
                        let found = same(&rig, akid, name, &q).await;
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

/// A grant across owners joins nothing of the object: the statement
/// keeps the isolation rule, so no object of another owner is read.
#[tokio::test(flavor = "current_thread")]
async fn a_grant_across_owners_joins_nothing_of_the_object() {
    let rig = rig_selected();
    let theirs = rig
        .bucket_owned("bkt-theirs", true, "t_bbbbbbbbbbbbbbbb")
        .await;
    let owner = rig
        .key_of(
            "AKIDTESTOWNER0000001",
            secret(),
            KeyStatus::Active,
            "t_bbbbbbbbbbbbbbbb",
        )
        .await;
    rig.grant("AKIDTESTOWNER0000001", &theirs, Perm::Rw).await;
    rig.put(&owner, "bkt-theirs", "obj", b"not yours")
        .await
        .expect(200);
    rig.key_of(
        "AKIDTESTOTHER0000001",
        secret(),
        KeyStatus::Active,
        "t_aaaaaaaaaaaaaaaa",
    )
    .await;
    rig.grant("AKIDTESTOTHER0000001", &theirs, Perm::Rw).await;
    let q = ReadQuery {
        key: "obj",
        window: ReadWindow::Span {
            start: 0,
            end: u64::MAX,
        },
        max_len: u64::MAX,
    };
    let catalog = &rig.bridge.catalog;
    let found = catalog
        .read_lookup("AKIDTESTOTHER0000001", "bkt-theirs", &q)
        .await
        .unwrap();
    assert!(found.authority.perm.is_some());
    assert!(found.live.is_none());
    let parts = read_lookup_by_parts(catalog, "AKIDTESTOTHER0000001", "bkt-theirs", &q)
        .await
        .unwrap();
    assert!(parts.authority.perm.is_some());
    assert!(parts.live.is_none());
    let found = catalog
        .read_lookup("AKIDTESTOWNER0000001", "bkt-theirs", &q)
        .await
        .unwrap();
    let live = found.live.unwrap().unwrap();
    assert!(live.generation.is_some());
    assert_eq!(live.extents.len(), 1);
}

/// Nor is the versioning status of a bucket the key may not read: the
/// statement returns it only under the grant and owner rule.
#[tokio::test(flavor = "current_thread")]
async fn a_grant_across_owners_reads_no_versioning_status() {
    let rig = rig_selected();
    if !rig.bridge.catalog.sql.supports_bucket_versioning() {
        return;
    }
    let theirs = rig
        .bucket_owned("bkt-theirs", true, "t_bbbbbbbbbbbbbbbb")
        .await;
    rig.key_of(
        "AKIDTESTOWNER0000001",
        secret(),
        KeyStatus::Active,
        "t_bbbbbbbbbbbbbbbb",
    )
    .await;
    rig.grant("AKIDTESTOWNER0000001", &theirs, Perm::Rw).await;
    rig.key_of(
        "AKIDTESTOTHER0000001",
        secret(),
        KeyStatus::Active,
        "t_aaaaaaaaaaaaaaaa",
    )
    .await;
    rig.grant("AKIDTESTOTHER0000001", &theirs, Perm::Rw).await;
    let sql = &rig.bridge.catalog.sql;
    sql.inner
        .fixture_exec(
            "INSERT INTO bucket_versioning(bucket_id, status, updated_at_ms) \
             VALUES (?1, 'Suspended', 1)",
            &[SqlValue::Text(theirs.id.as_str().into())],
        )
        .await
        .unwrap();
    let statement = sql.dialect().pick(
        velmora_bridge::sql::READ_LOOKUP_STATEMENTS[2],
        velmora_bridge::sql::READ_LOOKUP_STATEMENTS[3],
    );
    let params = |akid: &str| {
        let mut p = vec![
            SqlValue::Text(akid.into()),
            SqlValue::Text("bkt-theirs".into()),
            SqlValue::Text("obj".into()),
        ];
        p.extend((0..5).map(|_| SqlValue::Int(0)));
        p
    };
    let suspended = |rows: &[Row]| {
        rows.iter()
            .flatten()
            .any(|col| *col == SqlValue::Text("Suspended".into()))
    };
    let theirs = sql.query(statement, &params("AKIDTESTOTHER0000001")).await;
    assert!(!suspended(&theirs.unwrap()));
    let owner = sql.query(statement, &params("AKIDTESTOWNER0000001")).await;
    assert!(suspended(&owner.unwrap()));
}

/// A window past the longest that brings extents reads no extent
/// reference at all: the cut is made before the bisections and the
/// extent join, not after them (PostgreSQL plan, as production runs it).
#[cfg(feature = "testkit-pg")]
#[tokio::test(flavor = "current_thread")]
async fn a_window_past_the_cut_reads_no_extent_reference() {
    if !velmora_bridge::testkit::TestSql::postgres_selected() {
        return; // postgres_only: reads EXPLAIN ANALYZE of the PostgreSQL statement.
    }
    let mut cfg = config(Vec::new());
    cfg.max_extent_bytes = 2 * CHUNK;
    cfg.slice_bytes = 2 * CHUNK;
    let rig = rig_with_selected(NoNntp, cfg);
    let (_, signer) = rig.standard("bkt-one").await;
    let size = 48 * 2 * CHUNK;
    rig.put(&signer, "bkt-one", "big", &pattern(7, size as usize))
        .await
        .expect(200);
    let explain = format!(
        "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) {}",
        velmora_bridge::pg::normalize_statement(velmora_bridge::sql::READ_LOOKUP_STATEMENTS[1])
            .unwrap()
    );
    let client = rig
        .bridge
        .catalog
        .sql
        .inner
        .postgres()
        .unwrap()
        .client()
        .await
        .unwrap();
    // Rows the nodes over the references returned, times their loops.
    let rows_read = |max_len: i64| {
        let client = &client;
        let explain = &explain;
        async move {
            let size = size as i64;
            // Each integer as the type the server inferred for it.
            let stmt = client.prepare(explain).await.unwrap();
            let ints = [0, size, 0, max_len, 1];
            let narrow: Vec<i32> = ints.iter().map(|&v| v as i32).collect();
            let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                vec![&AKID, &"bkt-one", &"big"];
            for (i, ty) in stmt.params()[3..].iter().enumerate() {
                params.push(match *ty == tokio_postgres::types::Type::INT4 {
                    true => &narrow[i],
                    false => &ints[i],
                });
            }
            let plan: Vec<String> = client
                .query(&stmt, &params)
                .await
                .unwrap()
                .iter()
                .map(|row| row.get::<_, String>(0))
                .collect();
            let read: u64 = plan
                .iter()
                .filter(|line| line.contains("on generation_extents") && line.contains("rows="))
                .map(|line| {
                    let after = |key: &str| -> u64 {
                        let at = line.find(key).unwrap() + key.len();
                        line[at..]
                            .split(|c: char| !c.is_ascii_digit())
                            .next()
                            .unwrap()
                            .parse()
                            .unwrap()
                    };
                    after("rows=") * after("loops=")
                })
                .sum();
            (read, plan.join("\n"))
        }
    };
    let (within, plan) = rows_read(size as i64).await;
    assert!(within >= 48, "{plan}");
    let (past, plan) = rows_read(size as i64 - 1).await;
    assert_eq!(past, 0, "{plan}");
}
