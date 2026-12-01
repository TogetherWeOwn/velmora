//! `SqlCatalog` for buckets, access keys, grants, objects and listing,
//! over the selected catalogue backend.
//!
//! Every statement goes through [`Probe`], which refuses more than 100
//! bound parameters (the D1 limit), counts queries, and can make a batch
//! lose its guard after all of its statements ran.

use std::cell::{Cell, RefCell};

use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{PublishUnrecorded, TestSql};
use velmora_bridge::*;

/// 2025-11-13T00:00:00.123Z.
const T0: UnixMs = UnixMs(1_762_992_000_123);
const DAY_MS: i64 = 86_400_000;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct Probe {
    db: TestSql,
    /// When set, every batch ends with a failing `tx_guard` insert.
    lose_guard: Cell<bool>,
    queries: Cell<u32>,
    execs: Cell<u32>,
    batches: Cell<u32>,
    /// Statements of the most recent batch, in order.
    last_batch: RefCell<Vec<&'static str>>,
    /// Every statement run on its own, in order.
    ran: RefCell<Vec<String>>,
    /// Every query, in order.
    asked: RefCell<Vec<String>>,
}

fn check_params(params: &[SqlValue]) {
    assert!(
        params.len() <= 100,
        "statement binds {} params",
        params.len()
    );
}

impl Sql for Probe {
    fn dialect(&self) -> Dialect {
        self.db.dialect()
    }
    async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<Row>> {
        check_params(params);
        self.queries.set(self.queries.get() + 1);
        // A write that returns its rows is a statement that ran.
        if sql.starts_with("UPDATE ") {
            self.ran.borrow_mut().push(sql.to_owned());
        }
        self.asked.borrow_mut().push(sql.to_owned());
        self.db.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> Result<u64> {
        check_params(params);
        self.execs.set(self.execs.get() + 1);
        self.ran.borrow_mut().push(sql.to_owned());
        self.db.exec(sql, params).await
    }
    async fn batch(&self, mut stmts: Vec<(&'static str, Vec<SqlValue>)>) -> Result<Vec<u64>> {
        stmts.iter().for_each(|(_, p)| check_params(p));
        self.batches.set(self.batches.get() + 1);
        *self.last_batch.borrow_mut() = stmts.iter().map(|(sql, _)| *sql).collect();
        if self.lose_guard.get() {
            stmts.push(("INSERT INTO tx_guard(ok) VALUES (0)", vec![]));
            return self.db.fixture_batch(stmts).await;
        }
        self.db.batch(stmts).await
    }
}

struct Fx {
    cat: SqlCatalog<Probe>,
    next_id: Cell<u8>,
}

impl Fx {
    fn new() -> Fx {
        Fx {
            cat: SqlCatalog::new(Probe {
                db: TestSql::with_schema().unwrap(),
                lose_guard: Cell::new(false),
                queries: Cell::new(0),
                execs: Cell::new(0),
                batches: Cell::new(0),
                last_batch: RefCell::new(vec![]),
                ran: RefCell::new(vec![]),
                asked: RefCell::new(vec![]),
            }),
            next_id: Cell::new(1),
        }
    }

    fn seed(&self) -> u8 {
        let n = self.next_id.get();
        self.next_id.set(n + 1);
        n
    }

    async fn bucket(&self, name: &str) -> Bucket {
        let b = Bucket {
            id: BucketId::mint([self.seed(); 8]),
            name: name.into(),
            owner: "owner".into(),
            bdk_wrapped: vec![7; 73],
            kek_version: 1,
            disposable: true,
            created_at: T0,
        };
        assert_eq!(
            self.cat.create_bucket(&b).await.unwrap(),
            Guard::Applied(())
        );
        b
    }

    /// A well-formed single-PUT commit of `extents` extents.
    fn commit(&self, bucket: &BucketId, key: &str, extents: u32, now: UnixMs) -> CommitGeneration {
        let seed = self.seed();
        let id = GenerationId::mint(now, [seed; 8]);
        let rows = (0..extents)
            .map(|seq| {
                let mut raw = [seed; 13];
                raw[0] = seq as u8;
                ExtentRow {
                    id: ExtentId::mint(raw),
                    bucket_id: bucket.clone(),
                    generation_id: Some(id.clone()),
                    state: ExtentState::Committed,
                    seq: Some(seq),
                    plain_offset: Some(u64::from(seq) * 5),
                    plain_size: 5,
                    cipher_size: 69,
                    media_header: vec![seed; 48],
                    key_mode: 1,
                    wrapped_file_key: Some(vec![seed; 73]),
                    plain_md5: [seed; 16],
                    plain_sha256: [seed; 32],
                    cipher_sha256: [seq as u8; 32],
                    safety_state: SafetyState::Held,
                    article_count: None,
                    plan_rev: 0,
                    last_verified_at: None,
                    release_evidence: None,
                    released_at: None,
                    created_at: now,
                }
            })
            .collect();
        CommitGeneration {
            generation: GenerationRow {
                id,
                bucket_id: bucket.clone(),
                key: key.into(),
                state: GenerationState::Live,
                size: u64::from(extents) * 5,
                etag: format!("\"{seed:032x}\""),
                checksum_json: Some("{\"crc32\":\"AAAAAA==\"}".into()),
                content_json: "{\"content-type\":\"text/plain\"}".into(),
                user_meta_json: "{}".into(),
                extent_count: extents,
                created_at: now,
                retired_at: None,
            },
            extents: rows,
            now,
        }
    }

    async fn put(&self, bucket: &BucketId, key: &str, now: UnixMs) -> CommitGeneration {
        let c = self.commit(bucket, key, 1, now);
        self.cat.publish(&c).await.unwrap();
        c
    }

    fn int(&self, sql: &str) -> i64 {
        let rows = self.cat.sql.db.fixture_query_now(sql, &[]).unwrap();
        let [SqlValue::Int(n)] = rows[0].as_slice() else {
            panic!("expected an integer")
        };
        *n
    }

    fn strings(&self, sql: &str) -> Vec<String> {
        self.cat
            .sql
            .db
            .fixture_query_now(sql, &[])
            .unwrap()
            .into_iter()
            .map(|row| {
                let [SqlValue::Text(text)] = row.as_slice() else {
                    panic!("expected text")
                };
                text.clone()
            })
            .collect()
    }

    /// `(batch, exec)` calls since the last reading.
    fn writes(&self) -> (u32, u32) {
        (self.cat.sql.batches.take(), self.cat.sql.execs.take())
    }

    fn run(&self, sql: &str) {
        self.cat.sql.db.fixture_script(sql).unwrap();
    }

    /// Row counts of every table a publication or deletion writes.
    fn footprint(&self) -> [i64; 5] {
        ["generations", "extents", "outbox", "objects", "gc"]
            .map(|t| self.int(&format!("SELECT COUNT(*) FROM {t}")))
    }
}

fn query(prefix: &str, delimiter: Option<&str>, max_keys: u32) -> ListQuery {
    ListQuery {
        prefix: prefix.into(),
        delimiter: delimiter.map(String::from),
        after: None,
        skip_prefix: None,
        max_keys,
    }
}

/// Pages a listing to the end. Returns the keys, the common prefixes and
/// the size of each page, checking the page invariants on the way.
async fn page_all(
    fx: &Fx,
    bucket: &BucketId,
    mut q: ListQuery,
) -> (Vec<String>, Vec<String>, Vec<usize>) {
    let (mut keys, mut prefixes, mut sizes) = (vec![], vec![], vec![]);
    for _ in 0..10_000 {
        let page = fx.cat.list(bucket, &q).await.unwrap();
        let n = page.entries.len() + page.common_prefixes.len();
        assert!(n <= q.max_keys as usize, "page holds {n} items");
        sizes.push(n);
        keys.extend(page.entries.into_iter().map(|e| e.key));
        prefixes.extend(page.common_prefixes);
        match page.next {
            Some(cursor) => {
                assert!(n > 0, "a truncated page must make progress");
                q.after = Some(cursor.after);
                q.skip_prefix = cursor.skip_prefix;
            }
            None => return (keys, prefixes, sizes),
        }
    }
    panic!("listing did not terminate");
}

#[tokio::test]
async fn listing_normalizes_nul_bounds_and_pages_multibyte_prefixes() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    for key in [
        "foo",
        "foo0",
        "foo/bar",
        "葉🙂/a",
        "葉🙂/b/x",
        "葉🙂/b/y",
        "葉🙂/c",
        "葉/other",
    ] {
        fx.put(&b.id, key, T0).await;
    }
    let page = fx
        .cat
        .list(&b.id, &query("foo\0bar", Some("/"), 1))
        .await
        .unwrap();
    assert!(page.entries.is_empty() && page.common_prefixes.is_empty() && page.next.is_none());

    let mut q = query("foo", Some("\0"), 1);
    q.after = Some("foo\0bar".into());
    let (keys, prefixes, _) = page_all(&fx, &b.id, q).await;
    assert_eq!(keys, ["foo/bar", "foo0"]);
    assert!(prefixes.is_empty());

    let (keys, prefixes, pages) = page_all(&fx, &b.id, query("葉🙂/", Some("/"), 1)).await;
    assert_eq!(keys, ["葉🙂/a", "葉🙂/c"]);
    assert_eq!(prefixes, ["葉🙂/b/"]);
    assert_eq!(pages, [1, 1, 1]);

    // The service uses the SQL group seek, not `list`'s Rust folding.
    for key in ["葉🙂/m§a", "葉🙂/m§b", "葉🙂/n§a", "葉🙂/n§b", "葉🙂/o"] {
        fx.put(&b.id, key, T0).await;
    }
    let mut grouped = query("葉🙂/", Some("§"), 1);
    grouped.after = Some("葉🙂/m".into());
    let first = fx.cat.list_heads(&b.id, &grouped).await.unwrap();
    assert_eq!(first[0].key, "葉🙂/m§a");
    grouped.after = Some(first[0].key.clone());
    grouped.skip_prefix = Some("葉🙂/m§".into());
    let second = fx.cat.list_heads(&b.id, &grouped).await.unwrap();
    assert_eq!(second[0].key, "葉🙂/n§a");
}

#[tokio::test]
async fn list_heads_uses_each_bound_shape_with_and_without_a_delimiter() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    // A prefix composed of the maximum scalar has no exclusive successor.
    for prefix in ["p", "\u{10ffff}"] {
        let first = format!("{prefix}a");
        let next = format!("{prefix}b/one");
        fx.put(&b.id, &first, T0).await;
        fx.put(&b.id, &next, T0).await;
        for delimiter in [None, Some("/")] {
            let mut q = query(prefix, delimiter, 2);
            let unbounded = fx.cat.list_heads(&b.id, &q).await.unwrap();
            assert_eq!(
                unbounded
                    .iter()
                    .map(|row| row.key.as_str())
                    .collect::<Vec<_>>(),
                [first.as_str(), next.as_str()]
            );
            q.after = Some(first.clone());
            let exclusive = fx.cat.list_heads(&b.id, &q).await.unwrap();
            assert_eq!(
                exclusive
                    .iter()
                    .map(|row| row.key.as_str())
                    .collect::<Vec<_>>(),
                [next.as_str()]
            );
        }
    }
}

/// What S3 says a complete listing holds: keys under the prefix in byte
/// order, folded at the first delimiter after the prefix.
fn model(all: &[&str], prefix: &str, delimiter: Option<&str>) -> (Vec<String>, Vec<String>) {
    let mut sorted: Vec<&str> = all
        .iter()
        .copied()
        .filter(|k| k.starts_with(prefix))
        .collect();
    sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let (mut keys, mut prefixes) = (vec![], Vec::<String>::new());
    for k in sorted {
        let rest = &k[prefix.len()..];
        match delimiter.and_then(|d| rest.find(d).map(|i| i + d.len())) {
            Some(end) => {
                let p = format!("{prefix}{}", &rest[..end]);
                if prefixes.last() != Some(&p) {
                    prefixes.push(p);
                }
            }
            None => keys.push(k.to_string()),
        }
    }
    (keys, prefixes)
}

// ---------------------------------------------------------------------------
// Publication
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn commit_publishes_generation_extents_and_outbox() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let c = fx.commit(&b.id, "dir/file.bin", 3, T0);
    fx.cat.publish(&c).await.unwrap();

    let (generation, extents) = fx
        .cat
        .live_object(&b.id, "dir/file.bin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(generation, c.generation);
    assert_eq!(extents, c.extents, "extents come back in seq order");
    assert_eq!(fx.footprint(), [1, 3, 3, 1, 0]);
    assert_eq!(
        fx.int(&format!(
            "SELECT COUNT(*) FROM outbox WHERE stage = 'post' AND attempts = 0 \
             AND lease_token = 0 AND next_at = {0} AND generation_id = '{1}'",
            T0.0, c.generation.id
        )),
        3
    );
    assert!(fx
        .cat
        .live_object(&b.id, "dir/file")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn commit_guard_failure_makes_nothing_visible() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let c = fx.commit(&b.id, "k", 2, T0);

    fx.cat.sql.lose_guard.set(true);
    let lost = fx.cat.publish(&c).await.unwrap();
    assert_eq!(lost, Guard::Lost);
    fx.cat.sql.lose_guard.set(false);

    assert_eq!(fx.footprint(), [0, 0, 0, 0, 0]);
    assert!(fx.cat.live_object(&b.id, "k").await.unwrap().is_none());
    assert!(fx.cat.object_status(&b.id, "k").await.unwrap().is_none());
    let page = fx.cat.list(&b.id, &query("", None, 1000)).await.unwrap();
    assert_eq!(page, ListPage::default());

    // The same commit succeeds afterwards: the failure left no residue.
    fx.cat.publish(&c).await.unwrap();
    assert_eq!(fx.footprint(), [1, 2, 2, 1, 0]);
}

#[tokio::test(flavor = "current_thread")]
async fn failed_overwrite_keeps_the_old_generation_live() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let v1 = fx.put(&b.id, "k", T0).await;
    let before = fx.footprint();

    // Guard lost after every statement ran.
    let v2 = fx.commit(&b.id, "k", 1, T0.plus_ms(10));
    fx.cat.sql.lose_guard.set(true);
    assert_eq!(fx.cat.publish(&v2).await.unwrap(), Guard::Lost);
    fx.cat.sql.lose_guard.set(false);

    // A statement in the middle fails (extent id already taken).
    let mut v3 = fx.commit(&b.id, "k", 2, T0.plus_ms(20));
    v3.extents[1].id = v1.extents[0].id.clone();
    assert!(matches!(
        fx.cat.publish(&v3).await,
        Err(BridgeError::Sql(_))
    ));

    // A failed delete is all-or-nothing too.
    fx.cat.sql.lose_guard.set(true);
    assert!(!fx.cat.delete_now(&b.id, "k", T0.plus_ms(30)).await.unwrap());
    fx.cat.sql.lose_guard.set(false);

    assert_eq!(fx.footprint(), before);
    let (generation, extents) = fx.cat.live_object(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(generation, v1.generation);
    assert_eq!(extents, v1.extents);
    assert_eq!(fx.strings("SELECT stage FROM outbox"), ["post"]);
}

/// The pointer move is the last statement of a publication and the
/// pointer removal the last of a deletion. Failing exactly there proves
/// everything before it was in the same transaction.
#[tokio::test(flavor = "current_thread")]
async fn failure_on_the_last_statement_rolls_back_the_whole_batch() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;

    // One batch and nothing else per successful write.
    fx.writes();
    let v1 = fx.commit(&b.id, "k", 2, T0);
    fx.cat.publish_sent(&v1).await.unwrap();
    assert_eq!(fx.writes(), (1, 0), "first commit");
    // The rows are marked as sent in that batch: the caller sends the
    // jobs, and the dispatcher leaves the rows alone meanwhile.
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM outbox WHERE sent_at = next_at AND sent_at = updated_at"),
        2
    );
    assert!(fx
        .cat
        .sql
        .last_batch
        .borrow()
        .last()
        .is_some_and(|s| s.starts_with("INSERT INTO objects")));
    fx.cat
        .publish_sent(&fx.commit(&b.id, "k", 1, T0.plus_ms(1)))
        .await
        .unwrap();
    assert_eq!(fx.writes(), (1, 0), "overwrite");
    fx.cat.delete_now(&b.id, "k", T0.plus_ms(2)).await.unwrap();
    assert_eq!(fx.writes(), (1, 0), "delete");
    assert!(fx
        .cat
        .sql
        .last_batch
        .borrow()
        .last()
        .is_some_and(|s| s.starts_with("DELETE FROM objects")));

    let live = fx.put(&b.id, "live", T0.plus_ms(3)).await;
    let before = fx.footprint();
    let rows = |fx: &Fx| {
        fx.strings(
            "SELECT 'g:' || id || ':' || state || ':' || COALESCE(CAST(retired_at AS TEXT), '') FROM generations \
             UNION ALL SELECT 'x:' || id || ':' || generation_id FROM extents \
             UNION ALL SELECT 'o:' || extent_id || ':' || stage || ':' || updated_at FROM outbox \
             UNION ALL SELECT 'p:' || key || ':' || generation_id FROM objects \
             UNION ALL SELECT 'c:' || extent_id || ':' || action FROM gc ORDER BY 1",
        )
    };
    let snapshot = rows(&fx);

    fx.run(fx.cat.sql.db.fixture(
        "CREATE TRIGGER fail_ins BEFORE INSERT ON objects BEGIN SELECT RAISE(ABORT, 'x'); END;
         CREATE TRIGGER fail_upd BEFORE UPDATE ON objects BEGIN SELECT RAISE(ABORT, 'x'); END;
         CREATE TRIGGER fail_del BEFORE DELETE ON objects BEGIN SELECT RAISE(ABORT, 'x'); END;",
        "CREATE FUNCTION fail_pointer() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'fixture pointer refused' USING ERRCODE = 'VL001'; END $$; \
         CREATE TRIGGER fail_pointer BEFORE INSERT OR UPDATE OR DELETE ON objects \
         FOR EACH ROW EXECUTE FUNCTION fail_pointer();",
    ));
    fx.writes();
    // New key: the pointer insert fails.
    let fresh = fx.commit(&b.id, "fresh", 2, T0.plus_ms(10));
    let err = fx.cat.publish(&fresh).await.unwrap_err();
    assert!(matches!(err, BridgeError::Sql(_)), "{err:?}");
    assert_eq!(fx.writes(), (1, 0));
    assert_eq!(
        (fx.footprint(), rows(&fx)),
        (before, snapshot.clone()),
        "insert"
    );
    // Overwrite: the pointer update fails after the old generation was
    // retired, its outbox cancelled and its GC rows written.
    let over = fx.commit(&b.id, "live", 1, T0.plus_ms(11));
    let err = fx.cat.publish(&over).await.unwrap_err();
    assert!(matches!(err, BridgeError::Sql(_)), "{err:?}");
    assert_eq!(fx.writes(), (1, 0));
    assert_eq!(
        (fx.footprint(), rows(&fx)),
        (before, snapshot.clone()),
        "update"
    );
    // Delete: the pointer removal fails.
    let err = fx
        .cat
        .delete_now(&b.id, "live", T0.plus_ms(12))
        .await
        .unwrap_err();
    assert!(matches!(err, BridgeError::Sql(_)), "{err:?}");
    assert_eq!(fx.writes(), (1, 0));
    assert_eq!((fx.footprint(), rows(&fx)), (before, snapshot), "delete");

    let (generation, extents) = fx.cat.live_object(&b.id, "live").await.unwrap().unwrap();
    assert_eq!((generation, extents), (live.generation, live.extents));
    assert!(fx.cat.live_object(&b.id, "fresh").await.unwrap().is_none());

    // With the triggers gone the same writes go through.
    fx.run(fx.cat.sql.db.fixture(
        "DROP TRIGGER fail_ins; DROP TRIGGER fail_upd; DROP TRIGGER fail_del;",
        "DROP TRIGGER fail_pointer ON objects; DROP FUNCTION fail_pointer();",
    ));
    fx.cat.publish(&fresh).await.unwrap();
    fx.cat.publish(&over).await.unwrap();
    fx.cat
        .delete_now(&b.id, "live", T0.plus_ms(12))
        .await
        .unwrap();
}

/// The periodic revival reads its window of the outbox by rowid. Through
/// the stage index it would visit every cancelled row on every pass.
#[tokio::test(flavor = "current_thread")]
async fn revival_reads_only_its_window_of_the_outbox() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: checks SQLite rowid index and EXPLAIN output.
    }
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    fx.put(&b.id, "k", T0).await;
    fx.cat.revive_referenced(500, T0).await.unwrap();
    let ran = fx.cat.sql.ran.borrow().clone();
    let revive: Vec<_> = ran
        .iter()
        .filter(|s| s.starts_with("UPDATE outbox SET stage"))
        .collect();
    assert_eq!(revive.len(), 1, "{ran:?}");
    let plan = fx.cat.sql.db.sqlite().with_conn(|c| {
        let mut stmt = c
            .prepare(&format!("EXPLAIN QUERY PLAN {}", revive[0]))
            .unwrap();
        let mut rows = stmt.raw_query();
        let mut lines = vec![];
        while let Some(row) = rows.next().unwrap() {
            lines.push(row.get::<_, String>(3).unwrap());
        }
        lines.join("\n")
    });
    assert!(
        plan.contains("SEARCH outbox USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)"),
        "{plan}"
    );
    assert!(
        !plan.contains("outbox_due") && !plan.contains("SCAN"),
        "{plan}"
    );
}

/// Retiring a generation must not read the whole outbox: the cancel is
/// driven from the live pointer through indexed lookups.
#[tokio::test(flavor = "current_thread")]
async fn outbox_cancel_does_not_scan_the_outbox() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: asserts SQLite EXPLAIN QUERY PLAN output.
    }
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    fx.put(&b.id, "k", T0).await;
    fx.cat.delete_now(&b.id, "k", T0).await.unwrap();
    let delete = fx.cat.sql.last_batch.borrow().clone();
    fx.put(&b.id, "k2", T0).await;
    fx.put(&b.id, "k2", T0.plus_ms(1)).await;
    let overwrite = fx.cat.sql.last_batch.borrow().clone();

    // Unbound parameters plan the same way as bound ones.
    let explain = |sql: &str| {
        fx.cat.sql.db.sqlite().with_conn(|c| {
            let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let mut rows = stmt.raw_query();
            let mut lines = vec![];
            while let Some(row) = rows.next().unwrap() {
                lines.push(row.get::<_, String>(3).unwrap());
            }
            lines.join("\n")
        })
    };
    for batch in [&delete, &overwrite] {
        let cancel: Vec<_> = batch
            .iter()
            .filter(|s| s.starts_with("UPDATE outbox"))
            .collect();
        assert_eq!(cancel.len(), 1);
        let plan = explain(cancel[0]);
        assert!(plan.contains("SEARCH outbox USING"), "{plan}");
        assert!(plan.contains("SEARCH o USING PRIMARY KEY"), "{plan}");
        assert!(plan.contains("SEARCH ge USING"), "{plan}");
        // No statement of a retirement reads a whole table.
        for sql in batch.iter() {
            let plan = explain(sql);
            let scans: Vec<_> = plan
                .lines()
                // `a` is the constant action list and `x` the retiring
                // extents, themselves found through the live pointer.
                // `SCAN objects` is the foreign-key recheck SQLite
                // compiles into an insert of a parent row once the
                // table has an insert trigger; it runs only while the
                // statement has an open violation, which an insert of a
                // generation never has (`usage` tests count its steps).
                .filter(|l| {
                    l.starts_with("SCAN")
                        && !["SCAN CONSTANT ROW", "SCAN a", "SCAN x", "SCAN objects"].contains(l)
                })
                .collect();
            assert!(scans.is_empty(), "{sql}\n{plan}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn overwrite_supersedes_old_generation_and_adds_gc_rows() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let v1 = fx.commit(&b.id, "k", 2, T0);
    fx.cat.publish(&v1).await.unwrap();
    let other = fx.put(&b.id, "other", T0).await;

    let t1 = T0.plus_ms(5_000);
    let v2 = fx.put(&b.id, "k", t1).await;

    let (generation, extents) = fx.cat.live_object(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(generation, v2.generation);
    assert_eq!(extents, v2.extents);
    assert_eq!(
        fx.strings(&format!(
            "SELECT state || ':' || retired_at FROM generations WHERE id = '{}'",
            v1.generation.id
        )),
        [format!("superseded:{}", t1.0)]
    );
    // Three GC rows per old extent: blobs now, key shred a day later.
    let mut expected = vec![];
    for e in &v1.extents {
        expected.push(format!("{}:delete_cache:{}", e.id, t1.0));
        expected.push(format!("{}:delete_safety:{}", e.id, t1.0));
        expected.push(format!("{}:shred_key:{}", e.id, t1.0 + DAY_MS));
    }
    expected.sort();
    assert_eq!(
        fx.strings(
            "SELECT extent_id || ':' || action || ':' || due_at FROM gc \
             WHERE done_at IS NULL ORDER BY 1"
        ),
        expected
    );
    // The old posting obligations are cancelled; nothing else is touched.
    assert_eq!(
        fx.strings(&format!(
            "SELECT DISTINCT stage || ':' || updated_at FROM outbox WHERE generation_id = '{}'",
            v1.generation.id
        )),
        [format!("cancelled:{}", t1.0)]
    );
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM outbox WHERE stage = 'post'"),
        2
    );
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM generations WHERE state = 'live'"),
        2
    );
    assert_eq!(
        fx.cat.live_object(&b.id, "other").await.unwrap().unwrap().0,
        other.generation
    );
    let page = fx.cat.list(&b.id, &query("", None, 1000)).await.unwrap();
    let listed: Vec<_> = page.entries.iter().map(|e| (&*e.key, &*e.etag)).collect();
    assert_eq!(
        listed,
        [
            ("k", &*v2.generation.etag),
            ("other", &*other.generation.etag)
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn finished_outbox_rows_stay_done_when_retired() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    fx.put(&b.id, "k", T0).await;
    fx.run("UPDATE outbox SET stage = 'done'");
    fx.put(&b.id, "k", T0.plus_ms(1)).await;
    assert_eq!(
        fx.strings("SELECT stage FROM outbox ORDER BY generation_id"),
        ["done", "post"]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn commit_rejects_input_that_is_not_one_live_generation() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let other = fx.bucket("beta").await;
    let good = fx.commit(&b.id, "k", 2, T0);

    let mut cases = vec![];
    let mut c = good.clone();
    c.generation.state = GenerationState::Superseded;
    cases.push(c);
    let mut c = good.clone();
    c.generation.retired_at = Some(T0);
    cases.push(c);
    let mut c = good.clone();
    c.generation.extent_count = 3;
    cases.push(c);
    let mut c = good.clone();
    c.extents[1].bucket_id = other.id.clone();
    cases.push(c);
    let mut c = good.clone();
    c.extents[1].generation_id = Some(GenerationId::new("g_other"));
    cases.push(c);
    let mut c = good.clone();
    c.extents.swap(0, 1);
    cases.push(c);
    let mut c = good.clone();
    c.extents[1].plain_offset = Some(4);
    cases.push(c);
    let mut c = good.clone();
    c.generation.size += 1;
    cases.push(c);
    let mut c = good.clone();
    c.extents[0].seq = None;
    cases.push(c);
    let mut c = good.clone();
    c.extents[1].wrapped_file_key = None;
    cases.push(c);
    for state in [
        SafetyState::Releasing,
        SafetyState::Released,
        SafetyState::Deleted,
    ] {
        let mut c = good.clone();
        c.extents[0].safety_state = state;
        cases.push(c);
    }
    let mut c = good.clone();
    c.extents[0].plain_offset = None;
    cases.push(c);

    for (i, c) in cases.iter().enumerate() {
        let err = fx.cat.publish(c).await.unwrap_err();
        assert!(matches!(err, BridgeError::Invalid(_)), "case {i}: {err:?}");
    }
    assert_eq!(fx.footprint(), [0, 0, 0, 0, 0]);

    // A commit into a bucket that does not exist writes nothing either.
    let ghost = fx.commit(&BucketId::new("b_missing"), "k", 1, T0);
    assert!(fx.cat.publish(&ghost).await.is_err());
    assert_eq!(fx.footprint(), [0, 0, 0, 0, 0]);
}

#[tokio::test(flavor = "current_thread")]
async fn commit_binds_fresh_extents_to_the_generation_as_committed() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let want = fx.commit(&b.id, "k", 2, T0);
    // Extents straight from sealing: not yet bound to a generation.
    let mut fresh = want.clone();
    for e in &mut fresh.extents {
        e.generation_id = None;
        e.state = ExtentState::Staged;
    }
    fx.cat.publish(&fresh).await.unwrap();
    let (_, extents) = fx.cat.live_object(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(extents, want.extents);
}

// ---------------------------------------------------------------------------
// Deletion
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn delete_retires_generation_cancels_outbox_and_adds_gc_rows() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let v1 = fx.put(&b.id, "k", T0).await;
    let keep = fx.put(&b.id, "keep", T0).await;

    // Deleting a key that does not exist changes nothing.
    let before = fx.footprint();
    fx.cat.delete_now(&b.id, "nope", T0).await.unwrap();
    assert_eq!(fx.footprint(), before);

    let t1 = T0.plus_ms(7_000);
    fx.cat.delete_now(&b.id, "k", t1).await.unwrap();

    assert!(fx.cat.live_object(&b.id, "k").await.unwrap().is_none());
    assert!(fx.cat.object_status(&b.id, "k").await.unwrap().is_none());
    assert_eq!(
        fx.strings(&format!(
            "SELECT state || ':' || retired_at FROM generations WHERE id = '{}'",
            v1.generation.id
        )),
        [format!("deleted:{}", t1.0)]
    );
    let x = &v1.extents[0].id;
    assert_eq!(
        fx.strings("SELECT extent_id || ':' || action || ':' || due_at FROM gc ORDER BY 1"),
        [
            format!("{x}:delete_cache:{}", t1.0),
            format!("{x}:delete_safety:{}", t1.0),
            format!("{x}:shred_key:{}", t1.0 + DAY_MS),
        ]
    );
    assert_eq!(
        fx.strings(&format!("SELECT stage FROM outbox WHERE extent_id = '{x}'")),
        ["cancelled"]
    );
    // The extent row and its wrapped key survive until the shred is due.
    assert_eq!(
        fx.int(&format!(
            "SELECT COUNT(*) FROM extents WHERE id = '{x}' AND wrapped_file_key IS NOT NULL"
        )),
        1
    );

    // A second delete is a no-op: no second set of GC rows.
    fx.cat.delete_now(&b.id, "k", t1.plus_ms(1)).await.unwrap();
    assert_eq!(fx.int("SELECT COUNT(*) FROM gc"), 3);

    let (generation, _) = fx.cat.live_object(&b.id, "keep").await.unwrap().unwrap();
    assert_eq!(generation, keep.generation);
    assert_eq!(
        fx.strings("SELECT key FROM objects"),
        ["keep"],
        "only the deleted key lost its pointer"
    );

    // The key can be written again.
    let v2 = fx.put(&b.id, "k", t1.plus_ms(2)).await;
    assert_eq!(
        fx.cat.live_object(&b.id, "k").await.unwrap().unwrap().0,
        v2.generation
    );
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM gc"),
        3,
        "nothing live was replaced"
    );
}

/// A copy of `source` under `key`, as the service builds it.
fn copy_of(fx: &Fx, source: &GenerationRow, key: &str, now: UnixMs) -> CopyGeneration {
    CopyGeneration {
        generation: GenerationRow {
            id: GenerationId::mint(now, [fx.seed(); 8]),
            key: key.into(),
            created_at: now,
            ..source.clone()
        },
        source: source.id.clone(),
        source_key: source.key.clone(),
        now,
    }
}

/// The copy is refused and writes nothing.
async fn refused(fx: &Fx, c: CopyGeneration) {
    let before = fx.footprint();
    let references = fx.int("SELECT COUNT(*) FROM generation_extents");
    assert_eq!(fx.cat.publish_copy(&c).await.unwrap(), Guard::Lost);
    assert_eq!(fx.footprint(), before);
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM generation_extents"),
        references
    );
}

#[tokio::test(flavor = "current_thread")]
async fn copy_references_the_extents_of_a_live_source_only() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let other = fx.bucket("beta").await;
    let src = fx.commit(&b.id, "src", 3, T0);
    fx.cat.publish(&src).await.unwrap();
    let t1 = T0.plus_ms(1_000);

    let copy = copy_of(&fx, &src.generation, "dst", t1);
    let before = fx.footprint();
    assert_eq!(
        fx.cat.publish_copy(&copy).await.unwrap(),
        Guard::Applied(())
    );
    let after = fx.footprint();
    // One generation and one pointer; no extent, outbox or gc row.
    assert_eq!(
        after,
        [
            before[0] + 1,
            before[1],
            before[2],
            before[3] + 1,
            before[4]
        ]
    );
    let (generation, extents) = fx.cat.live_object(&b.id, "dst").await.unwrap().unwrap();
    assert_eq!(generation, copy.generation);
    assert_eq!(extents, src.extents);

    // Every way the source can differ from what the copy was planned on.
    let mut wrong_key = copy_of(&fx, &src.generation, "x", t1);
    wrong_key.source_key = "dst".into();
    refused(&fx, wrong_key).await;
    let mut wrong_size = copy_of(&fx, &src.generation, "x", t1);
    wrong_size.generation.size += 1;
    refused(&fx, wrong_size).await;
    let mut wrong_etag = copy_of(&fx, &src.generation, "x", t1);
    wrong_etag.generation.etag = "\"other\"".into();
    refused(&fx, wrong_etag).await;
    let mut wrong_count = copy_of(&fx, &src.generation, "x", t1);
    wrong_count.generation.extent_count = 2;
    refused(&fx, wrong_count).await;
    let mut wrong_bucket = copy_of(&fx, &src.generation, "x", t1);
    wrong_bucket.generation.bucket_id = other.id.clone();
    refused(&fx, wrong_bucket).await;

    // A source that was overwritten or deleted since it was read.
    let stale = copy_of(&fx, &src.generation, "late", t1);
    fx.cat.delete_now(&b.id, "src", t1).await.unwrap();
    refused(&fx, stale).await;
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM gc"),
        0,
        "dst holds the extents"
    );

    // The copy itself can be copied; a generation cannot copy itself.
    let mut own = copy_of(&fx, &copy.generation, "x", t1);
    own.generation.id = copy.generation.id.clone();
    assert!(fx.cat.publish_copy(&own).await.is_err());
    let second = copy_of(&fx, &copy.generation, "second", t1);
    assert_eq!(
        fx.cat.publish_copy(&second).await.unwrap(),
        Guard::Applied(())
    );

    // A copy onto a key whose live generation it does not sort after: a
    // replay would put that generation back over the copy.
    let newer = fx.commit(&b.id, "newer", 1, t1.plus_ms(60_000));
    fx.cat.publish(&newer).await.unwrap();
    refused(&fx, copy_of(&fx, &copy.generation, "newer", t1)).await;
    let mut same_id = copy_of(&fx, &copy.generation, "newer", t1);
    same_id.generation.id = newer.generation.id.clone();
    refused(&fx, same_id).await;
    assert_eq!(
        fx.cat
            .publish_copy(&copy_of(&fx, &copy.generation, "newer", t1.plus_ms(60_001)))
            .await
            .unwrap(),
        Guard::Applied(())
    );

    // A source that has fewer references than its row claims: the copy
    // would read short, so it is not made.
    let whole = fx.commit(&b.id, "whole", 3, t1);
    fx.cat.publish(&whole).await.unwrap();
    fx.run(&format!(
        "DELETE FROM generation_extents WHERE generation_id = '{}' AND seq = 2",
        whole.generation.id.as_str()
    ));
    refused(&fx, copy_of(&fx, &whole.generation, "short", t1.plus_ms(1))).await;
}

#[tokio::test(flavor = "current_thread")]
async fn shared_extents_leave_service_with_their_last_reference() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let src = fx.commit(&b.id, "src", 2, T0);
    fx.cat.publish(&src).await.unwrap();
    let copy = copy_of(&fx, &src.generation, "dst", T0);
    fx.cat.publish_copy(&copy).await.unwrap();
    let ids: Vec<String> = src.extents.iter().map(|x| x.id.to_string()).collect();

    // Overwrite the source: its extents stay, the job still sees them live.
    let t1 = T0.plus_ms(5_000);
    fx.put(&b.id, "src", t1).await;
    assert_eq!(fx.int("SELECT COUNT(*) FROM gc"), 0);
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM outbox WHERE stage = 'cancelled'"),
        0
    );
    let job = fx
        .cat
        .job_extent(&src.extents[0].id, &src.generation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.generation_state, GenerationState::Live);
    // A collection row for a referenced extent is refused when it runs.
    fx.run(&format!(
        "INSERT INTO gc(extent_id, action, due_at) VALUES ('{}', 'delete_safety', 0)",
        ids[0]
    ));
    let forged = fx.cat.gc_due(t1, 10, false).await.unwrap();
    assert_eq!(forged.len(), 1);
    assert_eq!(
        fx.cat.gc_begin(&forged[0], t1).await.unwrap(),
        GcStep::Skipped
    );
    fx.run("DELETE FROM gc");

    // Overwrite the copy: nothing references the extents any more.
    let t2 = t1.plus_ms(5_000);
    fx.put(&b.id, "dst", t2).await;
    assert_eq!(
        fx.strings("SELECT DISTINCT extent_id FROM gc ORDER BY 1"),
        ids
    );
    assert_eq!(fx.int("SELECT COUNT(*) FROM gc"), 6);
    assert_eq!(
        fx.int("SELECT COUNT(*) FROM outbox WHERE stage = 'cancelled'"),
        2
    );
    let job = fx
        .cat
        .job_extent(&src.extents[0].id, &src.generation.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.generation_state, GenerationState::Superseded);
    let due = fx.cat.gc_due(t2, 10, false).await.unwrap();
    assert!(matches!(
        fx.cat.gc_begin(&due[0], t2).await.unwrap(),
        GcStep::DeleteBlob { .. }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn same_key_in_two_buckets_is_independent() {
    let fx = Fx::new();
    let a = fx.bucket("alpha").await;
    let b = fx.bucket("beta").await;
    let in_a = fx.put(&a.id, "k", T0).await;
    let in_b = fx.put(&b.id, "k", T0).await;

    fx.put(&a.id, "k", T0.plus_ms(1)).await;
    fx.cat.delete_now(&a.id, "k", T0.plus_ms(2)).await.unwrap();

    assert!(fx.cat.live_object(&a.id, "k").await.unwrap().is_none());
    let (generation, _) = fx.cat.live_object(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(generation, in_b.generation);
    assert_eq!(
        fx.int(&format!(
            "SELECT COUNT(*) FROM gc WHERE extent_id = '{}'",
            in_b.extents[0].id
        )),
        0
    );
    assert_eq!(
        fx.int(&format!(
            "SELECT COUNT(*) FROM gc WHERE extent_id = '{}'",
            in_a.extents[0].id
        )),
        3
    );
    let (keys, _, _) = page_all(&fx, &a.id, query("", None, 10)).await;
    assert!(keys.is_empty());
    let (keys, _, _) = page_all(&fx, &b.id, query("", None, 10)).await;
    assert_eq!(keys, ["k"]);
}

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn list_prefix_max_keys_and_continuation() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let all = [
        "a", "a/1", "a/2", "a/3", "a0", "ab", "b/1", "docs/x", "docs/y", "dot",
    ];
    for k in all {
        fx.put(&b.id, k, T0).await;
    }

    let page = fx.cat.list(&b.id, &query("", None, 3)).await.unwrap();
    let keys: Vec<_> = page.entries.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, ["a", "a/1", "a/2"]);
    assert_eq!(
        page.next,
        Some(ListCursor {
            after: "a/2".into(),
            skip_prefix: None
        })
    );
    let first = &page.entries[0];
    assert_eq!(
        (first.size, first.last_modified, first.etag.len()),
        (5, T0, 34)
    );

    for max_keys in [1, 2, 3, 4, 9, 10, 11, 1000] {
        for prefix in ["", "a", "a/", "a/2", "do", "docs/", "zzz"] {
            let (keys, prefixes, sizes) = page_all(&fx, &b.id, query(prefix, None, max_keys)).await;
            let (want, _) = model(&all, prefix, None);
            assert_eq!(keys, want, "prefix {prefix:?} max_keys {max_keys}");
            assert!(prefixes.is_empty());
            let pages = want.len().div_ceil(max_keys as usize).max(1);
            assert_eq!(
                sizes.len(),
                pages,
                "an exact fit is not reported as truncated"
            );
        }
    }

    // Exactly max-keys remaining: complete, not truncated.
    let page = fx.cat.list(&b.id, &query("a/", None, 3)).await.unwrap();
    assert_eq!(page.entries.len(), 3);
    assert_eq!(page.next, None);

    // start-after is exclusive, and may name a key that does not exist.
    let mut q = query("a", None, 1000);
    q.after = Some("a/2".into());
    let (keys, _, _) = page_all(&fx, &b.id, q).await;
    assert_eq!(keys, ["a/3", "a0", "ab"]);
    let mut q = query("", None, 1000);
    q.after = Some("c".into());
    let (keys, _, _) = page_all(&fx, &b.id, q).await;
    assert_eq!(keys, ["docs/x", "docs/y", "dot"]);

    assert_eq!(
        fx.cat.list(&b.id, &query("", None, 0)).await.unwrap(),
        ListPage::default()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn list_delimiter_pages_each_common_prefix_once() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    for k in ["a/1", "a/2", "b/1"] {
        fx.put(&b.id, k, T0).await;
    }

    let mut q = query("", Some("/"), 1);
    let one = fx.cat.list(&b.id, &q).await.unwrap();
    assert!(one.entries.is_empty());
    assert_eq!(one.common_prefixes, ["a/"]);
    let cursor = one.next.expect("b/ is still to come");
    assert_eq!(cursor.skip_prefix.as_deref(), Some("a/"));

    q.after = Some(cursor.after);
    q.skip_prefix = cursor.skip_prefix;
    let two = fx.cat.list(&b.id, &q).await.unwrap();
    assert!(two.entries.is_empty());
    assert_eq!(two.common_prefixes, ["b/"]);
    assert_eq!(two.next, None);

    // A last-key-only token (no skip state) is what repeats `a/`; the
    // cursor this catalogue returns never does.
    let (keys, prefixes, sizes) = page_all(&fx, &b.id, query("", Some("/"), 1)).await;
    assert!(keys.is_empty());
    assert_eq!(prefixes, ["a/", "b/"]);
    assert_eq!(sizes, [1, 1]);
}

/// A caller that folds delimiters itself asks for plain rows and passes
/// the common prefix it already emitted: the scan seeks past that prefix
/// in the query instead of returning its rows.
#[tokio::test(flavor = "current_thread")]
async fn list_skip_prefix_seeks_past_the_prefix_without_scanning_it() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    for k in ["a/1", "a/2", "a/3", "a0", "b/1"] {
        fx.put(&b.id, k, T0).await;
    }
    let rows = |after: Option<&str>, skip: &str, prefix: &str, max_keys: u32| {
        let mut q = query(prefix, None, max_keys);
        q.after = after.map(String::from);
        q.skip_prefix = Some(skip.into());
        q
    };
    let keys =
        |page: ListPage| -> Vec<String> { page.entries.into_iter().map(|e| e.key).collect() };

    fx.cat.sql.queries.set(0);
    let page = fx
        .cat
        .list(&b.id, &rows(Some("a/1"), "a/", "", 1))
        .await
        .unwrap();
    assert_eq!(fx.cat.sql.queries.get(), 1);
    assert_eq!(
        page.next,
        Some(ListCursor {
            after: "a0".into(),
            skip_prefix: None
        })
    );
    assert_eq!(keys(page), ["a0"], "a/2 and a/3 were never fetched");

    let page = fx
        .cat
        .list(&b.id, &rows(None, "a/", "", 1000))
        .await
        .unwrap();
    assert_eq!(keys(page), ["a0", "b/1"]);
    // Both bounds hold: `after` beyond the skipped prefix still applies,
    // and so does the listing prefix.
    let page = fx
        .cat
        .list(&b.id, &rows(Some("a0"), "a/", "", 1000))
        .await
        .unwrap();
    assert_eq!(keys(page), ["b/1"]);
    let page = fx
        .cat
        .list(&b.id, &rows(None, "a/", "a", 1000))
        .await
        .unwrap();
    assert_eq!(keys(page), ["a0"]);
    let page = fx
        .cat
        .list(&b.id, &rows(None, "a/", "b", 1000))
        .await
        .unwrap();
    assert_eq!(keys(page), ["b/1"]);
    // Nothing sorts after a prefix with no successor.
    let page = fx
        .cat
        .list(&b.id, &rows(None, "\u{10FFFF}", "", 1000))
        .await
        .unwrap();
    assert_eq!(page, ListPage::default());
}

#[tokio::test(flavor = "current_thread")]
async fn list_delimiter_matches_model_at_every_page_size() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let all = [
        "a",
        "a/",
        "a/1",
        "a/2",
        "a/b/1",
        "a/b/2",
        "a//x",
        "a0",
        "b/1",
        "c",
        "d/e/f/g",
        "d/e/h",
        "d/z",
        "photos/2024/jan/1.jpg",
        "photos/2024/jan/2.jpg",
        "photos/2024/feb/1.jpg",
        "photos/2025/x.jpg",
        "photos/readme",
        "z",
        "z/",
    ];
    for k in all {
        fx.put(&b.id, k, T0).await;
    }
    for (prefix, delimiter) in [
        ("", "/"),
        ("a", "/"),
        ("a/", "/"),
        ("a/b", "/"),
        ("d/", "/"),
        ("d/e/", "/"),
        ("photos/", "/"),
        ("photos/2024/", "/"),
        ("photos/", "/jan/"),
        ("", "o"),
        ("nope/", "/"),
    ] {
        let want = model(&all, prefix, Some(delimiter));
        for max_keys in [1, 2, 3, 5, 1000] {
            let q = query(prefix, Some(delimiter), max_keys);
            let (keys, prefixes, sizes) = page_all(&fx, &b.id, q).await;
            let at = format!("prefix {prefix:?} delimiter {delimiter:?} max_keys {max_keys}");
            assert_eq!((keys, prefixes), want.clone(), "{at}");
            let total = want.0.len() + want.1.len();
            let full_pages = sizes.iter().filter(|n| **n == max_keys as usize).count();
            assert_eq!(full_pages, total / max_keys as usize, "{at}: {sizes:?}");
        }
    }

    // An empty delimiter means no delimiter.
    let (keys, prefixes, _) = page_all(&fx, &b.id, query("a/", Some(""), 2)).await;
    assert_eq!((keys, prefixes), model(&all, "a/", None));

    // A common prefix at or before start-after is not reported, at any
    // page size, and the keys under it are not listed either.
    for after in ["a/", "a/1", "a/b/1", "a/zzz"] {
        for max_keys in [1, 2, 1000] {
            let mut q = query("", Some("/"), max_keys);
            q.after = Some(after.into());
            let (keys, prefixes, _) = page_all(&fx, &b.id, q).await;
            let at = format!("after {after:?} max_keys {max_keys}");
            assert_eq!(prefixes, ["b/", "d/", "photos/", "z/"], "{at}");
            assert_eq!(keys, ["a0", "c", "z"], "{at}");
        }
    }
    // start-after before the prefix string itself leaves it in.
    let mut q = query("", Some("/"), 1000);
    q.after = Some("a".into());
    let page = fx.cat.list(&b.id, &q).await.unwrap();
    assert_eq!(page.common_prefixes, ["a/", "b/", "d/", "photos/", "z/"]);
    // Nested: only the prefix that contains start-after is dropped.
    let mut q = query("a/", Some("/"), 1000);
    q.after = Some("a/b/1".into());
    let page = fx.cat.list(&b.id, &q).await.unwrap();
    assert_eq!(page.common_prefixes, [] as [&str; 0]);
    assert!(page.entries.is_empty() && page.next.is_none());
    let mut q = query("a/", Some("/"), 1000);
    q.after = Some("a/1".into());
    let page = fx.cat.list(&b.id, &q).await.unwrap();
    assert_eq!(page.common_prefixes, ["a/b/"]);
}

#[tokio::test(flavor = "current_thread")]
async fn keys_with_reserved_characters_round_trip() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let all = [
        "100%/done",
        "100%25/literal",
        "100a/like-wildcard",
        "a b/c d.txt",
        "a+b/c+d.txt",
        "a_b/x",
        "axb/x",
        "dir//double",
        "dir//double//deeper",
        "dir/single",
        "//leading",
        " lead and trail ",
        "tab\there",
        "quote'\"\\;--",
        "ünï/çødé.txt",
        "日本語/ファイル",
        "emoji/\u{1F600}.png",
        "k\u{D7FF}x",
        "k\u{E000}",
        "m\u{10FFFF}",
        "m\u{10FFFF}a",
        "n",
    ];
    let mut committed = vec![];
    for k in all {
        committed.push(fx.put(&b.id, k, T0).await);
    }
    for (k, c) in all.iter().zip(&committed) {
        let (generation, _) = fx.cat.live_object(&b.id, k).await.unwrap().unwrap();
        assert_eq!(generation, c.generation, "key {k:?}");
    }

    // Byte order, exactly as stored.
    let (keys, _, _) = page_all(&fx, &b.id, query("", None, 4)).await;
    assert_eq!(keys, model(&all, "", None).0);

    // The prefix is a range, not a pattern, and stops at the right key.
    for prefix in [
        "100%",
        "100%2",
        "a_b",
        "a b/",
        "a+b",
        "dir/",
        "dir//",
        "/",
        "//",
        " ",
        "quote'",
        "ü",
        "日本",
        "emoji/\u{1F600}",
        "k\u{D7FF}",
        "k",
        "m\u{10FFFF}",
        "\u{10FFFF}",
    ] {
        for delimiter in [None, Some("/"), Some("//"), Some("%"), Some("ø")] {
            for max_keys in [1, 3, 1000] {
                let q = query(prefix, delimiter, max_keys);
                let got = page_all(&fx, &b.id, q).await;
                let want = model(&all, prefix, delimiter);
                assert_eq!(
                    (got.0, got.1),
                    want,
                    "prefix {prefix:?} delimiter {delimiter:?} max_keys {max_keys}"
                );
            }
        }
    }

    // `dir//double` folds at the first delimiter after the prefix.
    let page = fx
        .cat
        .list(&b.id, &query("dir/", Some("/"), 1000))
        .await
        .unwrap();
    assert_eq!(page.common_prefixes, ["dir//"]);
    let keys: Vec<_> = page.entries.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(keys, ["dir/single"]);

    // Delete addresses the exact key only.
    fx.cat.delete_now(&b.id, "a b/c d.txt", T0).await.unwrap();
    fx.cat.delete_now(&b.id, "dir/", T0).await.unwrap();
    let (keys, _, _) = page_all(&fx, &b.id, query("", None, 1000)).await;
    assert_eq!(keys.len(), all.len() - 1);
    assert!(fx
        .cat
        .live_object(&b.id, "a+b/c+d.txt")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn list_query_budget_returns_valid_partial_page() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let seed = fx.put(&b.id, "zz-last", T0).await;
    // 260 directories of 262 keys: more keys per directory than one
    // query fetches at max-keys 250, so every common prefix costs a query.
    let key = fx.cat.sql.db.fixture(
        "printf('d%03d/f%03d', i, j)",
        "'d' || lpad(i::text, 3, '0') || '/f' || lpad(j::text, 3, '0')",
    );
    fx.run(&format!(
        "WITH RECURSIVE d(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM d WHERE i < 259), \
                        f(j) AS (SELECT 0 UNION ALL SELECT j + 1 FROM f WHERE j < 261) \
         INSERT INTO objects(bucket_id, key, generation_id) \
         SELECT '{}', {key}, '{}' FROM d, f",
        b.id, seed.generation.id
    ));

    let q = query("", Some("/"), 250);
    fx.cat.sql.queries.set(0);
    let page = fx.cat.list(&b.id, &q).await.unwrap();
    let spent = fx.cat.sql.queries.get();
    assert_eq!(spent, 200, "the page stops at its query budget");
    assert!(page.entries.is_empty());
    assert_eq!(page.common_prefixes.len(), 200);
    assert_eq!(page.common_prefixes[199], "d199/");
    let cursor = page.next.clone().expect("a partial page is truncated");
    assert_eq!(cursor.skip_prefix.as_deref(), Some("d199/"));

    // Resuming loses nothing and repeats nothing.
    let (keys, prefixes, sizes) = page_all(&fx, &b.id, q).await;
    assert_eq!(keys, ["zz-last"]);
    let want: Vec<String> = (0..260).map(|i| format!("d{i:03}/")).collect();
    assert_eq!(prefixes, want);
    assert_eq!(sizes, [200, 61]);
}

// ---------------------------------------------------------------------------
// Buckets, access keys and grants
// ---------------------------------------------------------------------------

fn access_key(akid: &str, status: KeyStatus) -> AccessKeyRow {
    AccessKeyRow {
        access_key_id: akid.into(),
        principal: "owner".into(),
        secret_wrapped: vec![9; 73],
        kek_version: 2,
        status,
        created_at: T0,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn create_bucket_loses_when_the_name_is_taken() {
    let fx = Fx::new();
    let first = fx.bucket("alpha").await;
    assert_eq!(
        fx.cat.bucket_by_name("alpha").await.unwrap(),
        Some(first.clone())
    );
    assert_eq!(fx.cat.bucket_by_name("alph").await.unwrap(), None);
    assert_eq!(fx.cat.bucket_by_name("ALPHA").await.unwrap(), None);

    let mut second = first.clone();
    second.id = BucketId::mint([0xEE; 8]);
    second.owner = "intruder".into();
    second.bdk_wrapped = vec![1; 73];
    second.disposable = false;
    assert_eq!(fx.cat.create_bucket(&second).await.unwrap(), Guard::Lost);
    assert_eq!(fx.cat.bucket_by_name("alpha").await.unwrap(), Some(first));
    assert_eq!(fx.int("SELECT COUNT(*) FROM buckets"), 1);

    second.name = "beta".into();
    assert_eq!(
        fx.cat.create_bucket(&second).await.unwrap(),
        Guard::Applied(())
    );
    assert_eq!(fx.cat.bucket_by_name("beta").await.unwrap(), Some(second));
}

/// The one read of a signed request answers what `access_key`,
/// `bucket_by_name`, `grant` and `live_generation` answer one by one,
/// and nothing past a key that is not active or a bucket that is absent.
#[tokio::test(flavor = "current_thread")]
async fn authority_reads_what_the_lookups_read_in_turn() {
    let fx = Fx::new();
    let alpha = fx.bucket("alpha").await;
    let beta = fx.bucket("beta").await;
    let (key, off) = ("AKVL00000000000000AU", "AKVL00000000000000OF");
    fx.cat
        .create_access_key(&access_key(key, KeyStatus::Active))
        .await
        .unwrap();
    fx.cat
        .create_access_key(&access_key(off, KeyStatus::Disabled))
        .await
        .unwrap();
    fx.cat.put_grant(key, &alpha.id, Perm::Rw).await.unwrap();
    fx.cat.put_grant(off, &alpha.id, Perm::Rw).await.unwrap();
    fx.put(&alpha.id, "doc", T0).await;
    let live = fx.cat.live_generation(&alpha.id, "doc").await.unwrap();
    assert!(live.is_some());

    let found = fx.cat.authority(key, "alpha", Some("doc")).await.unwrap();
    assert!(found.key == fx.cat.access_key(key).await.unwrap());
    assert_eq!(found.bucket, Some(alpha.clone()));
    assert_eq!(found.perm, Some(Perm::Rw));
    assert_eq!(found.generation, Some(live));

    // A bucket without a grant; no generation asked for.
    let found = fx.cat.authority(key, "beta", None).await.unwrap();
    assert!(found.key.is_some());
    assert_eq!((found.bucket, found.perm), (Some(beta.clone()), None));
    assert_eq!(found.generation, None);

    // An object that is not there; a bucket that is not there; no bucket.
    let found = fx
        .cat
        .authority(key, "alpha", Some("absent"))
        .await
        .unwrap();
    assert_eq!(found.generation, Some(None));
    let found = fx.cat.authority(key, "nosuch", Some("doc")).await.unwrap();
    assert!(found.key.is_some());
    assert_eq!((found.bucket, found.perm), (None, None));
    assert_eq!(found.generation, None);
    let found = fx.cat.authority(key, "", None).await.unwrap();
    assert!(found.key.is_some() && found.bucket.is_none() && found.perm.is_none());

    // The object is not looked at without a grant on the bucket ...
    fx.put(&beta.id, "doc", T0).await;
    let found = fx.cat.authority(key, "beta", Some("doc")).await.unwrap();
    assert_eq!(found.generation, None);
    // ... nor for a key of another principal, grant or not.
    let stranger = AccessKeyRow {
        principal: "stranger".into(),
        ..access_key("AKVL00000000000000ST", KeyStatus::Active)
    };
    fx.cat.create_access_key(&stranger).await.unwrap();
    fx.cat
        .put_grant(&stranger.access_key_id, &alpha.id, Perm::Rw)
        .await
        .unwrap();
    let found = fx
        .cat
        .authority(&stranger.access_key_id, "alpha", Some("doc"))
        .await
        .unwrap();
    assert_eq!((found.perm, found.generation), (Some(Perm::Rw), None));

    // A disabled key and an unknown one read nothing at all.
    for akid in [off, "AKVL00000000000000NO"] {
        let found = fx.cat.authority(akid, "alpha", Some("doc")).await.unwrap();
        assert!(found.key.is_none(), "{akid}");
        assert_eq!((found.bucket, found.perm), (None, None), "{akid}");
        assert_eq!(found.generation, None, "{akid}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn grant_for_one_bucket_does_not_reach_another() {
    let fx = Fx::new();
    let a = fx.bucket("alpha").await;
    let b = fx.bucket("beta").await;
    let c = fx.bucket("gamma").await;
    let (key_a, key_b) = ("AKVL000000000000000A", "AKVL000000000000000B");
    for k in [key_a, key_b] {
        fx.cat
            .create_access_key(&access_key(k, KeyStatus::Active))
            .await
            .unwrap();
    }
    fx.cat.put_grant(key_a, &a.id, Perm::Rw).await.unwrap();
    fx.cat.put_grant(key_b, &b.id, Perm::Ro).await.unwrap();

    assert_eq!(
        fx.cat.access_key(key_a).await.unwrap(),
        Some(access_key(key_a, KeyStatus::Active))
    );
    assert_eq!(fx.cat.grant(key_a, &a.id).await.unwrap(), Some(Perm::Rw));
    assert_eq!(fx.cat.grant(key_a, &b.id).await.unwrap(), None);
    assert_eq!(fx.cat.grant(key_a, &c.id).await.unwrap(), None);
    assert_eq!(fx.cat.grant(key_b, &a.id).await.unwrap(), None);
    assert_eq!(fx.cat.grant(key_b, &b.id).await.unwrap(), Some(Perm::Ro));
    assert_eq!(
        fx.cat.buckets_for(key_a).await.unwrap(),
        std::slice::from_ref(&a)
    );
    assert_eq!(
        fx.cat.buckets_for(key_b).await.unwrap(),
        std::slice::from_ref(&b)
    );

    // A second grant widens exactly that key; replacing a grant changes
    // the permission without adding a row.
    fx.cat.put_grant(key_a, &c.id, Perm::Ro).await.unwrap();
    fx.cat.put_grant(key_a, &a.id, Perm::Ro).await.unwrap();
    assert_eq!(fx.cat.grant(key_a, &a.id).await.unwrap(), Some(Perm::Ro));
    assert_eq!(fx.cat.buckets_for(key_a).await.unwrap(), [a, c.clone()]);
    assert_eq!(fx.cat.buckets_for(key_b).await.unwrap(), [b]);
    assert_eq!(fx.int("SELECT COUNT(*) FROM grants"), 3);

    // Grants need an existing key and bucket; a key id is unique.
    assert!(fx
        .cat
        .put_grant("AKVL00000000000000ZZ", &c.id, Perm::Rw)
        .await
        .is_err());
    assert!(fx
        .cat
        .put_grant(key_a, &BucketId::new("b_missing"), Perm::Rw)
        .await
        .is_err());
    assert!(fx
        .cat
        .create_access_key(&access_key(key_a, KeyStatus::Active))
        .await
        .is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn disabled_key_behaves_like_an_unknown_key() {
    let fx = Fx::new();
    let a = fx.bucket("alpha").await;
    let (live, off, unknown) = (
        "AKVL000000000000000A",
        "AKVL000000000000000D",
        "AKVL000000000000000U",
    );
    fx.cat
        .create_access_key(&access_key(live, KeyStatus::Active))
        .await
        .unwrap();
    fx.cat
        .create_access_key(&access_key(off, KeyStatus::Disabled))
        .await
        .unwrap();
    fx.cat.put_grant(live, &a.id, Perm::Rw).await.unwrap();
    fx.cat.put_grant(off, &a.id, Perm::Rw).await.unwrap();

    for akid in [off, unknown] {
        assert_eq!(fx.cat.access_key(akid).await.unwrap(), None, "{akid}");
        assert_eq!(fx.cat.grant(akid, &a.id).await.unwrap(), None, "{akid}");
        assert_eq!(fx.cat.buckets_for(akid).await.unwrap(), [], "{akid}");
    }
    assert!(fx.cat.access_key(live).await.unwrap().is_some());

    // Disabling a key that was working takes effect on the next lookup.
    fx.run(&format!(
        "UPDATE access_keys SET status = 'disabled' WHERE access_key_id = '{live}'"
    ));
    assert_eq!(fx.cat.access_key(live).await.unwrap(), None);
    assert_eq!(fx.cat.grant(live, &a.id).await.unwrap(), None);
    assert_eq!(fx.cat.buckets_for(live).await.unwrap(), []);
}

// ---------------------------------------------------------------------------
// Admin status and the safety compare-and-set
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn object_status_reports_stage_and_latest_verification_per_backbone() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let c = fx.commit(&b.id, "k", 2, T0);
    fx.cat.publish(&c).await.unwrap();
    let (x0, x1) = (&c.extents[0].id, &c.extents[1].id);

    let fresh = fx.cat.object_status(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(fresh.generation, c.generation);
    assert_eq!(fresh.extents.len(), 2);
    for (i, e) in fresh.extents.iter().enumerate() {
        assert_eq!(e.extent_id, c.extents[i].id);
        assert_eq!(e.seq, Some(i as u32));
        assert_eq!(
            (e.stage, e.attempts, e.safety_state),
            (Some(OutboxStage::Post), 0, SafetyState::Held)
        );
        assert_eq!((e.last_error.as_deref(), e.backbones.len()), (None, 0));
    }

    fx.run(&format!(
        "UPDATE extents SET article_count = 4, plan_rev = 2 WHERE id = '{x0}';
         UPDATE outbox SET stage = 'verify', attempts = 3, last_error = 'timeout'
           WHERE extent_id = '{x0}';
         DELETE FROM outbox WHERE extent_id = '{x1}';
         INSERT INTO verifications(extent_id, backbone, provider_id, verified_at, plan_rev,
                                   articles_ok, articles_total, result) VALUES
           ('{x0}', 'bb-a', 'p1', 100, 2, 4, 4, 'ok'),
           ('{x0}', 'bb-a', 'p1', 200, 2, 3, 4, 'missing'),
           ('{x0}', 'bb-b', 'p2', 100, 2, 3, 4, 'missing'),
           ('{x0}', 'bb-b', 'p2', 300, 2, 4, 4, 'ok'),
           ('{x0}', 'bb-c', 'p3', 900, 1, 4, 4, 'ok'),
           ('{x0}', 'bb-d', 'p4', 400, 2, 3, 3, 'ok');"
    ));
    let status = fx.cat.object_status(&b.id, "k").await.unwrap().unwrap();
    let e0 = &status.extents[0];
    assert_eq!(
        (e0.stage, e0.attempts, e0.last_error.as_deref()),
        (Some(OutboxStage::Verify), 3, Some("timeout"))
    );
    let seen: Vec<_> = e0
        .backbones
        .iter()
        .map(|s| (s.backbone.as_str(), s.verified_at.0, s.result, s.counts))
        .collect();
    assert_eq!(
        seen,
        [
            // A newer failure cancels the older pass.
            ("bb-a", 200, VerifyResult::Missing, false),
            ("bb-b", 300, VerifyResult::Ok, true),
            // bb-c only has a row for an old plan: not reported.
            // bb-d verified fewer articles than the plan holds.
            ("bb-d", 400, VerifyResult::Ok, false),
        ]
    );
    let e1 = &status.extents[1];
    assert_eq!((e1.stage, e1.attempts, e1.backbones.len()), (None, 0, 0));
}

#[tokio::test(flavor = "current_thread")]
async fn set_safety_state_is_a_compare_and_set() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let c = fx.commit(&b.id, "k", 2, T0);
    fx.cat.publish(&c).await.unwrap();
    let (x0, x1) = (&c.extents[0].id, &c.extents[1].id);
    use SafetyState::{Deleted, Held, Released};

    assert!(fx.cat.set_safety_state(x0, Held, Deleted).await.unwrap());
    // The loser of a race, a wrong `from`, and an unknown extent write nothing.
    assert!(!fx.cat.set_safety_state(x0, Held, Deleted).await.unwrap());
    assert!(!fx
        .cat
        .set_safety_state(x1, Released, Deleted)
        .await
        .unwrap());
    assert!(!fx
        .cat
        .set_safety_state(&ExtentId::new("x_missing"), Held, Deleted)
        .await
        .unwrap());

    let (_, extents) = fx.cat.live_object(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(
        [extents[0].safety_state, extents[1].safety_state],
        [Deleted, Held]
    );
    let status = fx.cat.object_status(&b.id, "k").await.unwrap().unwrap();
    assert_eq!(status.extents[0].safety_state, Deleted);
}

// ---------------------------------------------------------------------------
// Ids on one key are in commit order
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_commit_under_an_older_or_equal_id_is_refused() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let v1 = fx.put(&b.id, "k", T0.plus_ms(10)).await;
    let before = fx.footprint();
    assert_eq!(
        fx.cat.newest_id(&b.id, "k").await.unwrap(),
        Some(v1.generation.id.clone())
    );

    // Older by the clock; and in the same millisecond with random bytes
    // that sort first (the fixture counts its seeds up, so a later one
    // sorts after: build the smaller one by hand).
    let older = fx.commit(&b.id, "k", 1, T0);
    assert_eq!(fx.cat.publish(&older).await.unwrap(), Guard::Lost);
    let mut same_ms = fx.commit(&b.id, "k", 1, T0.plus_ms(10));
    let id = GenerationId::mint(T0.plus_ms(10), [0; 8]);
    assert!(id < v1.generation.id);
    same_ms.extents[0].generation_id = Some(id.clone());
    same_ms.generation.id = id;
    assert_eq!(fx.cat.publish(&same_ms).await.unwrap(), Guard::Lost);
    // The id of the live generation itself: refused, not a key clash.
    let mut again = fx.commit(&b.id, "k", 1, T0.plus_ms(10));
    again.extents[0].generation_id = Some(v1.generation.id.clone());
    again.generation.id = v1.generation.id.clone();
    assert_eq!(fx.cat.publish(&again).await.unwrap(), Guard::Lost);
    assert_eq!(fx.footprint(), before);

    // Another key and another bucket are not held back by this one.
    let other = fx.bucket("beta").await;
    fx.put(&b.id, "k2", T0).await;
    fx.put(&other.id, "k", T0).await;
    // A later one in the same millisecond is in order.
    let later = fx.commit(&b.id, "k", 1, T0.plus_ms(10));
    assert!(later.generation.id > v1.generation.id);
    assert_eq!(fx.cat.publish(&later).await.unwrap(), Guard::Applied(()));
}

/// The mark for a generation record that may never have been published
/// is set with the floor, kept by a tombstone below the floor, and
/// cleared by one at or above it.
#[tokio::test(flavor = "current_thread")]
async fn a_tombstone_settles_only_the_records_below_it() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let id = |ms: i64| GenerationId::mint(T0.plus_ms(ms), [7; 8]);
    let floor = || fx.cat.unpublished_floor(&b.id, "k");
    assert_eq!(floor().await.unwrap(), None);

    // A tombstone alone leaves nothing to cover.
    fx.cat
        .raise_floor(&b.id, "k", &id(10), false)
        .await
        .unwrap();
    assert_eq!(floor().await.unwrap(), None);
    // A generation record does, also one below the floor.
    fx.cat.raise_floor(&b.id, "k", &id(5), true).await.unwrap();
    assert_eq!(floor().await.unwrap(), Some(id(10)));
    fx.cat.raise_floor(&b.id, "k", &id(30), true).await.unwrap();
    assert_eq!(floor().await.unwrap(), Some(id(30)));
    // Raising the floor for a tombstone does not cover it yet.
    fx.cat
        .raise_floor(&b.id, "k", &id(20), false)
        .await
        .unwrap();
    assert_eq!(floor().await.unwrap(), Some(id(30)));

    // A tombstone below the newest record does not cover that record.
    fx.cat.settle_floor(&b.id, "k", &id(20)).await.unwrap();
    assert_eq!(floor().await.unwrap(), Some(id(30)));
    fx.cat.settle_floor(&b.id, "other", &id(40)).await.unwrap();
    assert_eq!(floor().await.unwrap(), Some(id(30)));
    fx.cat.settle_floor(&b.id, "k", &id(40)).await.unwrap();
    assert_eq!(floor().await.unwrap(), None);
    // The floor itself stays where it was.
    assert_eq!(fx.cat.newest_id(&b.id, "k").await.unwrap(), Some(id(30)));
}

/// The floor is raised before a record is stored, by a statement of its
/// own: it only goes up, it holds back every id below it, and the
/// publication that raised it passes and takes it away.
#[tokio::test(flavor = "current_thread")]
async fn a_commit_must_not_sort_below_the_floor_of_the_key() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    // A bucket the catalogue does not have gets no floor, and the caller
    // is told: it must not store a record for a bucket that is gone.
    let nowhere = BucketId::new("b_nowhere".to_owned());
    let stray = GenerationId::mint(T0, [1; 8]);
    assert!(fx
        .cat
        .raise_floor(&nowhere, "k", &stray, false)
        .await
        .is_err());
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 0);

    // The record of a write that was never published.
    let failed = fx.commit(&b.id, "k", 1, T0.plus_ms(50));
    let floor = failed.generation.id.clone();
    fx.cat.raise_floor(&b.id, "k", &floor, false).await.unwrap();
    assert_eq!(
        fx.cat.newest_id(&b.id, "k").await.unwrap(),
        Some(floor.clone())
    );
    // A lower id does not lower it, and is refused.
    let older = fx.commit(&b.id, "k", 1, T0.plus_ms(20));
    let id = &older.generation.id;
    fx.cat.raise_floor(&b.id, "k", id, false).await.unwrap();
    assert_eq!(
        fx.cat.newest_id(&b.id, "k").await.unwrap(),
        Some(floor.clone())
    );
    assert_eq!(fx.cat.publish(&older).await.unwrap(), Guard::Lost);
    assert!(fx.cat.live_object(&b.id, "k").await.unwrap().is_none());
    // Another key is not held back.
    fx.put(&b.id, "k2", T0).await;

    // The id the floor was raised for passes, and the floor goes.
    assert_eq!(fx.cat.publish(&failed).await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 0);
    // A floor under the live generation holds nothing back.
    fx.cat.raise_floor(&b.id, "k", id, false).await.unwrap();
    assert_eq!(fx.cat.newest_id(&b.id, "k").await.unwrap(), Some(floor));
    let newer = fx.commit(&b.id, "k", 1, T0.plus_ms(51));
    assert_eq!(fx.cat.publish(&newer).await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_commit_must_sort_after_the_last_tombstone_of_the_key() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let v1 = fx.put(&b.id, "k", T0).await;
    assert_eq!(fx.cat.newest_id(&b.id, "nope").await.unwrap(), None);

    // A tombstone that does not sort after the live generation deletes
    // nothing and is not remembered.
    assert!(!fx
        .cat
        .delete_object_before(&b.id, "k", &v1.generation.id, T0.plus_ms(1))
        .await
        .unwrap());
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 0);

    let tombstone = GenerationId::mint(T0.plus_ms(50), [9; 8]);
    assert!(fx
        .cat
        .delete_object_before(&b.id, "k", &tombstone, T0.plus_ms(50))
        .await
        .unwrap());
    assert!(fx.cat.live_object(&b.id, "k").await.unwrap().is_none());
    // The row holds the tombstone or a bound in its millisecond.
    let newest = fx.cat.newest_id(&b.id, "k").await.unwrap().unwrap();
    assert!(newest >= tombstone);
    assert_eq!(newest.as_str()[..15], tombstone.as_str()[..15]);

    // Older than the tombstone, and the tombstone's own id: refused.
    let older = fx.commit(&b.id, "k", 1, T0.plus_ms(20));
    assert_eq!(fx.cat.publish(&older).await.unwrap(), Guard::Lost);
    let mut equal = fx.commit(&b.id, "k", 1, T0.plus_ms(50));
    equal.extents[0].generation_id = Some(tombstone.clone());
    equal.generation.id = tombstone.clone();
    assert_eq!(fx.cat.publish(&equal).await.unwrap(), Guard::Lost);
    assert!(fx.cat.live_object(&b.id, "k").await.unwrap().is_none());
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 1);

    // After it: published, and the tombstone row has done its work.
    let newer = fx.commit(&b.id, "k", 1, T0.plus_ms(51));
    assert_eq!(fx.cat.publish(&newer).await.unwrap(), Guard::Applied(()));
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 0);
    assert_eq!(
        fx.cat.newest_id(&b.id, "k").await.unwrap(),
        Some(newer.generation.id.clone())
    );
}

const BEFORE_0007: &str = "DROP TRIGGER key_floors_on_delete; DROP TABLE key_floors;";

/// What a Worker from before `key_floors` does for a delete: it
/// retires the generation and writes no tombstone row.
fn delete_like_an_older_worker(fx: &Fx, id: &GenerationId, now: UnixMs) {
    let sql = format!(
        "UPDATE generations SET state = 'deleted', retired_at = {} WHERE id = '{}'; \
         DELETE FROM objects WHERE generation_id = '{}';",
        now.0,
        id.as_str(),
        id.as_str()
    );
    fx.cat.sql.db.fixture_script(&sql).unwrap();
}

/// A catalogue from before `key_floors`: its deletes are known only
/// to the recovery records. The migration gives every deleted key a
/// boundary above them, so that a publication from a clock that runs
/// behind still sorts after the old tombstone.
#[tokio::test]
async fn the_migration_fences_keys_deleted_before_it() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: replays the historical SQLite migration.
    }
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    fx.put(&b.id, "kept", T0).await;
    fx.put(&b.id, "gone", T0).await;
    let old_tombstone = GenerationId::mint(T0.plus_ms(500), [9; 8]);
    assert!(fx
        .cat
        .delete_object_before(&b.id, "gone", &old_tombstone, T0.plus_ms(500))
        .await
        .unwrap());

    // Back to the schema before the migration, then the migration.
    let db = &fx.cat.sql.db;
    db.fixture_script(BEFORE_0007).unwrap();
    db.fixture_script(velmora_bridge::testkit::MIGRATION_0007)
        .unwrap();

    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 1);
    assert!(fx.cat.newest_id(&b.id, "kept").await.unwrap().is_some());
    let boundary = fx.cat.newest_id(&b.id, "gone").await.unwrap().unwrap();
    assert!(boundary > old_tombstone);
    assert_eq!(boundary.as_str().len(), old_tombstone.as_str().len());

    // A clock 100 ms behind the old delete: refused under its own time,
    // published under the id the PUT path mints from the boundary.
    let behind = fx.commit(&b.id, "gone", 1, T0.plus_ms(400));
    assert_eq!(fx.cat.publish(&behind).await.unwrap(), Guard::Lost);
    let id = recovery::id_after(T0.plus_ms(400), Some(&boundary), [1; 8]);
    assert!(id > boundary && id > old_tombstone);
    let mut after = fx.commit(&b.id, "gone", 1, T0.plus_ms(400));
    after.extents[0].generation_id = Some(id.clone());
    after.generation.id = id;
    assert_eq!(fx.cat.publish(&after).await.unwrap(), Guard::Applied(()));
    assert!(fx.cat.live_object(&b.id, "gone").await.unwrap().is_some());
}

/// The older Worker keeps serving between the migration and its
/// replacement. Its deletes write no row; the trigger does, with a bound
/// at or above the tombstone the delete minted.
#[tokio::test(flavor = "current_thread")]
async fn a_delete_that_writes_no_tombstone_row_is_fenced() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;

    // The generation is from a clock one hour ahead of the delete: the
    // tombstone is one millisecond after the generation.
    let ahead = fx.put(&b.id, "ahead", T0.plus_ms(3_600_000)).await;
    let tombstone = recovery::tombstone_id(T0, &ahead.generation.id, [0xff; 8]);
    delete_like_an_older_worker(&fx, &ahead.generation.id, T0);
    let bound = fx.cat.newest_id(&b.id, "ahead").await.unwrap().unwrap();
    assert!(bound >= tombstone, "{bound:?} {tombstone:?}");
    assert_eq!(bound.as_str().len(), tombstone.as_str().len());

    // The delete is the later of the two: the tombstone is in its
    // millisecond.
    let plain = fx.put(&b.id, "plain", T0).await;
    let now = T0.plus_ms(7_200_000);
    let tombstone = recovery::tombstone_id(now, &plain.generation.id, [0xff; 8]);
    delete_like_an_older_worker(&fx, &plain.generation.id, now);
    let bound = fx.cat.newest_id(&b.id, "plain").await.unwrap().unwrap();
    assert!(bound >= tombstone, "{bound:?} {tombstone:?}");
    assert_eq!(fx.int("SELECT COUNT(*) FROM key_floors"), 2);

    // Under an id below the bound nothing is published. (The bound
    // itself is the one id of its millisecond that would pass: the
    // suffix a tombstone has with 64 random bits all set.)
    let below = recovery::tombstone_id(now, &plain.generation.id, [0xfe; 8]);
    assert!(below < bound);
    let mut again = fx.commit(&b.id, "plain", 1, now);
    again.extents[0].generation_id = Some(below.clone());
    again.generation.id = below;
    assert_eq!(fx.cat.publish(&again).await.unwrap(), Guard::Lost);
}

/// Ids from a clock that ran far ahead: the boundary of the migration is
/// above their tombstones too, not only above its own time.
#[tokio::test(flavor = "current_thread")]
async fn the_migration_fences_deletes_with_ids_far_ahead() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: replays the historical SQLite migration.
    }
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let wall = UnixMs(i64::try_from(wall).unwrap());
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    fx.cat.sql.db.fixture_script(BEFORE_0007).unwrap();

    // One hour ahead of this machine when the generation was minted.
    let ahead = fx.commit(&b.id, "ahead", 1, wall.plus_ms(3_600_000));
    // One hour ahead when the delete ran.
    let plain = fx.commit(&b.id, "plain", 1, T0);
    let late = wall.plus_ms(3_600_000);
    let tombstones = [
        recovery::tombstone_id(T0, &ahead.generation.id, [0xff; 8]),
        recovery::tombstone_id(late, &plain.generation.id, [0xff; 8]),
    ];
    for (c, now) in [(&ahead, T0), (&plain, late)] {
        let g = &c.generation;
        let sql = format!(
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
               user_meta_json, extent_count, created_at, retired_at) \
             VALUES ('{}', '{}', '{}', 'deleted', 0, 'e', '{{}}', '{{}}', 0, {}, {});",
            g.id.as_str(),
            b.id.as_str(),
            g.key,
            T0.0,
            now.0
        );
        fx.cat.sql.db.fixture_script(&sql).unwrap();
    }
    fx.cat
        .sql
        .db
        .fixture_script(velmora_bridge::testkit::MIGRATION_0007)
        .unwrap();

    for (key, tombstone) in ["ahead", "plain"].into_iter().zip(tombstones) {
        let bound = fx.cat.newest_id(&b.id, key).await.unwrap().unwrap();
        assert!(bound >= tombstone, "{key}: {bound:?} {tombstone:?}");
        assert!(tombstone > GenerationId::mint(wall.plus_ms(600_000), [0xff; 8]));
    }
}

// ---------------------------------------------------------------------------
// Conditional writes: the batch that publishes judges the condition
// ---------------------------------------------------------------------------

fn etag_of(c: &CommitGeneration) -> Precondition {
    Precondition::Etag(c.generation.etag.clone())
}

/// The write is refused under `condition` and writes nothing.
async fn refused_if(fx: &Fx, c: &CommitGeneration, condition: &Precondition) {
    let before = fx.footprint();
    assert_eq!(
        fx.cat.publish_if(c, Some(condition)).await.unwrap(),
        Guard::Lost,
        "{condition:?}"
    );
    assert_eq!(fx.footprint(), before, "{condition:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_conditional_commit_is_judged_by_its_own_batch() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let other = fx.bucket("beta").await;
    let at = |s: i64| T0.plus_ms(s * 1_000);
    // The same key in another bucket, and another key in this one, are
    // not the object the condition is about.
    let elsewhere = fx.put(&other.id, "k", at(0)).await;
    fx.put(&b.id, "k2", at(0)).await;

    // No live object: only `If-None-Match: *` holds.
    let first = fx.commit(&b.id, "k", 1, at(1));
    refused_if(&fx, &first, &Precondition::Exists).await;
    refused_if(&fx, &first, &etag_of(&elsewhere)).await;
    refused_if(&fx, &first, &etag_of(&first)).await;
    assert_eq!(
        fx.cat
            .publish_if(&first, Some(&Precondition::Absent))
            .await
            .unwrap(),
        Guard::Applied(())
    );

    // A live object: `If-None-Match: *` is refused, `If-Match` holds for
    // its ETag alone.
    let second = fx.commit(&b.id, "k", 2, at(2));
    refused_if(&fx, &second, &Precondition::Absent).await;
    refused_if(&fx, &second, &etag_of(&second)).await;
    refused_if(&fx, &second, &etag_of(&elsewhere)).await;
    assert_eq!(
        fx.cat
            .publish_if(&second, Some(&etag_of(&first)))
            .await
            .unwrap(),
        Guard::Applied(())
    );
    let live = fx.cat.live_object(&b.id, "k").await.unwrap().unwrap().0;
    assert_eq!(live.id, second.generation.id);

    // The ETag of the generation that was overwritten no longer holds.
    let third = fx.commit(&b.id, "k", 1, at(3));
    refused_if(&fx, &third, &etag_of(&first)).await;
    assert_eq!(
        fx.cat
            .publish_if(&third, Some(&Precondition::Exists))
            .await
            .unwrap(),
        Guard::Applied(())
    );

    // Deleted: the key is as if it never had an object.
    assert!(fx.cat.delete_now(&b.id, "k", at(4)).await.unwrap());
    let fourth = fx.commit(&b.id, "k", 1, at(5));
    refused_if(&fx, &fourth, &Precondition::Exists).await;
    refused_if(&fx, &fourth, &etag_of(&third)).await;
    assert_eq!(
        fx.cat
            .publish_if(&fourth, Some(&Precondition::Absent))
            .await
            .unwrap(),
        Guard::Applied(())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_conditional_copy_is_judged_on_its_destination() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let src = fx.put(&b.id, "src", T0).await;
    let dst = fx.put(&b.id, "dst", T0).await;
    let t1 = T0.plus_ms(1_000);
    let lost = |c: CopyGeneration, condition: Precondition| {
        let fx = &fx;
        async move {
            let before = fx.footprint();
            assert_eq!(
                fx.cat.publish_copy_if(&c, Some(&condition)).await.unwrap(),
                Guard::Lost,
                "{condition:?}"
            );
            assert_eq!(fx.footprint(), before, "{condition:?}");
        }
    };

    // A live destination: not absent, and not matched by the ETag of
    // the source.
    lost(
        copy_of(&fx, &src.generation, "dst", t1),
        Precondition::Absent,
    )
    .await;
    lost(copy_of(&fx, &src.generation, "dst", t1), etag_of(&src)).await;
    // No destination: nothing to match.
    lost(
        copy_of(&fx, &src.generation, "new", t1),
        Precondition::Exists,
    )
    .await;
    lost(copy_of(&fx, &src.generation, "new", t1), etag_of(&src)).await;

    let onto = copy_of(&fx, &src.generation, "dst", t1);
    assert_eq!(
        fx.cat
            .publish_copy_if(&onto, Some(&etag_of(&dst)))
            .await
            .unwrap(),
        Guard::Applied(())
    );
    let fresh = copy_of(&fx, &src.generation, "new", t1);
    assert_eq!(
        fx.cat
            .publish_copy_if(&fresh, Some(&Precondition::Absent))
            .await
            .unwrap(),
        Guard::Applied(())
    );
    for (key, id) in [("dst", &onto.generation.id), ("new", &fresh.generation.id)] {
        let live = fx.cat.live_object(&b.id, key).await.unwrap().unwrap().0;
        assert_eq!(&live.id, id, "{key}");
    }
}

/// A floor above the tombstone is a write that began after the
/// tombstone was chosen: its record would outlive the tombstone in a
/// replay. The delete of a client changes nothing then, plain or
/// conditional. A floor at or below the tombstone does not stand in the
/// way, and the replay, which has every record in hand, is not held to
/// it.
#[tokio::test(flavor = "current_thread")]
async fn a_delete_is_refused_under_a_floor_above_its_tombstone() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let at = |s: i64| T0.plus_ms(s * 1_000);
    let live = fx.put(&b.id, "k", at(0)).await;
    let tombstone = GenerationId::mint(at(2), [0x00; 8]);
    let write = GenerationId::mint(at(3), [0x00; 8]);
    let above = GenerationId::mint(at(4), [0x00; 8]);
    let cat = &fx.cat;
    cat.raise_floor(&b.id, "k", &write, true).await.unwrap();

    let before = fx.footprint();
    assert!(!cat
        .delete_object_before(&b.id, "k", &tombstone, at(5))
        .await
        .unwrap());
    assert!(!cat
        .delete_object_if(&b.id, "k", &tombstone, &etag_of(&live), at(5))
        .await
        .unwrap());
    assert_eq!(fx.footprint(), before);
    let got = cat.live_object(&b.id, "k").await.unwrap();
    assert_eq!(got.map(|(g, _)| g.id), Some(live.generation.id.clone()));

    // Above the floor, the same delete goes through.
    assert!(cat
        .delete_object_before(&b.id, "k", &above, at(5))
        .await
        .unwrap());
    assert!(cat.live_object(&b.id, "k").await.unwrap().is_none());

    // A floor that is the tombstone itself is the delete's own.
    let live = fx.put(&b.id, "k2", at(0)).await;
    cat.raise_floor(&b.id, "k2", &tombstone, false)
        .await
        .unwrap();
    assert!(cat
        .delete_object_if(&b.id, "k2", &tombstone, &etag_of(&live), at(5))
        .await
        .unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn a_conditional_delete_is_judged_by_its_own_batch() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let at = |s: i64| T0.plus_ms(s * 1_000);
    let old = fx.put(&b.id, "k", at(0)).await;
    let live = fx.put(&b.id, "k", at(1)).await;
    let other = fx.put(&b.id, "k2", at(1)).await;
    let after = GenerationId::mint(at(2), [0xff; 8]);
    let still_live = || async {
        let got = fx.cat.live_object(&b.id, "k").await.unwrap();
        got.map(|(g, _)| g.id)
    };

    // Another ETag: the one it had before, the one of another key.
    for wrong in [etag_of(&old), etag_of(&other)] {
        let before = fx.footprint();
        assert!(!fx
            .cat
            .delete_object_if(&b.id, "k", &after, &wrong, at(2))
            .await
            .unwrap());
        assert_eq!(fx.footprint(), before);
        assert_eq!(still_live().await, Some(live.generation.id.clone()));
    }
    // The right ETag, but the object is not older than the tombstone:
    // the bound of an unconditional delete holds as well.
    assert!(!fx
        .cat
        .delete_object_if(&b.id, "k", &live.generation.id, &etag_of(&live), at(2))
        .await
        .unwrap());
    assert_eq!(still_live().await, Some(live.generation.id.clone()));

    assert!(fx
        .cat
        .delete_object_if(&b.id, "k", &after, &etag_of(&live), at(2))
        .await
        .unwrap());
    assert_eq!(still_live().await, None);
    // Nothing live: nothing matches.
    for gone in [Precondition::Exists, etag_of(&live)] {
        assert!(!fx
            .cat
            .delete_object_if(&b.id, "k", &after, &gone, at(3))
            .await
            .unwrap());
    }
    // `If-Match: *` deletes whatever is live.
    assert!(fx
        .cat
        .delete_object_if(&b.id, "k2", &after, &Precondition::Exists, at(3))
        .await
        .unwrap());
    assert!(fx.cat.live_object(&b.id, "k2").await.unwrap().is_none());
}

/// Fewer heads than asked for means the range is exhausted, so asking for
/// more than one statement returns is an error, never a short answer.
#[tokio::test]
async fn list_heads_refuses_more_than_one_batch() {
    let fx = Fx::new();
    let bucket = BucketId::new("b_none");
    assert!(fx
        .cat
        .list_heads(&bucket, &query("", Some("/"), 1001))
        .await
        .is_ok());
    assert!(matches!(
        fx.cat
            .list_heads(&bucket, &query("", Some("/"), 1002))
            .await,
        Err(BridgeError::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------
// The extents of a byte range
// ---------------------------------------------------------------------------

/// The statement `extents_in` ran before it bisected `seq`: both ends of
/// the run found by reading the references of the generation backwards
/// until one begins low enough. It is right at any size and slow at a
/// large one, which makes it the model the new statement is held to.
const EXTENTS_IN_BY_WALK: &str = "SELECT ge.seq \
     FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id \
     WHERE ge.generation_id = ?1 \
       AND ge.seq >= COALESCE((SELECT s.seq FROM generation_extents s \
             WHERE s.generation_id = ?1 AND s.plain_offset <= ?2 \
             ORDER BY s.seq DESC LIMIT 1), 0) \
       AND ge.seq <= COALESCE((SELECT s.seq FROM generation_extents s \
             WHERE s.generation_id = ?1 AND s.plain_offset < ?3 \
             ORDER BY s.seq DESC LIMIT 1), -1) \
     ORDER BY ge.seq";

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

impl Fx {
    /// Publishes an object whose extents have the given sizes.
    async fn uneven(&self, bucket: &BucketId, key: &str, sizes: &[u64]) -> GenerationRow {
        let mut c = self.commit(bucket, key, sizes.len() as u32, T0);
        let tag = self.seed();
        let mut offset = 0;
        for (seq, (row, size)) in c.extents.iter_mut().zip(sizes).enumerate() {
            let mut raw = [tag; 13];
            raw[1..5].copy_from_slice(&(seq as u32).to_be_bytes());
            row.id = ExtentId::mint(raw);
            row.plain_offset = Some(offset);
            row.plain_size = *size;
            offset += size;
        }
        c.generation.size = offset;
        self.cat.publish(&c).await.unwrap();
        c.generation
    }

    async fn by_walk(&self, generation: &GenerationId, start: u64, end: u64) -> Vec<u32> {
        let params = [
            SqlValue::Text(generation.as_str().into()),
            SqlValue::Int(start as i64),
            SqlValue::Int(end as i64),
        ];
        self.cat
            .sql
            .db
            .fixture_query(EXTENTS_IN_BY_WALK, &params)
            .await
            .unwrap()
            .into_iter()
            .map(|row| {
                let [SqlValue::Int(seq)] = row.as_slice() else {
                    panic!("expected an extent sequence")
                };
                u32::try_from(*seq).unwrap()
            })
            .collect()
    }

    /// Asks for a range both ways and holds the answers to each other
    /// and to the sizes the object was written with.
    async fn same_run(&self, g: &GenerationRow, sizes: &[u64], start: u64, end: u64) {
        let got = self.cat.extents_in(&g.id, start, end).await.unwrap();
        let seqs: Vec<u32> = got.iter().map(|e| e.seq.unwrap()).collect();
        let walked = self.by_walk(&g.id, start, end).await;
        assert_eq!(seqs, walked, "range {start}..{end} of {sizes:?}");
        let mut offset = 0;
        let placed: Vec<(u64, u64)> = sizes
            .iter()
            .map(|size| {
                offset += size;
                (offset - size, *size)
            })
            .collect();
        for e in &got {
            let (at, size) = placed[e.seq.unwrap() as usize];
            assert_eq!((e.plain_offset, e.plain_size), (Some(at), size));
        }
        // Every byte of the range that the object has is in the run.
        let have = end.min(g.size);
        if start < have {
            let (first, last) = (got.first().unwrap(), got.last().unwrap());
            assert!(first.plain_offset.unwrap() <= start, "{start}..{end}");
            assert!(
                last.plain_offset.unwrap() + last.plain_size >= have,
                "{start}..{end}"
            );
        }
    }
}

/// The bisecting statement returns the rows the walking one did, for
/// objects of uneven extents and the ranges a client can name: the first
/// byte, the last, one byte on either side of every border, suffixes,
/// ranges that end past the object and ranges that begin past it.
#[tokio::test(flavor = "current_thread")]
async fn extents_in_matches_the_statement_it_replaced() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let counts = [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 64, 100, 257];
    for (n, count) in counts.into_iter().enumerate() {
        // Extents of no bytes share their offset with the one after.
        let mut sizes: Vec<u64> = (0..count)
            .map(|_| match rng.below(8) {
                0 => 1,
                1 => 1 + rng.below(3),
                2 | 3 => 0,
                _ => 1 + rng.below(5_000),
            })
            .collect();
        if sizes.iter().sum::<u64>() == 0 {
            sizes[0] = 1;
        }
        let g = fx.uneven(&b.id, &format!("k{n}"), &sizes).await;
        let size = g.size;

        let mut ranges = vec![
            (0, 1),
            (size - 1, size),
            (0, size),
            (0, size + 1),
            (size - 1, size + 10),
            (size, size + 1),
            (size + 5, size + 9),
            (0, 0),
            (size, size),
            // The largest end the database takes as a bound value.
            (0, MAX_SQL_INT as u64),
        ];
        let mut border = 0;
        for s in &sizes {
            border += s;
            for at in [border.saturating_sub(2), border.saturating_sub(1), border] {
                // One byte at and next to the border, a range across
                // it, and the suffix that begins there.
                ranges.push((at, at + 1));
                ranges.push((at, at + 3));
                ranges.push((at, size));
                ranges.push((at, at));
            }
        }
        for _ in 0..200 {
            let start = rng.below(size + 3);
            let len = match rng.below(3) {
                0 => 1,
                1 => rng.below(40),
                _ => rng.below(size + 3),
            };
            ranges.push((start, start + len));
        }
        // Suffix ranges: the last `n` bytes.
        for _ in 0..50 {
            let n = 1 + rng.below(size);
            ranges.push((size - n, size));
        }
        for (start, end) in ranges {
            fx.same_run(&g, &sizes, start, end).await;
        }
    }

    // Runs of empty extents at the start, in the middle and at the end.
    let sizes = [0, 0, 3, 0, 0, 5, 0, 0];
    let g = fx.uneven(&b.id, "zeros", &sizes).await;
    for start in 0..10 {
        for end in start..11 {
            fx.same_run(&g, &sizes, start, end).await;
        }
    }

    // An empty object is one extent of no bytes; an unknown generation
    // has no rows.
    let empty = fx.uneven(&b.id, "empty", &[0]).await;
    for (start, end) in [(0, 0), (0, 1), (1, 2)] {
        fx.same_run(&empty, &[0], start, end).await;
    }
    let unknown = GenerationId::mint(T0, [0xEE; 8]);
    assert!(fx.cat.extents_in(&unknown, 0, 10).await.unwrap().is_empty());
    assert!(fx.by_walk(&unknown, 0, 10).await.is_empty());
}

/// Writers number the references of a generation from 0 without a gap,
/// and nothing in the schema holds them to it. Where numbers are missing
/// the bisection still returns what the walk returned: a missing number
/// stands for the next reference that exists.
#[tokio::test(flavor = "current_thread")]
async fn extents_in_matches_the_walk_where_numbers_are_missing() {
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
    for (n, count) in [2u64, 5, 16, 33, 100].into_iter().enumerate() {
        let sizes = vec![5u64; count as usize];
        let g = fx.uneven(&b.id, &format!("k{n}"), &sizes).await;
        // Drop about a third of the references, in runs, at either end
        // and in the middle; always keep one.
        let mut gone = vec![];
        for seq in 0..count {
            if rng.below(3) == 0 && gone.len() as u64 + 1 < count {
                gone.push(seq);
            }
        }
        for seq in &gone {
            let n = fx
                .cat
                .sql
                .db
                .fixture_exec(
                    "DELETE FROM generation_extents WHERE generation_id = ?1 AND seq = ?2",
                    &[
                        SqlValue::Text(g.id.as_str().into()),
                        SqlValue::Int(*seq as i64),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(n, 1);
        }
        let size = g.size;
        for start in 0..size + 2 {
            for end in [start, start + 1, start + 7, size, size + 3] {
                let got = fx.cat.extents_in(&g.id, start, end).await.unwrap();
                let seqs: Vec<u32> = got.iter().map(|e| e.seq.unwrap()).collect();
                let walked = fx.by_walk(&g.id, start, end).await;
                assert_eq!(seqs, walked, "{start}..{end} of {count} without {gone:?}");
            }
        }
    }
}

/// A range read reaches `generation_extents` through its primary key
/// alone and `extents` by id: nothing in the plan walks the references
/// of the object, whatever their number.
#[tokio::test(flavor = "current_thread")]
async fn extents_in_only_searches_the_primary_key() {
    if TestSql::postgres_selected() {
        return; // sqlite_only: asserts SQLite EXPLAIN QUERY PLAN output.
    }
    let fx = Fx::new();
    let b = fx.bucket("alpha").await;
    let g = fx.uneven(&b.id, "k", &[5; 40]).await;
    fx.cat.sql.asked.borrow_mut().clear();
    let before = fx.cat.sql.queries.get();
    let got = fx.cat.extents_in(&g.id, 101, 112).await.unwrap();
    assert_eq!(
        got.iter().map(|e| e.seq.unwrap()).collect::<Vec<_>>(),
        [20, 21, 22]
    );
    assert_eq!(fx.cat.sql.queries.get() - before, 1);
    let asked = fx.cat.sql.asked.borrow().clone();
    let plan: Vec<String> = fx.cat.sql.db.sqlite().with_conn(|c| {
        let mut stmt = c
            .prepare(&format!("EXPLAIN QUERY PLAN {}", asked[0]))
            .unwrap();
        let mut rows = stmt.raw_query();
        let mut lines = vec![];
        while let Some(row) = rows.next().unwrap() {
            lines.push(row.get::<_, String>(3).unwrap());
        }
        lines
    });
    let text = plan.join("\n");
    let mut references = 0;
    for line in &plan {
        if line.contains("generation_extents") || line.starts_with("SEARCH ge ") {
            references += 1;
            assert!(
                line.starts_with("SEARCH") && line.contains("USING PRIMARY KEY"),
                "{line}\n{text}"
            );
        }
        // The only rows read without a key are the steps of the two
        // bisections, which are a handful each.
        if line.starts_with("SCAN") {
            assert!(
                [
                    "SCAN b",
                    "SCAN first_ref",
                    "SCAN last_ref",
                    "SCAN CONSTANT ROW"
                ]
                .contains(&line.as_str()),
                "{line}\n{text}"
            );
        }
        assert!(!line.contains("TEMP B-TREE"), "{line}\n{text}");
    }
    // The count, the two probes of each bisection and the range itself.
    assert!(references >= 5, "{text}");
    assert!(
        text.contains("SEARCH e USING INDEX sqlite_autoindex_extents_1 (id=?)")
            || text.contains("SEARCH e USING PRIMARY KEY"),
        "{text}"
    );
}
