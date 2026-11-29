//! Idempotency rows of capped opening calls ([`velmora_bridge::idem`]) on
//! the selected SQLite or PostgreSQL backend.
//!
//! Every time the rows carry is the database's clock; the tests read the
//! host's wall clock (the same clock, on one host) to bound it, and build
//! old or live rows as fixtures with stamps in the past or the future.

#![cfg(feature = "tenancy-catalogue")]

use futures_util::future::join_all;
use velmora_bridge::idem::{
    self, Admit, Once, OnceOutcome, Rid, Scope, StoredAnswer, RETENTION_MS,
};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{Bucket, BucketId, Catalog, Guard, Sql, SqlValue, UnixMs};

/// A bucket's own `created_at`; no idempotency decision reads it.
const CREATED: UnixMs = UnixMs(1_764_000_000_000);
const TENANT: &str = "t_1a2b3c4d5e6f7a8b";
const OTHER_TENANT: &str = "t_1a2b3c4d5e6f7a8c";
/// Slack for the rounding of two readings of one clock, in ms.
const SLACK: i64 = 1_000;

fn catalogue() -> SqlCatalog<TestSql> {
    SqlCatalog::new(TestSql::with_schema().unwrap())
}

fn scope(key: u8) -> Scope {
    Scope::new(TENANT, None, &[key; 32])
}

fn bucket(name: &str, owner: &str, seed: u8) -> Bucket {
    Bucket {
        id: BucketId::mint([seed; 8]),
        name: name.into(),
        owner: owner.into(),
        bdk_wrapped: vec![seed; 4],
        kek_version: 1,
        disposable: false,
        created_at: CREATED,
    }
}

/// The answer of a create, as a replay gives it: the key form carries
/// `secret_access_key: null`, the way a key create stores its answer.
fn answer(b: &Bucket) -> StoredAnswer {
    StoredAnswer::new(
        201,
        format!(
            r#"{{"id":"{}","name":"{}","secret_access_key":null}}"#,
            b.id.as_str(),
            b.name
        ),
    )
    .unwrap()
}

fn once(scope: Scope, fingerprint: u8, rid: Rid, b: &Bucket) -> Once {
    Once {
        scope,
        fingerprint: [fingerprint; 32],
        rid,
        answer: answer(b),
    }
}

async fn fresh<C: Catalog>(cat: &C, scope: &Scope, fingerprint: u8) -> Rid {
    match idem::admit(cat, scope, &[fingerprint; 32]).await.unwrap() {
        Admit::Fresh(rid) => rid,
        other => panic!("expected a fresh admit, got {other:?}"),
    }
}

fn wall_ms() -> i64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(since.as_millis()).unwrap()
}

async fn count(cat: &SqlCatalog<TestSql>, sql: &str, params: &[SqlValue]) -> i64 {
    match cat.sql.fixture_query(sql, params).await.unwrap().as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Int(n)] => *n,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

async fn rows(cat: &SqlCatalog<TestSql>) -> i64 {
    count(cat, "SELECT count(*) FROM mgmt_idempotency", &[]).await
}

async fn buckets_named(cat: &SqlCatalog<TestSql>, name: &str) -> i64 {
    count(
        cat,
        "SELECT count(*) FROM buckets WHERE name = ?1",
        &[SqlValue::Text(name.into())],
    )
    .await
}

async fn stored_rid(cat: &SqlCatalog<TestSql>, scope: &Scope) -> String {
    match cat
        .sql
        .fixture_query(
            "SELECT rid FROM mgmt_idempotency WHERE scope_sha256 = ?1",
            &[SqlValue::Text(scope.hex())],
        )
        .await
        .unwrap()
        .as_slice()
    {
        [row] => match row.as_slice() {
            [SqlValue::Text(rid)] => rid.clone(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// `(applied_at_ms, expires_at_ms)` of the row of `scope`.
async fn stamps(cat: &SqlCatalog<TestSql>, scope: &Scope) -> (i64, i64) {
    let at = |column: &str| {
        let sql = format!("SELECT {column} FROM mgmt_idempotency WHERE scope_sha256 = ?1");
        async move { count(cat, &sql, &[SqlValue::Text(scope.hex())]).await }
    };
    (at("applied_at_ms").await, at("expires_at_ms").await)
}

/// Moves the row of `scope` to expire at `expires`, as if time passed.
async fn set_expiry(cat: &SqlCatalog<TestSql>, scope: &Scope, expires: i64) {
    cat.sql
        .fixture_exec(
            "UPDATE mgmt_idempotency SET applied_at_ms = ?2, expires_at_ms = ?3 \
             WHERE scope_sha256 = ?1",
            &[
                SqlValue::Text(scope.hex()),
                SqlValue::Int(expires - RETENTION_MS),
                SqlValue::Int(expires),
            ],
        )
        .await
        .unwrap();
}

/// A row of `key` (fingerprint all 9s) that expires at `expires`.
async fn expiring_row(cat: &SqlCatalog<TestSql>, key: u8, expires: i64) {
    cat.sql
        .fixture_exec(
            "INSERT INTO mgmt_idempotency(scope_sha256,fingerprint,rid,answer_status,\
             answer_body,applied_at_ms,expires_at_ms) VALUES (?1,?2,?3,201,'{}',?4,?5)",
            &[
                SqlValue::Text(scope(key).hex()),
                SqlValue::Text("09".repeat(32)),
                SqlValue::Text("0".repeat(32)),
                SqlValue::Int(expires - RETENTION_MS),
                SqlValue::Int(expires),
            ],
        )
        .await
        .unwrap();
}

/// The keys whose rows are still there, of those given.
async fn present(cat: &SqlCatalog<TestSql>, keys: impl IntoIterator<Item = u8>) -> Vec<u8> {
    let mut out = Vec::new();
    for key in keys {
        let n = count(
            cat,
            "SELECT count(*) FROM mgmt_idempotency WHERE scope_sha256 = ?1",
            &[SqlValue::Text(scope(key).hex())],
        )
        .await;
        if n == 1 {
            out.push(key);
        }
    }
    out
}

async fn start_replay(cat: &SqlCatalog<TestSql>) {
    cat.sql
        .fixture_exec(
            "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
             VALUES (1, 0, 'fixture', 1) \
             ON CONFLICT(id) DO UPDATE SET rolled_back_at = excluded.rolled_back_at",
            &[],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn an_admit_writes_nothing_and_a_dead_attempt_leaves_no_row() {
    let cat = catalogue();
    let s = scope(1);
    let first = fresh(&cat, &s, 9).await;
    // The first attempt dies after its admit and its mint: no batch ran,
    // so nothing is held and nothing needs a release.
    assert_eq!(rows(&cat).await, 0);
    // A re-ask at once is admitted (the contract's re-admission under the
    // same reservation) and applies.
    let again = fresh(&cat, &s, 9).await;
    assert_ne!(again, first);
    let b = bucket("re-asked", TENANT, 1);
    let outcome = cat
        .bucket_create_once(&once(s, 9, again, &b), &b)
        .await
        .unwrap();
    assert_eq!(outcome, OnceOutcome::Applied);
    assert_eq!(rows(&cat).await, 1);
    assert_eq!(buckets_named(&cat, "re-asked").await, 1);
    assert_eq!(stored_rid(&cat, &s).await, again.hex());
    assert_eq!(cat.bucket_by_name("re-asked").await.unwrap(), Some(b));
}

#[tokio::test]
async fn a_re_ask_that_loses_to_its_own_reservation_answers_from_the_row() {
    let cat = catalogue();
    let s = scope(2);
    // Both attempts are admitted before either applies.
    let (rid_a, rid_b) = (fresh(&cat, &s, 9).await, fresh(&cat, &s, 9).await);
    let a = bucket("raced", TENANT, 1);
    // Another name, so no unique constraint of the effect stands in for
    // the reservation (as for a key, whose minted id is new each attempt).
    let b = bucket("raced-other", TENANT, 2);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid_a, &a), &a)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    let lost = cat
        .bucket_create_once(&once(s, 9, rid_b, &b), &b)
        .await
        .unwrap();
    // It answers the first attempt's answer, with the secret null, and
    // never applies its own bytes.
    let OnceOutcome::Replay(replayed) = lost else {
        panic!("{lost:?}")
    };
    assert_eq!(replayed, answer(&a));
    assert!(replayed.body().contains(r#""secret_access_key":null"#));
    assert_eq!(buckets_named(&cat, "raced").await, 1);
    assert_eq!(buckets_named(&cat, "raced-other").await, 0);
    assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
    assert_eq!(rows(&cat).await, 1);
}

#[tokio::test]
async fn an_applied_call_replays_its_answer_byte_for_byte() {
    let cat = catalogue();
    let s = scope(3);
    let rid = fresh(&cat, &s, 9).await;
    let b = bucket("replayed", TENANT, 1);
    cat.bucket_create_once(&once(s, 9, rid, &b), &b)
        .await
        .unwrap();
    for _ in 0..3 {
        let admitted = idem::admit(&cat, &s, &[9; 32]).await.unwrap();
        let Admit::Replay(stored) = admitted else {
            panic!("{admitted:?}")
        };
        assert_eq!(stored.status(), 201);
        assert_eq!(stored.body(), answer(&b).body());
    }
    assert_eq!(rows(&cat).await, 1);
}

#[tokio::test]
async fn another_request_under_the_key_is_refused_and_writes_nothing() {
    let cat = catalogue();
    let s = scope(4);
    // At the admit: the key applied with another fingerprint.
    let rid = fresh(&cat, &s, 9).await;
    let a = bucket("first-request", TENANT, 1);
    cat.bucket_create_once(&once(s, 9, rid, &a), &a)
        .await
        .unwrap();
    assert_eq!(
        idem::admit(&cat, &s, &[8; 32]).await.unwrap(),
        Admit::Reused
    );

    // At a lost apply: both admitted, the other request applied first.
    let s = scope(5);
    let (rid_a, rid_b) = (fresh(&cat, &s, 9).await, fresh(&cat, &s, 8).await);
    let a = bucket("one-request", TENANT, 3);
    let b = bucket("other-request", TENANT, 4);
    cat.bucket_create_once(&once(s, 9, rid_a, &a), &a)
        .await
        .unwrap();
    assert_eq!(
        cat.bucket_create_once(&once(s, 8, rid_b, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Reused
    );
    assert_eq!(buckets_named(&cat, "other-request").await, 0);
    assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
    assert_eq!(rows(&cat).await, 2);
}

#[tokio::test]
async fn the_apply_is_stamped_by_the_database_clock_and_kept_24_hours() {
    let cat = catalogue();
    let s = scope(6);
    let rid = fresh(&cat, &s, 9).await;
    let a = bucket("kept-a-day", TENANT, 1);
    let before = wall_ms();
    cat.bucket_create_once(&once(s, 9, rid, &a), &a)
        .await
        .unwrap();
    let after = wall_ms();
    let (applied, expires) = stamps(&cat, &s).await;
    assert!(
        (before - SLACK..=after + SLACK).contains(&applied),
        "{before} <= {applied} <= {after}"
    );
    assert_eq!(expires - applied, RETENTION_MS);

    // A minute from expiry it still replays.
    set_expiry(&cat, &s, wall_ms() + 60_000).await;
    assert!(cat.idem_find(&s).await.unwrap().is_some());
    // Its 24 h have passed (a stamp in the past): gone for any request.
    set_expiry(&cat, &s, wall_ms() - 1).await;
    assert_eq!(cat.idem_find(&s).await.unwrap(), None);
    let rid = fresh(&cat, &s, 8).await;
    let b = bucket("next-day", TENANT, 2);
    let before = wall_ms();
    assert_eq!(
        cat.bucket_create_once(&once(s, 8, rid, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    let after = wall_ms();
    let row = cat.idem_find(&s).await.unwrap().unwrap();
    assert_eq!(row.fingerprint, [8; 32]);
    assert_eq!(row.answer, answer(&b));
    assert_eq!(stored_rid(&cat, &s).await, rid.hex());
    assert_eq!(rows(&cat).await, 1);
    // The new row is kept from its own apply.
    let (applied, expires) = stamps(&cat, &s).await;
    assert!((before - SLACK..=after + SLACK).contains(&applied));
    assert_eq!(expires - applied, RETENTION_MS);
}

#[tokio::test]
async fn a_live_row_of_another_attempt_is_never_replaced() {
    // Without the expiry condition on the upsert, the second apply would
    // take the first one's row and the first answer would be lost.
    let cat = catalogue();
    let s = scope(7);
    let (rid_a, rid_b) = (fresh(&cat, &s, 9).await, fresh(&cat, &s, 9).await);
    let a = bucket("kept-row", TENANT, 1);
    let b = bucket("kept-row-2", TENANT, 2);
    cat.bucket_create_once(&once(s, 9, rid_a, &a), &a)
        .await
        .unwrap();
    // A minute before its expiry, by the database clock.
    set_expiry(&cat, &s, wall_ms() + 60_000).await;
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid_b, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Replay(answer(&a))
    );
    assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
    assert_eq!(buckets_named(&cat, "kept-row-2").await, 0);
}

#[tokio::test]
async fn a_caller_clock_two_days_ahead_decides_nothing() {
    // A caller whose clock runs two days ahead would take this row as long
    // expired. The port takes no clock from the caller: the row is live by
    // the database's clock, so it replays, is never replaced, and the sweep
    // leaves it.
    let cat = catalogue();
    let two_days = 2 * RETENTION_MS;
    let _caller_now = wall_ms() + two_days;
    expiring_row(&cat, 13, wall_ms() + 60_000).await;
    let s = scope(13);
    assert!(matches!(
        idem::admit(&cat, &s, &[9; 32]).await.unwrap(),
        Admit::Replay(_)
    ));
    let late = bucket("ahead", TENANT, 1);
    assert!(matches!(
        cat.bucket_create_once(&once(s, 9, Rid::random().unwrap(), &late), &late)
            .await
            .unwrap(),
        OnceOutcome::Replay(_)
    ));
    assert_eq!(buckets_named(&cat, "ahead").await, 0);
    assert_eq!(cat.idem_sweep(64).await.unwrap(), 0);
    assert_eq!(present(&cat, [13]).await, vec![13]);
    // And an apply now expires 24 h from now, not from two days ahead.
    let t = scope(14);
    let rid = fresh(&cat, &t, 9).await;
    let b = bucket("stamped-now", TENANT, 2);
    cat.bucket_create_once(&once(t, 9, rid, &b), &b)
        .await
        .unwrap();
    let (_, expires) = stamps(&cat, &t).await;
    assert!(expires <= wall_ms() + RETENTION_MS + SLACK, "{expires}");
}

#[tokio::test]
async fn a_refused_create_leaves_no_row() {
    let cat = catalogue();
    // Another tenant holds the name.
    let theirs = bucket("taken-name", OTHER_TENANT, 1);
    assert_eq!(
        cat.create_bucket(&theirs).await.unwrap(),
        Guard::Applied(())
    );
    let s = scope(8);
    let rid = fresh(&cat, &s, 9).await;
    let mine = bucket("taken-name", TENANT, 2);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &mine), &mine)
            .await
            .unwrap(),
        OnceOutcome::Refused
    );
    assert_eq!(rows(&cat).await, 0);
    assert_eq!(
        cat.bucket_by_name("taken-name").await.unwrap(),
        Some(theirs)
    );
    // The key is fresh again: a refused call holds nothing.
    let again = fresh(&cat, &s, 9).await;
    let renamed = bucket("free-name", TENANT, 3);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, again, &renamed), &renamed)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
}

#[tokio::test]
async fn a_create_is_refused_while_a_replay_is_under_way() {
    let cat = catalogue();
    start_replay(&cat).await;
    let s = scope(9);
    let rid = fresh(&cat, &s, 9).await;
    let b = bucket("during-replay", TENANT, 1);
    // Not "the name is taken": the handler answers 503 for this.
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Closed
    );
    assert_eq!(rows(&cat).await, 0);
    assert_eq!(buckets_named(&cat, "during-replay").await, 0);
}

/// The catalogue's SQL, with a replay that ends right after a batch is
/// refused: before any read that follows the refusal.
struct ReplayEndsAtRefusal(TestSql);

impl Sql for ReplayEndsAtRefusal {
    async fn query(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> velmora_bridge::Result<Vec<velmora_bridge::Row>> {
        self.0.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> velmora_bridge::Result<u64> {
        self.0.exec(sql, params).await
    }
    async fn batch(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> velmora_bridge::Result<Vec<u64>> {
        let result = self.0.batch(stmts).await;
        if result.is_err() {
            self.0
                .fixture_exec(
                    "UPDATE rollback_stamp SET rolled_back_at = NULL WHERE id = 1",
                    &[],
                )
                .await
                .unwrap();
        }
        result
    }
    async fn query_after_refusal(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> velmora_bridge::Result<Vec<velmora_bridge::Row>> {
        self.0.query_after_refusal(sql, params).await
    }
    fn limits(&self) -> velmora_bridge::SqlLimits {
        self.0.limits()
    }
    fn dialect(&self) -> velmora_bridge::Dialect {
        self.0.dialect()
    }
}

#[tokio::test]
async fn a_replay_that_ends_before_any_reread_still_answers_closed() {
    let inner = TestSql::with_schema().unwrap();
    let cat = SqlCatalog::new(ReplayEndsAtRefusal(inner));
    cat.sql
        .0
        .fixture_exec(
            "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
             VALUES (1, 0, 'fixture', 1) \
             ON CONFLICT(id) DO UPDATE SET rolled_back_at = excluded.rolled_back_at",
            &[],
        )
        .await
        .unwrap();
    let s = scope(15);
    let rid = fresh(&cat, &s, 9).await;
    let b = bucket("replay-ends", TENANT, 1);
    // The reason travels with the refusal: a read after it would find the
    // replay ended and the name free, and answer a false "name taken".
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Closed
    );
    // The replay did end: the next attempt applies.
    let rid = fresh(&cat, &s, 9).await;
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
}

/// The catalogue's SQL, where the row that beat a batch expires right
/// after that batch is refused (once), and every batch is counted.
struct WinnerExpiresAtRefusal {
    sql: TestSql,
    expire_next: std::cell::Cell<bool>,
    batches: std::cell::Cell<u32>,
}

impl Sql for WinnerExpiresAtRefusal {
    async fn query(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> velmora_bridge::Result<Vec<velmora_bridge::Row>> {
        self.sql.query(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> velmora_bridge::Result<u64> {
        self.sql.exec(sql, params).await
    }
    async fn batch(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> velmora_bridge::Result<Vec<u64>> {
        self.batches.set(self.batches.get() + 1);
        let result = self.sql.batch(stmts).await;
        if result.is_err() && self.expire_next.replace(false) {
            self.sql
                .fixture_exec(
                    "UPDATE mgmt_idempotency SET applied_at_ms = 0, expires_at_ms = 1",
                    &[],
                )
                .await
                .unwrap();
        }
        result
    }
    async fn query_after_refusal(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> velmora_bridge::Result<Vec<velmora_bridge::Row>> {
        self.sql.query_after_refusal(sql, params).await
    }
    fn limits(&self) -> velmora_bridge::SqlLimits {
        self.sql.limits()
    }
    fn dialect(&self) -> velmora_bridge::Dialect {
        self.sql.dialect()
    }
}

#[tokio::test]
async fn a_winner_that_expires_before_the_reread_is_not_taken_for_a_refusal() {
    let cat = SqlCatalog::new(WinnerExpiresAtRefusal {
        sql: TestSql::with_schema().unwrap(),
        expire_next: std::cell::Cell::new(false),
        batches: std::cell::Cell::new(0),
    });
    let s = scope(17);
    let (rid_a, rid_b) = (fresh(&cat, &s, 9).await, fresh(&cat, &s, 9).await);
    let a = bucket("winner", TENANT, 1);
    let b = bucket("after-expiry", TENANT, 2);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid_a, &a), &a)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    // B loses to A's live row; A's row then expires before B's re-read
    // finds it. The name B asks for is free: B must not answer "taken".
    cat.sql.expire_next.set(true);
    cat.sql.batches.set(0);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid_b, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    assert_eq!(cat.sql.batches.get(), 2);
    assert!(cat.bucket_by_name("after-expiry").await.unwrap().is_some());

    // A genuine refusal is still a refusal, after one more run and no more.
    let t = scope(18);
    let rid = fresh(&cat, &t, 9).await;
    let taken = bucket("winner", OTHER_TENANT, 3);
    cat.sql.batches.set(0);
    assert_eq!(
        cat.bucket_create_once(&once(t, 9, rid, &taken), &taken)
            .await
            .unwrap(),
        OnceOutcome::Refused
    );
    assert_eq!(cat.sql.batches.get(), 2);
}

#[tokio::test]
async fn a_bucket_row_already_there_with_this_id_and_name_is_not_taken_for_the_apply() {
    let cat = catalogue();
    let theirs = bucket("same-id", OTHER_TENANT, 7);
    assert_eq!(
        cat.create_bucket(&theirs).await.unwrap(),
        Guard::Applied(())
    );
    // The same id and name, under this tenant: the insert changes nothing,
    // and a check of "this id and name are there" alone would pass.
    let mine = Bucket {
        owner: TENANT.into(),
        ..theirs.clone()
    };
    let s = scope(10);
    let rid = fresh(&cat, &s, 9).await;
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &mine), &mine)
            .await
            .unwrap(),
        OnceOutcome::Refused
    );
    assert_eq!(rows(&cat).await, 0);
    assert_eq!(cat.bucket_by_name("same-id").await.unwrap(), Some(theirs));
}

#[tokio::test]
async fn the_sweep_deletes_the_oldest_expired_rows_and_at_most_its_limit() {
    let cat = catalogue();
    let now = wall_ms();
    let base = now - 10_000_000;
    // Keys 0..70 expired long ago, key 0 the oldest; 100..103 expired a
    // moment ago; 200 and 201 are live.
    for key in 0..70u8 {
        expiring_row(&cat, key, base + i64::from(key)).await;
    }
    for key in 100..103u8 {
        expiring_row(&cat, key, now - SLACK).await;
    }
    for key in [200u8, 201] {
        expiring_row(&cat, key, now + 3_600_000).await;
    }
    let all: Vec<u8> = (0..70).chain(100..103).chain([200, 201]).collect();
    assert_eq!(cat.idem_sweep(0).await.unwrap(), 0);
    // A limit above 64 is held to 64: the 64 oldest go.
    assert_eq!(cat.idem_sweep(1_000).await.unwrap(), 64);
    assert_eq!(
        present(&cat, all.iter().copied()).await,
        (64..70)
            .chain(100..103)
            .chain([200, 201])
            .collect::<Vec<_>>()
    );
    assert_eq!(cat.idem_sweep(4).await.unwrap(), 4);
    assert_eq!(
        present(&cat, all.iter().copied()).await,
        (68..70)
            .chain(100..103)
            .chain([200, 201])
            .collect::<Vec<_>>()
    );
    assert_eq!(cat.idem_sweep(64).await.unwrap(), 5);
    assert_eq!(cat.idem_sweep(64).await.unwrap(), 0);
    assert_eq!(present(&cat, all.iter().copied()).await, vec![200, 201]);
}

#[tokio::test]
async fn an_apply_answers_without_sweeping_and_the_callers_sweep_takes_16() {
    let cat = catalogue();
    let base = wall_ms() - 10_000_000;
    for key in 0..20u8 {
        expiring_row(&cat, key, base + i64::from(key)).await;
    }
    let s = scope(250);
    let rid = fresh(&cat, &s, 9).await;
    let b = bucket("sweeper", TENANT, 1);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    // The apply deleted nothing: the sweep is not on the answer's path.
    assert_eq!(rows(&cat).await, 21);
    // The caller's sweep after the answer: 16 rows, the oldest.
    assert_eq!(idem::SWEEP_LIMIT, 16);
    assert_eq!(cat.idem_sweep(16).await.unwrap(), 16);
    assert_eq!(present(&cat, 0..20).await, (16..20).collect::<Vec<_>>());
    assert_eq!(rows(&cat).await, 5);
}

/// On PostgreSQL a sweep skips a row another transaction holds, at once,
/// and takes it on a later run.
#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn the_sweep_skips_a_locked_row_without_waiting() {
    use std::time::{Duration, Instant};

    let cat = catalogue();
    let Some(pg) = cat.sql.postgres() else { return };
    let base = wall_ms() - 10_000_000;
    for key in 0..3u8 {
        expiring_row(&cat, key, base + i64::from(key)).await;
    }
    let held = pg.client().await.unwrap();
    held.batch_execute("BEGIN").await.unwrap();
    held.execute(
        "SELECT 1 FROM mgmt_idempotency WHERE scope_sha256 = $1 FOR UPDATE",
        &[&scope(0).hex()],
    )
    .await
    .unwrap();
    let started = Instant::now();
    // The oldest row is held: the sweep takes the other two and does not
    // wait (a wait would end at the batch's 2 s lock timeout as an error).
    assert_eq!(cat.idem_sweep(64).await.unwrap(), 2);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    assert_eq!(present(&cat, 0..3).await, vec![0]);
    held.batch_execute("COMMIT").await.unwrap();
    assert_eq!(cat.idem_sweep(64).await.unwrap(), 1);
    assert_eq!(present(&cat, 0..3).await, Vec::<u8>::new());
    println!("sweep with the oldest row held: 2 deleted in {took:?}, then 1");
}

/// On PostgreSQL the stamp is read after the batch's W1 lock wait: a batch
/// that queued behind another writer keeps its full 24 h from when it ran.
#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn the_stamp_is_read_after_the_write_lock_wait() {
    use std::time::Duration;

    let cat = catalogue();
    let Some(pg) = cat.sql.postgres() else { return };
    let key = cat.sql.postgres_lock_key().unwrap();
    let holder = pg.client().await.unwrap();
    holder
        .execute("SELECT pg_advisory_lock($1)", &[&key])
        .await
        .unwrap();
    // Only sessions this holder blocks count: other tests share the database.
    let holder_pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let s = scope(16);
    let rid = fresh(&cat, &s, 9).await;
    let b = bucket("queued", TENANT, 1);
    let b_once = once(s, 9, rid, &b);
    let watcher = pg.client().await.unwrap();
    let attempt = cat.bucket_create_once(&b_once, &b);
    let release = async {
        let mut waited = false;
        for _ in 0..100 {
            let n: i64 = watcher
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                    &[&holder_pid],
                )
                .await
                .unwrap()
                .get(0);
            if n > 0 {
                waited = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Hold a while longer, then let the batch run.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let released_at = wall_ms();
        holder
            .execute("SELECT pg_advisory_unlock($1)", &[&key])
            .await
            .unwrap();
        (waited, released_at)
    };
    let (outcome, (waited, released_at)) = tokio::join!(attempt, release);
    assert!(waited, "the batch never queued on the write lock");
    assert_eq!(outcome.unwrap(), OnceOutcome::Applied);
    let (applied, expires) = stamps(&cat, &s).await;
    // One clock on one host; a few ms for the rounding to whole ms.
    assert!(
        applied >= released_at - 5,
        "stamped {applied}, released {released_at}"
    );
    assert_eq!(expires - applied, RETENTION_MS);
    println!(
        "write lock held 500 ms past the queue: stamped {} ms after the release",
        applied - released_at
    );
}

/// Two identical calls: both admitted, then both applied at once. On
/// PostgreSQL each batch runs on its own connection; on SQLite a batch is
/// one transaction on the catalogue's single connection, so the two
/// batches run one after the other. Either way exactly one bucket.
#[tokio::test]
async fn concurrent_identical_creates_make_one_bucket() {
    let cat = catalogue();
    let rounds: u8 = if TestSql::postgres_selected() { 50 } else { 10 };
    let (mut first_won, mut second_won) = (0, 0);
    // Even rounds: both attempts mint the same name. Odd rounds: each
    // mints its own, so only the reservation keeps the second out (the
    // case of a key, whose minted id differs per attempt).
    for round in 0..rounds {
        let s = scope(round);
        let name = format!("raced-{round}");
        let names = [
            name.clone(),
            if round % 2 == 0 {
                name.clone()
            } else {
                format!("{name}-b")
            },
        ];
        // The barrier: both are admitted before either applies.
        let rids = [fresh(&cat, &s, 9).await, fresh(&cat, &s, 9).await];
        let tries: Vec<Bucket> = (0..2u8)
            .map(|i| {
                bucket(
                    &names[usize::from(i)],
                    TENANT,
                    round.wrapping_mul(2).wrapping_add(i),
                )
            })
            .collect();
        let onces: Vec<Once> = (0..2).map(|i| once(s, 9, rids[i], &tries[i])).collect();
        let outcomes = join_all((0..2).map(|i| cat.bucket_create_once(&onces[i], &tries[i]))).await;
        let outcomes: Vec<OnceOutcome> = outcomes.into_iter().map(Result::unwrap).collect();
        let winner = match outcomes.as_slice() {
            [OnceOutcome::Applied, OnceOutcome::Replay(r)] => {
                first_won += 1;
                assert_eq!(r, &answer(&tries[0]));
                0
            }
            [OnceOutcome::Replay(r), OnceOutcome::Applied] => {
                second_won += 1;
                assert_eq!(r, &answer(&tries[1]));
                1
            }
            other => panic!("round {round}: {other:?}"),
        };
        let made = buckets_named(&cat, &names[0]).await
            + if round % 2 == 0 {
                0
            } else {
                buckets_named(&cat, &names[1]).await
            };
        assert_eq!(made, 1, "round {round}");
        assert_eq!(
            cat.bucket_by_name(&names[winner])
                .await
                .unwrap()
                .unwrap()
                .id,
            tries[winner].id
        );
        assert_eq!(stored_rid(&cat, &s).await, rids[winner].hex());
    }
    println!(
        "concurrent identical creates: {rounds} rounds, one bucket each; \
         first applied {first_won}, second applied {second_won}"
    );
}

/// The PostgreSQL row-level path, held open by hand: attempt A's batch is
/// a raw transaction that has written its row and its bucket and not
/// committed. Attempt B's batch must wait on A's row, then answer A's
/// answer when A commits, or apply its own when A rolls back.
#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn a_second_attempt_waits_on_the_first_and_follows_its_outcome() {
    use std::time::Duration;

    let cat = catalogue();
    let Some(pg) = cat.sql.postgres() else { return };
    for commit in [true, false] {
        let key = if commit { 240 } else { 241 };
        let s = scope(key);
        let name = format!("held-{commit}");
        let a = bucket(&name, TENANT, key);
        let b = bucket(&name, TENANT, key.wrapping_add(10));
        let rid_a = Rid::from_bytes([key; 16]);
        let rid_b = fresh(&cat, &s, 9).await;

        let now = wall_ms();
        let held = pg.client().await.unwrap();
        held.batch_execute("BEGIN").await.unwrap();
        // Only sessions this transaction blocks count: other tests share
        // the database.
        let held_pid: i32 = held
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        held.execute(
            "INSERT INTO mgmt_idempotency(scope_sha256,fingerprint,rid,answer_status,\
             answer_body,applied_at_ms,expires_at_ms) VALUES ($1,$2,$3,201,$4,$5,$6)",
            &[
                &s.hex(),
                &"09".repeat(32),
                &rid_a.hex(),
                &answer(&a).body(),
                &now,
                &(now + RETENTION_MS),
            ],
        )
        .await
        .unwrap();
        held.execute(
            "INSERT INTO buckets(id,name,owner,bdk_wrapped,kek_version,disposable,created_at) \
             VALUES ($1,$2,$3,$4,1,0,$5)",
            &[&a.id.as_str(), &name, &TENANT, &a.bdk_wrapped, &CREATED.0],
        )
        .await
        .unwrap();

        let b_once = once(s, 9, rid_b, &b);
        let watcher = pg.client().await.unwrap();
        let attempt_b = cat.bucket_create_once(&b_once, &b);
        let release = async {
            // Wait until B is blocked on a lock, bounded well inside the
            // batch's 2 s lock_timeout, then end A.
            let mut waited = false;
            for _ in 0..100 {
                let n: i64 = watcher
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity \
                         WHERE $1 = ANY(pg_blocking_pids(pid)) \
                         AND query LIKE 'INSERT INTO mgmt_idempotency%'",
                        &[&held_pid],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if n > 0 {
                    waited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            held.batch_execute(if commit { "COMMIT" } else { "ROLLBACK" })
                .await
                .unwrap();
            waited
        };
        let (outcome, waited) = tokio::join!(attempt_b, release);
        let outcome = outcome.unwrap();
        assert!(waited, "attempt B never waited on attempt A's row");
        let present = cat.bucket_by_name(&name).await.unwrap().unwrap();
        if commit {
            assert_eq!(outcome, OnceOutcome::Replay(answer(&a)));
            assert_eq!(present.id, a.id);
            assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
        } else {
            assert_eq!(outcome, OnceOutcome::Applied);
            assert_eq!(present.id, b.id);
            assert_eq!(stored_rid(&cat, &s).await, rid_b.hex());
        }
        assert_eq!(buckets_named(&cat, &name).await, 1);
        println!(
            "held transaction ({}): attempt B waited on attempt A's row, then {outcome:?}",
            if commit { "commit" } else { "rollback" }
        );
    }
}

/// On PostgreSQL the name can be taken by a transaction that commits while
/// this batch runs: the batch's insert then waits and changes nothing. The
/// batch must be refused, also when that other row has this very id: only
/// a row this batch inserted counts.
#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn a_name_taken_while_the_batch_waits_refuses_it() {
    use std::time::Duration;

    let cat = catalogue();
    let Some(pg) = cat.sql.postgres() else { return };
    for (case, same_id) in [(0u8, false), (1, true)] {
        let name = format!("taken-meanwhile-{case}");
        let theirs = bucket(&name, OTHER_TENANT, 30 + case);
        let mine = if same_id {
            Bucket {
                owner: TENANT.into(),
                ..theirs.clone()
            }
        } else {
            bucket(&name, TENANT, 40 + case)
        };
        let held = pg.client().await.unwrap();
        held.batch_execute("BEGIN").await.unwrap();
        // Only sessions this transaction blocks count: other tests share
        // the database.
        let held_pid: i32 = held
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        held.execute(
            "INSERT INTO buckets(id,name,owner,bdk_wrapped,kek_version,disposable,created_at) \
             VALUES ($1,$2,$3,$4,1,0,$5)",
            &[
                &theirs.id.as_str(),
                &theirs.name,
                &OTHER_TENANT,
                &theirs.bdk_wrapped,
                &CREATED.0,
            ],
        )
        .await
        .unwrap();
        let s = scope(20 + case);
        let rid = fresh(&cat, &s, 9).await;
        let mine_once = once(s, 9, rid, &mine);
        let watcher = pg.client().await.unwrap();
        let attempt = cat.bucket_create_once(&mine_once, &mine);
        let release = async {
            let mut waited = false;
            for _ in 0..100 {
                let n: i64 = watcher
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity \
                         WHERE $1 = ANY(pg_blocking_pids(pid)) \
                         AND query LIKE 'INSERT INTO buckets%'",
                        &[&held_pid],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if n > 0 {
                    waited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            held.batch_execute("COMMIT").await.unwrap();
            waited
        };
        let (outcome, waited) = tokio::join!(attempt, release);
        assert!(
            waited,
            "case {case}: the bucket insert never waited on the other name"
        );
        assert_eq!(outcome.unwrap(), OnceOutcome::Refused, "case {case}");
        assert_eq!(present(&cat, [20 + case]).await, Vec::<u8>::new());
        let there = cat.bucket_by_name(&name).await.unwrap().unwrap();
        assert_eq!(there.owner, OTHER_TENANT);
        println!("name taken while the batch waited (same id: {same_id}): Refused, no row");
    }
}
