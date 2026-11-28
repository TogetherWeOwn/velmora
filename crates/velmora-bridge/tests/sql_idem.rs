//! Idempotency rows of capped opening calls ([`velmora_bridge::idem`]) on
//! the selected SQLite or PostgreSQL backend.

#![cfg(feature = "tenancy-catalogue")]

use futures_util::future::join_all;
use velmora_bridge::idem::{
    self, Admit, Once, OnceOutcome, Rid, Scope, StoredAnswer, RETENTION_MS,
};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{Bucket, BucketId, Catalog, Guard, SqlValue, UnixMs};

/// Later than any database clock a test runs at: the apply is stamped
/// with the later of the two clocks, so these tests run on this one.
const T0: UnixMs = UnixMs(4_102_444_800_000);
const TENANT: &str = "t_1a2b3c4d5e6f7a8b";
const OTHER_TENANT: &str = "t_1a2b3c4d5e6f7a8c";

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
        created_at: T0,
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

fn once(scope: Scope, fingerprint: u8, rid: Rid, b: &Bucket, now: UnixMs) -> Once {
    Once {
        scope,
        fingerprint: [fingerprint; 32],
        rid,
        answer: answer(b),
        now,
    }
}

async fn fresh(cat: &SqlCatalog<TestSql>, scope: &Scope, fingerprint: u8, now: UnixMs) -> Rid {
    match idem::admit(cat, scope, &[fingerprint; 32], now)
        .await
        .unwrap()
    {
        Admit::Fresh(rid) => rid,
        other => panic!("expected a fresh admit, got {other:?}"),
    }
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

#[tokio::test]
async fn an_admit_writes_nothing_and_a_dead_attempt_leaves_no_row() {
    let cat = catalogue();
    let s = scope(1);
    let first = fresh(&cat, &s, 9, T0).await;
    // The first attempt dies after its admit and its mint: no batch ran,
    // so nothing is held and nothing needs a release.
    assert_eq!(rows(&cat).await, 0);
    // A re-ask at once is admitted (the contract's re-admission under the
    // same reservation) and applies.
    let again = fresh(&cat, &s, 9, T0).await;
    assert_ne!(again, first);
    let b = bucket("re-asked", TENANT, 1);
    let outcome = cat
        .bucket_create_once(&once(s, 9, again, &b, T0), &b)
        .await
        .unwrap();
    assert_eq!(outcome, OnceOutcome::Applied);
    assert_eq!(rows(&cat).await, 1);
    assert_eq!(buckets_named(&cat, "re-asked").await, 1);
    assert_eq!(stored_rid(&cat, &s).await, again.hex());
    let stored = cat.bucket_by_name("re-asked").await.unwrap().unwrap();
    assert_eq!(stored, b);
}

#[tokio::test]
async fn a_re_ask_that_loses_to_its_own_reservation_answers_from_the_row() {
    let cat = catalogue();
    let s = scope(2);
    // Both attempts are admitted before either applies.
    let (rid_a, rid_b) = (fresh(&cat, &s, 9, T0).await, fresh(&cat, &s, 9, T0).await);
    let a = bucket("raced", TENANT, 1);
    // Another name, so no unique constraint of the effect stands in for
    // the reservation (as for a key, whose minted id is new each attempt).
    let b = bucket("raced-other", TENANT, 2);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid_a, &a, T0), &a)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    let lost = cat
        .bucket_create_once(&once(s, 9, rid_b, &b, T0), &b)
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
    assert_eq!(
        count(
            &cat,
            "SELECT count(*) FROM buckets WHERE id = ?1",
            &[SqlValue::Text(b.id.as_str().into())]
        )
        .await,
        0
    );
    assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
    assert_eq!(rows(&cat).await, 1);
}

#[tokio::test]
async fn an_applied_call_replays_its_answer_byte_for_byte() {
    let cat = catalogue();
    let s = scope(3);
    let rid = fresh(&cat, &s, 9, T0).await;
    let b = bucket("replayed", TENANT, 1);
    cat.bucket_create_once(&once(s, 9, rid, &b, T0), &b)
        .await
        .unwrap();
    for at in [T0, UnixMs(T0.0 + 1), UnixMs(T0.0 + RETENTION_MS - 1)] {
        let admitted = idem::admit(&cat, &s, &[9; 32], at).await.unwrap();
        assert_eq!(admitted, Admit::Replay(answer(&b)));
        let Admit::Replay(stored) = admitted else {
            unreachable!()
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
    let rid = fresh(&cat, &s, 9, T0).await;
    let a = bucket("first-request", TENANT, 1);
    cat.bucket_create_once(&once(s, 9, rid, &a, T0), &a)
        .await
        .unwrap();
    assert_eq!(
        idem::admit(&cat, &s, &[8; 32], T0).await.unwrap(),
        Admit::Reused
    );

    // At a lost apply: both admitted, the other request applied first.
    let s = scope(5);
    let (rid_a, rid_b) = (fresh(&cat, &s, 9, T0).await, fresh(&cat, &s, 8, T0).await);
    let a = bucket("one-request", TENANT, 3);
    let b = bucket("other-request", TENANT, 4);
    cat.bucket_create_once(&once(s, 9, rid_a, &a, T0), &a)
        .await
        .unwrap();
    assert_eq!(
        cat.bucket_create_once(&once(s, 8, rid_b, &b, T0), &b)
            .await
            .unwrap(),
        OnceOutcome::Reused
    );
    assert_eq!(buckets_named(&cat, "other-request").await, 0);
    assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
    assert_eq!(rows(&cat).await, 2);
}

#[tokio::test]
async fn a_row_is_kept_24_hours_after_its_apply_and_then_replaced() {
    let cat = catalogue();
    let s = scope(6);
    let rid = fresh(&cat, &s, 9, T0).await;
    let a = bucket("kept-a-day", TENANT, 1);
    cat.bucket_create_once(&once(s, 9, rid, &a, T0), &a)
        .await
        .unwrap();
    let last = UnixMs(T0.0 + RETENTION_MS - 1);
    let expired = UnixMs(T0.0 + RETENTION_MS);
    assert!(cat.idem_find(&s, last).await.unwrap().is_some());
    assert_eq!(cat.idem_find(&s, expired).await.unwrap(), None);

    // After the retention the key is fresh, for any request.
    let rid = fresh(&cat, &s, 8, expired).await;
    let b = bucket("next-day", TENANT, 2);
    assert_eq!(
        cat.bucket_create_once(&once(s, 8, rid, &b, expired), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    let row = cat.idem_find(&s, expired).await.unwrap().unwrap();
    assert_eq!(row.fingerprint, [8; 32]);
    assert_eq!(row.answer, answer(&b));
    assert_eq!(stored_rid(&cat, &s).await, rid.hex());
    assert_eq!(rows(&cat).await, 1);
    // The row of the new apply is kept from its own apply.
    let until = count(
        &cat,
        "SELECT expires_at_ms FROM mgmt_idempotency WHERE scope_sha256 = ?1",
        &[SqlValue::Text(s.hex())],
    )
    .await;
    assert_eq!(until, expired.0 + RETENTION_MS);
}

#[tokio::test]
async fn a_live_row_of_another_attempt_is_never_replaced() {
    // Without the expiry condition on the upsert, the second apply would
    // take the first one's row and the first answer would be lost.
    let cat = catalogue();
    let s = scope(7);
    let (rid_a, rid_b) = (fresh(&cat, &s, 9, T0).await, fresh(&cat, &s, 9, T0).await);
    let a = bucket("kept-row", TENANT, 1);
    let b = bucket("kept-row-2", TENANT, 2);
    cat.bucket_create_once(&once(s, 9, rid_a, &a, T0), &a)
        .await
        .unwrap();
    let late = UnixMs(T0.0 + RETENTION_MS - 1);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid_b, &b, late), &b)
            .await
            .unwrap(),
        OnceOutcome::Replay(answer(&a))
    );
    assert_eq!(stored_rid(&cat, &s).await, rid_a.hex());
    assert_eq!(buckets_named(&cat, "kept-row-2").await, 0);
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
    let rid = fresh(&cat, &s, 9, T0).await;
    let mine = bucket("taken-name", TENANT, 2);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &mine, T0), &mine)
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
    let again = fresh(&cat, &s, 9, T0).await;
    let renamed = bucket("free-name", TENANT, 3);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, again, &renamed, T0), &renamed)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
}

#[tokio::test]
async fn a_create_is_refused_while_a_replay_is_under_way() {
    let cat = catalogue();
    cat.sql
        .fixture_exec(
            "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
             VALUES (1, 0, 'fixture', ?1) \
             ON CONFLICT(id) DO UPDATE SET rolled_back_at = excluded.rolled_back_at",
            &[SqlValue::Int(T0.0)],
        )
        .await
        .unwrap();
    let s = scope(9);
    let rid = fresh(&cat, &s, 9, T0).await;
    let b = bucket("during-replay", TENANT, 1);
    // Not "the name is taken": the handler answers 503 for this.
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b, T0), &b)
            .await
            .unwrap(),
        OnceOutcome::Closed
    );
    assert_eq!(rows(&cat).await, 0);
    assert_eq!(buckets_named(&cat, "during-replay").await, 0);
}

#[tokio::test]
async fn a_bucket_row_already_there_with_this_id_and_name_is_not_taken_for_the_apply() {
    let cat = catalogue();
    let theirs = bucket("same-id", OTHER_TENANT, 7);
    assert_eq!(
        cat.create_bucket(&theirs).await.unwrap(),
        Guard::Applied(())
    );
    // The same id and name, under this tenant: the insert would change
    // nothing and the "this bucket is there" guard alone would pass.
    let mine = Bucket {
        owner: TENANT.into(),
        ..theirs.clone()
    };
    let s = scope(10);
    let rid = fresh(&cat, &s, 9, T0).await;
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &mine, T0), &mine)
            .await
            .unwrap(),
        OnceOutcome::Refused
    );
    assert_eq!(rows(&cat).await, 0);
    assert_eq!(cat.bucket_by_name("same-id").await.unwrap(), Some(theirs));
}

fn wall_ms() -> i64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(since.as_millis()).unwrap()
}

#[tokio::test]
async fn a_late_batch_keeps_its_row_24_hours_from_the_apply() {
    // The caller read its clock three hours before the batch ran (a slow
    // request, or a long wait): the row is kept 24 h from the apply, by
    // the database's clock.
    let cat = catalogue();
    let before = wall_ms();
    let read_at = UnixMs(before - 3 * 60 * 60 * 1000);
    let s = scope(11);
    let rid = fresh(&cat, &s, 9, read_at).await;
    let b = bucket("late-batch", TENANT, 1);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b, read_at), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    let after = wall_ms();
    let applied = count(
        &cat,
        "SELECT applied_at_ms FROM mgmt_idempotency WHERE scope_sha256 = ?1",
        &[SqlValue::Text(s.hex())],
    )
    .await;
    let expires = count(
        &cat,
        "SELECT expires_at_ms FROM mgmt_idempotency WHERE scope_sha256 = ?1",
        &[SqlValue::Text(s.hex())],
    )
    .await;
    // One clock on this host; a second of slack for rounding.
    assert!(
        (before - 1_000..=after + 1_000).contains(&applied),
        "{before} <= {applied} <= {after}"
    );
    assert_eq!(expires - applied, RETENTION_MS);
    // A lookup 24 h after the caller's clock still replays.
    let day_later = UnixMs(read_at.0 + RETENTION_MS);
    assert!(cat.idem_find(&s, day_later).await.unwrap().is_some());
    assert!(cat
        .idem_find(&s, UnixMs(applied + RETENTION_MS))
        .await
        .unwrap()
        .is_none());
}

/// A row of `key` that expires at `expires`, by a fixture statement.
async fn expiring_row(cat: &SqlCatalog<TestSql>, key: u8, expires: i64) {
    cat.sql
        .fixture_exec(
            "INSERT INTO mgmt_idempotency(scope_sha256,fingerprint,rid,answer_status,\
             answer_body,applied_at_ms,expires_at_ms) VALUES (?1,?2,?3,201,'{}',?4,?5)",
            &[
                SqlValue::Text(Scope::new(TENANT, None, &[key; 32]).hex()),
                SqlValue::Text("0".repeat(64)),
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
            &[SqlValue::Text(Scope::new(TENANT, None, &[key; 32]).hex())],
        )
        .await;
        if n == 1 {
            out.push(key);
        }
    }
    out
}

#[tokio::test]
async fn the_sweep_deletes_the_oldest_expired_rows_and_at_most_its_limit() {
    let cat = catalogue();
    let now = T0.0 + 10 * RETENTION_MS;
    // Keys 0..70 expired, key 0 the oldest; 100..103 expire at `now`
    // (expired too); 200 and 201 are live.
    for key in 0..70u8 {
        expiring_row(&cat, key, now - 1_000 + i64::from(key)).await;
    }
    for key in 100..103u8 {
        expiring_row(&cat, key, now).await;
    }
    for key in [200u8, 201] {
        expiring_row(&cat, key, now + 1).await;
    }
    let all: Vec<u8> = (0..70).chain(100..103).chain([200, 201]).collect();
    assert_eq!(cat.idem_sweep(UnixMs(now), 0).await.unwrap(), 0);
    // A limit above 64 is held to 64: the 64 oldest go.
    assert_eq!(cat.idem_sweep(UnixMs(now), 1_000).await.unwrap(), 64);
    assert_eq!(
        present(&cat, all.iter().copied()).await,
        (64..70)
            .chain(100..103)
            .chain([200, 201])
            .collect::<Vec<_>>()
    );
    assert_eq!(cat.idem_sweep(UnixMs(now), 4).await.unwrap(), 4);
    assert_eq!(
        present(&cat, all.iter().copied()).await,
        (68..70)
            .chain(100..103)
            .chain([200, 201])
            .collect::<Vec<_>>()
    );
    assert_eq!(cat.idem_sweep(UnixMs(now), 64).await.unwrap(), 5);
    assert_eq!(cat.idem_sweep(UnixMs(now), 64).await.unwrap(), 0);
    assert_eq!(present(&cat, all.iter().copied()).await, vec![200, 201]);
}

#[tokio::test]
async fn an_apply_answers_without_sweeping_and_the_callers_sweep_takes_16() {
    let cat = catalogue();
    let now = UnixMs(T0.0 + 10 * RETENTION_MS);
    for key in 0..20u8 {
        expiring_row(&cat, key, now.0 - 100 + i64::from(key)).await;
    }
    let s = scope(250);
    let rid = fresh(&cat, &s, 9, now).await;
    let b = bucket("sweeper", TENANT, 1);
    assert_eq!(
        cat.bucket_create_once(&once(s, 9, rid, &b, now), &b)
            .await
            .unwrap(),
        OnceOutcome::Applied
    );
    // The apply deleted nothing: the sweep is not on the answer's path.
    assert_eq!(rows(&cat).await, 21);
    // The caller's sweep after the answer: 16 rows, the oldest.
    assert_eq!(idem::SWEEP_LIMIT, 16);
    assert_eq!(cat.idem_sweep(now, 16).await.unwrap(), 16);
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
    let now = T0.0 + 10 * RETENTION_MS;
    for key in 0..3u8 {
        expiring_row(&cat, key, now - 10 + i64::from(key)).await;
    }
    let held = pg.client().await.unwrap();
    held.batch_execute("BEGIN").await.unwrap();
    held.execute(
        "SELECT 1 FROM mgmt_idempotency WHERE scope_sha256 = $1 FOR UPDATE",
        &[&Scope::new(TENANT, None, &[0; 32]).hex()],
    )
    .await
    .unwrap();
    let started = Instant::now();
    // The oldest row is held: the sweep takes the other two and does not
    // wait (a wait would end at the batch's 2 s lock timeout as an error).
    assert_eq!(cat.idem_sweep(UnixMs(now), 64).await.unwrap(), 2);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    assert_eq!(present(&cat, 0..3).await, vec![0]);
    held.batch_execute("COMMIT").await.unwrap();
    assert_eq!(cat.idem_sweep(UnixMs(now), 64).await.unwrap(), 1);
    assert_eq!(present(&cat, 0..3).await, Vec::<u8>::new());
    println!("sweep with the oldest row held: 2 deleted in {took:?}, then 1");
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
        let rids = [fresh(&cat, &s, 9, T0).await, fresh(&cat, &s, 9, T0).await];
        let tries: Vec<Bucket> = (0..2u8)
            .map(|i| {
                bucket(
                    &names[usize::from(i)],
                    TENANT,
                    round.wrapping_mul(2).wrapping_add(i),
                )
            })
            .collect();
        let onces: Vec<Once> = (0..2).map(|i| once(s, 9, rids[i], &tries[i], T0)).collect();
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
        let rid_b = fresh(&cat, &s, 9, T0).await;

        let held = pg.client().await.unwrap();
        held.batch_execute("BEGIN").await.unwrap();
        held.execute(
            "INSERT INTO mgmt_idempotency(scope_sha256,fingerprint,rid,answer_status,\
             answer_body,applied_at_ms,expires_at_ms) VALUES ($1,$2,$3,201,$4,$5,$6)",
            &[
                &s.hex(),
                &"09".repeat(32),
                &rid_a.hex(),
                &answer(&a).body(),
                &T0.0,
                &(T0.0 + RETENTION_MS),
            ],
        )
        .await
        .unwrap();
        held.execute(
            "INSERT INTO buckets(id,name,owner,bdk_wrapped,kek_version,disposable,created_at) \
             VALUES ($1,$2,$3,$4,1,0,$5)",
            &[&a.id.as_str(), &name, &TENANT, &a.bdk_wrapped, &T0.0],
        )
        .await
        .unwrap();

        let b_once = once(s, 9, rid_b, &b, T0);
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
                         WHERE wait_event_type = 'Lock' AND wait_event <> 'advisory' \
                         AND datname = current_database() \
                         AND query LIKE 'INSERT INTO mgmt_idempotency%'",
                        &[],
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
/// this batch runs: the name was free when the batch looked, the insert
/// then waits and changes nothing. The batch must still be refused.
#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn a_name_taken_while_the_batch_waits_refuses_it() {
    use std::time::Duration;

    let cat = catalogue();
    let Some(pg) = cat.sql.postgres() else { return };
    let theirs = bucket("taken-meanwhile", OTHER_TENANT, 30);
    let held = pg.client().await.unwrap();
    held.batch_execute("BEGIN").await.unwrap();
    held.execute(
        "INSERT INTO buckets(id,name,owner,bdk_wrapped,kek_version,disposable,created_at) \
         VALUES ($1,$2,$3,$4,1,0,$5)",
        &[
            &theirs.id.as_str(),
            &theirs.name,
            &OTHER_TENANT,
            &theirs.bdk_wrapped,
            &T0.0,
        ],
    )
    .await
    .unwrap();
    let s = scope(12);
    let rid = fresh(&cat, &s, 9, T0).await;
    let mine = bucket("taken-meanwhile", TENANT, 31);
    let mine_once = once(s, 9, rid, &mine, T0);
    let watcher = pg.client().await.unwrap();
    let attempt = cat.bucket_create_once(&mine_once, &mine);
    let release = async {
        let mut waited = false;
        for _ in 0..100 {
            let n: i64 = watcher
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' AND wait_event <> 'advisory' \
                     AND datname = current_database() AND query LIKE 'INSERT INTO buckets%'",
                    &[],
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
    assert!(waited, "the bucket insert never waited on the other name");
    assert_eq!(outcome.unwrap(), OnceOutcome::Refused);
    assert_eq!(rows(&cat).await, 0);
    assert_eq!(
        cat.bucket_by_name("taken-meanwhile")
            .await
            .unwrap()
            .unwrap()
            .id,
        theirs.id
    );
    println!("name taken while the batch waited: Refused, no row");
}
