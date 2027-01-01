#![cfg(feature = "testkit-pg")]

mod pg_support;

use std::time::{Duration, Instant};

use pg_support::{connect, unique, Delay, Direct, Fault, Proxy, Schema};
use velmora_bridge::pg::{
    oversize_fallbacks, single_sync_request_bytes, PgSql, WriteTx, MAX_SINGLE_SYNC_BYTES,
};
use velmora_bridge::{BridgeError, Sql, SqlValue};

const SETUP: &str = "CREATE TABLE m (n bigint PRIMARY KEY, t text, b bytea);
    CREATE TABLE tx_guard (ok BIGINT NOT NULL CONSTRAINT tx_guard_ok CHECK (ok = 1));
    CREATE TABLE d (n bigint, CONSTRAINT d_once UNIQUE (n) DEFERRABLE INITIALLY DEFERRED);";

const INSERT: &str = "INSERT INTO m(n) VALUES (?1)";
const GUARD: &str = "INSERT INTO tx_guard(ok) SELECT CASE WHEN ?1 = 1 THEN 1 ELSE 0 END";

fn int(n: i64) -> SqlValue {
    SqlValue::Int(n)
}

fn insert(n: i64) -> (&'static str, Vec<SqlValue>) {
    (INSERT, vec![int(n)])
}

fn is(result: &velmora_bridge::Result<Vec<u64>>, expected: &str) -> bool {
    matches!(result, Err(BridgeError::Sql(e)) if e == expected)
}

const FAILED: &str = "pg: statement failed";

async fn schema() -> Option<Schema> {
    Schema::new(SETUP).await
}

async fn proxied(s: &Schema, fault: Fault) -> (Proxy, PgSql<Direct>) {
    let proxy = Proxy::start(&s.base, Delay::None, fault).await;
    let pg = s.pg(Direct(proxy.config(&s.config())), WriteTx::SingleSync);
    (proxy, pg)
}

#[tokio::test]
async fn a_write_transaction_is_one_request_with_one_sync() {
    let Some(s) = schema().await else { return };
    let (proxy, pg) = proxied(&s, Fault::None).await;
    let counts = pg
        .batch(vec![
            insert(1),
            insert(2),
            (
                "UPDATE m SET t = ?2 WHERE n >= ?1",
                vec![int(1), SqlValue::Text("x".into())],
            ),
            ("SELECT n FROM m", vec![]),
        ])
        .await
        .unwrap();
    assert_eq!(counts, [1, 1, 2, 0]);
    let trace = proxy.trace.lock().unwrap();
    assert_eq!(trace.single_syncs, 1);
    assert_eq!(trace.syncs, 1, "one Sync for the whole transaction");
    assert_eq!(trace.queries, 0, "no simple query on the success path");
    let parses = trace.frontend.iter().filter(|t| **t == b'P').count();
    assert_eq!(parses, 6 + 4 + 1);
    assert_eq!(trace.named_parses, 0);
    assert_eq!(trace.rollbacks, 0);
}

#[tokio::test]
async fn an_exec_is_one_request_with_one_sync() {
    let Some(s) = schema().await else { return };
    let (proxy, pg) = proxied(&s, Fault::None).await;
    assert_eq!(pg.exec(INSERT, &[int(1)]).await.unwrap(), 1);
    assert_eq!(s.count("m").await, 1);
    let trace = proxy.trace.lock().unwrap();
    assert_eq!(trace.single_syncs, 1);
    assert_eq!(trace.syncs, 1, "one Sync for the whole transaction");
    assert_eq!(trace.queries, 0, "no simple query on the success path");
}

#[tokio::test]
async fn each_named_permit_write_uses_one_sync() {
    let Some(s) = schema().await else { return };
    let (proxy, pg) = proxied(&s, Fault::None).await;
    let names = ["provider", "pool"];
    let rows = pg
        .query_locking(
            "m",
            &names,
            "INSERT INTO m(n) VALUES (?1) RETURNING n",
            &[int(1)],
        )
        .await
        .unwrap();
    assert_eq!(rows, [[int(1)]]);
    {
        let trace = proxy.trace.lock().unwrap();
        assert_eq!((trace.single_syncs, trace.syncs, trace.queries), (1, 1, 0));
    }
    let released = pg
        .exec_locking("m", &[], "DELETE FROM m WHERE n = ?1", &[int(1)])
        .await
        .unwrap();
    assert_eq!(released, 1);
    let trace = proxy.trace.lock().unwrap();
    assert_eq!((trace.single_syncs, trace.syncs, trace.queries), (2, 2, 0));
}

#[tokio::test]
async fn a_guard_at_statement_k_is_a_refusal_and_leaves_no_rows() {
    let Some(s) = schema().await else { return };
    let pg = s.pg(Direct(s.config()), WriteTx::SingleSync);
    for k in 0..=3 {
        let mut stmts = vec![insert(10), insert(11), insert(12)];
        stmts.insert(k, (GUARD, vec![int(0)]));
        let r = pg.batch(stmts).await;
        assert!(matches!(r, Err(BridgeError::GuardFailed)), "k={k}: {r:?}");
        assert_eq!(s.count("m").await, 0, "k={k}");
    }
    assert_eq!(
        pg.batch(vec![insert(10), (GUARD, vec![int(1)])])
            .await
            .unwrap(),
        [1, 1]
    );
    assert_eq!(s.count("m").await, 1);
}

#[tokio::test]
async fn w1_held_elsewhere_is_overloaded_and_leaves_no_rows() {
    let Some(s) = schema().await else { return };
    let holder = connect(&s.config()).await;
    holder
        .batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock({}::bigint)",
            s.lock_key
        ))
        .await
        .unwrap();
    let pg = s.pg(Direct(s.config()), WriteTx::SingleSync);
    let start = Instant::now();
    let r = pg.batch(vec![insert(1)]).await;
    assert!(is(&r, "pg: overloaded"), "{r:?}");
    assert!(
        start.elapsed() >= Duration::from_millis(1900),
        "lock_timeout is 2 s"
    );
    holder.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(s.count("m").await, 0);
}

const COUNT: &str = "INSERT INTO m(n, t) VALUES (?1, '1') \
    ON CONFLICT(n) DO UPDATE SET t = (m.t::bigint + 1)::text";

#[tokio::test]
async fn an_unserialized_batch_neither_waits_for_w1_nor_takes_it() {
    for write_tx in [WriteTx::SingleSync, WriteTx::Pipeline] {
        let Some(s) = schema().await else { return };
        let pg = s.pg(Direct(s.config()), write_tx);
        let holder = connect(&s.config()).await;
        let w1 = format!(
            "BEGIN; SELECT pg_advisory_xact_lock({}::bigint)",
            s.lock_key
        );
        holder.batch_execute(&w1).await.unwrap();
        let counts = || vec![(COUNT, vec![int(1)]), (COUNT, vec![int(2)])];
        assert_eq!(pg.batch_unserialized(counts()).await.unwrap(), [1, 1]);
        holder.batch_execute("ROLLBACK").await.unwrap();

        // Its second row is locked, so the batch stays open.
        let row = "BEGIN; UPDATE m SET t = t WHERE n = 2";
        holder.batch_execute(row).await.unwrap();
        let mut open = Box::pin(pg.batch_unserialized(counts()));
        let held = tokio::time::timeout(Duration::from_millis(300), &mut open).await;
        assert!(held.is_err(), "{write_tx:?}: {held:?}");
        assert_eq!(pg.batch(vec![insert(10)]).await.unwrap(), [1]);
        let r = open.await;
        assert!(is(&r, "pg: overloaded"), "lock_timeout is 2 s: {r:?}");

        let mut left = Box::pin(pg.batch_unserialized(counts()));
        let held = tokio::time::timeout(Duration::from_millis(300), &mut left).await;
        assert!(held.is_err(), "{write_tx:?}: {held:?}");
        drop(left);
        assert_eq!(pg.batch(vec![insert(11)]).await.unwrap(), [1]);
    }
}

#[tokio::test]
async fn unserialized_batches_lose_no_count_and_roll_back_whole() {
    for write_tx in [WriteTx::SingleSync, WriteTx::Pipeline] {
        let Some(s) = schema().await else { return };
        let pg = s.pg(Direct(s.config()), write_tx);
        let counts = || [1, 2, 3].map(|n| (COUNT, vec![int(n)])).to_vec();
        let adds = (0..20).map(|_| pg.batch_unserialized(counts()));
        for added in futures_util::future::join_all(adds).await {
            assert_eq!(added.unwrap(), [1, 1, 1], "{write_tx:?}");
        }
        let mut refused = counts();
        refused.push(("SELECT 1/0", vec![]));
        let r = pg.batch_unserialized(refused).await;
        assert!(is(&r, FAILED), "{write_tx:?}: {r:?}");
        let sum = format!("SELECT array_agg(t ORDER BY n) FROM {}.m", s.name);
        let row = s.admin.query_one(&sum, &[]).await.unwrap();
        assert_eq!(row.get::<_, Vec<String>>(0), ["20"; 3], "{write_tx:?}");
    }
}

const COUNT_ROWS: &str = "INSERT INTO m(n, t) \
    SELECT count(*), '1' FROM m, pg_sleep(0.05) RETURNING n";

#[tokio::test]
async fn writes_with_a_name_in_common_follow_each_other_and_no_other_write() {
    for write_tx in [WriteTx::SingleSync, WriteTx::Pipeline] {
        let Some(s) = schema().await else { return };
        let pg = s.pg(Direct(s.config()), write_tx);
        let holder = connect(&s.config()).await;
        let w1 = format!(
            "BEGIN; SELECT pg_advisory_xact_lock({}::bigint)",
            s.lock_key
        );
        holder.batch_execute(&w1).await.unwrap();
        // The first five beside an older Worker's catalogue write, then alone.
        for from in [0, 5] {
            let names = [["a", "b"], ["b", "a"], ["c", "b"], ["b", "c"], ["b", "b"]];
            let adds = names
                .iter()
                .map(|names| pg.query_locking("m", names, COUNT_ROWS, &[]));
            let mut seen = Vec::new();
            for added in futures_util::future::join_all(adds).await {
                seen.push(added.unwrap()[0][0].clone());
            }
            seen.sort_by_key(|n| format!("{n:?}"));
            let each = [0, 1, 2, 3, 4].map(|n| int(from + n));
            assert_eq!(seen, each, "{write_tx:?}");
            assert_eq!(pg.exec_unserialized(COUNT, &[int(0)]).await.unwrap(), 1);
            holder.batch_execute("ROLLBACK").await.unwrap();
        }

        // One that waits for a row holds up its names, and nothing else.
        const ROW: &str = "INSERT INTO m(n, t) VALUES (100, '1') RETURNING n";
        holder.batch_execute("BEGIN").await.unwrap();
        holder.batch_execute(ROW).await.unwrap();
        let mut open = Box::pin(pg.query_locking("m", &["a", "b"], ROW, &[]));
        let held = tokio::time::timeout(Duration::from_millis(300), &mut open).await;
        assert!(held.is_err(), "{write_tx:?}: {held:?}");
        let other = pg.query_locking("m", &["c"], COUNT_ROWS, &[]).await;
        assert_eq!(other.unwrap(), [[int(10)]], "{write_tx:?}");
        assert_eq!(pg.exec(COUNT, &[int(0)]).await.unwrap(), 1);
        let mut same = Box::pin(pg.query_locking("m", &["b"], COUNT_ROWS, &[]));
        let held = tokio::time::timeout(Duration::from_millis(300), &mut same).await;
        assert!(held.is_err(), "{write_tx:?}: {held:?}");
        holder.batch_execute("ROLLBACK").await.unwrap();
        assert_eq!(open.await.unwrap(), [[int(100)]], "{write_tx:?}");
        assert_eq!(same.await.unwrap(), [[int(12)]], "{write_tx:?}");

        // A write of the table under W1, as an older Worker sends it.
        let row = format!("{w1}; INSERT INTO m(n, t) VALUES (13, '1')");
        holder.batch_execute(&row).await.unwrap();
        let mut waiting = Box::pin(pg.query_locking("m", &["a"], COUNT_ROWS, &[]));
        let held = tokio::time::timeout(Duration::from_millis(300), &mut waiting).await;
        assert!(held.is_err(), "{write_tx:?}: {held:?}");
        holder.batch_execute("COMMIT").await.unwrap();
        assert_eq!(waiting.await.unwrap(), [[int(14)]], "{write_tx:?}");

        const TAKEN: &str = "INSERT INTO m(n, t) VALUES (0, '1') RETURNING n";
        let locking = pg
            .query_locking("m", &["a"], TAKEN, &[])
            .await
            .map(|_| vec![]);
        let alone = pg.exec_unserialized(TAKEN, &[]).await.map(|n| vec![n]);
        for r in [locking, alone] {
            assert!(is(&r, "pg: constraint violation"), "{write_tx:?}: {r:?}");
        }
        let update = format!("{w1}; UPDATE m SET t = t");
        holder.batch_execute(&update).await.unwrap();
        let r = pg.query_locking("m", &["a"], COUNT_ROWS, &[]).await;
        assert!(is(&r.map(|_| vec![]), "pg: overloaded"), "{write_tx:?}");
        assert_eq!(s.count("m").await, 15);

        let mut left = Box::pin(pg.query_locking("m", &["a"], COUNT_ROWS, &[]));
        let held = tokio::time::timeout(Duration::from_millis(300), &mut left).await;
        assert!(held.is_err(), "{write_tx:?}: {held:?}");
        drop(left);
        holder.batch_execute("ROLLBACK").await.unwrap();
        pg.query_locking("m", &["a"], COUNT_ROWS, &[])
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn type_and_syntax_errors_are_statement_failed_and_leave_no_rows() {
    let Some(s) = schema().await else { return };
    let pg = s.pg(Direct(s.config()), WriteTx::SingleSync);
    let bad_type = (
        "INSERT INTO m(n) VALUES (?1)",
        vec![SqlValue::Text("x".into())],
    );
    let r = pg.batch(vec![insert(1), bad_type]).await;
    assert!(is(&r, FAILED), "{r:?}");
    let r = pg.batch(vec![insert(2), ("SELECT 1 +", vec![])]).await;
    assert!(is(&r, FAILED), "{r:?}");
    let r = pg
        .batch(vec![
            insert(3),
            ("SELECT no_such_function(?1)", vec![int(1)]),
        ])
        .await;
    assert!(is(&r, FAILED), "{r:?}");
    assert_eq!(s.count("m").await, 0);
}

#[tokio::test]
async fn a_deferred_constraint_failure_at_commit_is_statement_failed() {
    let Some(s) = schema().await else { return };
    for write_tx in [WriteTx::SingleSync, WriteTx::Pipeline] {
        let pg = s.pg(Direct(s.config()), write_tx);
        let dup = "INSERT INTO d(n) VALUES (?1)";
        let r = pg
            .batch(vec![(dup, vec![int(1)]), (dup, vec![int(1)]), insert(1)])
            .await;
        assert!(is(&r, FAILED), "{write_tx:?}: {r:?}");
        assert_eq!(s.count("d").await, 0);
        assert_eq!(s.count("m").await, 0);
    }
}

#[tokio::test]
async fn an_error_the_proxy_makes_up_after_forwarding_is_statement_failed() {
    let Some(s) = schema().await else { return };
    let (proxy, pg) = proxied(&s, Fault::LostAfterForward).await;
    let r = pg.batch(vec![insert(1)]).await;
    assert!(is(&r, FAILED), "{r:?}");
    assert_eq!(proxy.trace.lock().unwrap().single_syncs, 1);
    assert_eq!(
        s.count("m").await,
        1,
        "the write committed: never a refusal"
    );
}

#[tokio::test]
async fn a_cut_after_forwarding_is_statement_failed() {
    let Some(s) = schema().await else { return };
    let (_proxy, pg) = proxied(&s, Fault::CutAfterForward).await;
    let r = pg.batch(vec![insert(1)]).await;
    assert!(is(&r, FAILED), "{r:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(s.count("m").await <= 1);
}

#[tokio::test]
async fn a_58000_before_any_reply_is_statement_failed_until_proven_earlier() {
    let Some(s) = schema().await else { return };
    let (proxy, pg) = proxied(&s, Fault::Refuse58000).await;
    let r = pg.batch(vec![insert(1)]).await;
    // Until the message-mode pool probe shows Hyperdrive sends 58000
    // before forwarding, it may hide a committed write.
    assert!(is(&r, FAILED), "{r:?}");
    assert_eq!(proxy.trace.lock().unwrap().rollbacks, 1);
    assert_eq!(s.count("m").await, 0);
}

#[tokio::test]
async fn a_missing_command_complete_is_an_unknown_outcome() {
    let Some(s) = schema().await else { return };
    let (_proxy, pg) = proxied(&s, Fault::DropOneComplete).await;
    let r = pg.batch(vec![insert(1), insert(2)]).await;
    assert!(is(&r, FAILED), "{r:?}");
    assert_eq!(s.count("m").await, 2);
}

#[tokio::test]
async fn a_commit_without_an_idle_session_is_an_unexpected_shape() {
    let Some(s) = schema().await else { return };
    let (_proxy, pg) = proxied(&s, Fault::StatusInTransaction).await;
    let r = pg.batch(vec![insert(1)]).await;
    assert!(is(&r, "pg: unexpected result shape"), "{r:?}");
}

#[tokio::test]
async fn a_reply_the_driver_cannot_parse_after_sending_still_ends_the_transaction() {
    let Some(s) = schema().await else { return };
    let (proxy, pg) = proxied(&s, Fault::BadDataRow).await;
    let r = pg
        .query("INSERT INTO m(n) VALUES (?1) RETURNING n", &[int(1)])
        .await;
    assert!(
        matches!(&r, Err(BridgeError::Sql(e)) if e == FAILED),
        "{r:?}"
    );
    {
        let trace = proxy.trace.lock().unwrap();
        assert_eq!(trace.rollbacks, 1, "ROLLBACK sent");
        assert_eq!(trace.rollbacks_done, 1, "and answered before the result");
    }
    assert_eq!(s.count("m").await, 1);
}

#[tokio::test]
async fn a_refusal_without_the_servers_failed_status_is_statement_failed() {
    let Some(s) = schema().await else { return };
    for fault in [Fault::ErrorThenClose, Fault::ErrorThenIdle] {
        let (_proxy, pg) = proxied(&s, fault).await;
        let r = pg.batch(vec![insert(1), (GUARD, vec![int(0)])]).await;
        assert!(is(&r, FAILED), "{fault:?}: {r:?}");
    }
    let (_proxy, pg) = proxied(&s, Fault::None).await;
    let r = pg.batch(vec![insert(1), (GUARD, vec![int(0)])]).await;
    assert!(matches!(r, Err(BridgeError::GuardFailed)), "{r:?}");
    assert_eq!(s.count("m").await, 0);
}

#[tokio::test]
async fn an_error_in_place_of_commit_is_statement_failed() {
    let Some(s) = schema().await else { return };
    let (_proxy, pg) = proxied(&s, Fault::RejectCommit).await;
    let r = pg.batch(vec![insert(1)]).await;
    assert!(is(&r, FAILED), "57014 at COMMIT is not an overload: {r:?}");
    assert_eq!(s.count("m").await, 1);
}

#[tokio::test]
async fn the_prelude_settings_hold_and_statement_timeout_is_per_statement() {
    let Some(s) = schema().await else { return };
    let mut config = s.config();
    let options = config.get_options().unwrap_or_default().to_owned();
    config.options(format!("{options} -c log_parameter_max_length_on_error=-1"));
    let pg = s.pg(Direct(config), WriteTx::SingleSync);
    let settings = "INSERT INTO tx_guard(ok) SELECT CASE WHEN \
        current_setting('statement_timeout') = '20s' AND current_setting('lock_timeout') = '2s' \
        AND current_setting('idle_in_transaction_session_timeout') = '5s' \
        AND current_setting('log_parameter_max_length_on_error') = '0' \
        AND current_setting('transaction_isolation') = 'read committed' \
        AND current_setting('transaction_read_only') = 'off' \
        AND EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted) \
        THEN 1 ELSE 0 END";
    assert_eq!(pg.batch(vec![(settings, vec![])]).await.unwrap(), [1]);
    // A later statement of the same Sync group runs under a timeout set by
    // an earlier one: each statement gets its own timer.
    let start = Instant::now();
    let r = pg
        .batch(vec![
            insert(1),
            (
                "SELECT set_config('statement_timeout', '200ms', true)",
                vec![],
            ),
            ("SELECT pg_sleep(3)", vec![]),
            insert(2),
        ])
        .await;
    assert!(is(&r, "pg: overloaded"), "57014 in a statement: {r:?}");
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(s.count("m").await, 0);
}

#[tokio::test]
async fn w1_is_released_at_the_error_before_rollback() {
    let Some(s) = schema().await else { return };
    let proxy = Proxy::start(&s.base, Delay::None, Fault::None).await;
    *proxy.hold_rollback.lock().unwrap() = true;
    let pg = s.pg(Direct(proxy.config(&s.config())), WriteTx::SingleSync);
    let held = proxy.held.clone();
    let release = proxy.release.clone();
    let other = connect(&s.config()).await;
    let key = s.lock_key;
    let probe = async {
        held.notified().await;
        let row = other
            .query_one("SELECT pg_try_advisory_lock($1::bigint)", &[&key])
            .await
            .unwrap();
        let acquired: bool = row.get(0);
        other
            .query_one("SELECT pg_advisory_unlock($1::bigint)", &[&key])
            .await
            .unwrap();
        release.notify_one();
        acquired
    };
    let (r, acquired) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(pg.batch(vec![insert(1), ("SELECT 1/0", vec![])]), probe)
    })
    .await
    .expect("the adapter sends ROLLBACK after the error");
    assert!(is(&r, FAILED), "22012: {r:?}");
    assert!(acquired, "another writer takes W1 before ROLLBACK");
    {
        let trace = proxy.trace.lock().unwrap();
        assert_eq!(
            (trace.rollbacks, trace.rollbacks_done),
            (1, 1),
            "ROLLBACK went and was answered"
        );
    }
    assert_eq!(s.count("m").await, 0);
}

#[tokio::test]
async fn a_write_without_the_prelude_is_refused_by_the_read_only_default() {
    let Some(s) = schema().await else { return };
    let role = unique("velmora_a1_ro");
    let password = {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        );
        format!(
            "{:016x}{:016x}",
            h.finish(),
            std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish()
        )
    };
    s.admin
        .batch_execute(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{password}'; ALTER ROLE {role} SET default_transaction_read_only = on;
             GRANT USAGE ON SCHEMA {schema} TO {role};
             GRANT SELECT, INSERT ON {schema}.m TO {role};",
            schema = s.name
        ))
        .await
        .unwrap();
    let mut config = s.config();
    config.user(&role).password(password.as_bytes());
    let bare = connect(&config).await;
    let e = bare
        .batch_execute("INSERT INTO m(n) VALUES (1)")
        .await
        .unwrap_err();
    assert_eq!(e.code().map(|c| c.code()), Some("25006"));
    let pg = s.pg(Direct(config), WriteTx::SingleSync);
    assert_eq!(pg.batch(vec![insert(2)]).await.unwrap(), [1]);
    assert_eq!(s.count("m").await, 1);
    drop(bare);
    s.admin
        .batch_execute(&format!(
            "REVOKE ALL ON {schema}.m FROM {role}; REVOKE USAGE ON SCHEMA {schema} FROM {role}; DROP ROLE {role}",
            schema = s.name
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn statements_may_end_in_a_comment_or_a_semicolon() {
    let Some(s) = schema().await else { return };
    let pg = s.pg(Direct(s.config()), WriteTx::SingleSync);
    let counts = pg
        .batch(vec![
            (
                "INSERT INTO m(n) VALUES (?1) -- a trailing comment",
                vec![int(1)],
            ),
            ("INSERT INTO m(n) VALUES (?1);", vec![int(2)]),
            (
                "INSERT INTO m(n) VALUES (?1) /* ?2 */ ; -- ?3",
                vec![int(3)],
            ),
            ("UPDATE m SET t = '?1 -- ' WHERE n = ?1", vec![int(3)]),
        ])
        .await
        .unwrap();
    assert_eq!(counts, [1, 1, 1, 1]);
    let row = s
        .admin
        .query_one(&format!("SELECT t FROM {}.m WHERE n = 3", s.name), &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "?1 -- ");
}

#[tokio::test]
async fn large_values_round_trip_in_one_request() {
    let Some(s) = schema().await else { return };
    let proxy = Proxy::start(&s.base, Delay::None, Fault::None).await;
    let pg = s.pg(Direct(proxy.config(&s.config())), WriteTx::SingleSync);
    let json: String = (0..)
        .map(|i| format!("{{\"p\":{i},\"e\":\"x_{i:08}\"}},"))
        .take_while({
            let mut len = 0;
            move |s: &String| {
                len += s.len();
                len < 1_999_000
            }
        })
        .collect();
    let blob: Vec<u8> = (0..2_000_000_u32).map(|i| (i * 7 % 251) as u8).collect();
    let counts = pg
        .batch(vec![(
            "INSERT INTO m(n, t, b) VALUES (?1, ?2, ?3)",
            vec![
                int(1),
                SqlValue::Text(json.clone()),
                SqlValue::Blob(blob.clone()),
            ],
        )])
        .await
        .unwrap();
    assert_eq!(counts, [1]);
    let row = s
        .admin
        .query_one(&format!("SELECT t, b FROM {}.m WHERE n = 1", s.name), &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), json);
    assert_eq!(row.get::<_, Vec<u8>>(1), blob);
    let stmts: Vec<(&'static str, Vec<SqlValue>)> = (10..15)
        .map(|n| {
            (
                "INSERT INTO m(n, b) VALUES (?1, ?2)",
                vec![int(n), SqlValue::Blob(blob.clone())],
            )
        })
        .collect();
    let sized = stmts.clone();
    let before = oversize_fallbacks();
    assert_eq!(pg.batch(stmts).await.unwrap(), [1; 5]);
    {
        let trace = proxy.trace.lock().unwrap();
        assert_eq!((trace.single_syncs, trace.syncs, trace.queries), (2, 2, 0));
        let expected = single_sync_request_bytes(Some(s.lock_key), &sized).unwrap();
        assert_eq!(trace.last_request_bytes, expected);
    }
    assert_eq!(oversize_fallbacks(), before);
    let stmts: Vec<(&'static str, Vec<SqlValue>)> = (20..29)
        .map(|n| {
            (
                "INSERT INTO m(n, b) VALUES (?1, ?2)",
                vec![int(n), SqlValue::Blob(blob.clone())],
            )
        })
        .collect();
    assert!(single_sync_request_bytes(Some(s.lock_key), &stmts).unwrap() > MAX_SINGLE_SYNC_BYTES);
    assert_eq!(pg.batch(stmts).await.unwrap(), [1; 9]);
    assert_eq!(oversize_fallbacks(), before + 1);
    {
        let trace = proxy.trace.lock().unwrap();
        assert_eq!(trace.single_syncs, 2, "not sent as one request");
        assert_eq!(trace.syncs, 2 + 9, "one Sync per statement");
    }
    assert_eq!(s.count("m").await, 15);
}

#[tokio::test]
async fn write_query_rows_keep_their_binary_types() {
    let Some(s) = schema().await else { return };
    let pg = s.pg(Direct(s.config()), WriteTx::SingleSync);
    let rows = pg
        .query(
            "INSERT INTO m(n, t, b) VALUES (?1, ?2, ?3) \
             RETURNING n, t, b, 1::int2, 2::int4, true, 5.00::numeric, 'v'::varchar, 'n'::name, NULL::text",
            &[int(9), SqlValue::Text("1".into()), SqlValue::Blob(vec![0, 255])],
        )
        .await
        .unwrap();
    assert_eq!(
        rows,
        [vec![
            int(9),
            SqlValue::Text("1".into()),
            SqlValue::Blob(vec![0, 255]),
            int(1),
            int(2),
            int(1),
            int(5),
            SqlValue::Text("v".into()),
            SqlValue::Text("n".into()),
            SqlValue::Null,
        ]]
    );
    s.admin
        .batch_execute(&format!("CREATE TYPE {}.mood AS ENUM ('ok')", s.name))
        .await
        .unwrap();
    let proxy = Proxy::start(&s.base, Delay::None, Fault::None).await;
    let pg = s.pg(Direct(proxy.config(&s.config())), WriteTx::SingleSync);
    let r = pg
        .query(
            "INSERT INTO m(n) VALUES (?1) RETURNING 'ok'::mood",
            &[int(10)],
        )
        .await;
    assert!(
        matches!(&r, Err(BridgeError::Sql(e)) if e == "pg: unexpected result shape"),
        "{r:?}"
    );
    let n = pg
        .exec(
            "INSERT INTO m(n) VALUES (?1) RETURNING 'ok'::mood",
            &[int(11)],
        )
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        proxy.trace.lock().unwrap().named_parses,
        0,
        "no type lookup"
    );
    assert_eq!(s.count("m").await, 3);
}

#[cfg(feature = "pg-test-unlocked")]
#[tokio::test]
async fn the_unlocked_negative_control_has_five_prelude_statements() {
    let Some(s) = schema().await else { return };
    let pg = s
        .pg(Direct(s.config()), WriteTx::SingleSync)
        .without_write_lock_for_test();
    assert_eq!(pg.batch(vec![insert(1), insert(2)]).await.unwrap(), [1, 1]);
    assert_eq!(s.count("m").await, 2);
}
