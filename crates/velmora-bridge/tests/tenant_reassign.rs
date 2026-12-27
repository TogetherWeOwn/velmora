mod service_support;

use std::rc::Rc;

use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::reassign::{self, read_owner_change, SEQ_KEY};
use velmora_bridge::recovery::OWNER_CHANGE_PREFIX;
use velmora_bridge::replay::{ReplayCursor, ReplayLimits};
use velmora_bridge::testkit::TestSql;
use velmora_bridge::*;

const TOKEN: &str = "admin-token-fixture-admin-token-fixture";
const FILES: &str = "member-files";
const OTHER: &str = "admin-other";
const K1: &str = "AKIDMOVES00000000001";
const K2: &str = "AKIDSTAYS00000000002";

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
fn admin_req(method: Method, target: &str, body: Option<&Value>) -> Req {
    let mut headers = vec![("authorization".to_string(), format!("Bearer {TOKEN}"))];
    let body = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
    if !body.is_empty() {
        headers.push(("content-type".to_string(), "application/json".to_string()));
        headers.push(("content-length".to_string(), body.len().to_string()));
    }
    Req {
        method,
        target: target.to_string(),
        headers,
        body,
    }
}

#[expect(clippy::disallowed_types)]
async fn assign(rig: &Rig, tenant: &str, body: Value) -> Resp {
    rig.send(admin_req(
        Method::Post,
        &format!("/_admin/tenants/{tenant}/assign"),
        Some(&body),
    ))
    .await
}

#[expect(clippy::disallowed_types)]
fn json_of(resp: &Resp) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

async fn tenant(rig: &Rig, external_ref: &str) -> String {
    let b = &rig.bridge;
    match velmora_bridge::tenancy::create_tenant(
        &b.catalog,
        &b.safety,
        &b.kek,
        external_ref,
        None,
        rig.now(),
    )
    .await
    .unwrap()
    {
        TenantCreate::Created(t) | TenantCreate::Existing(t) => t.id,
        other => panic!("tenant not created: {other:?}"),
    }
}

fn rows(rig: &Rig, sql: &str, params: &[SqlValue]) -> Vec<Row> {
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_query_now(sql, params)
        .unwrap()
}

fn text_of(v: &SqlValue) -> String {
    match v {
        SqlValue::Text(t) => t.clone(),
        other => panic!("expected text, got {other:?}"),
    }
}

fn int_of(v: &SqlValue) -> i64 {
    match v {
        SqlValue::Int(n) => *n,
        other => panic!("expected an integer, got {other:?}"),
    }
}

fn owner(rig: &Rig, bucket: &str) -> String {
    text_of(
        &rows(
            rig,
            "SELECT owner FROM buckets WHERE name = ?1",
            &[SqlValue::Text(bucket.into())],
        )[0][0],
    )
}

fn principal(rig: &Rig, akid: &str) -> String {
    text_of(
        &rows(
            rig,
            "SELECT principal FROM access_keys WHERE access_key_id = ?1",
            &[SqlValue::Text(akid.into())],
        )[0][0],
    )
}

fn grants(rig: &Rig) -> Vec<String> {
    rows(
        rig,
        "SELECT g.access_key_id, b.name FROM grants g JOIN buckets b ON b.id = g.bucket_id \
         ORDER BY 1, 2",
        &[],
    )
    .iter()
    .map(|r| format!("{}:{}", text_of(&r[0]), text_of(&r[1])))
    .collect()
}

fn crossing(rig: &Rig) -> i64 {
    int_of(
        &rows(
            rig,
            "SELECT COUNT(*) FROM grants g JOIN buckets b ON b.id = g.bucket_id \
             JOIN access_keys k ON k.access_key_id = g.access_key_id WHERE b.owner <> k.principal",
            &[],
        )[0][0],
    )
}

fn seq(rig: &Rig) -> i64 {
    rows(
        rig,
        "SELECT v FROM meta WHERE k = ?1",
        &[SqlValue::Text(SEQ_KEY.into())],
    )
    .first()
    .map_or(0, |r| int_of(&r[0]))
}

fn records(rig: &Rig) -> Vec<String> {
    rig.bridge
        .safety
        .keys()
        .into_iter()
        .filter(|k| k.starts_with(OWNER_CHANGE_PREFIX))
        .collect()
}

async fn record_states(rig: &Rig) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for name in records(rig) {
        let r = read_owner_change(&rig.bridge.safety, &rig.bridge.kek, &name)
            .await
            .unwrap()
            .unwrap();
        out.push((r.owner().to_owned(), r.withdrawn()));
    }
    out
}

fn ownership(rig: &Rig) -> String {
    let mut out = String::new();
    for r in rows(rig, "SELECT name, owner FROM buckets ORDER BY name", &[]) {
        out.push_str(&format!("b {} {}\n", text_of(&r[0]), text_of(&r[1])));
    }
    for r in rows(
        rig,
        "SELECT access_key_id, principal FROM access_keys ORDER BY access_key_id",
        &[],
    ) {
        out.push_str(&format!("k {} {}\n", text_of(&r[0]), text_of(&r[1])));
    }
    for g in grants(rig) {
        out.push_str(&format!("g {g}\n"));
    }
    out
}

async fn replay(rig: &Rig, limits: ReplayLimits) -> u32 {
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut owner_changes = 0;
    let mut calls = 0;
    while let Some(at) = cursor {
        calls += 1;
        assert!(calls < 10_000, "the replay does not end");
        let mut step = rig
            .in_replay(rig.bridge.replay_step_within(at, limits))
            .await
            .unwrap();
        assert!(step.unreadable.is_empty(), "{step:?}");
        owner_changes += step.owner_changes;
        cursor = step.next.take();
    }
    owner_changes
}

fn as_before(rig: &Rig) {
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_script(
            "UPDATE buckets SET owner = 'admin'; UPDATE access_keys SET principal = 'admin'; \
             DELETE FROM meta WHERE k LIKE 'owner_change%';",
        )
        .unwrap();
}

fn record_puts(rig: &Rig) -> usize {
    rig.bridge
        .safety
        .puts
        .borrow()
        .iter()
        .filter(|(k, _)| k.starts_with(OWNER_CHANGE_PREFIX))
        .count()
}

async fn race<F: std::future::Future>(both: F) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(120), both)
        .await
        .expect("a call of the race never reached its gate")
}

/// Every index node of a PostgreSQL plan reads by a condition: a scan
/// of a whole index has none.
fn bounded_plan(plan: &str) -> std::result::Result<(), String> {
    if plan.contains("Seq Scan") || plan.contains("Disabled: true") {
        return Err("sequential scan".into());
    }
    let lines: Vec<&str> = plan.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("Index Scan") && !line.contains("Index Only Scan") {
            continue;
        }
        let depth = line.len() - line.trim_start().len();
        let cond = lines[i + 1..]
            .iter()
            .take_while(|l| {
                let d = l.len() - l.trim_start().len();
                d > depth && !l.trim_start().starts_with("->")
            })
            .any(|l| l.contains("Index Cond:"));
        if !cond {
            return Err(format!("index node without a condition: {}", line.trim()));
        }
    }
    Ok(())
}

#[test]
fn the_plan_check_refuses_an_index_scan_without_a_condition() {
    let whole = "Index Scan using grants_pkey on grants  (cost=0.15..60.00 rows=1000 width=38)\n  Filter: (bucket_id = $1)";
    assert!(bounded_plan(whole).is_err());
    let point = "Index Scan using grants_pkey on grants  (cost=0.15..8.17 rows=1 width=38)\n  Index Cond: (access_key_id = $1)";
    assert!(bounded_plan(point).is_ok());
    let nested = "Nested Loop\n  ->  Index Only Scan using a on t\n        Index Cond: (k = $1)\n  ->  Bitmap Heap Scan on g\n        ->  Bitmap Index Scan on g_pkey\n              Index Cond: (x = $1)";
    assert!(bounded_plan(nested).is_ok());
    assert!(bounded_plan("Seq Scan on meta").is_err());
}

fn names(marks: Vec<(String, UnixMs)>) -> Vec<String> {
    marks.into_iter().map(|(n, _)| n).collect()
}

fn rolled_back(rig: &Rig, counter: Option<i64>) {
    as_before(rig);
    let db = &rig.bridge.catalog.sql.inner;
    match counter {
        Some(c) => db
            .fixture_script(&format!(
                "UPDATE rollback_stamp SET counter = {c} WHERE id = 1"
            ))
            .unwrap(),
        None => db.fixture_script("DELETE FROM rollback_stamp").unwrap(),
    }
}

fn stamp_counter(rig: &Rig) -> Option<i64> {
    rows(rig, "SELECT counter FROM rollback_stamp WHERE id = 1", &[])
        .first()
        .map(|r| int_of(&r[0]))
}

fn voids(rig: &Rig) -> i64 {
    int_of(
        &rows(
            rig,
            "SELECT COUNT(*) FROM meta WHERE k LIKE 'owner_change_void:%'",
            &[],
        )[0][0],
    )
}

fn before_next_put(rig: &Rig, script: &'static str) {
    let bridge = Rc::clone(&rig.bridge);
    rig.bridge
        .safety
        .before_put
        .replace(Some(Box::new(move |_| {
            bridge.catalog.sql.inner.fixture_script(script).unwrap();
        })));
}

struct World {
    rig: Rig,
    tenant: String,
    k1: Signer,
    k2: Signer,
}

async fn world() -> World {
    let rig = rig_selected();
    let tenant = tenant(&rig, "ws-member").await;
    let files = rig.bucket(FILES, true).await;
    let other = rig.bucket(OTHER, true).await;
    let k1 = rig.key(K1, secret(), KeyStatus::Active).await;
    let k2 = rig.key(K2, secret(), KeyStatus::Active).await;
    rig.grant(K1, &files, Perm::Rw).await;
    rig.grant(K2, &files, Perm::Rw).await;
    rig.grant(K2, &other, Perm::Rw).await;
    rig.put(&k1, FILES, "doc", b"member data").await.expect(200);
    World {
        rig,
        tenant,
        k1,
        k2,
    }
}

#[expect(clippy::disallowed_types)]
fn move_files() -> Value {
    json!({ "buckets": [FILES], "keys": [K1] })
}

#[tokio::test(flavor = "current_thread")]
async fn assign_moves_buckets_and_keys_and_no_grant_crosses_owners() {
    let w = world().await;
    let rig = &w.rig;
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(
        json_of(&r),
        json!({ "tenant": w.tenant, "buckets": [FILES], "keys": [K1], "drop_other_grants": false })
    );
    assert_eq!(owner(rig, FILES), w.tenant);
    assert_eq!(owner(rig, OTHER), "admin");
    assert_eq!(principal(rig, K1), w.tenant);
    assert_eq!(principal(rig, K2), "admin");
    assert_eq!(
        grants(rig),
        [format!("{K1}:{FILES}"), format!("{K2}:{OTHER}")]
    );
    assert_eq!(crossing(rig), 0);

    let got = rig
        .call(&w.k1, Method::Get, &path(FILES, "doc"), &[], &[], b"")
        .await;
    assert_eq!(got.expect(200).body, b"member data");
    let refused = rig
        .call(&w.k2, Method::Get, &path(FILES, "doc"), &[], &[], b"")
        .await;
    assert_eq!(refused.status, 404, "{}", refused.text());
    rig.call(&w.k2, Method::Get, &path(OTHER, ""), &[], &[], b"")
        .await
        .expect(200);

    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(voids(rig), 0);
    assert_eq!(seq(rig), rig.now().0);
}

#[tokio::test(flavor = "current_thread")]
async fn the_s3_path_costs_the_same_round_trips_after_a_move() {
    let w = world().await;
    let rig = &w.rig;
    let trips = |req: Req| async move {
        let before = rig.round_trips();
        let resp = rig.send(req).await;
        (resp.status, rig.round_trips() - before)
    };
    let head = |s: &Signer, bucket: &str| {
        s.sign(
            rig.now(),
            Method::Head,
            &format!("/{bucket}"),
            &[],
            &[],
            Vec::new(),
        )
    };
    let get = |s: &Signer, bucket: &str| {
        s.sign(
            rig.now(),
            Method::Get,
            &path(bucket, "doc"),
            &[],
            &[],
            Vec::new(),
        )
    };
    let head_before = trips(head(&w.k1, FILES)).await;
    trips(get(&w.k1, FILES)).await;
    let get_before = trips(get(&w.k1, FILES)).await;
    assert_eq!(head_before, (200, 1));
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    assert_eq!(trips(head(&w.k1, FILES)).await, head_before);
    assert_eq!(trips(get(&w.k1, FILES)).await, get_before);
    assert_eq!(trips(head(&w.k2, FILES)).await.1, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_moved_key_with_a_grant_on_a_bucket_that_stays_is_refused() {
    let w = world().await;
    let rig = &w.rig;
    let other = rig
        .bridge
        .catalog
        .bucket_by_name(OTHER)
        .await
        .unwrap()
        .unwrap();
    rig.grant(K1, &other, Perm::Ro).await;
    let before = ownership(rig);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 409, "{}", r.text());
    let v = json_of(&r);
    assert_eq!(v["error"], "CrossOwnerGrantRefused");
    assert_eq!(
        v["grants"],
        json!([{ "access_key_id": K1, "bucket": OTHER }])
    );
    assert_eq!(ownership(rig), before);
    assert!(records(rig).is_empty());
    assert_eq!(seq(rig), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn drop_other_grants_removes_the_grants_that_would_cross() {
    let w = world().await;
    let rig = &w.rig;
    let other = rig
        .bridge
        .catalog
        .bucket_by_name(OTHER)
        .await
        .unwrap()
        .unwrap();
    rig.grant(K1, &other, Perm::Ro).await;
    let r = assign(
        rig,
        &w.tenant,
        json!({ "buckets": [FILES], "keys": [K1], "drop_other_grants": true }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(json_of(&r)["drop_other_grants"], true);
    assert_eq!(
        grants(rig),
        [format!("{K1}:{FILES}"), format!("{K2}:{OTHER}")]
    );
    assert_eq!(crossing(rig), 0);
    rig.call(&w.k1, Method::Get, &path(FILES, "doc"), &[], &[], b"")
        .await
        .expect(200);
    let r = rig
        .call(&w.k1, Method::Get, &path(OTHER, ""), &[], &[], b"")
        .await;
    assert_eq!(r.status, 404, "{}", r.text());
}

#[tokio::test(flavor = "current_thread")]
async fn the_same_request_again_gives_the_same_answer_and_writes_nothing() {
    let w = world().await;
    let rig = &w.rig;
    let first = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(first.status, 200, "{}", first.text());
    let (state, recorded, committed) = (ownership(rig), records(rig), seq(rig));
    rig.bridge.clock.advance_ms(1000);
    let puts = record_puts(rig);
    let again = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(
        (again.status, again.body.clone()),
        (first.status, first.body.clone())
    );
    assert_eq!(ownership(rig), state);
    assert_eq!(records(rig), recorded);
    assert_eq!(record_puts(rig), puts, "no record was stored");
    assert_eq!(seq(rig), committed);
    let reordered = assign(
        rig,
        &w.tenant,
        json!({ "keys": [K1, K1], "buckets": [FILES, FILES] }),
    )
    .await;
    assert_eq!(reordered.body, first.body);
    assert_eq!(records(rig), recorded);
}

#[tokio::test(flavor = "current_thread")]
async fn a_call_whose_commit_failed_is_repeated_onto_its_own_record() {
    let w = world().await;
    let rig = &w.rig;
    let before = ownership(rig);
    rig.bridge.catalog.sql.fail_batches.set(1);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 500, "{}", r.text());
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(ownership(rig), before);
    let recorded = records(rig);

    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(owner(rig, FILES), w.tenant);
    assert_eq!(records(rig), recorded);
}

#[tokio::test(flavor = "current_thread")]
async fn a_commit_whose_answer_was_lost_is_found_done_by_the_retry() {
    let w = world().await;
    let rig = &w.rig;
    rig.bridge
        .catalog
        .sql
        .lose_batch_matching
        .set(Some("UPDATE buckets SET owner"));
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 500, "{}", r.text());
    assert_eq!(owner(rig, FILES), w.tenant);
    let recorded = records(rig);
    assert_eq!(recorded.len(), 1);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(records(rig), recorded);
}

#[tokio::test(flavor = "current_thread")]
async fn a_reassignment_back_to_admin_undoes_one() {
    let w = world().await;
    let rig = &w.rig;
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, "admin", move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(principal(rig, K1), "admin");
    rig.call(&w.k1, Method::Get, &path(FILES, "doc"), &[], &[], b"")
        .await
        .expect(200);
    assert_eq!(records(rig).len(), 2);
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn requests_that_name_nothing_or_are_malformed_change_nothing() {
    let w = world().await;
    let rig = &w.rig;
    let before = ownership(rig);
    let code = |r: &Resp| {
        (
            r.status,
            json_of(r)["error"].as_str().unwrap_or("").to_owned(),
        )
    };
    let cases: Vec<(String, Value, (u16, &str))> = vec![
        (
            "t_00000000000000ff".into(),
            move_files(),
            (404, "NoSuchTenant"),
        ),
        (
            "t_0000000000000000".into(),
            move_files(),
            (404, "NoSuchTenant"),
        ),
        ("T_ABC".into(), move_files(), (404, "NoSuchTenant")),
        (w.tenant.clone(), json!({}), (400, "InvalidArgument")),
        (
            w.tenant.clone(),
            json!({ "buckets": [], "keys": [] }),
            (400, "InvalidArgument"),
        ),
        (
            w.tenant.clone(),
            json!({ "buckets": ["nope"] }),
            (404, "NoSuchBucket"),
        ),
        (
            w.tenant.clone(),
            json!({ "keys": ["AKIDNOSUCHKEY0000001"] }),
            (404, "NoSuchAccessKey"),
        ),
        (
            w.tenant.clone(),
            json!({ "keys": ["bad/id"] }),
            (404, "NoSuchAccessKey"),
        ),
        (
            w.tenant.clone(),
            json!({ "buckets": [FILES], "extra": 1 }),
            (400, "MalformedJSON"),
        ),
        (
            w.tenant.clone(),
            json!({ "buckets": [FILES], "drop_other_grants": "yes" }),
            (400, "MalformedJSON"),
        ),
        (
            w.tenant.clone(),
            json!({ "buckets": (0..33).map(|i| format!("b{i}")).collect::<Vec<_>>() }),
            (400, "InvalidArgument"),
        ),
    ];
    for (tenant, body, want) in cases {
        let r = assign(rig, &tenant, body.clone()).await;
        assert_eq!(code(&r), (want.0, want.1.to_owned()), "{tenant} {body}");
    }
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_script(&format!(
            "UPDATE tenants SET state = 'suspended', suspension_mode = 'read_only' WHERE id = '{}'",
            w.tenant
        ))
        .unwrap();
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(code(&r), (409, "TenantNotActive".to_owned()));
    let r = rig
        .send(admin_req(
            Method::Get,
            &format!("/_admin/tenants/{}/assign", w.tenant),
            None,
        ))
        .await;
    assert_eq!(r.status, 405);
    let mut unauth = admin_req(
        Method::Post,
        &format!("/_admin/tenants/{}/assign", w.tenant),
        Some(&move_files()),
    );
    unauth.headers.retain(|(n, _)| n != "authorization");
    assert!(matches!(rig.send(unauth).await.status, 401 | 403));
    assert_eq!(ownership(rig), before);
    assert!(records(rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn no_reassignment_is_accepted_under_maintenance_or_during_a_replay() {
    let mut cfg = config(Vec::new());
    cfg.maintenance = velmora_bridge::config::Maintenance::Restore;
    let rig = rig_with_selected(NoNntp, cfg);
    let t = tenant(&rig, "ws-maint").await;
    rig.bucket(FILES, true).await;
    let r = assign(&rig, &t, json!({ "buckets": [FILES] })).await;
    assert_eq!(r.status, 503, "{}", r.text());

    let w = world().await;
    arm_restore_fixture(&w.rig);
    let r = assign(&w.rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 503, "{}", r.text());
    assert!(records(&w.rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_minted_across_a_reassignment_gets_no_crossing_grant() {
    let w = world().await;
    let rig = &w.rig;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_exec_matching.set(Some("INSERT INTO access_keys"));
    let mint = rig.send(admin_req(
        Method::Post,
        "/_admin/keys",
        Some(&json!({ "buckets": [FILES], "perm": "rw" })),
    ));
    let around = async {
        while sql.stall_exec_matching.get().is_some() {
            tokio::task::yield_now().await;
        }
        let r = assign(rig, &w.tenant, move_files()).await;
        sql.selected_exec.release();
        tokio::task::yield_now().await;
        r
    };
    let (minted, moved) = race(futures_util::future::join(mint, around)).await;
    assert_eq!(moved.status, 200, "{}", moved.text());
    assert_eq!(minted.status, 409, "{}", minted.text());
    assert_eq!(json_of(&minted)["error"], "CrossOwnerGrantRefused");
    assert_eq!(crossing(rig), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_grant_minted_after_the_checks_is_removed_by_the_commit() {
    let w = world().await;
    let rig = &w.rig;
    let files = rig
        .bridge
        .catalog
        .bucket_by_name(FILES)
        .await
        .unwrap()
        .unwrap();
    let late = rig
        .key("AKIDLATEMINT00000003", secret(), KeyStatus::Active)
        .await;
    let script: &'static str = Box::leak(
        format!(
            "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES ('{}', '{}', 'rw')",
            late.akid,
            files.id.as_str()
        )
        .into_boxed_str(),
    );
    before_next_put(rig, script);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(crossing(rig), 0);
    assert_eq!(
        grants(rig),
        [format!("{K1}:{FILES}"), format!("{K2}:{OTHER}")]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_crossing_grant_that_appears_after_the_checks_refuses_and_withdraws() {
    let w = world().await;
    let rig = &w.rig;
    let other = rig
        .bridge
        .catalog
        .bucket_by_name(OTHER)
        .await
        .unwrap()
        .unwrap();
    let script: &'static str = Box::leak(
        format!(
            "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES ('{K1}', '{}', 'ro')",
            other.id.as_str()
        )
        .into_boxed_str(),
    );
    before_next_put(rig, script);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 409, "{}", r.text());
    assert_eq!(json_of(&r)["error"], "CrossOwnerGrantRefused");
    assert_eq!(
        json_of(&r)["grants"],
        json!([{ "access_key_id": K1, "bucket": OTHER }])
    );
    assert_eq!(crossing(rig), 0);
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(principal(rig, K1), "admin");
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), true)]);
    let refused = ownership(rig);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 0);
    assert_eq!(ownership(rig), refused);
}

#[tokio::test(flavor = "current_thread")]
async fn an_object_that_goes_after_the_checks_moves_nothing() {
    for gone in ["bucket", "key"] {
        let w = world().await;
        let rig = &w.rig;
        let empty = rig.bucket("empty-one", true).await;
        let spare = rig
            .key("AKIDSPARE00000000004", secret(), KeyStatus::Active)
            .await;
        rig.grant(&spare.akid, &empty, Perm::Rw).await;
        let script: &'static str = Box::leak(
            match gone {
                "bucket" => format!(
                    "DELETE FROM grants WHERE bucket_id = '{0}'; DELETE FROM buckets WHERE id = '{0}'",
                    empty.id.as_str()
                ),
                _ => format!(
                    "DELETE FROM grants WHERE access_key_id = '{0}'; \
                     DELETE FROM access_keys WHERE access_key_id = '{0}'",
                    spare.akid
                ),
            }
            .into_boxed_str(),
        );
        before_next_put(rig, script);
        let r = assign(
            rig,
            &w.tenant,
            json!({ "buckets": [FILES, "empty-one"], "keys": [K1, spare.akid] }),
        )
        .await;
        let want = if gone == "bucket" {
            "NoSuchBucket"
        } else {
            "NoSuchAccessKey"
        };
        assert_eq!(
            (r.status, json_of(&r)["error"].clone()),
            (404, json!(want)),
            "{gone}"
        );
        assert_eq!(owner(rig, FILES), "admin", "{gone}");
        assert_eq!(principal(rig, K1), "admin", "{gone}");
        assert_eq!(
            record_states(rig).await,
            [(w.tenant.clone(), true)],
            "{gone}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_starts_after_the_checks_refuses_the_commit() {
    let w = world().await;
    let rig = &w.rig;
    let arm = rig.bridge.catalog.sql.inner.fixture(
        include_str!("../../../workers/s3-bridge/ops/restore-arm.sql"),
        "INSERT INTO restore_state(id,state,since_ms,started_at) VALUES (1,'replaying',-1,0) \
             ON CONFLICT(id) DO UPDATE SET state = 'replaying', finished_at = NULL",
    );
    before_next_put(rig, arm);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 503, "{}", r.text());
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(seq(rig), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn owner_changes_commit_in_the_order_of_their_records() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_batch_key.set(Some(SEQ_KEY));
    let first = assign(rig, &w.tenant, json!({ "buckets": [FILES] }));
    let other = async {
        while sql.stall_batch_key.get().is_some() {
            tokio::task::yield_now().await;
        }
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &second, json!({ "buckets": [FILES] })).await;
        sql.selected_batch.release();
        tokio::task::yield_now().await;
        r
    };
    let (a, b) = race(futures_util::future::join(first, other)).await;
    assert_eq!(
        (a.status, b.status),
        (200, 200),
        "{} {}",
        a.text(),
        b.text()
    );
    assert_eq!(owner(rig, FILES), w.tenant);
    let committed = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(ownership(rig), committed);
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_committed_by_a_repeated_call_is_not_withdrawn() {
    let w = world().await;
    let rig = &w.rig;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_batch_key.set(Some(SEQ_KEY));
    let first = assign(rig, &w.tenant, move_files());
    let again = async {
        while sql.stall_batch_key.get().is_some() {
            tokio::task::yield_now().await;
        }
        let r = assign(rig, &w.tenant, move_files()).await;
        sql.selected_batch.release();
        tokio::task::yield_now().await;
        r
    };
    let (a, b) = race(futures_util::future::join(first, again)).await;
    assert_eq!(
        (a.status, b.status),
        (200, 200),
        "{} {}",
        a.text(),
        b.text()
    );
    assert_eq!(a.body, b.body);
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    let committed = ownership(rig);
    as_before(rig);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 1);
    assert_eq!(ownership(rig), committed);
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_already_done_withdraws_a_failed_one_above_it() {
    let w = world().await;
    let rig = &w.rig;
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    rig.bridge.clock.advance_ms(1000);
    rig.bridge.catalog.sql.fail_batches.set(1);
    assert_eq!(assign(rig, "admin", move_files()).await.status, 500);
    assert_eq!(owner(rig, FILES), w.tenant);
    rig.bridge.clock.advance_ms(1000);
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    assert_eq!(
        record_states(rig).await,
        [(w.tenant.clone(), false), ("admin".to_owned(), true)]
    );
    let committed = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(ownership(rig), committed);
}

#[tokio::test(flavor = "current_thread")]
async fn a_retry_goes_above_a_failed_call_made_after_its_first_one() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    rig.bridge.clock.advance_ms(1000);
    rig.bridge.catalog.sql.fail_batches.set(1);
    assert_eq!(assign(rig, &second, move_files()).await.status, 500);
    rig.bridge.clock.advance_ms(1000);
    let bridge = Rc::clone(&rig.bridge);
    rig.bridge
        .safety
        .before_put
        .replace(Some(Box::new(move |_| {
            let again = Rc::clone(&bridge);
            bridge.safety.before_put.replace(Some(Box::new(move |_| {
                again.catalog.sql.fail_batches.set(1);
            })));
        })));
    assert_eq!(assign(rig, "admin", move_files()).await.status, 500);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &second, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(
        record_states(rig).await,
        [
            (w.tenant.clone(), false),
            (second.clone(), true),
            ("admin".to_owned(), true),
            (second.clone(), false)
        ]
    );
    assert_eq!(owner(rig, FILES), second);
    let committed = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(ownership(rig), committed);
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_retry_withdraws_the_record_of_the_failed_call() {
    for refusal in ["grant", "revoked"] {
        let w = world().await;
        let rig = &w.rig;
        rig.bridge.catalog.sql.fail_batches.set(1);
        assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 500);
        let want = if refusal == "grant" {
            let other = rig
                .bridge
                .catalog
                .bucket_by_name(OTHER)
                .await
                .unwrap()
                .unwrap();
            rig.grant(K1, &other, Perm::Ro).await;
            (409, "CrossOwnerGrantRefused")
        } else {
            rig.bridge
                .catalog
                .delete_access_keys(&[K1.to_owned()], UnixMs(1))
                .await
                .unwrap();
            (404, "NoSuchAccessKey")
        };
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &w.tenant, move_files()).await;
        assert_eq!(
            (r.status, json_of(&r)["error"].clone()),
            (want.0, json!(want.1)),
            "{refusal}"
        );
        assert_eq!(
            record_states(rig).await,
            [(w.tenant.clone(), true)],
            "{refusal}"
        );
        let catalogue = ownership(rig);
        assert_eq!(replay(rig, ReplayLimits::default()).await, 0, "{refusal}");
        assert_eq!(ownership(rig), catalogue, "{refusal}");
        as_before(rig);
        assert_eq!(replay(rig, ReplayLimits::default()).await, 0, "{refusal}");
        assert_eq!(owner(rig, FILES), "admin", "{refusal}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_over_a_catalogue_that_holds_the_moves_keeps_later_grants() {
    let w = world().await;
    let rig = &w.rig;
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    rig.bridge.clock.advance_ms(1000);
    assert_eq!(assign(rig, "admin", move_files()).await.status, 200);
    let files = rig
        .bridge
        .catalog
        .bucket_by_name(FILES)
        .await
        .unwrap()
        .unwrap();
    rig.grant(K2, &files, Perm::Rw).await;
    let catalogue = ownership(rig);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 0);
    assert_eq!(ownership(rig), catalogue);
    rig.call(&w.k2, Method::Get, &path(FILES, "doc"), &[], &[], b"")
        .await
        .expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn a_withdrawal_that_could_not_be_stored_is_finished_by_the_next_call() {
    let w = world().await;
    let rig = &w.rig;
    let other = rig
        .bridge
        .catalog
        .bucket_by_name(OTHER)
        .await
        .unwrap()
        .unwrap();
    let script: &'static str = Box::leak(
        format!(
            "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES ('{K1}', '{}', 'ro')",
            other.id.as_str()
        )
        .into_boxed_str(),
    );
    let bridge = Rc::clone(&rig.bridge);
    rig.bridge
        .safety
        .before_put
        .replace(Some(Box::new(move |_| {
            bridge.catalog.sql.inner.fixture_script(script).unwrap();
            let again = Rc::clone(&bridge);
            bridge.safety.before_put.replace(Some(Box::new(move |_| {
                again.safety.fail_put.set(true);
            })));
        })));
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 500, "{}", r.text());
    rig.bridge.safety.fail_put.set(false);
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(voids(rig), 1);
    let catalogue = ownership(rig);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 0);
    assert_eq!(ownership(rig), catalogue);

    rig.bridge.clock.advance_ms(1000);
    let r = assign(
        rig,
        &w.tenant,
        json!({ "buckets": [OTHER], "drop_other_grants": true }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(voids(rig), 0);
    assert_eq!(
        record_states(rig).await,
        [(w.tenant.clone(), true), (w.tenant.clone(), false)]
    );
    let committed = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(ownership(rig), committed);
}

#[tokio::test(flavor = "current_thread")]
async fn a_withdrawal_cut_short_below_the_last_commit_is_finished() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    let safety = &rig.bridge.safety;
    *safety.hold_put_prefix.borrow_mut() =
        Some(format!("{OWNER_CHANGE_PREFIX}{:016}_", rig.now().0));
    let first = assign(rig, &w.tenant, move_files());
    let other = async {
        while !safety.held.get() {
            tokio::task::yield_now().await;
        }
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
        let bridge = Rc::clone(&rig.bridge);
        safety.before_put.replace(Some(Box::new(move |_| {
            bridge.safety.fail_put.set(true);
        })));
        *safety.hold_put_prefix.borrow_mut() = None;
        r
    };
    let (a, b) = race(futures_util::future::join(first, other)).await;
    safety.fail_put.set(false);
    assert_eq!(
        (a.status, b.status),
        (500, 200),
        "{} {}",
        a.text(),
        b.text()
    );
    assert_eq!(voids(rig), 1);
    assert_eq!(
        record_states(rig).await,
        [(w.tenant.clone(), false), (second.clone(), false)]
    );

    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(voids(rig), 0);
    assert_eq!(
        record_states(rig).await,
        [(w.tenant.clone(), true), (second.clone(), false)]
    );
    let committed = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(ownership(rig), committed);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_applies_a_staged_move_makes_the_call_answer_done() {
    let w = world().await;
    let rig = &w.rig;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_batch_key.set(Some(SEQ_KEY));
    let call = assign(rig, &w.tenant, move_files());
    let restore = async {
        while sql.stall_batch_key.get().is_some() {
            tokio::task::yield_now().await;
        }
        arm_restore_fixture(rig);
        let applied = replay(rig, ReplayLimits::default()).await;
        sql.selected_batch.release();
        tokio::task::yield_now().await;
        applied
    };
    let (r, applied) = race(futures_util::future::join(call, restore)).await;
    assert_eq!(applied, 1);
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(owner(rig, FILES), w.tenant);
    assert_eq!(principal(rig, K1), w.tenant);
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_that_begins_before_the_commit_is_left_the_record() {
    let w = world().await;
    let rig = &w.rig;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_batch_key.set(Some(SEQ_KEY));
    let call = assign(rig, &w.tenant, move_files());
    let restore = async {
        while sql.stall_batch_key.get().is_some() {
            tokio::task::yield_now().await;
        }
        arm_restore_fixture(rig);
        sql.selected_batch.release();
        tokio::task::yield_now().await;
    };
    let (r, ()) = race(futures_util::future::join(call, restore)).await;
    assert_eq!(r.status, 503, "{}", r.text());
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(seq(rig), 0, "nothing raised during the replay");
    assert_eq!(replay(rig, ReplayLimits::default()).await, 1);
    assert_eq!(owner(rig, FILES), w.tenant);
    let done = rows(
        rig,
        "UPDATE restore_state SET state = 'complete' RETURNING id",
        &[],
    );
    assert_eq!(done.len(), 1);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_settle_and_a_replay_batch_exclude_each_other() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let first =
        reassign::OwnerChangeRecorded::for_test(5, &w.tenant, &[files.id.as_str()], &[K1], false);
    assert_eq!(
        cat.owner_change_settle(&first, rig.now(), None)
            .await
            .unwrap(),
        Some(false)
    );
    assert_eq!(
        names(cat.owner_change_voids("", 10).await.unwrap()),
        [first.name().to_owned()]
    );
    assert!(!rig
        .in_replay(cat.replay_owner_change(UnixMs(0), &first))
        .await
        .unwrap());
    assert_eq!(owner(rig, FILES), "admin");
    cat.owner_change_void_done(first.name()).await.unwrap();
    assert!(cat.owner_change_voids("", 10).await.unwrap().is_empty());

    let later =
        reassign::OwnerChangeRecorded::for_test(7, &w.tenant, &[files.id.as_str()], &[K1], false);
    assert!(rig
        .in_replay(cat.replay_owner_change(UnixMs(0), &later))
        .await
        .unwrap());
    assert_eq!(owner(rig, FILES), w.tenant);
    assert_eq!(
        cat.owner_change_settle(&later, rig.now(), None)
            .await
            .unwrap(),
        Some(true)
    );
    assert!(cat.owner_change_voids("", 10).await.unwrap().is_empty());
    assert_eq!(seq(rig), 7);
}

#[tokio::test(flavor = "current_thread")]
async fn a_bucket_name_outside_the_rules_is_refused_before_any_query() {
    let w = world().await;
    let rig = &w.rig;
    for name in ["a\u{0}b-files", "UPPER", "ab", "with.dot"] {
        let trips = rig.round_trips();
        let r = assign(rig, &w.tenant, json!({ "buckets": [name] })).await;
        assert_eq!(
            (r.status, json_of(&r)["error"].clone()),
            (400, json!("InvalidArgument")),
            "{name:?}"
        );
        assert_eq!(rig.round_trips() - trips, 1, "{name:?}");
    }
    assert!(records(rig).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_record_below_a_concurrent_commit_is_withdrawn_by_the_next_call() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    let safety = &rig.bridge.safety;
    *safety.hold_put_prefix.borrow_mut() =
        Some(format!("{OWNER_CHANGE_PREFIX}{:016}_", rig.now().0));
    let first = assign(rig, &w.tenant, move_files());
    let other = async {
        while !safety.held.get() {
            tokio::task::yield_now().await;
        }
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
        rig.bridge.catalog.sql.fail_batches.set(1);
        *safety.hold_put_prefix.borrow_mut() = None;
        r
    };
    let (a, b) = race(futures_util::future::join(first, other)).await;
    assert_eq!(
        (a.status, b.status),
        (500, 200),
        "{} {}",
        a.text(),
        b.text()
    );
    assert_eq!(voids(rig), 1);
    rig.bridge
        .catalog
        .delete_access_keys(&[K1.to_owned()], UnixMs(1))
        .await
        .unwrap();
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 404, "{}", r.text());
    assert_eq!(voids(rig), 0);
    assert_eq!(
        record_states(rig).await,
        [(w.tenant.clone(), true), (second.clone(), false)]
    );
    assert_eq!(owner(rig, FILES), "admin");
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(
        owner(rig, FILES),
        "admin",
        "a rebuild applied a move the catalogue refused"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_mark_without_its_record_is_kept_until_no_call_can_still_store_it() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let lost = reassign::OwnerChangeRecorded::for_test(
        rig.now().0 + 3 * reassign::ORPHAN_MARK_MS,
        &w.tenant,
        &[files.id.as_str()],
        &[K1],
        false,
    );
    cat.owner_change_register(&lost, rig.now()).await.unwrap();
    assert_eq!(voids(rig), 1);
    let r = assign(rig, &w.tenant, json!({ "buckets": [OTHER] })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(voids(rig), 1, "the put may still land");
    rig.bridge.clock.advance_ms(reassign::ORPHAN_MARK_MS + 1000);
    let r = assign(rig, "admin", json!({ "buckets": [OTHER] })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(voids(rig), 0);
    assert!(seq(rig) >= lost.seq());
    assert_eq!(cat.assign_owner(&lost, None).await.unwrap(), Guard::Lost);
}

#[tokio::test(flavor = "current_thread")]
async fn a_call_on_a_rolled_back_catalogue_withdraws_nothing() {
    let w = world().await;
    let rig = &w.rig;
    let before = stamp_counter(rig);
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    assert_ne!(stamp_counter(rig), before, "the commit raised the stamp");
    let committed = ownership(rig);
    rolled_back(rig, before);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, json!({ "keys": ["AKIDNOSUCH0000000003"] })).await;
    assert_eq!(r.status, 503, "{}", r.text());
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(
        ownership(rig),
        committed,
        "the replay lost a committed move"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_batches_of_a_call_are_held_to_the_stamp_it_checked() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    rig.bridge.raise_stamp().await.unwrap();
    let counter = stamp_counter(rig).map(|c| c as u64);
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let change = reassign::OwnerChangeRecorded::for_test(
        rig.now().0,
        &w.tenant,
        &[files.id.as_str()],
        &[K1],
        false,
    );
    let ahead = counter.map(|c| c + 1);
    assert_eq!(cat.assign_owner(&change, ahead).await.unwrap(), Guard::Lost);
    assert_eq!(
        cat.owner_change_settle(&change, rig.now(), ahead)
            .await
            .unwrap(),
        None
    );
    assert_eq!(seq(rig), 0);
    assert_eq!(voids(rig), 0);
    assert_eq!(
        cat.assign_owner(&change, counter).await.unwrap(),
        Guard::Applied(())
    );
    assert_eq!(owner(rig, FILES), w.tenant);
}

#[tokio::test(flavor = "current_thread")]
async fn rev_assign_after_rollback_withdraws_a_committed_move() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    let before = stamp_counter(rig);
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    rolled_back(rig, before);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
    assert_eq!(r.status, 503, "{}", r.text());
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(owner(rig, FILES), w.tenant, "the committed move is lost");
}

#[tokio::test(flavor = "current_thread")]
async fn rev_failed_call_below_a_concurrent_commit_is_applied_by_a_rebuild() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    let safety = &rig.bridge.safety;
    *safety.hold_put_prefix.borrow_mut() =
        Some(format!("{OWNER_CHANGE_PREFIX}{:016}_", rig.now().0));
    let first = assign(rig, &w.tenant, move_files());
    let other = async {
        while !safety.held.get() {
            tokio::task::yield_now().await;
        }
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
        rig.bridge.catalog.sql.fail_batches.set(1);
        *safety.hold_put_prefix.borrow_mut() = None;
        r
    };
    let (a, b) = race(futures_util::future::join(first, other)).await;
    assert_eq!((a.status, b.status), (500, 200));
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(
        record_states(rig).await,
        [(w.tenant.clone(), true), (second.clone(), false)]
    );
    let catalogue = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(
        ownership(rig),
        catalogue,
        "a rebuild applies a move never committed"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn marks_of_withdrawn_or_unreadable_records_are_let_go() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let other = rig
        .bridge
        .catalog
        .bucket_by_name(OTHER)
        .await
        .unwrap()
        .unwrap();
    let script: &'static str = Box::leak(
        format!(
            "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES ('{K1}', '{}', 'ro')",
            other.id.as_str()
        )
        .into_boxed_str(),
    );
    before_next_put(rig, script);
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 409);
    let withdrawn = records(rig).remove(0);
    let w_rec = read_owner_change(&rig.bridge.safety, &rig.bridge.kek, &withdrawn)
        .await
        .unwrap()
        .unwrap();
    assert!(w_rec.withdrawn());
    cat.owner_change_register(&w_rec, rig.now()).await.unwrap();
    let garbled = reassign::OwnerChangeRecorded::for_test(
        rig.now().0 + 7,
        &w.tenant,
        &[files.id.as_str()],
        &[K1],
        false,
    );
    let junk = b"not a sealed record".to_vec();
    let sha: [u8; 32] = sha256(&junk);
    rig.bridge
        .safety
        .put(
            garbled.name(),
            junk,
            &BlobMeta {
                bucket: &BucketId::new("-"),
                extent: &ExtentId::new("-"),
                cipher_sha256: &sha,
            },
        )
        .await
        .unwrap();
    cat.owner_change_register(&garbled, rig.now())
        .await
        .unwrap();
    assert_eq!(voids(rig), 2);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(
        rig,
        &w.tenant,
        json!({ "buckets": [OTHER], "drop_other_grants": true }),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(
        names(cat.owner_change_voids("", 10).await.unwrap()),
        [garbled.name().to_owned()]
    );
    as_before(rig);
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut unreadable = Vec::new();
    while let Some(at) = cursor {
        let mut step = rig.in_replay(rig.bridge.replay_step(at)).await.unwrap();
        unreadable.append(&mut step.unreadable);
        cursor = step.next.take();
    }
    assert_eq!(unreadable, [garbled.name().to_owned()]);
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(owner(rig, OTHER), w.tenant);
}

#[tokio::test(flavor = "current_thread")]
async fn rev3_retry_200_after_a_failed_raise_is_not_covered() {
    let w = world().await;
    let rig = &w.rig;
    let before = stamp_counter(rig);
    *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("rs/".into());
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 503, "{}", r.text());
    *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let committed = ownership(rig);
    rolled_back(rig, before);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, json!({ "keys": ["AKIDNOSUCH0000000003"] })).await;
    assert_eq!(r.status, 503, "{}", r.text());
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(
        ownership(rig),
        committed,
        "the replay lost an acknowledged move"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn rev3_concurrent_same_request_200_is_not_covered() {
    let w = world().await;
    let rig = &w.rig;
    let before = stamp_counter(rig);
    let sql = &rig.bridge.catalog.sql;
    sql.stall_batch_key.set(Some(SEQ_KEY));
    let first = assign(rig, &w.tenant, move_files());
    let again = async {
        while sql.stall_batch_key.get().is_some() {
            tokio::task::yield_now().await;
        }
        *rig.bridge.safety.fail_put_prefix.borrow_mut() = Some("rs/".into());
        let r = assign(rig, &w.tenant, move_files()).await;
        *rig.bridge.safety.fail_put_prefix.borrow_mut() = None;
        sql.selected_batch.release();
        tokio::task::yield_now().await;
        r
    };
    let (a, b) = race(futures_util::future::join(first, again)).await;
    assert_eq!(
        (a.status, b.status),
        (200, 503),
        "{} {}",
        a.text(),
        b.text()
    );
    let committed = ownership(rig);
    rolled_back(rig, before);
    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, json!({ "keys": ["AKIDNOSUCH0000000003"] })).await;
    assert_eq!(r.status, 503, "{}", r.text());
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(
        ownership(rig),
        committed,
        "the replay lost an acknowledged move"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn forgetting_a_mark_is_held_to_the_replay_and_the_stamp() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let lost = reassign::OwnerChangeRecorded::for_test(
        rig.now().0 + 3 * reassign::ORPHAN_MARK_MS,
        &w.tenant,
        &[files.id.as_str()],
        &[K1],
        false,
    );
    cat.owner_change_register(&lost, rig.now()).await.unwrap();
    rig.bridge.raise_stamp().await.unwrap();
    let counter = stamp_counter(rig).map(|c| c as u64);
    let ahead = counter.map(|c| c + 1);
    cat.owner_change_forget(lost.name(), ahead).await.unwrap();
    assert_eq!((seq(rig), voids(rig)), (0, 1), "below the stamp");
    arm_restore_fixture(rig);
    cat.owner_change_forget(lost.name(), counter).await.unwrap();
    assert_eq!((seq(rig), voids(rig)), (0, 1), "during a replay");
    rows(
        rig,
        "UPDATE restore_state SET state = 'complete' RETURNING id",
        &[],
    );
    cat.owner_change_forget(lost.name(), counter).await.unwrap();
    assert_eq!((seq(rig), voids(rig)), (lost.seq(), 0));
}

#[tokio::test(flavor = "current_thread")]
async fn owner_changes_between_the_checks_are_seen() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let other = cat.bucket_by_name(OTHER).await.unwrap().unwrap();
    let (first, second) = if files.id.as_str() < other.id.as_str() {
        (FILES, OTHER)
    } else {
        (OTHER, FILES)
    };
    let db = &cat.sql.inner;
    db.fixture_script(&format!(
        "UPDATE buckets SET owner = '{}' WHERE name = '{first}'",
        w.tenant
    ))
    .unwrap();
    let script = format!(
        "UPDATE buckets SET owner = 'admin' WHERE name = '{first}'; \
         UPDATE buckets SET owner = '{t}' WHERE name = '{second}'; \
         INSERT INTO meta(k, v) VALUES ('{SEQ_KEY}', 2) ON CONFLICT(k) DO UPDATE SET v = 2;",
        t = w.tenant
    );
    *cat.sql.before_matching.borrow_mut() = Some(("FROM buckets WHERE name = ?1", 3, script));
    let r = assign(rig, &w.tenant, json!({ "buckets": [FILES, OTHER] })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(
        cat.sql.before_matching.borrow().is_none(),
        "the commits ran"
    );
    assert_eq!(
        (owner(rig, FILES), owner(rig, OTHER)),
        (w.tenant.clone(), w.tenant.clone())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_owner_change_is_reported_even_when_a_later_one_fails() {
    let w = world().await;
    let rig = &w.rig;
    let second = tenant(rig, "ws-second").await;
    assert_eq!(
        assign(rig, &w.tenant, json!({ "buckets": [FILES] }))
            .await
            .status,
        200
    );
    rig.bridge.clock.advance_ms(1000);
    assert_eq!(
        assign(rig, &second, json!({ "buckets": [OTHER] }))
            .await
            .status,
        200
    );
    let valid = records(rig);
    let (seq, _) = reassign::parse_record_name(&valid[0]).unwrap();
    let junk_name = format!(
        "{OWNER_CHANGE_PREFIX}{:016}_{}_{}",
        seq - 1,
        "0".repeat(24),
        "0".repeat(16)
    );
    let junk = b"not a sealed record".to_vec();
    let sha: [u8; 32] = sha256(&junk);
    rig.bridge
        .safety
        .put(
            &junk_name,
            junk,
            &BlobMeta {
                bucket: &BucketId::new("-"),
                extent: &ExtentId::new("-"),
                cipher_sha256: &sha,
            },
        )
        .await
        .unwrap();
    as_before(rig);
    rig.bridge
        .catalog
        .sql
        .lose_batch_matching
        .set(Some("UPDATE buckets SET owner"));
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut unreadable = Vec::new();
    let mut failures = 0;
    while let Some(at) = cursor.clone() {
        match rig.in_replay(rig.bridge.replay_step(at)).await {
            Ok(mut step) => {
                unreadable.append(&mut step.unreadable);
                cursor = step.next.take();
            }
            Err(_) => {
                failures += 1;
                assert!(failures < 5, "the replay keeps failing");
            }
        }
    }
    assert_eq!(failures, 1);
    assert_eq!(unreadable, [junk_name]);
    assert_eq!(
        (owner(rig, FILES), owner(rig, OTHER)),
        (w.tenant.clone(), second)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_applies_owner_changes_after_the_generations() {
    for rebuild in [false, true] {
        let w = world().await;
        let rig = &w.rig;
        let second = tenant(rig, "ws-second").await;
        rig.put(&w.k2, OTHER, "x", b"x").await.expect(200);
        assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
        rig.bridge.clock.advance_ms(1000);
        rig.put(&w.k1, FILES, "later", b"later").await.expect(200);
        rig.bridge.clock.advance_ms(1000);
        assert_eq!(assign(rig, "admin", move_files()).await.status, 200);
        rig.bridge.clock.advance_ms(1000);
        assert_eq!(
            assign(rig, &second, json!({ "buckets": [FILES], "keys": [K1] }))
                .await
                .status,
            200
        );
        rig.bridge.clock.advance_ms(1000);
        assert_eq!(
            assign(rig, &w.tenant, json!({ "buckets": [OTHER] }))
                .await
                .status,
            200
        );
        let owners = (owner(rig, FILES), owner(rig, OTHER));
        assert_eq!(owners, (second.clone(), w.tenant.clone()));
        let principals = (principal(rig, K1), principal(rig, K2));

        if rebuild {
            rig.bridge
                .catalog
                .sql
                .inner
                .fixture_script(
                    "DELETE FROM generation_extents; DELETE FROM outbox; DELETE FROM key_floors; \
                     DELETE FROM verifications; DELETE FROM articles; DELETE FROM gc; \
                     DELETE FROM objects; DELETE FROM extents; DELETE FROM generations; \
                     DELETE FROM grants; DELETE FROM buckets; \
                     DELETE FROM meta WHERE k LIKE 'owner_change%';",
                )
                .unwrap();
            assert_eq!(rig.count("buckets"), 0);
        } else {
            as_before(rig);
        }
        let limits = ReplayLimits {
            records: 1,
            extents: 1,
        };
        assert_eq!(replay(rig, limits).await, 4, "rebuild {rebuild}");
        assert_eq!(
            (owner(rig, FILES), owner(rig, OTHER)),
            owners,
            "rebuild {rebuild}"
        );
        assert_eq!((principal(rig, K1), principal(rig, K2)), principals);
        assert_eq!(crossing(rig), 0);
        let last = records(rig).last().cloned().unwrap();
        let replayed = read_owner_change(&rig.bridge.safety, &rig.bridge.kek, &last)
            .await
            .unwrap()
            .unwrap();
        assert!(seq(rig) >= replayed.seq());
        let settled = ownership(rig);
        replay(rig, ReplayLimits::default()).await;
        assert_eq!(ownership(rig), settled);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_record_whose_commit_never_came_is_applied_by_a_replay() {
    let w = world().await;
    let rig = &w.rig;
    rig.bridge.catalog.sql.fail_batches.set(1);
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 500);
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(voids(rig), 1);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 1);
    assert_eq!(voids(rig), 0);
    assert_eq!(owner(rig, FILES), w.tenant);
    assert_eq!(principal(rig, K1), w.tenant);
    assert_eq!(crossing(rig), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_replay_with_the_route_limits_reapplies_owner_changes() {
    let w = world().await;
    let rig = &w.rig;
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    as_before(rig);
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut seen = 0;
    while let Some(at) = cursor {
        let mut step = rig.in_replay(rig.bridge.replay_step(at)).await.unwrap();
        seen += step.owner_changes;
        cursor = step.next.take();
    }
    assert_eq!(seen, 1);
    assert_eq!(owner(rig, FILES), w.tenant);
}

#[tokio::test(flavor = "current_thread")]
async fn every_statement_reads_by_an_index() {
    let rig = rig_selected();
    let db = &rig.bridge.catalog.sql.inner;
    for (sql, kinds) in velmora_bridge::sql::reassign_statements() {
        let pg_only = sql.contains("GREATEST");
        let sqlite_only = sql.contains("MAX(meta.v");
        if TestSql::postgres_selected() {
            if sqlite_only {
                continue;
            }
            #[cfg(feature = "testkit-pg")]
            {
                let client = db.postgres().unwrap().client().await.unwrap();
                client
                    .batch_execute("SET enable_seqscan = off")
                    .await
                    .unwrap();
                let explain = format!(
                    "EXPLAIN (GENERIC_PLAN) {}",
                    velmora_bridge::pg::normalize_statement(sql).unwrap()
                );
                // The text protocol: a generic plan takes no parameters.
                let plan: Vec<String> = client
                    .simple_query(&explain)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter_map(|m| match m {
                        tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_owned),
                        _ => None,
                    })
                    .collect();
                client.batch_execute("RESET enable_seqscan").await.unwrap();
                let plan = plan.join("\n");
                eprintln!("{sql}\n{plan}\n");
                if let Err(why) = bounded_plan(&plan) {
                    panic!("{sql}\n{why}\n{plan}");
                }
            }
        } else {
            if pg_only {
                continue;
            }
            let params: Vec<SqlValue> = kinds
                .bytes()
                .map(|k| match k {
                    b'I' => SqlValue::Int(0),
                    _ => SqlValue::Text("x".into()),
                })
                .collect();
            let plan = db
                .fixture_query(&format!("EXPLAIN QUERY PLAN {sql}"), &params)
                .await
                .unwrap();
            eprintln!("{sql}");
            for row in plan {
                let SqlValue::Text(step) = &row[3] else {
                    panic!("unexpected {row:?}")
                };
                eprintln!("  {step}");
                assert!(
                    !step.starts_with("SCAN ") || step == "SCAN CONSTANT ROW",
                    "{sql}\n{step}"
                );
            }
        }
    }
}
