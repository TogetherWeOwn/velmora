//! `POST /_admin/tenants/<t>/assign`: buckets and keys move to another
//! owner, with the owner change record first and one catalogue
//! transaction; no grant crosses owners after it; the same request
//! again changes nothing; a replay of the records gives every moved
//! object the owner it has in the catalogue.
//!
//! Every test runs on the catalogue the environment selects: SQLite, or
//! PostgreSQL with `VELMORA_TEST_PG_URL`.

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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

async fn assign(rig: &Rig, tenant: &str, body: Value) -> Resp {
    rig.send(admin_req(
        Method::Post,
        &format!("/_admin/tenants/{tenant}/assign"),
        Some(&body),
    ))
    .await
}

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

/// Every grant, as `key:bucket name`.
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

/// Grant rows whose key's principal is not the bucket's owner.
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

/// The owner change records, in name order.
fn records(rig: &Rig) -> Vec<String> {
    rig.bridge
        .safety
        .keys()
        .into_iter()
        .filter(|k| k.starts_with(OWNER_CHANGE_PREFIX))
        .collect()
}

/// `(owner, withdrawn)` of each record, in name order.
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

/// What the catalogue says about ownership and grants.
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

/// Replays every record to the end.
async fn replay(rig: &Rig, limits: ReplayLimits) -> u32 {
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut owner_changes = 0;
    let mut calls = 0;
    while let Some(at) = cursor {
        calls += 1;
        assert!(calls < 10_000, "the replay does not end");
        let mut step = rig.bridge.replay_step_within(at, limits).await.unwrap();
        assert!(step.unreadable.is_empty(), "{step:?}");
        owner_changes += step.owner_changes;
        cursor = step.next.take();
    }
    owner_changes
}

/// A catalogue loaded from an export made before the reassignments:
/// every owner and principal is `admin` again, and it has no owner
/// change sequence number, commit log or withdrawal mark yet.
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

/// Puts of owner change records so far (the stamp object a call raises
/// is no record).
fn record_puts(rig: &Rig) -> usize {
    rig.bridge
        .safety
        .puts
        .borrow()
        .iter()
        .filter(|(k, _)| k.starts_with(OWNER_CHANGE_PREFIX))
        .count()
}

/// Runs the two halves of a race; fails instead of hanging when a call
/// never reaches the gate the other half waits for.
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

/// A database restored to before the last call: the catalogue as it
/// was then (owners, owner change rows) and the rollback stamp counter
/// it had, while the stamp objects in `SAFETY` stay.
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

/// Unfinished withdrawals the catalogue holds marks for.
fn voids(rig: &Rig) -> i64 {
    int_of(
        &rows(
            rig,
            "SELECT COUNT(*) FROM meta WHERE k LIKE 'owner_change_void:%'",
            &[],
        )[0][0],
    )
}

/// Runs `script` on the catalogue at the start of the next put of the
/// safety store: between the checks of a call and its transaction.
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

/// Two admin buckets; `K1` (which moves) holds `rw` on `FILES`, `K2`
/// (which stays) holds `rw` on both. One object in `FILES`.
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

fn move_files() -> Value {
    json!({ "buckets": [FILES], "keys": [K1] })
}

// ---------------------------------------------------------------------------
// The call
// ---------------------------------------------------------------------------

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
    // The old owner's key that stays lost its grant on the moved bucket.
    assert_eq!(
        grants(rig),
        [format!("{K1}:{FILES}"), format!("{K2}:{OTHER}")]
    );
    assert_eq!(crossing(rig), 0);

    // The moved key reads on; the old owner's key gets the answer of a
    // bucket it has no grant on.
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

    // One record, before the catalogue: it names the new owner. Its
    // mark went with the commit.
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
    // The first read of an object also records that it was read; the
    // second is the steady cost.
    trips(get(&w.k1, FILES)).await;
    let get_before = trips(get(&w.k1, FILES)).await;
    assert_eq!(head_before, (200, 3));
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    assert_eq!(trips(head(&w.k1, FILES)).await, head_before);
    assert_eq!(trips(get(&w.k1, FILES)).await, get_before);
    // The key that stayed is refused at authentication, as before.
    assert_eq!(trips(head(&w.k2, FILES)).await.1, 3);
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
    // Refused before anything was written.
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
    // The same set in another order is the same request.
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
    // The record stands; the catalogue is as it was.
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(ownership(rig), before);
    let recorded = records(rig);

    rig.bridge.clock.advance_ms(1000);
    let r = assign(rig, &w.tenant, move_files()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(owner(rig, FILES), w.tenant);
    // The retry committed the record of the first call: no second one.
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
    // Not active: suspended tenants take nothing.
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
    // Other methods, and no bearer.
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

// ---------------------------------------------------------------------------
// What commits around a call
// ---------------------------------------------------------------------------

/// Key minting checks the owner, then writes each grant with the
/// statement that checks it again. A reassignment that commits between
/// the two leaves the new key without the grant, never with one across
/// owners.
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
        // The stalled call sees the release on its next poll.
        tokio::task::yield_now().await;
        r
    };
    let (minted, moved) = race(futures_util::future::join(mint, around)).await;
    assert_eq!(moved.status, 200, "{}", moved.text());
    assert_eq!(minted.status, 409, "{}", minted.text());
    assert_eq!(json_of(&minted)["error"], "CrossOwnerGrantRefused");
    assert_eq!(crossing(rig), 0);
}

/// A grant of a key of the old owner that commits after the checks of
/// a call and before its transaction is removed by the transaction.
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

/// A grant on a bucket that stays, given to a moved key between the
/// checks and the transaction, refuses the transaction. The call answers
/// as if it had been there first, and its record is withdrawn: a replay
/// does not move anything for it.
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
    // The replay applies nothing of it.
    let refused = ownership(rig);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 0);
    assert_eq!(ownership(rig), refused);
}

/// A bucket deleted, or a key revoked, between the checks and the
/// transaction: nothing moves, and the record is withdrawn.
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

/// A replay that starts between the checks and the transaction refuses
/// it: the catalogue takes no write while records are replayed.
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
    // The withdrawal is refused as well: the record stays for the replay.
    assert_eq!(record_states(rig).await, [(w.tenant.clone(), false)]);
    assert_eq!(seq(rig), 0);
}

/// Two calls that move one bucket to two tenants at once: the one whose
/// record is older commits last, so it commits again above the other,
/// and a replay ends where the catalogue did.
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
        // Later, and committed while the first call waits.
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &second, json!({ "buckets": [FILES] })).await;
        sql.selected_batch.release();
        // The stalled call sees the release on its next poll.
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
    // The first call committed last.
    assert_eq!(owner(rig, FILES), w.tenant);
    let committed = ownership(rig);
    as_before(rig);
    replay(rig, ReplayLimits::default()).await;
    assert_eq!(ownership(rig), committed);
}

/// A second call of the same request commits the record the first one
/// stored while the first waits; the first then finds it committed and
/// leaves it standing.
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
        // The stalled call sees the release on its next poll.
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

/// A call that finds its result already in the catalogue withdraws a
/// record of a failed call that stands above the last commit, and
/// stores none of its own: otherwise a replay would end on the failed
/// one.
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

/// A retry reuses its pending record only while it is the newest: with
/// a later failed call above it (which withdrew the first record), the
/// retry withdraws that one too and stores a record above both; a
/// replay ends on the retry.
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
    // This call withdraws the record above, then its own commit fails:
    // the batch after its own record's put.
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

// ---------------------------------------------------------------------------
// No replay applies a move the catalogue refused
// ---------------------------------------------------------------------------

/// A call fails before the catalogue answers; a grant then makes the
/// same request a refusal. The refused retry withdraws the first call's
/// record: a replay moves nothing.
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
        // A rebuild from the records alone does not apply it either.
        as_before(rig);
        assert_eq!(replay(rig, ReplayLimits::default()).await, 0, "{refusal}");
        assert_eq!(owner(rig, FILES), "admin", "{refusal}");
    }
}

/// A replay over a catalogue that holds the moves already (a
/// point-in-time restore after them) applies none of them again, so a
/// grant made after a move stays.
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

/// The withdrawal of a refused record cannot be stored: the catalogue
/// keeps a mark of it, and the next call finishes it before anything
/// else. A replay applies nothing of it in between either: the
/// sequence number was raised past it.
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
    // The record's put adds a crossing grant (the transaction refuses);
    // the put of its withdrawal fails.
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

    // Another request: it finishes the withdrawal first.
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

/// A record stored after another call committed above it is refused,
/// and its withdrawal fails: it sits below the last commit, where no
/// listing of pending records reaches it. The mark in the catalogue
/// does: the next call finishes it, and a rebuild does not apply it.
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
        // Later, and committed while the first call's record waits.
        rig.bridge.clock.advance_ms(1000);
        let r = assign(rig, &second, json!({ "buckets": [OTHER] })).await;
        // The first call's withdrawal put fails.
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

/// A replay that begins after a call stored its record and before its
/// transaction applies the record: the call then finds it committed and
/// answers `200`, and the record stands.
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

/// A replay that begins in the same place but has not reached the
/// record: the catalogue refuses the commit and the withdrawal alike (a
/// raise of the sequence number then could pass records the replay has
/// still to apply). The call answers `503`, the record stays, the
/// replay applies it, and the call sent again finds it done.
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

/// The two halves of that race, on the catalogue alone: a replay batch
/// after the settle of a withdrawal writes nothing; a settle after a
/// replay batch finds the commit logged and leaves no mark.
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
    assert!(!cat.replay_owner_change(&first).await.unwrap());
    assert_eq!(owner(rig, FILES), "admin");
    cat.owner_change_void_done(first.name()).await.unwrap();
    assert!(cat.owner_change_voids("", 10).await.unwrap().is_empty());

    let later =
        reassign::OwnerChangeRecorded::for_test(7, &w.tenant, &[files.id.as_str()], &[K1], false);
    assert!(cat.replay_owner_change(&later).await.unwrap());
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
        // The tenant lookup, and no bucket lookup.
        assert_eq!(rig.round_trips() - trips, 1, "{name:?}");
    }
    assert!(records(rig).is_empty());
}

/// A call stores its record, another call commits above it, and the
/// first call's transaction then fails: its record lies below the last
/// commit, where no listing reaches it. The mark it made before the
/// put does: the next call, a refused one here, withdraws it.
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
        // The first call's transaction fails.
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

/// A mark whose record was never stored: the next call leaves it while
/// the put may still land, and once it is older than any call, raises
/// the sequence number past it and lets it go.
#[tokio::test(flavor = "current_thread")]
async fn a_mark_without_its_record_is_kept_until_no_call_can_still_store_it() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let lost = reassign::OwnerChangeRecorded::for_test(
        // Its sequence number lies past the calls below: only the
        // raise when its mark goes keeps it from committing later.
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
    // Were it stored now, it could not commit.
    assert_eq!(cat.assign_owner(&lost, None).await.unwrap(), Guard::Lost);
}

/// On a catalogue restored to before a committed move (the rollback is
/// not found yet), a call refuses with `503` before it withdraws
/// anything: the committed record stands, and a replay gives the move
/// back.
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

/// The batches of a call are held to the stamp counter it checked: a
/// catalogue below it takes neither a commit nor a withdrawal.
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

/// Review repro (general D1): a move is committed, the catalogue is
/// restored to before it, and another call comes: it answers `503` and
/// withdraws nothing, so a replay brings the move back.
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

/// Review repro (general D2): the failed call below a concurrent commit
/// is withdrawn by the next call that commits, through its mark; a
/// rebuild ends as the catalogue did.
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

/// The mark of a record that is already withdrawn is let go by the
/// next call. The mark of one that does not open stays: it may open
/// later (its KEK version loaded again), and a call then withdraws it.
/// A replay applies neither, and reports the one that does not open.
#[tokio::test(flavor = "current_thread")]
async fn marks_of_withdrawn_or_unreadable_records_are_let_go() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    // A withdrawn record whose mark stayed (the call stopped after the
    // store of the withdrawal).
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
    // A record that does not open under its name.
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
        let mut step = rig.bridge.replay_step(at).await.unwrap();
        unreadable.append(&mut step.unreadable);
        cursor = step.next.take();
    }
    assert_eq!(unreadable, [garbled.name().to_owned()]);
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(owner(rig, OTHER), w.tenant);
}

/// Review repro (round 3, R1): a commit whose stamp raise failed
/// answers `503`; the retry finds it done and raises the stamp before
/// its `200`, so a restore to before the commit is found and nothing is
/// withdrawn.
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

/// Review repro (round 3, R1, second path): two calls of the same
/// request; the one that commits fails its raise, the other finds the
/// commit logged and raises the stamp before its `200`.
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
        // The second call commits the first one's record; its raise fails.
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

/// Dropping an old mark is refused like any other withdrawal while a
/// replay runs or on a catalogue below the checked stamp: the sequence
/// number stays and so does the mark.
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

/// The checks read each bucket on its own. Owner changes that commit
/// between two of those reads (here: the first bucket moves away, the
/// second to the tenant) must not make the call answer "already done":
/// it checks again and commits.
#[tokio::test(flavor = "current_thread")]
async fn owner_changes_between_the_checks_are_seen() {
    let w = world().await;
    let rig = &w.rig;
    let cat = &rig.bridge.catalog;
    let files = cat.bucket_by_name(FILES).await.unwrap().unwrap();
    let other = cat.bucket_by_name(OTHER).await.unwrap().unwrap();
    // The checks go in id order.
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
    // Two commits, as other calls would make them, after the first
    // read of the checks and before the second.
    let script = format!(
        "UPDATE buckets SET owner = 'admin' WHERE name = '{first}'; \
         UPDATE buckets SET owner = '{t}' WHERE name = '{second}'; \
         INSERT INTO meta(k, v) VALUES ('{SEQ_KEY}', 2) ON CONFLICT(k) DO UPDATE SET v = 2;",
        t = w.tenant
    );
    // The route reads both buckets by name first, then the checks do.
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

/// The owner change phase of a replay ends its call right after a
/// record that does not open, with it reported: a later record in the
/// same call could raise the sequence number and then fail, and the call
/// sent again would skip the unreadable one unread.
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
    // A record that does not open, below both.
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
    // The first owner change applied by the replay commits, and its
    // answer is lost: the call fails, and is sent again.
    rig.bridge
        .catalog
        .sql
        .lose_batch_matching
        .set(Some("UPDATE buckets SET owner"));
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut unreadable = Vec::new();
    let mut failures = 0;
    while let Some(at) = cursor.clone() {
        match rig.bridge.replay_step(at).await {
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

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

/// After the generations: a catalogue from before the moves, or one
/// rebuilt from the records alone, ends with the owners the catalogue
/// had, in the order the moves were made. One record per call too.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_applies_owner_changes_after_the_generations() {
    for rebuild in [false, true] {
        let w = world().await;
        let rig = &w.rig;
        let second = tenant(rig, "ws-second").await;
        // Both buckets have records, so a rebuild brings both back.
        rig.put(&w.k2, OTHER, "x", b"x").await.expect(200);
        assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
        rig.bridge.clock.advance_ms(1000);
        // A write after the move: its record embeds the new owner.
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
        // The sequence number is at least the last record's: a new move
        // sorts after every replayed one.
        let last = records(rig).last().cloned().unwrap();
        let replayed = read_owner_change(&rig.bridge.safety, &rig.bridge.kek, &last)
            .await
            .unwrap()
            .unwrap();
        assert!(seq(rig) >= replayed.seq());
        // Repeated, the replay changes nothing.
        let settled = ownership(rig);
        replay(rig, ReplayLimits::default()).await;
        assert_eq!(ownership(rig), settled);
    }
}

/// A record whose transaction never answered (the Worker stopped
/// between the two) is replayed: the move it stands for takes effect in
/// its place in the order.
#[tokio::test(flavor = "current_thread")]
async fn a_record_whose_commit_never_came_is_applied_by_a_replay() {
    let w = world().await;
    let rig = &w.rig;
    rig.bridge.catalog.sql.fail_batches.set(1);
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 500);
    assert_eq!(owner(rig, FILES), "admin");
    assert_eq!(voids(rig), 1);
    assert_eq!(replay(rig, ReplayLimits::default()).await, 1);
    // The replay committed it: its mark went with the batch.
    assert_eq!(voids(rig), 0);
    assert_eq!(owner(rig, FILES), w.tenant);
    assert_eq!(principal(rig, K1), w.tenant);
    assert_eq!(crossing(rig), 0);
}

/// With the limits the restore route uses, the owner changes come with
/// the last call of the tombstone phase.
#[tokio::test(flavor = "current_thread")]
async fn a_replay_with_the_route_limits_reapplies_owner_changes() {
    let w = world().await;
    let rig = &w.rig;
    assert_eq!(assign(rig, &w.tenant, move_files()).await.status, 200);
    as_before(rig);
    let mut cursor = Some(ReplayCursor::start(UnixMs(0)));
    let mut seen = 0;
    while let Some(at) = cursor {
        let mut step = rig.bridge.replay_step(at).await.unwrap();
        seen += step.owner_changes;
        cursor = step.next.take();
    }
    assert_eq!(seen, 1);
    assert_eq!(owner(rig, FILES), w.tenant);
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

/// Every reassignment statement is a point lookup or a short range on an
/// index: none reads a table through.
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
