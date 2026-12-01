//! `/v1/tenants/{t}/keys`: create, list, read, update and revoke, through
//! the management gate. Runs unchanged against the SQLite and PostgreSQL
//! catalogue fixtures (`VELMORA_TEST_PG_URL` selects PostgreSQL).

use futures_util::future::join_all;
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::idem::SWEEP_LIMIT;
use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig};
use velmora_bridge::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::mgmt::MAX_ACTIVE_KEYS;
use velmora_bridge::recovery::revocation_key;
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::{MemBlobStore, TestKek, TestSql};
use velmora_bridge::{BlobStore, Body, Method, S3Request, Sql, SqlValue, UnixMs};

const NOW: UnixMs = UnixMs(1_763_900_000_000);
const STD: &str = "fixture-standard-0123456789abcdef0123456789";
const CONF: &str = "fixture-confirmed-0123456789abcdef0123456789";
const T: &str = "t_1a2b3c4d5e6f7a8b";
const OTHER_T: &str = "t_0000000000000002";
const B1: &str = "b_00aa11bb22cc33dd";
const B2: &str = "b_00aa11bb22cc33de";
const OTHER_B: &str = "b_0000000000000002";
const MISSING_B: &str = "b_0000000000000003";
const ACTING: &str = "usr_01JD2Q9A7M";
/// A key of the other tenant, minted outside this plane.
const OTHER_KEY: &str = "AKVLOTHERTENANT00001";

type Cat = SqlCatalog<TestSql>;

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.into())
}

fn digest(s: &str) -> String {
    Sha256::digest(s)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn config() -> MgmtConfig {
    MgmtConfig::from_vars(|name| match name {
        gate::SWITCH => Some("on".into()),
        STANDARD_HASHES => Some(digest(STD)),
        CONFIRMED_HASHES => Some(digest(CONF)),
        _ => None,
    })
    .unwrap()
}

async fn exec(cat: &Cat, sql: &str, params: &[SqlValue]) {
    cat.sql.fixture_exec(sql, params).await.unwrap();
}

async fn scalar(cat: &Cat, sql: &str, params: &[SqlValue]) -> i64 {
    match cat.sql.fixture_query(sql, params).await.unwrap().as_slice() {
        [row] => match row.as_slice() {
            [SqlValue::Int(n)] => *n,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

async fn tenant(cat: &Cat, id: &str, external_ref: &str) {
    exec(
        cat,
        "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
         VALUES (?1, ?2, 1763800000000, 1763800000000)",
        &[text(id), text(external_ref)],
    )
    .await;
}

async fn bucket(cat: &Cat, owner: &str, id: &str, name: &str) {
    exec(
        cat,
        "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
         VALUES (?1, ?2, ?3, ?4, 1, 1763800200000)",
        &[text(id), text(name), text(owner), SqlValue::Blob(vec![0])],
    )
    .await;
}

/// A key row minted outside this plane (as `/_admin` does): no
/// `mgmt_keys` row.
async fn plain_key(cat: &Cat, akid: &str, principal: &str, created: i64) {
    exec(
        cat,
        "INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, \
         status, created_at) VALUES (?1, ?2, ?3, 1, 'active', ?4)",
        &[
            text(akid),
            text(principal),
            SqlValue::Blob(vec![1]),
            SqlValue::Int(created),
        ],
    )
    .await;
}

async fn fixture() -> Cat {
    fixture_on(SqlCatalog::new(TestSql::with_schema().unwrap())).await
}

async fn fixture_on(cat: Cat) -> Cat {
    tenant(&cat, T, "workspace-a").await;
    tenant(&cat, OTHER_T, "workspace-b").await;
    bucket(&cat, T, B1, "photos").await;
    bucket(&cat, T, B2, "notes").await;
    bucket(&cat, OTHER_T, OTHER_B, "theirs").await;
    plain_key(&cat, OTHER_KEY, OTHER_T, 1).await;
    exec(
        &cat,
        "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES (?1, ?2, 'rw')",
        &[text(OTHER_KEY), text(OTHER_B)],
    )
    .await;
    cat
}

fn request(
    method: &str,
    path: &str,
    token: &str,
    idem: Option<&str>,
    body: Option<&str>,
) -> S3Request {
    let mut headers = vec![
        ("authorization".into(), format!("Bearer {token}")),
        ("kofra-acting-owner-ref".into(), ACTING.into()),
    ];
    if let Some(idem) = idem {
        headers.push(("idempotency-key".into(), idem.into()));
    }
    let body = body.map_or(Body::Empty, |s| Body::Stream {
        declared_len: Some(s.len() as u64),
        stream: stream::iter([Ok(s.as_bytes().to_vec())]).boxed_local(),
    });
    S3Request {
        method: Method::parse(method),
        raw_target: path.into(),
        headers,
        body,
    }
}

/// What a call answered, and whether it asked for the idempotency sweep
/// (the Worker runs that under `waitUntil`, after the answer; here it is
/// only recorded, never run).
#[derive(Debug)]
struct Served {
    answer: Answer,
    served: gate::Served,
    sweep: bool,
}

impl Served {
    fn log_line(&self, request_id: &str) -> String {
        self.served.log_line(request_id)
    }
}

async fn serve_on<S: Sql, B: BlobStore>(cat: &SqlCatalog<S>, safety: &B, req: S3Request) -> Served {
    let asked = std::cell::Cell::new(None);
    let served = gate::serve(
        &gate::Plane {
            catalog: cat,
            safety,
            maintenance: Maintenance::Off,
            presign: None,
            meter: None,
        },
        &config(),
        req,
        NOW,
        &TestKek::new(),
        |event| panic!("unexpected management event: {event}"),
        |limit| asked.set(Some(limit)),
    )
    .await;
    let sweep = match asked.get() {
        None => false,
        Some(limit) => {
            assert_eq!(limit, SWEEP_LIMIT);
            true
        }
    };
    Served {
        answer: served.answer.clone(),
        served,
        sweep,
    }
}

async fn serve(cat: &Cat, req: S3Request) -> Served {
    serve_on(cat, &MemBlobStore::new(), req).await
}

fn keys_path(t: &str) -> String {
    format!("/v1/tenants/{t}/keys")
}

fn key_path(t: &str, k: &str) -> String {
    format!("/v1/tenants/{t}/keys/{k}")
}

fn create_body(grants: &[(&str, &str)]) -> String {
    json!({
        "kind": "s3",
        "name": "nightly-backup",
        "grants": grants.iter().map(|(b, a)| json!({"bucket_id": b, "access": a})).collect::<Vec<_>>(),
    })
    .to_string()
}

async fn create(cat: &Cat, token: &str, idem: &str, grants: &[(&str, &str)]) -> Served {
    serve(
        cat,
        request(
            "POST",
            &keys_path(T),
            token,
            Some(idem),
            Some(&create_body(grants)),
        ),
    )
    .await
}

async fn get(cat: &Cat, path: &str) -> Answer {
    serve(cat, request("GET", path, STD, None, None))
        .await
        .answer
}

async fn patch(cat: &Cat, token: &str, k: &str, idem: &str, body: Value) -> Served {
    serve(
        cat,
        request(
            "PATCH",
            &key_path(T, k),
            token,
            Some(idem),
            Some(&body.to_string()),
        ),
    )
    .await
}

async fn revoke_on(cat: &Cat, safety: &MemBlobStore, t: &str, k: &str, idem: &str) -> Answer {
    serve_on(
        cat,
        safety,
        request("DELETE", &key_path(t, k), STD, Some(idem), None),
    )
    .await
    .answer
}

fn body(a: &Answer) -> Value {
    serde_json::from_slice(&a.body).unwrap()
}

fn code(a: &Answer) -> (u16, String) {
    (a.status, body(a)["code"].as_str().unwrap_or("").to_string())
}

/// The id and secret of a create that applied.
fn created(served: &Served) -> (String, String) {
    assert_eq!(
        served.answer.status,
        201,
        "{}",
        String::from_utf8_lossy(&served.answer.body)
    );
    let b = body(&served.answer);
    (
        b["id"].as_str().unwrap().to_string(),
        b["secret_access_key"].as_str().unwrap().to_string(),
    )
}

async fn count(cat: &Cat, table: &str) -> i64 {
    scalar(cat, &format!("SELECT count(*) FROM {table}"), &[]).await
}

/// Every table a key create writes, by row count.
async fn written(cat: &Cat) -> [i64; 4] {
    [
        count(cat, "access_keys").await,
        count(cat, "grants").await,
        count(cat, "mgmt_keys").await,
        count(cat, "mgmt_idempotency").await,
    ]
}

#[tokio::test(flavor = "current_thread")]
async fn the_secret_is_in_the_create_answer_only() {
    let cat = fixture().await;
    let served = create(&cat, STD, "req-1", &[(B1, "ro"), (B2, "ro")]).await;
    let (id, secret) = created(&served);
    assert!(served.sweep, "an applied create asks for the sweep");
    assert!(id.starts_with("AKVL") && id.len() == 20, "{id}");
    assert_eq!(secret.len(), 40);
    assert!(secret.bytes().all(|b| b.is_ascii_alphanumeric()));
    let first = body(&served.answer);
    assert_eq!(
        first,
        json!({
            "id": id, "kind": "s3", "name": "nightly-backup", "status": "active",
            "grants": [
                {"bucket_id": B1, "bucket_name": "photos", "access": "ro"},
                {"bucket_id": B2, "bucket_name": "notes", "access": "ro"},
            ],
            "created_at_ms": NOW.0, "last_used_at_ms": null, "seq": 1,
            "secret_access_key": secret,
        })
    );

    // The replay of the same request: the stored answer, secret null.
    let replay = create(&cat, STD, "req-1", &[(B1, "ro"), (B2, "ro")]).await;
    assert!(!replay.sweep);
    assert_eq!(replay.answer.status, 201);
    let mut expected = first.clone();
    expected["secret_access_key"] = Value::Null;
    assert_eq!(body(&replay.answer), expected);
    // The live answer is the stored one with the secret in place.
    assert_eq!(
        String::from_utf8(served.answer.body.clone())
            .unwrap()
            .replace(
                &format!("\"secret_access_key\":\"{secret}\""),
                "\"secret_access_key\":null"
            ),
        String::from_utf8(replay.answer.body.clone()).unwrap()
    );
    // ... byte for byte the same on a second replay.
    let again = create(&cat, STD, "req-1", &[(B1, "ro"), (B2, "ro")]).await;
    assert_eq!(again.answer.body, replay.answer.body);

    // A read and a list carry no secret field at all.
    let read = get(&cat, &key_path(T, &id)).await;
    assert_eq!(read.status, 200);
    let mut shown = expected.clone();
    shown.as_object_mut().unwrap().remove("secret_access_key");
    assert_eq!(body(&read), shown);
    let list = get(&cat, &keys_path(T)).await;
    assert_eq!(body(&list), json!({"items": [shown], "next": null}));
    for answer in [&read, &list, &replay.answer] {
        let raw = String::from_utf8(answer.body.clone()).unwrap();
        assert!(!raw.contains(&secret));
    }

    // Nothing in the catalogue holds the secret in the clear.
    for (table, column) in [
        ("access_keys", "secret_wrapped"),
        ("mgmt_idempotency", "answer_body"),
        ("mgmt_keys", "name"),
    ] {
        let rows = cat
            .sql
            .fixture_query(&format!("SELECT {column} FROM {table}"), &[])
            .await
            .unwrap();
        for cell in rows.into_iter().flatten() {
            let bytes = match cell {
                SqlValue::Blob(b) => b,
                SqlValue::Text(t) => t.into_bytes(),
                _ => continue,
            };
            assert!(
                !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "{table}.{column}"
            );
        }
    }
    // Neither the answer's nor the call's `Debug` shows the secret.
    assert!(!format!("{served:?}").contains(&secret));
    // The served log line names the route only.
    let line = served.log_line("req-id");
    assert_eq!(line, "mgmt POST /v1/tenants/{t}/keys 201  req-id");
}

#[tokio::test(flavor = "current_thread")]
async fn another_request_under_the_same_idempotency_key_is_refused() {
    let cat = fixture().await;
    created(&create(&cat, STD, "req-1", &[(B1, "ro")]).await);
    let before = written(&cat).await;
    let other = create(&cat, STD, "req-1", &[(B2, "ro")]).await;
    assert_eq!(code(&other.answer), (422, "idempotency_key_reused".into()));
    assert!(!other.sweep);
    assert_eq!(written(&cat).await, before);
}

#[tokio::test(flavor = "current_thread")]
async fn a_grant_on_another_tenants_bucket_is_not_found_and_writes_nothing() {
    let cat = fixture().await;
    let before = written(&cat).await;
    for grants in [
        vec![(OTHER_B, "ro")],
        vec![(B1, "ro"), (OTHER_B, "ro")],
        vec![(MISSING_B, "ro")],
    ] {
        let served = create(&cat, STD, "req-x", &grants).await;
        assert_eq!(
            code(&served.answer),
            (404, "bucket_not_found".into()),
            "{grants:?}"
        );
        assert!(!served.sweep);
        assert_eq!(written(&cat).await, before, "{grants:?}");
    }
    // The same answer for a key update.
    let (id, _) = created(&create(&cat, CONF, "req-1", &[(B1, "rw")]).await);
    let before = written(&cat).await;
    for b in [OTHER_B, MISSING_B] {
        let served = patch(
            &cat,
            STD,
            &id,
            "upd-x",
            json!({"grants": [{"bucket_id": b, "access": "ro"}], "if_seq": 1}),
        )
        .await;
        // A bucket the key lacks is a widening: on the confirmed token
        // it is then refused as not found.
        assert_eq!(code(&served.answer), (403, "insufficient_scope".into()));
        let served = patch(
            &cat,
            CONF,
            &id,
            "upd-x",
            json!({"grants": [{"bucket_id": b, "access": "ro"}], "if_seq": 1}),
        )
        .await;
        assert_eq!(code(&served.answer), (404, "bucket_not_found".into()));
    }
    assert_eq!(written(&cat).await, before);
}

#[tokio::test(flavor = "current_thread")]
async fn another_tenants_key_is_not_found_on_every_route() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let before = written(&cat).await;
    assert_eq!(
        code(&get(&cat, &key_path(T, OTHER_KEY)).await),
        (404, "key_not_found".into())
    );
    let served = patch(
        &cat,
        CONF,
        OTHER_KEY,
        "upd-1",
        json!({"name": "mine", "if_seq": 1}),
    )
    .await;
    assert_eq!(code(&served.answer), (404, "key_not_found".into()));
    assert_eq!(
        code(&revoke_on(&cat, &safety, T, OTHER_KEY, "del-1").await),
        (404, "key_not_found".into())
    );
    // No record was stored for it, and the key still works for its own
    // tenant.
    assert!(safety.keys().is_empty());
    assert_eq!(written(&cat).await, before);
    assert_eq!(body(&get(&cat, &keys_path(T)).await)["items"], json!([]));
    let theirs = get(&cat, &key_path(OTHER_T, OTHER_KEY)).await;
    assert_eq!(theirs.status, 200);
    assert_eq!(body(&theirs)["name"], Value::Null);
    assert_eq!(body(&theirs)["seq"], 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_that_can_write_needs_the_confirmed_token() {
    let cat = fixture().await;
    let served = create(&cat, STD, "req-1", &[(B1, "ro"), (B2, "rw")]).await;
    assert_eq!(code(&served.answer), (403, "insufficient_scope".into()));
    assert_eq!(count(&cat, "access_keys").await, 1);
    created(&create(&cat, CONF, "req-1", &[(B1, "ro"), (B2, "rw")]).await);
}

#[tokio::test(flavor = "current_thread")]
async fn the_key_after_the_cap_is_refused_and_every_unrevoked_key_counts() {
    let cat = fixture().await;
    // A key moved in by an assignment (no `mgmt_keys` row) counts.
    plain_key(&cat, "AKVLMOVEDIN000000001", T, 5).await;
    let mut ids = Vec::new();
    for i in 1..MAX_ACTIVE_KEYS {
        ids.push(created(&create(&cat, STD, &format!("req-{i}"), &[(B1, "ro")]).await).0);
    }
    assert_eq!(
        scalar(
            &cat,
            "SELECT count(*) FROM access_keys WHERE principal = ?1",
            &[text(T)]
        )
        .await,
        i64::from(MAX_ACTIVE_KEYS)
    );
    let before = written(&cat).await;
    let over = create(&cat, STD, "req-over", &[(B1, "ro")]).await;
    assert_eq!(code(&over.answer), (409, "key_limit_reached".into()));
    assert!(!over.sweep);
    assert_eq!(written(&cat).await, before);
    // The other tenant's keys do not count against this one.
    assert_eq!(get(&cat, &key_path(OTHER_T, OTHER_KEY)).await.status, 200);

    // A revoked key no longer counts.
    let safety = MemBlobStore::new();
    assert_eq!(
        revoke_on(&cat, &safety, T, &ids[0], "del-1").await.status,
        204
    );
    created(&create(&cat, STD, "req-over", &[(B1, "ro")]).await);
    let over = create(&cat, STD, "req-over-2", &[(B1, "ro")]).await;
    assert_eq!(code(&over.answer), (409, "key_limit_reached".into()));
}

/// Concurrent creates of distinct requests: every one passes the read
/// check before any commits (on PostgreSQL each runs on its own
/// connection), and the guard in the batch still stops the tenant at
/// the cap.
#[tokio::test(flavor = "current_thread")]
async fn concurrent_creates_never_pass_the_cap() {
    let cat = fixture().await;
    let n = MAX_ACTIVE_KEYS as usize + 10;
    let idems: Vec<String> = (0..n).map(|i| format!("race-{i}")).collect();
    let body = create_body(&[(B1, "ro")]);
    let served = join_all(idems.iter().map(|idem| {
        serve(
            &cat,
            request("POST", &keys_path(T), STD, Some(idem), Some(&body)),
        )
    }))
    .await;
    let applied = served.iter().filter(|s| s.answer.status == 201).count();
    let capped = served
        .iter()
        .filter(|s| code(&s.answer) == (409, "key_limit_reached".into()))
        .count();
    println!("concurrent creates: {applied} applied, {capped} capped of {n}");
    assert_eq!(applied, MAX_ACTIVE_KEYS as usize);
    assert_eq!(applied + capped, n);
    assert_eq!(
        scalar(
            &cat,
            "SELECT count(*) FROM access_keys WHERE principal = ?1",
            &[text(T)]
        )
        .await,
        i64::from(MAX_ACTIVE_KEYS)
    );
    assert_eq!(count(&cat, "mgmt_idempotency").await, applied as i64);
    assert_eq!(
        scalar(
            &cat,
            "SELECT count(*) FROM grants g JOIN access_keys k ON k.access_key_id = g.access_key_id \
             WHERE k.principal = ?1",
            &[text(T)]
        )
        .await,
        applied as i64
    );
}

#[tokio::test(flavor = "current_thread")]
async fn updates_follow_the_contract_order_and_classes() {
    let cat = fixture().await;
    let (id, _) = created(&create(&cat, CONF, "req-1", &[(B1, "rw"), (B2, "ro")]).await);
    let rows = || async { written(&cat).await };

    // A rename on the standard token: a closing call, no stored row.
    let before = rows().await;
    let renamed = patch(
        &cat,
        STD,
        &id,
        "upd-1",
        json!({"name": "laptop", "if_seq": 1}),
    )
    .await;
    assert_eq!(renamed.answer.status, 200);
    assert!(!renamed.sweep);
    let b = body(&renamed.answer);
    assert_eq!(
        (b["name"].clone(), b["seq"].clone()),
        (json!("laptop"), json!(2))
    );
    assert_eq!(rows().await, before);

    // The same request again: the key is already as asked.
    let same = patch(
        &cat,
        STD,
        &id,
        "upd-1",
        json!({"name": "laptop", "if_seq": 1}),
    )
    .await;
    assert_eq!(
        (same.answer.status, body(&same.answer)["seq"].clone()),
        (200, json!(2))
    );

    // A stale revision.
    let stale = patch(
        &cat,
        STD,
        &id,
        "upd-2",
        json!({"name": "other", "if_seq": 1}),
    )
    .await;
    assert_eq!(code(&stale.answer), (409, "key_changed".into()));

    // A narrowing (rw to ro, a bucket dropped) on the standard token.
    let narrowed = patch(
        &cat,
        STD,
        &id,
        "upd-3",
        json!({"grants": [{"bucket_id": B1, "access": "ro"}], "if_seq": 2}),
    )
    .await;
    assert_eq!(narrowed.answer.status, 200);
    assert_eq!(
        body(&narrowed.answer)["grants"],
        json!([{"bucket_id": B1, "bucket_name": "photos", "access": "ro"}])
    );
    assert_eq!(body(&narrowed.answer)["name"], json!("laptop"));
    assert_eq!(body(&narrowed.answer)["seq"], json!(3));
    assert_eq!(
        count(&cat, "grants").await,
        2,
        "one of the key, one of the other tenant's"
    );

    // A widening needs the confirmed token, and is stored for a replay.
    let widen = json!({"grants": [{"bucket_id": B2, "access": "rw"}, {"bucket_id": B1, "access": "ro"}], "if_seq": 3});
    let refused = patch(&cat, STD, &id, "upd-4", widen.clone()).await;
    assert_eq!(code(&refused.answer), (403, "insufficient_scope".into()));
    let idem_rows = count(&cat, "mgmt_idempotency").await;
    let widened = patch(&cat, CONF, &id, "upd-4", widen.clone()).await;
    assert_eq!(widened.answer.status, 200);
    assert!(widened.sweep, "an applied widening asks for the sweep");
    assert_eq!(count(&cat, "mgmt_idempotency").await, idem_rows + 1);
    let w = body(&widened.answer);
    assert_eq!(w["seq"], json!(4));
    assert_eq!(
        w["grants"],
        json!([
            {"bucket_id": B1, "bucket_name": "photos", "access": "ro"},
            {"bucket_id": B2, "bucket_name": "notes", "access": "rw"},
        ])
    );
    // Its replay (a new if_seq, the list in another order: the same
    // request) is the stored answer.
    let replay = patch(
        &cat,
        CONF,
        &id,
        "upd-4",
        json!({"grants": [{"bucket_id": B1, "access": "ro"}, {"bucket_id": B2, "access": "rw"}], "if_seq": 9}),
    )
    .await;
    assert_eq!(replay.answer.body, widened.answer.body);
    assert!(!replay.sweep);
    // Another request under the widening's key, unlike the key's state.
    let reused = patch(&cat, CONF, &id, "upd-4", json!({"name": "x", "if_seq": 4})).await;
    assert_eq!(code(&reused.answer), (422, "idempotency_key_reused".into()));

    // The read shows the final state.
    let read = body(&get(&cat, &key_path(T, &id)).await);
    assert_eq!(
        (read["seq"].clone(), read["name"].clone()),
        (json!(4), json!("laptop"))
    );
    assert_eq!(read["grants"], w["grants"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_moved_in_without_a_revision_starts_at_one() {
    let cat = fixture().await;
    plain_key(&cat, "AKVLMOVEDIN000000001", T, 5).await;
    let k = "AKVLMOVEDIN000000001";
    assert_eq!(body(&get(&cat, &key_path(T, k)).await)["seq"], json!(1));
    let stale = patch(&cat, STD, k, "upd-1", json!({"name": "n", "if_seq": 2})).await;
    assert_eq!(code(&stale.answer), (409, "key_changed".into()));
    let renamed = patch(&cat, STD, k, "upd-2", json!({"name": "n", "if_seq": 1})).await;
    assert_eq!(body(&renamed.answer)["seq"], json!(2));
    assert_eq!(body(&renamed.answer)["kind"], json!("s3"));
}

#[tokio::test(flavor = "current_thread")]
async fn a_revoke_stores_its_record_first_and_repeats_as_204() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let (id, _) = created(&create(&cat, STD, "req-1", &[(B1, "ro")]).await);
    let answer = revoke_on(&cat, &safety, T, &id, "del-1").await;
    assert_eq!((answer.status, answer.body.len()), (204, 0));
    assert_eq!(safety.keys(), vec![revocation_key(&id)]);
    assert_eq!(
        scalar(
            &cat,
            "SELECT count(*) FROM access_keys WHERE access_key_id = ?1",
            &[text(&id)]
        )
        .await,
        0
    );
    assert_eq!(
        scalar(
            &cat,
            "SELECT count(*) FROM grants WHERE access_key_id = ?1",
            &[text(&id)]
        )
        .await,
        0
    );
    // Revoked: shown as revoked on a read, absent from a list, 204 again.
    let read = get(&cat, &key_path(T, &id)).await;
    assert_eq!(read.status, 200);
    assert_eq!(
        body(&read),
        json!({
            "id": id, "kind": "s3", "name": "nightly-backup", "status": "revoked",
            "grants": [], "created_at_ms": NOW.0, "last_used_at_ms": null, "seq": 1,
        })
    );
    assert_eq!(
        code(&get(&cat, &key_path(OTHER_T, &id)).await),
        (404, "key_not_found".into())
    );
    assert_eq!(body(&get(&cat, &keys_path(T)).await)["items"], json!([]));
    assert_eq!(revoke_on(&cat, &safety, T, &id, "del-2").await.status, 204);
    // Another tenant learns nothing of it.
    assert_eq!(
        code(&revoke_on(&cat, &safety, OTHER_T, &id, "del-3").await),
        (404, "key_not_found".into())
    );
    assert_eq!(
        code(&revoke_on(&cat, &safety, T, "AKVLNEVERMINTED00001", "del-4").await),
        (404, "key_not_found".into())
    );
    let served = patch(&cat, STD, &id, "upd-1", json!({"name": "n", "if_seq": 1})).await;
    assert_eq!(code(&served.answer), (404, "key_not_found".into()));
}

#[tokio::test(flavor = "current_thread")]
async fn a_revoke_that_cannot_store_its_record_changes_nothing() {
    let cat = fixture().await;
    let (id, _) = created(&create(&cat, STD, "req-1", &[(B1, "ro")]).await);
    let before = written(&cat).await;
    let failing = MemBlobStore::new();
    failing.refuse_puts(true);
    let answer = serve_on(
        &cat,
        &failing,
        request("DELETE", &key_path(T, &id), STD, Some("del-1"), None),
    )
    .await
    .answer;
    assert_eq!(answer.status, 503);
    assert_eq!(written(&cat).await, before);
    assert_eq!(get(&cat, &key_path(T, &id)).await.status, 200);
}

#[tokio::test(flavor = "current_thread")]
async fn lists_page_in_creation_order_and_filter_by_kind() {
    let cat = fixture().await;
    plain_key(&cat, "APVLAPPPASSWORD00001", T, 7).await;
    plain_key(&cat, "AKVLOLDERKEY00000001", T, 7).await;
    let (made, _) = created(&create(&cat, STD, "req-1", &[(B1, "ro")]).await);
    let page = body(&get(&cat, &format!("{}?limit=2", keys_path(T))).await);
    let ids: Vec<&str> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["AKVLOLDERKEY00000001", "APVLAPPPASSWORD00001"]);
    assert_eq!(page["next"], json!("k7.APVLAPPPASSWORD00001"));
    let rest = body(
        &get(
            &cat,
            &format!("{}?limit=2&after=k7.APVLAPPPASSWORD00001", keys_path(T)),
        )
        .await,
    );
    assert_eq!(rest["items"][0]["id"], json!(made));
    assert_eq!(rest["next"], Value::Null);
    let apps = body(&get(&cat, &format!("{}?kind=app_password", keys_path(T))).await);
    assert_eq!(apps["items"].as_array().unwrap().len(), 1);
    assert_eq!(apps["items"][0]["kind"], json!("app_password"));
    let s3 = body(&get(&cat, &format!("{}?kind=s3", keys_path(T))).await);
    assert_eq!(s3["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        code(&get(&cat, &format!("{}?after=nope", keys_path(T))).await),
        (400, "invalid_position".into())
    );
    assert_eq!(
        code(&get(&cat, &format!("{}?x=1", keys_path(T))).await),
        (400, "bad_request".into())
    );
    assert_eq!(
        code(&get(&cat, &format!("{}?x=1", key_path(T, &made))).await),
        (400, "bad_request".into())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn only_s3_keys_are_created_and_disable_is_not_served() {
    let cat = fixture().await;
    let before = written(&cat).await;
    let app = serve(
        &cat,
        request(
            "POST",
            &keys_path(T),
            STD,
            Some("req-1"),
            Some(&json!({"kind": "app_password", "grants": []}).to_string()),
        ),
    )
    .await;
    assert_eq!(code(&app.answer), (400, "bad_request".into()));
    let (id, _) = created(&create(&cat, STD, "req-2", &[(B1, "ro")]).await);
    let status = patch(
        &cat,
        STD,
        &id,
        "upd-1",
        json!({"status": "disabled", "if_seq": 1}),
    )
    .await;
    assert_eq!(code(&status.answer), (400, "bad_request".into()));
    assert_eq!(written(&cat).await[0], before[0] + 1);
}

#[tokio::test(flavor = "current_thread")]
async fn presign_keeps_its_placeholder() {
    let cat = fixture().await;
    let served = serve(
        &cat,
        request(
            "POST",
            &format!("/v1/tenants/{T}/objects/presign"),
            STD,
            None,
            Some(
                &json!({"bucket_id": B1, "key": "a", "op": "GetObject", "expires_s": 60})
                    .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(served.answer.status, 503);
    assert!(!served.sweep);
}

/// An applied create asks for the sweep; the answer is complete before
/// it runs, and the sweep then removes expired rows by the expiry index.
#[tokio::test(flavor = "current_thread")]
async fn an_applied_create_is_followed_by_the_bounded_sweep() {
    let cat = fixture().await;
    for i in 0..20 {
        exec(
            &cat,
            "INSERT INTO mgmt_idempotency(scope_sha256, fingerprint, rid, answer_status, \
             answer_body, applied_at_ms, expires_at_ms) VALUES (?1, ?2, ?3, 201, '{}', 1, 2)",
            &[
                text(&format!("{i:064x}")),
                text(&"0".repeat(64)),
                text(&"0".repeat(32)),
            ],
        )
        .await;
    }
    let served = create(&cat, STD, "req-1", &[(B1, "ro")]).await;
    assert!(served.sweep);
    created(&served);
    // The answer was made without sweeping anything.
    assert_eq!(count(&cat, "mgmt_idempotency").await, 21);
    assert_eq!(
        velmora_bridge::Catalog::idem_sweep(&cat, SWEEP_LIMIT)
            .await
            .unwrap(),
        16
    );
    assert_eq!(count(&cat, "mgmt_idempotency").await, 5);
    assert_eq!(
        velmora_bridge::Catalog::idem_sweep(&cat, SWEEP_LIMIT)
            .await
            .unwrap(),
        4
    );
    assert_eq!(
        velmora_bridge::Catalog::idem_sweep(&cat, SWEEP_LIMIT)
            .await
            .unwrap(),
        0
    );
    // A refused or read call asks for none.
    let refused = create(&cat, STD, "req-2", &[(OTHER_B, "ro")]).await;
    assert!(!refused.sweep);
    let read = serve(&cat, request("GET", &keys_path(T), STD, None, None)).await;
    assert!(!read.sweep);
}

/// The gate's checks come before every key route.
#[tokio::test(flavor = "current_thread")]
async fn the_gate_checks_come_first() {
    let cat = fixture().await;
    let before = written(&cat).await;
    // No Idempotency-Key on a write.
    let mut req = request(
        "POST",
        &keys_path(T),
        STD,
        None,
        Some(&create_body(&[(B1, "ro")])),
    );
    assert_eq!(
        code(&serve(&cat, req).await.answer),
        (400, "idempotency_key_required".into())
    );
    // An array body.
    req = request("POST", &keys_path(T), STD, Some("req-1"), Some("[\"s3\"]"));
    assert_eq!(
        code(&serve(&cat, req).await.answer),
        (400, "bad_request".into())
    );
    // An unknown token.
    req = request(
        "POST",
        &keys_path(T),
        "fixture-unknown-0123456789abcdef0123456789",
        Some("req-1"),
        Some(&create_body(&[(B1, "ro")])),
    );
    assert_eq!(code(&serve(&cat, req).await.answer).0, 401);
    // A tenant that does not exist.
    req = request(
        "POST",
        &keys_path("t_0000000000000009"),
        STD,
        Some("req-1"),
        Some(&create_body(&[(B1, "ro")])),
    );
    assert_eq!(
        code(&serve(&cat, req).await.answer),
        (404, "tenant_not_found".into())
    );
    // No acting reference on a write.
    let mut req = request("DELETE", &key_path(T, OTHER_KEY), STD, Some("d"), None);
    req.headers.retain(|(n, _)| n != "kofra-acting-owner-ref");
    assert_eq!(
        code(&serve(&cat, req).await.answer),
        (400, "bad_request".into())
    );
    assert_eq!(written(&cat).await, before);
}

/// The tenant's internal key (its signing key, seeded here): never
/// listed or counted, and refused on every key route of its own tenant.
#[tokio::test(flavor = "current_thread")]
async fn the_internal_key_is_hidden_and_refused() {
    const INTERNAL: &str = "AIVLINTERNALKEY00001";
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    plain_key(&cat, INTERNAL, T, 1).await;
    exec(
        &cat,
        "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES (?1, ?2, 'ro')",
        &[text(INTERNAL), text(B1)],
    )
    .await;
    let before = written(&cat).await;
    for path in [keys_path(T), format!("{}?kind=s3", keys_path(T))] {
        assert_eq!(body(&get(&cat, &path).await)["items"], json!([]), "{path}");
    }
    assert_eq!(
        code(&get(&cat, &key_path(T, INTERNAL)).await),
        (403, "internal_key_refused".into())
    );
    for (token, body) in [
        (STD, json!({"name": "mine", "if_seq": 1})),
        (
            CONF,
            json!({"grants": [{"bucket_id": B2, "access": "rw"}], "if_seq": 1}),
        ),
    ] {
        let served = patch(&cat, token, INTERNAL, "upd-1", body).await;
        assert_eq!(code(&served.answer), (403, "internal_key_refused".into()));
    }
    assert_eq!(
        code(&revoke_on(&cat, &safety, T, INTERNAL, "del-1").await),
        (403, "internal_key_refused".into())
    );
    assert!(safety.keys().is_empty(), "no revocation record");
    assert_eq!(written(&cat).await, before);
    // Another tenant's view: not found, as for any key it does not own.
    assert_eq!(
        code(&get(&cat, &key_path(OTHER_T, INTERNAL)).await),
        (404, "key_not_found".into())
    );
    assert_eq!(
        code(&revoke_on(&cat, &safety, OTHER_T, INTERNAL, "del-2").await),
        (404, "key_not_found".into())
    );
    // An internal key id of no tenant: not found either.
    assert_eq!(
        code(&get(&cat, &key_path(T, "AIVLNOSUCHKEY0000001")).await),
        (404, "key_not_found".into())
    );
    // It does not count against the cap: 20 more keys fit.
    for i in 0..MAX_ACTIVE_KEYS {
        created(&create(&cat, STD, &format!("req-{i}"), &[(B1, "ro")]).await);
    }
    let over = create(&cat, STD, "req-over", &[(B1, "ro")]).await;
    assert_eq!(code(&over.answer), (409, "key_limit_reached".into()));
    assert_eq!(
        body(&get(&cat, &format!("{}?limit=1000", keys_path(T))).await)["items"]
            .as_array()
            .unwrap()
            .len(),
        MAX_ACTIVE_KEYS as usize
    );
}

/// A key deleted by another path (`DELETE /_admin/keys/<id>`, or a
/// restore's replay of `m/rk/`, both through `delete_access_keys`) is
/// answered as revoked too: a read shows it `revoked`, a repeat revoke
/// answers `204`, and another tenant still gets `404`.
#[tokio::test(flavor = "current_thread")]
async fn a_key_deleted_outside_the_plane_is_answered_as_revoked() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let (id, _) = created(&create(&cat, STD, "req-1", &[(B1, "ro")]).await);
    use velmora_bridge::Catalog;
    assert_eq!(
        cat.delete_access_keys(std::slice::from_ref(&id), NOW)
            .await
            .unwrap(),
        1
    );
    let read = get(&cat, &key_path(T, &id)).await;
    assert_eq!(
        (read.status, body(&read)["status"].clone()),
        (200, json!("revoked"))
    );
    assert_eq!(body(&read)["grants"], json!([]));
    assert_eq!(revoke_on(&cat, &safety, T, &id, "del-1").await.status, 204);
    assert!(safety.keys().is_empty(), "nothing left to record");
    assert_eq!(
        code(&get(&cat, &key_path(OTHER_T, &id)).await),
        (404, "key_not_found".into())
    );
    // A second delete leaves the first mark as it was.
    let at = || async {
        scalar(
            &cat,
            "SELECT revoked_at_ms FROM mgmt_keys WHERE access_key_id = ?1",
            &[text(&id)],
        )
        .await
    };
    let first = at().await;
    assert_eq!(first, NOW.0);
    cat.delete_access_keys(std::slice::from_ref(&id), UnixMs(NOW.0 + 5))
        .await
        .unwrap();
    assert_eq!(at().await, first);
}

/// Two concurrent narrowings of one key at the same `if_seq`: exactly one
/// applies and the other answers `409 key_changed`, and the key ends with
/// the winner's grants. Without the revision guards both would apply and
/// the later could widen `B1` back to `rw` on the standard token. On
/// PostgreSQL each runs on its own connection; on SQLite one after the
/// other.
#[tokio::test(flavor = "current_thread")]
async fn concurrent_updates_at_one_revision_apply_once() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let rounds = if TestSql::postgres_selected() { 20 } else { 4 };
    let (mut first, mut second) = (0, 0);
    for round in 0..rounds {
        let (id, _) = created(
            &create(
                &cat,
                CONF,
                &format!("race-{round}"),
                &[(B1, "rw"), (B2, "ro")],
            )
            .await,
        );
        let lists = [
            json!([{"bucket_id": B1, "access": "ro"}]),
            json!([{"bucket_id": B1, "access": "rw"}]),
        ];
        let served = join_all((0..2).map(|i| {
            let body = json!({"grants": lists[i], "if_seq": 1}).to_string();
            let path = key_path(T, &id);
            let idem = format!("upd-{round}-{i}");
            let cat = &cat;
            async move {
                serve(cat, request("PATCH", &path, STD, Some(&idem), Some(&body)))
                    .await
                    .answer
            }
        }))
        .await;
        let outcome: Vec<(u16, String)> = served.iter().map(code).collect();
        let winner = match outcome.as_slice() {
            [(200, _), (409, c)] if c == "key_changed" => {
                first += 1;
                0
            }
            [(409, c), (200, _)] if c == "key_changed" => {
                second += 1;
                1
            }
            other => panic!("round {round}: {other:?}"),
        };
        let read = body(&get(&cat, &key_path(T, &id)).await);
        assert_eq!(read["seq"], json!(2), "round {round}");
        let access = lists[winner][0]["access"].clone();
        assert_eq!(
            read["grants"],
            json!([{"bucket_id": B1, "bucket_name": "photos", "access": access}]),
            "round {round}"
        );
        assert_eq!(body(&served[winner])["grants"], read["grants"]);
        assert_eq!(
            revoke_on(&cat, &safety, T, &id, &format!("del-{round}"))
                .await
                .status,
            204
        );
    }
    println!("concurrent updates: first won {first}, second won {second} of {rounds}");
}

/// PostgreSQL: a transaction that changes the key's revision is open when
/// the update's batch starts; the batch waits for it, then finds the
/// revision moved and answers `409 key_changed`, changing nothing.
#[cfg(feature = "testkit-pg")]
#[tokio::test(flavor = "current_thread")]
async fn an_update_that_waits_on_a_newer_revision_is_key_changed() {
    let cat = fixture().await;
    let Some(pg) = cat.sql.postgres() else {
        return;
    };
    let (id, _) = created(&create(&cat, CONF, "req-1", &[(B1, "rw"), (B2, "ro")]).await);
    let client = pg.client().await.unwrap();
    client.batch_execute("BEGIN").await.unwrap();
    client
        .execute(
            "UPDATE mgmt_keys SET seq = seq + 1 WHERE access_key_id = $1",
            &[&id],
        )
        .await
        .unwrap();
    let narrow = json!({"grants": [{"bucket_id": B1, "access": "ro"}], "if_seq": 1}).to_string();
    let path = key_path(T, &id);
    let patch = serve(
        &cat,
        request("PATCH", &path, STD, Some("upd-1"), Some(&narrow)),
    );
    let held_by: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let release = async {
        // Commit only once the update's batch waits on the held row, so
        // its checks read the old revision and only the batch's guard can
        // refuse it; well within the batch's 2 s lock timeout. `pg_locks`
        // is read live on every poll (`pg_stat_activity` would be one
        // snapshot for the whole transaction).
        let mut waited = false;
        for _ in 0..150 {
            let n: i64 = client
                .query_one(
                    "SELECT count(*) FROM pg_locks WHERE NOT granted AND $1 = ANY (pg_blocking_pids(pid))",
                    &[&held_by],
                )
                .await
                .unwrap()
                .get(0);
            if n > 0 {
                waited = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        client.batch_execute("COMMIT").await.unwrap();
        waited
    };
    let (served, waited) = tokio::join!(patch, release);
    assert!(waited, "the update's batch never waited on the held row");
    assert_eq!(code(&served.answer), (409, "key_changed".into()));
    let read = body(&get(&cat, &key_path(T, &id)).await);
    assert_eq!(read["seq"], json!(2));
    assert_eq!(
        read["grants"],
        json!([
            {"bucket_id": B1, "bucket_name": "photos", "access": "rw"},
            {"bucket_id": B2, "bucket_name": "notes", "access": "ro"},
        ])
    );
}

/// A catalogue that runs one fixture statement just before its next
/// write batch: a change that lands between a handler's checks and its
/// batch.
struct HookSql {
    inner: TestSql,
    hook: std::cell::RefCell<Option<String>>,
    /// A statement run once, just before the first query whose text
    /// contains the pattern.
    query_hook: std::cell::RefCell<Option<(&'static str, Vec<String>)>>,
    /// What the backend says of its `mgmt_keys` table (false: legacy D1).
    mgmt_keys: std::cell::Cell<bool>,
}

impl Sql for HookSql {
    async fn query(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> velmora_bridge::Result<Vec<velmora_bridge::Row>> {
        let due = matches!(&*self.query_hook.borrow(), Some((pattern, _)) if sql.contains(pattern));
        if due {
            let (_, hooks) = self.query_hook.borrow_mut().take().unwrap();
            for hook in hooks {
                self.inner.fixture_exec(&hook, &[]).await?;
            }
        }
        self.inner.query(sql, params).await
    }
    async fn query_after_refusal(
        &self,
        sql: &str,
        params: &[SqlValue],
    ) -> velmora_bridge::Result<Vec<velmora_bridge::Row>> {
        self.inner.query_after_refusal(sql, params).await
    }
    async fn exec(&self, sql: &str, params: &[SqlValue]) -> velmora_bridge::Result<u64> {
        self.inner.exec(sql, params).await
    }
    async fn batch(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> velmora_bridge::Result<Vec<u64>> {
        let hook = self.hook.borrow_mut().take();
        if let Some(hook) = hook {
            self.inner.fixture_exec(&hook, &[]).await?;
        }
        self.inner.batch(stmts).await
    }
    fn dialect(&self) -> velmora_bridge::ports::Dialect {
        self.inner.dialect()
    }
    fn supports_mgmt_keys(&self) -> bool {
        self.mgmt_keys.get()
    }
}

async fn hooked() -> SqlCatalog<HookSql> {
    let cat = fixture().await;
    SqlCatalog::new(HookSql {
        inner: cat.sql,
        hook: std::cell::RefCell::new(None),
        query_hook: std::cell::RefCell::new(None),
        mgmt_keys: std::cell::Cell::new(true),
    })
}

async fn hooked_written(cat: &SqlCatalog<HookSql>) -> Vec<i64> {
    let mut out = Vec::new();
    for sql in [
        "SELECT count(*) FROM access_keys",
        "SELECT count(*) FROM grants",
        "SELECT count(*) FROM mgmt_keys",
        "SELECT COALESCE(SUM(seq), 0) FROM mgmt_keys",
        "SELECT count(*) FROM grants WHERE perm = 'rw'",
        "SELECT count(*) FROM mgmt_idempotency",
    ] {
        match cat
            .sql
            .inner
            .fixture_query(sql, &[])
            .await
            .unwrap()
            .as_slice()
        {
            [row] => match row.as_slice() {
                [SqlValue::Int(n)] => out.push(*n),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
    out
}

async fn hooked_serve(cat: &SqlCatalog<HookSql>, req: S3Request) -> Answer {
    serve_on(cat, &MemBlobStore::new(), req).await.answer
}

/// A bucket that leaves the tenant, or a key that does, after the
/// handler's checks and before its batch: the batch's own guards refuse
/// it, the call answers not found, and nothing is written.
#[tokio::test(flavor = "current_thread")]
async fn an_owner_change_between_the_checks_and_the_batch_writes_nothing() {
    let move_b2 = format!("UPDATE buckets SET owner = '{OTHER_T}' WHERE id = '{B2}'");
    let back_b2 = format!("UPDATE buckets SET owner = '{T}' WHERE id = '{B2}'");

    // Create, with a granted bucket moving away.
    let cat = hooked().await;
    let before = hooked_written(&cat).await;
    *cat.sql.hook.borrow_mut() = Some(move_b2.clone());
    let answer = hooked_serve(
        &cat,
        request(
            "POST",
            &keys_path(T),
            STD,
            Some("req-1"),
            Some(&create_body(&[(B1, "ro"), (B2, "ro")])),
        ),
    )
    .await;
    assert_eq!(code(&answer), (404, "bucket_not_found".into()));
    assert_eq!(hooked_written(&cat).await, before);

    // An update (a narrowing, on the standard token) with a bucket of its
    // new list moving away.
    cat.sql.inner.fixture_exec(&back_b2, &[]).await.unwrap();
    let made = hooked_serve(
        &cat,
        request(
            "POST",
            &keys_path(T),
            CONF,
            Some("req-2"),
            Some(&create_body(&[(B1, "rw"), (B2, "rw")])),
        ),
    )
    .await;
    assert_eq!(made.status, 201);
    let id = body(&made)["id"].as_str().unwrap().to_string();
    let narrow = json!({"grants": [{"bucket_id": B1, "access": "ro"}, {"bucket_id": B2, "access": "ro"}], "if_seq": 1}).to_string();
    let before = hooked_written(&cat).await;
    *cat.sql.hook.borrow_mut() = Some(move_b2.clone());
    let answer = hooked_serve(
        &cat,
        request(
            "PATCH",
            &key_path(T, &id),
            STD,
            Some("upd-1"),
            Some(&narrow),
        ),
    )
    .await;
    assert_eq!(code(&answer), (404, "bucket_not_found".into()));
    assert_eq!(hooked_written(&cat).await, before);

    // An update with the key itself moving to another tenant.
    cat.sql.inner.fixture_exec(&back_b2, &[]).await.unwrap();
    *cat.sql.hook.borrow_mut() = Some(format!(
        "UPDATE access_keys SET principal = '{OTHER_T}' WHERE access_key_id = '{id}'"
    ));
    let answer = hooked_serve(
        &cat,
        request(
            "PATCH",
            &key_path(T, &id),
            STD,
            Some("upd-2"),
            Some(&narrow),
        ),
    )
    .await;
    assert_eq!(code(&answer), (404, "key_not_found".into()));
    assert_eq!(hooked_written(&cat).await, before);
    let back_key = format!("UPDATE access_keys SET principal = '{T}' WHERE access_key_id = '{id}'");
    cat.sql.inner.fixture_exec(&back_key, &[]).await.unwrap();

    // A rename (no grant list) with the key moving to another tenant: only
    // the batch's owner guard stops it.
    *cat.sql.hook.borrow_mut() = Some(format!(
        "UPDATE access_keys SET principal = '{OTHER_T}' WHERE access_key_id = '{id}'"
    ));
    let rename = json!({"name": "moved", "if_seq": 1}).to_string();
    let answer = hooked_serve(
        &cat,
        request(
            "PATCH",
            &key_path(T, &id),
            STD,
            Some("upd-r"),
            Some(&rename),
        ),
    )
    .await;
    assert_eq!(code(&answer), (404, "key_not_found".into()));
    assert_eq!(hooked_written(&cat).await, before);
    let renamed = cat
        .sql
        .inner
        .fixture_query("SELECT count(*) FROM mgmt_keys WHERE name = 'moved'", &[])
        .await
        .unwrap();
    assert_eq!(renamed, vec![vec![SqlValue::Int(0)]]);
    cat.sql.inner.fixture_exec(&back_key, &[]).await.unwrap();

    // A newer revision committed between the checks and the batch (what a
    // concurrent update does): `409 key_changed`, nothing else written.
    *cat.sql.hook.borrow_mut() = Some(format!(
        "UPDATE mgmt_keys SET seq = 2 WHERE access_key_id = '{id}'"
    ));
    let answer = hooked_serve(
        &cat,
        request(
            "PATCH",
            &key_path(T, &id),
            STD,
            Some("upd-s"),
            Some(&narrow),
        ),
    )
    .await;
    assert_eq!(code(&answer), (409, "key_changed".into()));
    let mut seq_moved = before.clone();
    seq_moved[3] += 1;
    assert_eq!(hooked_written(&cat).await, seq_moved);
}

/// Identical creates (one `Idempotency-Key`, one body) at once: every one
/// is admitted and mints its own key before any commits (on PostgreSQL
/// each runs on its own connection), and only one applies. That one alone
/// answers a secret; every other answers the stored answer, with the same
/// id and `secret_access_key: null`, and its own minted key is never
/// written.
#[tokio::test(flavor = "current_thread")]
async fn identical_concurrent_creates_make_one_key_with_one_secret() {
    let cat = fixture().await;
    let rounds = if TestSql::postgres_selected() { 10 } else { 2 };
    let n = 6;
    for round in 0..rounds {
        let idem = format!("same-{round}");
        let body = create_body(&[(B1, "ro")]);
        let served = join_all((0..n).map(|_| {
            serve(
                &cat,
                request("POST", &keys_path(T), STD, Some(&idem), Some(&body)),
            )
        }))
        .await;
        let bodies: Vec<Value> = served.iter().map(|s| body_of(&s.answer)).collect();
        assert!(
            served.iter().all(|s| s.answer.status == 201),
            "round {round}"
        );
        let ids: std::collections::BTreeSet<&str> =
            bodies.iter().map(|b| b["id"].as_str().unwrap()).collect();
        assert_eq!(ids.len(), 1, "round {round}: {ids:?}");
        let secrets = bodies
            .iter()
            .filter(|b| !b["secret_access_key"].is_null())
            .count();
        assert_eq!(secrets, 1, "round {round}");
        assert_eq!(
            served.iter().filter(|s| s.sweep).count(),
            1,
            "round {round}"
        );
        let id = *ids.iter().next().unwrap();
        assert_eq!(
            scalar(
                &cat,
                "SELECT count(*) FROM access_keys WHERE principal = ?1",
                &[text(T)]
            )
            .await,
            round + 1,
            "round {round}"
        );
        assert_eq!(
            scalar(
                &cat,
                "SELECT count(*) FROM access_keys WHERE access_key_id = ?1",
                &[text(id)]
            )
            .await,
            1
        );
    }
}

fn body_of(a: &Answer) -> Value {
    serde_json::from_slice(&a.body).unwrap()
}

/// Twenty more keys of the tenant, as a fixture statement (none of them
/// through this plane).
fn twenty_keys() -> String {
    format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20) \
         INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, status, \
         created_at) SELECT 'AKVLFILL' || (100000000000 + i), '{T}', {blob}, 1, 'active', 1 FROM n",
        blob = if TestSql::postgres_selected() {
            "'\\x01'::bytea"
        } else {
            "x'01'"
        }
    )
}

/// The batch's own guards, each forced by a change that lands between
/// the handler's checks and its batch: the key cap, grants changed by
/// `/_admin` (which moves no revision), and a replay of the recovery
/// records. Each answers its refusal and writes nothing.
#[tokio::test(flavor = "current_thread")]
async fn the_batch_guards_hold_against_changes_after_the_checks() {
    let cat = hooked().await;

    // The cap: twenty keys arrive after the check counted none.
    let before = hooked_written(&cat).await;
    *cat.sql.hook.borrow_mut() = Some(twenty_keys());
    let answer = hooked_serve(
        &cat,
        request(
            "POST",
            &keys_path(T),
            STD,
            Some("req-cap"),
            Some(&create_body(&[(B1, "ro")])),
        ),
    )
    .await;
    assert_eq!(code(&answer), (409, "key_limit_reached".into()));
    let mut after = before.clone();
    after[0] += 20;
    assert_eq!(hooked_written(&cat).await, after);
    cat.sql
        .inner
        .fixture_exec(
            "DELETE FROM access_keys WHERE access_key_id LIKE 'AKVLFILL%'",
            &[],
        )
        .await
        .unwrap();

    let made = hooked_serve(
        &cat,
        request(
            "POST",
            &keys_path(T),
            CONF,
            Some("req-1"),
            Some(&create_body(&[(B1, "rw")])),
        ),
    )
    .await;
    assert_eq!(made.status, 201);
    let id = body(&made)["id"].as_str().unwrap().to_string();
    let path = key_path(T, &id);

    // `/_admin` adds a grant after the update read the key: a stale list
    // must not erase it.
    let before = hooked_written(&cat).await;
    *cat.sql.hook.borrow_mut() = Some(format!(
        "INSERT INTO grants(access_key_id, bucket_id, perm) VALUES ('{id}', '{B2}', 'ro')"
    ));
    let narrow = json!({"grants": [{"bucket_id": B1, "access": "ro"}], "if_seq": 1}).to_string();
    let answer = hooked_serve(
        &cat,
        request("PATCH", &path, STD, Some("upd-1"), Some(&narrow)),
    )
    .await;
    assert_eq!(code(&answer), (409, "key_changed".into()));
    let mut after = before.clone();
    after[1] += 1;
    assert_eq!(hooked_written(&cat).await, after);
    cat.sql
        .inner
        .fixture_exec(
            &format!("DELETE FROM grants WHERE access_key_id = '{id}' AND bucket_id = '{B2}'"),
            &[],
        )
        .await
        .unwrap();

    // A perm changed outside the plane (the count stays): a standard
    // token must not put `rw` back on a list read before it.
    let before = hooked_written(&cat).await;
    *cat.sql.hook.borrow_mut() = Some(format!(
        "UPDATE grants SET perm = 'ro' WHERE access_key_id = '{id}' AND bucket_id = '{B1}'"
    ));
    let keep = json!({"grants": [{"bucket_id": B1, "access": "rw"}], "name": "n", "if_seq": 1})
        .to_string();
    let answer = hooked_serve(
        &cat,
        request("PATCH", &path, STD, Some("upd-2"), Some(&keep)),
    )
    .await;
    assert_eq!(code(&answer), (409, "key_changed".into()));
    let mut after = before.clone();
    after[4] -= 1;
    assert_eq!(hooked_written(&cat).await, after);
    cat.sql
        .inner
        .fixture_exec(
            &format!("UPDATE grants SET perm = 'rw' WHERE access_key_id = '{id}'"),
            &[],
        )
        .await
        .unwrap();

    // A replay of the recovery records starts after the gate: a closing
    // update is refused too.
    let before = hooked_written(&cat).await;
    *cat.sql.hook.borrow_mut() = Some(
        "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) \
         VALUES (1, 0, 'fixture', 1) \
         ON CONFLICT(id) DO UPDATE SET rolled_back_at = excluded.rolled_back_at"
            .to_string(),
    );
    let answer = hooked_serve(
        &cat,
        request("PATCH", &path, STD, Some("upd-3"), Some(&narrow)),
    )
    .await;
    assert_eq!(answer.status, 503);
    assert_eq!(hooked_written(&cat).await, before);
}

/// An identical create applies (and fills the cap) between this call's
/// admit and its checks: the call answers the stored answer of the one
/// that applied, not the refusal.
#[tokio::test(flavor = "current_thread")]
async fn a_create_refused_after_an_identical_one_applied_answers_its_answer() {
    use velmora_bridge::mgmt::contract::idem::{fingerprint, hex, key_hash, TokenClass};
    let cat = hooked().await;
    let body = create_body(&[(B1, "ro")]);
    let scope = velmora_bridge::idem::Scope::new(T, None, &key_hash("req-1")).hex();
    let fp = hex(&fingerprint(
        TokenClass::Standard,
        "POST",
        &keys_path(T),
        Some(ACTING),
        body.as_bytes(),
    ));
    let stored = r#"{"id":"AKVLWINNER0000000001","secret_access_key":null}"#;
    *cat.sql.query_hook.borrow_mut() = Some((
        "SELECT count(*) FROM access_keys WHERE principal",
        vec![
            twenty_keys(),
            format!(
                "INSERT INTO mgmt_idempotency(scope_sha256, fingerprint, rid, answer_status, \
                 answer_body, applied_at_ms, expires_at_ms) VALUES ('{scope}', '{fp}', '{}', 201, \
                 '{stored}', 0, 9000000000000000)",
                "0".repeat(32)
            ),
        ],
    ));
    let answer = hooked_serve(
        &cat,
        request("POST", &keys_path(T), STD, Some("req-1"), Some(&body)),
    )
    .await;
    assert_eq!(answer.status, 201);
    assert_eq!(String::from_utf8(answer.body).unwrap(), stored);
}

/// On the legacy D1 backend (no `mgmt_keys` table) a key delete marks
/// nothing and still deletes, as before the management plane.
#[tokio::test(flavor = "current_thread")]
async fn a_key_delete_without_the_key_table_still_deletes() {
    use velmora_bridge::Catalog;
    let cat = hooked().await;
    cat.sql
        .inner
        .fixture_script("DROP TABLE mgmt_keys")
        .unwrap();
    cat.sql.mgmt_keys.set(false);
    assert_eq!(
        cat.delete_access_keys(&[OTHER_KEY.to_string()], NOW)
            .await
            .unwrap(),
        1
    );
    let left = cat
        .sql
        .inner
        .fixture_query(
            "SELECT count(*) FROM access_keys WHERE access_key_id = ?1",
            &[text(OTHER_KEY)],
        )
        .await
        .unwrap();
    assert_eq!(left, vec![vec![SqlValue::Int(0)]]);
}
