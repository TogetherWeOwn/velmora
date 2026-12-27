use std::cell::{Cell, RefCell};

use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::mgmt::contract::{examples, idem::TokenClass};
use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig};
use velmora_bridge::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::tenancy::{self, tenant_id_for};
use velmora_bridge::testkit::{MemBlobStore, TestKek, TestSql};
use velmora_bridge::{
    ports::Dialect, Body, Catalog, Method, Row, S3Request, Sql, SqlValue, UnixMs,
};

const NOW: UnixMs = UnixMs(1_763_900_000_000);

const STD: &str = "fixture-standard-0123456789abcdef0123456789";
const CONF: &str = "fixture-confirmed-0123456789abcdef0123456789";
const OTHER_T: &str = "t_0000000000000002";
const OTHER_B: &str = "b_0000000000000002";
const MISSING_B: &str = "b_0000000000000003";
const EMPTY_B: &str = "b_0000000000000004";
const TENANT: &str = examples::TENANT;
const BUCKET: &str = examples::BUCKET;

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

async fn tenant(cat: &Cat, id: &str, external_ref: &str) {
    cat.sql
        .fixture_exec(
            "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
         VALUES (?1, ?2, 1763800000000, 1763800000000)",
            &[text(id), text(external_ref)],
        )
        .await
        .unwrap();
}

async fn bucket(cat: &Cat, tenant: &str, id: &str, name: &str) {
    cat.sql
        .fixture_exec(
            "INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, created_at) \
         VALUES (?1, ?2, ?3, ?4, 1, 1763800200000)",
            &[text(id), text(name), text(tenant), SqlValue::Blob(vec![0])],
        )
        .await
        .unwrap();
}

async fn object(cat: &Cat, bucket: &str, key: &str, size: i64) {
    let id = format!("{bucket}/{key}");
    cat.sql
        .fixture_exec(
            "INSERT INTO generations(id, bucket_id, key, state, size, etag, content_json, \
         user_meta_json, extent_count, created_at) \
         VALUES (?1, ?2, ?3, 'live', ?4, 'etag', '{}', '{}', 0, 1763800400000)",
            &[text(&id), text(bucket), text(key), SqlValue::Int(size)],
        )
        .await
        .unwrap();
    cat.sql
        .fixture_exec(
            "INSERT INTO objects(bucket_id, key, generation_id) VALUES (?1, ?2, ?3)",
            &[text(bucket), text(key), text(&id)],
        )
        .await
        .unwrap();
}

async fn fixture() -> Cat {
    let cat = SqlCatalog::new(TestSql::with_schema().unwrap());
    tenant(&cat, TENANT, "workspace-a").await;
    tenant(&cat, OTHER_T, "workspace-b").await;
    bucket(&cat, TENANT, BUCKET, "photos").await;
    bucket(&cat, OTHER_T, OTHER_B, "gone").await;
    object(&cat, BUCKET, "2026/a.jpg", 1_048_576).await;
    object(&cat, BUCKET, "2026/11/x", 1).await;
    object(&cat, BUCKET, "2026/z.jpg", 1).await;
    object(&cat, OTHER_B, "private", 123).await;
    for (id, count, bytes) in [(BUCKET, 42, 52_428_800), (OTHER_B, 11, 123)] {
        cat.sql
            .fixture_exec(
                "INSERT INTO usage_buckets(kind, bucket_id, live_objects, live_bytes) \
             VALUES (1, ?1, ?2, ?3) ON CONFLICT(kind, bucket_id) DO UPDATE SET \
             live_objects = excluded.live_objects, live_bytes = excluded.live_bytes",
                &[text(id), SqlValue::Int(count), SqlValue::Int(bytes)],
            )
            .await
            .unwrap();
    }
    cat
}

fn request(
    method: &str,
    path: &str,
    token: &str,
    acting: Option<&str>,
    idem: Option<&str>,
    body: Option<&str>,
) -> S3Request {
    let mut headers = vec![("authorization".into(), format!("Bearer {token}"))];
    for (name, value) in [
        ("kofra-acting-owner-ref", acting),
        ("idempotency-key", idem),
    ] {
        if let Some(value) = value {
            headers.push((name.into(), value.into()));
        }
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

fn plane<'a, S: Sql>(
    catalog: &'a SqlCatalog<S>,
    safety: &'a MemBlobStore,
) -> gate::Plane<'a, SqlCatalog<S>, MemBlobStore> {
    gate::Plane {
        catalog,
        safety,
        maintenance: Maintenance::Off,
        grant_prefix_writes: false,
        presign: None,
        meter: None,
    }
}

async fn send(cat: &Cat, req: S3Request) -> Answer {
    send_with_safety(cat, &MemBlobStore::new(), req).await
}

async fn send_with_safety(cat: &Cat, safety: &MemBlobStore, req: S3Request) -> Answer {
    send_with_sweep(cat, safety, req, |_| {}).await
}

async fn send_with_sweep(
    cat: &Cat,
    safety: &MemBlobStore,
    req: S3Request,
    schedule: impl FnOnce(u32),
) -> Answer {
    gate::serve(
        &plane(cat, safety),
        &config(),
        req,
        NOW,
        &TestKek::new(),
        |event| panic!("unexpected management event: {event}"),
        schedule,
    )
    .await
    .answer
}

async fn get(cat: &Cat, sub: &str) -> Answer {
    send(
        cat,
        request(
            "GET",
            &format!("/v1/tenants/{TENANT}{sub}"),
            STD,
            None,
            None,
            None,
        ),
    )
    .await
}

async fn delete(cat: &Cat, id: &str, token: &str, idem: Option<&str>) -> Answer {
    send(
        cat,
        request(
            "DELETE",
            &format!("/v1/tenants/{TENANT}/buckets/{id}"),
            token,
            Some(examples::OWNER_REF),
            idem,
            None,
        ),
    )
    .await
}

async fn objects(cat: &Cat, body: &str) -> Answer {
    send(
        cat,
        request(
            "POST",
            &format!("/v1/tenants/{TENANT}/objects/list"),
            STD,
            Some(examples::OWNER_REF),
            None,
            Some(body),
        ),
    )
    .await
}

#[expect(clippy::disallowed_types)]
fn body(a: &Answer) -> Value {
    serde_json::from_slice(&a.body).unwrap()
}

#[expect(clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn bucket_read_list_lookup_usage_and_objects_match_examples() {
    let cat = fixture().await;
    for example in examples::EXAMPLES.iter().filter(|e| {
        matches!(
            e.call,
            "tenant"
                | "buckets"
                | "(name lookup)"
                | "bucket"
                | "usage"
                | "usage_buckets"
                | "objects"
        )
    }) {
        let token = match example.token {
            TokenClass::Standard => STD,
            TokenClass::Confirmed => CONF,
        };
        let answer = send(
            &cat,
            request(
                example.method,
                example.path,
                token,
                example.acting,
                example.idempotency_key,
                example.request,
            ),
        )
        .await;
        assert_eq!(
            answer.status, example.status,
            "{}: {}",
            example.call, answer.code
        );
        let actual = body(&answer);
        let mut expected: Value = serde_json::from_str(example.answer.unwrap()).unwrap();
        match example.call {
            "tenant" => expected["limits"]["storage_bytes"] = Value::Null,
            "usage" => expected["storage_limit_bytes"] = Value::Null,
            _ => {}
        }
        assert_eq!(actual, expected, "{}", example.call);
    }
    let prefix_page = objects(
        &cat,
        &json!({"bucket_id":BUCKET,"prefix":"2026/","delimiter":"/","limit":1}).to_string(),
    )
    .await;
    assert_eq!(prefix_page.status, 200);
    assert_eq!(
        body(&prefix_page),
        json!({"objects":[],"prefixes":["2026/11/"],"next":"p2026/11/"})
    );
    let after_prefix = objects(
        &cat,
        &json!({"bucket_id":BUCKET,"prefix":"2026/","delimiter":"/","limit":1,"after":"p2026/11/"})
            .to_string(),
    )
    .await;
    assert_eq!(after_prefix.status, 200);
    assert_eq!(body(&after_prefix)["next"], "k2026/a.jpg");
    let next_page = objects(&cat, &json!({"bucket_id":BUCKET,"prefix":"2026/","delimiter":"/","limit":2,"after":"k2026/a.jpg"}).to_string()).await;
    assert_eq!(next_page.status, 200);
    assert_eq!(
        body(&next_page),
        json!({"objects":[{"key":"2026/z.jpg","size_bytes":1,"last_modified_ms":1763800400000_i64}],"prefixes":[],"next":null})
    );
}

#[tokio::test(flavor = "current_thread")]
async fn object_snapshot_distinguishes_empty_and_bounded_unicode_groups() {
    let cat = fixture().await;
    let empty = objects(
        &cat,
        &json!({"bucket_id":BUCKET,"prefix":"missing/","limit":1}).to_string(),
    )
    .await;
    assert_eq!(empty.status, 200);
    assert_eq!(
        body(&empty),
        json!({"objects":[],"prefixes":[],"next":null})
    );
    let largest = "\u{10ffff}";
    let grouped = format!("high/\u{d7ff}{largest}");
    for suffix in ['a', 'b', 'c'] {
        object(&cat, BUCKET, &format!("{grouped}{suffix}"), 1).await;
    }
    let next_key = "high/\u{e000}";
    object(&cat, BUCKET, next_key, 1).await;
    let first = objects(
        &cat,
        &json!({"bucket_id":BUCKET,"prefix":"high/","delimiter":largest,"limit":1}).to_string(),
    )
    .await;
    let cursor = format!("p{grouped}");
    assert_eq!(first.status, 200);
    assert_eq!(
        body(&first),
        json!({"objects":[],"prefixes":[grouped],"next":cursor})
    );
    let rest = objects(
        &cat,
        &json!({"bucket_id":BUCKET,"prefix":"high/","delimiter":largest,"limit":1,"after":cursor})
            .to_string(),
    )
    .await;
    assert_eq!(rest.status, 200);
    assert_eq!(body(&rest)["objects"][0]["key"], next_key);
    assert_eq!(body(&rest)["next"], Value::Null);
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_bucket_read() {
    let cat = fixture().await;
    let other = get(&cat, &format!("/buckets/{OTHER_B}")).await;
    assert_eq!(other, get(&cat, &format!("/buckets/{MISSING_B}")).await);
    assert_eq!(
        other,
        Answer::refused(velmora_bridge::mgmt::contract::Code::BucketNotFound)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_bucket_lookup() {
    let cat = fixture().await;
    assert_eq!(
        body(&get(&cat, "/buckets?name=gone").await),
        json!({"items":[],"next":null})
    );
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_bucket_list() {
    let cat = fixture().await;
    let listed = get(&cat, "/buckets?limit=1").await;
    assert_eq!(listed.status, 200);
    assert_eq!(body(&listed)["items"][0]["id"], BUCKET);
    assert_eq!(body(&listed)["next"], Value::Null);
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_delete() {
    let cat = fixture().await;
    bucket(&cat, OTHER_T, EMPTY_B, "empty-bucket").await;
    let other = delete(&cat, EMPTY_B, CONF, Some("confirm-delete")).await;
    assert_eq!(
        other,
        delete(&cat, MISSING_B, CONF, Some("confirm-delete")).await
    );
    assert_eq!(
        other,
        Answer::refused(velmora_bridge::mgmt::contract::Code::BucketNotFound)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_objects() {
    let cat = fixture().await;
    let other = objects(&cat, &json!({"bucket_id":OTHER_B,"limit":1}).to_string()).await;
    let absent = objects(&cat, &json!({"bucket_id":MISSING_B,"limit":1}).to_string()).await;
    assert_eq!(other, absent);
    assert_eq!(
        other,
        Answer::refused(velmora_bridge::mgmt::contract::Code::BucketNotFound)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_usage_page() {
    let cat = fixture().await;
    let per = get(&cat, "/usage/buckets?limit=1").await;
    assert_eq!(per.status, 200);
    let page = body(&per);
    assert_eq!(page["items"][0]["bucket_id"], BUCKET);
    assert_eq!(page["next"], Value::Null);
}

#[tokio::test(flavor = "current_thread")]
async fn owner_boundary_usage_total() {
    let cat = fixture().await;
    let total = get(&cat, "/usage").await;
    assert_eq!(total.status, 200);
    let total = body(&total);
    assert_eq!(total["object_count"], 42);
    assert_eq!(total["stored_bytes"], 52_428_800);
    assert_eq!(total["storage_limit_bytes"], Value::Null);
}

#[tokio::test(flavor = "current_thread")]
async fn usage_counts_owned_buckets_on_both_sides_of_the_batch_boundary() {
    let cat = fixture().await;
    for n in 1000..=1256 {
        bucket(&cat, TENANT, &format!("b_{n:016x}"), &format!("many-{n}")).await;
    }
    cat.sql
        .fixture_exec(
            "INSERT INTO usage_buckets(kind, bucket_id, live_objects, live_bytes) \
         SELECT 1, id, 1, 2 FROM buckets WHERE owner = ?1 AND name LIKE 'many-%'",
            &[text(TENANT)],
        )
        .await
        .unwrap();
    let answer = get(&cat, "/usage").await;
    assert_eq!(answer.status, 200);
    let usage = body(&answer);
    assert_eq!(usage["object_count"], 42 + 257);
    assert_eq!(usage["stored_bytes"], 52_428_800 + 257 * 2);
}

#[expect(clippy::disallowed_methods)]
async fn assert_stored(cat: &Cat, when: &str, objects: u64, bytes: u64) {
    let usage = get(cat, "/usage").await;
    assert_eq!(usage.status, 200, "{when}");
    let mut answers = vec![("usage", body(&usage))];
    for sub in ["/usage/buckets", "/buckets", "/buckets?name=photos"] {
        let page = get(cat, sub).await;
        assert_eq!(page.status, 200, "{when}: {sub}");
        let page = body(&page);
        let row = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["bucket"] == "photos" || row["name"] == "photos")
            .unwrap();
        answers.push((sub, row.clone()));
    }
    let one = get(cat, &format!("/buckets/{BUCKET}")).await;
    assert_eq!(one.status, 200, "{when}");
    answers.push(("bucket", body(&one)));
    for (name, answer) in answers {
        assert_eq!(
            (&answer["object_count"], &answer["stored_bytes"]),
            (&json!(objects), &json!(bytes)),
            "{when}: {name}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn stored_totals_are_right_whether_or_not_the_counters_are_on() {
    let cat = SqlCatalog::new(TestSql::with_schema_unarmed().unwrap());
    tenant(&cat, TENANT, "workspace-a").await;
    tenant(&cat, OTHER_T, "workspace-b").await;
    bucket(&cat, TENANT, BUCKET, "photos").await;
    bucket(&cat, TENANT, EMPTY_B, "unused").await;
    bucket(&cat, OTHER_T, OTHER_B, "gone").await;
    object(&cat, OTHER_B, "private", 1_000).await;
    assert_stored(&cat, "empty, never counted", 0, 0).await;

    object(&cat, BUCKET, "a", 20).await;
    object(&cat, BUCKET, "b", 3).await;
    assert_stored(&cat, "never counted", 2, 23).await;

    assert!(cat
        .usage_recount_start(NOW, false, false, false)
        .await
        .unwrap());
    cat.usage_recount_step(1, NOW).await.unwrap();
    object(&cat, BUCKET, "c", 100).await;
    assert!(cat.usage_recounts().await.unwrap().0.running);
    assert_stored(&cat, "first recount running", 3, 123).await;
    while cat.usage_recounts().await.unwrap().0.running {
        cat.usage_recount_step(1, NOW).await.unwrap();
    }
    assert_stored(&cat, "counters on", 3, 123).await;

    cat.usage_off().await.unwrap();
    object(&cat, BUCKET, "d", 1_000).await;
    assert_stored(&cat, "counters off again", 4, 1_123).await;
    cat.sql
        .fixture_script("DELETE FROM objects; UPDATE generations SET state = 'superseded';")
        .unwrap();
    assert_stored(&cat, "emptied, counters off", 0, 0).await;
}

#[tokio::test(flavor = "current_thread")]
async fn management_dispatch_preserves_gate_checks_on_real_handlers() {
    let cat = fixture().await;
    let list = format!("/v1/tenants/{TENANT}/objects/list");
    let valid = json!({"bucket_id":BUCKET,"limit":1}).to_string();
    let array = json!([BUCKET, null, null, null, 1]).to_string();
    let invalid = [
        (
            "invalid-fixture-token-0123456789abcdef",
            Some(examples::OWNER_REF),
            valid.as_str(),
            "unauthenticated",
        ),
        (STD, None, valid.as_str(), "bad_request"),
        (
            STD,
            Some(examples::OWNER_REF),
            array.as_str(),
            "bad_request",
        ),
    ];
    for (token, acting, body, code) in invalid {
        assert_eq!(
            send(
                &cat,
                request("POST", &list, token, acting, None, Some(body))
            )
            .await
            .code,
            code
        );
    }
    let valid_request = || {
        request(
            "POST",
            &list,
            STD,
            Some(examples::OWNER_REF),
            None,
            Some(&valid),
        )
    };
    assert_eq!(send(&cat, valid_request()).await.status, 200);
    let off = gate::serve(
        &plane(&cat, &MemBlobStore::new()),
        &MgmtConfig::Off,
        valid_request(),
        NOW,
        &TestKek::new(),
        |event| panic!("unexpected management event: {event}"),
        |_| panic!("unexpected sweep"),
    )
    .await;
    assert_eq!(off.answer, gate::off());
    let missing = "/v1/tenants/t_0000000000000003/objects/list";
    assert_eq!(
        send(
            &cat,
            request(
                "POST",
                missing,
                STD,
                Some(examples::OWNER_REF),
                None,
                Some(&valid)
            )
        )
        .await
        .code,
        "tenant_not_found"
    );
    cat.sql
        .fixture_exec(
            "UPDATE tenants SET state = 'deleting' WHERE id = ?1",
            &[text(TENANT)],
        )
        .await
        .unwrap();
    assert_eq!(send(&cat, valid_request()).await.code, "tenant_unavailable");
    cat.sql
        .fixture_exec(
            "UPDATE tenants SET state = 'active' WHERE id = ?1",
            &[text(TENANT)],
        )
        .await
        .unwrap();
    cat.sql.fixture_exec(
        "INSERT INTO mgmt_tokens_disabled (token_sha256, token_class, disabled_at_ms, reason) VALUES (?1, 'standard', 1, 'revoked')",
        &[text(&digest(STD))],
    ).await.unwrap();
    assert_eq!(send(&cat, valid_request()).await.code, "unauthenticated");
}

async fn bucket_create_fixture() -> Cat {
    let cat = SqlCatalog::new(TestSql::with_schema().unwrap());
    tenant(&cat, TENANT, "workspace-a").await;
    tenant(&cat, OTHER_T, "workspace-b").await;
    cat
}

fn bucket_create_request(owner: &str, name: &str, key: &str) -> S3Request {
    request(
        "POST",
        &format!("/v1/tenants/{owner}/buckets"),
        STD,
        Some(examples::OWNER_REF),
        Some(key),
        Some(&json!({"name": name}).to_string()),
    )
}

#[expect(clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn bucket_create_matches_the_wire_example_and_replays_exact_bytes() {
    let cat = bucket_create_fixture().await;
    let example = examples::EXAMPLES
        .iter()
        .find(|e| e.call == "create_bucket")
        .unwrap();
    let create = || {
        request(
            example.method,
            example.path,
            STD,
            example.acting,
            example.idempotency_key,
            example.request,
        )
    };
    let applied = send(&cat, create()).await;
    assert_eq!((applied.status, applied.code), (example.status, ""));
    let stored = cat.bucket_by_name("photos").await.unwrap().unwrap();
    assert_eq!(stored.owner, TENANT);
    assert!(!stored.disposable);
    assert!(velmora_bridge::mgmt::contract::ids::valid_bucket_id(
        stored.id.as_str()
    ));
    let mut expected: Value = serde_json::from_str(example.answer.unwrap()).unwrap();
    expected["id"] = json!(stored.id.as_str());
    expected["created_at_ms"] = json!(NOW.0);
    assert_eq!(body(&applied), expected);
    assert_eq!(send(&cat, create()).await, applied);

    let changed = request(
        example.method,
        example.path,
        STD,
        example.acting,
        example.idempotency_key,
        Some(r#"{"name":"videos"}"#),
    );
    let mut changed_target = create();
    changed_target.raw_target.push('?');
    for req in [changed, changed_target] {
        let reused = send(&cat, req).await;
        assert_eq!(
            (reused.status, reused.code),
            (422, "idempotency_key_reused")
        );
    }
    assert!(cat.bucket_by_name("videos").await.unwrap().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn bucket_create_rejects_invalid_name_without_consuming_the_key() {
    let cat = bucket_create_fixture().await;
    let key = "name-validation-key";
    let rejected = send(&cat, bucket_create_request(TENANT, "Bad.Name", key)).await;
    assert_eq!((rejected.status, rejected.code), (400, "bad_request"));
    assert!(cat.bucket_by_name("Bad.Name").await.unwrap().is_none());

    let scope = velmora_bridge::idem::Scope::new(
        TENANT,
        None,
        &velmora_bridge::mgmt::contract::idem::key_hash(key),
    );
    let rows = cat
        .sql
        .fixture_query(
            "SELECT 1 FROM mgmt_idempotency WHERE scope_sha256 = ?1",
            &[text(&scope.hex())],
        )
        .await
        .unwrap();
    assert!(rows.is_empty());
    assert_eq!(
        send(&cat, bucket_create_request(TENANT, "valid-name", key))
            .await
            .status,
        201
    );
}

async fn assert_bucket_create_fingerprint_conflict(token: &str, acting: &str) {
    let cat = bucket_create_fixture().await;
    let path = format!("/v1/tenants/{TENANT}/buckets");
    let create = |token, acting| {
        request(
            "POST",
            &path,
            token,
            Some(acting),
            Some("fingerprint-key"),
            Some(r#"{"name":"fingerprint-bucket"}"#),
        )
    };
    let first = send(&cat, create(STD, examples::OWNER_REF)).await;
    assert_eq!(first.status, 201);
    let reused = send(&cat, create(token, acting)).await;
    assert_eq!(
        (reused.status, reused.code),
        (422, "idempotency_key_reused")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn bucket_create_fingerprint_binds_the_acting_ref() {
    assert_bucket_create_fingerprint_conflict(STD, "usr_01JD2Q9A7N").await;
}

#[tokio::test(flavor = "current_thread")]
async fn bucket_create_fingerprint_binds_the_token_class() {
    assert_bucket_create_fingerprint_conflict(CONF, examples::OWNER_REF).await;
}

#[tokio::test(flavor = "current_thread")]
async fn bucket_create_refuses_a_name_owned_by_another_tenant() {
    let cat = bucket_create_fixture().await;
    let winner = send(
        &cat,
        bucket_create_request(TENANT, "shared-name", "same-key"),
    )
    .await;
    assert_eq!(winner.status, 201);
    let loser = send(
        &cat,
        bucket_create_request(OTHER_T, "shared-name", "same-key"),
    )
    .await;
    assert_eq!((loser.status, loser.code), (409, "bucket_already_exists"));
    assert_eq!(body(&loser), json!({"code": "bucket_already_exists"}));
    assert_eq!(
        cat.bucket_by_name("shared-name")
            .await
            .unwrap()
            .unwrap()
            .owner,
        TENANT
    );
    let other = send(
        &cat,
        bucket_create_request(OTHER_T, "another-name", "same-key"),
    )
    .await;
    assert_eq!(other.status, 201);
}

#[tokio::test(flavor = "current_thread")]
async fn postgres_concurrent_tenants_get_one_bucket_for_one_name() {
    if !TestSql::postgres_selected() {
        return;
    }
    let cat = bucket_create_fixture().await;
    let start = tokio::sync::Barrier::new(2);
    let race = |owner| {
        let (start, cat) = (&start, &cat);
        async move {
            start.wait().await;
            send(cat, bucket_create_request(owner, "racing-name", "same-key")).await
        }
    };
    let (a, b) = tokio::join!(race(TENANT), race(OTHER_T));
    let (winner, owner, loser) = if a.status == 201 {
        (&a, TENANT, &b)
    } else {
        (&b, OTHER_T, &a)
    };
    assert_eq!(winner.status, 201);
    assert_eq!((loser.status, loser.code), (409, "bucket_already_exists"));
    let stored = cat.bucket_by_name("racing-name").await.unwrap().unwrap();
    assert_eq!(stored.owner, owner);
    assert_eq!(body(winner)["id"], stored.id.as_str());
}

#[tokio::test(flavor = "current_thread")]
async fn applied_bucket_create_queues_the_bounded_sweep_without_awaiting_it() {
    let cat = bucket_create_fixture().await;
    let safety = MemBlobStore::new();
    let expired_scope = "0".repeat(64);
    cat.sql.fixture_exec(
        "INSERT INTO mgmt_idempotency (scope_sha256, fingerprint, rid, answer_status, answer_body, applied_at_ms, expires_at_ms) \
         VALUES (?1, ?1, ?2, 201, '{}', 0, 1)",
        &[text(&expired_scope), text(&"0".repeat(32))],
    ).await.unwrap();
    let still_stored = || async {
        !cat.sql
            .fixture_query(
                "SELECT 1 FROM mgmt_idempotency WHERE scope_sha256 = ?1",
                &[text(&expired_scope)],
            )
            .await
            .unwrap()
            .is_empty()
    };
    let queued = RefCell::new(None);
    let create = || bucket_create_request(TENANT, "swept-on-create", "sweep-key");
    let applied = send_with_sweep(&cat, &safety, create(), |limit| {
        assert_eq!(limit, velmora_bridge::idem::SWEEP_LIMIT);
        let catalog = &cat;
        queued.replace(Some(async move { catalog.idem_sweep(limit).await }));
    })
    .await;
    assert_eq!(applied.status, 201);
    assert!(
        still_stored().await,
        "the sweep must not run on the response path"
    );
    let sweep = queued
        .into_inner()
        .expect("applied create schedules a sweep");
    assert_eq!(sweep.await.unwrap(), 1);
    assert!(!still_stored().await);

    let replay =
        send_with_sweep(&cat, &safety, create(), |_| panic!("replay must not sweep")).await;
    assert_eq!(replay, applied);
}

#[tokio::test(flavor = "current_thread")]
async fn bucket_create_rejects_queries_before_writing() {
    let cat = bucket_create_fixture().await;
    let mut create = bucket_create_request(TENANT, "query-name", "request-one");
    create.raw_target.push_str("?dry_run=true");
    let invalid = send(&cat, create).await;
    assert_eq!((invalid.status, invalid.code), (400, "bad_request"));
    assert!(cat.bucket_by_name("query-name").await.unwrap().is_none());
}

#[expect(clippy::disallowed_methods)]
#[tokio::test(flavor = "current_thread")]
async fn keyset_pages_use_the_last_returned_name_even_after_deletion() {
    let cat = fixture().await;
    bucket(&cat, TENANT, EMPTY_B, "first-bucket").await;
    for route in ["/buckets", "/usage/buckets"] {
        let first = get(&cat, &format!("{route}?limit=1")).await;
        assert_eq!(body(&first)["next"], "nfirst-bucket");
    }
    assert_eq!(
        delete(&cat, EMPTY_B, CONF, Some("confirm-delete"))
            .await
            .status,
        204
    );
    for route in ["/buckets", "/usage/buckets"] {
        let next = get(&cat, &format!("{route}?after=nfirst-bucket&limit=1")).await;
        assert_eq!(next.status, 200);
        assert_eq!(body(&next)["items"].as_array().unwrap().len(), 1);
        assert_eq!(body(&next)["next"], Value::Null);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn delete_requires_confirmed_and_idempotency_and_leaves_nonempty_buckets() {
    let cat = fixture().await;
    bucket(&cat, TENANT, EMPTY_B, "empty-bucket").await;
    assert_eq!(
        delete(&cat, EMPTY_B, STD, Some("confirm-delete"))
            .await
            .code,
        "insufficient_scope"
    );
    assert_eq!(
        delete(&cat, EMPTY_B, CONF, None).await.code,
        "idempotency_key_required"
    );
    assert_eq!(
        delete(&cat, BUCKET, CONF, Some("confirm-delete"))
            .await
            .code,
        "bucket_not_empty"
    );
    let deleted = delete(&cat, EMPTY_B, CONF, Some("confirm-delete")).await;
    assert_eq!(deleted.status, 204);
    assert!(deleted.body.is_empty());
    assert_eq!(
        delete(&cat, EMPTY_B, CONF, Some("confirm-delete"))
            .await
            .code,
        "bucket_not_found"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn undefined_queries_are_refused_before_any_effect() {
    let cat = fixture().await;
    bucket(&cat, TENANT, EMPTY_B, "empty-bucket").await;
    let path = format!("/v1/tenants/{TENANT}/buckets/{EMPTY_B}?dry_run=true");
    let answer = send(
        &cat,
        request(
            "DELETE",
            &path,
            CONF,
            Some(examples::OWNER_REF),
            Some("confirm-delete"),
            None,
        ),
    )
    .await;
    assert_eq!((answer.status, answer.code), (400, "bad_request"));
    assert_eq!(get(&cat, &format!("/buckets/{EMPTY_B}")).await.status, 200);
    for sub in [
        "?unused=1",
        "/usage?unused=1",
        "/usage/buckets?unused=1",
        "/buckets?unused=1",
        "/buckets/b_00aa11bb22cc33dd?unused=1",
    ] {
        let answer = get(&cat, sub).await;
        assert_eq!((answer.status, answer.code), (400, "bad_request"), "{sub}");
    }
    let body = json!({"bucket_id":BUCKET,"limit":1}).to_string();
    let path = format!("/v1/tenants/{TENANT}/objects/list?unused=1");
    assert_eq!(
        send(
            &cat,
            request(
                "POST",
                &path,
                STD,
                Some(examples::OWNER_REF),
                None,
                Some(&body)
            )
        )
        .await
        .code,
        "bad_request"
    );
    let create = send(
        &cat,
        request(
            "POST",
            "/v1/tenants?unused=1",
            CONF,
            None,
            Some("workspace-new"),
            Some(r#"{"external_ref":"workspace-new"}"#),
        ),
    )
    .await;
    assert_eq!((create.status, create.code), (400, "bad_request"));
    assert!(cat
        .tenant_by_external_ref("workspace-new")
        .await
        .unwrap()
        .is_none());
}

#[expect(clippy::disallowed_methods)]
#[tokio::test(flavor = "current_thread")]
async fn values_above_the_wire_integer_limit_are_not_returned() {
    let cat = fixture().await;
    let expected = if TestSql::postgres_selected() {
        (500, "internal_error")
    } else {
        (503, "service_unavailable")
    };
    cat.sql
        .fixture_exec(
            "UPDATE usage_buckets SET live_bytes = 9007199254740992 WHERE kind = 1 AND bucket_id = ?1",
            &[text(BUCKET)],
        )
        .await
        .unwrap();
    for sub in [
        "/buckets",
        "/usage",
        "/usage/buckets",
        "/buckets/b_00aa11bb22cc33dd",
    ] {
        let answer = get(&cat, sub).await;
        assert_eq!((answer.status, answer.code), expected, "{sub}");
    }
    cat.sql
        .fixture_exec(
            "UPDATE tenants SET created_at_ms = 9007199254740992 WHERE id = ?1",
            &[text(TENANT)],
        )
        .await
        .unwrap();
    let answer = get(&cat, "").await;
    assert_eq!((answer.status, answer.code), expected);

    cat.sql
        .fixture_exec(
            "UPDATE tenants SET created_at_ms = ?2 WHERE id = ?1",
            &[text(TENANT), SqlValue::Int(NOW.0)],
        )
        .await
        .unwrap();
    let listing = json!({"bucket_id":BUCKET,"limit":1}).to_string();
    let answer = objects(&cat, &listing).await;
    assert_eq!(answer.status, 200);
    assert_eq!(body(&answer)["objects"].as_array().unwrap().len(), 1);
    cat.sql
        .fixture_exec(
            "UPDATE generations SET created_at = 9007199254740992 WHERE bucket_id = ?1",
            &[text(BUCKET)],
        )
        .await
        .unwrap();
    let answer = objects(&cat, &listing).await;
    assert_eq!((answer.status, answer.code), expected);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_measurement_does_not_stop_a_delete() {
    let cat = fixture().await;
    bucket(&cat, TENANT, EMPTY_B, "unused").await;
    cat.sql
        .fixture_script(
            "INSERT INTO usage_buckets(kind, bucket_id, live_objects, live_bytes) \
             VALUES (1, 'b_0000000000000004', 0, 0); \
             UPDATE usage_buckets SET live_bytes = -1;",
        )
        .unwrap();
    for (id, status, code) in [(BUCKET, 409, "bucket_not_empty"), (EMPTY_B, 204, "")] {
        let read = get(&cat, &format!("/buckets/{id}")).await;
        assert_eq!((read.status, read.code), (503, "service_unavailable"));
        let deleted = delete(&cat, id, CONF, Some(id)).await;
        assert_eq!((deleted.status, deleted.code), (status, code));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn delete_refuses_an_empty_bucket_with_retained_history() {
    let cat = fixture().await;
    cat.sql
        .fixture_exec("DELETE FROM objects WHERE bucket_id = ?1", &[text(BUCKET)])
        .await
        .unwrap();
    cat.sql
        .fixture_exec(
            "UPDATE generations SET state = 'deleted' WHERE bucket_id = ?1",
            &[text(BUCKET)],
        )
        .await
        .unwrap();
    let answer = delete(&cat, BUCKET, CONF, Some("confirm-delete")).await;
    assert_eq!((answer.status, answer.code), (409, "bucket_not_empty"));
    assert_eq!(get(&cat, &format!("/buckets/{BUCKET}")).await.status, 200);
}

struct WriteAfterRead {
    sql: TestSql,
    reads: Cell<usize>,
    matches: fn(&str) -> bool,
    writes: &'static str,
}

impl Sql for WriteAfterRead {
    async fn query(&self, sql: &str, params: &[SqlValue]) -> velmora_bridge::Result<Vec<Row>> {
        let result = self.sql.query(sql, params).await?;
        if (self.matches)(sql) {
            let seen = self.reads.get();
            self.reads.set(seen + 1);
            if seen == 0 {
                self.sql.fixture_script(self.writes)?;
            }
        }
        Ok(result)
    }

    async fn exec(&self, sql: &str, params: &[SqlValue]) -> velmora_bridge::Result<u64> {
        self.sql.exec(sql, params).await
    }

    async fn batch(
        &self,
        stmts: Vec<(&'static str, Vec<SqlValue>)>,
    ) -> velmora_bridge::Result<Vec<u64>> {
        self.sql.batch(stmts).await
    }

    fn dialect(&self) -> Dialect {
        self.sql.dialect()
    }
}

async fn send_read(cat: &SqlCatalog<WriteAfterRead>, req: S3Request) -> Answer {
    gate::serve(
        &plane(cat, &MemBlobStore::new()),
        &config(),
        req,
        NOW,
        &TestKek::new(),
        |event| panic!("unexpected management event: {event}"),
        |_| panic!("unexpected sweep"),
    )
    .await
    .answer
}

#[tokio::test(flavor = "current_thread")]
async fn usage_total_comes_from_one_snapshot_during_counter_updates() {
    let cat = fixture().await;
    for n in 1000..=1256 {
        bucket(&cat, TENANT, &format!("b_{n:016x}"), &format!("many-{n}")).await;
    }
    cat.sql
        .fixture_exec(
            "INSERT INTO usage_buckets(kind, bucket_id, live_objects, live_bytes) \
         SELECT 1, id, 1, 2 FROM buckets WHERE owner = ?1 AND name LIKE 'many-%'",
            &[text(TENANT)],
        )
        .await
        .unwrap();
    let cat = SqlCatalog::new(WriteAfterRead {
        sql: cat.sql, reads: Cell::new(0), matches: |sql| sql.contains("usage_buckets"),
        writes: "UPDATE usage_buckets SET live_objects = live_objects + 10, live_bytes = live_bytes + 100;",
    });
    let answer = send_read(
        &cat,
        request(
            "GET",
            &format!("/v1/tenants/{TENANT}/usage"),
            STD,
            None,
            None,
            None,
        ),
    )
    .await;
    assert_eq!(answer.status, 200);
    let answer = body(&answer);
    assert_eq!(answer["object_count"], 42 + 257);
    assert_eq!(answer["stored_bytes"], 52_428_800 + 257 * 2);
    assert_eq!(cat.sql.reads.get(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn objects_list_and_ownership_come_from_one_snapshot_during_reassignment() {
    let cat = fixture().await;
    let cat = SqlCatalog::new(WriteAfterRead {
        sql: cat.sql,
        reads: Cell::new(0),
        matches: |sql| {
            sql.contains("FROM buckets b LEFT JOIN usage_buckets") || sql.contains("FROM objects")
        },
        writes: "UPDATE buckets SET owner = 't_0000000000000002' WHERE id = 'b_00aa11bb22cc33dd';",
    });
    let path = format!("/v1/tenants/{TENANT}/objects/list");
    let payload = json!({"bucket_id":BUCKET,"limit":1,"prefix":"2026/a"}).to_string();
    let incoming = || {
        request(
            "POST",
            &path,
            STD,
            Some(examples::OWNER_REF),
            None,
            Some(&payload),
        )
    };
    let answer = send_read(&cat, incoming()).await;
    assert_eq!(answer.status, 200);
    assert_eq!(body(&answer)["objects"][0]["key"], "2026/a.jpg");
    assert_eq!(cat.sql.reads.get(), 1);
    let moved = send_read(&cat, incoming()).await;
    assert_eq!((moved.status, moved.code), (404, "bucket_not_found"));
}

fn create_request(reference: &str, idem: &str) -> S3Request {
    request(
        "POST",
        "/v1/tenants",
        CONF,
        None,
        Some(idem),
        Some(&json!({"external_ref": reference}).to_string()),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn a_tenant_in_a_jurisdiction_not_served_is_refused() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let create = |jurisdiction: &str| {
        let body = json!({"external_ref": "ws_eu", "jurisdiction": jurisdiction});
        let body = body.to_string();
        request(
            "POST",
            "/v1/tenants",
            CONF,
            None,
            Some(jurisdiction),
            Some(&body),
        )
    };

    let refused = send_with_safety(&cat, &safety, create("eu")).await;
    assert_eq!(
        (refused.status, refused.code),
        (400, "jurisdiction_not_served")
    );
    assert!(safety.keys().is_empty());
    let created = send_with_safety(&cat, &safety, create("none")).await;
    assert_eq!(created.status, 201);
}

#[tokio::test(flavor = "current_thread")]
async fn operator_monitoring_tenant_is_hidden_from_management() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let reference = "ops-canary";
    let refused =
        send_with_safety(&cat, &safety, create_request(reference, "monitor-create")).await;
    assert_eq!((refused.status, refused.code), (400, "bad_request"));
    assert!(safety.keys().is_empty());

    let tenant = tenancy::create_tenant(&cat, &safety, &TestKek::new(), reference, None, NOW)
        .await
        .unwrap()
        .into_tenant();
    for path in ["buckets", "keys"] {
        let req = request(
            "GET",
            &format!("/v1/tenants/{}/{path}", tenant.id),
            CONF,
            None,
            None,
            None,
        );
        let refused = send_with_safety(&cat, &safety, req).await;
        assert_eq!((refused.status, refused.code), (404, "tenant_not_found"));
    }
    let refused = send_with_safety(&cat, &safety, create_request(reference, "monitor-adopt")).await;
    assert_eq!((refused.status, refused.code), (400, "bad_request"));
    assert_eq!(safety.keys(), [tenancy::tenant_record_key(&tenant.id)]);
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_tenant_creates_return_one_created_and_one_existing() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let reference = "workspace-concurrent";
    let (first, second) = tokio::join!(
        send_with_safety(&cat, &safety, create_request(reference, "request-one")),
        send_with_safety(&cat, &safety, create_request(reference, "request-two")),
    );
    let mut statuses = [first.status, second.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 201]);
    assert_eq!(body(&first), body(&second));
    let tenant = cat
        .tenant_by_external_ref(reference)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body(&first)["id"], tenant.id);
    assert_eq!(safety.keys(), [tenancy::tenant_record_key(&tenant.id)]);
}

#[tokio::test(flavor = "current_thread")]
async fn tenant_create_refuses_a_retired_reference() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let reference = "workspace-retired";
    assert_eq!(
        send_with_safety(&cat, &safety, create_request(reference, "request-one"))
            .await
            .status,
        201
    );
    cat.sql
        .fixture_exec(
            "UPDATE tenants SET state = 'deleting' WHERE external_ref = ?1",
            &[text(reference)],
        )
        .await
        .unwrap();
    let refused = send_with_safety(&cat, &safety, create_request(reference, "request-two")).await;
    assert_eq!(
        (refused.status, refused.code),
        (409, "external_ref_retired")
    );
    assert_eq!(safety.keys().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn tenant_create_refuses_a_colliding_id_before_recording() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let reference = "workspace-collision";
    let id = tenant_id_for(reference).unwrap();
    tenant(&cat, &id, "workspace-incumbent").await;
    let logged = Cell::new(None);
    let refused = gate::serve(
        &plane(&cat, &safety),
        &config(),
        create_request(reference, "request-one"),
        NOW,
        &TestKek::new(),
        |event| logged.set(Some(event)),
        |_| panic!("unexpected sweep"),
    )
    .await
    .answer;
    assert_eq!((refused.status, refused.code), (500, "internal_error"));
    assert_eq!(body(&refused), json!({"code": "internal_error"}));
    assert_eq!(logged.get(), Some("mgmt_tenant_id_conflict"));
    assert!(safety.keys().is_empty());
    assert!(cat
        .tenant_by_external_ref(reference)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        cat.tenant_get(&id).await.unwrap().unwrap().external_ref,
        "workspace-incumbent"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn tenant_create_refuses_when_catalogue_returns_none() {
    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let reference = "workspace-missing-row";
    let id = tenant_id_for(reference).unwrap();
    assert!(cat.tenant_get(&id).await.unwrap().is_none());
    assert!(cat
        .tenant_by_external_ref(reference)
        .await
        .unwrap()
        .is_none());

    cat.sql.fixture_script(cat.sql.fixture(
        "CREATE TRIGGER suppress_tenant_insert BEFORE INSERT ON tenants \
         WHEN NEW.external_ref = 'workspace-missing-row' BEGIN SELECT RAISE(IGNORE); END;",
        "CREATE FUNCTION suppress_tenant_insert() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RETURN NULL; END $$; \
         CREATE TRIGGER suppress_tenant_insert BEFORE INSERT ON tenants FOR EACH ROW \
         WHEN (NEW.external_ref = 'workspace-missing-row') EXECUTE FUNCTION suppress_tenant_insert();",
    )).unwrap();

    let logged = Cell::new(None);
    let refused = gate::serve(
        &plane(&cat, &safety),
        &config(),
        create_request(reference, "request-one"),
        NOW,
        &TestKek::new(),
        |event| logged.set(Some(event)),
        |_| panic!("unexpected sweep"),
    )
    .await
    .answer;
    assert_eq!(safety.keys(), [tenancy::tenant_record_key(&id)]);
    assert!(cat.tenant_get(&id).await.unwrap().is_none());
    assert_eq!((refused.status, refused.code), (500, "internal_error"));
    assert_eq!(body(&refused), json!({"code": "internal_error"}));
    assert_eq!(logged.get(), Some("mgmt_tenant_id_conflict"));
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn tenant_creation_adopts_the_same_id_and_refuses_bad_refs() {
    let cat = fixture().await;
    let example = &examples::EXAMPLES[0];
    let create = |payload, idem| request(example.method, example.path, CONF, None, idem, payload);
    let new = send(&cat, create(example.request, example.idempotency_key)).await;
    assert_eq!(new.status, 201, "{}", new.code);
    let new_body = body(&new);
    let id = new_body["id"].as_str().unwrap();
    assert!(velmora_bridge::mgmt::contract::ids::valid_tenant_id(id));
    let mut expected: Value = serde_json::from_str(example.answer.unwrap()).unwrap();
    expected["id"] = json!(id);
    expected["created_at_ms"] = json!(NOW.0);
    expected["limits"]["storage_bytes"] = Value::Null;
    assert_eq!(new_body, expected);
    let same = send(
        &cat,
        create(example.request, Some("another-workspace-request")),
    )
    .await;
    assert_eq!(same.status, 200);
    assert_eq!(new_body, body(&same));
    assert_eq!(
        new_body,
        body(
            &send(
                &cat,
                request("GET", &format!("/v1/tenants/{id}"), STD, None, None, None)
            )
            .await
        )
    );
    assert_eq!(
        send(
            &cat,
            create(
                Some(r#"{"external_ref":"bad ref"}"#),
                example.idempotency_key
            )
        )
        .await
        .code,
        "bad_request"
    );
}

#[expect(clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn billed_usage_pages_include_idle_days_and_keep_tenants_separate() {
    use futures_util::future::LocalBoxFuture;
    use velmora_bridge::mgmt::contract::{position::Day, Code};
    use velmora_bridge::mgmt::usage::{
        closed_before, day_index, Meter, TrafficDay, TrafficRead, DAY_MS, SETTLE_MS,
    };

    let dec1 = day_index(Day::parse("2026-12-01").unwrap());
    let midnight = dec1 * DAY_MS;
    let settled = midnight + SETTLE_MS;
    struct MeterFixture {
        today: i64,
        downloaded_bytes: u64,
        requests: u64,
        ledger_clock: Cell<UnixMs>,
        late_bytes: Cell<u64>,
    }
    impl Meter for MeterFixture {
        fn storage_limit_bytes(&self) -> Option<u64> {
            Some(1 << 40)
        }

        fn coverage_start(&self) -> LocalBoxFuture<'_, Result<i64, Code>> {
            Box::pin(async { Ok(self.today - 2) })
        }

        fn read(
            &self,
            tenant: &str,
            first: i64,
            last: i64,
        ) -> LocalBoxFuture<'_, Result<TrafficRead, Code>> {
            let day = self.today - 1;
            let rows = if tenant == TENANT && (first..=last).contains(&day) {
                vec![TrafficDay {
                    day,
                    downloaded_bytes: self.downloaded_bytes,
                    late_downloaded_bytes: self.late_bytes.get(),
                    requests: self.requests,
                    under_review: self.late_bytes.get() != 0,
                }]
            } else {
                Vec::new()
            };
            let closed_before = closed_before(self.ledger_clock.get());
            Box::pin(async move {
                Ok(TrafficRead {
                    closed_before,
                    rows,
                })
            })
        }
    }

    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let meter = MeterFixture {
        today: dec1,
        downloaded_bytes: 23,
        requests: 2,
        ledger_clock: Cell::new(UnixMs(settled - 1)),
        late_bytes: Cell::new(0),
    };
    let plane = gate::Plane {
        meter: Some(&meter),
        ..plane(&cat, &safety)
    };
    let read = |tenant, suffix, ms, token| {
        let path = format!("/v1/tenants/{tenant}/usage{suffix}");
        let req = request("GET", &path, token, None, None, None);
        let plane = &plane;
        async move {
            gate::serve(
                plane,
                &config(),
                req,
                UnixMs(ms),
                &TestKek::new(),
                |_| {},
                |_| {},
            )
            .await
            .answer
        }
    };
    let query = "/days?after_day=2026-11-27&limit=1";
    let first = read(TENANT, query, settled, STD).await;
    assert_eq!(first.status, 200);
    assert_eq!(body(&first)["items"][0]["status"], "under_review");
    assert_eq!(body(&first)["next"], "d2026-11-28");

    let page = "/days?after_day=2026-11-27&after=d2026-11-28&limit=2";
    let before = body(&read(TENANT, page, settled + 1, STD).await);
    assert_eq!(before["items"][1]["status"], "provisional");
    meter.ledger_clock.set(UnixMs(settled));
    let ready = body(&read(TENANT, page, settled, STD).await);
    assert_eq!(ready["next"], "d2026-11-30");
    let closed = |day, downloaded, requests| {
        json!({
            "day": day, "status": "final",
            "peak_stored_bytes": 0, "peak_stored_bytes_measured": false,
            "uploaded_bytes": 0, "uploaded_bytes_measured": false,
            "downloaded_bytes": downloaded, "requests_approx": requests
        })
    };
    assert_eq!(
        ready["items"],
        json!([closed("2026-11-29", 0, 0), closed("2026-11-30", 23, 2)])
    );
    let example = examples::EXAMPLES
        .iter()
        .find(|e| e.call == "usage_days")
        .unwrap();
    let example_meter = MeterFixture {
        today: day_index(Day::parse("2026-11-22").unwrap()),
        downloaded_bytes: 0,
        requests: 310,
        ledger_clock: Cell::new(UnixMs(settled)),
        late_bytes: Cell::new(0),
    };
    let replayed = gate::serve(
        &gate::Plane {
            meter: Some(&example_meter),
            ..self::plane(&cat, &safety)
        },
        &config(),
        request(
            example.method,
            example.path,
            STD,
            example.acting,
            example.idempotency_key,
            example.request,
        ),
        UnixMs(settled),
        &TestKek::new(),
        |_| {},
        |_| {},
    )
    .await
    .answer;
    assert_eq!(replayed.status, example.status);
    assert_eq!(
        body(&replayed),
        serde_json::from_str::<Value>(example.answer.unwrap()).unwrap()
    );
    let idle = json!([closed("2026-11-29", 0, 0), closed("2026-11-30", 0, 0)]);
    let empty = "t_0000000000000003";
    tenant(&cat, empty, "workspace-empty").await;
    for (id, stored) in [(OTHER_T, 123), (empty, 0)] {
        assert_eq!(
            body(&read(id, "", settled, STD).await)["stored_bytes"],
            stored
        );
        assert_eq!(body(&read(id, page, settled, STD).await)["items"], idle);
    }
    let since_2025 = "/days?after_day=2025-11-20&limit=1000";
    let history = body(&read(TENANT, since_2025, settled, STD).await);
    #[expect(clippy::disallowed_methods)]
    let days = history["items"].as_array().unwrap();
    assert_eq!(days.first().unwrap()["day"], "2025-11-21");
    assert_eq!(days.last().unwrap()["day"], "2026-12-01");
    for day in days {
        assert_eq!(day["peak_stored_bytes_measured"], false, "{day}");
        assert_eq!(day["uploaded_bytes_measured"], false, "{day}");
    }
    let today = body(&read(TENANT, "/days?after=d2026-11-30", settled, STD).await);
    assert_eq!(today["items"][0]["day"], "2026-12-01");
    assert_eq!(today["items"][0]["status"], "provisional");
    assert_eq!(today["next"], Value::Null);
    assert_eq!(
        read(TENANT, "/days?after=nposition", settled, STD)
            .await
            .code,
        "invalid_position"
    );
    assert_eq!(
        read(TENANT, page, settled, "bad-token").await.code,
        "unauthenticated"
    );

    meter.late_bytes.set(19);
    let flagged = body(&read(TENANT, page, settled, STD).await);
    assert_eq!(flagged["items"][1]["status"], "under_review");
    assert_eq!(flagged["items"][1]["downloaded_bytes"], 23);
    let november = body(&read(TENANT, "", midnight - 1, STD).await);
    assert_eq!(november["storage_limit_bytes"], 1_u64 << 40);
    assert_eq!(november["stored_bytes"], 52_428_800);
    assert_eq!(november["downloads"]["used_bytes"], 42);
    let december = body(&read(TENANT, "", settled, STD).await);
    assert_eq!(december["downloads"]["period_start_ms"], midnight);
    assert_eq!(december["downloads"]["used_bytes"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn smoke_tenant_reads_are_live_and_erase_cannot_reach_customer_rows() {
    use velmora_bridge::mgmt::contract::{paths, wire};

    let cat = fixture().await;
    let safety = MemBlobStore::new();
    let reference = "smoke-ws_0123456789abcdefghjkmnpqrs";
    let create = json!({"external_ref": reference, "limits": wire::SMOKE_TENANT_LIMITS});
    let create_without_limits = json!({"external_ref": reference});
    #[expect(clippy::disallowed_types)]
    let request = |method, path, token, acting, key, body: Option<&Value>| {
        #[expect(clippy::disallowed_types)]
        let body = body.map(Value::to_string);
        request(method, path, token, acting, key, body.as_deref())
    };
    let create_smoke = |token, body| {
        request(
            "POST",
            "/v1/tenants",
            token,
            None,
            Some(reference),
            Some(body),
        )
    };
    let answer = send_with_safety(&cat, &safety, create_smoke(STD, &create)).await;
    assert_eq!((answer.status, answer.code), (403, "insufficient_scope"));
    let answer = send_with_safety(&cat, &safety, create_smoke(CONF, &create_without_limits)).await;
    assert_eq!((answer.status, answer.code), (400, "limits_not_served"));

    let answer = send_with_safety(&cat, &safety, create_smoke(CONF, &create)).await;
    assert_eq!(answer.status, 201);
    let tenant: wire::Tenant = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(tenant.limits, wire::SMOKE_TENANT_LIMITS.into());
    assert_eq!(tenant.access, wire::TenantAccess::ReadOnly);
    let answer = send_with_safety(&cat, &safety, create_smoke(CONF, &create)).await;
    assert_eq!(answer.status, 200);
    let adopted: wire::Tenant = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(adopted.id, tenant.id);

    let usage_path = paths::usage(&tenant.id).unwrap();
    let answer = send_with_safety(
        &cat,
        &safety,
        request("GET", &usage_path, STD, None, None, None),
    )
    .await;
    assert_eq!(answer.status, 200);
    let usage: wire::Usage = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(
        (
            usage.storage_limit_bytes,
            usage.stored_bytes,
            usage.object_count
        ),
        (Some(1), 0, 0)
    );
    let bucket_path = paths::buckets(&tenant.id).unwrap();
    let bucket = json!({"name": "test-bucket"});
    let answer = send_with_safety(
        &cat,
        &safety,
        request(
            "POST",
            &bucket_path,
            CONF,
            Some("owner"),
            Some("bucket"),
            Some(&bucket),
        ),
    )
    .await;
    assert_eq!((answer.status, answer.code), (409, "tenant_read_only"));

    let erase = |token, external_ref| {
        let body = json!({"external_ref": external_ref});
        request(
            "POST",
            paths::SMOKE_TENANT_ERASE,
            token,
            None,
            Some(external_ref),
            Some(&body),
        )
    };
    let answer = send_with_safety(&cat, &safety, erase(CONF, "workspace-a")).await;
    assert_eq!((answer.status, answer.code), (400, "bad_request"));
    let answer = send_with_safety(&cat, &safety, erase(STD, reference)).await;
    assert_eq!((answer.status, answer.code), (403, "insufficient_scope"));
    for before in [1, 0] {
        let answer = send_with_safety(&cat, &safety, erase(CONF, reference)).await;
        assert_eq!(answer.status, 200);
        let counts: wire::SmokeTenantCounts = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(counts, wire::SmokeTenantCounts { before, after: 0 });
    }
    let answer = send_with_safety(
        &cat,
        &safety,
        request("GET", &usage_path, STD, None, None, None),
    )
    .await;
    assert_eq!((answer.status, answer.code), (404, "tenant_not_found"));
    assert!(cat.tenant_get(TENANT).await.unwrap().is_some());
}
