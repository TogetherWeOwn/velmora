//! Runs unchanged against the SQLite and PostgreSQL catalogue fixtures.

use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use velmora_bridge::mgmt::contract::{examples, idem::TokenClass};
use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig};
use velmora_bridge::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::testkit::TestSql;
use velmora_bridge::{Body, Catalog, Method, S3Request, SqlValue, UnixMs};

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
    // The contract example's counters are independent of the sample's keys.
    // A nonzero row for the other tenant is deliberate.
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

async fn send(cat: &Cat, req: S3Request) -> Answer {
    gate::serve(cat, &config(), req, NOW, async |external_ref, now| {
        // Until the record-first adapter is wired, exercise the dispatch
        // against the fixture's existing catalogue create.
        if let Some(tenant) = cat.tenant_by_external_ref(external_ref).await? {
            return Ok((tenant, false));
        }
        Ok((cat.tenant_create(external_ref, None, now).await?, true))
    })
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

fn body(a: &Answer) -> Value {
    serde_json::from_slice(&a.body).unwrap()
}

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
            // These illustrative storage limits are not configured in M1.
            "tenant" => expected["limits"]["storage_bytes"] = Value::Null,
            "usage" => expected["storage_limit_bytes"] = Value::Null,
            // The contract example has a pending byte-order cursor fix.
            "objects" => expected["next"] = json!("k2026/a.jpg"),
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
        &cat,
        &MgmtConfig::Off,
        valid_request(),
        NOW,
        async |_, _| panic!("switch-off probe must not create a tenant"),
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

#[tokio::test(flavor = "current_thread")]
async fn bucket_create_remains_a_placeholder_after_admission() {
    let cat = fixture().await;
    let example = examples::EXAMPLES
        .iter()
        .find(|e| e.call == "create_bucket")
        .unwrap();
    let answer = send(
        &cat,
        request(
            example.method,
            example.path,
            STD,
            example.acting,
            example.idempotency_key,
            example.request,
        ),
    )
    .await;
    assert_eq!(answer, Answer::unavailable(gate::NOT_NOW_RETRY_AFTER_SECS));
}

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
async fn tenant_creation_adopts_the_same_id_and_refuses_bad_refs() {
    let cat = fixture().await;
    let example = &examples::EXAMPLES[0];
    let create = |payload, idem| request(example.method, example.path, CONF, None, idem, payload);
    let new = send(&cat, create(example.request, example.idempotency_key)).await;
    assert_eq!(new.status, 201, "{}", new.code);
    let new_body = body(&new);
    let id = new_body["id"].as_str().unwrap();
    assert!(velmora_bridge::mgmt::contract::ids::valid_tenant_id(id));
    assert_eq!(new_body["state"], "active");
    assert_eq!(new_body["limits"]["storage_bytes"], Value::Null);
    let same = send(&cat, create(example.request, example.idempotency_key)).await;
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
