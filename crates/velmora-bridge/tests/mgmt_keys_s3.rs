mod service_support;

use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use service_support::*;
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig};
use velmora_bridge::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::recovery::revocation_key;
use velmora_bridge::*;

const STD: &str = "fixture-standard-0123456789abcdef0123456789";
const CONF: &str = "fixture-confirmed-0123456789abcdef0123456789";
const T: &str = "t_1a2b3c4d5e6f7a8b";
const BUCKET: &str = "tenant-photos";
const OTHER_BUCKET: &str = "tenant-notes";
const OBJECT: &str = "2026/a.jpg";

fn digest(s: &str) -> String {
    Sha256::digest(s)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[expect(clippy::disallowed_types)]
async fn mgmt(
    rig: &Rig,
    method: &str,
    path: &str,
    token: &str,
    idem: &str,
    body: Option<Value>,
) -> Answer {
    request(rig, method, path, token, idem, body, true).await
}

#[expect(clippy::disallowed_types)]
async fn request(
    rig: &Rig,
    method: &str,
    path: &str,
    token: &str,
    idem: &str,
    body: Option<Value>,
    grant_prefix_writes: bool,
) -> Answer {
    let config = MgmtConfig::from_vars(|name| match name {
        gate::SWITCH => Some("on".into()),
        STANDARD_HASHES => Some(digest(STD)),
        CONFIRMED_HASHES => Some(digest(CONF)),
        _ => None,
    })
    .unwrap();
    let body = body.map_or(Body::Empty, |v| {
        let bytes = v.to_string().into_bytes();
        Body::Stream {
            declared_len: Some(bytes.len() as u64),
            stream: stream::iter([Ok(bytes)]).boxed_local(),
        }
    });
    let req = S3Request {
        method: Method::parse(method),
        raw_target: path.into(),
        headers: vec![
            ("authorization".into(), format!("Bearer {token}")),
            ("kofra-acting-owner-ref".into(), "usr_01JD2Q9A7M".into()),
            ("idempotency-key".into(), idem.into()),
        ],
        body,
    };
    let b = &rig.bridge;
    gate::serve(
        &gate::Plane {
            catalog: &b.catalog,
            safety: &b.safety,
            maintenance: Maintenance::Off,
            grant_prefix_writes,
            presign: None,
            meter: None,
        },
        &config,
        req,
        rig.now(),
        &b.kek,
        |event| panic!("unexpected management event: {event}"),
        |_| {},
    )
    .await
    .answer
}

async fn seed_tenant(rig: &Rig) {
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) \
             VALUES (?1, 'workspace-a', 1, 1)",
            &[SqlValue::Text(T.into())],
        )
        .await
        .unwrap();
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn a_revoked_key_fails_on_its_next_request_presigned_too() {
    let rig = rig_selected();
    seed_tenant(&rig).await;
    let bucket = rig.bucket_owned(BUCKET, true, T).await;
    let other = rig.bucket_owned(OTHER_BUCKET, true, T).await;

    let made = mgmt(
        &rig,
        "POST",
        &format!("/v1/tenants/{T}/keys"),
        CONF,
        "req-1",
        Some(json!({"kind": "s3", "grants": [
            {"bucket_id": bucket.id.as_str(), "access": "rw"},
            {"bucket_id": other.id.as_str(), "access": "ro"},
        ]})),
    )
    .await;
    assert_eq!(made.status, 201);
    let made: Value = serde_json::from_slice(&made.body).unwrap();
    let id = made["id"].as_str().unwrap();
    let signer = Signer::new(id, made["secret_access_key"].as_str().unwrap());

    rig.put(&signer, BUCKET, OBJECT, b"tenant photo")
        .await
        .expect(200);
    rig.put(&signer, OTHER_BUCKET, OBJECT, b"no")
        .await
        .expect(403);
    let now = rig.now();
    let object = path(BUCKET, OBJECT);
    rig.send(presign(&signer, now, &object)).await.expect(200);
    let presigned = presign(&signer, now, &object);
    let presigned_head = presign_request(&signer, now, Method::Head, &object, &[], HOST);

    let revoked = mgmt(
        &rig,
        "DELETE",
        &format!("/v1/tenants/{T}/keys/{id}"),
        STD,
        "del-1",
        None,
    )
    .await;
    assert_eq!(revoked.status, 204);
    assert!(rig.bridge.safety.contains(&revocation_key(id)));

    rig.call(&signer, Method::Get, &object, &[], &[], b"")
        .await
        .expect_error(403, "InvalidAccessKeyId");
    rig.put(&signer, BUCKET, "after", b"x")
        .await
        .expect_error(403, "InvalidAccessKeyId");
    rig.send(presigned)
        .await
        .expect_error(403, "InvalidAccessKeyId");
    rig.send(presigned_head).await.expect(403);
}

#[tokio::test(flavor = "current_thread")]
async fn a_tenant_key_without_a_plane_row_revoked_by_admin_is_revoked() {
    const AKID: &str = "AKVLMOVEDIN000000001";
    let rig = rig_selected();
    seed_tenant(&rig).await;
    let bucket = rig.bucket_owned(BUCKET, true, T).await;
    rig.key_of(AKID, "moved-in-secret-0123456789", KeyStatus::Active, T)
        .await;
    rig.grant(AKID, &bucket, Perm::Ro).await;
    rig.key_of(
        "AKVLADMINKEY00000001",
        "admin-secret-0123456789",
        KeyStatus::Active,
        "admin",
    )
    .await;
    let path = format!("/v1/tenants/{T}/keys/{AKID}");
    let read = mgmt(&rig, "GET", &path, STD, "r-1", None).await;
    #[expect(clippy::disallowed_types)]
    let read: Value = serde_json::from_slice(&read.body).unwrap();
    assert_eq!(
        (read["status"].clone(), read["seq"].clone()),
        (json!("active"), json!(1))
    );

    for akid in [AKID, "AKVLADMINKEY00000001"] {
        let token = "admin-token-fixture-admin-token-fixture";
        let resp = rig
            .send(Req {
                method: Method::Delete,
                target: format!("/_admin/keys/{akid}"),
                headers: vec![("authorization".to_string(), format!("Bearer {token}"))],
                body: Vec::new(),
            })
            .await;
        resp.expect(204);
    }

    let read = mgmt(&rig, "GET", &path, STD, "r-2", None).await;
    assert_eq!(read.status, 200);
    #[expect(clippy::disallowed_types)]
    let read: Value = serde_json::from_slice(&read.body).unwrap();
    assert_eq!(
        read,
        json!({
            "id": AKID, "kind": "s3", "name": null, "status": "revoked", "grants": [],
            "created_at_ms": T0.0, "last_used_at_ms": null, "seq": 1,
        })
    );
    let again = mgmt(&rig, "DELETE", &path, STD, "d-1", None).await;
    assert_eq!(again.status, 204);
    let rows = rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT access_key_id FROM mgmt_keys ORDER BY access_key_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows, vec![vec![SqlValue::Text(AKID.into())]]);
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn scoped_key_limits_survive_cached_reads_and_presigning() {
    let rig = rig_selected();
    seed_tenant(&rig).await;
    let bucket = rig.bucket_owned(BUCKET, true, T).await;
    let input = |scope: Value| {
        json!({
            "kind": "s3",
            "grants": [{"bucket_id": bucket.id.as_str(), "access": "rw"}],
            "scope": scope,
        })
    };
    let endpoint = format!("/v1/tenants/{T}/keys");
    let expires = rig.now().0 + 60_000;
    let scope =
        json!({"prefixes":["2026/"], "operations":"objects_and_list", "expires_at_ms":expires});
    for invalid in [
        Value::Null,
        json!({"prefixes":[""], "operations":"objects", "expires_at_ms":expires}),
        json!({"prefixes":["2026/"], "operations":"objects", "expires_at_ms":rig.now().0}),
    ] {
        let refused = mgmt(
            &rig,
            "POST",
            &endpoint,
            CONF,
            "invalid",
            Some(input(invalid)),
        )
        .await;
        assert_eq!(refused.status, 400);
    }
    let made = mgmt(
        &rig,
        "POST",
        &endpoint,
        CONF,
        "scoped",
        Some(input(scope.clone())),
    )
    .await;
    assert_eq!(made.status, 201);
    let made: Value = serde_json::from_slice(&made.body).unwrap();
    assert_eq!(made["scope"], scope);
    let signer = Signer::new(
        made["id"].as_str().unwrap(),
        made["secret_access_key"].as_str().unwrap(),
    );
    rig.put(&signer, BUCKET, OBJECT, b"photo").await.expect(200);
    let object = path(BUCKET, OBJECT);
    let get = || presign(&signer, rig.now(), &object);
    rig.send(get()).await.expect(200);
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("LEFT JOIN live g ON 1 = 1", 0));
    rig.send(presign(&signer, rig.now(), &path(BUCKET, "2026-peer/a")))
        .await
        .expect_error(403, "AccessDenied");
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM uploads", 0));
    let part = [("partNumber", "1"), ("uploadId", &"0".repeat(32))];
    let peer = path(BUCKET, "2026-peer/a");
    let before = rig.round_trips();
    rig.call(&signer, Method::Put, &peer, &part, &[], b"part")
        .await
        .expect_error(403, "AccessDenied");
    assert_eq!(rig.round_trips() - before, 1, "no upload is asked for");
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    rig.call(&signer, Method::Post, &object, &[("uploads", "")], &[], b"")
        .await
        .expect_error(403, "AccessDenied");
    rig.call(
        &signer,
        Method::Put,
        &object,
        &[],
        &[("x-amz-copy-source", "/tenant-photos/peer/a")],
        b"",
    )
    .await
    .expect_error(403, "AccessDenied");
    let root = format!("/{BUCKET}");
    for (prefix, status) in [
        ("2026/", 200),
        ("2026/sub/", 200),
        ("2026", 403),
        ("", 403),
        ("peer/", 403),
    ] {
        rig.call(
            &signer,
            Method::Get,
            &root,
            &[("list-type", "2"), ("prefix", prefix)],
            &[],
            b"",
        )
        .await
        .expect(status);
    }
    let pending = get();
    rig.bridge.clock.advance_ms(60_000);
    rig.send(pending).await.expect_error(403, "AccessDenied");
    rig.put(&signer, BUCKET, OBJECT, b"late")
        .await
        .expect_error(403, "AccessDenied");
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn prefix_changes_apply_to_live_signatures_and_only_the_named_grant() {
    let rig = rig_selected();
    seed_tenant(&rig).await;
    let photos = rig.bucket_owned(BUCKET, true, T).await;
    let notes = rig.bucket_owned(OTHER_BUCKET, true, T).await;
    let endpoint = format!("/v1/tenants/{T}/keys");
    let mut grants = json!([
        {"bucket_id": photos.id.as_str(), "access":"rw", "prefix":"2026/"},
        {"bucket_id": notes.id.as_str(), "access":"rw"}
    ]);
    let create = || Some(json!({"kind":"s3", "grants":grants}));
    let off = request(&rig, "POST", &endpoint, CONF, "create", create(), false).await;
    assert_eq!(off.code, "grant_limits_not_served");
    let made = mgmt(&rig, "POST", &endpoint, CONF, "create", create()).await;
    assert_eq!(made.status, 201);
    let made: Value = serde_json::from_slice(&made.body).unwrap();
    let id = made["id"].as_str().unwrap();
    let signer = Signer::new(id, made["secret_access_key"].as_str().unwrap());
    rig.put(&signer, OTHER_BUCKET, "peer/a", b"note")
        .await
        .expect(200);
    rig.put(&signer, BUCKET, OBJECT, b"photo").await.expect(200);
    let object = path(BUCKET, OBJECT);
    let pending = presign(&signer, rig.now(), &object);
    rig.send(presign(&signer, rig.now(), &object))
        .await
        .expect(200);
    let root = format!("/{BUCKET}");
    // SigV4 rejects duplicate names before grant authorization.
    for bucket in [BUCKET, OTHER_BUCKET] {
        rig.call(
            &signer,
            Method::Get,
            &format!("/{bucket}"),
            &[("prefix", "2026/"), ("prefix", "peer/")],
            &[],
            b"",
        )
        .await
        .expect_error(400, "InvalidRequest");
    }
    for query in [
        vec![],
        vec![("prefix", "2026")],
        vec![("prefix", "2026-peer/"), ("list-type", "2")],
        vec![("uploads", ""), ("prefix", "peer/")],
    ] {
        rig.call(&signer, Method::Get, &root, &query, &[], b"")
            .await
            .expect_error(403, "AccessDenied");
    }
    rig.call(
        &signer,
        Method::Put,
        &object,
        &[],
        &[("x-amz-copy-source", "/tenant-photos/peer/a")],
        b"",
    )
    .await
    .expect_error(403, "AccessDenied");
    let key = format!("{endpoint}/{id}");
    let update = |seq, grants: &Value| Some(json!({"if_seq":seq, "grants":grants}));
    grants[0]["prefix"] = json!("2026/private/");
    grants[1]["access"] = json!("ro");
    let off = request(&rig, "PATCH", &key, STD, "limit", update(1, &grants), false).await;
    assert_eq!(off.code, "grant_limits_not_served");
    rig.send(presign(&signer, rig.now(), &object))
        .await
        .expect(200);
    let narrowed = mgmt(&rig, "PATCH", &key, STD, "limit", update(1, &grants)).await;
    assert_eq!(narrowed.status, 200);
    rig.send(pending).await.expect_error(403, "AccessDenied");
    rig.call(&signer, Method::Post, &object, &[("uploads", "")], &[], b"")
        .await
        .expect_error(403, "AccessDenied");
    rig.call(&signer, Method::Delete, &object, &[], &[], b"")
        .await
        .expect_error(403, "AccessDenied");
    // The path is judged before the upload is read.
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM uploads", 0));
    let part = [("partNumber", "1"), ("uploadId", &"0".repeat(32))];
    for (name, status, code) in [
        (OBJECT, 403, "AccessDenied"),
        ("2026/private/a", 500, "InternalError"),
    ] {
        rig.call(&signer, Method::Put, &path(BUCKET, name), &part, &[], b"p")
            .await
            .expect_error(status, code);
    }
    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = None;
    grants[0]["prefix"] = json!("2026/");
    let refused = mgmt(&rig, "PATCH", &key, STD, "parent", update(2, &grants)).await;
    assert_eq!(refused.status, 403);
    grants[0].as_object_mut().unwrap().remove("prefix");
    let refused = mgmt(&rig, "PATCH", &key, STD, "remove", update(2, &grants)).await;
    assert_eq!(refused.status, 403);
    // A legacy client rebuilds the entire list to edit the other bucket.
    grants[1]["access"] = json!("rw");
    let legacy = mgmt(&rig, "PATCH", &key, CONF, "legacy", update(2, &grants)).await;
    assert_eq!(legacy.code, "bad_request");
    rig.send(presign(&signer, rig.now(), &object))
        .await
        .expect_error(403, "AccessDenied");
    rig.put(&signer, OTHER_BUCKET, "peer/b", b"note")
        .await
        .expect_error(403, "AccessDenied");
    grants[0]["prefix"] = json!("2026/");
    let widened = mgmt(&rig, "PATCH", &key, CONF, "approved", update(2, &grants)).await;
    assert_eq!(widened.status, 200);
    rig.send(presign(&signer, rig.now(), &object))
        .await
        .expect(200);
}

#[expect(clippy::disallowed_types)]
async fn admin(rig: &Rig, target: &str, body: Value) {
    let body = body.to_string().into_bytes();
    let token = "Bearer admin-token-fixture-admin-token-fixture";
    rig.send(Req {
        method: Method::Post,
        target: target.into(),
        headers: vec![
            ("authorization".into(), token.into()),
            ("content-type".into(), "application/json".into()),
            ("content-length".into(), body.len().to_string()),
        ],
        body,
    })
    .await
    .expect(200);
}

/// A bucket's move drops its grants and leaves their limits in the wrap.
#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
#[tokio::test(flavor = "current_thread")]
async fn a_grant_change_leaves_exactly_the_limits_it_names() {
    let rig = rig_selected();
    seed_tenant(&rig).await;
    let photos = rig.bucket_owned(BUCKET, true, T).await;
    let notes = rig.bucket_owned(OTHER_BUCKET, true, T).await;
    let endpoint = format!("/v1/tenants/{T}/keys");
    let other = json!({"bucket_id": notes.id.as_str(), "access": "rw"});
    let whole = json!([{"bucket_id": photos.id.as_str(), "access": "rw"}, other]);
    let mut limited = whole.clone();
    limited[0]["prefix"] = json!("2026/");
    let other = json!([other]);
    let made = json!({"kind": "s3", "grants": limited});
    let made = mgmt(&rig, "POST", &endpoint, CONF, "create", Some(made)).await;
    let made: Value = serde_json::from_slice(&made.body).unwrap();
    let id = made["id"].as_str().unwrap();
    let signer = Signer::new(id, made["secret_access_key"].as_str().unwrap());
    let (rig, key) = (&rig, &format!("{endpoint}/{id}"));
    let patch = |seq: u64, token, grants: &Value, writes| {
        let body = json!({"if_seq": seq, "grants": grants});
        async move {
            request(
                rig,
                "PATCH",
                key,
                token,
                &format!("p{seq}"),
                Some(body),
                writes,
            )
            .await
        }
    };
    let prefix = || async {
        let key = mgmt(rig, "GET", key, STD, "read", None).await;
        let key: Value = serde_json::from_slice(&key.body).unwrap();
        let mut grants = key["grants"].as_array().unwrap().iter();
        let grant = grants.find(|g| g["bucket_name"] == BUCKET).unwrap();
        grant["prefix"].clone()
    };
    let put = || rig.put(&signer, BUCKET, "peer/a", b"peer");
    let buckets = || rig.call(&signer, Method::Get, "/", &[], &[], b"");
    let move_and_return = || async {
        for owner in ["admin", T] {
            let target = format!("/_admin/tenants/{owner}/assign");
            admin(rig, &target, json!({"buckets": [BUCKET], "keys": []})).await;
            rig.bridge.clock.advance_ms(1000);
        }
    };

    // Dropping a leftover limit writes no prefix, so it needs no switch.
    for (seq, writes) in [(1, true), (3, false)] {
        move_and_return().await;
        let refused = patch(seq, STD, &whole, writes).await;
        assert_eq!(refused.code, "insufficient_scope");
        let granted = patch(seq, CONF, &whole, writes).await;
        assert_eq!(granted.status, 200, "{}", granted.code);
        assert_eq!(prefix().await, Value::Null);
        put().await.expect(200);
        buckets().await.expect(200);
        let narrowed = patch(seq + 1, STD, &limited, true).await;
        assert_eq!(narrowed.status, 200);
        put().await.expect_error(403, "AccessDenied");
    }

    // The grants left are unchanged, yet the limit goes.
    move_and_return().await;
    buckets().await.expect_error(403, "AccessDenied");
    assert_eq!(patch(5, STD, &other, false).await.status, 200);
    buckets().await.expect(200);

    // A grant put back by the admin interface is under the old limit.
    assert_eq!(patch(6, CONF, &limited, true).await.status, 200);
    move_and_return().await;
    let target = format!("/_admin/keys/{id}/grants");
    admin(rig, &target, json!({"bucket": BUCKET, "perm": "rw"})).await;
    assert_eq!(prefix().await, "2026/");
    put().await.expect_error(403, "AccessDenied");
    assert_eq!(patch(7, CONF, &whole, true).await.code, "bad_request");
    let off = patch(7, CONF, &whole, false).await;
    assert_eq!(off.code, "grant_limits_not_served");
    assert_eq!(patch(7, STD, &other, true).await.status, 200);
    assert_eq!(patch(8, CONF, &whole, true).await.status, 200);
    put().await.expect(200);
}
