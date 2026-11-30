//! Console download issuance and redemption on the selected catalogue.

mod service_support;

use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use service_support::*;
use std::rc::Rc;
use velmora_bridge::config::{HostClass, S3Host};
use velmora_bridge::crypto::unwrap_secret;
use velmora_bridge::mgmt::{
    contract::wire::Presigned,
    gate::{self, MgmtConfig, Served},
    token::{CONFIRMED_HASHES, STANDARD_HASHES},
};
use velmora_bridge::*;
use velmora_s3_proto::sign::{object_path, presign_get, SigningKey};

const TENANT: &str = "t_0000000000000001";
const FOREIGN: &str = "t_0000000000000002";
const CUSTOMER: &str = "s3.customer.test";
const TOKEN: &str = "fixture-standard-0123456789abcdef0123456789";
const FILE: &str = "space +雪/x/../y//";

fn config_with_customer() -> config::BridgeConfig {
    let mut cfg = config(Vec::new());
    cfg.s3_hosts.push(S3Host {
        name: CUSTOMER.into(),
        class: HostClass::Customer,
    });
    cfg
}

async fn tenant(rig: &Rig, owner: &str) {
    rig.bridge.catalog.sql.inner.fixture_exec(
        "INSERT INTO tenants(id, external_ref, created_at_ms, updated_at_ms) VALUES (?1, ?1, 1, 1)",
        &[SqlValue::Text(owner.into())],
    ).await.unwrap();
}

async fn mgmt(
    rig: &Rig,
    method: Method,
    target: String,
    payload: Option<Value>,
    switch: Option<&str>,
) -> Served {
    let config = MgmtConfig::from_vars(|name| match name {
        gate::SWITCH => Some("on".into()),
        STANDARD_HASHES => Some(hex(&sha256(TOKEN.as_bytes()))),
        CONFIRMED_HASHES => Some(hex(&sha256(
            b"fixture-confirmed-0123456789abcdef0123456789",
        ))),
        _ => None,
    })
    .unwrap();
    let body = payload.map_or(Body::Empty, |v| {
        let bytes = v.to_string().into_bytes();
        Body::Stream {
            declared_len: Some(bytes.len() as u64),
            stream: stream::iter([Ok(bytes)]).boxed_local(),
        }
    });
    let bridge = &rig.bridge;
    gate::serve(
        &gate::Plane {
            catalog: &bridge.catalog,
            safety: &bridge.safety,
            maintenance: bridge.cfg.maintenance,
            presign: gate::presign_enabled(switch).then_some(&bridge.cfg),
            meter: None,
        },
        &config,
        S3Request {
            method,
            raw_target: target,
            headers: vec![
                ("authorization".into(), format!("Bearer {TOKEN}")),
                ("kofra-acting-owner-ref".into(), "owner-fixture".into()),
                ("content-type".into(), "application/json".into()),
            ],
            body,
        },
        rig.now(),
        &bridge.kek,
        |event| {
            assert!(matches!(
                event,
                "mgmt_presign_no_customer_host" | "mgmt_presign_internal_rw"
            ))
        },
        |_| panic!("presign scheduled an idempotency sweep"),
    )
    .await
}

async fn issue(rig: &Rig, owner: &str, bucket: &Bucket, key: &str) -> Served {
    mgmt(
        rig,
        Method::Post,
        format!("/v1/tenants/{owner}/objects/presign"),
        Some(json!({"bucket_id": bucket.id.as_str(), "key": key, "op": "GetObject", "expires_s": 900})),
        Some("true"),
    ).await
}

fn link(served: &Served) -> Presigned {
    assert_eq!(served.answer.status, 200, "{:?}", served.answer);
    let link: Presigned = serde_json::from_slice(&served.answer.body).unwrap();
    assert!(!format!("{link:?} {served:?} {}", served.log_line("test")).contains("X-Amz-"));
    link
}

fn redemption(link: &Presigned) -> Req {
    let (_, suffix) = link.url.split_once("://").unwrap();
    let (host, _) = suffix.split_once('/').unwrap();
    Req {
        method: Method::Get,
        target: suffix[host.len()..].into(),
        headers: vec![("host".into(), host.into())],
        body: Vec::new(),
    }
}

async fn redeem(rig: &Rig, link: &Presigned) -> Resp {
    Resp::collect(
        ingress::front_with_bucket_cors(
            redemption(link).into_request(),
            &rig.bridge,
            link.url.starts_with("https://"),
            |req| Rc::clone(&rig.bridge).handle(req),
        )
        .await,
    )
    .await
}

async fn internal_ids(rig: &Rig, owner: &str) -> Vec<String> {
    let rows = rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT access_key_id FROM access_keys WHERE principal = ?1 \
         AND substr(access_key_id, 1, 4) = 'AIVL' AND status = 'active' ORDER BY access_key_id",
            &[SqlValue::Text(owner.into())],
        )
        .await
        .unwrap();
    rows.into_iter()
        .map(|mut r| match r.remove(0) {
            SqlValue::Text(id) => id,
            _ => panic!("expected a key id"),
        })
        .collect()
}

async fn admin(rig: &Rig, method: Method, target: String, body: Option<Value>) -> Resp {
    let body = body.map_or_else(Vec::new, |v| v.to_string().into_bytes());
    let token = rig.bridge.cfg.admin_token.expose();
    rig.send(Req {
        method,
        target,
        headers: vec![
            ("host".into(), HOST.into()),
            ("authorization".into(), format!("Bearer {token}")),
            ("content-type".into(), "application/json".into()),
            ("content-length".into(), body.len().to_string()),
        ],
        body,
    })
    .await
}

#[tokio::test]
async fn flag_off_preserves_the_placeholder_and_enabled_input_is_bounded() {
    let rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let target = format!("/v1/tenants/{TENANT}/objects/presign?unexpected=1");
    for flag in [None, Some("false"), Some("TRUE")] {
        let refused = mgmt(&rig, Method::Post, target.clone(), Some(json!({})), flag).await;
        assert_eq!(refused.answer, gate::off());
    }
    assert_eq!(
        mgmt(&rig, Method::Post, target, Some(json!({})), Some("true"))
            .await
            .answer
            .status,
        400
    );
    for key in ["", ".", "..", "bad\nkey", &"a".repeat(1025)] {
        assert_eq!(issue(&rig, TENANT, &bucket, key).await.answer.status, 400);
    }
    assert!(internal_ids(&rig, TENANT).await.is_empty());
}

#[tokio::test]
async fn tenant_get_redeems_ranges_reuses_a_key_and_expires_at_the_reported_time() {
    let rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let another = rig.bucket_owned("other-downloads", true, TENANT).await;
    let writer = rig
        .key_of("AKVLTEST", secret(), KeyStatus::Active, TENANT)
        .await;
    rig.grant(&writer.akid, &bucket, Perm::Rw).await;
    let path = object_path(&bucket.name, FILE).unwrap();
    let bytes = b"console download fixture";
    rig.call(&writer, Method::Put, &path, &[], &[], bytes)
        .await
        .expect(200);
    rig.bridge.clock.advance_ms(123);

    let first = link(&issue(&rig, TENANT, &bucket, FILE).await);
    assert!(first.url.starts_with(&format!("https://{CUSTOMER}{path}?")));
    assert_eq!(
        first.expires_at_ms,
        (rig.now().0.div_euclid(1000) as u64 + 900) * 1000
    );
    let [key]: [String; 1] = internal_ids(&rig, TENANT).await.try_into().unwrap();
    assert_eq!(
        rig.bridge.catalog.grant(&key, &bucket.id).await.unwrap(),
        Some(Perm::Ro)
    );

    rig.bridge.catalog.sql.fail_writes.set(true);
    let repeated = link(&issue(&rig, TENANT, &bucket, FILE).await);
    assert!(first == repeated);
    rig.bridge.catalog.sql.fail_writes.set(false);
    let missing = link(&issue(&rig, TENANT, &another, "absent").await);
    assert_eq!(
        internal_ids(&rig, TENANT).await.as_slice(),
        std::slice::from_ref(&key)
    );
    assert_eq!(
        rig.bridge.catalog.grant(&key, &another.id).await.unwrap(),
        Some(Perm::Ro)
    );
    redeem(&rig, &missing).await.expect_error(404, "NoSuchKey");
    let mut range = redemption(&first);
    range.set_header("range", "bytes=2-6");
    let partial = rig.send(range).await;
    partial.expect(206);
    assert_eq!(partial.body, &bytes[2..7]);
    rig.bridge.clock.set(UnixMs(first.expires_at_ms as i64 - 1));
    let full = redeem(&rig, &first).await;
    full.expect(200);
    assert_eq!(full.body, bytes);
    rig.bridge.clock.advance_ms(1);
    redeem(&rig, &first).await.expect_error(403, "AccessDenied");
}

#[tokio::test]
async fn only_a_presigned_get_of_an_owned_object_is_authorized() {
    let rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    tenant(&rig, FOREIGN).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let foreign = rig.bucket_owned("foreign-downloads", true, FOREIGN).await;
    let disallowed = issue(&rig, TENANT, &foreign, "key").await.answer;
    assert_eq!(
        (disallowed.status, disallowed.code),
        (404, "bucket_not_found")
    );
    assert!(internal_ids(&rig, TENANT).await.is_empty());
    let issued = link(&issue(&rig, TENANT, &bucket, "key").await);
    let [id]: [String; 1] = internal_ids(&rig, TENANT).await.try_into().unwrap();
    let row = rig.bridge.catalog.access_key(&id).await.unwrap().unwrap();
    let secret = unwrap_secret(&rig.bridge.kek, row.kek_version, &id, &row.secret_wrapped).unwrap();
    let signer = Signer::new(&id, std::str::from_utf8(&secret).unwrap());
    let key = SigningKey {
        access_key: &id,
        secret: &secret,
        region: &signer.region,
    };

    let mut edited = redemption(&issued);
    edited.target = edited
        .target
        .replacen("/downloads/", "/foreign-downloads/", 1);
    rig.send(edited)
        .await
        .expect_error(403, "SignatureDoesNotMatch");
    for perm in [Perm::Ro, Perm::Rw] {
        // Inject a corrupt grant to demonstrate the independent owner check.
        rig.grant(&id, &foreign, perm).await;
        let target = presign_get(
            &key,
            CUSTOMER,
            false,
            rig.now().secs().0,
            900,
            "/foreign-downloads/key",
        )
        .unwrap();
        rig.send(Req {
            target,
            ..redemption(&issued)
        })
        .await
        .expect_error(403, "AccessDenied");
    }
    let path = "/downloads/key";
    let target = presign_get(&key, CUSTOMER, false, rig.now().secs().0, 901, path).unwrap();
    rig.send(Req {
        target,
        ..redemption(&issued)
    })
    .await
    .expect_error(403, "AccessDenied");

    // For these cases a corrupt rw grant on the correct owner must still
    // fail. Include multipart, which has a separate authorization path.
    rig.grant(&id, &bucket, Perm::Rw).await;
    assert_eq!(issue(&rig, TENANT, &bucket, "key").await.answer.status, 500);
    for (method, path, query) in [
        (Method::Get, path, &[][..]),
        (Method::Get, "/", &[][..]),
        (Method::Get, "/downloads", &[("list-type", "2")][..]),
        (Method::Head, path, &[][..]),
        (Method::Put, path, &[][..]),
        (Method::Delete, path, &[][..]),
        (Method::Post, path, &[("uploads", "")][..]),
        (Method::Get, path, &[("uploadId", "fixture")][..]),
    ] {
        rig.call(&signer, method, path, query, &[], b"")
            .await
            .expect(403);
    }
    for (path, extra) in [("/", &[][..]), (path, &[("x-id", "GetObject")][..])] {
        let req =
            presign_request_for_ttl(&signer, rig.now(), Method::Get, path, extra, CUSTOMER, 900);
        rig.send(req).await.expect_error(403, "AccessDenied");
    }
    for method in [Method::Head, Method::Put, Method::Delete] {
        let req = presign_request_for_ttl(&signer, rig.now(), method, path, &[], CUSTOMER, 900);
        rig.send(req).await.expect(403);
    }
}

#[tokio::test]
async fn a_bucket_moved_after_lookup_cannot_receive_an_internal_grant() {
    let rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    tenant(&rig, FOREIGN).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    rig.bridge.catalog.sql.before_matching.replace(Some((
        "substr(access_key_id, 1, 4) =",
        0,
        format!(
            "UPDATE buckets SET owner = '{FOREIGN}' WHERE id = '{}'",
            bucket.id
        ),
    )));
    let refused = issue(&rig, TENANT, &bucket, "key").await.answer;
    assert_eq!((refused.status, refused.code), (404, "bucket_not_found"));
    let id = &internal_ids(&rig, TENANT).await[0];
    assert_eq!(
        rig.bridge.catalog.grant(id, &bucket.id).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn issuance_requires_a_customer_host_or_explicit_local_http() {
    let rig = rig_selected();
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    assert_eq!(issue(&rig, TENANT, &bucket, "key").await.answer.status, 503);
    assert!(internal_ids(&rig, TENANT).await.is_empty());

    let mut cfg = config(Vec::new());
    cfg.s3_host = "127.0.0.1:8787".into();
    cfg.dev_trust_http = true;
    let rig = rig_with_selected(NoNntp, cfg);
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let issued = link(&issue(&rig, TENANT, &bucket, "key").await);
    assert!(issued
        .url
        .starts_with("http://127.0.0.1:8787/downloads/key?"));
    redeem(&rig, &issued).await.expect_error(404, "NoSuchKey");
}

#[tokio::test]
async fn admin_can_revoke_but_cannot_reassign_or_change_internal_grants() {
    let mut rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    tenant(&rig, FOREIGN).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let issued = link(&issue(&rig, TENANT, &bucket, "key").await);
    let [id]: [String; 1] = internal_ids(&rig, TENANT).await.try_into().unwrap();
    let row = rig.bridge.catalog.access_key(&id).await.unwrap().unwrap();
    let path = format!("/_admin/keys/{id}");
    let list = admin(&rig, Method::Get, "/_admin/keys".into(), None).await;
    list.expect(200);
    let list: Value = serde_json::from_slice(&list.body).unwrap();
    assert_eq!(list["keys"][0]["kind"], "internal");
    assert_eq!(list["keys"][0]["access_key_id"], id);
    for (route, body) in [
        (
            format!("{path}/grants"),
            json!({"bucket": bucket.name, "perm": "rw"}),
        ),
        (
            format!("/_admin/tenants/{FOREIGN}/assign"),
            json!({"keys": [id]}),
        ),
    ] {
        let response = admin(&rig, Method::Post, route, Some(body)).await;
        response.expect(400);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["error"], "InvalidArgument");
    }
    let tenant_key = format!("/v1/tenants/{TENANT}/keys/{id}");
    let read = mgmt(&rig, Method::Get, tenant_key.clone(), None, None)
        .await
        .answer;
    assert_eq!((read.status, read.code), (403, "internal_key_refused"));
    assert_eq!(
        rig.bridge.catalog.grant(&id, &bucket.id).await.unwrap(),
        Some(Perm::Ro)
    );
    admin(&rig, Method::Delete, path, None).await.expect(204);
    let read = mgmt(&rig, Method::Get, tenant_key, None, None).await.answer;
    assert_eq!((read.status, read.code), (404, "key_not_found"));
    redeem(&rig, &issued)
        .await
        .expect_error(403, "InvalidAccessKeyId");
    let next = link(&issue(&rig, TENANT, &bucket, "key").await);
    assert!(!next.url.contains(&id));

    // Simulate a catalogue restored to before revocation. The durable
    // revocation record must win even though the key and grant are back.
    rig.bridge.catalog.create_access_key(&row).await.unwrap();
    rig.grant(&id, &bucket, Perm::Ro).await;
    Rc::get_mut(&mut rig.bridge).unwrap().cfg.maintenance = config::Maintenance::Restore;
    redeem(&rig, &issued)
        .await
        .expect_error(403, "InvalidAccessKeyId");
}

#[tokio::test]
async fn mint_rechecks_tenant_state_and_ignores_disabled_internal_keys() {
    let rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let db = &rig.bridge.catalog.sql;
    db.before_matching.replace(Some((
        "substr(access_key_id, 1, 4) =",
        0,
        format!("UPDATE tenants SET state = 'suspended', suspension_mode = 'blocked' WHERE id = '{TENANT}'"),
    )));
    let refused = issue(&rig, TENANT, &bucket, "key").await.answer;
    assert_eq!(refused, gate::Answer::unavailable(gate::RETRY_AFTER_SECS));
    assert!(internal_ids(&rig, TENANT).await.is_empty());
    db.inner
        .fixture_exec(
            "UPDATE tenants SET state = 'active', suspension_mode = NULL WHERE id = ?1",
            &[SqlValue::Text(TENANT.into())],
        )
        .await
        .unwrap();
    rig.key_of("AIVLDISABLED", secret(), KeyStatus::Disabled, TENANT)
        .await;
    let issued = link(&issue(&rig, TENANT, &bucket, "key").await);
    assert!(!issued.url.contains("AIVLDISABLED"));
    assert_eq!(internal_ids(&rig, TENANT).await.len(), 1);
}

#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn concurrent_first_presigns_queue_on_w1_and_mint_one_key() {
    use std::time::Duration;

    let rig = rig_with_selected(NoNntp, config_with_customer());
    let Some(pg) = rig.bridge.catalog.sql.inner.postgres() else {
        return;
    };
    let holder = pg.client().await.unwrap();
    let key = pg.lock_key();
    let high = (key as u64 >> 32) as u32;
    let low = key as u32;
    for round in 1..=50 {
        let owner = format!("t_{round:016x}");
        tenant(&rig, &owner).await;
        let bucket = rig
            .bucket_owned(&format!("downloads-{round}"), true, &owner)
            .await;
        holder
            .query_one("SELECT pg_advisory_lock($1)", &[&key])
            .await
            .unwrap();
        let release = async {
            let waiting = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let waiters: i64 = holder
                        .query_one(
                            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
                         AND classid = $1 AND objid = $2 AND objsubid = 1 AND NOT granted",
                            &[&high, &low],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    if waiters == 2 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            holder
                .query_one("SELECT pg_advisory_unlock($1)", &[&key])
                .await
                .unwrap();
            waiting.expect("both first mints must wait on the writer lock");
        };
        let (first, second, ()) = tokio::join!(
            issue(&rig, &owner, &bucket, "key"),
            issue(&rig, &owner, &bucket, "key"),
            release,
        );
        let first = link(&first);
        let second = link(&second);
        assert!(first == second, "both requests must use the winning key");
        assert_eq!(internal_ids(&rig, &owner).await.len(), 1);
        redeem(&rig, &first).await.expect_error(404, "NoSuchKey");
    }
}
