mod intent_support;
mod service_support;

use futures_util::{stream, StreamExt};
use intent_support::{md5_etag, run_until, Ran};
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
const CONFIRMED: &str = "fixture-confirmed-0123456789abcdef0123456789";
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
    mgmt_as(rig, TOKEN, method, target, payload, switch).await
}

async fn mgmt_as(
    rig: &Rig,
    token: &str,
    method: Method,
    target: String,
    payload: Option<Value>,
    switch: Option<&str>,
) -> Served {
    let config = MgmtConfig::from_vars(|name| match name {
        gate::SWITCH => Some("on".into()),
        STANDARD_HASHES => Some(hex(&sha256(TOKEN.as_bytes()))),
        CONFIRMED_HASHES => Some(hex(&sha256(CONFIRMED.as_bytes()))),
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
            grant_prefix_writes: false,
            presign: gate::presign_enabled(switch).then_some(&bridge.cfg),
            meter: None,
        },
        &config,
        S3Request {
            method,
            raw_target: target,
            headers: vec![
                ("authorization".into(), format!("Bearer {token}")),
                ("kofra-acting-owner-ref".into(), "owner-fixture".into()),
                ("content-type".into(), "application/json".into()),
            ],
            body,
        },
        rig.now(),
        &bridge.kek,
        |event| assert!(matches!(event, "mgmt_presign_no_customer_host")),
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

/// Issues the presign `fields` name for `bucket`, with `token`.
async fn issue_as(rig: &Rig, token: &str, bucket: &Bucket, fields: Value) -> Served {
    let mut body = json!({"bucket_id": bucket.id.as_str(), "expires_s": 900});
    body.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    mgmt_as(
        rig,
        token,
        Method::Post,
        format!("/v1/tenants/{TENANT}/objects/presign"),
        Some(body),
        Some("true"),
    )
    .await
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
    send_link(rig, link, Method::Get, &[], b"").await
}

/// The request of `link` as its holder sends it: the method of the op, and
/// the headers and body of the holder's choosing.
async fn send_link(
    rig: &Rig,
    link: &Presigned,
    method: Method,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let sends_body = method != Method::Get;
    let mut req = Req {
        method,
        body: body.to_vec(),
        ..redemption(link)
    };
    for (name, value) in headers {
        req.set_header(name, value);
    }
    if sends_body {
        req.set_header("content-length", &body.len().to_string());
    }
    Resp::collect(
        ingress::front_with_bucket_cors(
            req.into_request(),
            &rig.bridge,
            link.url.starts_with("https://"),
            |req| Rc::clone(&rig.bridge).handle(req),
        )
        .await,
    )
    .await
}

async fn get_as(rig: &Rig, signer: &Signer, key: &str) -> Resp {
    rig.call(signer, Method::Get, &path("files", key), &[], &[], b"")
        .await
}

fn complete_xml(etag: &str) -> String {
    format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part>\
         </CompleteMultipartUpload>",
        etag.replace('"', "&quot;")
    )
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

    rig.grant(&id, &bucket, Perm::Rw).await;
    redeem(&rig, &link(&issue(&rig, TENANT, &bucket, "key").await))
        .await
        .expect_error(404, "NoSuchKey");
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
    // Only the shapes the plane issues are authorized, not any request of
    // a method that is.
    for (method, extra) in [
        (Method::Head, &[][..]),
        (Method::Delete, &[][..]),
        (Method::Get, &[("uploadId", "fixture")][..]),
    ] {
        let req = presign_request_for_ttl(&signer, rig.now(), method, path, extra, CUSTOMER, 900);
        rig.send(req).await.expect(403);
    }
    let mut copy =
        presign_request_for_ttl(&signer, rig.now(), Method::Put, path, &[], CUSTOMER, 900);
    copy.set_header("x-amz-copy-source", "/downloads/other");
    rig.send(copy).await.expect(403);
}

#[tokio::test]
async fn write_urls_need_the_confirmed_token_and_widen_the_internal_grant() {
    let rig = rig_with_selected(NoNntp, config_with_customer());
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("files", true, TENANT).await;
    let ops = [
        (json!({"op": "PutObject", "key": "a/"}), "/files/a%2F?"),
        (json!({"op": "CreateMultipart", "key": "k"}), "/files/k?"),
        (
            json!({"op": "UploadPart", "key": "k", "upload_id": "a+b/c", "part_number": 3}),
            "&partNumber=3&uploadId=a%2Bb%2Fc&X-Amz-Signature=",
        ),
        (
            json!({"op": "CompleteMultipart", "key": "k", "upload_id": "u1"}),
            "&uploadId=u1&X-Amz-Signature=",
        ),
        (
            json!({"op": "AbortMultipart", "key": "k", "upload_id": "u1"}),
            "&uploadId=u1&X-Amz-Signature=",
        ),
        (json!({"op": "DeleteObjects"}), "/files?"),
    ];
    for (fields, _) in &ops {
        let refused = issue_as(&rig, TOKEN, &bucket, fields.clone()).await.answer;
        assert_eq!((refused.status, refused.code), (403, "insufficient_scope"));
    }
    assert!(internal_ids(&rig, TENANT).await.is_empty());

    let mut urls = Vec::new();
    for (fields, shape) in &ops {
        let issued = link(&issue_as(&rig, CONFIRMED, &bucket, fields.clone()).await);
        assert!(issued.url.contains(shape), "{}", issued.url);
        urls.push(issued.url);
    }
    assert!(urls[1].contains("&uploads&X-Amz-Signature="));
    assert!(urls[5].contains("&delete&X-Amz-Signature="));
    let [key]: [String; 1] = internal_ids(&rig, TENANT).await.try_into().unwrap();
    assert_eq!(
        rig.bridge.catalog.grant(&key, &bucket.id).await.unwrap(),
        Some(Perm::Rw)
    );
    // A download needs ro or better and never narrows the grant.
    let get = link(&issue(&rig, TENANT, &bucket, "k").await);
    redeem(&rig, &get).await.expect_error(404, "NoSuchKey");
    assert_eq!(
        rig.bridge.catalog.grant(&key, &bucket.id).await.unwrap(),
        Some(Perm::Rw)
    );
}

#[tokio::test]
async fn presigned_writes_run_against_the_s3_front_door() {
    use base64::Engine;
    let mut cfg = config_with_customer();
    cfg.max_put_bytes = 1024;
    let rig = rig_with_selected(NoNntp, cfg);
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("files", true, TENANT).await;
    let reader = rig
        .key_of("AKVLREADER", secret(), KeyStatus::Active, TENANT)
        .await;
    rig.grant(&reader.akid, &bucket, Perm::Ro).await;
    let write = |fields: Value| async { link(&issue_as(&rig, CONFIRMED, &bucket, fields).await) };
    let read = |key: &'static str| get_as(&rig, &reader, key);
    let once = [("if-none-match", "*")];

    // A folder marker, and a name that is taken.
    let marker = write(json!({"op": "PutObject", "key": "docs/"})).await;
    send_link(&rig, &marker, Method::Put, &once, b"")
        .await
        .expect(200);
    let again = write(json!({"op": "PutObject", "key": "docs/"})).await;
    send_link(&rig, &again, Method::Put, &once, b"")
        .await
        .expect_error(412, "PreconditionFailed");
    read("docs/").await.expect(200);

    let put = write(json!({"op": "PutObject", "key": "docs/a b.txt"})).await;
    let headers = [("content-type", "text/plain"), ("if-none-match", "*")];
    send_link(&rig, &put, Method::Put, &headers, b"hello")
        .await
        .expect(200);
    let got = read("docs/a b.txt").await;
    assert_eq!(
        (got.expect(200).body.as_slice(), got.header("content-type")),
        (&b"hello"[..], Some("text/plain"))
    );

    // A body over the limit is refused unread, as it is for any caller.
    let big = [0; 1025];
    send_link(&rig, &put, Method::Put, &[], &big)
        .await
        .expect_error(400, "EntityTooLarge");

    // Multipart: create, part, complete on a free name and refused on a taken one.
    let create = write(json!({"op": "CreateMultipart", "key": "big.bin"})).await;
    let created = send_link(&rig, &create, Method::Post, &[], b"").await;
    let id = created.expect(200).values("UploadId").remove(0);
    let part = |n| json!({"op": "UploadPart", "key": "big.bin", "upload_id": id, "part_number": n});
    let part_link = write(part(1)).await;
    send_link(&rig, &part_link, Method::Put, &[], &big)
        .await
        .expect_error(400, "EntityTooLarge");
    let uploaded = send_link(&rig, &part_link, Method::Put, &[], b"world").await;
    let etag = uploaded.expect(200).header("etag").unwrap().to_string();
    let xml = complete_xml(&etag);
    let complete =
        write(json!({"op": "CompleteMultipart", "key": "big.bin", "upload_id": id})).await;
    send_link(&rig, &complete, Method::Post, &once, xml.as_bytes())
        .await
        .expect(200);
    assert_eq!(read("big.bin").await.expect(200).body, b"world");

    let create = write(json!({"op": "CreateMultipart", "key": "docs/a b.txt"})).await;
    let id = send_link(&rig, &create, Method::Post, &[], b"")
        .await
        .expect(200)
        .values("UploadId")
        .remove(0);
    let part_link = write(
        json!({"op": "UploadPart", "key": "docs/a b.txt", "upload_id": id, "part_number": 1}),
    )
    .await;
    let etag = send_link(&rig, &part_link, Method::Put, &[], b"x")
        .await
        .expect(200)
        .header("etag")
        .unwrap()
        .to_string();
    let xml = complete_xml(&etag);
    let complete =
        write(json!({"op": "CompleteMultipart", "key": "docs/a b.txt", "upload_id": id})).await;
    send_link(&rig, &complete, Method::Post, &once, xml.as_bytes())
        .await
        .expect_error(412, "PreconditionFailed");
    let abort =
        write(json!({"op": "AbortMultipart", "key": "docs/a b.txt", "upload_id": id})).await;
    send_link(&rig, &abort, Method::Delete, &[], b"")
        .await
        .expect(204);
    send_link(&rig, &complete, Method::Post, &[], xml.as_bytes())
        .await
        .expect_error(404, "NoSuchUpload");

    // DeleteObjects names its keys in a body that carries its checksum.
    let body = "<Delete><Object><Key>docs/a b.txt</Key></Object><Object><Key>big.bin</Key></Object></Delete>";
    let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(body).0);
    let delete = write(json!({"op": "DeleteObjects"})).await;
    send_link(
        &rig,
        &delete,
        Method::Post,
        &[("content-md5", &md5)],
        body.as_bytes(),
    )
    .await
    .expect(200);
    read("docs/a b.txt").await.expect_error(404, "NoSuchKey");
    read("big.bin").await.expect_error(404, "NoSuchKey");
}

#[tokio::test]
async fn a_presigned_delete_keeps_a_file_replaced_at_any_point_of_it() {
    use base64::Engine;
    let mut refused = 0;
    for n in 0.. {
        let rig = rig_with_selected(NoNntp, config_with_customer());
        tenant(&rig, TENANT).await;
        let bucket = rig.bucket_owned("files", true, TENANT).await;
        let writer = rig
            .key_of("AKVLWRITER", secret(), KeyStatus::Active, TENANT)
            .await;
        rig.grant(&writer.akid, &bucket, Perm::Rw).await;
        let put = |key: &'static str, body: &'static [u8]| {
            let (rig, writer) = (&rig, &writer);
            async move {
                rig.put(writer, "files", key, body).await.expect(200);
            }
        };
        put("changed", b"confirmed").await;
        put("same", b"confirmed").await;
        rig.bridge.clock.advance_ms(1000);

        let etag = md5_etag(b"confirmed").replace('"', "&quot;");
        let body: String = ["changed", "gone", "same"]
            .map(|key| format!("<Object><Key>{key}</Key><ETag>{etag}</ETag></Object>"))
            .concat();
        let body = format!("<Delete>{body}</Delete>");
        let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(&body).0);
        let fields = json!({"op": "DeleteObjects"});
        let url = link(&issue_as(&rig, CONFIRMED, &bucket, fields).await);
        let headers = [("content-md5", md5.as_str())];
        let delete = send_link(&rig, &url, Method::Post, &headers, body.as_bytes());
        let Ran::Stalled(delete) = run_until(&rig, delete, n, Trip::Stall).await else {
            rig.trip().disarm();
            break;
        };
        // The keys that are not stalled go on beside the replacement.
        let replace = async {
            put("changed", b"replacement").await;
            rig.trip().disarm();
        };
        let (answer, ()) = tokio::join!(delete, replace);

        let what = format!("call {n}: {}", answer.text());
        answer.expect(200);
        if answer.values("Code").len() == 1 {
            // The delete of the confirmed file came before the replacement.
            assert_eq!(answer.values("Code"), ["NoSuchKey"], "{what}");
        } else {
            refused += 1;
            assert_eq!(
                answer.values("Code"),
                ["PreconditionFailed", "NoSuchKey"],
                "{what}"
            );
        }
        assert_eq!(answer.values("Key"), ["changed", "gone", "same"], "{what}");
        let kept = get_as(&rig, &writer, "changed").await;
        assert_eq!(kept.expect(200).body, b"replacement", "{what}");
        get_as(&rig, &writer, "same")
            .await
            .expect_error(404, "NoSuchKey");
    }
    assert!(refused > 5, "{refused} deletes met the replacement");
}

/// A console moves a file between two buckets with links alone: the copy
/// is an upload, and the last link deletes the source while it stands.
#[tokio::test]
async fn a_presigned_move_deletes_its_source_only_while_the_copy_stands() {
    use base64::Engine;
    for copy_replaced in [true, false] {
        let rig = rig_with_selected(NoNntp, config_with_customer());
        tenant(&rig, TENANT).await;
        let files = rig.bucket_owned("files", true, TENANT).await;
        let archive = rig.bucket_owned("archive", true, TENANT).await;
        let unused = rig.bucket_owned("unused", true, TENANT).await;
        let write = |bucket, fields: Value| {
            let rig = &rig;
            async move { link(&issue_as(rig, CONFIRMED, bucket, fields).await) }
        };
        let put = write(&files, json!({"op": "PutObject", "key": "a"})).await;
        send_link(&rig, &put, Method::Put, &[], b"moved")
            .await
            .expect(200);
        let read = redeem(&rig, &link(&issue(&rig, TENANT, &files, "a").await)).await;
        let generation = read.expect(200).header("x-kofra-generation").unwrap();

        let fields = json!({"op": "CreateMultipart", "key": "b"});
        let create = write(&archive, fields).await;
        let created = send_link(&rig, &create, Method::Post, &[], b"").await;
        let id = created.expect(200).values("UploadId").remove(0);
        let fields = json!({"op": "UploadPart", "key": "b", "part_number": 1, "upload_id": id});
        let part = write(&archive, fields).await;
        let sent = send_link(&rig, &part, Method::Put, &[], b"moved").await;
        let etag = sent.expect(200).header("etag").unwrap().to_owned();
        let fields = json!({"op": "CompleteMultipart", "key": "b", "upload_id": id});
        let complete = write(&archive, fields).await;
        let xml = complete_xml(&etag);
        send_link(&rig, &complete, Method::Post, &[], xml.as_bytes())
            .await
            .expect(200);
        rig.bridge.clock.advance_ms(1000);
        if copy_replaced {
            let again = write(&archive, json!({"op": "PutObject", "key": "b"})).await;
            send_link(&rig, &again, Method::Put, &[], b"moved")
                .await
                .expect(200);
        }

        let delete = |bucket: &str| {
            let body = format!(
                "<Delete><Object><Key>a</Key><Generation>{generation}</Generation><WhileCopied>\
                 <Bucket>{bucket}</Bucket><Key>b</Key><UploadId>{id}</UploadId></WhileCopied>\
                 </Object></Delete>"
            );
            let (rig, files) = (&rig, &files);
            async move {
                let md5 = base64::engine::general_purpose::STANDARD.encode(md5::compute(&body).0);
                let url = issue_as(rig, CONFIRMED, files, json!({"op": "DeleteObjects"})).await;
                let headers = [("content-md5", md5.as_str())];
                send_link(rig, &link(&url), Method::Post, &headers, body.as_bytes()).await
            }
        };
        // Owned by the tenant, but no link was ever issued for it.
        let ungranted = delete(&unused.name).await;
        assert_eq!(ungranted.expect(200).values("Code"), ["AccessDenied"]);
        let answer = delete(&archive.name).await;
        let codes = answer.expect(200).values("Code");
        let kept = rig.live(&files, "a").await.is_some();
        if copy_replaced {
            assert_eq!((codes, kept), (vec!["DestinationChanged".into()], true));
        } else {
            assert_eq!((codes, kept), (vec![], false));
        }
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
    use std::cell::Cell;
    use std::time::Duration;

    let mut rig = rig_with_selected(NoNntp, config_with_customer());
    let Some(pg) = Rc::get_mut(&mut rig.bridge)
        .unwrap()
        .catalog
        .sql
        .inner
        .postgres_mut()
    else {
        return;
    };
    pg.disable_lock_timeout_for_test();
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
        let finished = Cell::new(0u8);
        let run = || async {
            let served = issue(&rig, &owner, &bucket, "key").await;
            finished.set(finished.get() + 1);
            served
        };
        let release = async {
            let mut waited = false;
            let mut keys_before_unlock = 0i64;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while finished.get() == 0 && tokio::time::Instant::now() < deadline {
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
                    if round == 1 {
                        tokio::time::sleep(Duration::from_millis(2200)).await;
                    }
                    keys_before_unlock = holder
                        .query_one(
                            "SELECT count(*) FROM access_keys WHERE principal = $1",
                            &[&owner],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    waited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            holder
                .query_one("SELECT pg_advisory_unlock($1)", &[&key])
                .await
                .unwrap();
            assert!(
                waited,
                "round {round}: both first mints must wait on the writer lock \
                 (finished early: {})",
                finished.get()
            );
            assert_eq!(
                keys_before_unlock, 0,
                "round {round}: a key was minted before the writer lock was released"
            );
        };
        let (first, second, ()) = tokio::join!(run(), run(), release);
        let first = link(&first);
        let second = link(&second);
        assert!(first == second, "both requests must use the winning key");
        assert_eq!(internal_ids(&rig, &owner).await.len(), 1);
        redeem(&rig, &first).await.expect_error(404, "NoSuchKey");
    }
}

#[cfg(feature = "testkit-pg")]
#[tokio::test]
async fn first_presign_returns_503_when_w1_exceeds_lock_timeout() {
    use std::time::{Duration, Instant};

    let rig = rig_with_selected(NoNntp, config_with_customer());
    let Some(pg) = rig.bridge.catalog.sql.inner.postgres() else {
        return;
    };
    tenant(&rig, TENANT).await;
    let bucket = rig.bucket_owned("downloads", true, TENANT).await;
    let holder = pg.client().await.unwrap();
    let key = pg.lock_key();
    holder
        .query_one("SELECT pg_advisory_lock($1)", &[&key])
        .await
        .unwrap();
    let start = Instant::now();
    let refused = issue(&rig, TENANT, &bucket, "key").await.answer;
    holder
        .query_one("SELECT pg_advisory_unlock($1)", &[&key])
        .await
        .unwrap();
    assert_eq!(refused, gate::Answer::unavailable(gate::RETRY_AFTER_SECS));
    assert!(
        start.elapsed() >= Duration::from_millis(1900),
        "lock_timeout is 2 s"
    );
    assert!(internal_ids(&rig, TENANT).await.is_empty());
}
