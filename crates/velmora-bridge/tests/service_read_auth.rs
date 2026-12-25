mod service_support;

use hmac::{Hmac, KeyInit, Mac};
use service_support::*;
use sha2::Sha256;
use velmora_bridge::config::Maintenance;
use velmora_bridge::recovery::{write_key_revocation, REVOKED_KEY_PREFIX};
use velmora_bridge::*;

const BUCKET: &str = "bkt-read-auth";
const STREAMING: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
const CHUNK: usize = 8192;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn another_secret() -> String {
    hex(&sha256(secret().as_bytes()))
}

fn presign(
    signer: &Signer,
    now: UnixMs,
    method: Method,
    raw_path: &str,
    query: &[(&str, &str)],
) -> Req {
    let (stamp, scope, key) = signer.scope(now);
    let credential = format!("{}/{scope}", signer.akid);
    let mut q: Vec<(String, String)> = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", credential.as_str()),
        ("X-Amz-Date", stamp.as_str()),
        ("X-Amz-Expires", "3600"),
        ("X-Amz-SignedHeaders", "host"),
    ]
    .iter()
    .chain(query)
    .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
    .collect();
    q.sort();
    let query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical = format!(
        "{}\n{raw_path}\n{query}\nhost:{HOST}\n\nhost\nUNSIGNED-PAYLOAD",
        method.as_str()
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&sha256(canonical.as_bytes()))
    );
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    Req {
        method,
        target: format!("{raw_path}?{query}&X-Amz-Signature={signature}"),
        headers: vec![("host".to_string(), HOST.to_string())],
        body: Vec::new(),
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Twist {
    None,
    Tampered,
    Anonymous,
    VirtualHost,
    OtherHost,
    RefusedHeader,
}

struct Caller<'a> {
    name: &'static str,
    signer: &'a Signer,
    bucket: &'a str,
    twist: Twist,
    refused: Option<(u16, &'static str)>,
}

fn request(
    rig: &Rig<NoNntp>,
    caller: &Caller<'_>,
    presigned: bool,
    method: Method,
    target: &str,
    query: &[(&str, &str)],
    signed: &[(&'static str, &'static str)],
) -> Req {
    let mut headers = signed.to_vec();
    if caller.twist == Twist::RefusedHeader {
        headers.push(("x-amz-tagging", "a=b"));
    }
    let mut req = match presigned {
        true => presign(caller.signer, rig.now(), method, target, query),
        false => caller
            .signer
            .sign(rig.now(), method, target, query, &headers, Vec::new()),
    };
    match caller.twist {
        Twist::Tampered if presigned => {
            let (head, _) = req.target.rsplit_once("X-Amz-Signature=").unwrap();
            req.target = format!("{head}X-Amz-Signature={}", "0".repeat(64));
        }
        Twist::Tampered => {
            let signed = req
                .headers
                .iter()
                .find(|(n, _)| n == "authorization")
                .map(|(_, v)| v.clone())
                .unwrap();
            let (head, _) = signed.rsplit_once("Signature=").unwrap();
            req.set_header(
                "authorization",
                &format!("{head}Signature={}", "0".repeat(64)),
            );
        }
        Twist::Anonymous if presigned => {
            req.target = target.to_owned();
        }
        Twist::Anonymous => req.headers.retain(|(n, _)| n != "authorization"),
        Twist::VirtualHost => req.set_header("host", &format!("{BUCKET}.{HOST}")),
        Twist::OtherHost => req.set_header("host", "elsewhere.test"),
        Twist::None | Twist::RefusedHeader => {}
    }
    req
}

async fn judged_alike(maintenance: Maintenance, closed: bool) {
    let body = b"the stored body";
    let mut rig = rig();
    let (bucket, rw) = rig.standard(BUCKET).await;
    rig.put(&rw, BUCKET, "k", body).await.expect(200);
    std::rc::Rc::get_mut(&mut rig.bridge)
        .expect("no request is in flight")
        .cfg
        .maintenance = maintenance;

    let other = rig.bucket("bkt-read-other", true).await;
    let ro = rig
        .key("AKIDTESTKEY0000000RO", secret(), KeyStatus::Active)
        .await;
    rig.grant(&ro.akid, &bucket, Perm::Ro).await;
    let disabled = rig
        .key("AKIDTESTKEY000000OFF", secret(), KeyStatus::Disabled)
        .await;
    rig.grant(&disabled.akid, &bucket, Perm::Rw).await;
    let ungranted = rig
        .key("AKIDTESTKEY00000ELSE", secret(), KeyStatus::Active)
        .await;
    rig.grant(&ungranted.akid, &other, Perm::Rw).await;
    let revoked = rig
        .key("AKIDTESTKEY00REVOKED", secret(), KeyStatus::Active)
        .await;
    rig.grant(&revoked.akid, &bucket, Perm::Rw).await;
    let unknown = Signer::new("AKIDTESTKEY000000NONE", secret());
    let wrong = Signer::new(&rw.akid, &another_secret());
    let west = Signer {
        region: "us-west-2".to_owned(),
        ..rw.clone()
    };
    let restored = closed || maintenance == Maintenance::Restore;
    if restored {
        write_key_revocation(
            &rig.bridge.safety,
            &rig.bridge.kek,
            &revoked.akid,
            rig.now(),
        )
        .await
        .unwrap();
    }
    if closed {
        arm_restore_fixture(&rig);
    }

    let caller = |name, signer, bucket, twist, refused| Caller {
        name,
        signer,
        bucket,
        twist,
        refused,
    };
    let revoked_answer = restored.then_some((403, "InvalidAccessKeyId"));
    let callers = [
        caller("rw", &rw, BUCKET, Twist::None, None),
        caller("ro", &ro, BUCKET, Twist::None, None),
        caller("revoked", &revoked, BUCKET, Twist::None, revoked_answer),
        caller(
            "unknown key",
            &unknown,
            BUCKET,
            Twist::None,
            Some((403, "InvalidAccessKeyId")),
        ),
        caller(
            "disabled key",
            &disabled,
            BUCKET,
            Twist::None,
            Some((403, "InvalidAccessKeyId")),
        ),
        caller(
            "no grant",
            &ungranted,
            BUCKET,
            Twist::None,
            Some((404, "NoSuchBucket")),
        ),
        caller(
            "absent bucket",
            &rw,
            "bkt-read-absent",
            Twist::None,
            Some((404, "NoSuchBucket")),
        ),
        caller(
            "unknown key, absent bucket",
            &unknown,
            "bkt-read-absent",
            Twist::None,
            Some((403, "InvalidAccessKeyId")),
        ),
        caller(
            "wrong secret",
            &wrong,
            BUCKET,
            Twist::None,
            Some((403, "SignatureDoesNotMatch")),
        ),
        caller(
            "wrong secret, absent bucket",
            &wrong,
            "bkt-read-absent",
            Twist::None,
            Some((403, "SignatureDoesNotMatch")),
        ),
        caller(
            "tampered",
            &rw,
            BUCKET,
            Twist::Tampered,
            Some((403, "SignatureDoesNotMatch")),
        ),
        caller(
            "anonymous",
            &rw,
            BUCKET,
            Twist::Anonymous,
            Some((403, "AccessDenied")),
        ),
        caller("wrong region", &west, BUCKET, Twist::None, Some((400, ""))),
        caller(
            "virtual host",
            &rw,
            BUCKET,
            Twist::VirtualHost,
            Some((400, "InvalidRequest")),
        ),
        caller(
            "other host",
            &rw,
            BUCKET,
            Twist::OtherHost,
            Some((400, "InvalidRequest")),
        ),
        caller(
            "unknown key, other host",
            &unknown,
            BUCKET,
            Twist::OtherHost,
            Some((400, "InvalidRequest")),
        ),
        caller(
            "refused header",
            &rw,
            BUCKET,
            Twist::RefusedHeader,
            Some((501, "NotImplemented")),
        ),
    ];

    let mut ran = 0;
    for c in &callers {
        for presigned in [false, true] {
            if presigned && c.twist == Twist::RefusedHeader {
                continue;
            }
            let how = format!(
                "{} ({}, {maintenance:?}, closed: {closed})",
                c.name,
                if presigned { "presigned" } else { "header" }
            );
            let object = path(c.bucket, "k");
            let get = rig
                .send(request(&rig, c, presigned, Method::Get, &object, &[], &[]))
                .await;
            let head = rig
                .send(request(&rig, c, presigned, Method::Head, &object, &[], &[]))
                .await;
            let range: &[(&str, &str)] = match presigned {
                true => &[],
                false => &[("range", "bytes=4-9")],
            };
            let mut ranged = request(&rig, c, presigned, Method::Get, &object, &[], range);
            if presigned {
                ranged.headers.push(("range".into(), "bytes=4-9".into()));
            }
            let ranged = rig.send(ranged).await;
            let reference = rig
                .send(request(
                    &rig,
                    c,
                    presigned,
                    Method::Get,
                    &format!("/{}", c.bucket),
                    &[("location", "")],
                    &[],
                ))
                .await;
            match c.refused {
                None => {
                    assert_eq!(get.status, 200, "{how}");
                    assert_eq!(get.body, body, "{how}");
                    assert_eq!(head.status, 200, "{how}");
                    assert_eq!(ranged.status, 206, "{how}");
                    assert_eq!(ranged.body, &body[4..10], "{how}");
                    assert_eq!(reference.status, 200, "{how}");
                }
                Some((status, code)) => {
                    assert_eq!(get.status, status, "{how}");
                    if !code.is_empty() {
                        assert_eq!(get.code(), code, "{how}");
                    }
                    assert_ne!(get.body, body, "{how}");
                    assert_eq!(
                        (get.status, get.code(), get.message()),
                        (reference.status, reference.code(), reference.message()),
                        "{how}"
                    );
                    assert_eq!(
                        (ranged.status, ranged.code(), ranged.message()),
                        (reference.status, reference.code(), reference.message()),
                        "{how}: range"
                    );
                    assert_eq!(head.status, status, "{how}: HEAD");
                    assert!(head.body.is_empty(), "{how}: HEAD");
                    assert!(head.header("etag").is_none(), "{how}: HEAD");
                    assert!(get.header("etag").is_none(), "{how}");
                }
            }
            ran += 1;
        }
    }
    assert_eq!(ran, callers.len() * 2 - 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_is_judged_as_every_other_request() {
    judged_alike(Maintenance::Off, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_under_maintenance_is_judged_as_every_other_request() {
    judged_alike(Maintenance::Restore, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_of_a_closed_catalogue_is_judged_as_every_other_request() {
    judged_alike(Maintenance::Off, true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_revoked_since_the_copy_is_refused_while_the_catalogue_is_closed() {
    let rig = rig_selected();
    let (bucket, kept) = rig.standard(BUCKET).await;
    let body = b"the stored body";
    rig.put(&kept, BUCKET, "k", body).await.expect(200);
    let revoked = rig
        .key("AKIDTESTKEY00REVOKED", secret(), KeyStatus::Active)
        .await;
    rig.grant(&revoked.akid, &bucket, Perm::Rw).await;
    let object = path(BUCKET, "k");
    let list = format!("/{BUCKET}");
    // From here this isolate remembers the key, and asks for its object
    // in the statement that reads the key.
    rig.call(&revoked, Method::Get, &object, &[], &[], b"")
        .await
        .expect(200);
    write_key_revocation(
        &rig.bridge.safety,
        &rig.bridge.kek,
        &revoked.akid,
        rig.now(),
    )
    .await
    .unwrap();
    arm_restore_fixture(&rig);

    for (method, target, query) in [
        (Method::Get, object.as_str(), None),
        (Method::Head, &object, None),
        (Method::Get, &list, None),
        (Method::Get, &list, Some(("versions", ""))),
        (Method::Get, &list, Some(("uploads", ""))),
        (Method::Get, "/", None),
        (Method::Put, &object, None),
        (Method::Delete, &object, None),
    ] {
        let how = format!("{method:?} {target} {query:?}");
        let head = method == Method::Head;
        let resp = rig
            .call(&revoked, method, target, query.as_slice(), &[], b"")
            .await;
        assert_eq!(resp.status, 403, "{how}");
        if !head {
            assert_eq!(resp.code(), "InvalidAccessKeyId", "{how}");
        }
    }
    let read = || rig.call(&kept, Method::Get, &object, &[], &[], b"");
    assert_eq!(read().await.expect(200).body, body);

    *rig.bridge.safety.fail_head.borrow_mut() = Some(format!("{REVOKED_KEY_PREFIX}{}", kept.akid));
    read().await.expect_error(500, "InternalError");
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_script("UPDATE restore_state SET state = 'complete', finished_at = 1")
        .unwrap();
    assert_eq!(
        read().await.expect(200).body,
        body,
        "no record is asked for"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_that_cannot_ask_fails_closed() {
    let mut rig = rig();
    let (_, rw) = rig.standard(BUCKET).await;
    rig.put(&rw, BUCKET, "k", b"the stored body")
        .await
        .expect(200);
    std::rc::Rc::get_mut(&mut rig.bridge)
        .expect("no request is in flight")
        .cfg
        .maintenance = Maintenance::Restore;
    let object = path(BUCKET, "k");
    for skip in 0..2 {
        for presigned in [false, true] {
            for head in [false, true] {
                let how = format!("call {skip}, presigned {presigned}, head {head}");
                let method = if head { Method::Head } else { Method::Get };
                let req = match presigned {
                    true => presign(&rw, rig.now(), method, &object, &[]),
                    false => rw.sign(rig.now(), method, &object, &[], &[], Vec::new()),
                };
                rig.trip().arm(skip, Trip::Fail);
                let resp = rig.send(req).await;
                assert!(rig.trip().tripped(), "{how}");
                assert_eq!(resp.status, 500, "{how}");
                assert!(resp.header("etag").is_none(), "{how}");
                assert!(resp.header("content-range").is_none(), "{how}");
                match head {
                    true => assert!(resp.body.is_empty(), "{how}"),
                    false => assert_eq!(resp.code(), "InternalError", "{how}"),
                }
            }
        }
    }
    rig.trip().disarm();
    let resp = rig.call(&rw, Method::Get, &object, &[], &[], b"").await;
    assert_eq!(resp.expect(200).body, b"the stored body");
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_is_told_what_it_is_refused_for() {
    let rig = rig();
    let (_, rw) = rig.standard(BUCKET).await;
    rig.put(&rw, BUCKET, "k", b"payload").await.expect(200);
    let object = path(BUCKET, "k");
    let west = Signer {
        region: "us-west-2".to_owned(),
        ..rw.clone()
    };

    let resp = rig.call(&west, Method::Get, &object, &[], &[], b"").await;
    resp.expect_error(400, "AuthorizationHeaderMalformed");
    assert_eq!(resp.values("Region"), [REGION]);
    assert!(resp.message().contains("us-west-2"));
    let resp = rig
        .send(presign(&west, rig.now(), Method::Get, &object, &[]))
        .await;
    resp.expect_error(400, "AuthorizationQueryParametersError");
    assert_eq!(resp.values("Region"), [REGION]);

    for region in ["us-east-1", "auto"] {
        let alias = Signer {
            region: region.to_owned(),
            ..rw.clone()
        };
        rig.call(&alias, Method::Get, &object, &[], &[], b"")
            .await
            .expect(200);
        rig.send(presign(&alias, rig.now(), Method::Get, &object, &[]))
            .await
            .expect(200);
    }

    let mut req = rw.sign(rig.now(), Method::Get, &object, &[], &[], Vec::new());
    req.set_header("host", &format!("{BUCKET}.{HOST}"));
    let resp = rig.send(req).await;
    resp.expect_error(400, "InvalidRequest");
    assert!(resp.message().starts_with("Virtual-hosted-style requests"));
    let mut req = rw.sign(
        rig.now(),
        Method::Get,
        "/Photos/image.jpg",
        &[],
        &[],
        Vec::new(),
    );
    req.set_header("host", &format!("{BUCKET}.{HOST}"));
    let resp = rig.send(req).await;
    resp.expect_error(400, "InvalidRequest");
    assert!(resp.message().starts_with("Virtual-hosted-style requests"));

    let mut req = rw.sign(rig.now(), Method::Get, &object, &[], &[], Vec::new());
    req.headers.push(("range".into(), "bytes=0-2".into()));
    rig.send(req).await.expect_error(403, "AccessDenied");
    let mut req = presign(&rw, rig.now(), Method::Get, &object, &[]);
    req.headers.push(("range".into(), "bytes=0-2".into()));
    rig.send(req).await.expect(206);

    let resp = rig
        .call(
            &rw,
            Method::Get,
            &object,
            &[],
            &[("x-amz-tagging", "a=b")],
            b"",
        )
        .await;
    resp.expect_error(501, "NotImplemented");
    assert_eq!(resp.values("Header"), ["x-amz-tagging"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_chunked_upload_is_signed_and_read_back() {
    let rig = rig();
    let (_, rw) = rig.standard(BUCKET).await;
    let wrong = Signer::new(&rw.akid, &another_secret());
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let decoded = data.len().to_string();
    let chunked = |signer: &Signer, key: &str| {
        let (mut req, seed) = signer.sign_as(
            rig.now(),
            Method::Put,
            &path(BUCKET, key),
            &[],
            &[
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", decoded.as_str()),
            ],
            Vec::new(),
            Some(STREAMING),
        );
        let wire = signer.signed_chunks(rig.now(), &seed, &data, CHUNK, None);
        req.set_header("content-length", &wire.len().to_string());
        req.body = wire;
        req
    };

    let get = |signer: &Signer, key: &str| {
        let req = signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, key),
            &[],
            &[],
            Vec::new(),
        );
        rig.send(req)
    };

    rig.send(chunked(&wrong, "refused"))
        .await
        .expect_error(403, "SignatureDoesNotMatch");
    get(&rw, "refused").await.expect_error(404, "NoSuchKey");

    rig.send(chunked(&rw, "stored")).await.expect(200);
    let object = path(BUCKET, "stored");
    let by_header = get(&rw, "stored").await;
    assert_eq!(by_header.expect(200).body, data);
    let by_url = rig
        .send(presign(&rw, rig.now(), Method::Get, &object, &[]))
        .await;
    assert_eq!(by_url.expect(200).body, data);
    get(&wrong, "stored")
        .await
        .expect_error(403, "SignatureDoesNotMatch");
    rig.send(presign(&wrong, rig.now(), Method::Get, &object, &[]))
        .await
        .expect_error(403, "SignatureDoesNotMatch");
}

const READ_LOOKUP: &str = "LEFT JOIN live g ON 1 = 1";

#[tokio::test(flavor = "current_thread")]
async fn nothing_of_an_object_is_read_for_a_signature_not_checked() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"the stored body")
        .await
        .expect(200);
    let forged = Signer {
        akid: signer.akid.clone(),
        secret: "not-the-secret-not-the-secret-000".into(),
        region: signer.region.clone(),
    };
    let object = path(BUCKET, "k");
    let trip = |on: bool| {
        *rig.bridge.catalog.sql.fail_matching.borrow_mut() = on.then_some((READ_LOOKUP, 0));
    };
    trip(true);
    for method in [Method::Get, Method::Head] {
        let resp = rig
            .call(&forged, method.clone(), &object, &[], &[], b"")
            .await;
        assert_eq!(resp.status, 403, "{method:?}");
    }
    let resp = rig.call(&signer, Method::Get, &object, &[], &[], b"").await;
    assert_eq!(resp.status, 500);
    trip(false);
    let resp = rig.call(&signer, Method::Get, &object, &[], &[], b"").await;
    assert_eq!(resp.expect(200).body, b"the stored body");
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_disabled_after_it_verified_is_refused_at_once() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"the stored body")
        .await
        .expect(200);
    let object = path(BUCKET, "k");
    let resp = rig.call(&signer, Method::Get, &object, &[], &[], b"").await;
    assert_eq!(resp.expect(200).body, b"the stored body");
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE access_keys SET status = 'disabled' WHERE access_key_id = ?1",
            &[SqlValue::Text(signer.akid.clone())],
        )
        .await
        .unwrap();
    for method in [Method::Get, Method::Head] {
        let resp = rig
            .call(&signer, method.clone(), &object, &[], &[], b"")
            .await;
        assert_eq!(resp.status, 403, "{method:?}");
        assert!(resp.header("etag").is_none(), "{method:?}");
        if method == Method::Get {
            assert_eq!(resp.code(), "InvalidAccessKeyId");
        }
    }
}
