//! A presigned GET or HEAD with an unsigned `Range` and `If-Range`, as a
//! browser or media player sends one to seek and resume. Runs on the
//! selected catalogue (SQLite, or PostgreSQL when `VELMORA_TEST_PG_URL`
//! is set).

mod service_support;

use std::rc::Rc;

use hmac::{Hmac, KeyInit, Mac};
use service_support::*;
use velmora_bridge::{ingress, BlobMeta, BlobStore, Method};

const BUCKET: &str = "browser-media";
const KEY: &str = "video";

/// `req` through the Worker's front door and the bridge.
async fn fetch(rig: &Rig, req: Req) -> Resp {
    Resp::collect(
        ingress::front_with_bucket_cors(req.into_request(), &rig.bridge, true, |req| {
            Rc::clone(&rig.bridge).handle(req)
        })
        .await,
    )
    .await
}

fn presigned(rig: &Rig, signer: &Signer, method: Method, headers: &[(&str, &str)]) -> Req {
    let mut req = presign_request(signer, rig.now(), method, &path(BUCKET, KEY), &[], HOST);
    for (name, value) in headers {
        req.set_header(name, value);
    }
    req
}

/// A presigned GET that signs `signed` (lower-case names, in order) as
/// well as `host`, and sends them.
fn presign_signing(rig: &Rig, signer: &Signer, signed: &[(&str, &str)]) -> Req {
    let raw_path = path(BUCKET, KEY);
    let (stamp, scope, key) = signer.scope(rig.now());
    let credential = format!("{}/{scope}", signer.akid);
    let mut names = vec!["host"];
    names.extend(signed.iter().map(|(name, _)| *name));
    names.sort();
    let names = names.join(";");
    let mut q: Vec<(String, String)> = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", credential.as_str()),
        ("X-Amz-Date", stamp.as_str()),
        ("X-Amz-Expires", "3600"),
        ("X-Amz-SignedHeaders", names.as_str()),
    ]
    .iter()
    .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
    .collect();
    q.sort();
    let query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut headers = vec![("host".to_string(), HOST.to_string())];
    headers.extend(signed.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let canonical =
        format!("GET\n{raw_path}\n{query}\n{canonical_headers}\n{names}\nUNSIGNED-PAYLOAD");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&sha256(canonical.as_bytes()))
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
    mac.update(to_sign.as_bytes());
    let signature = hex(&mac.finalize().into_bytes());
    Req {
        method: Method::Get,
        target: format!("{raw_path}?{query}&X-Amz-Signature={signature}"),
        headers,
        body: Vec::new(),
    }
}

/// Response headers that differ from one request to the next.
fn stable(resp: &Resp) -> Vec<(String, String)> {
    resp.headers
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "x-amz-request-id" | "x-amz-id-2"))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn one_presigned_get_url_serves_ranges_and_the_whole_object() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let data = pattern(17, 100 * 1024);
    rig.put(&signer, BUCKET, KEY, &data).await.expect(200);
    let len = data.len();

    for (range, start, end) in [
        ("bytes=1000-1999", 1000, 2000),
        ("bytes=-500", len - 500, len),
        ("bytes=100000-", 100_000, len),
        ("bytes=0-0", 0, 1),
        ("bytes=102000-999999999", 102_000, len),
    ] {
        let resp = fetch(
            &rig,
            presigned(&rig, &signer, Method::Get, &[("range", range)]),
        )
        .await;
        resp.expect(206);
        assert!(resp.stream_error.is_none(), "{range}");
        let content_range = format!("bytes {start}-{}/{len}", end - 1);
        assert_eq!(resp.header("content-range"), Some(content_range.as_str()));
        let content_length = (end - start).to_string();
        assert_eq!(resp.header("content-length"), Some(content_length.as_str()));
        assert_eq!(resp.body, data[start..end], "{range}");
    }

    // A range the object cannot satisfy is 416, as a signed one is.
    for range in ["bytes=102400-", "bytes=999999-1000000"] {
        fetch(
            &rig,
            presigned(&rig, &signer, Method::Get, &[("range", range)]),
        )
        .await
        .expect_error(416, "InvalidRange");
    }
    // More than one range is refused, as it is under a header signature.
    for range in ["bytes=0-1,3-4", "bytes=0-1, 3-4"] {
        fetch(
            &rig,
            presigned(&rig, &signer, Method::Get, &[("range", range)]),
        )
        .await
        .expect_error(400, "InvalidRequest");
    }
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_presigned_get_without_a_range_answers_as_before() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let data = pattern(23, 70_000);
    rig.put(&signer, BUCKET, KEY, &data).await.expect(200);

    let presigned_resp = fetch(&rig, presigned(&rig, &signer, Method::Get, &[])).await;
    presigned_resp.expect(200);
    assert_eq!(presigned_resp.body, data);
    assert_eq!(presigned_resp.header("content-range"), None);
    let header_signed = fetch(
        &rig,
        signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, KEY),
            &[],
            &[],
            Vec::new(),
        ),
    )
    .await;
    header_signed.expect(200);
    // The same status, headers and bytes as a header-signed GET.
    assert_eq!(stable(&presigned_resp), stable(&header_signed));
    assert_eq!(presigned_resp.body, header_signed.body);
    assert_eq!(presigned_resp.stream_error, header_signed.stream_error);

    // HEAD as well; a presigned HEAD takes an unsigned `Range` and, as
    // every HEAD here does, ignores it.
    let head = fetch(&rig, presigned(&rig, &signer, Method::Head, &[])).await;
    head.expect(200);
    assert!(head.body.is_empty());
    let signed_head = rig.head(&signer, BUCKET, KEY).await;
    signed_head.expect(200);
    assert_eq!(stable(&head), stable(&signed_head));
    for headers in [
        &[("range", "bytes=0-9")][..],
        &[("range", "bytes=0-9"), ("if-range", "\"other\"")],
    ] {
        let ranged = fetch(&rig, presigned(&rig, &signer, Method::Head, headers)).await;
        ranged.expect(200);
        assert!(ranged.body.is_empty());
        assert_eq!(stable(&ranged), stable(&head), "{headers:?}");
    }
    let length = data.len().to_string();
    assert_eq!(head.header("content-length"), Some(length.as_str()));
}

#[tokio::test(flavor = "current_thread")]
async fn presigned_get_applies_unsigned_if_range_to_the_current_generation() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let data = b"0123456789";
    rig.put(&signer, BUCKET, KEY, data).await.expect(200);
    let full = fetch(&rig, presigned(&rig, &signer, Method::Get, &[])).await;
    full.expect(200);
    let etag = full.header("etag").unwrap().to_string();
    let modified = full.header("last-modified").unwrap().to_string();
    let weak = format!("W/{etag}");
    let listed = format!("\"other\", {etag}");

    for (validator, partial) in [
        (None, true),
        (Some(etag.as_str()), true),
        (Some("\"other\""), false),
        (Some(weak.as_str()), false),
        (Some(listed.as_str()), false),
        (Some("*"), false),
        // Only the ETag is a validator here, never a date.
        (Some(modified.as_str()), false),
        (Some("Fri, 01 Jan 2100 00:00:00 GMT"), false),
        (Some("invalid"), false),
    ] {
        let mut headers = vec![("range", "bytes=2-4")];
        headers.extend(validator.map(|v| ("if-range", v)));
        let resp = fetch(&rig, presigned(&rig, &signer, Method::Get, &headers)).await;
        if partial {
            resp.expect(206);
            assert_eq!(resp.header("content-range"), Some("bytes 2-4/10"));
            assert_eq!(resp.body, &data[2..5]);
        } else {
            resp.expect(200);
            assert_eq!(resp.header("content-range"), None, "{validator:?}");
            assert_eq!(resp.header("content-length"), Some("10"));
            assert_eq!(resp.body, data, "{validator:?}");
        }
    }

    // A range of another representation is not served: the whole one.
    for range in ["bytes=2-4", "bytes=50-60", "bytes=0-1,3-4"] {
        let resp = fetch(
            &rig,
            presigned(
                &rig,
                &signer,
                Method::Get,
                &[("range", range), ("if-range", "\"other\"")],
            ),
        )
        .await;
        resp.expect(200);
        assert_eq!(resp.body, data, "{range}");
    }
    // `If-Range` without a `Range` changes nothing.
    let resp = fetch(
        &rig,
        presigned(&rig, &signer, Method::Get, &[("if-range", &etag)]),
    )
    .await;
    resp.expect(200);
    assert_eq!(resp.body, data);

    // A resume begun on the old generation gets all of the new one.
    let replaced = b"abcdefghijklmnop";
    rig.put(&signer, BUCKET, KEY, replaced).await.expect(200);
    let resp = fetch(
        &rig,
        presigned(
            &rig,
            &signer,
            Method::Get,
            &[("range", "bytes=2-4"), ("if-range", &etag)],
        ),
    )
    .await;
    resp.expect(200);
    assert_eq!(resp.header("content-range"), None);
    assert_eq!(resp.body, replaced);
    let current = resp.header("etag").unwrap().to_string();
    assert_ne!(current, etag);
    let resp = fetch(
        &rig,
        presigned(
            &rig,
            &signer,
            Method::Get,
            &[("range", "bytes=2-4"), ("if-range", &current)],
        ),
    )
    .await;
    resp.expect(206);
    assert_eq!(resp.body, &replaced[2..5]);
}

#[tokio::test(flavor = "current_thread")]
async fn every_other_unsigned_header_stays_refused() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let data = b"0123456789";
    rig.put(&signer, BUCKET, KEY, data).await.expect(200);
    let etag = rig
        .head(&signer, BUCKET, KEY)
        .await
        .header("etag")
        .unwrap()
        .to_string();
    let date = "Fri, 01 Jan 2100 00:00:00 GMT";

    for method in [Method::Get, Method::Head] {
        for headers in [
            &[("if-match", etag.as_str())][..],
            &[("if-none-match", "\"other\"")],
            &[("if-modified-since", date)],
            &[("if-unmodified-since", date)],
            &[("range", "bytes=0-1"), ("if-match", etag.as_str())],
            &[("x-amz-checksum-mode", "ENABLED")],
        ] {
            let resp = fetch(&rig, presigned(&rig, &signer, method.clone(), headers)).await;
            assert_eq!(resp.status, 403, "{method:?} {headers:?}");
            if method == Method::Get {
                assert_eq!(resp.code(), "AccessDenied", "{headers:?}");
            }
        }
    }

    // A presigned write never takes an unsigned `Range` or `If-Range`.
    for headers in [
        &[("range", "bytes=0-1")][..],
        &[("if-range", etag.as_str())],
    ] {
        let mut req = presigned(&rig, &signer, Method::Put, headers);
        req.body = b"replacement".to_vec();
        req.set_header("content-length", "11");
        fetch(&rig, req).await.expect_error(403, "AccessDenied");
    }
    let resp = fetch(&rig, presigned(&rig, &signer, Method::Get, &[])).await;
    assert_eq!(resp.expect(200).body, data);
}

#[tokio::test(flavor = "current_thread")]
async fn a_presigned_url_that_signs_its_range_is_held_to_it() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let data = b"0123456789";
    rig.put(&signer, BUCKET, KEY, data).await.expect(200);
    let etag = rig
        .head(&signer, BUCKET, KEY)
        .await
        .header("etag")
        .unwrap()
        .to_string();

    let resp = fetch(
        &rig,
        presign_signing(&rig, &signer, &[("range", "bytes=2-4")]),
    )
    .await;
    resp.expect(206);
    assert_eq!(resp.body, &data[2..5]);

    // An unsigned `If-Range` could turn the signed range into the whole
    // object, so it must be signed as well.
    for validator in ["\"other\"", etag.as_str()] {
        let mut req = presign_signing(&rig, &signer, &[("range", "bytes=2-4")]);
        req.set_header("if-range", validator);
        fetch(&rig, req).await.expect_error(403, "AccessDenied");
    }
    // A different range than the one signed does not verify.
    let mut req = presign_signing(&rig, &signer, &[("range", "bytes=2-4")]);
    req.set_header("range", "bytes=0-9");
    fetch(&rig, req)
        .await
        .expect_error(403, "SignatureDoesNotMatch");

    // Signed together, they apply as they would unsigned.
    for (validator, status, body) in [
        (etag.as_str(), 206, &data[2..5]),
        ("\"other\"", 200, &data[..]),
    ] {
        let req = presign_signing(
            &rig,
            &signer,
            &[("if-range", validator), ("range", "bytes=2-4")],
        );
        let resp = fetch(&rig, req).await;
        resp.expect(status);
        assert_eq!(resp.body, body, "{validator}");
    }

    // A signed `If-Range` with an unsigned `Range` lets the holder pick
    // the range, as a URL that signs neither does.
    let mut req = presign_signing(&rig, &signer, &[("if-range", etag.as_str())]);
    req.set_header("range", "bytes=7-");
    let resp = fetch(&rig, req).await;
    resp.expect(206);
    assert_eq!(resp.body, &data[7..]);
}

#[tokio::test(flavor = "current_thread")]
async fn header_signed_reads_are_unchanged() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let data = b"0123456789";
    rig.put(&signer, BUCKET, KEY, data).await.expect(200);
    let etag = rig
        .head(&signer, BUCKET, KEY)
        .await
        .header("etag")
        .unwrap()
        .to_string();
    let raw = path(BUCKET, KEY);

    let resp = rig
        .call(
            &signer,
            Method::Get,
            &raw,
            &[],
            &[("range", "bytes=2-4")],
            b"",
        )
        .await;
    resp.expect(206);
    assert_eq!(resp.body, &data[2..5]);

    // Under a header signature `Range` and `If-Range` must be signed.
    for (name, value) in [("range", "bytes=2-4"), ("if-range", etag.as_str())] {
        let mut req = signer.sign(rig.now(), Method::Get, &raw, &[], &[], Vec::new());
        req.set_header(name, value);
        fetch(&rig, req).await.expect_error(403, "AccessDenied");
    }
    let mut req = signer.sign(
        rig.now(),
        Method::Get,
        &raw,
        &[],
        &[("range", "bytes=2-4")],
        Vec::new(),
    );
    req.set_header("if-range", "\"other\"");
    fetch(&rig, req).await.expect_error(403, "AccessDenied");

    // Signed, `If-Range` applies as it does on a presigned URL.
    for (validator, status, body) in [
        (etag.as_str(), 206, &data[2..5]),
        ("\"other\"", 200, &data[..]),
        ("Fri, 01 Jan 2100 00:00:00 GMT", 200, &data[..]),
    ] {
        let resp = rig
            .call(
                &signer,
                Method::Get,
                &raw,
                &[],
                &[("if-range", validator), ("range", "bytes=2-4")],
                b"",
            )
            .await;
        resp.expect(status);
        assert_eq!(resp.body, body, "{validator}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_presigned_range_is_served_only_from_verified_bytes() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let data = pattern(9, 200_000);
    rig.put(&signer, BUCKET, KEY, &data).await.expect(200);
    let (_, extents) = rig.live(&bucket, KEY).await.unwrap();
    let extent = &extents[0];
    // The cache holds a copy of the extent, as after a read.
    let blob = rig.bridge.safety.stored(&extent.id.safety_key()).unwrap();
    rig.bridge
        .cache
        .put(
            &extent.id.cache_key(),
            blob.bytes,
            &BlobMeta {
                bucket: &bucket.id,
                extent: &extent.id,
                cipher_sha256: &extent.cipher_sha256,
            },
        )
        .await
        .unwrap();

    // A flipped bit in the cache copy: the verified safety copy answers.
    assert!(rig
        .bridge
        .cache
        .corrupt(&extent.id.cache_key(), |b| b[1000] ^= 1));
    let resp = fetch(
        &rig,
        presigned(&rig, &signer, Method::Get, &[("range", "bytes=0-99")]),
    )
    .await;
    assert_eq!(resp.expect(206).body, data[..100]);

    // Both stored copies damaged and nothing posted: an error, never the
    // bytes, for a range over the damage. The cache copy is truncated, a
    // damage of its own, in case the read above refilled it.
    assert!(rig
        .bridge
        .cache
        .corrupt(&extent.id.cache_key(), |b| b.truncate(500)));
    assert!(rig
        .bridge
        .safety
        .corrupt(&extent.id.safety_key(), |b| b[1000] ^= 1));
    let resp = fetch(
        &rig,
        presigned(&rig, &signer, Method::Get, &[("range", "bytes=0-99")]),
    )
    .await;
    resp.expect_error(503, "ServiceUnavailable");
    // A range that avoids the damaged chunk still authenticates.
    let resp = fetch(
        &rig,
        presigned(
            &rig,
            &signer,
            Method::Get,
            &[("range", "bytes=199000-199999")],
        ),
    )
    .await;
    assert_eq!(resp.expect(206).body, data[199_000..]);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}
