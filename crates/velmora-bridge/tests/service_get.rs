mod nntp_support;
mod service_support;

use nntp_support::{before_quit, TcpConnector, PASS, USER};
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use futures_util::future::LocalBoxFuture;
use futures_util::StreamExt;
use service_support::*;
use velmora::rng::SystemRng;
use velmora_bridge::crypto::{seal_extent, unwrap_bdk};
use velmora_bridge::fetch::COLD_WAIT_MS;
use velmora_bridge::ingress::{
    ByteBudget, Charge, Sleeper, Spawner, CHARGE_POLL_MS, CHARGE_WAIT_MS,
};
use velmora_bridge::metrics::{download, request_point, GetObservation, Point, Request};
use velmora_bridge::service::PIECE_WAIT_MS;
use velmora_bridge::testkit::PublishUnrecorded;
use velmora_bridge::*;
use velmora_test_nntp::{ServerConfig, TestNntpServer, UserConfig};

const BUCKET: &str = "bkt-get";

fn md5_etag(body: &[u8]) -> String {
    format!("\"{}\"", hex(&md5::compute(body).0))
}

async fn get<N: NntpConnector + 'static>(
    rig: &Rig<N>,
    signer: &Signer,
    key: &str,
    headers: &[(&str, &str)],
) -> Resp {
    rig.call(signer, Method::Get, &path(BUCKET, key), &[], headers, b"")
        .await
}

async fn get_range<N: NntpConnector + 'static>(
    rig: &Rig<N>,
    signer: &Signer,
    key: &str,
    range: &str,
) -> Resp {
    get(rig, signer, key, &[("range", range)]).await
}

async fn get_point<N: NntpConnector + 'static>(rig: &Rig<N>, req: S3Request) -> (Point, Resp) {
    let mut get = GetObservation::default();
    let resp = Rc::clone(&rig.bridge).handle_observed(req, &mut get).await;
    let point = request_point(
        &Request {
            method: "GET",
            admin: false,
            sub: false,
            status: resp.status,
            latency_ms: 0,
            bytes_in: 0,
            bytes_out: 0,
            colo: "IAD",
            get,
        },
        1,
    );
    (point, Resp::collect(resp).await)
}

#[tokio::test(flavor = "current_thread")]
async fn only_a_verified_read_of_the_probe_bucket_gets_the_probe_route() {
    let probe = velmora_bridge::metrics::PROBE_BUCKET;
    let rig = rig_selected();
    let (_, signer) = rig.standard(probe).await;
    let signed = |name: &str| {
        signer.sign(
            rig.now(),
            Method::Get,
            &path(name, "fixture.txt"),
            &[],
            &[],
            Vec::new(),
        )
    };
    let (missing, _) = get_point(&rig, signed(probe).into_request()).await;
    assert_eq!(missing.blobs[3], "probe");
    rig.put(&signer, probe, "fixture.txt", b"x")
        .await
        .expect(200);
    let (served, resp) = get_point(&rig, signed(probe).into_request()).await;
    resp.expect(200);
    assert_eq!(served.blobs[3], "probe");
    assert_eq!(served.analytics_blobs().nth(7), Some("safety"));

    let (ungranted, _) = get_point(&rig, signed("other-bkt").into_request()).await;
    assert_eq!(ungranted.blobs[3], "s3");
    // A request without a signature never is.
    let mut unsigned = signed(probe).into_request();
    unsigned
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
    let (unsigned, _) = get_point(&rig, unsigned).await;
    assert_eq!(unsigned.blobs[3], "s3");
}

async fn observed_get<N: NntpConnector + 'static>(
    rig: &Rig<N>,
    req: S3Request,
    stage: &str,
    size: &str,
) -> Resp {
    let (point, resp) = get_point(rig, req).await;
    // blob8 is the serving tier; what a failure reports of it is tested
    // with the tiers.
    assert_eq!(
        point.analytics_blobs().skip(5).take(2).collect::<Vec<_>>(),
        [stage, size]
    );
    resp
}

/// The `req` point of one signed request: its blobs, and the response.
async fn point_of<N: NntpConnector + 'static>(
    rig: &Rig<N>,
    signer: &Signer,
    path: &str,
    query: &[(&str, &str)],
) -> (Vec<String>, Resp) {
    let req = signer
        .sign(rig.now(), Method::Get, path, query, &[], Vec::new())
        .into_request();
    let (point, resp) = get_point(rig, req).await;
    let blobs = point.analytics_blobs().map(str::to_owned).collect();
    (blobs, resp)
}

/// The tier a GET of `key` reports: blob8, after blob6 and blob7 that
/// are empty because the request did not fail.
async fn tier_of<N: NntpConnector + 'static>(rig: &Rig<N>, signer: &Signer, key: &str) -> String {
    let (blobs, resp) = point_of(rig, signer, &path(BUCKET, key), &[]).await;
    resp.expect(200);
    assert_eq!(blobs[..4], ["req", "GET", "2xx", "s3"]);
    assert_eq!(blobs[5..7], ["", ""], "{blobs:?}");
    assert_eq!(blobs.len(), 8, "{blobs:?}");
    blobs[7].clone()
}

#[tokio::test(flavor = "current_thread")]
async fn a_get_point_names_the_tier_that_served_its_first_byte() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = pattern(21, 200_000);
    rig.put(&signer, BUCKET, "k", &body).await.expect(200);
    let (_, extents) = rig.live(&bucket, "k").await.unwrap();
    let extent = &extents[0];

    // A fresh object has its safety copy only.
    assert_eq!(tier_of(&rig, &signer, "k").await, "safety");
    // A cache copy the catalogue does not count is read only after the
    // cold path was tried: the time to the first byte was the cold one.
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE extents SET safety_state = 'released' WHERE id = ?1",
            &[SqlValue::Text(extent.id.as_str().into())],
        )
        .await
        .unwrap();
    warm_cache(&rig, &bucket, extent).await;
    assert_eq!(tier_of(&rig, &signer, "k").await, "cold");
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_get_point_says_cold_and_the_next_one_cache() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(22, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    assert_eq!(tier_of(rig, &cold.signer, "cold.bin").await, "cold");
    // The fill left a counted cache copy.
    assert_eq!(tier_of(rig, &cold.signer, "cold.bin").await, "cache");
    let req = cold
        .signer
        .sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "cold.bin"),
            &[],
            &[("range", "bytes=10-20")],
            Vec::new(),
        )
        .into_request();
    let mut get = GetObservation::default();
    let resp = Rc::clone(&rig.bridge).handle_observed(req, &mut get).await;
    assert_eq!(resp.status, 206);
    assert_eq!(get.tier().map(|t| t.code()), Some("cache"));
}

#[tokio::test(flavor = "current_thread")]
async fn a_listing_point_says_list() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"x").await.expect(200);
    let (blobs, resp) = point_of(&rig, &signer, &format!("/{BUCKET}"), &[("list-type", "2")]).await;
    resp.expect(200);
    assert_eq!(blobs[5..], ["", "", "list"]);
    // Bucket sub-resource reads are catalogue-only answers too.
    for query in ["location", "versioning"] {
        let (blobs, resp) = point_of(&rig, &signer, &format!("/{BUCKET}"), &[(query, "")]).await;
        resp.expect(200);
        assert_eq!(blobs[5..], ["", "", "list"], "{query}");
    }
    // A HEAD or a PUT has no tier: its point keeps five blobs.
    let req = signer
        .sign(
            rig.now(),
            Method::Head,
            &path(BUCKET, "k"),
            &[],
            &[],
            vec![],
        )
        .into_request();
    let mut get = GetObservation::default();
    Rc::clone(&rig.bridge).handle_observed(req, &mut get).await;
    assert_eq!(get.tier(), None);
}

#[tokio::test(flavor = "current_thread")]
async fn get_catalogue_and_range_planning_failures_keep_their_error_responses() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let key = "object-lookup-fixture";
    rig.put(&signer, BUCKET, key, b"payload").await.expect(200);
    let (generation, _) = rig.live(&bucket, key).await.unwrap();
    let req = || {
        signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, key),
            &[],
            &[("range", "bytes=0-1")],
            Vec::new(),
        )
    };
    let sql = &rig.bridge.catalog.sql;
    *sql.fail_matching.borrow_mut() = Some(("LEFT JOIN access_keys k", 0));
    observed_get(&rig, req().into_request(), "auth", "unknown")
        .await
        .expect_error(500, "InternalError");
    sql.fail_matching.borrow_mut().take();
    for size in [-1, 7] {
        sql.inner
            .fixture_exec(
                "UPDATE generations SET size = ?1 WHERE id = ?2",
                &[
                    SqlValue::Int(size),
                    SqlValue::Text(generation.id.as_str().into()),
                ],
            )
            .await
            .unwrap();
        if size < 0 {
            observed_get(&rig, req().into_request(), "lookup", "unknown")
                .await
                .expect_error(500, "InternalError");
        }
    }

    sql.inner
        .fixture_exec(
            "UPDATE generations SET size = ?1, content_json = 'null' WHERE id = ?2",
            &[
                SqlValue::Int((1_i64 << 30) + 1),
                SqlValue::Text(generation.id.as_str().into()),
            ],
        )
        .await
        .unwrap();
    observed_get(&rig, req().into_request(), "plan", "gt_1gib")
        .await
        .expect_error(500, "InternalError");

    let mut unsigned = req().into_request();
    unsigned
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
    observed_get(&rig, unsigned, "auth", "unknown")
        .await
        .expect(403);
}

async fn commit_parts<N: NntpConnector + 'static>(
    rig: &Rig<N>,
    signer: &Signer,
    bucket: &Bucket,
    key: &str,
    parts: &[&[u8]],
) -> Vec<ExtentRow> {
    rig.put(signer, BUCKET, "template", b"t").await.expect(200);
    let (template, template_extents) = rig.live(bucket, "template").await.unwrap();
    let bridge = &rig.bridge;
    let bdk = unwrap_bdk(
        &bridge.kek,
        bucket.kek_version,
        &bucket.id,
        &bucket.bdk_wrapped,
    )
    .unwrap();
    let now = rig.now();
    let mut extents = Vec::new();
    let mut offset = 0u64;
    let mut whole = Vec::new();
    let generation_id = GenerationId::mint(now, [0xab; 8]);
    for (seq, part) in parts.iter().enumerate() {
        let id = ExtentId::mint([seq as u8 + 1; 13]);
        let sealed = seal_extent(&bdk, &bucket.id, &id, part, &mut SystemRng).unwrap();
        let row = ExtentRow {
            id: id.clone(),
            generation_id: Some(generation_id.clone()),
            seq: Some(seq as u32),
            plain_offset: Some(offset),
            plain_size: part.len() as u64,
            cipher_size: sealed.ciphertext.len() as u64,
            media_header: sealed.media_header.to_vec(),
            wrapped_file_key: Some(sealed.wrapped_file_key.to_vec()),
            plain_md5: sealed.plain_md5,
            plain_sha256: sealed.plain_sha256,
            cipher_sha256: sealed.cipher_sha256,
            ..template_extents[0].clone()
        };
        bridge
            .safety
            .put(
                &id.safety_key(),
                sealed.ciphertext,
                &BlobMeta {
                    bucket: &bucket.id,
                    extent: &id,
                    cipher_sha256: &row.cipher_sha256,
                },
            )
            .await
            .unwrap();
        offset += part.len() as u64;
        whole.extend_from_slice(part);
        extents.push(row);
    }
    let generation = GenerationRow {
        id: generation_id,
        key: key.to_owned(),
        size: offset,
        etag: md5_etag(&whole),
        extent_count: extents.len() as u32,
        ..template
    };
    bridge
        .catalog
        .publish(&CommitGeneration {
            generation,
            extents: extents.clone(),
            now,
        })
        .await
        .unwrap();
    extents
}

async fn warm_cache<N: NntpConnector + 'static>(rig: &Rig<N>, bucket: &Bucket, extent: &ExtentRow) {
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
}

async fn evict<N: NntpConnector + 'static>(rig: &Rig<N>, extent: &ExtentRow) {
    rig.bridge
        .cache
        .delete(&extent.id.cache_key())
        .await
        .unwrap();
    rig.bridge
        .safety
        .delete(&extent.id.safety_key())
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn put_get_round_trip() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let body = pattern(7, 300_000);
    rig.call(
        &signer,
        Method::Put,
        &path(BUCKET, "a/b.bin"),
        &[],
        &[
            ("content-type", "application/x-test"),
            ("x-amz-meta-origin", "unit test"),
        ],
        &body,
    )
    .await
    .expect(200);

    let resp = get(&rig, &signer, "a/b.bin", &[]).await;
    resp.expect(200);
    assert_eq!(resp.body, body);
    assert!(resp.stream_error.is_none());
    assert_eq!(resp.header("content-length"), Some("300000"));
    assert_eq!(resp.header("etag"), Some(md5_etag(&body).as_str()));
    assert_eq!(resp.header("content-type"), Some("application/x-test"));
    assert_eq!(resp.header("x-amz-meta-origin"), Some("unit test"));
    assert_eq!(
        resp.header("last-modified"),
        Some("Fri, 15 Jan 2027 08:00:00 GMT")
    );
    assert_eq!(rig.bridge.budget.in_use(), 0);

    rig.put(&signer, BUCKET, "empty", b"").await.expect(200);
    let resp = get(&rig, &signer, "empty", &[]).await;
    resp.expect(200);
    assert!(resp.body.is_empty());
    assert_eq!(resp.header("content-length"), Some("0"));

    get(&rig, &signer, "absent", &[])
        .await
        .expect_error(404, "NoSuchKey");
    rig.call(
        &signer,
        Method::Delete,
        &path(BUCKET, "a/b.bin"),
        &[],
        &[],
        b"",
    )
    .await
    .expect(204);
    get(&rig, &signer, "a/b.bin", &[])
        .await
        .expect_error(404, "NoSuchKey");
}

#[tokio::test(flavor = "current_thread")]
async fn reserved_key_roundtrip() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let keys = [
        "with space/and more.txt",
        "plus+sign+key",
        "percent%25literal%zz",
        "ünïcödé/日本語/🙂.bin",
        "double//slash///key",
        "/leading-slash",
        "trailing/",
        "dots/../up/./here",
        "query?looking&key=1#frag",
    ];
    for (i, key) in keys.iter().enumerate() {
        rig.put(&signer, BUCKET, key, format!("body {i}").as_bytes())
            .await
            .expect(200);
    }
    for (i, key) in keys.iter().enumerate() {
        let resp = get(&rig, &signer, key, &[]).await;
        resp.expect(200);
        assert_eq!(resp.text(), format!("body {i}"), "{key}");
    }
    for near in [
        "with+space/and+more.txt",
        "plus sign key",
        "percent%literal%zz",
        "double/slash/key",
        "leading-slash",
        "trailing",
        "up/here",
    ] {
        get(&rig, &signer, near, &[])
            .await
            .expect_error(404, "NoSuchKey");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ranges_within_one_extent() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let body = pattern(11, 400_000);
    rig.put(&signer, BUCKET, "k", &body).await.expect(200);

    for (range, start, end) in [
        ("bytes=0-0", 0usize, 0usize),
        ("bytes=10-19", 10, 19),
        ("bytes=65530-65545", 65_530, 65_545),
        ("bytes=131071-262144", 131_071, 262_144),
        ("bytes=399999-", 399_999, 399_999),
        ("bytes=-7", 399_993, 399_999),
        ("bytes=100-999999999", 100, 399_999),
        ("bytes=0-399999", 0, 399_999),
    ] {
        let resp = get_range(&rig, &signer, "k", range).await;
        resp.expect(206);
        assert_eq!(resp.body, body[start..=end], "{range}");
        assert_eq!(
            resp.header("content-range"),
            Some(format!("bytes {start}-{end}/400000").as_str()),
            "{range}"
        );
        assert_eq!(
            resp.header("content-length"),
            Some((end - start + 1).to_string().as_str())
        );
    }

    let resp = get_range(&rig, &signer, "k", "bytes=400000-").await;
    resp.expect_error(416, "InvalidRange");
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn ranges_across_extent_boundaries() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let parts = [pattern(1, 150_000), pattern(2, 70_001), pattern(3, 90_000)];
    let whole: Vec<u8> = parts.concat();
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    commit_parts(&rig, &signer, &bucket, "multi", &slices).await;

    let resp = get(&rig, &signer, "multi", &[]).await;
    resp.expect(200);
    assert!(resp.stream_error.is_none());
    assert_eq!(resp.body, whole);
    assert_eq!(resp.header("content-length"), Some("310001"));

    for (range, start, end) in [
        ("bytes=149999-150000", 149_999usize, 150_000usize),
        ("bytes=149990-220010", 149_990, 220_010),
        ("bytes=150000-220000", 150_000, 220_000),
        ("bytes=220000-220001", 220_000, 220_001),
        ("bytes=0-149999", 0, 149_999),
        ("bytes=220001-", 220_001, 310_000),
        ("bytes=-100000", 210_001, 310_000),
    ] {
        let resp = get_range(&rig, &signer, "multi", range).await;
        resp.expect(206);
        assert!(resp.stream_error.is_none(), "{range}");
        assert_eq!(resp.body.len(), end - start + 1, "{range}");
        assert_eq!(resp.body, whole[start..=end], "{range}");
        assert_eq!(
            resp.header("content-range"),
            Some(format!("bytes {start}-{end}/310001").as_str())
        );
    }
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn read_conditions() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"payload").await.expect(200);
    let etag = md5_etag(b"payload");

    let resp = get(&rig, &signer, "k", &[("if-none-match", &etag)]).await;
    resp.expect(304);
    assert!(resp.body.is_empty());
    get(&rig, &signer, "k", &[("if-match", &etag)])
        .await
        .expect(200);
    get(
        &rig,
        &signer,
        "k",
        &[("if-match", "\"00000000000000000000000000000000\"")],
    )
    .await
    .expect_error(412, "PreconditionFailed");
    get(
        &rig,
        &signer,
        "k",
        &[("if-modified-since", "Fri, 15 Jan 2027 08:00:00 GMT")],
    )
    .await
    .expect(304);
    get(
        &rig,
        &signer,
        "k",
        &[("if-unmodified-since", "Fri, 15 Jan 2027 07:59:59 GMT")],
    )
    .await
    .expect_error(412, "PreconditionFailed");
}

#[tokio::test(flavor = "current_thread")]
async fn read_conditions_take_an_etag_without_its_quotes() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"payload").await.expect(200);
    let bare = md5_etag(b"payload").trim_matches('"').to_owned();
    let other = "00000000000000000000000000000000";

    let resp = get(&rig, &signer, "k", &[("if-match", &bare)]).await;
    resp.expect(200);
    assert_eq!(resp.body, b"payload");
    let ranged = [("if-match", bare.as_str()), ("range", "bytes=0-2")];
    let resp = get(&rig, &signer, "k", &ranged).await;
    resp.expect(206);
    assert_eq!(resp.body, b"pay");
    get(&rig, &signer, "k", &[("if-match", other)])
        .await
        .expect_error(412, "PreconditionFailed");
    get(&rig, &signer, "k", &[("if-none-match", &bare)])
        .await
        .expect(304);
    get(&rig, &signer, "k", &[("if-none-match", other)])
        .await
        .expect(200);
}

fn cache_controls(resp: &Resp) -> Vec<&str> {
    resp.headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cache-control"))
        .map(|(_, v)| v.as_str())
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn object_responses_forbid_edge_transforms() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let html = b"<!doctype html><p>mail someone@example.com</p>".repeat(50);
    let etag = md5_etag(&html);
    let len = html.len().to_string();
    for (key, stored, served) in [
        ("plain.html", None, "no-transform"),
        ("cc.html", Some("max-age=60"), "max-age=60, no-transform"),
        ("nt.html", Some("no-transform"), "no-transform"),
    ] {
        let mut headers = vec![("content-type", "text/html")];
        headers.extend(stored.map(|v| ("cache-control", v)));
        rig.call(
            &signer,
            Method::Put,
            &path(BUCKET, key),
            &[],
            &headers,
            &html,
        )
        .await
        .expect(200);

        let head = rig.head(&signer, BUCKET, key).await;
        head.expect(200);
        assert_eq!(cache_controls(&head), [served], "HEAD {key}");
        assert_eq!(
            head.header("content-length"),
            Some(len.as_str()),
            "HEAD {key}"
        );
        assert_eq!(head.header("etag"), Some(etag.as_str()), "HEAD {key}");

        let resp = get(&rig, &signer, key, &[]).await;
        resp.expect(200);
        assert_eq!(resp.body, html);
        assert_eq!(cache_controls(&resp), [served], "GET {key}");
        assert_eq!(
            resp.header("content-length"),
            Some(len.as_str()),
            "GET {key}"
        );
        assert_eq!(resp.header("etag"), Some(etag.as_str()), "GET {key}");
        assert!(resp.header("content-encoding").is_none(), "GET {key}");

        let resp = get_range(&rig, &signer, key, "bytes=10-109").await;
        resp.expect(206);
        assert_eq!(resp.body, html[10..110]);
        assert_eq!(cache_controls(&resp), [served], "range GET {key}");
        assert_eq!(
            resp.header("content-length"),
            Some("100"),
            "range GET {key}"
        );
        assert_eq!(resp.header("etag"), Some(etag.as_str()), "range GET {key}");

        let resp = get(&rig, &signer, key, &[("if-none-match", &etag)]).await;
        resp.expect(304);
        assert_eq!(cache_controls(&resp), [served], "304 {key}");
        assert_eq!(resp.header("etag"), Some(etag.as_str()), "304 {key}");

        let resp = rig
            .call(
                &signer,
                Method::Head,
                &path(BUCKET, key),
                &[],
                &[("if-none-match", &etag)],
                b"",
            )
            .await;
        resp.expect(304);
        assert_eq!(cache_controls(&resp), [served], "HEAD 304 {key}");
        assert_eq!(resp.header("etag"), Some(etag.as_str()), "HEAD 304 {key}");
    }

    rig.call(
        &signer,
        Method::Put,
        &path(BUCKET, "data.json"),
        &[],
        &[("content-type", "application/json")],
        b"{\"k\":1}",
    )
    .await
    .expect(200);
    rig.put(&signer, BUCKET, "empty", b"").await.expect(200);
    for key in ["data.json", "empty"] {
        let head = rig.head(&signer, BUCKET, key).await;
        head.expect(200);
        assert_eq!(cache_controls(&head), ["no-transform"], "HEAD {key}");
        let resp = get(&rig, &signer, key, &[]).await;
        resp.expect(200);
        assert_eq!(cache_controls(&resp), ["no-transform"], "GET {key}");
    }
}

/// Every object response carries nosniff and a sandbox policy, whatever the
/// object's stored type: an object is never a page of the host that serves it.
#[tokio::test(flavor = "current_thread")]
async fn object_responses_are_sandboxed_and_unsniffed() {
    let rig = rig();
    let (_, signer) = rig.standard(BUCKET).await;
    for (key, content_type, disposition, body) in [
        (
            "page.html",
            Some("text/html"),
            None,
            b"<script>alert(1)</script>".as_slice(),
        ),
        ("image.svg", Some("image/svg+xml"), None, b"<svg/>"),
        (
            "script.js",
            Some("Text/JavaScript; charset=utf-8"),
            None,
            b"void 0",
        ),
        (
            "legacy.js",
            Some("application/x-javascript"),
            None,
            b"void 0",
        ),
        ("clip.mp4", Some("video/mp4"), None, b"data"),
        ("untyped", None, None, b"data"),
        ("inline", None, Some("inline"), b"data"),
    ] {
        let mut headers = Vec::new();
        headers.extend(content_type.map(|v| ("content-type", v)));
        headers.extend(disposition.map(|v| ("content-disposition", v)));
        rig.call(
            &signer,
            Method::Put,
            &path(BUCKET, key),
            &[],
            &headers,
            body,
        )
        .await
        .expect(200);

        let head = rig.head(&signer, BUCKET, key).await;
        let resp = get(&rig, &signer, key, &[]).await;
        let range = get_range(&rig, &signer, key, "bytes=0-3").await;
        let etag = md5_etag(body);
        let conditional = get(&rig, &signer, key, &[("if-none-match", &etag)]).await;
        for (request, response, status) in [
            ("HEAD", head, 200),
            ("GET", resp, 200),
            ("range GET", range, 206),
            ("conditional GET", conditional, 304),
        ] {
            response.expect(status);
            for (name, value) in [
                ("x-content-type-options", "nosniff"),
                ("content-security-policy", "sandbox; default-src 'none'"),
            ] {
                let values: Vec<_> = response
                    .headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
                    .collect();
                assert_eq!(values, [value], "{request} {key}: {name}");
            }
            assert_eq!(
                response.header("cross-origin-resource-policy"),
                key.ends_with(".js").then_some("same-origin"),
                "{request} {key}"
            );
            if status != 304 {
                assert_eq!(
                    response.header("content-type"),
                    content_type,
                    "{request} {key}"
                );
                assert_eq!(
                    response.header("content-disposition"),
                    disposition,
                    "{request} {key}"
                );
            }
        }
    }

    let missing = get(&rig, &signer, "missing", &[]).await;
    missing.expect_error(404, "NoSuchKey");
    assert!(missing.header("content-security-policy").is_none());
    assert!(missing.header("cross-origin-resource-policy").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn held_extent_uses_one_safety_get_and_falls_back_to_cache() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = pattern(5, 200_000);
    rig.put(&signer, BUCKET, "k", &body).await.expect(200);
    let (_, extents) = rig.live(&bucket, "k").await.unwrap();
    let extent = &extents[0];
    let safety_gets = rig.bridge.safety.gets_under(&extent.id.safety_key());
    let cache_gets = rig.bridge.cache.gets_under(&extent.id.cache_key());

    let resp = get_range(&rig, &signer, "k", "bytes=70000-140000").await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
    assert_eq!(
        rig.bridge.safety.gets_under(&extent.id.safety_key()),
        safety_gets + 1
    );
    assert_eq!(
        rig.bridge.cache.gets_under(&extent.id.cache_key()),
        cache_gets
    );

    warm_cache(&rig, &bucket, extent).await;
    rig.bridge
        .safety
        .delete(&extent.id.safety_key())
        .await
        .unwrap();
    let resp = get(&rig, &signer, "k", &[]).await;
    resp.expect(200);
    assert_eq!(resp.body, body);
    let resp = get_range(&rig, &signer, "k", "bytes=70000-140000").await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_live_pointer_to_another_key_is_refused() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "first", b"first body")
        .await
        .expect(200);
    rig.put(&signer, BUCKET, "second", b"second body")
        .await
        .expect(200);
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE objects SET generation_id = \
               (SELECT generation_id FROM objects WHERE key = ?2) WHERE key = ?1",
            &[
                SqlValue::Text("first".into()),
                SqlValue::Text("second".into()),
            ],
        )
        .await
        .unwrap();
    get(&rig, &signer, "first", &[])
        .await
        .expect_error(500, "InternalError");
    let head = rig
        .call(&signer, Method::Head, &path(BUCKET, "first"), &[], &[], b"")
        .await;
    assert_eq!(head.status, 500);
    get(&rig, &signer, "second", &[]).await.expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn an_undecodable_generation_does_not_change_a_refusal() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "odd", b"odd body")
        .await
        .expect(200);
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE generations SET size = -1 WHERE key = ?1",
            &[SqlValue::Text("odd".into())],
        )
        .await
        .unwrap();
    let forged = Signer {
        akid: signer.akid.clone(),
        secret: "not-the-secret-not-the-secret-000".into(),
        region: signer.region.clone(),
    };
    get(&rig, &forged, "odd", &[])
        .await
        .expect_error(403, "SignatureDoesNotMatch");
    let ungranted = rig
        .key(
            "AKVLUNGRANTED0000001",
            "secret-ungranted-secret-ungrant01",
            KeyStatus::Active,
        )
        .await;
    get(&rig, &ungranted, "odd", &[])
        .await
        .expect_error(404, "NoSuchBucket");
    get(&rig, &signer, "odd", &[])
        .await
        .expect_error(500, "InternalError");
}

#[tokio::test(flavor = "current_thread")]
async fn an_undecodable_extent_does_not_change_a_condition() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "odd", b"odd body")
        .await
        .expect(200);
    let head = rig.head(&signer, BUCKET, "odd").await;
    let etag = head.expect(200).header("etag").unwrap().to_owned();
    let inner = &rig.bridge.catalog.sql.inner;
    let corrupt = inner.fixture(
        "UPDATE extents SET plain_sha256 = X'0102' WHERE generation_id = \
           (SELECT generation_id FROM objects WHERE key = ?1)",
        "UPDATE extents SET plain_sha256 = '\\x0102'::bytea WHERE generation_id = \
           (SELECT generation_id FROM objects WHERE key = ?1)",
    );
    inner
        .fixture_exec(corrupt, &[SqlValue::Text("odd".into())])
        .await
        .unwrap();
    get(&rig, &signer, "odd", &[("if-none-match", etag.as_str())])
        .await
        .expect(304);
    get(&rig, &signer, "odd", &[("if-match", "\"0000\"")])
        .await
        .expect_error(412, "PreconditionFailed");
    get_range(&rig, &signer, "odd", "bytes=abc")
        .await
        .expect_error(416, "InvalidRange");
    get(&rig, &signer, "odd", &[])
        .await
        .expect_error(500, "InternalError");
}

#[tokio::test(flavor = "current_thread")]
async fn tampered_copy_is_never_served() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = pattern(9, 200_000);
    rig.put(&signer, BUCKET, "k", &body).await.expect(200);
    let (_, extents) = rig.live(&bucket, "k").await.unwrap();
    let extent = &extents[0];
    warm_cache(&rig, &bucket, extent).await;

    assert!(rig
        .bridge
        .safety
        .corrupt(&extent.id.safety_key(), |b| b[1000] ^= 1));
    let resp = get(&rig, &signer, "k", &[]).await;
    resp.expect(200);
    assert_eq!(resp.body, body);
    let resp = get_range(&rig, &signer, "k", "bytes=0-99").await;
    assert_eq!(resp.expect(206).body, body[..100]);

    assert!(rig
        .bridge
        .safety
        .corrupt(&extent.id.safety_key(), |b| b.truncate(500)));
    assert_eq!(get(&rig, &signer, "k", &[]).await.expect(200).body, body);

    assert!(rig
        .bridge
        .cache
        .corrupt(&extent.id.cache_key(), |b| b[1000] ^= 1));
    let resp = get(&rig, &signer, "k", &[]).await;
    resp.expect_error(503, "ServiceUnavailable");
    assert_eq!(
        resp.message(),
        "The object cannot be read right now. Please try again."
    );
    assert!(resp.header("retry-after").is_some());
    let resp = get_range(&rig, &signer, "k", "bytes=199000-199999").await;
    assert_eq!(resp.expect(206).body, body[199_000..]);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn released_extent_prefers_cache_and_falls_back_to_safety() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = pattern(14, 200_000);
    rig.put(&signer, BUCKET, "k", &body).await.expect(200);
    let (_, extents) = rig.live(&bucket, "k").await.unwrap();
    let extent = &extents[0];
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE extents SET safety_state = 'released' WHERE id = ?1",
            &[SqlValue::Text(extent.id.as_str().into())],
        )
        .await
        .unwrap();
    warm_cache(&rig, &bucket, extent).await;

    let safety_gets = rig.bridge.safety.gets_under(&extent.id.safety_key());
    let cache_gets = rig.bridge.cache.gets_under(&extent.id.cache_key());
    assert_eq!(get(&rig, &signer, "k", &[]).await.expect(200).body, body);
    assert_eq!(
        rig.bridge.safety.gets_under(&extent.id.safety_key()),
        safety_gets
    );
    assert_eq!(
        rig.bridge.cache.gets_under(&extent.id.cache_key()),
        cache_gets + 1
    );

    assert!(rig
        .bridge
        .cache
        .corrupt(&extent.id.cache_key(), |bytes| bytes[1000] ^= 1));
    assert_eq!(get(&rig, &signer, "k", &[]).await.expect(200).body, body);
    assert_eq!(
        rig.bridge.safety.gets_under(&extent.id.safety_key()),
        safety_gets + 1
    );
    assert_eq!(
        rig.bridge.cache.gets_under(&extent.id.cache_key()),
        cache_gets + 2
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_later_extent_that_cannot_be_read_ends_the_stream_with_an_error() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let parts = [pattern(1, 100_000), pattern(2, 100_000)];
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let extents = commit_parts(&rig, &signer, &bucket, "multi", &slices).await;

    evict(&rig, &extents[1]).await;
    let resp = get(&rig, &signer, "multi", &[]).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.stream_error.is_some(),
        "the stream must end in an error"
    );
    assert_eq!(resp.body, parts[0], "only verified bytes were sent");
    assert_eq!(resp.header("content-length"), Some("200000"));

    let resp = get_range(&rig, &signer, "multi", "bytes=100000-100009").await;
    resp.expect_error(503, "ServiceUnavailable");
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn full_budget_is_slow_down() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"payload").await.expect(200);
    let _held = rig
        .bridge
        .budget
        .try_charge(rig.bridge.cfg.inflight_budget_bytes)
        .unwrap();
    let resp = get(&rig, &signer, "k", &[]).await;
    resp.expect_error(503, "SlowDown");
    assert!(resp.header("retry-after").is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn unread_body_stays_charged_to_the_budget() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let parts = [pattern(1, 100_000), pattern(2, 60_000)];
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    commit_parts(&rig, &signer, &bucket, "multi", &slices).await;
    rig.put(&signer, BUCKET, "single", &parts[0])
        .await
        .expect(200);
    let budget = &rig.bridge.budget;
    let open = |key: &str, range: Option<&str>| {
        let headers: Vec<(&str, &str)> = range.iter().map(|r| ("range", *r)).collect();
        let req = signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, key),
            &[],
            &headers,
            Vec::new(),
        );
        Rc::clone(&rig.bridge).handle(req.into_request())
    };

    let resp = open("single", None).await;
    assert_eq!(resp.status, 200);
    assert_eq!(budget.in_use(), 100_000);
    let RespBody::Stream(mut body) = resp.body else {
        panic!("a GET body is a stream");
    };
    assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
    assert_eq!(budget.in_use(), 0, "released once the bytes are pulled");
    assert!(body.next().await.is_none());

    let resp = open("single", Some("bytes=10-19")).await;
    assert_eq!(budget.in_use(), 10);
    drop(resp);
    assert_eq!(budget.in_use(), 0, "released when the body is dropped");

    let resp = open("multi", None).await;
    assert_eq!(budget.in_use(), 100_000);
    let RespBody::Stream(mut body) = resp.body else {
        panic!("a GET body is a stream");
    };
    assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(body.next().await.unwrap().unwrap(), parts[1]);
    assert_eq!(budget.in_use(), 0);
    assert!(body.next().await.is_none());

    let held: Vec<_> = [open("single", None).await, open("multi", None).await]
        .into_iter()
        .collect();
    assert_eq!(budget.in_use(), 200_000);
    let _rest = budget.try_charge(rig.bridge.cfg.inflight_budget_bytes - 200_000 - 1);
    assert!(_rest.is_some());
    get(&rig, &signer, "single", &[])
        .await
        .expect_error(503, "SlowDown");
    drop(held);
    drop(_rest);
    assert_eq!(budget.in_use(), 0);
    get(&rig, &signer, "single", &[]).await.expect(200);
}

struct Cold {
    rig: Rig<TcpConnector>,
    server: TestNntpServer,
    bucket: Bucket,
    signer: Signer,
}

fn provider(server: &TestNntpServer) -> ProviderConfig {
    provider_at(server.addr())
}

fn provider_at(addr: std::net::SocketAddr) -> ProviderConfig {
    ProviderConfig {
        id: "p0".to_string(),
        host: addr.ip().to_string(),
        hosts: Vec::new(),
        host_select: Default::default(),
        port: addr.port(),
        tls: false,
        user: USER.to_string(),
        pass: PASS.to_string(),
        backbone: "alpha".to_string(),
        post: true,
        read: true,
        max_conns: 2,
        max_ips: None,
        drill_conns: 0,
        priority: 0,
        retention_days: None,
        pool: None,
        pool_max_conns: None,
        proxies: Vec::new(),
        enabled: true,
        release: true,
    }
}

#[tokio::test]
async fn frozen_get_refuses_cold_extents_before_headers_or_writes() {
    use velmora_bridge::gate::{
        GateClient, GateReply, GateRequest, GateSession, GateSharding, GateTransport, PermitMode,
    };
    use velmora_bridge::sql::SqlCatalog;

    struct FrozenGate(Rc<Cell<u32>>);
    enum NoGateSession {}
    impl GateSession for NoGateSession {
        async fn call(&self, _: GateRequest) -> Result<GateReply> {
            match *self {}
        }
        fn close(&self) {
            match *self {}
        }
    }
    impl GateTransport for FrozenGate {
        type Session = NoGateSession;
        async fn open(&self, _: GateRequest) -> Result<(NoGateSession, GateReply)> {
            self.0.set(self.0.get() + 1);
            Err(BridgeError::Sql("catalog: frozen".into()))
        }
        async fn call(&self, _: GateRequest) -> Result<GateReply> {
            panic!("a frozen GET must not call the gate")
        }
    }

    let mut cfg = config(vec![provider_at("127.0.0.1:9".parse().unwrap())]);
    cfg.get_fanout_bytes = Some(4);
    let rig = rig_with(NoNntp, cfg);
    let bridge = Rc::try_unwrap(rig.bridge).ok().unwrap();
    let gate_calls = Rc::new(Cell::new(0));
    let gate = GateClient::new(
        FrozenGate(gate_calls.clone()),
        || T0,
        PermitMode::Gate,
        GateSharding::Account,
        1,
        &bridge.cfg.providers,
    )
    .into_gate();
    let rig = Rig {
        bridge: Rc::new(Bridge {
            catalog: SqlCatalog::with_gate(bridge.catalog.sql, gate),
            ..bridge
        }),
    };
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "cold", b"cold").await.expect(200);
    let (generation, extents) = rig.live(&bucket, "cold").await.unwrap();
    let extent = &extents[0];
    let lease = rig
        .bridge
        .catalog
        .claim(
            &extent.id,
            &generation.id,
            OutboxStage::Post,
            "fixture",
            rig.now(),
        )
        .await
        .unwrap()
        .unwrap();
    rig.bridge
        .catalog
        .plan_articles(
            &lease,
            &[ArticleRow {
                extent_id: extent.id.clone(),
                idx: 0,
                message_id: "test@example.invalid".into(),
                newsgroup: "alt.binaries.test".into(),
                headers: vec![],
                cipher_offset: 0,
                cipher_len: extent.cipher_size,
                payload_sha256: extent.cipher_sha256,
                yenc_name: None,
                state: ArticleState::Planned,
                provider_id: None,
                posted_at: None,
                reposted_at: None,
            }],
        )
        .await
        .unwrap()
        .unwrap();
    rig.bridge
        .catalog
        .mark_posted(&lease, 0, "p0", rig.now())
        .await
        .unwrap();
    evict(&rig, extent).await;

    let mixed = commit_parts(&rig, &signer, &bucket, "mixed", &[b"warm", b"missing"]).await;
    warm_cache(&rig, &bucket, &mixed[0]).await;
    evict(&rig, &mixed[1]).await;
    let sql = &rig.bridge.catalog.sql;
    sql.frozen.set(true);
    let safety_puts = rig.bridge.safety.puts.borrow().len();
    let cache_puts = rig.bridge.cache.puts.borrow().len();
    for key in ["cold", "mixed"] {
        let response = get(&rig, &signer, key, &[]).await;
        assert_eq!(response.status, 503, "{key}: {}", response.text());
        assert_eq!(response.code(), "ServiceUnavailable");
        assert_eq!(
            response
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
                .count(),
            1
        );
    }
    let warm = get_range(&rig, &signer, "mixed", "bytes=0-3").await;
    assert_eq!(warm.status, 206);
    assert_eq!(warm.body, b"warm");
    assert_eq!(gate_calls.get(), 0);
    assert_eq!(sql.frozen_write_attempts.get(), 0);
    assert_eq!(rig.bridge.safety.puts.borrow().len(), safety_puts);
    assert_eq!(rig.bridge.cache.puts.borrow().len(), cache_puts);
}

#[tokio::test]
async fn frozen_warm_get_skips_a_due_hot_hit_flush() {
    let mut cfg = config(Vec::new());
    cfg.hot_ctl.mode = velmora_bridge::config::HotCtlMode::Shadow;
    let rig = rig_with(NoNntp, cfg);
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "hot", b"hot").await.expect(200);
    let sql = &rig.bridge.catalog.sql;
    let flushes = Rc::new(RefCell::new(Vec::new()));
    let spawner: Spawner = {
        let flushes = Rc::clone(&flushes);
        Rc::new(move |work| flushes.borrow_mut().push(work))
    };
    for frozen in [true, false] {
        sql.frozen.set(frozen);
        let req = signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "hot"),
            &[],
            &[],
            vec![],
        );
        let resp = Rc::clone(&rig.bridge)
            .handle_observed_with_background(
                req.into_request(),
                &mut Default::default(),
                Some(Rc::clone(&spawner)),
            )
            .await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut stream) = resp.body else {
            panic!("expected the warm body");
        };
        assert_eq!(stream.next().await.unwrap().unwrap(), b"hot");
        assert!(stream.next().await.is_none());
        assert_eq!(flushes.borrow().len(), usize::from(!frozen));
        assert_eq!(sql.frozen_write_attempts.get(), 0);
    }
}

#[tokio::test]
async fn frozen_test_catalogue_refuses_writes_sent_as_queries() {
    let rig = rig();
    let sql = &rig.bridge.catalog.sql;
    sql.frozen.set(true);
    let before = sql.query("SELECT ok FROM tx_guard", &[]).await.unwrap();
    let err = sql
        .query(
            "WITH value(ok) AS (SELECT 1) INSERT INTO tx_guard(ok) SELECT ok FROM value RETURNING ok",
            &[],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, BridgeError::Sql(message) if message == "catalog: frozen"));
    assert_eq!(sql.frozen_write_attempts.get(), 1);
    assert_eq!(
        sql.query("SELECT ok FROM tx_guard", &[]).await.unwrap(),
        before
    );
}

#[tokio::test]
async fn frozen_revocation_does_not_leave_a_durable_record() {
    use velmora_bridge::config::Maintenance;
    use velmora_bridge::recovery::revocation_recorded;
    let mut rig = rig();
    let _ = rig.standard(BUCKET).await;
    Rc::get_mut(&mut rig.bridge).unwrap().cfg.maintenance = Maintenance::Restore;
    let sql = &rig.bridge.catalog.sql;
    sql.frozen.set(true);
    let revoke = || S3Request {
        method: Method::Delete,
        raw_target: format!("/_admin/keys/{AKID}"),
        headers: vec![(
            "authorization".into(),
            format!("Bearer {}", rig.bridge.cfg.admin_token.expose()),
        )],
        body: Body::Empty,
    };
    let response = Rc::clone(&rig.bridge).handle(revoke()).await;
    assert!(
        !revocation_recorded(&rig.bridge.safety, AKID).await.unwrap(),
        "frozen revocation left its record (HTTP {})",
        response.status
    );
    assert_eq!(response.status, 503);
    assert_eq!(sql.frozen_write_attempts.get(), 0);
    assert!(rig.bridge.catalog.access_key_exists(AKID).await.unwrap());

    sql.frozen.set(false);
    assert_eq!(Rc::clone(&rig.bridge).handle(revoke()).await.status, 204);
    assert!(revocation_recorded(&rig.bridge.safety, AKID).await.unwrap());
    assert!(!rig.bridge.catalog.access_key_exists(AKID).await.unwrap());
}

async fn cold_rig() -> Cold {
    cold_rig_with(2, None).await
}

async fn cold_rig_with(max_conns: u32, sleeper: Option<Sleeper>) -> Cold {
    cold_rig_on(max_conns, sleeper, None).await
}

async fn cold_rig_on(max_conns: u32, sleeper: Option<Sleeper>, spawner: Option<Spawner>) -> Cold {
    cold_rig_from(
        |p| vec![ProviderConfig { max_conns, ..p }],
        sleeper,
        spawner,
    )
    .await
}

async fn cold_rig_from(
    providers: impl FnOnce(ProviderConfig) -> Vec<ProviderConfig>,
    sleeper: Option<Sleeper>,
    spawner: Option<Spawner>,
) -> Cold {
    let mut server_cfg = ServerConfig::for_test();
    server_cfg.articles = Vec::new();
    server_cfg.missing_ids.clear();
    server_cfg.users.insert(
        USER.to_string(),
        UserConfig {
            password: PASS.to_string(),
            max_connections: 4,
        },
    );
    let server = TestNntpServer::spawn(server_cfg).await;
    let cfg = config(providers(provider(&server)));
    let mut budget = ByteBudget::new(cfg.inflight_budget_bytes);
    if let Some(sleeper) = sleeper {
        budget = budget.with_sleeper(sleeper);
    }
    if let Some(spawner) = spawner {
        budget = budget.with_spawner(spawner);
    }
    let rig = rig_with_budget_selected(TcpConnector::default(), cfg, budget);
    rig.bridge
        .catalog
        .seed_permits(&rig.bridge.cfg.providers)
        .await
        .unwrap();
    let (bucket, signer) = rig.standard(BUCKET).await;
    Cold {
        rig,
        server,
        bucket,
        signer,
    }
}

impl Cold {
    async fn put_and_post(&self, key: &str, body: &[u8]) -> ExtentRow {
        let rig = &self.rig;
        rig.put(&self.signer, BUCKET, key, body).await.expect(200);
        let (generation, extents) = rig.live(&self.bucket, key).await.unwrap();
        let extent = extents.into_iter().next().unwrap();
        self.post(&generation.id, &extent).await;
        extent
    }

    async fn post(&self, generation: &GenerationId, extent: &ExtentRow) {
        let rig = &self.rig;
        let catalog = &rig.bridge.catalog;
        let lease = catalog
            .claim(
                &extent.id,
                generation,
                OutboxStage::Post,
                "test-worker",
                rig.now(),
            )
            .await
            .unwrap()
            .expect("the commit left a claimable posting obligation");
        let job = catalog
            .job_extent(&extent.id, generation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rig.bridge.post_stage(&lease, &job).await, JobOutcome::Ack);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_refills_the_cache_from_usenet() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(13, 1_500_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    assert_eq!(cold.server.posted_count().await, 3);

    evict(rig, &extent).await;
    assert!(rig.bridge.cache.keys().is_empty());
    assert!(rig.bridge.safety.keys().iter().all(|k| k.starts_with("m/")));
    let connects = rig.bridge.nntp.connects();

    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect(200);
    assert!(resp.body == body, "cold read returned other bytes");
    assert_eq!(rig.bridge.nntp.connects(), connects + 2);
    assert_eq!(rig.bridge.nntp.live(), 0);

    let cached = rig.bridge.cache.stored(&extent.id.cache_key()).unwrap();
    assert_eq!(sha256(&cached.bytes), extent.cipher_sha256);
    assert!(rig.bridge.safety.keys().iter().all(|k| k.starts_with("m/")));

    let resp = get_range(rig, &cold.signer, "cold.bin", "bytes=999990-1000009").await;
    assert_eq!(resp.expect(206).body, body[999_990..=1_000_009]);
    assert!(get(rig, &cold.signer, "cold.bin", &[]).await.body == body);
    assert_eq!(rig.bridge.nntp.connects(), connects + 2);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn an_internal_presigned_get_uses_the_verified_cold_fill() {
    use velmora_s3_proto::sign::{object_path, presign_get, SigningKey};

    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(13, 1_500_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    assert!(rig.bridge.cache.keys().is_empty());
    let signer = rig
        .key("AIVLCOLDFIXTURE", secret(), KeyStatus::Active)
        .await;
    rig.grant(&signer.akid, &cold.bucket, Perm::Ro).await;
    let key = SigningKey {
        access_key: &signer.akid,
        secret: signer.secret.as_bytes(),
        region: &signer.region,
    };
    let path = object_path(BUCKET, "cold.bin").unwrap();
    let target = presign_get(&key, HOST, false, rig.now().secs().0, 900, &path).unwrap();
    let response = rig
        .send(Req {
            method: Method::Get,
            target,
            headers: vec![("host".into(), HOST.into())],
            body: Vec::new(),
        })
        .await;
    assert!(response.expect(200).body == body);
    let cached = rig.bridge.cache.stored(&extent.id.cache_key()).unwrap();
    assert_eq!(sha256(&cached.bytes), extent.cipher_sha256);
}

async fn cold_parts(
    cold: &Cold,
    key: &str,
    parts: &[Vec<u8>],
    keep: &[usize],
    lost: &[usize],
) -> Vec<ExtentRow> {
    let rig = &cold.rig;
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let extents = commit_parts(rig, &cold.signer, &cold.bucket, key, &slices).await;
    for (i, extent) in extents.iter().enumerate() {
        if !lost.contains(&i) {
            cold.post(extent.generation_id.as_ref().unwrap(), extent)
                .await;
        }
        if !keep.contains(&i) {
            evict(rig, extent).await;
        }
    }
    extents
}

fn cached(rig: &Rig<TcpConnector>, extent: &ExtentRow) -> bool {
    rig.bridge
        .cache
        .stored(&extent.id.cache_key())
        .is_some_and(|blob| sha256(&blob.bytes) == extent.cipher_sha256)
}

#[tokio::test(flavor = "current_thread")]
async fn cold_get_waits_for_the_first_put_before_exposing_the_body() {
    use futures_util::future::{select, Either, FutureExt};
    use tokio::sync::oneshot;

    let cold = cold_rig().await;
    let rig = &cold.rig;
    let parts = [pattern(18, 300_000), pattern(19, 200_000)];
    let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
    let key = extents[0].id.cache_key();
    let (put_started, started) = oneshot::channel();
    let (finish, put_can_finish) = oneshot::channel();
    rig.bridge
        .cache
        .before_put_async
        .replace(Some(Box::new(move |writing| {
            assert_eq!(writing, key);
            put_started.send(()).unwrap();
            Box::pin(async move { put_can_finish.await.unwrap() })
        })));
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "multi"),
        &[],
        &[],
        Vec::new(),
    );
    let handle = Box::pin(Rc::clone(&rig.bridge).handle(req.into_request()));
    let pending = match tokio::time::timeout(HOLD_TIMEOUT, select(handle, started))
        .await
        .unwrap()
    {
        Either::Left(_) => panic!("GET responded while its first cache put was pending"),
        Either::Right((started, mut pending)) => {
            started.unwrap();
            assert!(pending.as_mut().now_or_never().is_none());
            pending
        }
    };
    assert!(!cached(rig, &extents[0]));
    finish.send(()).unwrap();
    let S3Response { status, body, .. } = pending.await;
    assert_eq!(status, 200);
    let RespBody::Stream(mut body) = body else {
        panic!("expected an extent stream");
    };
    for (extent, expected) in extents.iter().zip(parts) {
        assert_eq!(body.next().await.unwrap().unwrap(), expected);
        assert!(cached(rig, extent));
        assert_eq!(rig.bridge.cache.gets_under(&extent.id.cache_key()), 2);
    }
    assert!(body.next().await.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn cold_get_can_fill_the_next_extent_while_the_first_put_waits() {
    use futures_util::future::{select, Either, FutureExt};
    use tokio::sync::oneshot;

    tokio::task::LocalSet::new()
        .run_until(async {
            let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
            let rig = &cold.rig;
            let parts = [pattern(31, 300_000), pattern(32, 250_000)];
            let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
            let key = extents[0].id.cache_key();
            let (finish, put_can_finish) = oneshot::channel();
            rig.bridge
                .cache
                .before_put_async
                .replace(Some(Box::new(move |writing| {
                    assert_eq!(writing, key);
                    Box::pin(async move { put_can_finish.await.unwrap() })
                })));
            let req = cold.signer.sign(
                rig.now(),
                Method::Get,
                &path(BUCKET, "multi"),
                &[],
                &[],
                Vec::new(),
            );
            let handle = Box::pin(Rc::clone(&rig.bridge).handle(req.into_request()));
            let second_filled = Box::pin(eventually(
                "the second extent was filled beside the first",
                || cached(rig, &extents[1]),
            ));
            let mut handle = match select(handle, second_filled).await {
                Either::Left(_) => panic!("GET responded while its first cache put was pending"),
                Either::Right(((), handle)) => handle,
            };
            assert!(!cached(rig, &extents[0]));
            assert!(handle.as_mut().now_or_never().is_none());
            finish.send(()).unwrap();
            let response = Resp::collect(handle.await).await;
            response.expect(200);
            assert_eq!(response.body, parts.concat());
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn cold_get_with_a_refused_put_returns_503_before_headers() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(21, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    rig.bridge.cache.fail_put.set(true);
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "cold.bin"),
        &[],
        &[],
        vec![],
    );
    let mut observed = GetObservation::default();
    let raw = Rc::clone(&rig.bridge)
        .handle_observed(req.into_request(), &mut observed)
        .await;
    Resp::collect(raw)
        .await
        .expect_error(503, "ServiceUnavailable");
    assert_eq!(observed.log_fields(), "stage=r2 err=ColdFillWrite code=-");
    assert!(!cached(rig, &extent));
    assert_eq!(rig.bridge.budget.in_use(), 0);
    assert_eq!(rig.bridge.nntp.live(), 0);

    rig.bridge.cache.fail_put.set(false);
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect(200);
    assert_eq!(resp.body, body);
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_cold_put_times_out_without_retrying_the_write() {
    let stalled = Rc::new(tokio::sync::Notify::new());
    let sleeper: Sleeper = {
        let stalled = Rc::clone(&stalled);
        Rc::new(move |ms| {
            let stalled = Rc::clone(&stalled);
            Box::pin(async move {
                if ms == 12_000 {
                    stalled.notified().await;
                } else {
                    std::future::pending::<()>().await;
                }
            })
        })
    };
    let cold = cold_rig_with(2, Some(sleeper)).await;
    let rig = &cold.rig;
    let extent = cold.put_and_post("cold.bin", b"held write").await;
    evict(rig, &extent).await;
    let cache = &rig.bridge.cache;
    let puts = cache.puts.borrow().len();
    cache.before_put_async.replace(Some(Box::new(move |_| {
        stalled.notify_one();
        Box::pin(std::future::pending())
    })));
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "cold.bin"),
        &[],
        &[],
        vec![],
    );
    let mut observed = GetObservation::default();
    let raw = tokio::time::timeout(
        HOLD_TIMEOUT,
        Rc::clone(&rig.bridge).handle_observed(req.into_request(), &mut observed),
    )
    .await
    .expect("the fill deadline ends the GET");
    Resp::collect(raw)
        .await
        .expect_error(503, "ServiceUnavailable");
    assert_eq!(observed.log_fields(), "stage=r2 err=ColdFillTimeout code=-");
    assert_eq!(cache.puts.borrow().len(), puts + 1);
    assert!(!cached(rig, &extent));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_get_with_a_refused_second_put_ends_before_that_extent() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let parts = [
        pattern(22, 300_000),
        pattern(23, 250_000),
        pattern(24, 200_000),
    ];
    let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
    rig.bridge
        .cache
        .fail_put_prefix
        .replace(Some(extents[1].id.cache_key()));
    let resp = get_range(rig, &cold.signer, "multi", "bytes=100-700000").await;
    resp.expect(206);
    assert_eq!(resp.body, parts[0][100..]);
    assert!(resp.stream_error.is_some());
    assert!(cached(rig, &extents[0]));
    assert!(!cached(rig, &extents[1]));
    assert!(!cached(rig, &extents[2]));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_get_requires_the_cache_accounting_write() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let extent = cold.put_and_post("cold.bin", b"accounted bytes").await;
    evict(rig, &extent).await;
    let puts = rig.bridge.cache.puts.borrow().len();
    rig.bridge
        .catalog
        .sql
        .fail_matching
        .replace(Some(("hot_cache_bytes = cipher_size, last_read_at", 0)));
    get(rig, &cold.signer, "cold.bin", &[])
        .await
        .expect_error(503, "ServiceUnavailable");
    assert_eq!(rig.bridge.cache.puts.borrow().len(), puts);
    assert!(!cached(rig, &extent));
}

#[tokio::test(flavor = "current_thread")]
async fn cold_get_is_slowed_down_when_the_budget_cannot_cover_the_fill_copy() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(28, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    let budget = &rig.bridge.budget;
    let pulled = Rc::new(RefCell::new(budget.try_charge(0).unwrap()));
    let competing = budget.capacity() - (body.len() as u64 + extent.cipher_size - 1);
    nntp_support::before_body({
        let pulled = Rc::downgrade(&pulled);
        move |_, _| {
            pulled.upgrade().unwrap().borrow_mut().hold(competing);
            None
        }
    });
    let puts = rig.bridge.cache.puts.borrow().len();
    get(rig, &cold.signer, "cold.bin", &[])
        .await
        .expect_error(503, "SlowDown");
    assert_eq!(pulled.borrow().bytes(), competing, "the fetch started");
    assert_eq!(rig.bridge.cache.puts.borrow().len(), puts);
    assert_eq!(rig.bridge.budget.in_use(), competing);
}

async fn count_copies(rig: &Rig<TcpConnector>, extent: &ExtentRow, cache: bool, safety: bool) {
    let bytes = |counted: bool| {
        SqlValue::Int(if counted {
            extent.cipher_size as i64
        } else {
            0
        })
    };
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE extents SET safety_state = 'released', hot_cache_bytes = ?2, \
             hot_safety_bytes = ?3, release_evidence = \
             '[{\"backbone\":\"alpha\",\"kind\":\"body\",\"plan_rev\":' || plan_rev || '}]' \
             WHERE id = ?1",
            &[
                SqlValue::Text(extent.id.as_str().into()),
                bytes(cache),
                bytes(safety),
            ],
        )
        .await
        .unwrap();
}

fn r2_ops(rig: &Rig<TcpConnector>, extent: &ExtentRow) -> (u64, u64, usize) {
    (
        rig.bridge.cache.gets_under(&extent.id.cache_key()),
        rig.bridge.safety.gets_under(&extent.id.safety_key()),
        rig.bridge.cache.puts.borrow().len(),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn released_extent_reads_only_the_copies_the_catalogue_counts() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(29, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    let range = "bytes=70000-140000";

    count_copies(rig, &extent, false, true).await;
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get_range(rig, &cold.signer, "cold.bin", range).await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
    assert_eq!(r2_ops(rig, &extent), (cache, safety + 1, puts));

    evict(rig, &extent).await;
    count_copies(rig, &extent, false, false).await;
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get_range(rig, &cold.signer, "cold.bin", range).await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
    assert_eq!(r2_ops(rig, &extent), (cache + 1, safety, puts + 1));
    assert!(cached(rig, &extent));

    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    assert_eq!(resp.expect(200).body, body);
    assert_eq!(r2_ops(rig, &extent), (cache + 2, safety, puts + 1));

    rig.bridge
        .cache
        .delete(&extent.id.cache_key())
        .await
        .unwrap();
    let resp = get_range(rig, &cold.signer, "cold.bin", range).await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
    assert_eq!(r2_ops(rig, &extent), (cache + 4, safety, puts + 2));
}

#[tokio::test(flavor = "current_thread")]
async fn an_uncounted_copy_serves_a_read_that_finds_no_provider_slot() {
    let cold = cold_rig_with(4, None).await;
    let rig = &cold.rig;
    let body = pattern(31, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    count_copies(rig, &extent, false, false).await;
    let _held = hold_all_slots(rig).await;
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get_range(rig, &cold.signer, "cold.bin", "bytes=70000-140000").await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
    assert_eq!(r2_ops(rig, &extent), (cache + 1, safety + 1, puts));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn an_uncounted_copy_serves_a_read_whose_cache_fill_failed() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(32, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    count_copies(rig, &extent, false, false).await;
    rig.bridge.cache.fail_put.set(true);
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    assert_eq!(resp.expect(200).body, body);
    assert_eq!(r2_ops(rig, &extent), (cache, safety + 1, puts + 1));
    assert!(!cached(rig, &extent));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_fill_never_reads_back_the_store_it_wrote_to() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(33, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    warm_cache(rig, &cold.bucket, &extent).await;
    rig.bridge
        .safety
        .delete(&extent.id.safety_key())
        .await
        .unwrap();
    count_copies(rig, &extent, false, false).await;
    rig.bridge.cache.fail_put.set(true);
    let (cache, safety, puts) = r2_ops(rig, &extent);
    get(rig, &cold.signer, "cold.bin", &[])
        .await
        .expect_error(503, "ServiceUnavailable");
    assert_eq!(r2_ops(rig, &extent), (cache, safety + 1, puts + 1));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_fill_that_never_sent_its_write_leaves_the_copy_readable() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(34, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    warm_cache(rig, &cold.bucket, &extent).await;
    rig.bridge
        .safety
        .delete(&extent.id.safety_key())
        .await
        .unwrap();
    count_copies(rig, &extent, false, false).await;
    rig.bridge
        .catalog
        .sql
        .fail_matching
        .replace(Some(("hot_cache_bytes = cipher_size, last_read_at", 0)));
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    assert_eq!(resp.expect(200).body, body);
    assert_eq!(r2_ops(rig, &extent), (cache + 1, safety, puts));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_confirmed_fill_whose_count_failed_is_read_back() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(35, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    warm_cache(rig, &cold.bucket, &extent).await;
    rig.bridge
        .safety
        .delete(&extent.id.safety_key())
        .await
        .unwrap();
    count_copies(rig, &extent, false, false).await;
    rig.bridge
        .catalog
        .sql
        .fail_matching
        .replace(Some(("hot_cache_bytes = cipher_size, last_read_at", 1)));
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    assert_eq!(resp.expect(200).body, body);
    assert_eq!(r2_ops(rig, &extent), (cache + 1, safety, puts + 1));
    assert!(cached(rig, &extent));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_readback_is_not_retried_and_the_other_copy_answers() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(36, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    count_copies(rig, &extent, false, false).await;
    let bridge = Rc::downgrade(&rig.bridge);
    rig.bridge.cache.before_put.replace(Some(Box::new(move |_| {
        bridge.upgrade().unwrap().cache.fail_next_get.set(true);
    })));
    let (cache, safety, puts) = r2_ops(rig, &extent);
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    assert_eq!(resp.expect(200).body, body);
    assert!(
        !rig.bridge.cache.fail_next_get.get(),
        "readback was attempted"
    );
    assert_eq!(r2_ops(rig, &extent), (cache, safety + 1, puts + 1));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_plan_lookup_closes_the_previous_extents_connections() {
    stalled_lookup_closes_connections("SELECT 0 AS packed", false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_provider_load_closes_the_previous_extents_connections() {
    stalled_lookup_closes_connections("SELECT provider_id, SUM(held)", false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_slot_request_closes_the_previous_extents_connections() {
    stalled_lookup_closes_connections("UPDATE provider_permits SET token = token + 1", false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_that_outlived_its_slot_is_dropped_without_a_goodbye() {
    stalled_lookup_closes_connections("SELECT 0 AS packed", true).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_plan_lookup_closes_a_drills_connection() {
    let cold = cold_rig_on(2, Some(short_idle_sleeper()), None).await;
    let rig = &cold.rig;
    let parts = [pattern(131, 300_000), pattern(132, 300_000)];
    cold_parts(&cold, "plan", &parts, &[], &[]).await;
    let sql = &rig.bridge.catalog.sql;
    sql.stall_query_matching
        .set(Some(("SELECT 0 AS packed", 1)));
    let drill = Rc::clone(&rig.bridge).handle(S3Request {
        method: Method::Post,
        raw_target: format!("/_admin/drill/{BUCKET}/plan"),
        headers: vec![(
            "authorization".into(),
            format!("Bearer {}", rig.bridge.cfg.admin_token.expose()),
        )],
        body: Body::Empty,
    });
    let closed = async {
        eventually("the second lookup stalls", || {
            sql.stall_query_matching.get().is_none()
        })
        .await;
        eventually("the idle connection is closed", || {
            rig.bridge.nntp.live() == 0
        })
        .await;
    };
    tokio::select! {
        _ = drill => panic!("the drill ended without its second lookup"),
        () = closed => {}
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_slow_goodbye_between_extents_closes_every_connection() {
    let (goodbye, quit) = tokio::sync::oneshot::channel::<()>();
    let mut quit = Some(quit);
    before_quit(move |provider| {
        let quit = (provider == "p1").then(|| quit.take()).flatten()?;
        Some(Box::pin(async move { quit.await.unwrap() }))
    });
    slow_goodbye_closes_connections(COOL_P1, Some(goodbye)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_slow_goodbye_within_an_extent_closes_every_connection() {
    slow_goodbye_closes_connections(
        "UPDATE provider_permits SET token = token + 1 WHERE provider_id = 'p1'",
        None,
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_in_use_next_outlasts_another_ones_goodbye() {
    idle_through_a_goodbye(Renewal::Works).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_whose_renewal_fails_once_outlasts_another_ones_goodbye() {
    idle_through_a_goodbye(Renewal::FailsOnce).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_whose_renewal_hangs_is_closed_during_a_goodbye() {
    idle_through_a_goodbye(Renewal::Hangs).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_that_outlived_its_slot_does_not_wait_for_a_renewal() {
    idle_through_a_goodbye(Renewal::TooLate).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_ends_when_every_renewal_is_too_slow() {
    read_with_slow_renewals(u32::MAX).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_connection_whose_renewal_is_too_slow_once_is_replaced() {
    read_with_slow_renewals(1).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_outlasts_half_a_minute_of_slow_renewals() {
    read_with_slow_renewals(12).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_unfilled_piece_read_ahead_ends_its_connections() {
    read_ahead_ends_its_connections(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_piece_read_ahead_ends_its_connections() {
    read_ahead_ends_its_connections(true).await;
}

async fn read_ahead_ends_its_connections(broken_key: bool) {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let mut cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
        Rc::get_mut(&mut cold.rig.bridge).unwrap().cfg.cold_fill =
            velmora_bridge::config::ColdFill::Reread;
        let rig = &cold.rig;
        let parts = [pattern(141, 300_000), pattern(142, 300_000)];
        let extents = cold_parts(&cold, "ahead", &parts, &[], &[]).await;
        rig.bridge.clock.advance_secs(1);
        for (n, (extent, read_at)) in extents.iter().zip([rig.now().0, 0]).enumerate() {
            let counted = broken_key && n == 1;
            count_copies(rig, extent, counted, counted).await;
            rig.bridge
                .catalog
                .sql
                .inner
                .fixture_exec(
                    "UPDATE extents SET last_read_at = ?2 WHERE id = ?1",
                    &[
                        SqlValue::Text(extent.id.as_str().into()),
                        SqlValue::Int(read_at),
                    ],
                )
                .await
                .unwrap();
        }
        if broken_key {
            let db = &rig.bridge.catalog.sql.inner;
            let update = db.fixture(
                "UPDATE extents SET wrapped_file_key = zeroblob(length(wrapped_file_key)) WHERE id = ?1",
                "UPDATE extents SET wrapped_file_key = decode(repeat('00', octet_length(wrapped_file_key)), 'hex') WHERE id = ?1",
            );
            db.fixture_exec(update, &[SqlValue::Text(extents[1].id.as_str().into())])
                .await
                .unwrap();
        }
        *rig.bridge.cache.hold_put_prefix.borrow_mut() = Some(String::new());
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "ahead"),
            &[],
            &[],
            Vec::new(),
        );
        let handle = tokio::task::spawn_local(Rc::clone(&rig.bridge).handle(req.into_request()));
        eventually("the first fill is held", || rig.bridge.cache.held.get()).await;
        eventually("the read-ahead connections are ended", || {
            rig.bridge.nntp.connects() > 0 && rig.bridge.nntp.live() == 0
        })
        .await;
        *rig.bridge.cache.hold_put_prefix.borrow_mut() = None;
        let resp = handle.await.unwrap();
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        if broken_key {
            assert!(body.next().await.unwrap().is_err());
        } else {
            assert!(body.next().await.unwrap().unwrap() == parts[1]);
            assert!(body.next().await.is_none());
        }
        assert_eq!(rig.bridge.cache.puts.borrow().len(), 1);
    };
    local.run_until(test).await;
}

fn short_idle_sleeper() -> Sleeper {
    timed_sleeper(|ms| match ms {
        PIECE_WAIT_MS | 2_000 | 12_000 => 60_000,
        _ => 200,
    })
}

const RENEW: &str = "UPDATE provider_permits SET lease_until = ?5 + CASE";

const COOL_P1: &str =
    "INSERT INTO provider_health(provider_id, failures, cooldowns, cooldown_until) \
     VALUES ('p1', 3, 1, 9000000000000) ON CONFLICT (provider_id) \
     DO UPDATE SET cooldown_until = excluded.cooldown_until";

fn one_connection_each(p: ProviderConfig) -> Vec<ProviderConfig> {
    let p0 = ProviderConfig { max_conns: 1, ..p };
    let p1 = ProviderConfig {
        id: "p1".into(),
        post: false,
        ..p0.clone()
    };
    vec![p0, p1]
}

#[derive(PartialEq)]
enum Renewal {
    Works,
    FailsOnce,
    Hangs,
    /// Hangs, and begins when the slot has run out.
    TooLate,
}

/// The second extent is read from p0 alone, and p0's idle time ends while
/// p1 says goodbye. No slot can be had, except once a renewal that hangs is
/// given up: then the first request for one fails.
async fn idle_through_a_goodbye(renewal: Renewal) {
    const TAKE: &str = "UPDATE provider_permits SET token = token + 1";
    const IDLE_MS: u32 = (READ_PERMIT_SECS - QUIT_SECS - READ_SLACK_SECS) * 1000;
    let local = tokio::task::LocalSet::new();
    let test = async {
        let idle = Rc::new(tokio::sync::Notify::new());
        let idled = Rc::clone(&idle);
        let given_up = Rc::new(tokio::sync::Notify::new());
        let limit = Rc::clone(&given_up);
        let hangs = Rc::new(Cell::new(false));
        let hung = Rc::clone(&hangs);
        let pauses = Rc::new(Cell::new(0));
        let paused = Rc::clone(&pauses);
        let timers = timed_sleeper(move |ms| match ms {
            1_000 => {
                paused.set(paused.get() + 1);
                1
            }
            _ => 60_000,
        });
        let sleeper: Sleeper = Rc::new(move |ms| match ms {
            IDLE_MS => {
                let idled = Rc::clone(&idled);
                Box::pin(async move { idled.notified().await })
            }
            _ if hung.get() && ms == READ_RENEW_SECS * 1000 => {
                let limit = Rc::clone(&limit);
                Box::pin(async move { limit.notified().await })
            }
            _ => timers(ms),
        });
        let cold = cold_rig_from(one_connection_each, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [pattern(135, 1_500_000), pattern(136, 300_000)];
        for extent in cold_parts(&cold, "goodbye", &parts, &[], &[]).await {
            count_copies(rig, &extent, false, false).await;
        }
        let sql = &rig.bridge.catalog.sql;
        *sql.before_matching.borrow_mut() =
            Some(("SELECT provider_id, SUM(held)", 1, COOL_P1.to_owned()));
        let (goodbye, quit) = tokio::sync::oneshot::channel::<()>();
        let leaving = Rc::new(Cell::new(false));
        let mut p1 = Some((Rc::clone(&leaving), async move { quit.await.unwrap() }));
        before_quit(move |provider| {
            let (leaving, quit) = (provider == "p1").then(|| p1.take()).flatten()?;
            leaving.set(true);
            Some(Box::pin(quit))
        });

        let target = path(BUCKET, "goodbye");
        let req = cold
            .signer
            .sign(rig.now(), Method::Get, &target, &[], &[], Vec::new());
        let bridge = Rc::clone(&rig.bridge);
        let answer = tokio::task::spawn_local(async move {
            Resp::collect(bridge.handle(req.into_request()).await).await
        });
        eventually("p1 says goodbye", || leaving.get()).await;
        let failing = match renewal {
            Renewal::FailsOnce => RENEW,
            _ => TAKE,
        };
        *sql.fail_matching.borrow_mut() = Some((failing, 0));
        if matches!(renewal, Renewal::Hangs | Renewal::TooLate) {
            hangs.set(true);
            sql.hang_exec_matching.set(Some(RENEW));
        }
        rig.bridge.clock.advance_ms(match renewal {
            Renewal::TooLate => i64::from(READ_PERMIT_SECS) * 1000,
            _ => IDLE_MS.into(),
        });
        idle.notify_waiters();
        match renewal {
            Renewal::Works => goodbye.send(()).unwrap(),
            Renewal::FailsOnce => {
                eventually("p0 is to renew again", || pauses.get() > 0).await;
                *sql.fail_matching.borrow_mut() = Some((TAKE, 0));
                goodbye.send(()).unwrap();
            }
            Renewal::Hangs | Renewal::TooLate => {
                if renewal == Renewal::Hangs {
                    given_up.notify_one();
                }
                eventually("p0 is closed, not kept", || rig.bridge.nntp.live() == 1).await;
                given_up.notify_one();
                sql.hang_exec_matching.set(None);
                hangs.set(false);
                goodbye.send(()).unwrap();
                eventually("a slot is asked for again", || pauses.get() > 0).await;
                *sql.fail_matching.borrow_mut() = None;
            }
        }

        let answer = answer.await.unwrap();
        answer.expect(200);
        assert!(answer.stream_error.is_none(), "{:?}", answer.stream_error);
        assert!(answer.body == parts.concat());
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert_eq!(rig.bridge.budget.in_use(), 0);
    };
    local.run_until(test).await;
}

/// The second extent takes more connections than the first left open. From
/// then on, the first `slow` renewals get no answer in the time they have.
async fn read_with_slow_renewals(slow: u32) {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let weak: Rc<RefCell<Weak<TestBridge<TcpConnector>>>> = Rc::default();
        let given_up = Rc::new(Cell::new(0));
        let timers = timed_sleeper(|_| 60_000);
        let (bridge, count) = (Rc::clone(&weak), Rc::clone(&given_up));
        let sleeper: Sleeper = Rc::new(move |ms| {
            let hangs = bridge.borrow().upgrade().filter(|bridge| {
                let sql = &bridge.catalog.sql;
                sql.hang_exec_matching.get().is_some()
                    && sql.hanging_execs.get() > 0
                    && ms == READ_RENEW_SECS * 1000
            });
            let Some(bridge) = hangs else {
                return timers(ms);
            };
            let (count, end) = (Rc::clone(&count), bridge.clock.now().plus_ms(ms.into()));
            // The renewal is polled before its timer. Include pending renewals
            // in the fault budget before more sessions can join the stall.
            if count.get() + bridge.catalog.sql.hanging_execs.get() == slow {
                bridge.catalog.sql.hang_exec_matching.set(None);
            }
            Box::pin(async move {
                tokio::task::yield_now().await;
                bridge.clock.set(bridge.clock.now().max(end));
                count.set(count.get() + 1);
            })
        });
        let cold = cold_rig_on(4, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
        let parts = [pattern(137, 300_000), pattern(138, 2_500_000)];
        for extent in cold_parts(&cold, "slow", &parts, &[], &[]).await {
            count_copies(rig, &extent, false, false).await;
        }
        let bridge = Rc::downgrade(&rig.bridge);
        let slow_from = Rc::new(Cell::new(None));
        let began = Rc::clone(&slow_from);
        rig.bridge.cache.before_put.replace(Some(Box::new(move |_| {
            let bridge = bridge.upgrade().unwrap();
            if began.get().is_some() {
                return;
            }
            assert_eq!(bridge.nntp.live(), 1, "the first extent is one article");
            bridge.clock.advance_secs(READ_RENEW_SECS);
            bridge.catalog.sql.hang_exec_matching.set(Some(RENEW));
            began.set(Some(bridge.clock.now()));
        })));

        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            get(rig, &cold.signer, "slow", &[]),
        );
        let answer = read.await.expect("the read ends");
        answer.expect(200);
        let took = rig.now().0 - slow_from.get().unwrap().0;
        if slow == u32::MAX {
            assert!(answer.stream_error.is_some());
            assert!(answer.body == parts[0]);
            let last_tries = 4 * READ_RENEW_SECS * 1000;
            assert!(took <= i64::from(COLD_WAIT_MS + last_tries), "{took} ms");
        } else {
            assert!(answer.stream_error.is_none(), "{:?}", answer.stream_error);
            assert!(answer.body == parts.concat());
            assert_eq!(given_up.get(), slow);
        }
        eventually("nothing is held", || {
            rig.bridge.nntp.live() == 0 && rig.bridge.budget.in_use() == 0
        })
        .await;
        assert_eq!(free_slots(rig).await, 4);

        rig.bridge.catalog.sql.hang_exec_matching.set(None);
        let answer = get(rig, &cold.signer, "slow", &[]).await;
        answer.expect(200);
        assert!(answer.body == parts.concat());
    };
    local.run_until(test).await;
}

/// `scene` costs p1 its connection before the second extent is read. The
/// first slot given back then stalls, and p1 says `goodbye` when told to.
async fn slow_goodbye_closes_connections(
    scene: &str,
    goodbye: Option<tokio::sync::oneshot::Sender<()>>,
) {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let sleeper = Some(short_idle_sleeper());
        let cold = cold_rig_from(one_connection_each, sleeper, Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [pattern(133, 1_500_000), pattern(134, 1_500_000)];
        for extent in cold_parts(&cold, "goodbye", &parts, &[], &[]).await {
            count_copies(rig, &extent, false, false).await;
        }
        let sql = &rig.bridge.catalog.sql;
        *sql.before_matching.borrow_mut() =
            Some(("SELECT provider_id, SUM(held)", 1, scene.to_owned()));
        let bridge = Rc::downgrade(&rig.bridge);
        rig.bridge.cache.before_put.replace(Some(Box::new(move |_| {
            let bridge = bridge.upgrade().unwrap();
            assert_eq!(bridge.nntp.live(), 2, "both providers are connected");
            bridge.clock.advance_ms(i64::from(READ_RENEW_SECS) * 1000);
            let stalled = "UPDATE provider_permits SET lease_until = 0";
            bridge.catalog.sql.stall_exec_matching.set(Some(stalled));
        })));
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "goodbye"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        eventually("a slot given back stalls", || {
            sql.stall_exec_matching.get().is_none()
        })
        .await;
        if let Some(goodbye) = goodbye {
            assert_eq!(rig.bridge.nntp.live(), 1, "p1 has not said goodbye");
            goodbye.send(()).unwrap();
        }
        eventually("every connection is closed", || rig.bridge.nntp.live() == 0).await;
        drop(body);
    };
    local.run_until(test).await;
}

/// `outlived`: the slots run out before the lookup, and no goodbye ends.
async fn stalled_lookup_closes_connections(stalled: &'static str, outlived: bool) {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let cold = cold_rig_on(2, Some(short_idle_sleeper()), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [pattern(131, 300_000), pattern(132, 1_500_000)];
        let extents = cold_parts(&cold, "plan", &parts, &[], &[]).await;
        for extent in &extents {
            count_copies(rig, extent, false, false).await;
        }
        let sql = &rig.bridge.catalog.sql;
        sql.stall_query_matching.set(Some((stalled, 1)));
        if outlived {
            let bridge = Rc::downgrade(&rig.bridge);
            rig.bridge.cache.before_put.replace(Some(Box::new(move |_| {
                before_quit(|_| Some(Box::pin(std::future::pending())));
                let clock = &bridge.upgrade().unwrap().clock;
                clock.advance_ms(i64::from(READ_PERMIT_SECS) * 1000);
            })));
        }
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "plan"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        eventually("the second lookup stalls", || {
            sql.stall_query_matching.get().is_none()
        })
        .await;
        eventually("the idle connections are closed", || {
            rig.bridge.nntp.live() == 0
        })
        .await;
        drop(body);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_released_piece_taken_back_is_not_filled_twice() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let sleeper = timed_sleeper(|ms| match ms == PIECE_WAIT_MS {
            true => 20,
            false => ms.into(),
        });
        let cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [
            pattern(121, 300_000),
            pattern(122, 300_000),
            pattern(123, 300_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
        for extent in &extents {
            count_copies(rig, extent, false, false).await;
        }
        let puts = rig.bridge.cache.puts.borrow().len();
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "multi"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        eventually("the piece is taken back", || {
            cached(rig, &extents[1]) && rig.bridge.nntp.live() == 0
        })
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        assert!(body.next().await.unwrap().unwrap() == parts[1]);
        for part in &parts[2..] {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        assert!(body.next().await.is_none());
        assert_eq!(rig.bridge.cache.puts.borrow().len(), puts + parts.len());
        assert_eq!(rig.bridge.budget.in_use(), 0);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_uncounted_copy_is_read_when_usenet_cannot_serve() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let body = pattern(30, 200_000);
    rig.put(&signer, BUCKET, "k", &body).await.expect(200);
    let (_, extents) = rig.live(&bucket, "k").await.unwrap();
    let extent = &extents[0];
    rig.bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE extents SET safety_state = 'released', hot_cache_bytes = 0, \
             hot_safety_bytes = 0 WHERE id = ?1",
            &[SqlValue::Text(extent.id.as_str().into())],
        )
        .await
        .unwrap();
    let safety_gets = rig.bridge.safety.gets_under(&extent.id.safety_key());
    let resp = get_range(&rig, &signer, "k", "bytes=70000-140000").await;
    assert_eq!(resp.expect(206).body, body[70_000..=140_000]);
    assert_eq!(
        rig.bridge.safety.gets_under(&extent.id.safety_key()),
        safety_gets + 1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cold_range_depends_on_the_cache_readback_after_a_successful_put() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(25, 200_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    let bridge = Rc::downgrade(&rig.bridge);
    rig.bridge.cache.before_put.replace(Some(Box::new(move |_| {
        bridge.upgrade().unwrap().cache.fail_next_get.set(true);
    })));
    let range = "bytes=65530-65550";
    get_range(rig, &cold.signer, "cold.bin", range)
        .await
        .expect_error(503, "ServiceUnavailable");
    assert!(cached(rig, &extent), "the put succeeded");
    assert!(
        !rig.bridge.cache.fail_next_get.get(),
        "readback was attempted"
    );
    let resp = get_range(rig, &cold.signer, "cold.bin", range).await;
    resp.expect(206);
    assert_eq!(resp.body, body[65530..=65550]);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_fanout_child_reads_each_requested_extent_from_cache() {
    use velmora_bridge::fanout::{INTERNAL_TARGET, TOKEN_HEADER};

    let mut cold = cold_rig().await;
    Rc::get_mut(&mut cold.rig.bridge)
        .unwrap()
        .cfg
        .get_fanout_bytes = Some(400_000);
    let rig = &cold.rig;
    let parts = [pattern(26, 300_000), pattern(27, 250_000)];
    let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "multi"),
        &[],
        &[("range", "bytes=100-500099")],
        Vec::new(),
    );
    let front = Rc::clone(&rig.bridge).handle(req.into_request()).await;
    assert_eq!(front.status, 206);
    let RespBody::Fanout(fan) = front.body else {
        panic!("expected a fan-out");
    };
    let first = fan.request(0).unwrap();
    let req = S3Request {
        method: Method::Get,
        raw_target: INTERNAL_TARGET.into(),
        headers: vec![(TOKEN_HEADER.into(), first.token)],
        body: Body::Empty,
    };
    let child = Resp::collect(Rc::clone(&rig.bridge).handle(req).await).await;
    child.expect(200);
    assert_eq!(child.body, parts.concat()[100..400_100]);
    assert!(child.stream_error.is_none());
    for extent in extents {
        assert!(cached(rig, &extent));
        assert_eq!(rig.bridge.cache.gets_under(&extent.id.cache_key()), 2);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_keeps_its_connections_from_extent_to_extent() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [
            pattern(71, 1_000_000),
            pattern(72, 900_000),
            pattern(73, 1_100_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
        assert!(rig.bridge.cache.keys().is_empty());
        let connects = rig.bridge.nntp.connects();

        let resp = get(rig, &cold.signer, "multi", &[]).await;
        resp.expect(200);
        assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
        assert!(resp.body == parts.concat());
        assert_eq!(rig.bridge.nntp.connects(), connects + 2);
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert!(extents.iter().all(|e| cached(rig, e)));
        assert_eq!(rig.bridge.budget.in_use(), 0);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_read_on_demand_keeps_no_connection_between_pieces() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let parts = [
        pattern(71, 1_000_000),
        pattern(72, 900_000),
        pattern(73, 1_100_000),
    ];
    let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
    let connects = rig.bridge.nntp.connects();

    let resp = get(rig, &cold.signer, "multi", &[]).await;
    resp.expect(200);
    assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
    assert!(resp.body == parts.concat());
    assert_eq!(rig.bridge.nntp.connects(), connects + 6);
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert!(extents.iter().all(|e| cached(rig, e)));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_warm_extent_ends_the_connections_of_a_cold_body() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let parts = [
        pattern(74, 1_000_000),
        pattern(75, 100_000),
        pattern(76, 1_000_000),
    ];
    let extents = cold_parts(&cold, "multi", &parts, &[1], &[]).await;
    let connects = rig.bridge.nntp.connects();

    let resp = get(rig, &cold.signer, "multi", &[]).await;
    resp.expect(200);
    assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
    assert!(resp.body == parts.concat());
    assert_eq!(rig.bridge.nntp.connects(), connects + 4);
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert!(cached(rig, &extents[0]) && cached(rig, &extents[2]));
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_holds_one_piece_and_no_connection_while_it_waits() {
    tokio::task::LocalSet::new()
        .run_until(cold_body_waits_for_reader())
        .await;
}

async fn cold_body_waits_for_reader() {
    let cold = cold_rig_on(2, None, Some(local_spawner())).await;
    let rig = &cold.rig;
    let parts = [
        pattern(77, 300_000),
        pattern(78, 200_000),
        pattern(79, 250_000),
    ];
    let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
    let budget = &rig.bridge.budget;
    let settle = |piece_bytes| async move {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if budget.in_use() <= piece_bytes
                    && rig.bridge.nntp.live() == 0
                    && free_slots(rig).await == 2
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cache write, connections, and slots settle before the next pull");
    };
    let open = || {
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "multi"),
            &[],
            &[],
            Vec::new(),
        );
        Rc::clone(&rig.bridge).handle(req.into_request())
    };

    let resp = open().await;
    assert_eq!(resp.status, 200);
    settle(300_000).await;
    assert_eq!(budget.in_use(), 300_000);
    assert!(cached(rig, &extents[0]) && !cached(rig, &extents[1]));
    assert_eq!(rig.bridge.nntp.live(), 0, "no connection sits idle");
    assert_eq!(free_slots(rig).await, 2);
    let RespBody::Stream(mut body) = resp.body else {
        panic!("a GET body is a stream");
    };
    assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
    assert_eq!(budget.in_use(), 0);
    assert!(
        !cached(rig, &extents[1]),
        "nothing is read ahead of the pull"
    );

    assert_eq!(body.next().await.unwrap().unwrap(), parts[1]);
    settle(0).await;
    assert!(cached(rig, &extents[1]) && !cached(rig, &extents[2]));
    assert_eq!(rig.bridge.nntp.live(), 0);

    assert_eq!(body.next().await.unwrap().unwrap(), parts[2]);
    assert!(extents.iter().all(|e| cached(rig, e)));
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(budget.in_use(), 0);
    assert!(body.next().await.is_none());

    for extent in &extents {
        evict(rig, extent).await;
    }
    let resp = open().await;
    let RespBody::Stream(mut body) = resp.body else {
        panic!("a GET body is a stream");
    };
    assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
    drop(body);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(rig.bridge.nntp.live(), 0);
    rig.bridge.clock.advance_secs(60);
    let resp = get(rig, &cold.signer, "multi", &[]).await;
    assert!(resp.expect(200).body == parts.concat());
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_without_room_beside_the_cache_write_reads_one_extent_at_a_time() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
            let rig = &cold.rig;
            let parts = [
                pattern(80, 300_000),
                pattern(81, 300_000),
                pattern(82, 300_000),
                pattern(83, 300_000),
            ];
            let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
            let step = extents
                .iter()
                .map(|e| {
                    velmora_bridge::fetch::cold_step_bytes(
                        e.cipher_size,
                        rig.bridge.cfg.cold_sockets,
                    )
                })
                .max()
                .unwrap();
            let budget = &rig.bridge.budget;
            let held = budget.try_charge(budget.capacity() - step).unwrap();
            let third_requested = track_extent_reads(rig, &extents[2], None).await;
            let cache = &rig.bridge.cache;
            *cache.hold_put_prefix.borrow_mut() = Some(extents[1].id.cache_key());
            let mut body = open_cold_stream(&cold, None).await;
            assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
            eventually("the second fill is held", || cache.held.get()).await;
            assert_eq!(third_requested.get(), 0);
            *cache.hold_put_prefix.borrow_mut() = None;
            for part in &parts[1..] {
                assert_eq!(&body.next().await.unwrap().unwrap(), part);
            }
            assert!(body.next().await.is_none());
            assert_eq!(third_requested.get(), 1);
            assert!(extents.iter().all(|e| cached(rig, e)));
            drop(held);
            assert_eq!(budget.in_use(), 0);
            assert_eq!(rig.bridge.nntp.live(), 0);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_prefetched_fill_overlaps_the_following_fetch_when_the_reader_is_ready() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
            let rig = &cold.rig;
            let parts = [
                pattern(100, 300_000),
                pattern(101, 300_000),
                pattern(102, 300_000),
                pattern(103, 300_000),
            ];
            let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
            for extent in &extents {
                count_copies(rig, extent, false, false).await;
            }
            let third_requested = track_extent_reads(rig, &extents[2], None).await;
            let cache = &rig.bridge.cache;
            *cache.hold_put_prefix.borrow_mut() = Some(extents[1].id.cache_key());
            let puts = cache.puts.borrow().len();
            let previous: Vec<_> = extents.iter().map(|extent| r2_ops(rig, extent)).collect();

            let mut body = open_cold_stream(&cold, None).await;
            assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
            eventually("the second fill is held", || cache.held.get()).await;
            assert_eq!(third_requested.get(), 0, "the reader is still busy");
            let expect_overlap = async {
                eventually("the third extent is fetched beside the second fill", || {
                    third_requested.get() > 0
                })
                .await;
                assert!(!cached(rig, &extents[1]));
                assert!(!cached(rig, &extents[2]));
                *cache.hold_put_prefix.borrow_mut() = None;
            };
            let read_rest = async {
                for part in &parts[1..] {
                    assert_eq!(&body.next().await.unwrap().unwrap(), part);
                }
                assert!(body.next().await.is_none());
            };
            futures_util::future::join(read_rest, expect_overlap).await;
            assert_eq!(third_requested.get(), 1);
            assert_eq!(cache.puts.borrow().len(), puts + extents.len());
            for (extent, (cache_before, safety_before, _)) in extents.iter().zip(previous) {
                let (cache_after, safety_after, _) = r2_ops(rig, extent);
                assert_eq!(
                    (cache_after, safety_after),
                    (cache_before + 1, safety_before)
                );
            }
            assert_eq!(rig.bridge.budget.in_use(), 0);
            assert_eq!(rig.bridge.nntp.live(), 0);
        })
        .await;
}

async fn track_extent_reads(
    rig: &Rig<TcpConnector>,
    extent: &ExtentRow,
    release_first: Option<Rc<tokio::sync::Notify>>,
) -> Rc<Cell<u32>> {
    let plan = rig.bridge.catalog.stored_plan(&extent.id).await.unwrap();
    assert_eq!(plan.rows.len(), 1);
    let message_id = plan.rows[0].message_id.trim_matches(['<', '>']).to_owned();
    let reads = Rc::new(Cell::new(0));
    nntp_support::before_body({
        let reads = Rc::clone(&reads);
        move |_, id| {
            if id.trim_matches(['<', '>']) != message_id {
                return None;
            }
            reads.set(reads.get() + 1);
            let release = release_first.as_ref().filter(|_| reads.get() == 1)?;
            let release = Rc::clone(release);
            Some(Box::pin(async move { release.notified().await }))
        }
    });
    reads
}

async fn open_cold_stream(
    cold: &Cold,
    hit_flush: Option<Spawner>,
) -> impl futures_util::Stream<Item = Result<Vec<u8>>> + Unpin {
    let rig = &cold.rig;
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "multi"),
        &[],
        &[],
        Vec::new(),
    );
    let response = Rc::clone(&rig.bridge)
        .handle_observed_with_background(req.into_request(), &mut Default::default(), hit_flush)
        .await;
    assert_eq!(response.status, 200);
    let RespBody::Stream(body) = response.body else {
        panic!("a GET body is a stream");
    };
    body
}

#[tokio::test(flavor = "current_thread")]
async fn adjacent_pieces_of_the_same_extent_share_one_cold_fetch() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
            let rig = &cold.rig;
            let parts = [
                pattern(104, 300_000),
                pattern(105, 300_000),
                pattern(106, 300_000),
            ];
            let extents = cold_parts(&cold, "multi", &parts, &[0], &[]).await;
            count_copies(rig, &extents[0], false, true).await;
            count_copies(rig, &extents[1], false, false).await;
            rig.bridge
                .catalog
                .sql
                .inner
                .fixture_exec(
                    "UPDATE generation_extents SET extent_id = ?1 WHERE extent_id = ?2",
                    &[
                        SqlValue::Text(extents[1].id.as_str().into()),
                        SqlValue::Text(extents[2].id.as_str().into()),
                    ],
                )
                .await
                .unwrap();
            let reads = track_extent_reads(rig, &extents[1], None).await;
            let cache = &rig.bridge.cache;
            *cache.hold_put_prefix.borrow_mut() = Some(extents[1].id.cache_key());
            let mut body = open_cold_stream(&cold, None).await;
            assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
            eventually("the shared extent is being filled", || cache.held.get()).await;
            *cache.hold_put_prefix.borrow_mut() = None;
            assert_eq!(body.next().await.unwrap().unwrap(), parts[1]);
            assert_eq!(body.next().await.unwrap().unwrap(), parts[1]);
            assert!(body.next().await.is_none());
            assert_eq!(reads.get(), 1);
            assert_eq!(rig.bridge.budget.in_use(), 0);
            assert_eq!(rig.bridge.nntp.live(), 0);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_completed_read_ahead_is_cached_on_a_client_stall() {
    prefetch_survives_current_interruption(true, ReadAheadOrder::FetchFirst).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_completed_read_ahead_is_kept_when_the_current_fill_recovers() {
    prefetch_survives_current_interruption(false, ReadAheadOrder::FetchFirst).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_in_progress_read_ahead_is_cached_on_a_client_stall() {
    prefetch_survives_current_interruption(true, ReadAheadOrder::CurrentFirst).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_in_progress_read_ahead_is_kept_when_the_current_fill_recovers() {
    prefetch_survives_current_interruption(false, ReadAheadOrder::CurrentFirst).await;
}

enum ReadAheadOrder {
    FetchFirst,
    CurrentFirst,
}

async fn prefetch_survives_current_interruption(stall: bool, order: ReadAheadOrder) {
    tokio::task::LocalSet::new()
        .run_until(async {
            let expire = Rc::new(tokio::sync::Notify::new());
            let expired = Rc::new(Cell::new(false));
            let real = real_sleeper();
            let sleeper: Sleeper = {
                let expire = Rc::clone(&expire);
                let expired = Rc::clone(&expired);
                Rc::new(move |ms| {
                    if ms == PIECE_WAIT_MS {
                        let expire = Rc::clone(&expire);
                        let expired = Rc::clone(&expired);
                        Box::pin(async move {
                            expire.notified().await;
                            expired.set(true);
                        })
                    } else {
                        real(ms)
                    }
                })
            };
            let mut cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
            Rc::get_mut(&mut cold.rig.bridge).unwrap().cfg.hot_ctl.mode =
                velmora_bridge::config::HotCtlMode::Shadow;
            let hit_flushes = Rc::new(Cell::new(0));
            let hit_flush: Spawner = {
                let hit_flushes = Rc::clone(&hit_flushes);
                Rc::new(move |_| hit_flushes.set(hit_flushes.get() + 1))
            };
            let rig = &cold.rig;
            let parts = [
                pattern(67, 300_000),
                pattern(68, 300_000),
                pattern(69, 300_000),
                pattern(70, 300_000),
            ];
            let extents = cold_parts(&cold, "multi", &parts, &[0, 1], &[]).await;
            count_copies(rig, &extents[0], false, true).await;
            for extent in &extents[1..] {
                count_copies(rig, extent, false, false).await;
            }
            let release_fetch = matches!(order, ReadAheadOrder::CurrentFirst)
                .then(|| Rc::new(tokio::sync::Notify::new()));
            let third_reads = track_extent_reads(rig, &extents[2], release_fetch.clone()).await;
            let cache = &rig.bridge.cache;
            let second_key = extents[1].id.cache_key();
            let budget = &rig.bridge.budget;
            *cache.hold_put_prefix.borrow_mut() = Some(second_key);
            let mut body = open_cold_stream(&cold, Some(hit_flush)).await;
            assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
            assert_eq!(hit_flushes.get(), 1, "the first piece is a warm hit");
            let current_charge = 2 * extents[1].cipher_size;
            let next_fill_charge = 2 * extents[2].cipher_size;
            eventually(
                "the second PUT is held and the third fetch has started",
                || {
                    cache.held.get()
                        && third_reads.get() == 1
                        && (release_fetch.is_some()
                            || budget.in_use() == current_charge + next_fill_charge)
                },
            )
            .await;
            let next_charge = budget.in_use() - current_charge;
            assert!(!cached(rig, &extents[2]));
            let (_, safety_before, _) = r2_ops(rig, &extents[1]);
            if !stall {
                cache.fail_next_get.set(true);
            }
            *cache.hold_put_prefix.borrow_mut() = None;
            if stall {
                eventually("the second piece waits for the reader", || {
                    budget.in_use() == parts[1].len() as u64 + next_charge
                })
                .await;
                expire.notify_one();
                eventually("the reader's deadline expires", || expired.get()).await;
            }
            if let Some(release_fetch) = release_fetch {
                if !stall {
                    eventually("the second readback has failed", || {
                        !cache.fail_next_get.get()
                    })
                    .await;
                }
                release_fetch.notify_one();
            }
            if stall {
                eventually("the third fill settles and releases its charge", || {
                    cached(rig, &extents[2]) && budget.in_use() == 0 && rig.bridge.nntp.live() == 0
                })
                .await;
                rig.bridge.clock.advance_secs(16 * 60);
            }
            for part in &parts[1..] {
                assert_eq!(&body.next().await.unwrap().unwrap(), part);
            }
            assert!(body.next().await.is_none());
            assert_eq!(hit_flushes.get(), 1, "the cold fills count only as misses");
            if !stall {
                assert_eq!(r2_ops(rig, &extents[1]).1, safety_before + 1);
            }
            assert_eq!(third_reads.get(), 1);
            assert_eq!(budget.in_use(), 0);
            assert_eq!(rig.bridge.nntp.live(), 0);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_that_fails_leaves_the_cache_what_it_read_and_no_connection() {
    thread_local! {
        static BODY_ERRORS: RefCell<Vec<Point>> = const { RefCell::new(Vec::new()) };
    }

    fn record(point: &Point) {
        if point.index == "get.body_error.v1" {
            BODY_ERRORS.with_borrow_mut(|points| points.push(point.clone()));
        }
    }

    let cold = cold_rig().await;
    let rig = &cold.rig;
    let parts = [
        pattern(83, 300_000),
        pattern(84, 300_000),
        pattern(85, 300_000),
    ];
    let extents = cold_parts(&cold, "multi", &parts, &[], &[1]).await;

    download::set_sink(Some(record));
    let resp = get_range(rig, &cold.signer, "multi", "bytes=0-699999").await;
    let before_body = get_range(rig, &cold.signer, "multi", "bytes=300000-599999").await;
    download::set_sink(None);
    assert_eq!(resp.status, 206);
    assert!(
        resp.stream_error.is_some(),
        "the stream must end in an error"
    );
    assert!(resp.body == parts[0], "only verified bytes were sent");
    assert!(cached(rig, &extents[0]));
    assert!(!cached(rig, &extents[1]) && !cached(rig, &extents[2]));
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(rig.bridge.budget.in_use(), 0);
    assert_eq!(before_body.status, 503);
    let points = BODY_ERRORS.take();
    assert_eq!(points.len(), 1);
    assert_eq!(
        points[0].analytics_blobs().collect::<Vec<_>>(),
        ["get.body_error.v1", "front", "r2", "Unavailable", "-"]
    );
}

fn local_spawner() -> Spawner {
    Rc::new(|task| {
        tokio::task::spawn_local(task);
    })
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_produced_by_a_task_is_the_same_body() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let cold = cold_rig_on(2, None, Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [
            pattern(91, 1_000_000),
            pattern(92, 900_000),
            pattern(93, 1_100_000),
            pattern(94, 300_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[2], &[]).await;

        let resp = get(rig, &cold.signer, "multi", &[]).await;
        resp.expect(200);
        assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
        assert!(resp.body == parts.concat());
        for (i, extent) in extents.iter().enumerate() {
            assert!(i == 2 || cached(rig, extent));
        }
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert_eq!(rig.bridge.budget.in_use(), 0);

        for extent in &extents {
            evict(rig, extent).await;
        }
        let resp = get_range(rig, &cold.signer, "multi", "bytes=999990-1900009").await;
        resp.expect(206);
        assert!(resp.body == parts.concat()[999_990..1_900_010]);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_produced_by_a_task_stops_with_its_reader() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [
            pattern(95, 300_000),
            pattern(96, 300_000),
            pattern(97, 300_000),
            pattern(98, 300_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "multi"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        for _ in 0..200 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            if cached(rig, &extents[1]) {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(cached(rig, &extents[0]) && cached(rig, &extents[1]));
        assert!(!cached(rig, &extents[2]), "one piece ahead, not two");
        assert_eq!(
            rig.bridge.budget.in_use(),
            parts[1].len() as u64,
            "the piece that waits is charged"
        );
        drop(body);
        assert_eq!(rig.bridge.budget.in_use(), 0);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!cached(rig, &extents[2]) && !cached(rig, &extents[3]));
    };
    local.run_until(test).await;
}

async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..400 {
        if done() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_piece_that_waits_too_long_is_taken_back_and_produced_again() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let sleeper = timed_sleeper(|ms| match ms == PIECE_WAIT_MS {
            true => 20,
            false => ms.into(),
        });
        let mut cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
        Rc::get_mut(&mut cold.rig.bridge).unwrap().cfg.hot_ctl.mode =
            velmora_bridge::config::HotCtlMode::Shadow;
        let hit_flushes = Rc::new(RefCell::new(Vec::new()));
        let flush: Spawner = {
            let hit_flushes = Rc::clone(&hit_flushes);
            Rc::new(move |work| hit_flushes.borrow_mut().push(work))
        };
        let rig = &cold.rig;
        let parts = [
            pattern(101, 300_000),
            pattern(102, 300_000),
            pattern(103, 300_000),
            pattern(104, 300_000),
            pattern(111, 300_000),
            pattern(112, 300_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "multi"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge)
            .handle_observed_with_background(
                req.into_request(),
                &mut Default::default(),
                Some(flush),
            )
            .await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        let mut next = 0;
        for (ahead, held) in [(1, parts[0].len() as u64), (3, 0)] {
            eventually("the piece is taken back", || {
                cached(rig, &extents[ahead])
                    && rig.bridge.budget.in_use() == held
                    && rig.bridge.nntp.live() == 0
            })
            .await;
            assert_eq!(free_slots(rig).await, 2);
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            assert_eq!(rig.bridge.budget.in_use(), held);
            assert!(
                !cached(rig, &extents[ahead + 1]),
                "nothing is read for a reader that is away"
            );
            while next <= ahead {
                assert!(body.next().await.unwrap().unwrap() == parts[next]);
                next += 1;
            }
            assert!(body.next().await.unwrap().unwrap() == parts[next]);
            next += 1;
        }
        for part in &parts[next..] {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        assert!(body.next().await.is_none());
        assert!(extents.iter().all(|e| cached(rig, e)));
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert_eq!(rig.bridge.budget.in_use(), 0);
        let flushed = std::mem::take(&mut *hit_flushes.borrow_mut());
        for work in flushed {
            work.await;
        }
        let cat = &rig.bridge.catalog;
        let counted = velmora_bridge::testkit::take_hot_counters();
        cat.hot_counters_add(&counted).await.unwrap();
        assert_eq!(
            cat.hot_ctl_load(&[velmora_bridge::hotctl::HIT_KEY])
                .await
                .unwrap(),
            vec![None]
        );
        let missed: i64 = cat
            .hot_ctl_load(&velmora_bridge::hotctl::MISS_KEYS)
            .await
            .unwrap()
            .into_iter()
            .flatten()
            .sum();
        assert_eq!(
            missed as u64,
            extents.iter().map(|x| x.cipher_size).sum::<u64>()
        );
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_slow_reader_gets_each_piece_when_it_asks_until_it_is_quick_again() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let sleeper = timed_sleeper(|ms| match ms == PIECE_WAIT_MS {
            true => 20,
            false => ms.into(),
        });
        let cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [
            pattern(113, 300_000),
            pattern(114, 300_000),
            pattern(115, 300_000),
            pattern(116, 300_000),
            pattern(117, 300_000),
            pattern(118, 300_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "multi"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        eventually("the second piece is taken back", || {
            cached(rig, &extents[1])
                && rig.bridge.budget.in_use() == parts[0].len() as u64
                && rig.bridge.nntp.live() == 0
        })
        .await;
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        assert!(body.next().await.unwrap().unwrap() == parts[1]);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(!cached(rig, &extents[2]), "nothing is made ahead");
        assert_eq!(rig.bridge.budget.in_use(), 0);
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert!(body.next().await.unwrap().unwrap() == parts[2]);
        assert!(body.next().await.unwrap().unwrap() == parts[3]);
        eventually("the next piece is made ahead", || cached(rig, &extents[4])).await;
        assert!(body.next().await.unwrap().unwrap() == parts[4]);
        assert!(body.next().await.unwrap().unwrap() == parts[5]);
        assert!(body.next().await.is_none());
        assert!(extents.iter().all(|e| cached(rig, e)));
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert_eq!(rig.bridge.budget.in_use(), 0);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_body_ahead_of_its_reader_lets_a_waiting_request_have_its_room() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let real = real_sleeper();
        let sleeper: Sleeper = Rc::new(move |ms| match ms {
            CHARGE_POLL_MS => Box::pin(tokio::time::sleep(std::time::Duration::from_millis(100))),
            _ => real(ms),
        });
        let cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts: Vec<Vec<u8>> = (0..8u8).map(|n| pattern(120 + n, 300_000)).collect();
        let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let extents = commit_parts(rig, &cold.signer, &cold.bucket, "warm", &slices).await;
        let cipher = extents.iter().map(|e| e.cipher_size).max().unwrap();
        let budget = &rig.bridge.budget;
        let room = cipher + 650_000;
        let other = budget.try_charge(budget.capacity() - room).unwrap();
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "warm"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        eventually("a piece is made ahead", || {
            budget.in_use() == other.bytes() + 600_000
        })
        .await;
        let served = Rc::new(Cell::new(false));
        let (bridge, slot) = (Rc::clone(&rig.bridge), Rc::clone(&served));
        tokio::task::spawn_local(async move {
            let charge = bridge.budget.charge(room - 100_000).await.unwrap();
            assert_eq!(charge.bytes(), room - 100_000);
            slot.set(true);
        });
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        assert!(!served.get());
        for part in &parts[..7] {
            assert!(body.next().await.unwrap().unwrap() == *part);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(served.get(), "served before the body ended");
        assert!(body.next().await.unwrap().unwrap() == parts[7]);
        assert!(body.next().await.is_none());
        assert_eq!(budget.in_use(), other.bytes());
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_small_body_does_not_wait_for_a_large_request_that_waits() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let cold = cold_rig_on(2, Some(real_sleeper()), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts: Vec<Vec<u8>> = (0..6u8).map(|n| pattern(130 + n, 1_000)).collect();
        let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        commit_parts(rig, &cold.signer, &cold.bucket, "small", &slices).await;
        let budget = &rig.bridge.budget;
        let other = budget.try_charge(200_000).unwrap();
        let large = budget.capacity() - 100_000;
        let served = Rc::new(Cell::new(false));
        let (bridge, slot) = (Rc::clone(&rig.bridge), Rc::clone(&served));
        let waiting = tokio::task::spawn_local(async move {
            let charge = bridge.budget.charge(large).await;
            slot.set(true);
            charge
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let began = std::time::Instant::now();
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "small"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        for part in &parts {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        assert!(body.next().await.is_none());
        assert!(began.elapsed() < std::time::Duration::from_secs(2));
        assert!(!served.get(), "the large request still waits");
        drop(other);
        assert_eq!(waiting.await.unwrap().unwrap().bytes(), large);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_body_that_has_begun_waits_longer_for_room() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let looks = Rc::new(Cell::new(0u32));
        let taken: Rc<RefCell<Option<Charge>>> = Rc::default();
        let real = real_sleeper();
        let (n, slot) = (Rc::clone(&looks), Rc::clone(&taken));
        let sleeper: Sleeper = Rc::new(move |ms| {
            if ms == CHARGE_POLL_MS {
                n.set(n.get() + 1);
                if n.get() == 300 {
                    slot.borrow_mut().take();
                }
            }
            real(ms)
        });
        let cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts: Vec<Vec<u8>> = (0..3u8).map(|n| pattern(140 + n, 300_000)).collect();
        let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        commit_parts(rig, &cold.signer, &cold.bucket, "begun", &slices).await;
        let budget = &rig.bridge.budget;
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "begun"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        eventually("a piece is made ahead", || budget.in_use() == 600_000).await;
        *taken.borrow_mut() = budget.try_charge(budget.capacity() - 600_000);
        assert!(taken.borrow().is_some());
        looks.set(0);
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        assert!(body.next().await.unwrap().unwrap() == parts[1]);
        assert!(body.next().await.unwrap().unwrap() == parts[2]);
        assert!(looks.get() >= 300, "it waited: {}", looks.get());
        assert!(body.next().await.is_none());
        assert_eq!(budget.in_use(), 0);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_that_has_sent_nothing_waits_for_room_once() {
    let looks = Rc::new(Cell::new(0u32));
    let real = real_sleeper();
    let n = Rc::clone(&looks);
    let sleeper: Sleeper = Rc::new(move |ms| {
        if ms == CHARGE_POLL_MS {
            n.set(n.get() + 1);
        }
        real(ms)
    });
    let cold = cold_rig_with(2, Some(sleeper)).await;
    let rig = &cold.rig;
    let body = pattern(150, 300_000);
    rig.put(&cold.signer, BUCKET, "k", &body).await.expect(200);
    let budget = &rig.bridge.budget;
    let held = budget.try_charge(budget.capacity()).unwrap();
    looks.set(0);
    let resp = get(rig, &cold.signer, "k", &[]).await;
    resp.expect_error(503, "SlowDown");
    let once = CHARGE_WAIT_MS / CHARGE_POLL_MS;
    assert!(
        (once..=once + 9).contains(&looks.get()),
        "it looked {} times",
        looks.get()
    );
    drop(held);
    assert!(get(rig, &cold.signer, "k", &[]).await.expect(200).body == body);
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_that_waits_for_a_slot_gets_its_room_beside_a_body_ahead_of_its_reader() {
    read_beside_warm_body(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_that_waits_for_a_slot_finishes_while_the_warm_reader_stalls() {
    read_beside_warm_body(true).await;
}

async fn read_beside_warm_body(stall: bool) {
    use futures_util::FutureExt;

    let local = tokio::task::LocalSet::new();
    let test = async {
        let charge_polls = Rc::new(tokio::sync::Notify::new());
        let end_backoff = Rc::new(tokio::sync::Notify::new());
        let backoffs = Rc::new(Cell::new(0u32));
        let real = real_sleeper();
        let sleeper: Sleeper = {
            let (charge_polls, end_backoff) = (Rc::clone(&charge_polls), Rc::clone(&end_backoff));
            let backoffs = Rc::clone(&backoffs);
            Rc::new(move |ms| {
                let wake = if ms == CHARGE_POLL_MS {
                    Rc::clone(&charge_polls)
                } else if cold_get_backoff(ms) {
                    backoffs.set(backoffs.get() + 1);
                    Rc::clone(&end_backoff)
                } else {
                    return real(ms);
                };
                Box::pin(async move { wake.notified().await })
            })
        };
        let cold = cold_rig_on(4, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts: Vec<Vec<u8>> = (0..32u8).map(|n| pattern(160 + n, 100_000)).collect();
        let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let extents = commit_parts(rig, &cold.signer, &cold.bucket, "warm", &slices).await;
        let cipher = extents.iter().map(|e| e.cipher_size).max().unwrap();
        let lone = pattern(159, 200_000);
        let extent = cold.put_and_post("cold.bin", &lone).await;
        evict(rig, &extent).await;
        let held = hold_all_slots(rig).await;
        let budget = &rig.bridge.budget;
        let need =
            velmora_bridge::fetch::cold_step_bytes(extent.cipher_size, rig.bridge.cfg.cold_sockets);
        let room = need + 50_000;
        assert!(room >= cipher + 250_000, "room {room}, cipher {cipher}");
        let other = budget.try_charge(budget.capacity() - room).unwrap();
        let sign = |key: &str| {
            cold.signer.sign(
                rig.now(),
                Method::Get,
                &path(BUCKET, key),
                &[],
                &[],
                Vec::new(),
            )
        };
        let resp = Rc::clone(&rig.bridge)
            .handle(sign("warm").into_request())
            .await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        eventually("a piece is made ahead", || {
            budget.in_use() == other.bytes() + 200_000
        })
        .await;
        let (bridge, req) = (Rc::clone(&rig.bridge), sign("cold.bin"));
        let read = tokio::task::spawn_local(async move {
            let resp = bridge.handle(req.into_request()).await;
            assert_eq!(resp.status, 200);
            let RespBody::Stream(mut body) = resp.body else {
                panic!("a GET body is a stream");
            };
            let mut all = Vec::new();
            while let Some(chunk) = body.next().await {
                all.extend_from_slice(&chunk.unwrap());
            }
            all
        });

        eventually("the cold read waits for room", || budget.waiting() == 1).await;
        for part in &parts[..2] {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        if !stall {
            // Ask for the next piece so the warm body competes even without read-ahead.
            assert!(body.next().now_or_never().is_none());
            eventually("the warm body queues behind the cold read", || {
                budget.waiting() == 2 && budget.in_use() == other.bytes()
            })
            .await;
        }
        charge_polls.notify_waiters();
        eventually("the cold read waits for a slot", || backoffs.get() == 1).await;
        for permit in held {
            rig.bridge.catalog.release_permit(&permit).await.unwrap();
        }

        charge_polls.notify_waiters();
        if stall {
            eventually("the warm charge poll is over", || budget.waiting() == 0).await;
            end_backoff.notify_one();
            eventually("the cold read finishes first", || read.is_finished()).await;
            assert!(read.await.unwrap() == lone);
            for part in &parts[2..4] {
                assert!(body.next().await.unwrap().unwrap() == *part);
            }
            eventually("warm read-ahead resumes", || {
                budget.in_use() == other.bytes() + 100_000
            })
            .await;
            for part in &parts[4..] {
                assert!(body.next().await.unwrap().unwrap() == *part);
            }
            assert!(body.next().await.is_none());
            assert_eq!(budget.in_use(), other.bytes());
            assert_eq!(budget.waiting(), 0);
            return;
        }
        assert!(body.next().await.unwrap().unwrap() == parts[2]);
        assert!(body.next().now_or_never().is_none());
        eventually("the fourth warm piece holds room", || {
            budget.in_use() == other.bytes() + 100_000
        })
        .await;
        end_backoff.notify_one();
        eventually("the cold read queues behind the fourth piece", || {
            backoffs.get() == 1 && budget.waiting() == 1
        })
        .await;
        assert_eq!(budget.in_use(), other.bytes() + 100_000);
        assert!(body.next().await.unwrap().unwrap() == parts[3]);
        assert!(body.next().now_or_never().is_none());
        eventually("the next warm piece yields to the cold read", || {
            budget.waiting() == 2 && budget.in_use() == other.bytes()
        })
        .await;

        charge_polls.notify_waiters();
        eventually("the cold read finishes after four pieces", || {
            read.is_finished()
        })
        .await;
        assert!(read.await.unwrap() == lone);
        charge_polls.notify_waiters();
        for part in &parts[4..] {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        assert!(body.next().await.is_none());
        assert_eq!(budget.in_use(), other.bytes());
        assert_eq!(budget.waiting(), 0);
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), local.run_until(test))
        .await
        .expect("the concurrent warm and cold reads finish within ten seconds");
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_read_waiting_only_for_a_slot_finishes_while_the_warm_reader_stalls() {
    slot_backoff_beside_warm_body(WarmReader::Stalled).await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelling_a_slot_backoff_lets_the_warm_body_read_ahead() {
    slot_backoff_beside_warm_body(WarmReader::CancelCold).await;
}

#[tokio::test(flavor = "current_thread")]
async fn queued_warm_read_ahead_yields_when_a_slot_waiter_can_fit_again() {
    slot_backoff_beside_warm_body(WarmReader::Queued).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_queued_warm_piece_can_be_requested_during_slot_backoff() {
    slot_backoff_beside_warm_body(WarmReader::Requested).await;
}

#[tokio::test(flavor = "current_thread")]
async fn queued_warm_read_ahead_runs_when_its_working_buffer_fits_exactly() {
    slot_backoff_beside_warm_body(WarmReader::ExactFit).await;
}

#[tokio::test(flavor = "current_thread")]
async fn slow_warm_storage_yields_when_only_the_plaintext_fits_during_slot_backoff() {
    slot_backoff_beside_warm_body(WarmReader::SlowStore).await;
    slot_backoff_beside_warm_body(WarmReader::QueuedSlowStore).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_warm_piece_prefetched_beside_a_cold_fill_yields_to_a_slot_waiter() {
    slot_backoff_beside_warm_body(WarmReader::Prefetch).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_warm_fallback_after_a_failed_fill_yields_to_a_slot_waiter() {
    slot_backoff_beside_warm_body(WarmReader::Recover).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WarmReader {
    Stalled,
    CancelCold,
    Queued,
    Requested,
    ExactFit,
    SlowStore,
    QueuedSlowStore,
    Prefetch,
    Recover,
}

#[tokio::test(flavor = "current_thread")]
async fn queued_cache_hit_yields_to_a_slot_waiter() {
    run_slot_backoff(WarmReader::Queued, QueuedPiece::Filled).await;
}

#[tokio::test(flavor = "current_thread")]
async fn queued_cache_hit_serves_reader_demand_during_slot_backoff() {
    run_slot_backoff(WarmReader::Requested, QueuedPiece::Filled).await;
}

#[tokio::test(flavor = "current_thread")]
async fn queued_cache_hit_runs_ahead_when_the_warm_buffer_fits_exactly() {
    run_slot_backoff(WarmReader::ExactFit, QueuedPiece::Filled).await;
}

#[tokio::test(flavor = "current_thread")]
async fn queued_cache_miss_defers_the_provider_read_until_demand() {
    run_slot_backoff(WarmReader::Queued, QueuedPiece::Missing).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QueuedPiece {
    Warm,
    Filled,
    Missing,
}

async fn slot_backoff_beside_warm_body(reader: WarmReader) {
    run_slot_backoff(reader, QueuedPiece::Warm).await;
}

async fn run_slot_backoff(reader: WarmReader, piece: QueuedPiece) {
    use futures_util::future::{select, Either};
    use futures_util::FutureExt;
    use tokio::sync::oneshot;

    let test = async {
        let (started, backoff) = oneshot::channel();
        let (resume, pause) = oneshot::channel();
        let (mut first_piece, timer) = oneshot::channel::<()>();
        let (poll, wait) = oneshot::channel();
        let first_poll = Cell::new(Some(wait));
        let slot = Cell::new(Some((started, pause)));
        let first_timer = Cell::new(Some(timer));
        let real = real_sleeper();
        let sleeper: Sleeper = Rc::new(move |ms| {
            if ms == CHARGE_POLL_MS {
                if let Some(wait) = first_poll.take() {
                    return Box::pin(async move { wait.await.unwrap() });
                }
            }
            if cold_get_backoff(ms) {
                return match slot.take() {
                    Some((started, pause)) => Box::pin(async move {
                        started.send(()).unwrap();
                        pause.await.unwrap();
                    }),
                    None => Box::pin(async {}),
                };
            }
            if ms == PIECE_WAIT_MS {
                if let Some(timer) = first_timer.take() {
                    return Box::pin(async move { timer.await.unwrap() });
                }
            }
            real(ms)
        });
        let cold = cold_rig_on(4, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts: Vec<_> = (0..5).map(|n| pattern(160 + n, 100_000)).collect();
        let slices: Vec<_> = parts.iter().map(Vec::as_slice).collect();
        let extents = commit_parts(rig, &cold.signer, &cold.bucket, "multi", &slices).await;
        let second = &extents[1];
        if piece != QueuedPiece::Warm {
            cold.post(second.generation_id.as_ref().unwrap(), second)
                .await;
            count_copies(rig, second, false, false).await;
        }
        if matches!(reader, WarmReader::Prefetch | WarmReader::Recover) {
            let i = usize::from(reader == WarmReader::Recover);
            let fetch = &extents[i];
            cold.post(fetch.generation_id.as_ref().unwrap(), fetch)
                .await;
            count_copies(rig, fetch, false, false).await;
            if reader == WarmReader::Recover {
                *rig.bridge.cache.hold_put_prefix.borrow_mut() = Some(fetch.id.cache_key());
            }
        }
        // Allow both working sets through the usual prefetch size check.
        let size = if reader == WarmReader::Prefetch {
            300_000
        } else {
            200_000
        };
        let lone = pattern(159, size);
        let extent = cold.put_and_post("cold.bin", &lone).await;
        evict(rig, &extent).await;
        let held = hold_all_slots(rig).await;
        let budget = &rig.bridge.budget;
        let need =
            velmora_bridge::fetch::cold_step_bytes(extent.cipher_size, rig.bridge.cfg.cold_sockets);
        let spare = match reader {
            WarmReader::ExactFit => {
                100_000
                    + velmora_bridge::crypto::cipher_span(100_000, 0, 100_000)
                        .unwrap()
                        .len
            }
            WarmReader::SlowStore | WarmReader::QueuedSlowStore | WarmReader::Recover => 100_000,
            _ => 50_000,
        };
        let room = need + spare;
        let other = budget.try_charge(budget.capacity() - room).unwrap();
        let waits = budget.pressure().request_waits;
        let read = Box::pin(get(rig, &cold.signer, "cold.bin", &[]));
        let Either::Right((Ok(()), read)) = select(read, backoff).await else {
            panic!("the cold read did not wait for a slot");
        };
        assert_eq!(budget.pressure().request_waits, waits);
        assert_eq!(budget.waiting(), 0);
        assert_eq!(budget.in_use(), other.bytes());
        assert!(budget.try_charge_in_turn(100_000).is_some());
        let charge = budget.charge_in_turn(100_000).now_or_never();
        drop(charge.unwrap().unwrap());

        let mut held = held;
        if matches!(reader, WarmReader::Prefetch | WarmReader::Recover) {
            for permit in held.drain(..) {
                rig.bridge.catalog.release_permit(&permit).await.unwrap();
            }
        }
        let cache_gets = || rig.bridge.cache.gets_under(&second.id.cache_key());
        let before = cache_gets();
        let connects = rig.bridge.nntp.connects();
        let mut body = open_cold_stream(&cold, None).await;
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        if reader == WarmReader::Recover {
            let cache = &rig.bridge.cache;
            eventually("the speculative fill starts", || cache.held.get()).await;
            rig.bridge.safety.get_delay_ms.set(5_000);
            cache.fail_next_get.set(true);
            *cache.hold_put_prefix.borrow_mut() = None;
            eventually("the readback fails and the provider closes", || {
                !cache.fail_next_get.get() && rig.bridge.nntp.live() == 0
            })
            .await;
        }
        if matches!(reader, WarmReader::SlowStore | WarmReader::QueuedSlowStore) {
            // A speculative GET that starts now would still hold its
            // ciphertext buffer when the cold read retries.
            rig.bridge.safety.get_delay_ms.set(5_000);
        }
        let queued = matches!(
            reader,
            WarmReader::Queued
                | WarmReader::Requested
                | WarmReader::ExactFit
                | WarmReader::QueuedSlowStore
        );
        if queued {
            // Before the relay runs again, leave too little for either read.
            let pressure = budget.try_charge(room - 150_000).unwrap();
            eventually("warm read-ahead queues", || budget.waiting() == 1).await;
            if reader == WarmReader::Requested {
                assert!(body.next().now_or_never().is_none());
            }
            if piece == QueuedPiece::Filled {
                warm_cache(rig, &cold.bucket, second).await;
                count_copies(rig, second, true, false).await;
            }
            drop(pressure);
        }
        // The relay drops the send timer when it takes up the next piece.
        first_piece.closed().await;
        for permit in held {
            rig.bridge.catalog.release_permit(&permit).await.unwrap();
        }
        if queued {
            poll.send(()).unwrap();
            eventually("warm charge leaves the queue", || budget.waiting() == 0).await;
        }
        let mut next = 1;
        if reader == WarmReader::Requested {
            // Demand must be served even while the cold retry is paused.
            assert!(body.next().await.unwrap().unwrap() == parts[1]);
            next += 1;
        }
        if reader == WarmReader::ExactFit {
            eventually("the warm piece fits beside the cold read", || {
                budget.in_use() == other.bytes() + 100_000
            })
            .await;
        }
        rig.bridge.safety.get_delay_ms.set(0);
        let ahead = budget.in_use() - other.bytes();
        let gets_at_retry = cache_gets() - before;
        if piece != QueuedPiece::Warm {
            assert_eq!(rig.bridge.nntp.connects(), connects);
        }
        if reader == WarmReader::CancelCold {
            assert_eq!(ahead, 0);
            drop(read);
        } else {
            // The cold read could eventually get a 200 by waiting for the
            // warm piece to expire. It must already fit when the slots free up.
            assert!(ahead <= spare, "warm relay held {ahead} bytes at retry");
            resume.send(()).unwrap();
            let resp = read.await;
            assert_eq!(resp.status, 200, "warm relay held {ahead} bytes at retry");
            assert!(resp.body == lone);
        }
        if piece != QueuedPiece::Warm {
            assert_eq!(
                gets_at_retry,
                if reader == WarmReader::Queued { 0 } else { 1 }
            );
        }
        // After yielding to the cold read, the relay serves one piece on
        // demand and sees the next request before it runs ahead again.
        for part in &parts[next..next + 2] {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        eventually("warm read-ahead resumes after slot backoff", || {
            budget.in_use() == other.bytes() + 100_000
        })
        .await;
        for part in &parts[next + 2..] {
            assert!(body.next().await.unwrap().unwrap() == *part);
        }
        assert!(body.next().await.is_none());
        if piece == QueuedPiece::Filled {
            assert_eq!(cache_gets() - before, 1);
        }
        assert_eq!(budget.in_use(), other.bytes());
        assert_eq!(budget.waiting(), 0);
    };
    tokio::task::LocalSet::new()
        .run_until(tokio::time::timeout(HOLD_TIMEOUT, test))
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn a_charge_yields_to_an_earlier_waiter_for_five_seconds() {
    use futures_util::FutureExt;

    let ticks = Rc::new(tokio::sync::Notify::new());
    let clock = Rc::clone(&ticks);
    let budget = ByteBudget::new(1).with_sleeper(Rc::new(move |ms| {
        assert_eq!(ms, CHARGE_POLL_MS);
        let clock = Rc::clone(&clock);
        Box::pin(async move { clock.notified().await })
    }));

    // Leave the first waiter queued even after its byte becomes available.
    let held = budget.try_charge(1).unwrap();
    let mut first = Box::pin(budget.charge_in_turn(1));
    assert!(first.as_mut().now_or_never().is_none());
    drop(held);

    let mut next = Box::pin(budget.charge_in_turn(1));
    for elapsed in (0..5_000).step_by(CHARGE_POLL_MS as usize) {
        assert!(
            next.as_mut().now_or_never().is_none(),
            "the later charge stopped yielding at {elapsed} ms"
        );
        ticks.notify_waiters();
    }
    let charge = next
        .now_or_never()
        .expect("turn expires at 5,000 ms")
        .unwrap();
    assert_eq!(budget.waiting(), 1);
    drop(charge);
    drop(first);
    assert_eq!(budget.waiting(), 0);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_read_reclaiming_room_keeps_its_place_in_line() {
    async fn pending_once<F: std::future::Future>(mut f: std::pin::Pin<&mut F>) {
        std::future::poll_fn(|cx| {
            assert!(f.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await
    }

    async fn drive_until<F: std::future::Future>(
        mut f: std::pin::Pin<&mut F>,
        ready: impl Fn() -> bool,
    ) {
        std::future::poll_fn(|cx| {
            if ready() {
                return std::task::Poll::Ready(());
            }
            assert!(f.as_mut().poll(cx).is_pending());
            if ready() {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await
    }

    for came_first in [false, true] {
        let test = async {
            let backoffs = Rc::new(Cell::new(0u32));
            let backoff = Rc::new(tokio::sync::Notify::new());
            let looks = Rc::new(tokio::sync::Notify::new());
            let real = real_sleeper();
            let sleeper: Sleeper = {
                let (backoffs, backoff, looks) = (backoffs.clone(), backoff.clone(), looks.clone());
                Rc::new(move |ms| {
                    let wake = if ms == CHARGE_POLL_MS {
                        looks.clone()
                    } else if cold_get_backoff(ms) {
                        backoffs.set(backoffs.get() + 1);
                        backoff.clone()
                    } else {
                        return real(ms);
                    };
                    Box::pin(async move { wake.notified().await })
                })
            };
            let cold = cold_rig_with(4, Some(sleeper)).await;
            let rig = &cold.rig;
            let body = pattern(158, 200_000);
            let extent = cold.put_and_post("cold.bin", &body).await;
            evict(rig, &extent).await;
            let held = hold_all_slots(rig).await;
            let budget = &rig.bridge.budget;
            let sockets = rig.bridge.cfg.cold_sockets;
            let need = velmora_bridge::fetch::cold_step_bytes(extent.cipher_size, sockets);
            let other = budget
                .try_charge(budget.capacity() - need - 50_000)
                .unwrap();

            let mut read = Box::pin(get(rig, &cold.signer, "cold.bin", &[]));
            drive_until(read.as_mut(), || backoffs.get() == 1).await;
            let taken = budget
                .try_charge(budget.capacity() - budget.in_use())
                .unwrap();
            for permit in held {
                rig.bridge.catalog.release_permit(&permit).await.unwrap();
            }
            let mut peer = Box::pin(budget.charge_in_turn(100_000));
            if came_first {
                pending_once(peer.as_mut()).await;
            }
            backoff.notify_one();
            let after_read = usize::from(came_first) + 1;
            drive_until(read.as_mut(), || budget.waiting() == after_read).await;
            if !came_first {
                pending_once(peer.as_mut()).await;
            }
            assert_eq!(budget.waiting(), 2);
            drop(taken);
            looks.notify_waiters();
            // Poll the younger request first. It must yield to the older one.
            if came_first {
                pending_once(read.as_mut()).await;
                drop(peer.as_mut().await.unwrap());
                looks.notify_waiters();
            } else {
                pending_once(peer.as_mut()).await;
            }
            let resp = read.await;
            resp.expect(200);
            assert!(resp.body == body);
            if !came_first {
                looks.notify_waiters();
                drop(peer.await.unwrap());
            }
            assert_eq!(budget.waiting(), 0);
            assert_eq!(budget.in_use(), other.bytes());
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), test)
            .await
            .expect("queued reads did not finish");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_that_waits_for_room_does_not_sit_on_its_slots() {
    let local = tokio::task::LocalSet::new();
    let test = async {
        let idle = Rc::new(tokio::sync::Notify::new());
        let timer = idle.clone();
        let sleeper: Sleeper = Rc::new(move |ms| {
            let timer = timer.clone();
            Box::pin(async move {
                if ms > 20_000 {
                    timer.notified().await;
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(u64::from(ms))).await;
                }
            })
        });
        let cold = cold_rig_on(2, Some(sleeper), Some(local_spawner())).await;
        let rig = &cold.rig;
        let parts = [
            pattern(105, 300_000),
            pattern(106, 300_000),
            pattern(107, 300_000),
        ];
        let extents = cold_parts(&cold, "multi", &parts, &[], &[]).await;
        let budget = &rig.bridge.budget;
        let need = velmora_bridge::fetch::cold_step_bytes(
            extents[0].cipher_size,
            rig.bridge.cfg.cold_sockets,
        );
        let reserved = budget.capacity() - need;
        let other = budget.try_charge(reserved).unwrap();
        let req = cold.signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "multi"),
            &[],
            &[],
            Vec::new(),
        );
        let resp = Rc::clone(&rig.bridge).handle(req.into_request()).await;
        assert_eq!(resp.status, 200);
        let RespBody::Stream(mut body) = resp.body else {
            panic!("a GET body is a stream");
        };
        let ready = || cached(rig, &extents[0]) && budget.in_use() == reserved + 300_000;
        for _ in 0..400 {
            if ready() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            ready(),
            "first piece did not wait: cache={}, budget={}, held={}, connects={}",
            cached(rig, &extents[0]),
            budget.in_use(),
            rig.bridge.nntp.live(),
            rig.bridge.nntp.connects()
        );
        assert!(rig.bridge.nntp.live() > 0, "kept for the next extent");
        let connects = rig.bridge.nntp.connects();
        let rest = budget.try_charge(need - 300_000).unwrap();
        assert!(body.next().await.unwrap().unwrap() == parts[0]);
        idle.notify_one();
        eventually("the connections are ended", || rig.bridge.nntp.live() == 0).await;
        assert!(!cached(rig, &extents[1]));
        assert_eq!(free_slots(rig).await, 2);
        drop(rest);
        drop(other);
        assert!(body.next().await.unwrap().unwrap() == parts[1]);
        assert!(body.next().await.unwrap().unwrap() == parts[2]);
        assert!(body.next().await.is_none());
        assert!(rig.bridge.nntp.connects() > connects, "it connected again");
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert_eq!(budget.in_use(), 0);
    };
    local.run_until(test).await;
}

#[tokio::test(flavor = "current_thread")]
async fn two_warm_bodies_do_not_wait_for_each_other_s_room() {
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let cold = cold_rig_with(2, Some(short_sleeper(asked.clone(), polls.clone()))).await;
    let rig = &cold.rig;
    let parts = [
        pattern(108, 300_000),
        pattern(109, 300_000),
        pattern(110, 300_000),
    ];
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let extents = commit_parts(rig, &cold.signer, &cold.bucket, "warm", &slices).await;
    let cipher = extents.iter().map(|e| e.cipher_size).max().unwrap();
    let budget = &rig.bridge.budget;
    let room = 2 * cipher + 200_000;
    let other = budget.try_charge(budget.capacity() - room).unwrap();

    let (a, b) = futures_util::future::join(
        get(rig, &cold.signer, "warm", &[]),
        get(rig, &cold.signer, "warm", &[]),
    )
    .await;
    for resp in [a, b] {
        resp.expect(200);
        assert!(resp.stream_error.is_none(), "{:?}", resp.stream_error);
        assert!(resp.body == parts.concat());
    }
    assert!(
        asked.get() < u64::from(velmora_bridge::ingress::CHARGE_WAIT_MS),
        "neither waited as long as a request may"
    );
    drop(other);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_range_read_serves_only_the_range() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(17, 900_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;

    let resp = get_range(rig, &cold.signer, "cold.bin", "bytes=700000-700099").await;
    resp.expect(206);
    assert_eq!(resp.body, body[700_000..700_100]);
    assert!(rig.bridge.cache.contains(&extent.id.cache_key()));
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_never_serves_a_damaged_article() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(19, 1_500_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;

    let plan = rig.bridge.catalog.articles(&extent.id).await.unwrap();
    cold.server.hide(&format!("<{}>", plan[1].message_id)).await;
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect_error(503, "ServiceUnavailable");
    assert!(resp.header("retry-after").is_some());
    assert!(!resp.body.windows(32).any(|w| w == &body[..32]));
    assert!(
        rig.bridge.cache.keys().is_empty(),
        "nothing partial is cached"
    );
    assert_eq!(rig.bridge.nntp.live(), 0);

    cold.server
        .unhide(&format!("<{}>", plan[1].message_id))
        .await;
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect(200);
    assert!(resp.body == body);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_without_a_free_connection_is_slow_down() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(23, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;

    let provider = &rig.bridge.cfg.providers[0];
    let mut held = Vec::new();
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(
            provider,
            PermitClass::Read,
            &format!("other-{}", held.len()),
            rig.now(),
        )
        .await
        .unwrap()
    {
        held.push(permit);
        assert!(held.len() <= 16, "permits are bounded");
    }
    assert!(!held.is_empty());
    let connects = rig.bridge.nntp.connects();

    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect_error(503, "SlowDown");
    assert!(resp.header("retry-after").is_some());
    assert_eq!(
        rig.bridge.nntp.connects(),
        connects,
        "no session was opened"
    );
    assert!(rig.bridge.cache.keys().is_empty());

    for permit in &held {
        rig.bridge.catalog.release_permit(permit).await.unwrap();
    }
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect(200);
    assert!(resp.body == body);
}

fn is_watch(ms: u32) -> bool {
    ms > CHARGE_POLL_MS && !cold_get_backoff(ms)
}

fn timed_sleeper(watch: impl Fn(u32) -> u64 + 'static) -> Sleeper {
    Rc::new(move |ms| {
        let real = match is_watch(ms) {
            true => watch(ms),
            false => 1,
        };
        Box::pin(tokio::time::sleep(std::time::Duration::from_millis(real)))
    })
}

fn real_sleeper() -> Sleeper {
    timed_sleeper(u64::from)
}

async fn free_slots(rig: &Rig<TcpConnector>) -> usize {
    let provider = &rig.bridge.cfg.providers[0];
    let mut held = Vec::new();
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(provider, PermitClass::Read, "other", rig.now())
        .await
        .unwrap()
    {
        held.push(permit);
    }
    for permit in &held {
        rig.bridge.catalog.release_permit(permit).await.unwrap();
    }
    held.len()
}

fn short_sleeper(asked: Rc<Cell<u64>>, polls: Rc<Cell<u32>>) -> Sleeper {
    Rc::new(move |ms| {
        if is_watch(ms) {
            return Box::pin(tokio::time::sleep(std::time::Duration::from_millis(
                ms.into(),
            )));
        }
        assert!(cold_get_backoff(ms) || ms == CHARGE_POLL_MS);
        asked.set(asked.get() + u64::from(ms));
        polls.set(polls.get() + 1);
        Box::pin(tokio::time::sleep(std::time::Duration::from_millis(
            ms.into(),
        )))
    })
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_cold_range_reads_wait_for_a_provider_slot() {
    // The way aws-cli downloads: ten range GETs at once, more than the
    // provider's four connections.
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let cold = cold_rig_with(4, Some(short_sleeper(asked.clone(), polls.clone()))).await;
    let rig = &cold.rig;
    let parts = [
        pattern(41, 1_300_000),
        pattern(42, 900_001),
        pattern(43, 1_100_000),
    ];
    let whole: Vec<u8> = parts.concat();
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    let extents = commit_parts(rig, &cold.signer, &cold.bucket, "multi", &slices).await;
    for extent in &extents {
        cold.post(extent.generation_id.as_ref().unwrap(), extent)
            .await;
        evict(rig, extent).await;
    }
    assert!(rig.bridge.cache.keys().is_empty());
    let template = rig.live(&cold.bucket, "template").await.unwrap().1;
    evict(rig, &template[0]).await;
    assert!(rig.bridge.safety.keys().iter().all(|k| k.starts_with("m/")));
    let connects = rig.bridge.nntp.connects();

    let total = whole.len();
    let step = total / 10;
    let ranges: Vec<(usize, usize)> = (0..10)
        .map(|i| {
            (
                i * step,
                if i == 9 {
                    total - 1
                } else {
                    (i + 1) * step - 1
                },
            )
        })
        .collect();
    let gets = ranges.iter().map(|(start, end)| {
        let range = format!("bytes={start}-{end}");
        let signer = &cold.signer;
        async move { get_range(rig, signer, "multi", &range).await }
    });
    let resps = futures_util::future::join_all(gets).await;
    for ((start, end), resp) in ranges.iter().zip(&resps) {
        if resp.status == 503 {
            resp.expect_error(503, "SlowDown");
            let range = format!("bytes={start}-{end}");
            let retry = get_range(rig, &cold.signer, "multi", &range).await;
            retry.expect(206);
            assert_eq!(retry.body, whole[*start..=*end]);
        } else {
            resp.expect(206);
            assert!(resp.stream_error.is_none(), "{start}-{end}");
            assert_eq!(resp.body, whole[*start..=*end]);
        }
    }

    assert!(polls.get() > 0, "no reader had to wait");
    assert!(asked.get() <= 12_000);
    assert!(rig.bridge.nntp.connects() > connects);
    assert!(
        rig.bridge.nntp.peak() <= 4,
        "peak {}",
        rig.bridge.nntp.peak()
    );
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(rig.bridge.budget.in_use(), 0);
    for extent in &extents {
        assert!(rig.bridge.cache.contains(&extent.id.cache_key()));
    }
    let provider = &rig.bridge.cfg.providers[0];
    let mut held = Vec::new();
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(provider, PermitClass::Read, "check", rig.now())
        .await
        .unwrap()
    {
        held.push(permit);
        assert!(held.len() <= 4, "more permits than max_conns");
    }
    assert_eq!(held.len(), 4);
}

type OnPoll = Box<dyn Fn(u32, Rc<TestBridge<TcpConnector>>) -> LocalBoxFuture<'static, ()>>;
type PollHook = Rc<RefCell<Option<OnPoll>>>;

fn fake_cold_sleeper(
    asked: Rc<Cell<u64>>,
    polls: Rc<Cell<u32>>,
    bridge: Rc<RefCell<Weak<TestBridge<TcpConnector>>>>,
    hook: PollHook,
    overhead_ms: i64,
) -> Sleeper {
    Rc::new(move |ms| {
        if is_watch(ms) {
            return Box::pin(std::future::pending());
        }
        assert!(cold_get_backoff(ms));
        asked.set(asked.get() + u64::from(ms));
        polls.set(polls.get() + 1);
        let bridge = bridge.borrow().upgrade().expect("rig is alive");
        assert_eq!(bridge.budget.in_use(), 0, "a waiting read holds budget");
        bridge.clock.advance_ms(i64::from(ms) + overhead_ms);
        match hook.borrow().as_ref() {
            Some(hook) => hook(polls.get(), bridge),
            None => Box::pin(async {}),
        }
    })
}

async fn hold_all_slots(rig: &Rig<TcpConnector>) -> Vec<Permit> {
    let provider = &rig.bridge.cfg.providers[0];
    let mut held = Vec::new();
    while let Some(permit) = rig
        .bridge
        .catalog
        .acquire_permit(provider, PermitClass::Read, "other", rig.now())
        .await
        .unwrap()
    {
        held.push(permit);
        assert!(held.len() <= 4, "more permits than max_conns");
    }
    assert_eq!(held.len(), 4);
    held
}

fn renewing(held: Vec<Permit>) -> OnPoll {
    Box::new(move |_, bridge| {
        let held = held.clone();
        Box::pin(async move {
            for permit in &held {
                let now = bridge.clock.now();
                assert!(bridge.catalog.renew_permit(permit, now).await.unwrap());
            }
        })
    })
}

#[tokio::test(flavor = "current_thread")]
async fn an_interrupted_cold_read_is_begun_again() {
    for heals in [true, false] {
        let asked = Rc::new(Cell::new(0u64));
        let polls = Rc::new(Cell::new(0u32));
        let weak = Rc::new(RefCell::new(Weak::new()));
        let hook = PollHook::default();
        let sleeper =
            fake_cold_sleeper(asked.clone(), polls.clone(), weak.clone(), hook.clone(), 0);
        let cold = cold_rig_with(2, Some(sleeper)).await;
        *weak.borrow_mut() = Rc::downgrade(&cold.rig.bridge);
        let body = pattern(53, 1_500_000);
        let extent = cold.put_and_post("cold.bin", &body).await;
        evict(&cold.rig, &extent).await;
        cold.server.drop_next_bodies(usize::MAX).await;
        let Cold {
            rig,
            server,
            signer,
            ..
        } = cold;
        let server = Rc::new(server);
        if heals {
            let server = Rc::clone(&server);
            *hook.borrow_mut() = Some(Box::new(move |_, _| {
                let server = Rc::clone(&server);
                Box::pin(async move { server.drop_next_bodies(0).await })
            }));
        }

        let resp = if heals {
            get(&rig, &signer, "cold.bin", &[]).await
        } else {
            let req = signer.sign(
                rig.now(),
                Method::Get,
                &path(BUCKET, "cold.bin"),
                &[],
                &[],
                Vec::new(),
            );
            observed_get(&rig, req.into_request(), "nntp", "le_1gib").await
        };
        match heals {
            true => {
                resp.expect(200);
                assert!(resp.body == body, "the read returned other bytes");
                assert_eq!(polls.get(), 1);
                let cached = rig.bridge.cache.stored(&extent.id.cache_key()).unwrap();
                assert_eq!(sha256(&cached.bytes), extent.cipher_sha256);
            }
            false => {
                resp.expect_error(503, "SlowDown");
                assert!(resp.header("retry-after").is_some());
                assert_eq!(polls.get(), service::INTERRUPTED_RETRIES);
                assert!(rig.bridge.cache.keys().is_empty());
            }
        }
        assert_eq!(rig.bridge.nntp.live(), 0);
        assert_eq!(rig.bridge.budget.in_use(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_waits_for_a_slot_then_slows_down() {
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let weak = Rc::new(RefCell::new(Weak::new()));
    let hook = PollHook::default();
    let sleeper = fake_cold_sleeper(asked.clone(), polls.clone(), weak.clone(), hook.clone(), 0);
    let cold = cold_rig_with(4, Some(sleeper)).await;
    let rig = &cold.rig;
    *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
    let body = pattern(47, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;

    let held = hold_all_slots(rig).await;
    *hook.borrow_mut() = Some(renewing(held.clone()));
    let connects = rig.bridge.nntp.connects();

    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "cold.bin"),
        &[],
        &[],
        Vec::new(),
    );
    let resp = observed_get(rig, req.into_request(), "slot_wait", "le_1gib").await;
    resp.expect_error(503, "SlowDown");
    assert!(resp.header("retry-after").is_some());
    assert!(asked.get() <= 1_200, "waited {} ms", asked.get());
    assert_eq!(polls.get(), 2);
    assert_eq!(
        rig.bridge.nntp.connects(),
        connects,
        "no session was opened"
    );
    assert!(rig.bridge.cache.keys().is_empty());
    assert_eq!(rig.bridge.budget.in_use(), 0);

    for permit in &held {
        rig.bridge.catalog.release_permit(permit).await.unwrap();
    }
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect(200);
    assert!(resp.body == body);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_reacquires_memory_after_provider_contention() {
    for release in [true, false] {
        let asked = Rc::new(Cell::new(0u64));
        let polls = Rc::new(Cell::new(0u32));
        let weak = Rc::new(RefCell::new(Weak::new()));
        let hook = PollHook::default();
        let backoff =
            fake_cold_sleeper(asked.clone(), polls.clone(), weak.clone(), hook.clone(), 0);
        let taken: Rc<RefCell<Option<Charge>>> = Rc::default();
        let waited = Rc::new(Cell::new(0));
        let sleeper: Sleeper = {
            let taken = taken.clone();
            let waited = waited.clone();
            let weak = weak.clone();
            Rc::new(move |ms| {
                if ms != CHARGE_POLL_MS || taken.borrow().is_none() {
                    return backoff(ms);
                }
                waited.set(waited.get() + ms);
                assert!(waited.get() <= CHARGE_WAIT_MS);
                weak.borrow()
                    .upgrade()
                    .unwrap()
                    .clock
                    .advance_ms(i64::from(ms));
                if release && waited.get() >= 2_000 {
                    taken.borrow_mut().take();
                }
                Box::pin(async {})
            })
        };
        let cold = cold_rig_with(4, Some(sleeper)).await;
        let rig = &cold.rig;
        *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
        let body = pattern(48, 300_000);
        let extent = cold.put_and_post("cold.bin", &body).await;
        evict(rig, &extent).await;
        let hot = pattern(49, 300_000);
        cold.put_and_post("hot.bin", &hot).await;

        let mut held = hold_all_slots(rig).await;
        let hit = get(rig, &cold.signer, "hot.bin", &[]).await;
        hit.expect(200);
        assert!(hit.body == hot);
        assert_eq!(polls.get(), 0);

        let permit = held.pop().unwrap();
        let slot = taken.clone();
        *hook.borrow_mut() = Some(Box::new(move |poll, bridge| {
            let permit = permit.clone();
            let slot = slot.clone();
            Box::pin(async move {
                if poll == 2 {
                    bridge.catalog.release_permit(&permit).await.unwrap();
                    *slot.borrow_mut() =
                        Some(bridge.budget.try_charge(bridge.budget.capacity()).unwrap());
                }
            })
        }));

        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            get(rig, &cold.signer, "cold.bin", &[]),
        )
        .await
        .expect("cold read did not finish");
        if release {
            resp.expect(200);
            assert!(resp.body == body);
            assert_eq!(waited.get(), 2_000);
        } else {
            resp.expect_error(503, "SlowDown");
            assert_eq!(waited.get(), CHARGE_WAIT_MS);
            taken.borrow_mut().take();
        }
        assert_eq!(polls.get(), 2);
        assert!(asked.get() <= 1_200);
        assert_eq!(rig.bridge.budget.in_use(), 0);
        for permit in held {
            rig.bridge.catalog.release_permit(&permit).await.unwrap();
        }
        assert_eq!(free_slots(rig).await, 4);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_waiting_read_refuses_before_an_abandoned_slot_expires() {
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let weak = Rc::new(RefCell::new(Weak::new()));
    let sleeper = fake_cold_sleeper(
        asked.clone(),
        polls.clone(),
        weak.clone(),
        PollHook::default(),
        0,
    );
    let cold = cold_rig_with(4, Some(sleeper)).await;
    let rig = &cold.rig;
    *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
    let body = pattern(48, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;

    let _dropped = hold_all_slots(rig).await;

    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect_error(503, "SlowDown");
    assert_eq!(polls.get(), 2);
    assert!(asked.get() <= 1_200);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_ranges_queue_when_one_read_can_take_all_provider_slots() {
    let advance = Rc::new(tokio::sync::Notify::new());
    let started = Rc::new(tokio::sync::Notify::new());
    let release = Rc::new(tokio::sync::Notify::new());
    let real = real_sleeper();
    let sleeper: Sleeper = {
        let advance = Rc::clone(&advance);
        Rc::new(move |ms| {
            let first = velmora_bridge::fetch::COLD_POLL_MS;
            let last = first + velmora_bridge::fetch::COLD_JITTER_MS;
            if (first..=last).contains(&ms) {
                advance.notify_one();
            }
            real(ms)
        })
    };
    let cold = cold_rig_with(2, Some(sleeper)).await;
    let rig = &cold.rig;
    let first = pattern(51, 1_500_000);
    let second = pattern(52, 1_500_000);
    let first_extent = cold.put_and_post("first.bin", &first).await;
    let second_extent = cold.put_and_post("second.bin", &second).await;
    evict(rig, &first_extent).await;
    evict(rig, &second_extent).await;

    nntp_support::before_body({
        let started = Rc::clone(&started);
        let release = Rc::clone(&release);
        let began = Cell::new(false);
        move |_, _| {
            if began.replace(true) {
                return None;
            }
            started.notify_one();
            let release = Rc::clone(&release);
            Some(Box::pin(async move { release.notified().await }))
        }
    });

    let first_get = get_range(rig, &cold.signer, "first.bin", "bytes=0-9");
    let second_get = async {
        started.notified().await;
        let result = get_range(rig, &cold.signer, "second.bin", "bytes=0-9").await;
        advance.notify_one();
        result
    };
    let unblock = async {
        advance.notified().await;
        release.notify_one();
    };
    let (a, b, ()) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        futures_util::future::join3(first_get, second_get, unblock),
    )
    .await
    .expect("both ranges should finish");

    a.expect(206);
    b.expect(206);
    assert_eq!(a.body, first[..10]);
    assert_eq!(b.body, second[..10]);
    assert!(cached(rig, &first_extent));
    assert!(cached(rig, &second_extent));
    assert_eq!(rig.bridge.nntp.live(), 0);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_yields_at_the_next_extent_to_a_waiting_range() {
    let started = Rc::new(tokio::sync::Notify::new());
    let peer_queued = Rc::new(tokio::sync::Notify::new());
    let real = real_sleeper();
    let sleeper: Sleeper = {
        let peer_queued = Rc::clone(&peer_queued);
        Rc::new(move |ms| {
            let first = velmora_bridge::fetch::COLD_POLL_MS;
            if (first..=first + velmora_bridge::fetch::COLD_JITTER_MS).contains(&ms) {
                peer_queued.notify_one();
            }
            real(ms)
        })
    };
    let cold = cold_rig_with(2, Some(sleeper)).await;
    let rig = &cold.rig;
    let parts = [pattern(53, 300_000), pattern(54, 300_000)];
    cold_parts(&cold, "multi", &parts, &[], &[]).await;
    let peer = pattern(55, 300_000);
    let peer_extent = cold.put_and_post("peer.bin", &peer).await;
    evict(rig, &peer_extent).await;

    nntp_support::before_body({
        let started = Rc::clone(&started);
        let peer_queued = Rc::clone(&peer_queued);
        let began = Cell::new(false);
        move |_, _| {
            if began.replace(true) {
                return None;
            }
            started.notify_one();
            let peer_queued = Rc::clone(&peer_queued);
            Some(Box::pin(async move { peer_queued.notified().await }))
        }
    });

    let body_done = Cell::new(false);
    let body_get = async {
        let response = get(rig, &cold.signer, "multi", &[]).await;
        body_done.set(true);
        response
    };
    let peer_get = async {
        started.notified().await;
        let response = get_range(rig, &cold.signer, "peer.bin", "bytes=0-9").await;
        (response, body_done.get())
    };
    let (a, (b, body_completed_first)) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        futures_util::future::join(body_get, peer_get),
    )
    .await
    .expect("both downloads should finish");

    a.expect(200);
    b.expect(206);
    assert_eq!(a.body, parts.concat());
    assert_eq!(b.body, peer[..10]);
    assert!(
        !body_completed_first,
        "the body kept the turn across extents"
    );
    assert_eq!(rig.bridge.budget.in_use(), 0);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn retrying_a_cold_read_does_not_repeat_r2_miss_probes() {
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let weak = Rc::new(RefCell::new(Weak::new()));
    let hook = PollHook::default();
    let sleeper = fake_cold_sleeper(asked.clone(), polls.clone(), weak.clone(), hook.clone(), 0);
    let cold = cold_rig_with(4, Some(sleeper)).await;
    let rig = &cold.rig;
    *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
    let body = pattern(53, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    let blob = rig
        .bridge
        .safety
        .stored(&extent.id.safety_key())
        .unwrap()
        .bytes;
    evict(rig, &extent).await;
    let _held = hold_all_slots(rig).await;
    let connects = rig.bridge.nntp.connects();

    let cache_gets = rig.bridge.cache.gets();
    let safety_gets = rig.bridge.safety.gets();
    let bucket = cold.bucket.id.clone();
    *hook.borrow_mut() = Some(Box::new(move |n, bridge| {
        let (blob, bucket, extent) = (blob.clone(), bucket.clone(), extent.clone());
        Box::pin(async move {
            if n == 2 {
                let meta = BlobMeta {
                    bucket: &bucket,
                    extent: &extent.id,
                    cipher_sha256: &extent.cipher_sha256,
                };
                bridge
                    .cache
                    .put(&extent.id.cache_key(), blob, &meta)
                    .await
                    .unwrap();
            }
        })
    }));

    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect_error(503, "SlowDown");
    assert_eq!(polls.get(), 2);
    assert_eq!(rig.bridge.cache.gets(), cache_gets + 1);
    assert_eq!(rig.bridge.safety.gets(), safety_gets + 1);
    assert_eq!(
        rig.bridge.nntp.connects(),
        connects,
        "no session was opened"
    );
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn slow_polls_end_the_wait_by_the_clock() {
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let weak = Rc::new(RefCell::new(Weak::new()));
    let hook = PollHook::default();
    let sleeper = fake_cold_sleeper(
        asked.clone(),
        polls.clone(),
        weak.clone(),
        hook.clone(),
        1_000,
    );
    let cold = cold_rig_with(4, Some(sleeper)).await;
    let rig = &cold.rig;
    *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
    let body = pattern(59, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    *hook.borrow_mut() = Some(renewing(hold_all_slots(rig).await));

    let start = rig.now();
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect_error(503, "SlowDown");
    let elapsed = rig.now().0 - start.0;
    assert_eq!(polls.get(), 1, "the next delay would pass the deadline");
    assert_eq!(elapsed, asked.get() as i64 + 1_000);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn each_extent_of_a_stream_gets_its_own_wait() {
    let asked = Rc::new(Cell::new(0u64));
    let polls = Rc::new(Cell::new(0u32));
    let weak = Rc::new(RefCell::new(Weak::new()));
    let hook = PollHook::default();
    let sleeper = fake_cold_sleeper(asked.clone(), polls.clone(), weak.clone(), hook.clone(), 0);
    let cold = cold_rig_with(4, Some(sleeper)).await;
    let rig = &cold.rig;
    *weak.borrow_mut() = Rc::downgrade(&rig.bridge);
    let parts = [pattern(61, 200_000), pattern(62, 150_000)];
    cold_parts(&cold, "multi", &parts, &[], &[]).await;
    let held = Rc::new(RefCell::new(hold_all_slots(rig).await));
    *hook.borrow_mut() = Some(Box::new({
        let held = Rc::clone(&held);
        move |poll, bridge| {
            let permits = if poll % 2 == 0 {
                core::mem::take(&mut *held.borrow_mut())
            } else {
                Vec::new()
            };
            Box::pin(async move {
                for permit in permits {
                    bridge.catalog.release_permit(&permit).await.unwrap();
                }
            })
        }
    }));
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "multi"),
        &[],
        &[],
        Vec::new(),
    );
    let response = Rc::clone(&rig.bridge).handle(req.into_request()).await;
    assert_eq!(response.status, 200);
    let RespBody::Stream(mut body) = response.body else {
        panic!("expected a streaming GET");
    };
    assert_eq!(body.next().await.unwrap().unwrap(), parts[0]);
    assert_eq!(polls.get(), 2);
    *held.borrow_mut() = hold_all_slots(rig).await;
    assert_eq!(body.next().await.unwrap().unwrap(), parts[1]);
    assert!(body.next().await.is_none());
    assert_eq!(polls.get(), 4);
    assert!(asked.get() <= 2_400);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn never_posted_object_without_copies_is_unavailable() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"payload").await.expect(200);
    let (_, extents) = rig.live(&bucket, "k").await.unwrap();
    let req = || {
        signer.sign(
            rig.now(),
            Method::Get,
            &path(BUCKET, "k"),
            &[],
            &[],
            Vec::new(),
        )
    };
    let held = rig
        .bridge
        .budget
        .try_charge(rig.bridge.budget.capacity())
        .unwrap();
    observed_get(&rig, req().into_request(), "budget", "le_1gib")
        .await
        .expect_error(503, "SlowDown");
    drop(held);

    evict(&rig, &extents[0]).await;
    observed_get(&rig, req().into_request(), "r2", "le_1gib")
        .await
        .expect_error(503, "ServiceUnavailable");

    let sql = &rig.bridge.catalog.sql;
    *sql.fail_matching.borrow_mut() = Some(("plan AS headers", 0));
    observed_get(&rig, req().into_request(), "lookup", "le_1gib")
        .await
        .expect_error(500, "InternalError");
    sql.fail_matching.borrow_mut().take();
    rig.head(&signer, BUCKET, "k").await.expect(200);
}

#[tokio::test(flavor = "current_thread")]
async fn a_verified_cold_extent_that_cannot_be_opened_reports_decrypt() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let extent = cold.put_and_post("cold.bin", &pattern(29, 300_000)).await;
    evict(rig, &extent).await;
    let db = &rig.bridge.catalog.sql.inner;
    let update = db.fixture(
        "UPDATE extents SET wrapped_file_key = zeroblob(length(wrapped_file_key)) WHERE id = ?1",
        "UPDATE extents SET wrapped_file_key = decode(repeat('00', octet_length(wrapped_file_key)), 'hex') WHERE id = ?1",
    );
    db.fixture_exec(update, &[SqlValue::Text(extent.id.as_str().into())])
        .await
        .unwrap();
    let req = cold.signer.sign(
        rig.now(),
        Method::Get,
        &path(BUCKET, "cold.bin"),
        &[],
        &[],
        Vec::new(),
    );
    observed_get(rig, req.into_request(), "decrypt", "le_1gib")
        .await
        .expect_error(503, "ServiceUnavailable");
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_waits_for_transient_budget_pressure_before_fetching() {
    let held = Rc::new(RefCell::new(None));
    let waited = Rc::new(Cell::new(0));
    let sleeper: Sleeper = {
        let held = Rc::clone(&held);
        let waited = Rc::clone(&waited);
        Rc::new(move |ms| {
            if is_watch(ms) {
                return Box::pin(std::future::pending());
            }
            if ms != CHARGE_POLL_MS {
                return Box::pin(async {});
            }
            let (held, waited) = (Rc::clone(&held), Rc::clone(&waited));
            Box::pin(async move {
                tokio::task::yield_now().await;
                waited.set(waited.get() + ms);
                if waited.get() >= 1_500 {
                    held.borrow_mut().take();
                }
            })
        })
    };
    let cold = cold_rig_with(4, Some(sleeper)).await;
    let rig = &cold.rig;
    let body = pattern(30, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;

    let budget = &rig.bridge.budget;
    let need =
        velmora_bridge::fetch::cold_step_bytes(extent.cipher_size, rig.bridge.cfg.cold_sockets);
    *held.borrow_mut() = Some(budget.try_charge(budget.capacity() - need + 1).unwrap());
    let response = get_range(rig, &cold.signer, "cold.bin", "bytes=0-9").await;

    response.expect(206);
    assert_eq!(response.body, body[..10]);
    assert!(cached(rig, &extent));
    assert!(waited.get() >= 1_500);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn cold_read_without_budget_for_the_extent_is_slow_down() {
    let cold = cold_rig().await;
    let rig = &cold.rig;
    let body = pattern(29, 300_000);
    let extent = cold.put_and_post("cold.bin", &body).await;
    evict(rig, &extent).await;
    let connects = rig.bridge.nntp.connects();
    let capacity = rig.bridge.cfg.inflight_budget_bytes;
    let need =
        velmora_bridge::fetch::cold_step_bytes(extent.cipher_size, rig.bridge.cfg.cold_sockets);
    assert!(need > 2 * extent.cipher_size);

    let held = rig.bridge.budget.try_charge(capacity - need + 1).unwrap();
    for range in [None, Some("bytes=0-9")] {
        let headers: Vec<(&str, &str)> = range.iter().map(|r| ("range", *r)).collect();
        let resp = get(rig, &cold.signer, "cold.bin", &headers).await;
        resp.expect_error(503, "SlowDown");
        assert!(resp.header("retry-after").is_some());
    }
    assert_eq!(
        rig.bridge.nntp.connects(),
        connects,
        "no session was opened"
    );
    assert!(rig.bridge.cache.keys().is_empty());
    assert_eq!(rig.bridge.budget.in_use(), capacity - need + 1);
    drop(held);

    let held = rig.bridge.budget.try_charge(capacity - need).unwrap();
    let gets = rig.bridge.cache.gets_under(&extent.id.cache_key());
    let resp = get(rig, &cold.signer, "cold.bin", &[]).await;
    resp.expect(200);
    assert!(resp.body == body);
    assert!(cached(rig, &extent));
    assert_eq!(
        rig.bridge.cache.gets_under(&extent.id.cache_key()) - gets,
        2,
        "exact admission covers both the cache miss and the readback"
    );
    drop(held);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn largest_extent_fits_the_smallest_allowed_budget_cold() {
    let mut server_cfg = ServerConfig::for_test();
    server_cfg.articles = Vec::new();
    server_cfg.missing_ids.clear();
    server_cfg.users.insert(
        USER.to_string(),
        UserConfig {
            password: PASS.to_string(),
            max_connections: 4,
        },
    );
    let server = TestNntpServer::spawn(server_cfg).await;
    let mut cfg = config(vec![provider(&server)]);
    cfg.max_extent_bytes = MIB as u64;
    cfg.inflight_budget_bytes = 3 * MIB as u64;
    cfg.cold_sockets = 1;
    let rig = rig_with_selected(TcpConnector::default(), cfg);
    rig.bridge
        .catalog
        .seed_permits(&rig.bridge.cfg.providers)
        .await
        .unwrap();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let cold = Cold {
        rig,
        server,
        bucket,
        signer,
    };
    let body = pattern(31, MIB);
    let extent = cold.put_and_post("full.bin", &body).await;
    evict(&cold.rig, &extent).await;
    let resp = get(&cold.rig, &cold.signer, "full.bin", &[]).await;
    resp.expect(200);
    assert!(resp.body == body);
    assert_eq!(cold.rig.bridge.budget.in_use(), 0);
}

const FULL_EXTENT: usize = 16 * 1024 * 1024;

async fn parity_cold() -> Cold {
    parity_cold_with(None).await
}

async fn parity_cold_with(sleeper: Option<Sleeper>) -> Cold {
    let mut cold = cold_rig_with(2, sleeper).await;
    let bridge = Rc::get_mut(&mut cold.rig.bridge).expect("the rig alone holds the bridge");
    bridge.cfg.packed_plans = true;
    bridge.cfg.parity = true;
    bridge.nntp.slow(&bridge.clock, 0);
    cold
}

async fn stripe(cold: &Cold, extent: &ExtentRow) -> (Vec<ArticleRow>, Vec<ArticleRow>) {
    let stored = cold
        .rig
        .bridge
        .catalog
        .stored_plan(&extent.id)
        .await
        .unwrap();
    let parity = stored
        .parity_plan(&extent.id, extent.cipher_size)
        .unwrap()
        .expect("the extent has parity");
    (stored.rows, parity.articles)
}

impl Cold {
    async fn lose<'a>(&self, rows: impl IntoIterator<Item = &'a ArticleRow>) {
        for row in rows {
            self.server.hide(&format!("<{}>", row.message_id)).await;
        }
    }

    async fn restore(&self, row: &ArticleRow) {
        self.server.unhide(&format!("<{}>", row.message_id)).await;
    }

    async fn damage(&self, extent: &ExtentRow, rows: &[ArticleRow], row: &ArticleRow) {
        let end = (row.cipher_offset + row.cipher_len).max(extent.cipher_size);
        let other = vec![0x5au8; end as usize];
        let article = nntp_support::render(rows, row, &other, true);
        self.server.hide(&format!("<{}>", row.message_id)).await;
        let addr = self.server.addr();
        let cfg = nntp_support::nntp_config(&addr.ip().to_string(), addr.port(), USER, PASS);
        let mut client = nntp_support::dial(&cfg).await.unwrap();
        client
            .post_article(&row.message_id, &article)
            .await
            .unwrap();
        client.quit().await;
    }

    fn bodies(&self) -> usize {
        let calls = self.rig.bridge.nntp.calls();
        calls.iter().filter(|call| call.0 == "body").count()
    }

    async fn cold_get(&self, key: &str, extent: &ExtentRow) -> Resp {
        evict(&self.rig, extent).await;
        get(&self.rig, &self.signer, key, &[]).await
    }

    fn nothing_served(&self, resp: &Resp, body: &[u8]) {
        resp.expect_error(503, "ServiceUnavailable");
        assert!(!resp.body.windows(32).any(|w| w == &body[..32]));
        assert!(self.rig.bridge.cache.keys().is_empty(), "nothing is cached");
        assert_eq!(self.rig.bridge.nntp.live(), 0);
        assert_eq!(self.rig.bridge.budget.in_use(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_read_rebuilds_up_to_as_many_lost_articles_as_the_extent_has_parity() {
    let cold = parity_cold().await;
    let body = pattern(41, FULL_EXTENT);
    let extent = cold.put_and_post("full.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    assert_eq!((data.len(), parity.len()), (24, 4));

    for lost in [23usize, 0, 7, 16] {
        cold.lose([&data[lost]]).await;
        let resp = cold.cold_get("full.bin", &extent).await;
        resp.expect(200);
        assert_eq!(sha256(&resp.body), sha256(&body));
        assert!(cached(&cold.rig, &extent));
        assert_eq!(cold.rig.bridge.budget.in_use(), 0);
    }

    cold.lose([&data[11]]).await;
    let resp = cold.cold_get("full.bin", &extent).await;
    cold.nothing_served(&resp, &body);

    cold.restore(&data[0]).await;
    let resp = cold.cold_get("full.bin", &extent).await;
    resp.expect(200);
    assert_eq!(sha256(&resp.body), sha256(&body));
}

#[tokio::test(flavor = "current_thread")]
async fn parity_is_read_only_when_an_article_is_lost() {
    let cold = parity_cold().await;
    let body = pattern(43, 6_500_000);
    let extent = cold.put_and_post("ten.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    assert_eq!((data.len(), parity.len()), (10, 2));

    let before = cold.bodies();
    let resp = cold.cold_get("ten.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
    assert_eq!(cold.bodies() - before, data.len());

    cold.lose([&data[4]]).await;
    let before = cold.bodies();
    let resp = cold.cold_get("ten.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
    assert_eq!(cold.bodies() - before, data.len() + 1 + 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_read_rebuilds_an_article_that_fails_its_hash() {
    let cold = parity_cold().await;
    let body = pattern(47, 6_500_000);
    let extent = cold.put_and_post("ten.bin", &body).await;
    let (data, _) = stripe(&cold, &extent).await;
    cold.damage(&extent, &data, &data[3]).await;
    cold.lose([&data[8]]).await;

    let resp = cold.cold_get("ten.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
    assert!(cached(&cold.rig, &extent));
}

#[tokio::test(flavor = "current_thread")]
async fn a_parity_article_that_fails_its_hash_is_not_used() {
    let cold = parity_cold().await;
    let body = pattern(53, 6_500_000);
    let extent = cold.put_and_post("ten.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    cold.lose([&data[2]]).await;
    let all = [data.clone(), parity.clone()].concat();
    cold.damage(&extent, &all, &parity[0]).await;

    let before = cold.bodies();
    let resp = cold.cold_get("ten.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
    assert_eq!(cold.bodies() - before, data.len() + 1 + 2);

    cold.lose([&parity[1]]).await;
    let resp = cold.cold_get("ten.bin", &extent).await;
    cold.nothing_served(&resp, &body);

    cold.restore(&parity[1]).await;
    cold.lose([&parity[0], &data[9]]).await;
    let resp = cold.cold_get("ten.bin", &extent).await;
    cold.nothing_served(&resp, &body);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_read_rebuilds_with_a_parity_article_lost_too() {
    let cold = parity_cold().await;
    let body = pattern(59, 6_500_000);
    let extent = cold.put_and_post("ten.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    cold.lose([&data[0], &parity[0]]).await;

    let resp = cold.cold_get("ten.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
}

#[tokio::test(flavor = "current_thread")]
async fn a_small_extent_is_rebuilt_from_its_one_parity_article() {
    let cold = parity_cold().await;
    let body = pattern(61, 1_500_000);
    let extent = cold.put_and_post("small.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    assert_eq!((data.len(), parity.len()), (3, 1));
    cold.lose([&data[1]]).await;

    evict(&cold.rig, &extent).await;
    let resp = get_range(&cold.rig, &cold.signer, "small.bin", "bytes=900000-900099").await;
    assert_eq!(resp.expect(206).body, body[900_000..900_100]);
    let resp = cold.cold_get("small.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);

    cold.lose([&data[2]]).await;
    let resp = cold.cold_get("small.bin", &extent).await;
    cold.nothing_served(&resp, &body);
}

#[tokio::test(flavor = "current_thread")]
async fn an_extent_of_one_article_is_rebuilt_from_its_parity_article() {
    let cold = parity_cold().await;
    let body = pattern(67, 40_000);
    let extent = cold.put_and_post("one.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    assert_eq!((data.len(), parity.len()), (1, 1));
    cold.lose([&data[0]]).await;

    let resp = cold.cold_get("one.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
}

#[tokio::test(flavor = "current_thread")]
async fn an_addendum_that_cannot_be_read_rebuilds_nothing() {
    let cold = parity_cold().await;
    let body = pattern(71, 1_500_000);
    let extent = cold.put_and_post("small.bin", &body).await;
    let (data, _) = stripe(&cold, &extent).await;
    let changed = cold
        .rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE extents SET parity = ?2 WHERE id = ?1",
            &[
                SqlValue::Text(extent.id.as_str().into()),
                SqlValue::Blob(vec![1, 0]),
            ],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1);

    let resp = cold.cold_get("small.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);

    cold.lose([&data[1]]).await;
    let resp = cold.cold_get("small.bin", &extent).await;
    cold.nothing_served(&resp, &body);
}

#[tokio::test(flavor = "current_thread")]
async fn a_rebuild_posts_nothing_and_writes_nothing_more() {
    let cold = parity_cold().await;
    let body = pattern(73, 1_500_000);
    let extent = cold.put_and_post("small.bin", &body).await;
    let (data, _) = stripe(&cold, &extent).await;
    let db = &cold.rig.bridge.catalog.sql.inner;
    let sqlite = (db.dialect() == Dialect::Sqlite).then(|| db.sqlite());
    if let Some(sql) = sqlite {
        sql.meter_writes().unwrap();
    }
    let posts = |cold: &Cold| {
        let calls = cold.rig.bridge.nntp.calls();
        calls.iter().filter(|call| call.0 == "post").count()
    };

    let before = sqlite.map(|sql| sql.writes());
    cold.cold_get("small.bin", &extent).await.expect(200);
    let plain = sqlite
        .zip(before)
        .map(|(sql, before)| sql.writes().since(&before));

    cold.lose([&data[2]]).await;
    let (posted, held) = (posts(&cold), cold.server.posted_count().await);
    let before = sqlite.map(|sql| sql.writes());
    let resp = cold.cold_get("small.bin", &extent).await;
    resp.expect(200);
    assert!(resp.body == body);
    if let (Some(sql), Some(before), Some(plain)) = (sqlite, before, plain) {
        let rebuilt = sql.writes().since(&before);
        assert_eq!(rebuilt.writing_statements, plain.writing_statements);
        assert_eq!(rebuilt.billed(), plain.billed());
    }
    assert_eq!(posts(&cold), posted);
    assert_eq!(cold.server.posted_count().await, held);
}

#[tokio::test(flavor = "current_thread")]
async fn a_read_refused_its_rebuild_waits_for_room_for_both() {
    let polls = Rc::new(Cell::new(0u32));
    let weak: Rc<RefCell<Weak<TestBridge<TcpConnector>>>> = Rc::new(RefCell::new(Weak::new()));
    let taken: Rc<RefCell<Option<Charge>>> = Rc::default();
    let sleeper: Sleeper = {
        let (polls, weak, taken) = (polls.clone(), weak.clone(), taken.clone());
        Rc::new(move |ms| {
            if is_watch(ms) {
                return Box::pin(std::future::pending());
            }
            let bridge = weak.borrow().upgrade().expect("rig is alive");
            let held = taken.borrow().as_ref().map_or(0, Charge::bytes);
            assert_eq!(bridge.budget.in_use(), held, "a waiting read holds budget");
            bridge.clock.advance_ms(i64::from(ms));
            polls.set(polls.get() + 1);
            if polls.get() == 2 {
                taken.borrow_mut().take();
            }
            Box::pin(async {})
        })
    };
    let cold = parity_cold_with(Some(sleeper)).await;
    *weak.borrow_mut() = Rc::downgrade(&cold.rig.bridge);
    let body = pattern(79, 1_500_000);
    let extent = cold.put_and_post("small.bin", &body).await;
    let (data, parity) = stripe(&cold, &extent).await;
    cold.lose([&data[1]]).await;
    evict(&cold.rig, &extent).await;

    let budget = &cold.rig.bridge.budget;
    let step = velmora_bridge::fetch::cold_step_bytes(
        extent.cipher_size,
        cold.rig.bridge.cfg.cold_sockets,
    );
    let rebuild = velmora_bridge::fetch::cold_rebuild_bytes(parity[0].cipher_len, 1);
    *taken.borrow_mut() = budget.try_charge(budget.capacity() - step - rebuild + 1);
    assert!(taken.borrow().is_some());

    let before = cold.bodies();
    let resp = get(&cold.rig, &cold.signer, "small.bin", &[]).await;

    resp.expect(200);
    assert!(resp.body == body);
    assert_eq!(polls.get(), 2);
    assert_eq!(cold.bodies() - before, 4 + 5);
    assert_eq!(budget.in_use(), 0);
    assert_eq!(cold.rig.bridge.nntp.live(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_range_keeps_its_admission_turn_while_waiting_to_rebuild() {
    let retrying = Rc::new(tokio::sync::Notify::new());
    let peer_responded_or_queued = Rc::new(tokio::sync::Notify::new());
    let pressure: Rc<RefCell<Option<Charge>>> = Rc::default();
    let real = real_sleeper();
    let sleeper: Sleeper = {
        let retrying = Rc::clone(&retrying);
        let peer = Rc::clone(&peer_responded_or_queued);
        let pressure = Rc::clone(&pressure);
        Rc::new(move |ms| {
            if ms == CHARGE_POLL_MS {
                let retrying = Rc::clone(&retrying);
                let peer = Rc::clone(&peer);
                let pressure = Rc::clone(&pressure);
                return Box::pin(async move {
                    retrying.notify_one();
                    peer.notified().await;
                    pressure.borrow_mut().take();
                });
            }
            if cold_get_backoff(ms) {
                return Box::pin(std::future::pending());
            }
            let first = velmora_bridge::fetch::COLD_POLL_MS;
            if (first..=first + velmora_bridge::fetch::COLD_JITTER_MS).contains(&ms) {
                peer.notify_one();
            }
            real(ms)
        })
    };
    let cold = parity_cold_with(Some(sleeper)).await;
    let rig = &cold.rig;
    let first = pattern(81, 1_500_000);
    let second = pattern(82, 300_000);
    let extent = cold.put_and_post("rebuild.bin", &first).await;
    let peer_extent = cold.put_and_post("peer.bin", &second).await;
    let (data, parity) = stripe(&cold, &extent).await;
    cold.lose([&data[1]]).await;
    evict(rig, &extent).await;
    evict(rig, &peer_extent).await;

    let budget = &rig.bridge.budget;
    let step =
        velmora_bridge::fetch::cold_step_bytes(extent.cipher_size, rig.bridge.cfg.cold_sockets);
    let rebuild = velmora_bridge::fetch::cold_rebuild_bytes(parity[0].cipher_len, 1);
    *pressure.borrow_mut() = Some(
        budget
            .try_charge(budget.capacity() - step - rebuild + 1)
            .unwrap(),
    );

    let rebuilt_first = Cell::new(false);
    let rebuild_get = async {
        let response = get_range(rig, &cold.signer, "rebuild.bin", "bytes=0-9").await;
        rebuilt_first.set(true);
        response
    };
    let peer_get = async {
        retrying.notified().await;
        let response = get_range(rig, &cold.signer, "peer.bin", "bytes=0-9").await;
        peer_responded_or_queued.notify_one();
        (response, rebuilt_first.get())
    };
    let (a, (b, first_completed)) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        futures_util::future::join(rebuild_get, peer_get),
    )
    .await
    .expect("both ranges should finish");

    a.expect(206);
    b.expect(206);
    assert_eq!(a.body, first[..10]);
    assert_eq!(b.body, second[..10]);
    assert!(
        first_completed,
        "the queued range jumped ahead of the rebuild"
    );
    assert_eq!(budget.in_use(), 0);
    assert_eq!(rig.bridge.nntp.live(), 0);
}

thread_local! {
    static COLD_LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

#[tokio::test(flavor = "current_thread")]
async fn an_unrecoverable_extent_is_named_in_the_log() {
    velmora_bridge::trace::log_cold_reads(|line| {
        COLD_LINES.with(|lines| lines.borrow_mut().push(line.to_owned()));
    });
    let cold = parity_cold().await;
    let body = pattern(83, 1_500_000);
    let extent = cold.put_and_post("small.bin", &body).await;
    let (data, _) = stripe(&cold, &extent).await;
    cold.lose([&data[0], &data[1]]).await;

    let resp = cold.cold_get("small.bin", &extent).await;

    cold.nothing_served(&resp, &body);
    let lines = COLD_LINES.with(|lines| lines.borrow().clone());
    let named = format!("extent-unrecoverable extent={}", extent.id);
    assert_eq!(lines.iter().filter(|line| **line == named).count(), 1);
    assert!(lines
        .iter()
        .any(|line| line.contains(" extent-unrecoverable=1 ")));
}

fn speed_var(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "a measurement: run with --ignored --nocapture"]
async fn cold_read_speed() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let sockets = u32::try_from(speed_var("COLD_SPEED_SOCKETS", 8)).unwrap();
            let part_mib = speed_var("COLD_SPEED_PART_MIB", 16).clamp(1, 16);
            let mut server_cfg = ServerConfig::for_test();
            server_cfg.articles = Vec::new();
            server_cfg.missing_ids.clear();
            server_cfg.paced_bytes_per_sec =
                Some(speed_var("COLD_SPEED_BPS", 0)).filter(|&b| b > 0);
            server_cfg.users.insert(
                USER.to_string(),
                UserConfig {
                    password: PASS.to_string(),
                    max_connections: 64,
                },
            );
            let server = TestNntpServer::spawn(server_cfg).await;
            let mut p = provider(&server);
            p.max_conns = 32;
            let mut cfg = config(vec![p]);
            cfg.cold_sockets = sockets;
            cfg.inflight_budget_bytes = speed_var("COLD_SPEED_BUDGET_MIB", 48) << 20;
            let budget = ByteBudget::new(cfg.inflight_budget_bytes)
                .with_sleeper(real_sleeper())
                .with_spawner(local_spawner());
            let rig = rig_with_budget_selected(TcpConnector::default(), cfg, budget);
            rig.bridge
                .catalog
                .seed_permits(&rig.bridge.cfg.providers)
                .await
                .unwrap();
            let (bucket, signer) = rig.standard(BUCKET).await;
            let cold = Cold {
                rig,
                server,
                bucket,
                signer,
            };
            let rig = &cold.rig;
            let (object, part) = (80usize << 20, (part_mib << 20) as usize);
            let parts: Vec<Vec<u8>> = (0..object.div_ceil(part))
                .map(|i| pattern(40 + i as u8, part.min(object - i * part)))
                .collect();
            let extents = cold_parts(&cold, "speed", &parts, &[], &[]).await;
            let whole = parts.concat();
            let cache = &rig.bridge.cache;
            cache.put_delay_ms.set(speed_var("COLD_SPEED_PUT_MS", 0));
            cache
                .put_us_per_mib
                .set(speed_var("COLD_SPEED_PUT_US_PER_MIB", 0));
            cache.get_delay_ms.set(speed_var("COLD_SPEED_GET_MS", 0));
            for run in 0..speed_var("COLD_SPEED_RUNS", 3) {
                for extent in &extents {
                    evict(rig, extent).await;
                }
                let req = cold.signer.sign(
                    rig.now(),
                    Method::Get,
                    &path(BUCKET, "speed"),
                    &[],
                    &[],
                    Vec::new(),
                );
                let began = std::time::Instant::now();
                let response = Rc::clone(&rig.bridge).handle(req.into_request()).await;
                assert_eq!(response.status, 200);
                let RespBody::Stream(mut body) = response.body else {
                    panic!("expected an extent stream");
                };
                let mut chunks = Vec::new();
                let (mut first_byte, mut last_byte) = (None, None);
                while let Some(chunk) = body.next().await {
                    let chunk = chunk.unwrap();
                    if !chunk.is_empty() {
                        let at = began.elapsed();
                        first_byte.get_or_insert(at);
                        last_byte = Some(at);
                        chunks.push(chunk);
                    }
                }
                let total = last_byte.expect("an empty body");
                let got = chunks.concat();
                assert_eq!(got.len(), object);
                assert!(got == whole, "a cold read returned other bytes");
                println!(
                    "cold_read_speed run={run} part_mib={part_mib} sockets={sockets} bytes={} \
                     ttfb_ms={:.1} total_ms={:.1} mib_s={:.2}",
                    got.len(),
                    first_byte.unwrap().as_secs_f64() * 1e3,
                    total.as_secs_f64() * 1e3,
                    got.len() as f64 / f64::from(1 << 20) / total.as_secs_f64(),
                );
            }
        })
        .await;
}
