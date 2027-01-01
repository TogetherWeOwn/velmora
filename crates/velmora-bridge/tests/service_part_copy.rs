mod service_support;

use std::cell::Cell;
use std::rc::Rc;

use base64::{engine::general_purpose::STANDARD, Engine};
use service_support::*;
use velmora::media::{CIPHER_CHUNK_SIZE, HEADER_SIZE};
use velmora_bridge::ingress::PART_STREAM_CHARGE_BYTES;
use velmora_bridge::*;

const BUCKET: &str = "bkt-part-copy";

fn source(key: &str) -> String {
    format!("/{BUCKET}/{}", uri_encode(key, true))
}

fn md5_hex(bytes: &[u8]) -> String {
    hex(&md5::compute(bytes).0)
}

async fn create(rig: &Rig, signer: &Signer, key: &str) -> String {
    let created = rig
        .call(
            signer,
            Method::Post,
            &path(BUCKET, key),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    created.expect(200);
    created.values("UploadId").remove(0)
}

async fn part(rig: &Rig, signer: &Signer, key: &str, id: &str, n: u16, bytes: &[u8]) -> String {
    let n = n.to_string();
    let sent = rig
        .call(
            signer,
            Method::Put,
            &path(BUCKET, key),
            &[("partNumber", &n), ("uploadId", id)],
            &[],
            bytes,
        )
        .await;
    sent.expect(200);
    sent.header("etag").unwrap().to_owned()
}

async fn part_copy(
    rig: &Rig,
    signer: &Signer,
    key: &str,
    id: &str,
    n: u16,
    headers: &[(&str, &str)],
) -> Resp {
    let n = n.to_string();
    rig.call(
        signer,
        Method::Put,
        &path(BUCKET, key),
        &[("partNumber", &n), ("uploadId", id)],
        headers,
        b"",
    )
    .await
}

fn copied_etag(resp: &Resp) -> String {
    resp.values("ETag").remove(0).replace("&quot;", "\"")
}

async fn complete(rig: &Rig, signer: &Signer, key: &str, id: &str, etags: &[String]) -> Resp {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (i, etag) in etags.iter().enumerate() {
        xml.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{etag}</ETag></Part>",
            i + 1
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    rig.call(
        signer,
        Method::Post,
        &path(BUCKET, key),
        &[("uploadId", id)],
        &[("content-type", "application/xml")],
        xml.as_bytes(),
    )
    .await
}

async fn get(rig: &Rig, signer: &Signer, key: &str) -> Resp {
    rig.call(signer, Method::Get, &path(BUCKET, key), &[], &[], b"")
        .await
}

async fn sources(rig: &Rig, signer: &Signer) -> (Vec<u8>, Vec<u8>) {
    let a = pattern(1, 5 * MIB);
    let b = pattern(2, 70_000);
    let id = create(rig, signer, "big").await;
    let etags = [
        part(rig, signer, "big", &id, 1, &a).await,
        part(rig, signer, "big", &id, 2, &b).await,
    ];
    complete(rig, signer, "big", &id, &etags).await.expect(200);
    let one = pattern(3, 300_000);
    rig.put(signer, BUCKET, "one", &one).await.expect(200);
    ([a, b].concat(), one)
}

#[tokio::test(flavor = "current_thread")]
async fn copied_part_in_a_sha256_upload_returns_and_completes_with_checksum() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let bytes = b"copied part";
    rig.put(&signer, BUCKET, "src", bytes).await.expect(200);
    let created = rig
        .call(
            &signer,
            Method::Post,
            &path(BUCKET, "dst"),
            &[("uploads", "")],
            &[("x-amz-checksum-algorithm", "SHA256")],
            b"",
        )
        .await;
    created.expect(200);
    let id = created.values("UploadId").remove(0);
    let part = part_copy(
        &rig,
        &signer,
        "dst",
        &id,
        1,
        &[("x-amz-copy-source", &source("src"))],
    )
    .await;
    part.expect(200);
    let digest = sha256(bytes);
    assert_eq!(part.values("ChecksumSHA256"), vec![STANDARD.encode(digest)]);
    let result = complete(&rig, &signer, "dst", &id, &[copied_etag(&part)]).await;
    result.expect(200);
    let composite = format!("{}-1", STANDARD.encode(sha256(&digest)));
    assert_eq!(
        result.header("x-amz-checksum-sha256"),
        Some(composite.as_str())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn parts_copied_by_range_read_back_and_outlive_the_source() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let (big, one) = sources(&rig, &signer).await;
    let (_, big_extents) = rig.live(&bucket, "big").await.unwrap();
    assert_eq!(rig.count("extents"), 3);

    let id = create(&rig, &signer, "dst").await;
    let aligned = format!("bytes=0-{}", 5 * MIB - 1);
    let (from, to) = (1000, 5 * MIB + 60_000);
    let unaligned = format!("bytes={from}-{}", to - 1);
    let src_big = source("big");
    let src_one = source("one");
    let requests: [Vec<(&str, &str)>; 3] = [
        vec![
            ("x-amz-copy-source", &src_big),
            ("x-amz-copy-source-range", &aligned),
        ],
        vec![
            ("x-amz-copy-source", &src_big),
            ("x-amz-copy-source-range", &unaligned),
        ],
        vec![("x-amz-copy-source", &src_one)],
    ];
    let expected = [&big[..5 * MIB], &big[from..to], &one[..]];
    let mut etags = Vec::new();
    for (i, headers) in requests.iter().enumerate() {
        let r = part_copy(&rig, &signer, "dst", &id, i as u16 + 1, headers).await;
        r.expect(200);
        assert!(r.text().starts_with("<CopyPartResult><LastModified>"));
        let etag = copied_etag(&r);
        assert_eq!(etag, format!("\"{}\"", md5_hex(expected[i])));
        etags.push(etag);
    }
    assert_eq!(rig.count("extents"), 6);
    assert_eq!(rig.count("upload_parts"), 2 + 3);
    let reused = rig
        .bridge
        .catalog
        .sql
        .inner
        .fixture_query(
            "SELECT COUNT(*) FROM upload_parts p JOIN generation_extents g \
         ON g.extent_id = p.extent_id WHERE p.upload_id = ?1",
            &[velmora_bridge::SqlValue::Text(id.as_str().into())],
        )
        .await
        .unwrap();
    assert_eq!(reused, [vec![velmora_bridge::SqlValue::Int(0)]]);

    complete(&rig, &signer, "dst", &id, &etags)
        .await
        .expect(200);
    let whole = expected.concat();
    assert_eq!(get(&rig, &signer, "dst").await.body, whole);
    let (generation, extents) = rig.live(&bucket, "dst").await.unwrap();
    assert_eq!(generation.size, whole.len() as u64);
    assert!(extents
        .iter()
        .all(|e| big_extents.iter().all(|s| s.id != e.id)));

    for key in ["big", "one"] {
        rig.call(&signer, Method::Delete, &path(BUCKET, key), &[], &[], b"")
            .await
            .expect(204);
    }
    rig.bridge.clock.advance_secs(7 * 86_400);
    assert_eq!(
        rig.bridge.run_job(&Job::Gc { v: JOB_VERSION }).await,
        JobOutcome::Ack
    );
    assert_eq!(get(&rig, &signer, "big").await.status, 404);
    assert_eq!(get(&rig, &signer, "dst").await.body, whole);
}

#[tokio::test(flavor = "current_thread")]
async fn a_copied_part_can_replace_an_uploaded_one() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let (_, one) = sources(&rig, &signer).await;
    let id = create(&rig, &signer, "dst").await;
    part(&rig, &signer, "dst", &id, 1, &pattern(9, 4000)).await;
    let r = part_copy(
        &rig,
        &signer,
        "dst",
        &id,
        1,
        &[
            ("x-amz-copy-source", &source("one")),
            ("x-amz-copy-source-range", "bytes=10-109"),
        ],
    )
    .await;
    r.expect(200);
    let etag = copied_etag(&r);
    assert_eq!(rig.count("upload_parts"), 2 + 1);
    complete(&rig, &signer, "dst", &id, &[etag])
        .await
        .expect(200);
    assert_eq!(get(&rig, &signer, "dst").await.body, &one[10..110]);
}

#[tokio::test(flavor = "current_thread")]
async fn requests_the_part_copy_cannot_honour_store_nothing() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.bucket("bkt-other", true).await;
    let (big, _) = sources(&rig, &signer).await;
    let id = create(&rig, &signer, "dst").await;
    let src = source("big");
    let size = big.len();
    let copy = |extra: Vec<(&'static str, String)>| {
        let (rig, signer, id, src) = (&rig, &signer, &id, &src);
        async move {
            let mut headers = vec![("x-amz-copy-source", src.as_str())];
            headers.extend(extra.iter().map(|(n, v)| (*n, v.as_str())));
            part_copy(rig, signer, "dst", id, 1, &headers).await
        }
    };
    let range = |value: &str| vec![("x-amz-copy-source-range", value.to_owned())];

    for bad in [
        format!("bytes=0-{size}"),
        format!("bytes={size}-{size}"),
        "bytes=5-4".to_owned(),
        "bytes=-5".to_owned(),
        "bytes=5-".to_owned(),
        "0-5".to_owned(),
        "bytes=+1-5".to_owned(),
    ] {
        copy(range(&bad)).await.expect_error(400, "InvalidArgument");
    }
    for declared in [true, false] {
        let mut sent = signer.sign(
            rig.now(),
            Method::Put,
            &path(BUCKET, "dst"),
            &[("partNumber", "1"), ("uploadId", &id)],
            &[("x-amz-copy-source", &src)],
            b"body".to_vec(),
        );
        if !declared {
            sent.headers.retain(|(name, _)| name != "content-length");
        }
        rig.send(sent).await.expect_error(400, "InvalidRequest");
    }
    copy(vec![(
        "x-amz-copy-source-if-match",
        "\"00000000000000000000000000000000\"".to_owned(),
    )])
    .await
    .expect_error(412, "PreconditionFailed");
    copy(vec![(
        "x-amz-copy-source-if-unmodified-since",
        "Sat, 01 Jan 2000 00:00:00 GMT".to_owned(),
    )])
    .await
    .expect_error(412, "PreconditionFailed");

    for (from, status, code) in [
        ("/bkt-other/big".to_owned(), 501, "NotImplemented"),
        (format!("/{BUCKET}/big?versionId=1"), 501, "NotImplemented"),
        (source("missing"), 404, "NoSuchKey"),
    ] {
        part_copy(
            &rig,
            &signer,
            "dst",
            &id,
            1,
            &[("x-amz-copy-source", &from)],
        )
        .await
        .expect_error(status, code);
    }
    let query = [("partNumber", "1"), ("uploadId", id.as_str())];
    rig.call(
        &signer,
        Method::Put,
        &path(BUCKET, "dst"),
        &query,
        &[("x-amz-copy-source", &src)],
        b"body",
    )
    .await
    .expect_error(400, "InvalidRequest");
    rig.call(
        &signer,
        Method::Put,
        &path(BUCKET, "dst"),
        &query,
        &[("x-amz-copy-source-range", "bytes=0-3")],
        b"body",
    )
    .await
    .expect_error(400, "InvalidRequest");
    part_copy(
        &rig,
        &signer,
        "dst",
        &id,
        1,
        &[
            ("x-amz-copy-source", &src),
            (
                "x-amz-checksum-sha256",
                "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
            ),
        ],
    )
    .await
    .expect_error(400, "InvalidRequest");
    part_copy(
        &rig,
        &signer,
        "dst",
        "u_00000000000000000000000000",
        1,
        &[("x-amz-copy-source", &src)],
    )
    .await
    .expect_error(404, "NoSuchUpload");
    let reader = rig
        .key("AKIDTESTKEY000000002", secret(), KeyStatus::Active)
        .await;
    rig.grant("AKIDTESTKEY000000002", &bucket, Perm::Ro).await;
    part_copy(&rig, &reader, "dst", &id, 1, &[("x-amz-copy-source", &src)])
        .await
        .expect_error(403, "AccessDenied");

    assert_eq!(rig.count("upload_parts"), 2);
    assert_eq!(rig.count("extents"), 3);
    assert_eq!(rig.bridge.budget.in_use(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_range_larger_than_one_extent_is_refused() {
    let mut cfg = config(Vec::new());
    cfg.max_extent_bytes = 6 * MIB as u64;
    let rig = rig_with_selected(NoNntp, cfg);
    let (_, signer) = rig.standard(BUCKET).await;
    let a = pattern(1, 6 * MIB);
    let b = pattern(2, 100);
    for (key, bytes) in [("a", &a), ("b", &b)] {
        rig.put(&signer, BUCKET, key, bytes).await.expect(200);
    }
    let id = create(&rig, &signer, "ab").await;
    let mut etags = Vec::new();
    for (n, key) in [(1, "a"), (2, "b")] {
        let r = part_copy(
            &rig,
            &signer,
            "ab",
            &id,
            n,
            &[("x-amz-copy-source", &source(key))],
        )
        .await;
        r.expect(200);
        etags.push(copied_etag(&r));
    }
    complete(&rig, &signer, "ab", &id, &etags).await.expect(200);

    let id = create(&rig, &signer, "dst").await;
    let src = source("ab");
    part_copy(&rig, &signer, "dst", &id, 1, &[("x-amz-copy-source", &src)])
        .await
        .expect_error(400, "EntityTooLarge");
    let over = format!("bytes=0-{}", 6 * MIB);
    part_copy(
        &rig,
        &signer,
        "dst",
        &id,
        1,
        &[
            ("x-amz-copy-source", &src),
            ("x-amz-copy-source-range", &over),
        ],
    )
    .await
    .expect_error(400, "EntityTooLarge");
    let most = format!("bytes=100-{}", 6 * MIB + 99);
    let r = part_copy(
        &rig,
        &signer,
        "dst",
        &id,
        1,
        &[
            ("x-amz-copy-source", &src),
            ("x-amz-copy-source-range", &most),
        ],
    )
    .await;
    r.expect(200);
    let etag = copied_etag(&r);
    complete(&rig, &signer, "dst", &id, &[etag])
        .await
        .expect(200);
    assert_eq!(
        get(&rig, &signer, "dst").await.body,
        [&a[100..], &b[..]].concat()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_full_size_extent_is_copied_within_the_byte_budget() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let cap = rig.bridge.cfg.max_extent_bytes;
    assert_eq!(rig.bridge.budget.capacity(), 3 * cap);
    let body = pattern(8, cap as usize);
    rig.put(&signer, BUCKET, "full", &body).await.expect(200);

    let id = create(&rig, &signer, "dst").await;
    let src = source("full");
    let whole = part_copy(&rig, &signer, "dst", &id, 1, &[("x-amz-copy-source", &src)]).await;
    whole.expect(200);
    assert_eq!(rig.bridge.budget.in_use(), 0);
    let range = format!("bytes=1-{}", cap - 1);
    let tail = part_copy(
        &rig,
        &signer,
        "dst",
        &id,
        2,
        &[
            ("x-amz-copy-source", &src),
            ("x-amz-copy-source-range", &range),
        ],
    )
    .await;
    tail.expect(200);
    assert_eq!(rig.bridge.budget.in_use(), 0);
    assert!(rig.bridge.budget.peak() <= rig.bridge.budget.capacity());

    let etags = [copied_etag(&whole), copied_etag(&tail)];
    complete(&rig, &signer, "dst", &id, &etags)
        .await
        .expect(200);
    let read = get(&rig, &signer, "dst").await;
    read.expect(200);
    assert!(read.body == [&body[..], &body[1..]].concat());
}

/// Copies `range` of `from` to a new upload of `dst` as its only part.
async fn copy_one(rig: &Rig, signer: &Signer, from: &str, range: &str) -> (String, Resp) {
    let id = create(rig, signer, "dst").await;
    let headers = [
        ("x-amz-copy-source", source(from)),
        ("x-amz-copy-source-range", range.to_owned()),
    ];
    let headers = headers
        .each_ref()
        .map(|(name, value)| (*name, value.as_str()));
    let copied = part_copy(rig, signer, "dst", &id, 1, &headers).await;
    (id, copied)
}

/// Stores `bytes` as "src" with a good copy in both stores, and gives the
/// key of each: the safety copy, which is read first, and the cache's.
async fn in_both_stores(rig: &Rig, signer: &Signer, bytes: &[u8]) -> (String, String) {
    rig.put(signer, BUCKET, "src", bytes).await.expect(200);
    let safety = rig.bridge.safety.streams.borrow()[0].key.clone();
    let id = ExtentId::new(safety.rsplit('/').next().unwrap());
    let blob = rig.bridge.safety.stored(&safety).unwrap();
    let meta = BlobMeta {
        bucket: &blob.bucket,
        extent: &blob.extent,
        cipher_sha256: &blob.cipher_sha256,
    };
    let cache = id.cache_key();
    let cached = rig
        .bridge
        .cache
        .inner
        .put(&cache, blob.bytes.clone(), &meta);
    cached.await.unwrap();
    (safety, cache)
}

#[tokio::test(flavor = "current_thread")]
async fn a_part_is_copied_in_the_memory_of_an_uploaded_one() {
    let mut cfg = config(Vec::new());
    cfg.inflight_budget_bytes = PART_STREAM_CHARGE_BYTES;
    let rig = rig_with_selected(NoNntp, cfg);
    let (_, signer) = rig.standard(BUCKET).await;
    let (big, _) = sources(&rig, &signer).await;
    let before = rig.bridge.safety.streams.borrow().len();

    let id = create(&rig, &signer, "dst").await;
    let from = source("big");
    let ranges = [(0, 5 * MIB), (777, big.len()), (5 * MIB - 3, 5 * MIB + 2)];
    let mut etags = Vec::new();
    for (n, (start, end)) in ranges.into_iter().enumerate() {
        let range = format!("bytes={start}-{}", end - 1);
        let headers = [
            ("x-amz-copy-source", from.as_str()),
            ("x-amz-copy-source-range", range.as_str()),
        ];
        let copied = part_copy(&rig, &signer, "dst", &id, n as u16 + 1, &headers).await;
        copied.expect(200);
        etags.push(copied_etag(&copied));
        assert_eq!(etags[n], format!("\"{}\"", md5_hex(&big[start..end])));
        assert_eq!(rig.bridge.budget.in_use(), 0);
    }
    for stored in &rig.bridge.safety.streams.borrow()[before..] {
        assert!(stored.stored && stored.taken() == stored.len, "{stored:?}");
        let most = 4 * CIPHER_CHUNK_SIZE + HEADER_SIZE;
        assert!(stored.pieces.iter().all(|n| *n as u64 <= most));
    }

    complete(&rig, &signer, "dst", &id, &etags)
        .await
        .expect(200);
    let want = ranges.map(|(start, end)| &big[start..end]).concat();
    for (at, part) in want.chunks(400_000).enumerate() {
        let first = at * 400_000;
        let range = format!("bytes={first}-{}", first + part.len() - 1);
        let headers = [("range", range.as_str())];
        let dst = path(BUCKET, "dst");
        let read = rig
            .call(&signer, Method::Get, &dst, &[], &headers, b"")
            .await;
        read.expect(206);
        assert!(read.body == part, "{range}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_damaged_or_broken_off_source_copy_is_passed_over() {
    let bytes = pattern(4, 300_000);
    for damaged in [true, false] {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        let (safety, _) = in_both_stores(&rig, &signer, &bytes).await;
        if damaged {
            rig.bridge
                .safety
                .corrupt(&safety, |b| *b.last_mut().unwrap() ^= 1);
        } else {
            rig.bridge.safety.cut_stream.replace(Some(safety));
        }

        let (id, copied) = copy_one(&rig, &signer, "src", "bytes=10-299999").await;
        copied.expect(200);
        let streams = rig.bridge.safety.streams.borrow().clone();
        let [_, refused] = &streams[..] else {
            panic!("one upload and one copy: {streams:?}");
        };
        assert!(refused.failed && !refused.stored);
        assert!(
            !rig.bridge.safety.contains(&refused.key),
            "an unread copy left a blob"
        );

        let etags = [copied_etag(&copied)];
        complete(&rig, &signer, "dst", &id, &etags)
            .await
            .expect(200);
        assert!(get(&rig, &signer, "dst").await.body == bytes[10..]);
        assert_eq!(rig.bridge.budget.in_use(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_source_no_store_can_give_stores_nothing() {
    for lost in [true, false] {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        let (safety, cache) = in_both_stores(&rig, &signer, &pattern(5, 300_000)).await;
        for (store, key) in [(&rig.bridge.safety, &safety), (&rig.bridge.cache, &cache)] {
            match lost {
                true => assert!(store.lose(key)),
                false => assert!(store.corrupt(key, |b| *b.last_mut().unwrap() ^= 1)),
            }
        }
        let before = rig.bridge.safety.keys();
        let (_, copied) = copy_one(&rig, &signer, "src", "bytes=0-299999").await;
        copied.expect_error(503, "ServiceUnavailable");
        assert_eq!(rig.bridge.safety.keys(), before);
        assert_eq!(rig.count("upload_parts"), 0);
        assert_eq!(rig.bridge.budget.in_use(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_the_store_did_not_keep_whole_is_not_a_part() {
    for stops in [true, false] {
        let rig = rig_selected();
        let (_, signer) = rig.standard(BUCKET).await;
        let bytes = pattern(6, 300_000);
        rig.put(&signer, BUCKET, "src", &bytes).await.expect(200);
        if stops {
            rig.bridge.safety.stop_stream_after.set(Some(1));
        } else {
            rig.bridge.safety.false_receipt.set(Some(|mut receipt| {
                receipt.md5[0] ^= 1;
                receipt
            }));
        }
        let (_, copied) = copy_one(&rig, &signer, "src", "bytes=0-299999").await;
        copied.expect_error(500, "InternalError");
        assert_eq!(rig.count("upload_parts"), 0);
        assert_eq!(rig.count("extents"), 1);
        assert_eq!(rig.bridge.budget.in_use(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_empty_source_is_copied_while_the_budget_is_used_up() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "empty", b"").await.expect(200);
    let id = create(&rig, &signer, "dst").await;

    let budget = &rig.bridge.budget;
    let all = budget.try_charge(budget.capacity()).unwrap();
    let from = source("empty");
    let headers = [("x-amz-copy-source", from.as_str())];
    let copied = part_copy(&rig, &signer, "dst", &id, 1, &headers).await;
    copied.expect(200);
    drop(all);

    let etags = [copied_etag(&copied)];
    assert_eq!(etags[0], format!("\"{}\"", md5_hex(b"")));
    complete(&rig, &signer, "dst", &id, &etags)
        .await
        .expect(200);
    assert!(get(&rig, &signer, "dst").await.body.is_empty());
}

fn observe_stream_charge(rig: &Rig) -> Rc<Cell<u64>> {
    let charged = Rc::new(Cell::new(0));
    let (seen, bridge) = (Rc::clone(&charged), Rc::downgrade(&rig.bridge));
    rig.bridge.safety.on_piece.replace(Some(Box::new(move |_| {
        seen.set(bridge.upgrade().unwrap().budget.in_use());
    })));
    charged
}

#[tokio::test(flavor = "current_thread")]
async fn a_copy_fits_the_upload_budget_plus_at_most_one_source_window() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let budget = &rig.bridge.budget;
    let charged = observe_stream_charge(&rig);

    // The last case has room for a whole copy including the authentication tag.
    for (len, extra) in [(320 * 1024, 256 * 1024), (16 * MIB, 0), (64 * 1024, 1024)] {
        let bytes = pattern(8, len);
        rig.put(&signer, BUCKET, "src", &bytes).await.expect(200);
        let id = create(&rig, &signer, "dst").await;
        charged.set(0);
        let etag = part(&rig, &signer, "dst", &id, 1, &bytes).await;
        let upload = charged.get();
        assert!(upload > 0);
        let free = upload + extra;
        let held = budget.try_charge(budget.capacity() - free).unwrap();
        let from = source("src");
        let headers = [("x-amz-copy-source", from.as_str())];
        let copied = part_copy(&rig, &signer, "dst", &id, 1, &headers).await;
        copied.expect(200);
        drop(held);
        assert_eq!(copied_etag(&copied), etag);
        complete(&rig, &signer, "dst", &id, &[etag])
            .await
            .expect(200);
        assert!(get(&rig, &signer, "dst").await.body == bytes);
    }
}

/// A request may hold 1.5 bytes for each byte it charges
/// (`MAX_JOB_BUDGET_NUM`). Limit this check to four chunks because the
/// test stores buffer the entire copy in memory.
#[tokio::test(flavor = "current_thread")]
async fn a_short_copy_charges_for_the_memory_it_holds() {
    const CHUNK: usize = 64 * 1024;
    let rig = rig();
    let (_, signer) = rig.standard(BUCKET).await;
    let bytes = pattern(7, 5 * CHUNK);
    rig.put(&signer, BUCKET, "src", &bytes).await.expect(200);
    let charged = observe_stream_charge(&rig);

    for len in [1, 1000, CHUNK, 2 * CHUNK, 4 * CHUNK] {
        for start in [0, 777] {
            charged.set(0);
            let range = format!("bytes={start}-{}", start + len - 1);
            let before = heap::mark();
            let (_, copied) = copy_one(&rig, &signer, "src", &range).await;
            let held = (heap::peak() - before) as u64;
            copied.expect(200);
            let charged = charged.get();
            assert!(
                held <= charged / 2 * 3,
                "{range}: {held} held, {charged} charged"
            );
        }
    }
}

mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static LIVE: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    pub struct Counting;

    fn moved(by: isize) {
        let _ = LIVE.try_with(|live| {
            let now = live.get() + by;
            live.set(now);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
        });
    }

    // SAFETY: every call goes to the system allocator unchanged; the
    // counters are plain thread-local cells that allocate nothing.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            moved(layout.size() as isize);
            System.alloc(layout)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            moved(-(layout.size() as isize));
            System.dealloc(ptr, layout)
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            moved(new_size as isize - layout.size() as isize);
            System.realloc(ptr, layout, new_size)
        }
    }

    pub fn mark() -> isize {
        let now = LIVE.with(Cell::get);
        PEAK.with(|peak| peak.set(now));
        now
    }

    pub fn peak() -> isize {
        PEAK.with(Cell::get)
    }
}

#[global_allocator]
static HEAP: heap::Counting = heap::Counting;
