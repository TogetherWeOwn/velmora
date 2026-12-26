mod intent_support;
mod service_support;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use futures_util::stream::{self, StreamExt as _};
use intent_support::*;
use service_support::*;
use velmora::media::{ciphertext_size, PLAIN_CHUNK_SIZE};
use velmora_bridge::ingress::{
    stream_charge, stream_item_charge, ByteBudget, STREAM_CHARGE_BYTES, STREAM_ITEM_ALLOWANCE,
};
use velmora_bridge::*;

const CHUNK_64K: usize = PLAIN_CHUNK_SIZE as usize;
const KEY: &str = "k";

fn rows(rig: &Rig) -> (i64, i64, i64) {
    (
        rig.count("extents"),
        rig.count("generations"),
        rig.count("upload_parts"),
    )
}

fn in_pieces(req: Req, piece: usize) -> S3Request {
    let declared_len = req
        .headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok());
    let pieces: Vec<_> = req.body.chunks(piece).map(|c| Ok(c.to_vec())).collect();
    S3Request {
        method: req.method,
        raw_target: req.target,
        headers: req.headers,
        body: Body::Stream {
            declared_len,
            stream: stream::iter(pieces).boxed_local(),
        },
    }
}

async fn create(rig: &Rig, signer: &Signer) -> String {
    let created = rig
        .call(
            signer,
            Method::Post,
            &path(BUCKET, KEY),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    created.expect(200);
    created.values("UploadId").remove(0)
}

async fn complete(rig: &Rig, signer: &Signer, id: &str, etag: &str) -> Resp {
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part>\
         </CompleteMultipartUpload>"
    );
    rig.call(
        signer,
        Method::Post,
        &path(BUCKET, KEY),
        &[("uploadId", id)],
        &[],
        xml.as_bytes(),
    )
    .await
}

fn only_stream(rig: &Rig) -> StreamSeen {
    let streams = rig.bridge.safety.streams.borrow();
    assert_eq!(streams.len(), 1, "{streams:?}");
    streams[0].clone()
}

#[tokio::test(flavor = "current_thread")]
async fn every_mode_and_size_is_stored_as_it_was_sent() {
    let sizes = [
        0,
        1,
        CHUNK_64K - 1,
        CHUNK_64K,
        CHUNK_64K + 1,
        2 * CHUNK_64K,
        3 * CHUNK_64K + 17,
    ];
    for mode in MODES {
        for (seed, len) in sizes.into_iter().enumerate() {
            for piece in [1 << 30, 4099] {
                let rig = rig();
                let (bucket, signer) = rig.standard(BUCKET).await;
                let body = pattern(seed as u8, len);
                let what = format!("{mode:?} {len} in {piece}");

                let req = mode_req(&rig, &signer, KEY, &body, mode);
                let item = req.body.len().min(piece) as u64;
                let r = send_in_pieces(&rig, req, piece).await;
                assert_eq!(r.status, 200, "{what}: {}", r.text());
                assert_eq!(r.header("etag"), Some(md5_etag(&body).as_str()), "{what}");

                let (generation, extents) = rig.live(&bucket, KEY).await.unwrap();
                assert_eq!(generation.size, len as u64, "{what}");
                assert_eq!(generation.etag, md5_etag(&body), "{what}");
                assert_eq!(extents.len(), 1, "{what}");
                let extent = &extents[0];
                let blob = rig.bridge.safety.stored(&extent.id.safety_key()).unwrap();
                assert_eq!(extent.plain_size, len as u64, "{what}");
                assert_eq!(extent.plain_md5, md5::compute(&body).0, "{what}");
                assert_eq!(extent.plain_sha256, sha256(&body), "{what}");
                assert_eq!(extent.cipher_size, blob.bytes.len() as u64, "{what}");
                assert_eq!(
                    Some(extent.cipher_size),
                    ciphertext_size(len as u64),
                    "{what}"
                );
                assert_eq!(extent.cipher_sha256, sha256(&blob.bytes), "{what}");
                assert_eq!(extent.media_header, blob.bytes[..48], "{what}");
                assert_eq!(blob.bucket, bucket.id, "{what}");
                assert_eq!(blob.extent, extent.id, "{what}");

                let seen = only_stream(&rig);
                assert_eq!(seen.len, extent.cipher_size, "{what}");
                assert_eq!(seen.taken(), extent.cipher_size, "{what}");
                assert_eq!(seen.pieces.len(), len.div_ceil(CHUNK_64K).max(1), "{what}");
                assert!(seen.stored && !seen.failed, "{what}");
                assert_eq!(
                    rig.bridge.budget.peak(),
                    stream_charge(len as u64) + stream_item_charge(item),
                    "{what}"
                );
                assert_eq!(rig.bridge.budget.in_use(), 0, "{what}");

                let got = get(&rig, &signer, KEY).await;
                assert_eq!(got.status, 200, "{what}");
                assert!(got.body == body, "{what}");
                assert!(orphans(&rig).is_empty() && broken(&rig).is_empty());
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_part_of_a_whole_extent_is_stored_as_it_was_sent() {
    let rig = rig();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let id = create(&rig, &signer).await;
    let body = pattern(9, 16 * MIB);
    let query = [("partNumber", "1"), ("uploadId", id.as_str())];

    let req = mode_req_at(&rig, &signer, KEY, &query, &body, Mode::UnsignedTrailer);
    let r = send_in_pieces(&rig, req, 100_003).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let etag = r.header("etag").unwrap().to_owned();
    assert_eq!(etag, md5_etag(&body));
    assert_eq!(rig.bridge.budget.peak(), STREAM_CHARGE_BYTES);
    assert_eq!(rig.bridge.budget.in_use(), 0);
    let seen = only_stream(&rig);
    assert_eq!(Some(seen.taken()), ciphertext_size(body.len() as u64));
    assert_eq!(seen.pieces.len(), 256);

    complete(&rig, &signer, &id, &etag).await.expect(200);
    let (generation, extents) = rig.live(&bucket, KEY).await.unwrap();
    assert_eq!(generation.size, body.len() as u64);
    assert_eq!(extents.len(), 1);
    let blob = rig
        .bridge
        .safety
        .stored(&extents[0].id.safety_key())
        .unwrap();
    assert_eq!(extents[0].plain_md5, md5::compute(&body).0);
    assert_eq!(extents[0].plain_sha256, sha256(&body));
    assert_eq!(extents[0].cipher_sha256, sha256(&blob.bytes));
    assert!(get(&rig, &signer, KEY).await.body == body);
    assert!(orphans(&rig).is_empty() && broken(&rig).is_empty());
}

fn assert_nothing_stored(rig: &Rig, before: (i64, i64, i64), blobs_before: &[String], what: &str) {
    let seen = rig.bridge.safety.streams.borrow().last().cloned();
    if let Some(seen) = seen {
        assert!(!seen.stored, "{what}: {seen:?}");
        assert!(seen.taken() < seen.len, "{what}: the final piece was given");
    }
    assert_eq!(blobs(rig), blobs_before, "{what}");
    assert_eq!(rows(rig), before, "{what}");
    assert_eq!(rig.bridge.budget.in_use(), 0, "{what}");
    assert!(orphans(rig).is_empty() && broken(rig).is_empty(), "{what}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_put_stores_no_blob() {
    let body = pattern(2, 3 * CHUNK_64K + 17);
    let count = refused_bodies(&rig(), &Signer::new(AKID, secret()), KEY, &body).len();
    assert_eq!(count, 9);
    for case in 0..count {
        for piece in [1 << 30, 4099] {
            let rig = rig();
            let (_, signer) = rig.standard(BUCKET).await;
            let old = pattern(1, 100);
            rig.put(&signer, BUCKET, KEY, &old).await.expect(200);
            let (before, held) = (rows(&rig), blobs(&rig));
            rig.bridge.safety.streams.borrow_mut().clear();
            let puts = rig.bridge.safety.puts.borrow().len();

            let (what, req, http, code) =
                refused_bodies(&rig, &signer, KEY, &body).swap_remove(case);
            send_in_pieces(&rig, req, piece)
                .await
                .expect_error(http, code);

            let what = format!("{what} in {piece}");
            let seen = only_stream(&rig);
            assert!(seen.failed, "{what}: {seen:?}");
            let given = seen.pieces.len();
            assert!(piece > 4099 || (2..=3).contains(&given), "{what}: {seen:?}");
            assert_eq!(rig.bridge.safety.puts.borrow().len(), puts, "{what}");
            assert_nothing_stored(&rig, before, &held, &what);
            assert!(get(&rig, &signer, KEY).await.body == old, "{what}");

            rig.put(&signer, BUCKET, KEY, &body).await.expect(200);
            assert!(get(&rig, &signer, KEY).await.body == body, "{what}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_part_stores_no_blob() {
    let body = pattern(3, 3 * CHUNK_64K + 17);
    let count = refused_bodies(&rig(), &Signer::new(AKID, secret()), KEY, &body).len();
    for case in 0..count {
        for piece in [1 << 30, 4099] {
            let rig = rig();
            let (_, signer) = rig.standard(BUCKET).await;
            let id = create(&rig, &signer).await;
            let query = [("partNumber", "1"), ("uploadId", id.as_str())];
            let (before, held) = (rows(&rig), blobs(&rig));
            assert_eq!(before, (0, 0, 0));

            let (what, req, http, code) =
                refused_bodies_at(&rig, &signer, KEY, &query, &body).swap_remove(case);
            send_in_pieces(&rig, req, piece)
                .await
                .expect_error(http, code);

            let what = format!("{what} in {piece}");
            let seen = only_stream(&rig);
            assert!(seen.failed, "{what}: {seen:?}");
            let given = seen.pieces.len();
            assert!(piece > 4099 || (2..=3).contains(&given), "{what}: {seen:?}");
            assert!(rig.bridge.safety.puts.borrow().is_empty(), "{what}");
            assert_nothing_stored(&rig, before, &held, &what);

            let req = mode_req_at(&rig, &signer, KEY, &query, &body, Mode::Literal);
            let sent = rig.send(req).await;
            assert_eq!(sent.status, 200, "{what}: {}", sent.text());
            let etag = sent.header("etag").unwrap().to_owned();
            complete(&rig, &signer, &id, &etag).await.expect(200);
            assert!(get(&rig, &signer, KEY).await.body == body, "{what}");
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_body_refused_before_its_first_chunk_gives_the_store_nothing() {
    let rig = rig();
    let (_, signer) = rig.standard(BUCKET).await;
    let before = rows(&rig);

    let body = pattern(4, 3 * CHUNK_64K);
    let mut req = mode_req(&rig, &signer, KEY, &body, Mode::SignedChunks);
    req.body[0] = b'z';
    let r = rig.send(req).await;
    assert_eq!(r.status / 100, 4, "{}", r.text());
    let seen = only_stream(&rig);
    assert!(seen.failed && seen.pieces.is_empty(), "{seen:?}");
    assert_nothing_stored(&rig, before, &[], "bad framing");

    rig.bridge.safety.streams.borrow_mut().clear();
    let body = pattern(5, CHUNK_64K);
    let (what, req, http, code) = refused_bodies(&rig, &signer, KEY, &body).swap_remove(0);
    rig.send(req).await.expect_error(http, code);
    let seen = only_stream(&rig);
    assert!(seen.failed && seen.pieces.is_empty(), "{what}: {seen:?}");
    assert_nothing_stored(&rig, before, &[], what);
}

#[tokio::test(flavor = "current_thread")]
async fn a_body_that_fails_on_its_way_stores_no_blob() {
    let body = pattern(6, 3 * CHUNK_64K + 17);
    for good in [0, 1, 20, 49] {
        let rig = rig();
        let (_, signer) = rig.standard(BUCKET).await;
        let before = rows(&rig);
        let mut request = in_pieces(mode_req(&rig, &signer, KEY, &body, Mode::Unsigned), 4099);
        let Body::Stream {
            declared_len,
            stream,
        } = request.body
        else {
            panic!("no body");
        };
        let cut = stream
            .take(good)
            .chain(stream::iter([Err(BridgeError::Invalid("client gone"))]));
        request.body = Body::Stream {
            declared_len,
            stream: cut.boxed_local(),
        };
        let r = Resp::collect(Rc::clone(&rig.bridge).handle(request).await).await;
        r.expect_error(400, "IncompleteBody");
        assert_nothing_stored(&rig, before, &[], &format!("after {good} pieces"));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_store_that_fails_is_a_500_without_a_row() {
    let body = pattern(7, 3 * CHUNK_64K + 17);
    for stop in [Some(0), Some(2), None] {
        let rig = rig();
        let (_, signer) = rig.standard(BUCKET).await;
        let before = rows(&rig);
        rig.bridge.safety.stop_stream_after.set(stop);
        rig.bridge.safety.fail_put.set(stop.is_none());

        let pulled = Rc::new(Cell::new(0usize));
        let mut request = in_pieces(mode_req(&rig, &signer, KEY, &body, Mode::Unsigned), 4099);
        let Body::Stream {
            declared_len,
            stream,
        } = request.body
        else {
            panic!("no body");
        };
        let count = Rc::clone(&pulled);
        request.body = Body::Stream {
            declared_len,
            stream: stream
                .inspect(move |_| count.set(count.get() + 1))
                .boxed_local(),
        };
        let r = Resp::collect(Rc::clone(&rig.bridge).handle(request).await).await;
        r.expect_error(500, "InternalError");
        assert_eq!(rows(&rig), before, "{stop:?}");
        assert!(blobs(&rig).is_empty(), "{stop:?}");
        assert_eq!(rig.bridge.budget.in_use(), 0, "{stop:?}");
        let all = body.len().div_ceil(4099);
        match stop {
            Some(n) => assert!(pulled.get() <= (n + 1) * CHUNK_64K / 4099 + 2, "{stop:?}"),
            None => assert_eq!(pulled.get(), all),
        }

        rig.bridge.safety.stop_stream_after.set(None);
        rig.bridge.safety.fail_put.set(false);
        rig.put(&signer, BUCKET, KEY, &body).await.expect(200);
        assert!(get(&rig, &signer, KEY).await.body == body, "{stop:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_blob_the_store_reports_differently_is_never_named() {
    let lies: [ReceiptLie; 2] = [
        |r| PutReceipt {
            size: r.size - 1,
            ..r
        },
        |mut r| {
            r.md5[15] ^= 1;
            r
        },
    ];
    let body = pattern(8, 3 * CHUNK_64K + 17);
    for (case, lie) in lies.into_iter().enumerate() {
        let rig = rig();
        let (bucket, signer) = rig.standard(BUCKET).await;
        let id = create(&rig, &signer).await;
        let query = [("partNumber", "1"), ("uploadId", id.as_str())];
        let before = rows(&rig);
        rig.bridge.safety.false_receipt.set(Some(lie));

        rig.put(&signer, BUCKET, "object", &body)
            .await
            .expect_error(500, "InternalError");
        let req = mode_req_at(&rig, &signer, KEY, &query, &body, Mode::Literal);
        rig.send(req).await.expect_error(500, "InternalError");

        assert_eq!(rows(&rig), before, "case {case}");
        assert!(rig.live(&bucket, "object").await.is_none(), "case {case}");
        assert_eq!(rig.bridge.budget.in_use(), 0, "case {case}");
        assert_eq!(orphans(&rig).len(), 2, "case {case}");
        assert!(broken(&rig).is_empty(), "case {case}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_store_is_fed_while_the_body_arrives() {
    for piece in [1021, 4099, CHUNK_64K, 5 * CHUNK_64K] {
        let rig = rig();
        let (_, signer) = rig.standard(BUCKET).await;
        let body = pattern(10, 16 * CHUNK_64K + 5);

        let read = Rc::new(Cell::new(0usize));
        let at_piece = Rc::new(RefCell::new(Vec::new()));
        let (count, log) = (Rc::clone(&read), Rc::clone(&at_piece));
        *rig.bridge.safety.on_piece.borrow_mut() =
            Some(Box::new(move |_| log.borrow_mut().push(count.get())));

        let mut request = in_pieces(mode_req(&rig, &signer, KEY, &body, Mode::Unsigned), piece);
        let Body::Stream {
            declared_len,
            stream,
        } = request.body
        else {
            panic!("no body");
        };
        let count = Rc::clone(&read);
        request.body = Body::Stream {
            declared_len,
            stream: stream
                .inspect(move |bytes| {
                    count.set(count.get() + bytes.as_ref().map_or(0, Vec::len));
                })
                .boxed_local(),
        };
        let r = Resp::collect(Rc::clone(&rig.bridge).handle(request).await).await;
        assert_eq!(r.status, 200, "{}", r.text());

        let at_piece = at_piece.borrow().clone();
        assert_eq!(at_piece.len(), 17, "pieces of {piece}");
        for (i, read) in at_piece.iter().enumerate() {
            let sealed = (i + 1) * CHUNK_64K;
            if i + 1 < at_piece.len() {
                assert!(
                    *read < sealed + CHUNK_64K + piece,
                    "piece {i} of {piece}: {read} read, {sealed} given"
                );
            } else {
                assert_eq!(*read, body.len(), "the final piece waits for the end");
            }
        }
        assert!(at_piece[0] < body.len() / 2, "pieces of {piece}");
        assert!(get(&rig, &signer, KEY).await.body == body);
    }
}

#[test]
fn the_charge_is_a_window_and_never_more_than_a_held_body() {
    assert_eq!(stream_charge(0), 0);
    assert_eq!(stream_charge(1), 2);
    assert_eq!(stream_charge(100_000), 200_000);
    assert_eq!(stream_charge(STREAM_CHARGE_BYTES / 2), STREAM_CHARGE_BYTES);
    assert_eq!(stream_charge(16 * MIB as u64), STREAM_CHARGE_BYTES);
    assert_eq!(stream_charge(u64::MAX), STREAM_CHARGE_BYTES);
    assert_eq!(STREAM_CHARGE_BYTES, 8 * (64 * 1024 + 16));
}

type StreamEnds = Rc<RefCell<Vec<(bool, u64)>>>;

fn one_upload_rig() -> (Rig, StreamEnds) {
    let budget = ByteBudget::new(STREAM_CHARGE_BYTES);
    let rig = rig_with_budget(NoNntp, config(Vec::new()), budget);
    let ends = Rc::new(RefCell::new(Vec::new()));
    let (log, bridge) = (Rc::clone(&ends), Rc::downgrade(&rig.bridge));
    *rig.bridge.safety.at_stream_end.borrow_mut() = Some(Box::new(move |whole| {
        let bridge = bridge.upgrade().expect("the bridge of the rig");
        log.borrow_mut().push((whole, bridge.budget.in_use()))
    }));
    (rig, ends)
}

#[tokio::test(flavor = "current_thread")]
async fn a_long_body_item_is_charged_while_it_is_held() {
    let allowance = STREAM_ITEM_ALLOWANCE as usize;
    assert_eq!(stream_item_charge(0), 0);
    assert_eq!(stream_item_charge(4096), 0);
    assert_eq!(stream_item_charge(STREAM_ITEM_ALLOWANCE), 0);
    assert_eq!(
        stream_item_charge(STREAM_ITEM_ALLOWANCE + 1),
        2 * (STREAM_ITEM_ALLOWANCE + 1)
    );
    assert_eq!(stream_item_charge(u64::MAX), u64::MAX);

    let body = pattern(12, 2 * MIB + 5);
    let digest = sha256(&body);
    for (piece, longest) in [
        (4096, 0),
        (allowance, 0),
        (allowance + 1, allowance + 1),
        (MIB, MIB),
        (4 * MIB, body.len()),
    ] {
        let (rig, ends) = one_upload_rig();
        let (bucket, signer) = rig.standard(BUCKET).await;
        let at_piece = Rc::new(RefCell::new(Vec::new()));
        let (log, bridge) = (Rc::clone(&at_piece), Rc::downgrade(&rig.bridge));
        *rig.bridge.safety.on_piece.borrow_mut() = Some(Box::new(move |_| {
            let bridge = bridge.upgrade().expect("the bridge of the rig");
            log.borrow_mut().push(bridge.budget.in_use())
        }));
        let req = mode_req(&rig, &signer, KEY, &body, Mode::Unsigned);
        let r = send_in_pieces(&rig, req, piece).await;
        assert_eq!(r.status, 200, "pieces of {piece}: {}", r.text());
        assert_eq!(
            rig.bridge.budget.peak(),
            STREAM_CHARGE_BYTES + 2 * longest as u64,
            "pieces of {piece}"
        );
        let at_piece = at_piece.borrow().clone();
        assert_eq!(at_piece.len(), body.len().div_ceil(CHUNK_64K));
        assert_eq!(at_piece.last(), Some(&STREAM_CHARGE_BYTES), "{piece}");
        if piece > body.len() {
            let held = STREAM_CHARGE_BYTES + 2 * body.len() as u64;
            assert!(at_piece[..at_piece.len() - 1].iter().all(|n| *n == held));
        }
        assert_eq!(
            *ends.borrow(),
            [(true, STREAM_CHARGE_BYTES)],
            "pieces of {piece}"
        );
        assert_eq!(rig.bridge.budget.in_use(), 0, "pieces of {piece}");
        let (_, extents) = rig.live(&bucket, KEY).await.unwrap();
        assert_eq!(extents[0].plain_sha256, digest, "pieces of {piece}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_long_body_item_is_given_back_when_the_upload_fails() {
    let body = pattern(13, 2 * MIB);
    let item = 2 * MIB as u64;

    let (rig, ends) = one_upload_rig();
    let (_, signer) = rig.standard(BUCKET).await;
    let mut req = mode_req(&rig, &signer, KEY, &body, Mode::Unsigned);
    req.body.truncate(body.len() - 1);
    let r = send_in_pieces(&rig, req, MIB).await;
    r.expect_error(400, "IncompleteBody");
    assert_eq!(rig.bridge.budget.peak(), STREAM_CHARGE_BYTES + item);
    assert_eq!(*ends.borrow(), [(false, STREAM_CHARGE_BYTES)]);
    assert_eq!(rig.bridge.budget.in_use(), 0);

    let (rig, ends) = one_upload_rig();
    let (_, signer) = rig.standard(BUCKET).await;
    let mut request = in_pieces(mode_req(&rig, &signer, KEY, &body, Mode::Unsigned), MIB);
    let Body::Stream {
        declared_len,
        stream,
    } = request.body
    else {
        panic!("no body");
    };
    request.body = Body::Stream {
        declared_len,
        stream: stream
            .take(1)
            .chain(stream::iter([Err(BridgeError::Invalid("client gone"))]))
            .boxed_local(),
    };
    let r = Resp::collect(Rc::clone(&rig.bridge).handle(request).await).await;
    r.expect_error(400, "IncompleteBody");
    assert_eq!(rig.bridge.budget.peak(), STREAM_CHARGE_BYTES + item);
    assert_eq!(*ends.borrow(), [(false, STREAM_CHARGE_BYTES)]);
    assert_eq!(rig.bridge.budget.in_use(), 0);

    let (rig, ends) = one_upload_rig();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.bridge.safety.stop_stream_after.set(Some(1));
    let req = mode_req(&rig, &signer, KEY, &body, Mode::Unsigned);
    let r = send_in_pieces(&rig, req, MIB).await;
    r.expect_error(500, "InternalError");
    assert_eq!(rig.bridge.budget.peak(), STREAM_CHARGE_BYTES + item);
    assert!(ends.borrow().is_empty());
    assert_eq!(rig.bridge.budget.in_use(), 0);
    assert!(blobs(&rig).is_empty());
}

/// The bodies arrive in items of 4 KiB, as a deployed Worker gets them.
#[tokio::test(flavor = "current_thread")]
async fn whole_extents_are_stored_at_once_within_a_small_budget() {
    const AT_ONCE: u64 = 4;
    let budget = ByteBudget::new(AT_ONCE * STREAM_CHARGE_BYTES);
    let mut rig = rig_with_budget(NoNntp, config(Vec::new()), budget);
    let (bucket, signer) = rig.standard(BUCKET).await;
    let uploads: Vec<_> = (0..AT_ONCE)
        .map(|i| (format!("k{i}"), pattern(i as u8, 16 * MIB)))
        .collect();

    *rig.bridge.safety.hold_put_prefix.borrow_mut() = Some("x/".into());
    let sends = uploads.iter().map(|(key, body)| {
        let req = mode_req(&rig, &signer, key, body, Mode::Unsigned);
        send_in_pieces(&rig, req, 4096)
    });
    let all = futures_util::future::join_all(sends);
    let release = async {
        let deadline = std::time::Instant::now() + HOLD_TIMEOUT;
        while rig.bridge.safety.streams.borrow().len() < AT_ONCE as usize
            || rig
                .bridge
                .safety
                .streams
                .borrow()
                .iter()
                .any(|s| s.taken() < s.len)
        {
            if std::time::Instant::now() >= deadline {
                let streams = rig.bridge.safety.streams.borrow();
                let seen: Vec<_> = streams
                    .iter()
                    .map(|s| (&s.key, s.len, s.taken(), s.failed))
                    .collect();
                panic!("uploads did not reach the store: {seen:?}");
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(rig.bridge.budget.in_use(), AT_ONCE * STREAM_CHARGE_BYTES);
        *rig.bridge.safety.hold_put_prefix.borrow_mut() = None;
    };
    let (answers, ()) = futures_util::future::join(all, release).await;
    for r in &answers {
        assert_eq!(r.status, 200, "{}", r.text());
    }
    assert_eq!(rig.bridge.budget.peak(), AT_ONCE * STREAM_CHARGE_BYTES);
    assert_eq!(rig.bridge.budget.in_use(), 0);

    let bridge = Rc::get_mut(&mut rig.bridge).unwrap();
    bridge.budget = ByteBudget::new(bridge.cfg.inflight_budget_bytes);
    for (key, body) in uploads {
        let got = get(&rig, &signer, &key).await;
        got.expect(200);
        assert!(got.body == body, "wrong body for {key}");

        let (_, extents) = rig.live(&bucket, &key).await.unwrap();
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].plain_sha256, sha256(&body));
        assert!(rig.bridge.safety.contains(&extents[0].id.safety_key()));
    }
}
