//! The normal format-2 writer (multipart Complete) and the recovery readers
//! across the 4,096-extent segment split, at the writer's own segment size.
//! The layout is checked from the stored blobs, not through a reader.

mod intent_support;
mod service_support;

use base64::{engine::general_purpose::STANDARD, Engine};
use intent_support::*;
use serde_json::{json, Value};
use service_support::*;
use velmora_bridge::crypto::open_manifest;
use velmora_bridge::recovery::{
    read_segment, read_stored_generation, Layout, StoredGeneration, MAX_SEGMENTS,
};
use velmora_bridge::*;

const OWNER: &str = "t_zqboundary";
const KEY: &str = "zq-boundary";
const SEGMENT: u32 = 4096;
/// The writer only segments a record of more than 10,000 extents, so these
/// end the third segment one short, full, and one over.
const SEGMENTED: [u32; 3] = [3 * SEGMENT - 1, 3 * SEGMENT, 3 * SEGMENT + 1];
const SINGLE: [u32; 3] = [SEGMENT - 1, SEGMENT, SEGMENT + 1];

struct Written {
    rig: Rig,
    bucket: Bucket,
    generation: GenerationRow,
    extents: Vec<ExtentRow>,
}

/// `n` staged extents in parts of two (the last part one if `n` is odd),
/// with uneven sizes, then the normal Complete.
async fn write(n: u32) -> Written {
    let mut cfg = config(Vec::new());
    cfg.records = Layout::tenant(OWNER).unwrap();
    cfg.max_object_extents = config::MAX_OBJECT_EXTENTS_LIMIT;
    let rig = rig_with_selected(NoNntp, cfg);
    let bucket = rig.bucket_owned(BUCKET, false, OWNER).await;
    let signer = rig.key_of(AKID, secret(), KeyStatus::Active, OWNER).await;
    rig.grant(AKID, &bucket, Perm::Rw).await;
    let created = rig
        .call(
            &signer,
            Method::Post,
            &path(BUCKET, KEY),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    created.expect(200);
    let upload = created.values("UploadId").remove(0);

    let db = &rig.bridge.catalog.sql.inner;
    let sqlite =
        format!("WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i+1 < {n}) ");
    let postgres = format!(
        "WITH n(i) AS (SELECT generate_series(0, {})::bigint) ",
        n - 1
    );
    let rows = db.fixture(&sqlite, &postgres);
    let id = db.fixture("printf('x_%026x', i)", "'x_' || lpad(to_hex(i), 26, '0')");
    let size = |i: &str| format!("(8388608 + ({i}) % 251)");
    let (this, next) = (size("i"), size("i + 1"));
    db.fixture_exec(
        &format!(
            "{rows}INSERT INTO extents(id, bucket_id, state, plain_size, cipher_size, media_header, \
             wrapped_file_key, plain_md5, plain_sha256, cipher_sha256, safety_state, created_at) \
             SELECT {id}, ?1, 'staged', {this}, {this} + 40, ?2, ?3, ?4, ?5, ?5, 'held', ?6 FROM n"
        ),
        &[
            SqlValue::Text(bucket.id.as_str().to_owned()),
            SqlValue::Blob(vec![1; 48]),
            SqlValue::Blob(vec![2; 73]),
            SqlValue::Blob(vec![3; 16]),
            SqlValue::Blob(vec![4; 32]),
            SqlValue::Int(rig.now().0),
        ],
    )
    .await
    .unwrap();
    let upload_id = SqlValue::Text(upload.clone());
    db.fixture_exec(
        &format!(
            "{rows}INSERT INTO upload_parts(upload_id, part_number, extent_id, size, etag, uploaded_at) \
             SELECT ?1, i / 2 + 1, {id}, {this} + CASE WHEN i + 1 < {n} THEN {next} ELSE 0 END, ?2, ?3 \
             FROM n WHERE i % 2 = 0"
        ),
        &[
            upload_id.clone(),
            SqlValue::Text(md5_etag(b"part")),
            SqlValue::Int(rig.now().0),
        ],
    )
    .await
    .unwrap();
    db.fixture_exec(
        &format!(
            "{rows}INSERT INTO upload_part_extents(upload_id, part_number, extent_id, piece) \
             SELECT ?1, i / 2 + 1, {id}, 1 FROM n WHERE i % 2 = 1"
        ),
        &[upload_id],
    )
    .await
    .unwrap();

    let mut xml = String::from("<CompleteMultipartUpload>");
    for part in 1..=n.div_ceil(2) {
        let etag = md5_etag(b"part");
        xml.push_str(&format!(
            "<Part><PartNumber>{part}</PartNumber><ETag>{etag}</ETag></Part>"
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    let done = rig
        .call(
            &signer,
            Method::Post,
            &path(BUCKET, KEY),
            &[("uploadId", &upload)],
            &[("content-type", "application/xml")],
            xml.as_bytes(),
        )
        .await;
    done.expect(200);
    let generation = rig
        .bridge
        .catalog
        .live_generation(&bucket.id, KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(generation.extent_count, n);
    let extents = rig
        .bridge
        .catalog
        .extents_in(&generation.id, 0, generation.size)
        .await
        .unwrap();
    assert_eq!(extents.len(), n as usize);
    for (seq, e) in extents.iter().enumerate() {
        assert_eq!(e.seq, Some(seq as u32));
        assert_eq!(e.bucket_id, bucket.id);
    }
    Written {
        rig,
        bucket,
        generation,
        extents,
    }
}

#[expect(clippy::disallowed_types)]
fn opened(w: &Written, name: &str) -> (Vec<u8>, Value) {
    let blob = w.rig.bridge.safety.inner.stored(name).unwrap();
    assert_eq!(
        blob.bucket, w.bucket.id,
        "{name} is stored for another bucket"
    );
    let plain = open_manifest(&w.rig.bridge.kek, name, &blob.bytes).unwrap();
    (blob.bytes, serde_json::from_slice(&plain).unwrap())
}

#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
fn int(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

/// The stored head and segments, checked against the catalogue placements
/// without any reader: names, digests, owner, order, counts and sizes. The
/// records as pg_inventory reads them, and the catalogue they must match.
#[expect(clippy::disallowed_methods, clippy::disallowed_types)]
async fn verified(n: u32) -> Value {
    let w = write(n).await;
    let layout = &w.rig.bridge.cfg.records;
    assert_eq!(layout.root(), format!("m/x/{OWNER}/"));
    let head_key = layout.generation_key(&w.generation.id);
    let (_, head) = opened(&w, &head_key);
    assert_eq!(head["v"], 2, "{n} extents: not a segmented record");
    assert_eq!(head["bucket"]["id"], w.bucket.id.as_str());
    assert_eq!(head["bucket"]["owner"], OWNER);
    assert_eq!(head["generation"]["id"], w.generation.id.as_str());
    assert_eq!(head["generation"]["key"], KEY);
    assert_eq!(int(&head["generation"]["size"]), w.generation.size);
    assert_eq!(head["generation"]["etag"], w.generation.etag);

    let set = head["set"].as_str().unwrap();
    let entries = head["segments"].as_array().unwrap();
    let counts: Vec<u32> = (0..n)
        .step_by(SEGMENT as usize)
        .map(|s| (n - s).min(SEGMENT))
        .collect();
    assert_eq!(entries.len(), counts.len());
    let prefix = format!("{}seg/{set}/", layout.root());
    let stored = w.rig.bridge.safety.list(&prefix, "", 1000).await.unwrap();
    let names: Vec<String> = (0..counts.len())
        .map(|i| format!("{prefix}{i:05}"))
        .collect();
    assert_eq!(stored, names);

    let (mut seq, mut offset) = (0u64, 0u64);
    let mut segments = Vec::new();
    let mut shown = Vec::new();
    for (i, ((entry, name), count)) in entries.iter().zip(&names).zip(&counts).enumerate() {
        let (sealed, segment) = opened(&w, name);
        let digest = STANDARD.decode(entry["sha256"].as_str().unwrap()).unwrap();
        assert_eq!(digest, sha256(&sealed).to_vec(), "segment {i} digest");
        assert_eq!(
            (segment["v"].clone(), segment["set"].clone()),
            (json!(2), json!(set))
        );
        assert_eq!(int(&segment["index"]), i as u64);
        let records = segment["extents"].as_array().unwrap();
        assert_eq!(records.len() as u32, *count, "segment {i} count");
        assert_eq!(int(&entry["count"]) as u32, *count);
        assert_eq!(
            (int(&entry["seq"]), int(&entry["plain_offset"])),
            (seq, offset)
        );
        let first = seq;
        for r in records {
            let e = &w.extents[seq as usize];
            assert_eq!(
                r["id"],
                e.id.as_str(),
                "extent {seq} is not the catalogue's"
            );
            assert_eq!(int(&r["seq"]), seq);
            assert_eq!(Some(int(&r["plain_offset"])), e.plain_offset);
            assert_eq!(int(&r["plain_size"]), e.plain_size);
            assert_eq!(int(&r["cipher_size"]), e.cipher_size);
            seq += 1;
            offset += e.plain_size;
        }
        assert_eq!(
            int(&entry["plain_size"]),
            offset - int(&entry["plain_offset"])
        );
        shown.push(format!(
            "#{i} seq {first}..={} count {count} plain {} sealed {}",
            seq - 1,
            int(&entry["plain_size"]),
            sealed.len()
        ));
        segments.push(json!({"name": name, "sealed": STANDARD.encode(&sealed), "record": segment}));
    }
    assert_eq!((seq, offset), (u64::from(n), w.generation.size));
    eprintln!(
        "{n} extents: format 2, {} segments, {} bytes: {}",
        counts.len(),
        w.generation.size,
        shown.join("; ")
    );

    // The bridge's own recovery path: its reader, then a replay into an
    // emptied catalogue.
    let safety = &w.rig.bridge.safety;
    let Some(StoredGeneration::Segmented(read)) =
        read_stored_generation(safety, &w.rig.bridge.kek, &head_key)
            .await
            .unwrap()
    else {
        panic!("the reader does not take the head");
    };
    assert_eq!(read.generation(), w.generation);
    let mut placements = Vec::new();
    for i in 0..read.segments.len() {
        for r in read_segment(safety, &w.rig.bridge.kek, layout, &read, i)
            .await
            .unwrap()
        {
            placements.push(ExtentPlacement {
                extent_id: ExtentId::new(r.id),
                seq: r.seq,
                plain_offset: r.plain_offset,
            });
        }
    }
    let want: Vec<_> = w
        .extents
        .iter()
        .map(|e| (e.id.clone(), e.seq.unwrap(), e.plain_offset.unwrap()))
        .collect();
    let got: Vec<_> = placements
        .iter()
        .map(|p| (p.extent_id.clone(), p.seq, p.plain_offset))
        .collect();
    assert_eq!(got, want);
    // Statistics taken after the emptying, as on a restore target, so the
    // replay plans against tables it believes empty.
    sql(
        &w.rig,
        "DELETE FROM upload_part_extents; DELETE FROM upload_parts; DELETE FROM uploads;
         DELETE FROM outbox; DELETE FROM objects; DELETE FROM generation_extents;
         UPDATE extents SET state='staged', generation_id=NULL, seq=NULL, plain_offset=NULL;
         DELETE FROM generations; DELETE FROM key_floors; ANALYZE;",
    );
    let began = std::time::Instant::now();
    let replayed = w
        .rig
        .in_replay(w.rig.bridge.catalog.replay_publish(
            UnixMs(0),
            &read.generation(),
            &placements,
            w.rig.now(),
        ))
        .await
        .unwrap();
    // Under a second here; a plan that reruns the retiring set per outbox
    // row takes over ten, and fails only once it passes the 20s timeout.
    let took = began.elapsed();
    assert!(
        took < std::time::Duration::from_secs(5),
        "replay took {took:?}"
    );
    assert_eq!(replayed, velmora_bridge::replay::ReplayPublish::Published);
    let live = w
        .rig
        .bridge
        .catalog
        .live_generation(&w.bucket.id, KEY)
        .await
        .unwrap();
    assert_eq!(live.as_ref(), Some(&w.generation));
    let restored = w
        .rig
        .bridge
        .catalog
        .extents_in(&w.generation.id, 0, w.generation.size)
        .await
        .unwrap();
    assert_eq!(restored, w.extents);

    let g = &w.generation;
    json!({
        "extents": n,
        "name": head_key,
        "record": head,
        "segments": segments,
        "catalogue": {
            "bucket": {"id": w.bucket.id.as_str(), "name": w.bucket.name, "owner": OWNER,
                       "at": w.bucket.created_at.0, "kek_version": w.bucket.kek_version,
                       "disposable": w.bucket.disposable,
                       "key": sha256(&w.bucket.bdk_wrapped).iter().map(|b| format!("{b:02x}")).collect::<String>()},
            "version": {"id": g.id.as_str(), "key": g.key, "size": g.size, "etag": g.etag,
                        "pieces": g.extent_count, "at": g.created_at.0, "content_json": g.content_json,
                        "user_meta_json": g.user_meta_json, "checksum_json": g.checksum_json},
            "extents": w.extents.iter().map(|e| json!([
                e.seq, e.id.as_str(), e.plain_offset, e.plain_size, e.cipher_size, e.created_at.0
            ])).collect::<Vec<_>>(),
        },
    })
}

#[expect(clippy::disallowed_methods)]
#[tokio::test(flavor = "current_thread")]
async fn the_normal_writer_and_readers_agree_across_the_segment_split() {
    assert_eq!(
        config::MAX_OBJECT_EXTENTS_LIMIT as usize,
        MAX_SEGMENTS * SEGMENT as usize,
        "the writer's segment size changed"
    );
    for n in SEGMENTED {
        verified(n).await;
    }
    // At the segment size itself the writer keeps one format-1 record.
    for n in SINGLE {
        let w = write(n).await;
        let (_, record) = opened(
            &w,
            &w.rig.bridge.cfg.records.generation_key(&w.generation.id),
        );
        assert_eq!(record["v"], 1);
        assert_eq!(record["extents"].as_array().unwrap().len(), n as usize);
        let segments = format!("{}seg/", w.rig.bridge.cfg.records.root());
        assert!(w
            .rig
            .bridge
            .safety
            .list(&segments, "", 1)
            .await
            .unwrap()
            .is_empty());
        eprintln!("{n} extents: format 1, one record, no segments");
    }
}

/// Writes the records of `SEGMENTED` for `ops/test_pg_inventory_boundary.py`
/// to `$VELMORA_BOUNDARY_RECORDS/<extents>.json`; `ops/segment_boundary.sh`
/// runs it in a temporary directory.
#[tokio::test(flavor = "current_thread")]
#[ignore = "writes disposable boundary records"]
async fn boundary_records() {
    let dir = std::env::var("VELMORA_BOUNDARY_RECORDS").expect("set VELMORA_BOUNDARY_RECORDS");
    for n in SEGMENTED {
        let records = serde_json::to_vec(&verified(n).await).unwrap();
        std::fs::write(format!("{dir}/{n}.json"), records).unwrap();
    }
}
