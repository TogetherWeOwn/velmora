use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rustc_hash::FxHashMap;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use velmora_inventory::compare::{compare, exit_code_for};
use velmora_inventory::parse::{
    packed_check, parse_record_name, read_ledger, read_offsite, read_records,
};
use velmora_inventory::types::{
    BucketAttrs, BucketRef, CatalogueData, CoreFacts, GenerationMeta, PieceAttrs, PieceContent,
    PlacementAttrs, VersionAttrs, FORMAT, RECORDS_FORMAT_1, RECORDS_FORMAT_2, WRAPPED,
};
use velmora_inventory::{parse_cli, ParseCli};

type ObjSpec = (String, String, String, i64);

struct SynthKit {
    tenant: String,
    bucket_id: String,
    bucket_name: String,
    bdk: Vec<u8>,
    media_header: Vec<u8>,
    wrapped_fk: Vec<u8>,
    md5: Vec<u8>,
    sha256: Vec<u8>,
    cipher_sha256: Vec<u8>,
    cutoff: i64,
}

impl SynthKit {
    fn new() -> Self {
        Self {
            tenant: "t_0000000000000000".to_owned(),
            bucket_id: "b_synth_bucket_01".to_owned(),
            bucket_name: "synth-bucket-alpha".to_owned(),
            bdk: vec![0x42u8; WRAPPED],
            media_header: vec![0x11u8; 32],
            wrapped_fk: vec![0x22u8; WRAPPED],
            md5: vec![0x33u8; 16],
            sha256: vec![0x44u8; 32],
            cipher_sha256: vec![0x55u8; 32],
            cutoff: 1_700_000_010_000,
        }
    }

    fn gid(n: u64) -> String {
        format!("g_{:013x}{:016x}", 1_700_000_000_000u64 + n, n + 1)
    }

    fn pid(n: u64) -> String {
        format!("e_{n:016x}")
    }

    fn extent_json(&self, pid: &str, seq: i64, off: i64, size: i64, plain_sha: &[u8]) -> Value {
        json!({
            "id": pid,
            "seq": seq,
            "plain_offset": off,
            "plain_size": size,
            "cipher_size": size + 64,
            "key_mode": 1,
            "media_header": B64.encode(&self.media_header),
            "wrapped_file_key": B64.encode(&self.wrapped_fk),
            "plain_md5": B64.encode(&self.md5),
            "plain_sha256": B64.encode(plain_sha),
            "cipher_sha256": B64.encode(&self.cipher_sha256),
            "created_at": 1_700_000_000_001i64,
        })
    }

    fn build_two_object_fixture(&self) -> (Vec<u8>, Vec<u8>, Vec<ObjSpec>) {
        let objs = vec![
            ("obj-alpha".to_owned(), Self::gid(1), Self::pid(1), 4096i64),
            ("obj-beta".to_owned(), Self::gid(2), Self::pid(2), 4096i64),
        ];
        let mut ledger_lines = vec![
            json!({"format": FORMAT, "cutoff_ms": self.cutoff}).to_string(),
            json!({
                "kind": "bucket",
                "id": [&self.tenant, &self.bucket_name],
                "attrs": {
                    "versioning": Value::Null,
                    "wrapped_key": true,
                    "kek_version": 1,
                    "disposable": false,
                    "at": 1_700_000_000_000i64,
                }
            })
            .to_string(),
        ];
        let mut rec_rows: Vec<(String, Value)> = Vec::new();
        for (idx, (key, gid, pid, sz)) in objs.iter().enumerate() {
            let etag = format!("\"etag-{idx}\"");
            ledger_lines.push(
                json!({
                    "kind": "version",
                    "id": [&self.tenant, &self.bucket_name, key, gid],
                    "attrs": {
                        "state": "live",
                        "versioned": 0,
                        "delete_marker": false,
                        "current": true,
                        "size": sz,
                        "etag": etag,
                        "pieces": 1,
                        "at": 1_700_000_000_000i64 + (idx as i64) + 1,
                    }
                })
                .to_string(),
            );
            ledger_lines.push(
                json!({
                    "kind": "placement",
                    "id": [gid, 0],
                    "attrs": {"piece": pid, "offset": 0, "size": sz}
                })
                .to_string(),
            );
            ledger_lines.push(
                json!({
                    "kind": "piece",
                    "id": [&self.tenant, &self.bucket_name, pid],
                    "attrs": {
                        "state": "committed",
                        "protection": "held",
                        "plain_size": sz,
                        "cipher_size": sz + 64,
                        "articles": 0,
                        "wrapped_key": true,
                        "at": 1_700_000_000_000i64 + (idx as i64) + 1,
                    }
                })
                .to_string(),
            );
            let name = format!("m/{gid}");
            let rec = json!({
                "v": 1,
                "bucket": {
                    "id": &self.bucket_id,
                    "owner": &self.tenant,
                    "name": &self.bucket_name,
                    "bdk_wrapped": B64.encode(&self.bdk),
                    "kek_version": 1,
                    "disposable": false,
                    "created_at": 1_700_000_000_000i64,
                },
                "generation": {
                    "id": gid,
                    "key": key,
                    "size": sz,
                    "etag": format!("\"etag-{idx}\""),
                    "content_json": "{}",
                    "user_meta_json": "{}",
                    "checksum_json": Value::Null,
                    "created_at": 1_700_000_000_000i64 + (idx as i64) + 1,
                },
                "extents": [self.extent_json(pid, 0, 0, *sz, &self.sha256)],
            });
            rec_rows.push((name, rec));
        }
        ledger_lines.push(
            json!({
                "end": {
                    "bucket": 1, "key": 0, "grant": 0, "revocation": 0,
                    "version": objs.len(), "placement": objs.len(), "piece": objs.len(), "floor": 0
                }
            })
            .to_string(),
        );
        rec_rows.sort_by(|a, b| a.0.cmp(&b.0));
        let mut rec_lines =
            vec![json!({"format": RECORDS_FORMAT_2, "cutoff_ms": self.cutoff}).to_string()];
        for (name, rec) in &rec_rows {
            rec_lines.push(json!({"name": name, "record": rec}).to_string());
        }
        rec_lines.push(
            json!({"end": {"generation": rec_rows.len(), "tombstone": 0, "segment": 0, "plan": 0, "revocation": 0}})
                .to_string(),
        );
        (
            ledger_lines.join("\n").into_bytes(),
            rec_lines.join("\n").into_bytes(),
            objs,
        )
    }

    fn build_catalogue<'a>(&'a self, objs: &'a [ObjSpec], swap_keys: bool) -> CatalogueData<'a> {
        let mut core = CoreFacts::default();
        core.bucket.push((
            (
                Cow::Borrowed(&self.tenant),
                Cow::Borrowed(&self.bucket_name),
            ),
            BucketAttrs {
                versioning: None,
                wrapped_key: true,
                kek_version: 1,
                disposable: false,
                at: 1_700_000_000_000,
            },
        ));
        let mut generation_meta = Vec::new();
        let mut content = Vec::new();
        let mut piece_idx = FxHashMap::default();
        for (idx, (key, gid, pid, sz)) in objs.iter().enumerate() {
            let actual_key = if swap_keys {
                &objs[(idx + 1) % objs.len()].0
            } else {
                key
            };
            core.version.push((
                (
                    Cow::Borrowed(&self.tenant),
                    Cow::Borrowed(&self.bucket_name),
                    Cow::Borrowed(actual_key),
                    Cow::Borrowed(gid),
                ),
                VersionAttrs {
                    state: Cow::Borrowed("live"),
                    versioned: 0,
                    delete_marker: false,
                    current: true,
                    size: *sz,
                    etag: Cow::Owned(format!("\"etag-{idx}\"")),
                    pieces: 1,
                    at: 1_700_000_000_000 + (idx as i64) + 1,
                },
            ));
            generation_meta.push(GenerationMeta {
                content_json: "{}",
                user_meta_json: "{}",
                checksum_json: None,
                retired_at: None,
                deleted_by: None,
            });
            core.placement.push((
                (Cow::Borrowed(gid), 0),
                PlacementAttrs {
                    piece: Cow::Borrowed(pid),
                    offset: 0,
                    size: *sz,
                },
            ));
            core.piece.push((
                (
                    Cow::Borrowed(&self.tenant),
                    Cow::Borrowed(&self.bucket_name),
                    Cow::Borrowed(pid),
                ),
                PieceAttrs {
                    state: Cow::Borrowed("committed"),
                    protection: Cow::Borrowed("held"),
                    plain_size: *sz,
                    cipher_size: sz + 64,
                    articles: 0,
                    wrapped_key: true,
                    at: 1_700_000_000_000 + (idx as i64) + 1,
                },
            ));
            piece_idx.insert(pid.as_str(), content.len() as u32);
            content.push(PieceContent {
                owner: Some(&self.tenant),
                media_header: &self.media_header,
                wrapped_file_key: Some(&self.wrapped_fk),
                plain_md5: &self.md5,
                plain_sha256: &self.sha256,
                cipher_sha256: &self.cipher_sha256,
                plain_size: *sz,
                cipher_size: sz + 64,
                key_mode: 1,
            });
        }
        CatalogueData {
            core,
            bucket_ref: vec![BucketRef {
                id: &self.bucket_id,
                account: &self.tenant,
                bucket: &self.bucket_name,
                key_bytes: &self.bdk,
                kek_version: 1,
                disposable: false,
                at: 1_700_000_000_000,
            }],
            generation_meta,
            content,
            piece_idx,
            ..CatalogueData::default()
        }
    }
}

#[test]
fn clean_kit_confirms_and_equal_totals_wrong_identity_is_wrong() {
    let kit = SynthKit::new();
    let (ledger_bytes, rec_bytes, objs) = kit.build_two_object_fixture();
    let (expected, _) = read_ledger(&ledger_bytes).expect("valid ledger");
    let (records, _) = read_records(&rec_bytes).expect("valid records");

    let clean_actual = kit.build_catalogue(&objs, false);
    let (res, report) = compare(&expected, &clean_actual, &records, None);
    assert_eq!((res.as_str(), exit_code_for(&res)), ("confirmed", 0));
    assert_eq!(report["findings"], json!({}));
    let rendered = report.to_string();
    assert!(!rendered.contains("synth-bucket-alpha"));
    assert!(!rendered.contains("obj-alpha"));

    // Swap keys while preserving identical version count, piece count, and byte sum.
    let swapped_actual = kit.build_catalogue(&objs, true);
    let (bad_res, bad_report) = compare(&expected, &swapped_actual, &records, None);
    assert_eq!((bad_res.as_str(), exit_code_for(&bad_res)), ("wrong", 3));
    assert_eq!(
        bad_report["inventory"]["current_versions"]["expected"],
        bad_report["inventory"]["current_versions"]["actual"]
    );
    let wrong = &bad_report["findings"]["wrong"];
    assert_eq!(wrong["missing_from_catalogue.version"]["count"], json!(2));
    assert_eq!(
        bad_report["findings"]["unknown"]["missing_from_ledger.version"]["count"],
        json!(2)
    );
    assert_eq!(
        wrong["missing_from_catalogue.version"]["bytes"],
        json!(8192)
    );
}

#[test]
fn segmented_format2_detects_every_segment_fault_and_wrong_outranks_damaged() {
    let kit = SynthKit::new();
    let n_ext = 4097usize;
    let gid = SynthKit::gid(99);
    let key = "segmented-object";
    let set_id = "s_0123456789abcdef0123456789abcdef";
    let piece_sz = 1024i64;
    let total_sz = piece_sz * n_ext as i64;
    let pids: Vec<String> = (0..n_ext).map(|i| SynthKit::pid(1000 + i as u64)).collect();

    let mut ledger_lines = vec![
        json!({"format": FORMAT, "cutoff_ms": kit.cutoff}).to_string(),
        json!({
            "kind": "bucket",
            "id": [&kit.tenant, &kit.bucket_name],
            "attrs": {
                "versioning": Value::Null, "wrapped_key": true,
                "kek_version": 1, "disposable": false, "at": 1_700_000_000_000i64
            }
        })
        .to_string(),
        json!({
            "kind": "version",
            "id": [&kit.tenant, &kit.bucket_name, key, &gid],
            "attrs": {
                "state": "live", "versioned": 0, "delete_marker": false, "current": true,
                "size": total_sz, "etag": "\"seg-etag\"", "pieces": n_ext,
                "at": 1_700_000_000_099i64
            }
        })
        .to_string(),
    ];
    let mut core = CoreFacts::default();
    core.bucket.push((
        (Cow::Borrowed(&kit.tenant), Cow::Borrowed(&kit.bucket_name)),
        BucketAttrs {
            versioning: None,
            wrapped_key: true,
            kek_version: 1,
            disposable: false,
            at: 1_700_000_000_000,
        },
    ));
    core.version.push((
        (
            Cow::Borrowed(&kit.tenant),
            Cow::Borrowed(&kit.bucket_name),
            Cow::Borrowed(key),
            Cow::Borrowed(&gid),
        ),
        VersionAttrs {
            state: Cow::Borrowed("live"),
            versioned: 0,
            delete_marker: false,
            current: true,
            size: total_sz,
            etag: Cow::Borrowed("\"seg-etag\""),
            pieces: n_ext as i64,
            at: 1_700_000_000_099,
        },
    ));
    let mut content = Vec::with_capacity(n_ext);
    let mut piece_idx = FxHashMap::default();
    for (i, pid) in pids.iter().enumerate() {
        let off = i as i64 * piece_sz;
        ledger_lines.push(
            json!({
                "kind": "placement",
                "id": [&gid, i],
                "attrs": {"piece": pid, "offset": off, "size": piece_sz}
            })
            .to_string(),
        );
        ledger_lines.push(
            json!({
                "kind": "piece",
                "id": [&kit.tenant, &kit.bucket_name, pid],
                "attrs": {
                    "state": "committed", "protection": "held",
                    "plain_size": piece_sz, "cipher_size": piece_sz + 64,
                    "articles": 0, "wrapped_key": true, "at": 1_700_000_000_099i64
                }
            })
            .to_string(),
        );
        core.placement.push((
            (Cow::Borrowed(&gid), i as i64),
            PlacementAttrs {
                piece: Cow::Borrowed(pid),
                offset: off,
                size: piece_sz,
            },
        ));
        core.piece.push((
            (
                Cow::Borrowed(&kit.tenant),
                Cow::Borrowed(&kit.bucket_name),
                Cow::Borrowed(pid),
            ),
            PieceAttrs {
                state: Cow::Borrowed("committed"),
                protection: Cow::Borrowed("held"),
                plain_size: piece_sz,
                cipher_size: piece_sz + 64,
                articles: 0,
                wrapped_key: true,
                at: 1_700_000_000_099,
            },
        ));
        piece_idx.insert(pid.as_str(), i as u32);
        content.push(PieceContent {
            owner: Some(&kit.tenant),
            media_header: &kit.media_header,
            wrapped_file_key: Some(&kit.wrapped_fk),
            plain_md5: &kit.md5,
            plain_sha256: &kit.sha256,
            cipher_sha256: &kit.cipher_sha256,
            plain_size: piece_sz,
            cipher_size: piece_sz + 64,
            key_mode: 1,
        });
    }
    ledger_lines.push(
        json!({
            "end": {
                "bucket": 1, "key": 0, "grant": 0, "revocation": 0,
                "version": 1, "placement": n_ext, "piece": n_ext, "floor": 0
            }
        })
        .to_string(),
    );
    let ledger_bytes = ledger_lines.join("\n").into_bytes();
    let (expected, _) = read_ledger(&ledger_bytes).expect("valid segmented ledger");
    let actual = CatalogueData {
        core,
        bucket_ref: vec![BucketRef {
            id: &kit.bucket_id,
            account: &kit.tenant,
            bucket: &kit.bucket_name,
            key_bytes: &kit.bdk,
            kek_version: 1,
            disposable: false,
            at: 1_700_000_000_000,
        }],
        generation_meta: vec![GenerationMeta {
            content_json: "{}",
            user_meta_json: "{}",
            checksum_json: None,
            retired_at: None,
            deleted_by: None,
        }],
        content,
        piece_idx,
        ..CatalogueData::default()
    };

    let build_listing = |fault: &str| -> Vec<u8> {
        let mut bad_sha = kit.sha256.clone();
        bad_sha[0] ^= 0xff;
        let seg0_ext: Vec<Value> = (0..4096)
            .map(|i| {
                let sha = if fault == "stale_piece" && i == 0 {
                    bad_sha.as_slice()
                } else {
                    kit.sha256.as_slice()
                };
                kit.extent_json(&pids[i], i as i64, i as i64 * piece_sz, piece_sz, sha)
            })
            .collect();
        let seg1_ext: Vec<Value> = if fault == "wrong_count" {
            vec![]
        } else {
            let seq = if fault == "wrong_run" { 4097 } else { 4096 };
            let sz = if fault == "wrong_size" {
                piece_sz - 1
            } else {
                piece_sz
            };
            vec![kit.extent_json(&pids[4096], seq, 4096 * piece_sz, sz, &kit.sha256)]
        };
        let sealed0 = b"sealed-segment-0";
        let sealed1 = b"sealed-segment-1";
        let h0 = Sha256::digest(sealed0);
        let h1 = Sha256::digest(sealed1);
        let sealed1_wire: Vec<u8> = if fault == "bad_digest" {
            b"sealed-segment-X".to_vec()
        } else {
            sealed1.to_vec()
        };
        let head = json!({
            "v": 2,
            "bucket": {
                "id": &kit.bucket_id, "owner": &kit.tenant, "name": &kit.bucket_name,
                "bdk_wrapped": B64.encode(&kit.bdk), "kek_version": 1,
                "disposable": false, "created_at": 1_700_000_000_000i64
            },
            "generation": {
                "id": &gid, "key": key, "size": total_sz, "etag": "\"seg-etag\"",
                "content_json": "{}", "user_meta_json": "{}", "checksum_json": Value::Null,
                "created_at": 1_700_000_000_099i64
            },
            "set": set_id,
            "segments": [
                {"seq": 0, "count": 4096, "plain_offset": 0, "plain_size": 4096 * piece_sz, "sha256": B64.encode(h0)},
                {"seq": 4096, "count": 1, "plain_offset": 4096 * piece_sz, "plain_size": piece_sz, "sha256": B64.encode(h1)},
            ]
        });
        let head_name = format!("m/{gid}");
        let seg0_name = format!("m/seg/{set_id}/00000");
        let seg1_name = format!("m/seg/{set_id}/00001");
        let mut rows = vec![
            json!({"name": head_name, "record": head}),
            json!({
                "name": seg0_name,
                "sealed": B64.encode(sealed0),
                "record": {"v": 2, "set": set_id, "index": 0, "extents": seg0_ext}
            }),
        ];
        if fault != "missing" {
            let rec1 = if fault == "unopened" {
                Value::Null
            } else {
                let idx = if fault == "wrong_index" { 2 } else { 1 };
                json!({"v": 2, "set": set_id, "index": idx, "extents": seg1_ext})
            };
            rows.push(
                json!({"name": seg1_name, "sealed": B64.encode(sealed1_wire), "record": rec1}),
            );
        }
        let seg_count = rows.len() - 1;
        let mut lines =
            vec![json!({"format": RECORDS_FORMAT_2, "cutoff_ms": kit.cutoff}).to_string()];
        for row in rows {
            lines.push(row.to_string());
        }
        lines.push(
            json!({"end": {"generation": 1, "tombstone": 0, "segment": seg_count, "plan": 0, "revocation": 0}})
                .to_string(),
        );
        lines.join("\n").into_bytes()
    };

    // Intact format-2 record confirms cleanly.
    let intact = build_listing("intact");
    let (recs, _) = read_records(&intact).expect("intact segmented listing");
    let (res, report) = compare(&expected, &actual, &recs, None);
    assert_eq!((res.as_str(), exit_code_for(&res)), ("confirmed", 0));
    assert_eq!(report["findings"], json!({}));

    // Each segment corruption triggers damaged (exit 4) with recovery_unreadable.
    for (fault, reason) in [
        ("missing", "missing"),
        ("bad_digest", "digest"),
        ("wrong_index", "index"),
        ("wrong_count", "count"),
        ("wrong_run", "run"),
        ("wrong_size", "size"),
    ] {
        let raw = build_listing(fault);
        let (recs, _) = read_records(&raw).expect("corrupt segmented listing parses");
        let (res, report) = compare(&expected, &actual, &recs, None);
        assert_eq!(
            (res.as_str(), exit_code_for(&res)),
            ("damaged", 4),
            "fault={fault}"
        );
        let reasons = &report["findings"]["damaged"]["recovery_unreadable"]["checks"];
        assert!(
            reasons.get(reason).is_some(),
            "fault={fault} missing reason {reason} in {reasons}"
        );
        assert_eq!(
            report["inventory"]["records_with_wrapped_keys"]["actual"]["count"],
            json!(0),
            "unreadable segmented record must not count as key_covered"
        );
    }

    // Sealed segment with record=null is refused fail-closed.
    assert!(read_records(&build_listing("unopened")).is_err());

    // Intact segments with stale piece digest report wrong (exit 3).
    let stale = build_listing("stale_piece");
    let (recs, _) = read_records(&stale).expect("stale piece listing parses");
    let (res, report) = compare(&expected, &actual, &recs, None);
    assert_eq!((res.as_str(), exit_code_for(&res)), ("wrong", 3));
    assert!(report["findings"]["wrong"]["recovery_wrong_content"].is_object());

    // Wrong (catalogue version mismatch) outranks damaged (missing segment).
    let mut bad_actual = actual;
    bad_actual.core.version[0].1.etag = Cow::Borrowed("\"wrong-etag\"");
    let missing = build_listing("missing");
    let (recs, _) = read_records(&missing).expect("missing segment listing parses");
    let (res, report) = compare(&expected, &bad_actual, &recs, None);
    assert_eq!((res.as_str(), exit_code_for(&res)), ("wrong", 3));
    assert!(report["findings"]["wrong"]["changed.version"].is_object());
    assert!(report["findings"]["damaged"]["recovery_unreadable"].is_object());
}

#[test]
fn format1_listing_stays_unknown_and_refusals_fail_closed() {
    let kit = SynthKit::new();
    let (ledger_bytes, _, objs) = kit.build_two_object_fixture();
    let (expected, _) = read_ledger(&ledger_bytes).expect("valid ledger");
    let actual = kit.build_catalogue(&objs, false);

    // Format-1 listing parses and flags missing plan and revocation listings.
    let f1 = format!(
        "{}\n{}\n",
        json!({"format": RECORDS_FORMAT_1, "cutoff_ms": kit.cutoff}),
        json!({"end": {"generation": 0, "tombstone": 0, "segment": 0}})
    );
    let (recs, _) = read_records(f1.as_bytes()).expect("format-1 listing parses");
    let (res, report) = compare(&expected, &actual, &recs, None);
    assert_eq!((res.as_str(), exit_code_for(&res)), ("wrong", 3));
    assert!(report["findings"]["unknown"]["listing_lacks.plan"].is_object());
    assert!(report["findings"]["unknown"]["listing_lacks.revocation"].is_object());

    // Duplicate JSON keys, unsorted listings, and unsafe ints are refused.
    let dup_key = b"{\"format\":\"velmora-inventory-ledger/1\",\"format\":\"velmora-inventory-ledger/1\",\"cutoff_ms\":1}\n{\"end\":{\"bucket\":0,\"key\":0,\"grant\":0,\"revocation\":0,\"version\":0,\"placement\":0,\"piece\":0,\"floor\":0}}\n";
    assert!(read_ledger(dup_key).is_err());

    let unsafe_int = format!(
        "{}\n{}\n",
        json!({"format": FORMAT, "cutoff_ms": (1i64 << 53)}),
        json!({"end": {"bucket": 0, "key": 0, "grant": 0, "revocation": 0, "version": 0, "placement": 0, "piece": 0, "floor": 0}})
    );
    assert!(read_ledger(unsafe_int.as_bytes()).is_err());

    let unsorted_offsite = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"format": "velmora-offsite-names/1", "cutoff_ms": kit.cutoff}),
        json!({"name": "m/g_00000000000000000000000000002"}),
        json!({"name": "m/g_00000000000000000000000000001"}),
        json!({"end": {"name": 2}})
    );
    assert!(read_offsite(unsorted_offsite.as_bytes()).is_err());

    // packed_check offsets: tag 1 (seeded) -> 25..41, tag 2 (explicit) -> 1..17.
    let mut seeded = vec![0u8; 41];
    seeded[0] = 1;
    seeded[25..41].copy_from_slice(&[0xaa; 16]);
    assert_eq!(packed_check(&seeded), Some([0xaa; 16]));
    let mut explicit = vec![0u8; 17];
    explicit[0] = 2;
    explicit[1..17].copy_from_slice(&[0xbb; 16]);
    assert_eq!(packed_check(&explicit), Some([0xbb; 16]));
    assert_eq!(packed_check(&[3u8; 41]), None);
    assert!(parse_record_name("m/g_00000000000000000000000000001").is_some());
    assert!(parse_record_name("bad/name").is_none());

    assert!(matches!(
        parse_cli(&["prog".to_owned(), "--bad".to_owned()]),
        ParseCli::Error(_)
    ));
    assert!(matches!(
        parse_cli(&["prog".to_owned()]),
        ParseCli::Error(_)
    ));
}
