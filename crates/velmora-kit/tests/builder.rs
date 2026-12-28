use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    process::{Command, Stdio},
};
use velmora::rng::{FillRandom, SystemRng};
use velmora_bridge::{
    config::KekRing, crypto::seal_manifest, ports::Kek, recovery, types::KekBytes,
};
use velmora_kit::{build_entries, cross_check, eligible_record, BuildAnnotations, Entry, Error};

struct Key(KekBytes);
impl Kek for Key {
    fn active(&self) -> (u32, &KekBytes) {
        (1, &self.0)
    }
    fn version(&self, v: u32) -> Option<&KekBytes> {
        (v == 1).then_some(&self.0)
    }
}

fn generation(id: &str, key: &str) -> recovery::GenerationManifest {
    let extent = recovery::ExtentRecord {
        id: "x_1".into(),
        seq: 0,
        plain_offset: 0,
        plain_size: 1,
        cipher_size: 65,
        key_mode: 1,
        media_header: vec![0; 48],
        wrapped_file_key: vec![1; 73],
        plain_md5: vec![0; 16],
        plain_sha256: vec![0; 32],
        cipher_sha256: vec![0; 32],
        created_at: 1,
    };
    recovery::GenerationManifest {
        v: 1,
        bucket: recovery::BucketRecord {
            id: "b_1".into(),
            name: "bucket".into(),
            owner: "owner".into(),
            bdk_wrapped: vec![1; 73],
            kek_version: 1,
            disposable: false,
            created_at: 1,
        },
        generation: recovery::GenerationRecord {
            id: id.into(),
            key: key.into(),
            size: 1,
            etag: "etag".into(),
            checksum_json: None,
            content_json: r#"{"content-type":"application/octet-stream"}"#.into(),
            user_meta_json: "{}".into(),
            created_at: 1,
        },
        extents: vec![extent],
    }
}

#[test]
fn replay_across_layouts_with_tombstone_and_explicit_missing_plan() {
    let key = Key(KekBytes::new([1; 32]));
    let mut records = BTreeMap::new();
    let g0 = "g_00000000000000000000000000000";
    let g1 = "g_00000000000010000000000000000";
    let g2 = "g_00000000000020000000000000000";
    let g3 = "g_00000000000030000000000000000";
    for (layout, id, name) in [
        ("m/", g0, "overwritten"),
        ("m/x/t_1/", g1, "deleted"),
        ("m/x/t_1/", g2, "overwritten"),
    ] {
        let record = format!("{layout}{id}");
        let plain = serde_json::to_vec(&generation(id, name)).unwrap();
        records.insert(
            record.clone(),
            seal_manifest(&key, &record, &plain, &mut SystemRng).unwrap(),
        );
    }
    let tomb = format!("m/del/{g3}");
    let plain = serde_json::to_vec(&recovery::Tombstone {
        v: 1,
        id: g3.into(),
        bucket_id: "b_1".into(),
        key: "deleted".into(),
        deleted_at: 3,
    })
    .unwrap();
    records.insert(
        tomb.clone(),
        seal_manifest(&key, &tomb, &plain, &mut SystemRng).unwrap(),
    );
    let entries = build_entries(
        records.keys().cloned(),
        |name| Ok(records.get(name).cloned()),
        &key,
        &BuildAnnotations::default(),
    )
    .unwrap();
    let objects: Vec<_> = entries
        .iter()
        .filter_map(|e| match e {
            Entry::Object(o) => Some(o),
            _ => None,
        })
        .collect();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].generation_id, g2);
    assert!(entries
        .iter()
        .any(|e| matches!(e, Entry::Extent(e) if e.plan_rev.is_none() && e.articles.is_empty())));
    assert_eq!(
        entries
            .iter()
            .filter(|e| matches!(e, Entry::RecordRef(_)))
            .count(),
        4
    );
}

#[test]
fn catches_missing_mirror_record_but_excludes_non_kit_keys() {
    assert!(!eligible_record("m/x/t_1/tk/key"));
    assert!(!eligible_record("rs/stamp/1"));
    assert!(!eligible_record("m/../g_test"));
    let comparison = cross_check(["m/g_1", "m/art/x_1", "m/tk/key"], ["m/g_1", "m/g_extra"]);
    assert_eq!(comparison.safety_count, 2);
    assert_eq!(comparison.e2_count, 2);
    assert_eq!(comparison.missing_count, 1);
    assert_eq!(comparison.missing_examples, ["m/art/x_1"]);
}

fn parity_case(stale_hint: bool) -> (Vec<Entry>, velmora_kit::BuildStats) {
    use velmora_bridge::{parity, plan, types::ExtentId};
    let key = Key(KekBytes::new([8; 32]));
    let gid = "g_00000000000000000000000000001";
    let mut g = generation(gid, "object");
    g.generation.size = 2 * velmora::article::ARTICLE_PLAINTEXT_BYTES;
    g.generation.content_json =
        r#"{"content-type":"example/type","cache-control":"max-age=30"}"#.into();
    g.generation.checksum_json = Some(r#"{"algorithm":"SHA256","value":"synthetic"}"#.into());
    let size = velmora::media::ciphertext_size(g.generation.size).unwrap();
    g.extents[0].plain_size = g.generation.size;
    g.extents[0].cipher_size = size;
    let extent = ExtentId::new(&g.extents[0].id);
    let groups = ["alt.binaries.test"];
    let (seeded, rows) = plan::plan_seeded(
        &mut SystemRng,
        1_700_000_000,
        &groups,
        &extent,
        size,
        |_| Some([4; 32]),
    )
    .unwrap();
    let packed = if stale_hint {
        seeded.clone()
    } else {
        plan::pack_explicit(&extent, size, &rows).unwrap()
    };
    let parity = parity::build(
        &mut SystemRng,
        1_700_000_000,
        &groups,
        &extent,
        size,
        &packed,
        &[(0, [6; 32])],
    )
    .unwrap();
    let mut rows: Vec<_> = rows
        .into_iter()
        .map(|r| recovery::ArticleRecord {
            idx: r.idx,
            message_id: r.message_id,
            newsgroup: r.newsgroup,
            headers: r.headers,
            cipher_offset: r.cipher_offset,
            cipher_len: r.cipher_len,
            payload_sha256: r.payload_sha256.to_vec(),
            yenc_name: r.yenc_name,
        })
        .collect();
    if stale_hint {
        rows[0].payload_sha256[0] ^= 1;
    }
    let a = recovery::ArticleManifest {
        v: 1,
        extent_id: extent.as_str().into(),
        plan_rev: 1,
        articles: rows,
        packed: stale_hint.then_some(seeded),
        parity: Some(parity),
    };
    let records: BTreeMap<_, _> = [
        (format!("m/{gid}"), serde_json::to_vec(&g).unwrap()),
        (format!("m/art/{extent}"), serde_json::to_vec(&a).unwrap()),
    ]
    .into_iter()
    .map(|(name, json)| {
        let sealed = seal_manifest(&key, &name, &json, &mut SystemRng).unwrap();
        (name, sealed)
    })
    .collect();
    velmora_kit::build_entries_with_stats(
        records.keys().cloned(),
        |n| Ok(records.get(n).cloned()),
        &key,
        &BuildAnnotations::default(),
    )
    .unwrap()
}

#[test]
fn explicit_plan_recovers_matching_parity_without_a_packed_hint() {
    let (entries, stats) = parity_case(false);
    assert_eq!(stats.parity_omitted, 0);
    assert!(entries
        .iter()
        .any(|e| matches!(e, Entry::Extent(e) if e.articles.len() == 2 && e.parity.is_some())));
    assert!(entries.iter().any(|e| matches!(e, Entry::Object(o) if o.headers.get("cache-control").map(String::as_str) == Some("max-age=30") && o.checksum.as_deref() == Some(r#"{"algorithm":"SHA256","value":"synthetic"}"#))));
}

#[test]
fn parity_for_stale_packed_hint_is_omitted_without_losing_explicit_plan() {
    let (entries, stats) = parity_case(true);
    assert_eq!(stats.parity_omitted, 1);
    assert!(entries.iter().any(|e| matches!(e, Entry::Extent(e) if e.plan_rev == Some(1) && e.articles[0].payload_sha256[0] == 5 && e.parity.is_none())));
}

/// The bridge stores a plan again in the flat layout first. A call that ended
/// before the other put leaves the plan before there, also after an undo.
#[test]
fn the_flat_plan_counts_when_the_two_layouts_differ() {
    let key = Key(KekBytes::new([3; 32]));
    let gid = "g_00000000000000000000000000003";
    let plan = |rev| recovery::ArticleManifest {
        v: 1,
        extent_id: "x_1".into(),
        plan_rev: rev,
        articles: vec![recovery::ArticleRecord {
            idx: 0,
            message_id: format!("article-{rev}"),
            newsgroup: "alt.binaries.test".into(),
            headers: vec![],
            cipher_offset: 0,
            cipher_len: 65,
            payload_sha256: vec![0; 32],
            yenc_name: None,
        }],
        packed: None,
        parity: None,
    };
    for (flat, tenant) in [(2, 1), (1, 2)] {
        let records: BTreeMap<_, _> = [
            (
                format!("m/{gid}"),
                serde_json::to_vec(&generation(gid, "k")).unwrap(),
            ),
            (
                "m/art/x_1".to_owned(),
                serde_json::to_vec(&plan(flat)).unwrap(),
            ),
            (
                "m/x/t_0000000000000000/art/x_1".to_owned(),
                serde_json::to_vec(&plan(tenant)).unwrap(),
            ),
        ]
        .into_iter()
        .map(|(name, json)| {
            let sealed = seal_manifest(&key, &name, &json, &mut SystemRng).unwrap();
            (name, sealed)
        })
        .collect();
        let names: Vec<String> = records.keys().cloned().collect();
        for names in [names.clone(), names.into_iter().rev().collect()] {
            let get = |n: &str| Ok(records.get(n).cloned());
            let entries = build_entries(names, get, &key, &BuildAnnotations::default()).unwrap();
            let extent = entries.iter().find_map(|e| match e {
                Entry::Extent(e) => Some((e.plan_rev, e.articles[0].message_id.clone())),
                _ => None,
            });
            assert_eq!(extent, Some((Some(flat), format!("article-{flat}"))));
        }
    }
}

#[test]
fn authenticated_live_generation_needs_its_bucket_escrow_version() {
    let key = Key(KekBytes::new([2; 32]));
    let gid = "g_00000000000000000000000000002";
    let name = format!("m/{gid}");
    let mut g = generation(gid, "escrow-check");
    g.bucket.kek_version = 2;
    let json = serde_json::to_vec(&g).unwrap();
    let sealed = seal_manifest(&key, &name, &json, &mut SystemRng).unwrap();
    assert_eq!(
        build_entries(
            [name],
            |_| Ok(Some(sealed.clone())),
            &key,
            &BuildAnnotations::default()
        )
        .unwrap_err(),
        Error::MissingKek(2)
    );
}

#[test]
fn held_and_void_v2_tombstones_do_not_abort_or_delete_live_generations() {
    let key = Key(KekBytes::new([1; 32]));
    let g0 = "g_00000000000000000000000000000";
    let g1 = "g_00000000000010000000000000000";
    let g2 = "g_00000000000020000000000000000";
    let g3 = "g_00000000000030000000000000000";
    let g4 = "g_00000000000040000000000000000";
    let base = || {
        let mut records = BTreeMap::new();
        for (layout, id, name) in [
            ("m/", g0, "overwritten"),
            ("m/x/t_1/", g1, "deleted"),
            ("m/x/t_1/", g2, "overwritten"),
        ] {
            let record = format!("{layout}{id}");
            let plain = serde_json::to_vec(&generation(id, name)).unwrap();
            records.insert(
                record.clone(),
                seal_manifest(&key, &record, &plain, &mut SystemRng).unwrap(),
            );
        }
        records
    };
    let seal = |records: &mut BTreeMap<String, Vec<u8>>, name: String, plain: &[u8]| {
        let sealed = seal_manifest(&key, &name, plain, &mut SystemRng).unwrap();
        records.insert(name, sealed);
    };
    let live_ids = |records: &BTreeMap<String, Vec<u8>>| {
        let entries = build_entries(
            records.keys().cloned(),
            |name| Ok(records.get(name).cloned()),
            &key,
            &BuildAnnotations::default(),
        )
        .unwrap();
        let mut ids: Vec<_> = entries
            .iter()
            .filter_map(|e| match e {
                Entry::Object(o) => Some(o.generation_id.clone()),
                _ => None,
            })
            .collect();
        ids.sort();
        let refs = entries
            .iter()
            .filter(|e| matches!(e, Entry::RecordRef(_)))
            .count();
        (ids, refs)
    };
    for void in [false, true] {
        for prefix in ["m/del/", "m/x/t_1/del/"] {
            let mut records = base();
            let plain = serde_json::to_vec(&recovery::HeldTombstone {
                v: 2,
                id: g3.into(),
                bucket_id: "b_1".into(),
                key: "deleted".into(),
                deleted_at: 3,
                generation: g1.into(),
                void,
            })
            .unwrap();
            seal(&mut records, format!("{prefix}{g3}"), &plain);
            assert_eq!(live_ids(&records), (vec![g1.into(), g2.into()], 4));
        }
    }
    let mut records = base();
    let held = serde_json::to_vec(&recovery::HeldTombstone {
        v: 2,
        id: g3.into(),
        bucket_id: "b_1".into(),
        key: "deleted".into(),
        deleted_at: 3,
        generation: g1.into(),
        void: false,
    })
    .unwrap();
    seal(&mut records, format!("m/del/{g3}"), &held);
    let applied = serde_json::to_vec(&recovery::Tombstone {
        v: 1,
        id: g4.into(),
        bucket_id: "b_1".into(),
        key: "deleted".into(),
        deleted_at: 4,
    })
    .unwrap();
    seal(&mut records, format!("m/del/{g4}"), &applied);
    assert_eq!(live_ids(&records), (vec![g2.into()], 5));

    let bad = [
        serde_json::json!({
            "v": 3, "id": g3, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "generation": g1, "void": false,
        }),
        serde_json::json!({
            "v": 2, "id": g3, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "generation": g1,
        }),
        serde_json::json!({
            "v": 2, "id": g3, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "void": false,
        }),
        serde_json::json!({
            "v": 2, "id": g3, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "generation": "not-a-generation", "void": false,
        }),
        serde_json::json!({
            "v": 2, "id": g3, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "generation": "not-a-generation", "void": true,
        }),
        serde_json::json!({
            "v": 2, "id": g2, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "generation": g1, "void": false,
        }),
        serde_json::json!({
            "v": 2, "id": g2, "bucket_id": "b_1", "key": "deleted",
            "deleted_at": 3, "generation": g1, "void": true,
        }),
    ];
    for case in bad {
        let mut records = base();
        let plain = serde_json::to_vec(&case).unwrap();
        seal(&mut records, format!("m/del/{g3}"), &plain);
        assert_eq!(
            build_entries(
                records.keys().cloned(),
                |name| Ok(records.get(name).cloned()),
                &key,
                &BuildAnnotations::default(),
            )
            .unwrap_err(),
            velmora_kit::Error::Record,
            "{case}",
        );
    }
    let mut records = base();
    seal(&mut records, format!("m/del/{g3}"), &held);
    records.get_mut(&format!("m/del/{g3}")).unwrap()[0] ^= 1;
    assert_eq!(
        build_entries(
            records.keys().cloned(),
            |name| Ok(records.get(name).cloned()),
            &key,
            &BuildAnnotations::default(),
        )
        .unwrap_err(),
        velmora_kit::Error::Authentication,
    );
}

const OLDER: &str = "m/g_00000000000010000000000000000";
const NEWER: &str = "m/g_00000000000020000000000000000";

fn ring(active: u32, keys: &[(u32, u8)]) -> KekRing {
    let keys = keys.iter().map(|&(v, byte)| (v, KekBytes::new([byte; 32])));
    KekRing::from_keys(active, keys.collect()).unwrap()
}

/// A bucket made under KEK version 1, with one file stored before the rotation
/// to version 2 and one after it.
fn rotated_records() -> BTreeMap<String, Vec<u8>> {
    let seal = |name: &str, key: &str, kek: &KekRing| {
        let plain = serde_json::to_vec(&generation(&name[2..], key)).unwrap();
        let sealed = seal_manifest(kek, name, &plain, &mut SystemRng).unwrap();
        (name.to_owned(), sealed)
    };
    [
        seal(OLDER, "before", &ring(1, &[(1, 19)])),
        seal(NEWER, "after", &ring(2, &[(2, 20)])),
    ]
    .into()
}

#[test]
fn a_missing_key_version_is_named_but_a_wrong_key_or_damage_is_not() {
    let build = |records: &BTreeMap<String, Vec<u8>>, kek: &KekRing| {
        let get = |name: &str| Ok(records.get(name).cloned());
        let names = records.keys().cloned();
        build_entries(names, get, kek, &BuildAnnotations::default()).map(|_| ())
    };
    let records = rotated_records();
    let both = ring(2, &[(1, 19), (2, 20)]);
    assert_eq!(build(&records, &both), Ok(()));
    assert_eq!(
        build(&records, &ring(2, &[(2, 20)])),
        Err(Error::MissingKek(1))
    );
    assert_eq!(
        build(&records, &ring(1, &[(1, 19)])),
        Err(Error::MissingKek(2))
    );
    assert_eq!(
        build(&records, &ring(2, &[(1, 99), (2, 20)])),
        Err(Error::Authentication)
    );
    let mut planned = records.clone();
    planned.remove(NEWER);
    let name = "m/art/x_1";
    let plan = seal_manifest(&ring(2, &[(2, 20)]), name, b"{}", &mut SystemRng).unwrap();
    planned.insert(name.to_owned(), plan);
    assert_eq!(
        build(&planned, &ring(1, &[(1, 19)])),
        Err(Error::MissingKek(2))
    );
    for at in [0, 40] {
        let mut damaged = records.clone();
        damaged.get_mut(OLDER).unwrap()[at] ^= 1;
        assert_eq!(build(&damaged, &both), Err(Error::Authentication), "{at}");
    }
}

#[test]
fn the_build_command_names_the_missing_key_version_and_writes_no_index() {
    let mut id = [0; 8];
    SystemRng.fill_bytes(&mut id).unwrap();
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("velmora-kit-build-{}", u64::from_be_bytes(id)));
    fs::create_dir_all(root.join("m")).unwrap();
    let records = rotated_records();
    for (name, sealed) in &records {
        fs::write(root.join(name), sealed).unwrap();
    }
    let names: Vec<_> = records.keys().collect();
    fs::write(root.join("names"), serde_json::to_vec(&names).unwrap()).unwrap();
    fs::write(root.join("annotations"), "{}").unwrap();

    let line =
        |v: u32, group: &str, end: &str| format!("VELMORA_KEK_{v}={}{end}\n", group.repeat(10));
    let (one, two) = (line(1, "ExMT", "ExM="), line(2, "FBQU", "FBQ="));
    let missing = |v| {
        let or = "or the active version given is lower";
        format!("velmora-kit: the key input has no KEK version {v}, {or}\n")
    };
    for (active, keys, refused) in [
        ("2", two.clone(), missing(1)),
        ("1", one.clone(), missing(2)),
        ("1", format!("{one}{two}"), missing(2)),
        (
            "2",
            format!("{}{two}", line(1, "FBQU", "FBQ=")),
            "velmora-kit: recovery kit authentication failed\n".to_owned(),
        ),
        ("2", format!("{one}{two}"), String::new()),
    ] {
        let mut build = Command::new(env!("CARGO_BIN_EXE_velmora-kit"))
            .current_dir(&root)
            .args(["build", "kit-1", active])
            .arg(&root)
            .args(["names", "annotations", "index"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = build.stdin.take().unwrap();
        stdin.write_all(keys.as_bytes()).unwrap();
        drop(stdin);
        let done = build.wait_with_output().unwrap();
        assert_eq!(String::from_utf8(done.stderr).unwrap(), refused);
        assert_eq!(done.status.code(), Some(i32::from(!refused.is_empty())));
        assert_eq!(root.join("index").exists(), refused.is_empty());
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            3 + usize::from(refused.is_empty())
        );
    }
    fs::remove_dir_all(&root).unwrap();
}
