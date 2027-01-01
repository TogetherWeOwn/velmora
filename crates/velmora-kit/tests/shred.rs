use sha2::{Digest, Sha256};
use velmora::rng::SystemRng;
use velmora_bridge::{config::KekRing, crypto::seal_manifest, recovery, types::KekBytes};
use velmora_kit::{
    shred::{plan, Plan, Retirement, Scope, Version},
    Error,
};

const SOURCE: &str = "g_00000000000010000000000000000";
const COPY: &str = "g_00000000000020000000000000000";
const SOURCE_DELETE: &str = "g_00000000000030000000000000000";
const COPY_DELETE: &str = "g_00000000000040000000000000000";
const SOURCE_FLOOR: &str = "g_0000000000003ffffffffffffffff";
const COPY_FLOOR: &str = "g_0000000000004ffffffffffffffff";
const KEEP: &str = "g_00000000000050000000000000000";
const NOW: i64 = 32 * 24 * 60 * 60 * 1_000;

struct Fixture {
    kek: KekRing,
    scope: Scope,
    versions: Vec<Version>,
    bytes: Vec<Vec<u8>>,
}

impl Fixture {
    fn new() -> Self {
        let mut f = Self {
            kek: KekRing::from_keys(1, [(1, KekBytes::new([1; 32]))].into()).unwrap(),
            scope: Scope {
                bucket_id: "b_fixture".into(),
                extent_ids: ["x_target".into()].into(),
                retirements: [(SOURCE, SOURCE_FLOOR), (COPY, COPY_FLOOR)]
                    .into_iter()
                    .map(|(generation_id, floor_id)| Retirement {
                        generation_id: generation_id.into(),
                        floor_id: floor_id.into(),
                        retired_at_ms: 4,
                    })
                    .collect(),
            },
            versions: Vec::new(),
            bytes: Vec::new(),
        };
        let layout = recovery::Layout::default_tenant();
        let source = generation(SOURCE, "source", "x_target");
        let copy = generation(COPY, "copy", "x_target");
        let name = format!("m/{SOURCE}");
        f.add(name.clone(), Some("old"), false, &source);
        f.add(name, Some("current"), true, &source);
        let segment_name = layout.segment_key("s_fixture", 0);
        let digest = f.add(
            segment_name.clone(),
            Some("segment"),
            true,
            &recovery::Segment {
                v: 2,
                set: "s_fixture".into(),
                index: 0,
                extents: copy.extents,
            },
        );
        f.add(
            format!("{}{COPY}", layout.root()),
            None,
            true,
            &recovery::GenerationHead {
                v: 2,
                bucket: copy.bucket,
                generation: copy.generation,
                set: "s_fixture".into(),
                segments: vec![recovery::SegmentEntry {
                    seq: 0,
                    count: 1,
                    plain_offset: 0,
                    plain_size: 1,
                    sha256: digest.to_vec(),
                }],
            },
        );
        for (id, name) in [(SOURCE_DELETE, "source"), (COPY_DELETE, "copy")] {
            f.add(
                format!("m/del/{id}"),
                None,
                true,
                &recovery::Tombstone {
                    v: 1,
                    id: id.into(),
                    bucket_id: "b_fixture".into(),
                    key: name.into(),
                    deleted_at: 4,
                },
            );
        }
        f.add(
            format!("m/{KEEP}"),
            None,
            true,
            &generation(KEEP, "keep", "x_other"),
        );
        f
    }

    fn add(
        &mut self,
        name: String,
        version: Option<&str>,
        current: bool,
        record: &impl serde::Serialize,
    ) -> [u8; 32] {
        let sealed = seal_manifest(
            &self.kek,
            &name,
            &serde_json::to_vec(record).unwrap(),
            &mut SystemRng,
        )
        .unwrap();
        let sha = Sha256::digest(&sealed).into();
        self.versions.push(Version {
            name,
            version_id: version.map(str::to_owned),
            current,
            marker: false,
        });
        self.bytes.push(sealed);
        sha
    }

    fn plan(&self) -> Result<Plan, Error> {
        plan(
            &self.scope,
            NOW,
            &self.versions,
            |i| Ok(self.bytes[i].clone()),
            &self.kek,
        )
    }

    fn remove(&mut self, positions: &[usize]) {
        for i in positions.iter().rev() {
            self.versions.remove(*i);
            self.bytes.remove(*i);
        }
    }
}

fn generation(id: &str, key: &str, extent: &str) -> recovery::GenerationManifest {
    recovery::GenerationManifest {
        v: 1,
        bucket: recovery::BucketRecord {
            id: "b_fixture".into(),
            name: "fixture".into(),
            owner: "fixture".into(),
            bdk_wrapped: vec![1; 73],
            kek_version: 1,
            disposable: true,
            created_at: 1,
        },
        generation: recovery::GenerationRecord {
            id: id.into(),
            key: key.into(),
            size: 1,
            etag: "etag".into(),
            checksum_json: None,
            content_json: "{}".into(),
            user_meta_json: "{}".into(),
            created_at: 1,
        },
        extents: vec![recovery::ExtentRecord {
            id: extent.into(),
            seq: 0,
            plain_offset: 0,
            plain_size: 1,
            cipher_size: 65,
            media_header: vec![0; 48],
            key_mode: 1,
            wrapped_file_key: vec![1; 73],
            plain_md5: vec![0; 16],
            plain_sha256: vec![0; 32],
            cipher_sha256: vec![0; 32],
            created_at: 1,
        }],
    }
}

#[test]
fn erases_source_copy_historical_version_and_segment_but_keeps_tombstones() {
    let mut f = Fixture::new();
    f.versions[1].current = false;
    f.versions.push(Version {
        name: format!("m/{SOURCE}"),
        version_id: Some("marker".into()),
        current: true,
        marker: true,
    });
    f.bytes.push(Vec::new());
    let plan = f.plan().unwrap();
    assert_eq!(plan.wraps, 3);
    assert_eq!(plan.heads, [0, 1, 3, 7]);
    assert_eq!(plan.segments, [2]);
    f.remove(&[0, 1, 2, 3, 7]);
    let repeat = f.plan().unwrap();
    assert_eq!(repeat.wraps, 0);
    assert!(repeat.heads.is_empty() && repeat.segments.is_empty());
    assert_eq!(
        f.versions
            .iter()
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>(),
        [
            format!("m/del/{SOURCE_DELETE}"),
            format!("m/del/{COPY_DELETE}"),
            format!("m/{KEEP}")
        ],
    );
    let restored = velmora_kit::build_entries(
        f.versions.iter().map(|version| version.name.clone()),
        |name| {
            Ok(f.versions
                .iter()
                .position(|v| v.name == name)
                .map(|i| f.bytes[i].clone()))
        },
        &f.kek,
        &Default::default(),
    )
    .unwrap();
    let objects: Vec<_> = restored
        .iter()
        .filter_map(|entry| match entry {
            velmora_kit::Entry::Object(object) => Some(object.generation_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(objects, [KEEP]);
}

#[test]
fn refuses_to_erase_when_a_live_or_unpublished_generation_also_holds_the_wrap() {
    let unchanged_plan = Ok((3, vec![0, 1, 3], vec![2]));
    for (version_id, current, extent, expected) in [
        (None, true, "x_target", Err(Error::Coverage)),
        (Some("holder"), true, "x_target", Err(Error::Coverage)),
        (Some("holder"), false, "x_target", Err(Error::Coverage)),
        (Some("holder"), false, "x_other", unchanged_plan),
    ] {
        let mut f = Fixture::new();
        if current {
            f.remove(&[6]);
        } else {
            f.versions[6].version_id = Some("current".into());
            f.versions[6].marker = true;
            f.bytes[6].clear();
        }
        f.add(
            format!("m/{KEEP}"),
            version_id,
            current,
            &generation(KEEP, "keep", extent),
        );
        assert_eq!(
            f.plan().map(|plan| (plan.wraps, plan.heads, plan.segments)),
            expected,
            "version_id={version_id:?}, current={current}, extent={extent}",
        );
    }
}

#[test]
fn erases_the_superseded_source_after_a_later_delete_of_its_key() {
    let mut f = Fixture::new();
    let overwrite = "g_00000000000025000000000000000";
    f.add(
        format!("m/{overwrite}"),
        None,
        true,
        &generation(overwrite, "source", "x_overwrite"),
    );
    let plan = f.plan().unwrap();
    assert_eq!(plan.wraps, 3);
    assert_eq!(plan.heads, [0, 1, 3]);
    assert_eq!(plan.segments, [2]);
}

#[test]
fn refuses_orphan_target_segment_and_damaged_version() {
    let mut f = Fixture::new();
    f.remove(&[3]);
    assert!(matches!(f.plan(), Err(Error::Coverage)));
    f.bytes[0][0] ^= 1;
    assert!(matches!(f.plan(), Err(Error::Authentication)));
}

#[test]
fn refuses_wrong_or_young_tombstones() {
    let mut f = Fixture::new();
    f.scope.retirements[0].floor_id = COPY.into();
    assert!(matches!(f.plan(), Err(Error::Coverage)));
    f.scope.retirements[0].floor_id = SOURCE_FLOOR.into();
    f.scope.retirements[0].retired_at_ms = NOW;
    assert!(matches!(f.plan(), Err(Error::Coverage)));
    f.scope.retirements[0].retired_at_ms = 4;
    f.remove(&[4]);
    f.add(
        format!("m/del/{SOURCE_DELETE}"),
        None,
        true,
        &recovery::Tombstone {
            v: 1,
            id: SOURCE_DELETE.into(),
            bucket_id: "b_fixture".into(),
            key: "source".into(),
            deleted_at: NOW,
        },
    );
    assert!(matches!(f.plan(), Err(Error::Coverage)));
}

#[test]
fn refuses_a_tombstone_in_the_window_for_a_different_key() {
    let mut f = Fixture::new();
    f.remove(&[4]);
    f.add(
        format!("m/del/{SOURCE_DELETE}"),
        None,
        true,
        &recovery::Tombstone {
            v: 1,
            id: SOURCE_DELETE.into(),
            bucket_id: "b_fixture".into(),
            key: "different".into(),
            deleted_at: 4,
        },
    );
    assert!(matches!(f.plan(), Err(Error::Coverage)));
}

fn held_tombstone(id: &str, key: &str, generation: &str, void: bool) -> recovery::HeldTombstone {
    recovery::HeldTombstone {
        v: 2,
        id: id.into(),
        bucket_id: "b_fixture".into(),
        key: key.into(),
        deleted_at: 4,
        generation: generation.into(),
        void,
    }
}

#[test]
fn noncurrent_held_tombstone_behind_current_v1_allows_shred_plan() {
    let keep_held = "g_00000000000060000000000000000";
    let keep_void = "g_00000000000070000000000000000";
    for void in [false, true] {
        let mut f = Fixture::new();
        let source_del = format!("m/del/{SOURCE_DELETE}");
        let current = f
            .versions
            .iter_mut()
            .find(|v| v.name == source_del)
            .unwrap();
        current.version_id = Some("current".into());
        f.add(
            source_del,
            Some("held"),
            false,
            &held_tombstone(SOURCE_DELETE, "source", SOURCE, void),
        );
        f.add(
            format!("m/del/{keep_held}"),
            None,
            true,
            &held_tombstone(keep_held, "keep", KEEP, false),
        );
        f.add(
            format!("m/del/{keep_void}"),
            None,
            true,
            &held_tombstone(keep_void, "keep", KEEP, true),
        );
        let plan = f.plan().unwrap();
        assert_eq!(plan.wraps, 3);
        assert_eq!(plan.heads, [0, 1, 3]);
        assert_eq!(plan.segments, [2]);
    }
}

#[test]
fn held_or_void_tombstone_never_authorizes_erasure_and_malformed_fails_closed() {
    for void in [false, true] {
        let mut f = Fixture::new();
        f.remove(&[4]);
        f.add(
            format!("m/del/{SOURCE_DELETE}"),
            None,
            true,
            &held_tombstone(SOURCE_DELETE, "source", SOURCE, void),
        );
        assert!(matches!(f.plan(), Err(Error::Coverage)));

        let mut f = Fixture::new();
        f.remove(&[4]);
        f.add(
            format!("m/del/{SOURCE_DELETE}"),
            Some("old"),
            false,
            &recovery::Tombstone {
                v: 1,
                id: SOURCE_DELETE.into(),
                bucket_id: "b_fixture".into(),
                key: "source".into(),
                deleted_at: 4,
            },
        );
        f.add(
            format!("m/del/{SOURCE_DELETE}"),
            Some("current"),
            true,
            &held_tombstone(SOURCE_DELETE, "source", SOURCE, void),
        );
        assert!(matches!(f.plan(), Err(Error::Coverage)));
    }

    let bad = [
        serde_json::json!({
            "v": 3, "id": SOURCE_DELETE, "bucket_id": "b_fixture",
            "key": "source", "deleted_at": 4, "generation": SOURCE, "void": false,
        }),
        serde_json::json!({
            "v": 2, "id": SOURCE_DELETE, "bucket_id": "b_fixture",
            "key": "source", "deleted_at": 4, "generation": SOURCE,
        }),
        serde_json::json!({
            "v": 2, "id": SOURCE_DELETE, "bucket_id": "b_fixture",
            "key": "source", "deleted_at": 4, "generation": "bad-gen", "void": false,
        }),
        serde_json::json!({
            "v": 2, "id": SOURCE, "bucket_id": "b_fixture",
            "key": "source", "deleted_at": 4, "generation": SOURCE, "void": true,
        }),
    ];
    for current_case in [true, false] {
        for case in &bad {
            let mut f = Fixture::new();
            let source_del = format!("m/del/{SOURCE_DELETE}");
            if current_case {
                f.remove(&[4]);
                f.add(source_del, None, true, case);
            } else {
                f.versions[4].version_id = Some("current".into());
                f.add(source_del, Some("bad"), false, case);
            }
            assert!(matches!(f.plan(), Err(Error::Record)), "{case}");
        }
    }

    let mut f = Fixture::new();
    let source_del = format!("m/del/{SOURCE_DELETE}");
    f.versions[4].version_id = Some("current".into());
    f.add(
        source_del,
        Some("held"),
        false,
        &held_tombstone(SOURCE_DELETE, "source", SOURCE, false),
    );
    f.bytes.last_mut().unwrap()[0] ^= 1;
    assert!(matches!(f.plan(), Err(Error::Authentication)));
}
