//! Plan recovery record erasure from a complete, fenced inventory of one
//! recovery store. Catalogue eligibility comes from the operator. Every
//! deletion still needs independently authenticated record and tombstone
//! evidence from this store.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use velmora_bridge::{
    crypto::open_manifest,
    ports::Kek,
    recovery::{
        record_name, record_version, valid_set_id, ExtentRecord, GenerationHead,
        GenerationManifest, Layout, RecordKind, Segment, Tombstone, MAX_SEGMENTS,
        SEGMENTED_VERSION,
    },
};

use crate::builder::{valid_extent, valid_generation};
use crate::Error;

const GRACE_MS: i64 = 31 * 24 * 60 * 60 * 1_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub generation_id: String,
    pub floor_id: String,
    pub retired_at_ms: i64,
}

/// The catalogue must prove that every requested extent is past grace and
/// has no live generation or open upload reference. The list includes
/// each approved retired generation, including copies, and the settled
/// key floor. The catalogue can raise that floor above the stored
/// tombstone's ID. An unlisted generation is never eligible.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub bucket_id: String,
    pub extent_ids: BTreeSet<String>,
    pub retirements: Vec<Retirement>,
}

/// All versions and markers, with exactly one current row per name. For
/// an unversioned store record the current object with no version ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub name: String,
    pub version_id: Option<String>,
    pub current: bool,
    pub marker: bool,
}

#[derive(Serialize)]
pub struct Plan {
    pub wraps: usize,
    /// Inventory positions. Remove heads before segments, and leave the
    /// independent tombstones in place for replay.
    pub heads: Vec<usize>,
    pub segments: Vec<usize>,
}

type SegmentIdentity = (String, [u8; 32]);

struct SegmentVersion {
    wraps: usize,
    position: usize,
}

struct Generation {
    position: usize,
    bucket: String,
    id: String,
    key: String,
    wraps: usize,
    head: Option<GenerationHead>,
}

#[derive(Default)]
struct Inventory {
    tombstones: BTreeMap<String, String>,
    generations: Vec<Generation>,
    segments: BTreeMap<SegmentIdentity, Vec<SegmentVersion>>,
}

fn target_wraps(extents: &[ExtentRecord], target: &BTreeSet<String>) -> Result<usize, Error> {
    if extents.iter().any(|e| !valid_extent(&e.id)) {
        return Err(Error::Record);
    }
    Ok(extents
        .iter()
        .filter(|e| target.contains(&e.id) && !e.wrapped_file_key.is_empty())
        .count())
}

fn segment_name(name: &str) -> Result<Option<(&str, u32)>, Error> {
    let tail = name.strip_prefix("m/").ok_or(Error::Record)?;
    let (layout, tail) = if let Some(tenant_name) = tail.strip_prefix("x/") {
        let (tenant, tail) = tenant_name.split_once('/').ok_or(Error::Record)?;
        (Layout::tenant(tenant).ok_or(Error::Record)?, tail)
    } else {
        (Layout::flat(), tail)
    };
    let Some(segment) = tail.strip_prefix("seg/") else {
        return Ok(None);
    };
    let (set, index) = segment.split_once('/').ok_or(Error::Record)?;
    let index: u32 = index.parse().map_err(|_| Error::Record)?;
    if !valid_set_id(set)
        || index as usize >= MAX_SEGMENTS
        || layout.segment_key(set, index) != name
    {
        return Err(Error::Record);
    }
    Ok(Some((set, index)))
}

fn validate_inventory(versions: &[Version]) -> Result<(), Error> {
    let mut names = BTreeMap::<&str, bool>::new();
    let mut seen = BTreeSet::new();
    for version in versions {
        if !crate::eligible_record(&version.name)
            || version.name.len() > velmora_bridge::remote::MAX_KEY_BYTES
            || !seen.insert((&version.name, &version.version_id))
            || (version.marker && version.version_id.is_none())
            || (version.version_id.is_none() && !version.current)
            || version.version_id.as_ref().is_some_and(String::is_empty)
        {
            return Err(Error::Format);
        }
        let current = names.entry(&version.name).or_default();
        if version.current && std::mem::replace(current, true) {
            return Err(Error::Format);
        }
    }
    if names.values().any(|current| !current) {
        return Err(Error::Format);
    }
    Ok(())
}

/// Authenticate every key-bearing record version, including unattached
/// segments. A target wrap without catalogue and recovery provenance
/// blocks the whole plan. The caller must fence writes and copying before
/// taking the inventory and keep the fence through deletion and readback.
pub fn plan(
    scope: &Scope,
    now_ms: i64,
    versions: &[Version],
    mut read: impl FnMut(usize) -> Result<Vec<u8>, Error>,
    kek: &impl Kek,
) -> Result<Plan, Error> {
    let cutoff = now_ms.checked_sub(GRACE_MS).ok_or(Error::Format)?;
    if scope.bucket_id.is_empty()
        || scope.extent_ids.is_empty()
        || scope.extent_ids.iter().any(|e| !valid_extent(e))
    {
        return Err(Error::Format);
    }
    let mut retirements = BTreeMap::new();
    for r in &scope.retirements {
        if !valid_generation(&r.generation_id)
            || !valid_generation(&r.floor_id)
            || r.floor_id <= r.generation_id
            || !(0..=cutoff).contains(&r.retired_at_ms)
            || retirements.insert(r.generation_id.as_str(), r).is_some()
        {
            return Err(Error::Coverage);
        }
    }
    validate_inventory(versions)?;
    let mut inventory = Inventory::default();
    for (position, version) in versions.iter().enumerate().filter(|(_, v)| !v.marker) {
        let name = &version.name;
        if let Some((set, index)) = segment_name(name)? {
            let sealed = read(position)?;
            let plain = open_manifest(kek, name, &sealed).map_err(|_| Error::Authentication)?;
            let segment: Segment = serde_json::from_slice(&plain).map_err(|_| Error::Record)?;
            if segment.v != SEGMENTED_VERSION || segment.set != set || segment.index != index {
                return Err(Error::Record);
            }
            inventory
                .segments
                .entry((name.clone(), Sha256::digest(&sealed).into()))
                .or_default()
                .push(SegmentVersion {
                    wraps: target_wraps(&segment.extents, &scope.extent_ids)?,
                    position,
                });
            continue;
        }
        let Some(named) = record_name(name) else {
            continue;
        };
        if named.kind == RecordKind::ArticlePlan {
            continue;
        }
        if !valid_generation(named.id) {
            return Err(Error::Record);
        }
        let plain =
            open_manifest(kek, name, &read(position)?).map_err(|_| Error::Authentication)?;
        if named.kind == RecordKind::Tombstone {
            let tombstone: Tombstone = serde_json::from_slice(&plain).map_err(|_| Error::Record)?;
            if tombstone.v != 1 || tombstone.id != named.id {
                return Err(Error::Record);
            }
            if version.current
                && tombstone.bucket_id == scope.bucket_id
                && (0..=cutoff).contains(&tombstone.deleted_at)
            {
                if let Some(key) = inventory
                    .tombstones
                    .insert(tombstone.id, tombstone.key.clone())
                {
                    if key != tombstone.key {
                        return Err(Error::Record);
                    }
                }
            }
            continue;
        }
        let (bucket, generation, wraps, head) = match record_version(&plain) {
            Some(1) => {
                let record: GenerationManifest =
                    serde_json::from_slice(&plain).map_err(|_| Error::Record)?;
                let wraps = target_wraps(&record.extents, &scope.extent_ids)?;
                (record.bucket.id, record.generation, wraps, None)
            }
            Some(SEGMENTED_VERSION) => {
                let head = GenerationHead::parse(name, &plain).map_err(|_| Error::Record)?;
                (
                    head.bucket.id.clone(),
                    head.generation.clone(),
                    0,
                    Some(head),
                )
            }
            _ => return Err(Error::Record),
        };
        if generation.id != named.id {
            return Err(Error::Record);
        }
        inventory.generations.push(Generation {
            position,
            bucket,
            id: generation.id,
            key: generation.key,
            wraps,
            head,
        });
    }
    select(scope, versions, &mut read, kek, retirements, inventory)
}

fn select(
    scope: &Scope,
    versions: &[Version],
    read: &mut impl FnMut(usize) -> Result<Vec<u8>, Error>,
    kek: &impl Kek,
    retirements: BTreeMap<&str, &Retirement>,
    Inventory {
        tombstones,
        generations,
        segments,
    }: Inventory,
) -> Result<Plan, Error> {
    let mut by_head = Vec::with_capacity(generations.len());
    for generation in &generations {
        let mut children = Vec::new();
        if let Some(head) = &generation.head {
            let layout = record_name(&versions[generation.position].name)
                .ok_or(Error::Record)?
                .layout;
            for (index, entry) in head.segments.iter().enumerate() {
                let identity = (
                    head.segment_key(&layout, index),
                    entry
                        .sha256
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Record)?,
                );
                let copies = segments.get(&identity).ok_or(Error::Coverage)?;
                head.open_segment(kek, &layout, index, &read(copies[0].position)?)
                    .map_err(|_| Error::Record)?;
                children.push(identity);
            }
        }
        by_head.push(children);
    }

    let mut heads = BTreeSet::new();
    for (g, children) in generations.iter().zip(&by_head) {
        if g.wraps > 0 || children.iter().any(|id| segments[id][0].wraps > 0) {
            heads.insert(versions[g.position].name.as_str());
        }
    }

    let mut doomed = BTreeSet::new();
    let mut kept = BTreeSet::new();
    let mut wraps = 0;
    let mut tombstones_by_key = BTreeMap::<&str, Vec<&str>>::new();
    // The map iterates in ID order, so each key's run stays sorted.
    for (id, key) in &tombstones {
        tombstones_by_key.entry(key).or_default().push(id);
    }
    for (g, children) in generations.iter().zip(&by_head) {
        if !heads.contains(versions[g.position].name.as_str()) {
            kept.extend(children.iter());
            continue;
        }
        let retired = retirements.get(g.id.as_str()).ok_or(Error::Coverage)?;
        let covering_tombstone = tombstones_by_key.get(g.key.as_str()).and_then(|ids| {
            let first_after_generation = ids.partition_point(|id| *id <= g.id.as_str());
            ids.get(first_after_generation)
        });
        if g.bucket != scope.bucket_id
            || !covering_tombstone.is_some_and(|id| *id <= retired.floor_id.as_str())
        {
            return Err(Error::Coverage);
        }
        wraps += g.wraps;
        doomed.extend(children.iter());
    }

    let mut segment_names = BTreeSet::new();
    for (id, copies) in &segments {
        if doomed.contains(id) && !kept.contains(id) {
            segment_names.insert(id.0.as_str());
            wraps += copies.iter().map(|v| v.wraps).sum::<usize>();
        } else if copies[0].wraps > 0 {
            return Err(Error::Coverage);
        }
    }
    // Removing a latest version could reveal another version used by a
    // retained head. Require that every version of any selected name has
    // the same deletion authority before touching the name at all.
    for id in segments.keys() {
        if segment_names.contains(id.0.as_str()) && (!doomed.contains(id) || kept.contains(id)) {
            return Err(Error::Coverage);
        }
    }
    let positions = |names: BTreeSet<&str>| {
        let mut positions: Vec<_> = versions
            .iter()
            .enumerate()
            .filter_map(|(i, v)| names.contains(v.name.as_str()).then_some(i))
            .collect();
        positions.sort_by_key(|i| versions[*i].current);
        positions
    };
    Ok(Plan {
        wraps,
        heads: positions(heads),
        segments: positions(segment_names),
    })
}
