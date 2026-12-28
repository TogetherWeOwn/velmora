use crate::types::{
    BucketAttrs, BucketRef, CatalogueData, CoreFacts, FloorAttrs, GenExtents, GenerationMeta,
    GenerationRecord, GrantAttrs, KeyAttrs, PgPlan, PieceAttrs, PieceContent, PlacementAttrs,
    PlanRecord, RecordExtent, RecordsData, RevocationAttrs, Str, VersionAttrs,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

type KeyTriple<'a> = (&'a str, &'a str, &'a str);
type FindingsMap = BTreeMap<String, Value>;
type NotesMap = BTreeMap<String, BTreeMap<String, BTreeMap<String, usize>>>;
type VersionIdent<'a> = (Str<'a>, Str<'a>, Str<'a>, Str<'a>);
type VersionEntry<'a> = (usize, &'a VersionIdent<'a>, &'a VersionAttrs<'a>);
type RetiredEntry<'a> = (Option<KeyTriple<'a>>, Option<i64>);
type RecoveryOut = (
    BTreeMap<&'static str, TallyAcc>,
    NotesMap,
    BTreeMap<String, TallyAcc>,
);

fn collect_again_text(kind: &str) -> &'static str {
    match kind {
        "plan" => "article plan records (art/) and the closing row's plan count",
        "revocation" => "key revocation records (rk/) and the closing row's revocation count",
        _ => "include missing records in the recovery listing",
    }
}

fn is_protected(p: &str) -> bool {
    matches!(p, "held" | "releasing")
}

fn outcome(name: &str) -> &'static str {
    let base = name.split('.').next().unwrap_or(name);
    match base {
        "missing_from_ledger"
        | "floor_above_ledger"
        | "owner_unconfirmed"
        | "unpublished_record"
        | "floor_without_record"
        | "marker_removal_unrecorded"
        | "replay_differs"
        | "discard_unproven"
        | "open_write"
        | "tombstone_unconfirmed"
        | "tombstone_time_unproven"
        | "revocation_unconfirmed"
        | "revocation_unproven"
        | "revocation_time_unproven"
        | "plan_unconfirmed"
        | "segment_without_head"
        | "offsite_only"
        | "listing_lacks" => "unknown",
        "recovery_unreadable" => "damaged",
        _ => "wrong",
    }
}

pub fn exit_code_for(result: &str) -> i32 {
    match result {
        "confirmed" => 0,
        "unknown" => 2,
        "wrong" => 3,
        "damaged" => 4,
        _ => 1,
    }
}

fn named_owner(tenant: Option<&str>) -> Option<&str> {
    match tenant {
        Some(t) if t != "t_0000000000000000" => Some(t),
        _ => None,
    }
}

fn minted_ms(gid: &str) -> i64 {
    i64::from_str_radix(&gid[2..15], 16).unwrap_or(0)
}

#[inline]
fn is_deletion(v: &VersionAttrs<'_>) -> bool {
    v.delete_marker || v.state == "deleted"
}

#[inline]
fn was_marker(v: &VersionAttrs<'_>, deleted_by: Option<&str>) -> bool {
    v.delete_marker
        || (v.state == "deleted"
            && v.versioned != 0
            && v.size == 0
            && v.pieces == 0
            && deleted_by.is_none())
}

#[derive(Default, Clone, Debug)]
struct TallyAcc {
    count: usize,
    bytes: i64,
    unknown: usize,
}

impl TallyAcc {
    #[inline]
    fn push(&mut self, sz: Option<i64>) {
        self.count += 1;
        match sz {
            Some(v) => self.bytes += v,
            None => self.unknown += 1,
        }
    }

    #[inline]
    fn extend_known(&mut self, sz: i64, times: usize) {
        self.count += times;
        self.bytes += sz * (times as i64);
    }

    fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.bytes += other.bytes;
        self.unknown += other.unknown;
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("bytes".to_owned(), Value::from(self.bytes));
        if self.unknown > 0 {
            m.insert("bytes_unknown".to_owned(), Value::from(self.unknown));
        }
        m.insert("count".to_owned(), Value::from(self.count));
        Value::Object(m)
    }
}

fn add_tally_finding(
    findings: &mut FindingsMap,
    name: String,
    acc: &TallyAcc,
    extra: Option<&BTreeMap<String, BTreeMap<String, usize>>>,
) {
    if acc.is_empty() {
        return;
    }
    let mut obj = Map::new();
    obj.insert("bytes".to_owned(), Value::from(acc.bytes));
    if acc.unknown > 0 {
        obj.insert("bytes_unknown".to_owned(), Value::from(acc.unknown));
    }
    obj.insert("count".to_owned(), Value::from(acc.count));
    if let Some(ex) = extra {
        for (label, counts) in ex {
            let mut inner = Map::new();
            for (k, v) in counts {
                inner.insert(k.clone(), Value::from(*v));
            }
            obj.insert(label.clone(), Value::Object(inner));
        }
    }
    findings.insert(name, Value::Object(obj));
}

fn note_inc(notes: &mut NotesMap, finding: &str, label: &str, key: &str, delta: usize) {
    *notes
        .entry(finding.to_owned())
        .or_default()
        .entry(label.to_owned())
        .or_default()
        .entry(key.to_owned())
        .or_insert(0) += delta;
}

fn merge_notes(dst: &mut NotesMap, src: NotesMap) {
    for (f, labels) in src {
        let dl = dst.entry(f).or_default();
        for (l, keys) in labels {
            let dk = dl.entry(l).or_default();
            for (k, v) in keys {
                *dk.entry(k).or_insert(0) += v;
            }
        }
    }
}

fn stored_under<'a>(
    places: &FxHashMap<&'a str, (&'a str, &'a str)>,
    records: &'a RecordsData<'a>,
) -> FxHashSet<(KeyTriple<'a>, &'a str)> {
    let mut out = FxHashSet::default();
    out.reserve(records.gens.len() + records.tombstone.len());
    for (gid, r) in &records.gens {
        if let Some(&(acc, bkt)) = places.get(r.bucket_id.as_ref()) {
            out.insert(((acc, bkt, r.ident.2.as_ref()), gid.as_ref()));
        }
    }
    for t in records.tombstone.values().filter(|t| !t.held) {
        if let Some(&(acc, bkt)) = places.get(t.bucket_id.as_ref()) {
            out.insert(((acc, bkt, t.key.as_ref()), t.id.as_ref()));
        }
    }
    out
}

fn listed_names<'a>(records: &'a RecordsData<'a>) -> FxHashSet<&'a str> {
    let mut out = FxHashSet::default();
    out.reserve(
        records.gens.len()
            + records.tombstone.len()
            + records.segment_names.len()
            + records.plan.as_ref().map_or(0, Vec::len)
            + records.revocation.as_ref().map_or(0, Vec::len),
    );
    for (_, r) in &records.gens {
        out.insert(r.name.as_ref());
    }
    for t in records.tombstone.values() {
        out.insert(t.name.as_ref());
    }
    if let Some(ref plans) = records.plan {
        for p in plans {
            out.insert(p.name.as_ref());
        }
    }
    if let Some(ref revs) = records.revocation {
        for r in revs {
            out.insert(r.name.as_ref());
        }
    }
    for name in &records.segment_names {
        out.insert(name.as_ref());
    }
    out
}

fn compare_kind_borrowed<'a, K, KR, V, FKey, FBytes, FDiff>(
    kind: &str,
    expected_rows: &'a [(K, V)],
    actual_rows: &'a [(K, V)],
    findings: &mut FindingsMap,
    key_ref: FKey,
    fact_bytes: FBytes,
    diff_fields: FDiff,
) where
    KR: Copy + Eq + std::hash::Hash,
    V: Eq,
    FKey: Fn(&'a K) -> KR,
    FBytes: Fn(&V) -> i64,
    FDiff: Fn(&V, &V, &mut BTreeMap<&'static str, usize>),
{
    let mut want: FxHashMap<KR, (&'a V, bool)> = FxHashMap::default();
    want.reserve(expected_rows.len());
    let mut dup_ledger = TallyAcc::default();
    for (k, v) in expected_rows {
        let kr = key_ref(k);
        if let std::collections::hash_map::Entry::Vacant(e) = want.entry(kr) {
            e.insert((v, false));
        } else {
            dup_ledger.push(Some(fact_bytes(v)));
        }
    }
    add_tally_finding(
        findings,
        format!("duplicate_in_ledger.{kind}"),
        &dup_ledger,
        None,
    );

    let mut extra_cat: FxHashSet<KR> = FxHashSet::default();
    let mut dup_cat = TallyAcc::default();
    let mut miss_ledger = TallyAcc::default();
    let mut changed: Vec<(&'a V, &'a V)> = Vec::new();
    for (k, g) in actual_rows {
        let kr = key_ref(k);
        if let Some(&mut (w, ref mut seen)) = want.get_mut(&kr) {
            if *seen {
                dup_cat.push(Some(fact_bytes(g)));
            } else {
                *seen = true;
                if w != g {
                    changed.push((w, g));
                }
            }
        } else if extra_cat.insert(kr) {
            miss_ledger.push(Some(fact_bytes(g)));
        } else {
            dup_cat.push(Some(fact_bytes(g)));
        }
    }
    add_tally_finding(
        findings,
        format!("duplicate_in_catalogue.{kind}"),
        &dup_cat,
        None,
    );

    let mut miss_cat = TallyAcc::default();
    for &(w, seen) in want.values() {
        if !seen {
            miss_cat.push(Some(fact_bytes(w)));
        }
    }
    add_tally_finding(
        findings,
        format!("missing_from_catalogue.{kind}"),
        &miss_cat,
        None,
    );
    add_tally_finding(
        findings,
        format!("missing_from_ledger.{kind}"),
        &miss_ledger,
        None,
    );

    if !changed.is_empty() {
        let mut field_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut exp_bytes = 0i64;
        let mut act_bytes = 0i64;
        for &(w, g) in &changed {
            exp_bytes += fact_bytes(w);
            act_bytes += fact_bytes(g);
            diff_fields(w, g, &mut field_counts);
        }
        let mut fobj = Map::new();
        for (fname, cnt) in field_counts {
            fobj.insert(fname.to_owned(), Value::from(cnt));
        }
        let mut obj = Map::new();
        obj.insert("actual_bytes".to_owned(), Value::from(act_bytes));
        obj.insert("count".to_owned(), Value::from(changed.len()));
        obj.insert("expected_bytes".to_owned(), Value::from(exp_bytes));
        obj.insert("fields".to_owned(), Value::Object(fobj));
        findings.insert(format!("changed.{kind}"), Value::Object(obj));
    }
}

fn compare_pieces_fast<'a>(
    expected_rows: &'a [((Str<'a>, Str<'a>, Str<'a>), PieceAttrs<'a>)],
    actual: &'a CatalogueData<'a>,
    findings: &mut FindingsMap,
) {
    let actual_rows = &actual.core.piece;
    // Fast path reuses actual.piece_idx when extents and pieces are 1:1 (unique extent IDs).
    if actual_rows.len() != actual.content.len() || actual.piece_idx.len() != actual_rows.len() {
        compare_kind_borrowed(
            "piece",
            expected_rows,
            actual_rows,
            findings,
            |(a, b, c)| (a.as_ref(), b.as_ref(), c.as_ref()),
            |p| p.plain_size,
            diff_piece,
        );
        return;
    }
    let piece_idx = &actual.piece_idx;
    let mut seen_act = vec![false; actual_rows.len()];
    let mut extra_ledger: FxHashSet<KeyTriple<'a>> = FxHashSet::default();
    let mut dup_ledger = TallyAcc::default();
    let mut miss_cat = TallyAcc::default();
    let mut changed: Vec<(&'a PieceAttrs<'a>, &'a PieceAttrs<'a>)> = Vec::new();
    for ((acc, bkt, pid), w) in expected_rows {
        let matched = piece_idx.get(pid.as_ref()).and_then(|&idx| {
            let (ak, av) = &actual_rows[idx as usize];
            (ak.0.as_ref() == acc.as_ref() && ak.1.as_ref() == bkt.as_ref()).then_some((idx, av))
        });
        if let Some((idx, g)) = matched {
            let slot = &mut seen_act[idx as usize];
            if *slot {
                dup_ledger.push(Some(w.plain_size));
            } else {
                *slot = true;
                if w != g {
                    changed.push((w, g));
                }
            }
        } else if extra_ledger.insert((acc.as_ref(), bkt.as_ref(), pid.as_ref())) {
            miss_cat.push(Some(w.plain_size));
        } else {
            dup_ledger.push(Some(w.plain_size));
        }
    }
    add_tally_finding(
        findings,
        "duplicate_in_ledger.piece".to_owned(),
        &dup_ledger,
        None,
    );
    add_tally_finding(
        findings,
        "missing_from_catalogue.piece".to_owned(),
        &miss_cat,
        None,
    );
    let mut miss_ledger = TallyAcc::default();
    for (idx, (_, g)) in actual_rows.iter().enumerate() {
        if !seen_act[idx] {
            miss_ledger.push(Some(g.plain_size));
        }
    }
    add_tally_finding(
        findings,
        "missing_from_ledger.piece".to_owned(),
        &miss_ledger,
        None,
    );
    if !changed.is_empty() {
        let mut field_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut exp_bytes = 0i64;
        let mut act_bytes = 0i64;
        for &(w, g) in &changed {
            exp_bytes += w.plain_size;
            act_bytes += g.plain_size;
            diff_piece(w, g, &mut field_counts);
        }
        let mut fobj = Map::new();
        for (fname, cnt) in field_counts {
            fobj.insert(fname.to_owned(), Value::from(cnt));
        }
        let mut obj = Map::new();
        obj.insert("actual_bytes".to_owned(), Value::from(act_bytes));
        obj.insert("count".to_owned(), Value::from(changed.len()));
        obj.insert("expected_bytes".to_owned(), Value::from(exp_bytes));
        obj.insert("fields".to_owned(), Value::Object(fobj));
        findings.insert("changed.piece".to_owned(), Value::Object(obj));
    }
}

fn compare_floors<'a>(
    expected_rows: &'a [((Str<'a>, Str<'a>, Str<'a>), FloorAttrs<'a>)],
    actual: &'a CatalogueData<'a>,
    records: &'a RecordsData<'a>,
    findings: &mut FindingsMap,
) {
    let mut want: FxHashMap<KeyTriple<'a>, (&'a FloorAttrs<'a>, bool)> = FxHashMap::default();
    want.reserve(expected_rows.len());
    let mut dup_ledger = TallyAcc::default();
    for ((a, b, c), v) in expected_rows {
        let kr = (a.as_ref(), b.as_ref(), c.as_ref());
        if let std::collections::hash_map::Entry::Vacant(e) = want.entry(kr) {
            e.insert((v, false));
        } else {
            dup_ledger.push(Some(0));
        }
    }
    add_tally_finding(
        findings,
        "duplicate_in_ledger.floor".to_owned(),
        &dup_ledger,
        None,
    );

    let mut extra_cat: FxHashSet<KeyTriple<'a>> = FxHashSet::default();
    let mut dup_cat = TallyAcc::default();
    let mut miss_ledger = TallyAcc::default();
    let mut stale = TallyAcc::default();
    let mut raised: Vec<(KeyTriple<'a>, &'a FloorAttrs<'a>)> = Vec::new();
    let mut remaining: Vec<(&'a FloorAttrs<'a>, &'a FloorAttrs<'a>)> = Vec::new();
    for ((a, b, c), g) in &actual.core.floor {
        let kr = (a.as_ref(), b.as_ref(), c.as_ref());
        if let Some(&mut (w, ref mut seen)) = want.get_mut(&kr) {
            if *seen {
                dup_cat.push(Some(0));
            } else {
                *seen = true;
                if g.floor.as_ref() < w.floor.as_ref() {
                    stale.push(Some(0));
                }
                if w != g {
                    if g.floor.as_ref() > w.floor.as_ref() {
                        raised.push((kr, g));
                    } else {
                        remaining.push((w, g));
                    }
                }
            }
        } else if extra_cat.insert(kr) {
            miss_ledger.push(Some(0));
        } else {
            dup_cat.push(Some(0));
        }
    }
    add_tally_finding(
        findings,
        "duplicate_in_catalogue.floor".to_owned(),
        &dup_cat,
        None,
    );

    let mut miss_cat = TallyAcc::default();
    for &(_, seen) in want.values() {
        if !seen {
            miss_cat.push(Some(0));
            stale.push(Some(0));
        }
    }
    add_tally_finding(
        findings,
        "missing_from_catalogue.floor".to_owned(),
        &miss_cat,
        None,
    );
    add_tally_finding(
        findings,
        "missing_from_ledger.floor".to_owned(),
        &miss_ledger,
        None,
    );

    if !raised.is_empty() {
        let mut places: FxHashMap<&'a str, (&'a str, &'a str)> = FxHashMap::default();
        for b in &actual.bucket_ref {
            places.insert(b.id, (b.account, b.bucket));
        }
        let stored = stored_under(&places, records);
        let mut acc = TallyAcc::default();
        let mut ev: BTreeMap<String, usize> = BTreeMap::new();
        for &(kr, g) in &raised {
            acc.push(Some(0));
            let label = if stored.contains(&(kr, g.floor.as_ref())) {
                "record_listed"
            } else {
                "no_record"
            };
            *ev.entry(label.to_owned()).or_insert(0) += 1;
        }
        let mut ex = BTreeMap::new();
        ex.insert("evidence".to_owned(), ev);
        add_tally_finding(findings, "floor_above_ledger".to_owned(), &acc, Some(&ex));
    }

    if !remaining.is_empty() {
        let mut field_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for &(w, g) in &remaining {
            if w.floor != g.floor {
                *field_counts.entry("floor").or_insert(0) += 1;
            }
            if w.unpublished != g.unpublished {
                *field_counts.entry("unpublished").or_insert(0) += 1;
            }
        }
        let mut fobj = Map::new();
        for (fname, cnt) in field_counts {
            fobj.insert(fname.to_owned(), Value::from(cnt));
        }
        let mut obj = Map::new();
        obj.insert("actual_bytes".to_owned(), Value::from(0));
        obj.insert("count".to_owned(), Value::from(remaining.len()));
        obj.insert("expected_bytes".to_owned(), Value::from(0));
        obj.insert("fields".to_owned(), Value::Object(fobj));
        findings.insert("changed.floor".to_owned(), Value::Object(obj));
    }
    add_tally_finding(findings, "stale_cutoff.floor".to_owned(), &stale, None);
}

fn diff_bucket(w: &BucketAttrs<'_>, g: &BucketAttrs<'_>, out: &mut BTreeMap<&'static str, usize>) {
    if w.versioning != g.versioning {
        *out.entry("versioning").or_insert(0) += 1;
    }
    if w.wrapped_key != g.wrapped_key {
        *out.entry("wrapped_key").or_insert(0) += 1;
    }
    if w.kek_version != g.kek_version {
        *out.entry("kek_version").or_insert(0) += 1;
    }
    if w.disposable != g.disposable {
        *out.entry("disposable").or_insert(0) += 1;
    }
    if w.at != g.at {
        *out.entry("at").or_insert(0) += 1;
    }
}

fn diff_key(w: &KeyAttrs<'_>, g: &KeyAttrs<'_>, out: &mut BTreeMap<&'static str, usize>) {
    if w.status != g.status {
        *out.entry("status").or_insert(0) += 1;
    }
    if w.wrapped_secret != g.wrapped_secret {
        *out.entry("wrapped_secret").or_insert(0) += 1;
    }
    if w.kek_version != g.kek_version {
        *out.entry("kek_version").or_insert(0) += 1;
    }
    if w.at != g.at {
        *out.entry("at").or_insert(0) += 1;
    }
}

fn diff_grant(w: &GrantAttrs<'_>, g: &GrantAttrs<'_>, out: &mut BTreeMap<&'static str, usize>) {
    if w.perm != g.perm {
        *out.entry("perm").or_insert(0) += 1;
    }
    if w.key_status != g.key_status {
        *out.entry("key_status").or_insert(0) += 1;
    }
}

fn diff_revocation(
    w: &RevocationAttrs,
    g: &RevocationAttrs,
    out: &mut BTreeMap<&'static str, usize>,
) {
    if w.at != g.at {
        *out.entry("at").or_insert(0) += 1;
    }
}

fn diff_version(
    w: &VersionAttrs<'_>,
    g: &VersionAttrs<'_>,
    out: &mut BTreeMap<&'static str, usize>,
) {
    if w.state != g.state {
        *out.entry("state").or_insert(0) += 1;
    }
    if w.versioned != g.versioned {
        *out.entry("versioned").or_insert(0) += 1;
    }
    if w.delete_marker != g.delete_marker {
        *out.entry("delete_marker").or_insert(0) += 1;
    }
    if w.current != g.current {
        *out.entry("current").or_insert(0) += 1;
    }
    if w.size != g.size {
        *out.entry("size").or_insert(0) += 1;
    }
    if w.etag != g.etag {
        *out.entry("etag").or_insert(0) += 1;
    }
    if w.pieces != g.pieces {
        *out.entry("pieces").or_insert(0) += 1;
    }
    if w.at != g.at {
        *out.entry("at").or_insert(0) += 1;
    }
}

fn diff_placement(
    w: &PlacementAttrs<'_>,
    g: &PlacementAttrs<'_>,
    out: &mut BTreeMap<&'static str, usize>,
) {
    if w.piece != g.piece {
        *out.entry("piece").or_insert(0) += 1;
    }
    if w.offset != g.offset {
        *out.entry("offset").or_insert(0) += 1;
    }
    if w.size != g.size {
        *out.entry("size").or_insert(0) += 1;
    }
}

fn diff_piece(w: &PieceAttrs<'_>, g: &PieceAttrs<'_>, out: &mut BTreeMap<&'static str, usize>) {
    if w.state != g.state {
        *out.entry("state").or_insert(0) += 1;
    }
    if w.protection != g.protection {
        *out.entry("protection").or_insert(0) += 1;
    }
    if w.plain_size != g.plain_size {
        *out.entry("plain_size").or_insert(0) += 1;
    }
    if w.cipher_size != g.cipher_size {
        *out.entry("cipher_size").or_insert(0) += 1;
    }
    if w.articles != g.articles {
        *out.entry("articles").or_insert(0) += 1;
    }
    if w.wrapped_key != g.wrapped_key {
        *out.entry("wrapped_key").or_insert(0) += 1;
    }
    if w.at != g.at {
        *out.entry("at").or_insert(0) += 1;
    }
}

// Avoids per-version Vec heap allocations for 1-2 piece objects (the common case).
struct PlacedSlot<'a> {
    count: usize,
    total_size: i64,
    first: &'a str,
    second: Option<&'a str>,
    extra: Option<Vec<&'a str>>,
}

impl<'a> PlacedSlot<'a> {
    #[inline]
    fn new(piece: &'a str, size: i64) -> Self {
        Self {
            count: 1,
            total_size: size,
            first: piece,
            second: None,
            extra: None,
        }
    }

    #[inline]
    fn push(&mut self, piece: &'a str, size: i64) {
        self.count += 1;
        self.total_size += size;
        if self.second.is_none() && self.extra.is_none() {
            self.second = Some(piece);
        } else {
            let v = self.extra.get_or_insert_with(|| {
                let mut vec = Vec::with_capacity(4);
                vec.push(self.first);
                if let Some(s) = self.second.take() {
                    vec.push(s);
                }
                vec
            });
            v.push(piece);
        }
    }
}

fn integrity<'a>(
    facts: &'a CoreFacts<'a>,
    revoked: &FxHashSet<&str>,
    uploading: &FxHashSet<&str>,
    dropped: &FxHashMap<&str, &'static str>,
) -> BTreeMap<&'static str, TallyAcc> {
    let mut found: BTreeMap<&'static str, TallyAcc> = BTreeMap::new();
    let mut pieces: FxHashMap<&'a str, (&'a str, &'a str, &'a PieceAttrs<'a>, bool)> =
        FxHashMap::default();
    pieces.reserve(facts.piece.len());
    for ((acc, bkt, piece), a) in &facts.piece {
        let p = piece.as_ref();
        pieces.insert(p, (acc.as_ref(), bkt.as_ref(), a, uploading.contains(p)));
    }

    let mut versions: FxHashMap<&'a str, (&'a str, &'a str, &'a VersionAttrs<'a>)> =
        FxHashMap::default();
    versions.reserve(facts.version.len());
    for ((acc, bkt, _, ver), a) in &facts.version {
        versions.insert(ver.as_ref(), (acc.as_ref(), bkt.as_ref(), a));
    }

    let mut placed: FxHashMap<&'a str, PlacedSlot<'a>> = FxHashMap::default();
    placed.reserve(versions.len());

    for ((ver, _), a) in &facts.placement {
        let v = ver.as_ref();
        let p = a.piece.as_ref();
        match (versions.get(v), pieces.get_mut(p)) {
            (Some(&(va, vb, _)), Some(&mut (pa, pb, _, ref mut referenced))) => {
                *referenced = true;
                if (pa, pb) != (va, vb) {
                    found
                        .entry("foreign_placement")
                        .or_default()
                        .push(Some(a.size));
                }
            }
            (None, Some(&mut (_, _, _, ref mut referenced))) => {
                *referenced = true;
                found
                    .entry("dangling_placement")
                    .or_default()
                    .push(Some(a.size));
            }
            _ => {
                found
                    .entry("dangling_placement")
                    .or_default()
                    .push(Some(a.size));
            }
        }
        placed
            .entry(v)
            .and_modify(|slot| slot.push(p, a.size))
            .or_insert_with(|| PlacedSlot::new(p, a.size));
    }

    for (&piece, &(_, _, a, referenced)) in &pieces {
        if !referenced && a.protection != "deleted" {
            let label = dropped.get(piece).copied().unwrap_or("orphaned_piece");
            found.entry(label).or_default().push(Some(a.plain_size));
        }
    }

    let mut dup_counts: FxHashMap<&str, usize> = FxHashMap::default();
    for (&ver, &(_, _, a)) in &versions {
        let (cnt, total_sz) = match placed.get(ver) {
            None => (0usize, 0i64),
            Some(slot) => {
                if let Some(ref extra) = slot.extra {
                    dup_counts.clear();
                    for &p in extra {
                        *dup_counts.entry(p).or_insert(0) += 1;
                    }
                    for (&piece, &n) in &dup_counts {
                        if n > 1 {
                            let sz = pieces.get(piece).map_or(0, |(_, _, p, _)| p.plain_size);
                            found
                                .entry("duplicate_placement")
                                .or_default()
                                .extend_known(sz, n - 1);
                        }
                    }
                } else if let Some(sec) = slot.second {
                    if sec == slot.first {
                        let sz = pieces.get(sec).map_or(0, |(_, _, p, _)| p.plain_size);
                        found
                            .entry("duplicate_placement")
                            .or_default()
                            .extend_known(sz, 1);
                    }
                }
                (slot.count, slot.total_size)
            }
        };
        if !is_deletion(a) && (cnt as i64 != a.pieces || total_sz != a.size) {
            found
                .entry("placement_mismatch")
                .or_default()
                .push(Some(a.size));
        }
    }

    let mwk = found.entry("missing_wrapped_key").or_default();
    for (_, a) in &facts.bucket {
        if !a.wrapped_key {
            mwk.push(Some(0));
        }
    }
    for (_, a) in &facts.key {
        if !a.wrapped_secret {
            mwk.push(Some(0));
        }
    }
    for &(_, _, a, _) in pieces.values() {
        if !a.wrapped_key && a.protection != "deleted" {
            mwk.push(Some(a.plain_size));
        }
    }

    let rar = found.entry("revoked_access_restored").or_default();
    for ((ak, _, _), _) in &facts.grant {
        if revoked.contains(ak.as_ref()) {
            rar.push(Some(0));
        }
    }
    let rkp = found.entry("revoked_key_present").or_default();
    for ((ak, _), _) in &facts.key {
        if revoked.contains(ak.as_ref()) {
            rkp.push(Some(0));
        }
    }

    found
}

#[inline]
fn check_extent_content(
    e: &RecordExtent<'_>,
    records: &RecordsData<'_>,
    piece_idx: &FxHashMap<&str, u32>,
    actual_content: &[PieceContent<'_>],
    out: &mut BTreeMap<&'static str, usize>,
) -> bool {
    let Some(&idx) = piece_idx.get(e.id.as_ref()) else {
        return false;
    };
    let got = &actual_content[idx as usize];
    let mut any = false;
    if got.media_header != records.blob(e.arena, e.media_header) {
        *out.entry("media_header").or_insert(0) += 1;
        any = true;
    }
    if got.wrapped_file_key != Some(records.blob(e.arena, e.wrapped_file_key)) {
        *out.entry("wrapped_file_key").or_insert(0) += 1;
        any = true;
    }
    if got.plain_md5 != records.blob(e.arena, e.plain_md5) {
        *out.entry("plain_md5").or_insert(0) += 1;
        any = true;
    }
    if got.plain_sha256 != records.blob(e.arena, e.plain_sha256) {
        *out.entry("plain_sha256").or_insert(0) += 1;
        any = true;
    }
    if got.cipher_sha256 != records.blob(e.arena, e.cipher_sha256) {
        *out.entry("cipher_sha256").or_insert(0) += 1;
        any = true;
    }
    if got.cipher_size != e.cipher_size {
        *out.entry("cipher_size").or_insert(0) += 1;
        any = true;
    }
    if got.key_mode != e.key_mode {
        *out.entry("key_mode").or_insert(0) += 1;
        any = true;
    }
    any
}

fn content_faults_for_gen(
    extents: &GenExtents<'_>,
    records: &RecordsData<'_>,
    piece_idx: &FxHashMap<&str, u32>,
    actual_content: &[PieceContent<'_>],
    out: &mut BTreeMap<&'static str, usize>,
) -> bool {
    let listed: Vec<&[_]> = match extents {
        GenExtents::Inline { extents, .. } => vec![extents],
        GenExtents::Segments { seg_indices, .. } => seg_indices
            .iter()
            .map(|&s| records.segments[s].extents.as_slice())
            .collect(),
    };
    let mut any = false;
    for e in listed.iter().copied().flatten() {
        any |= check_extent_content(e, records, piece_idx, actual_content, out);
    }
    if any {
        // pg_inventory.py keeps one entry per piece: the last, when a record names a piece twice.
        out.clear();
        any = false;
        let last: FxHashMap<&str, _> = listed
            .iter()
            .copied()
            .flatten()
            .map(|e| (e.id.as_ref(), e))
            .collect();
        for e in last.into_values() {
            any |= check_extent_content(e, records, piece_idx, actual_content, out);
        }
    }
    any
}

fn plan_faults(plan: &PgPlan, record: &PlanRecord<'_>) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if plan.check != Some(record.check) {
        bad.push("articles");
    }
    if record.packed != plan.packed {
        bad.push("packed");
    }
    if record.parity != plan.parity {
        bad.push("parity");
    }
    if !record.own_matches {
        bad.push("own_packed");
    }
    bad
}

fn replayed<'a>(contents: &[&'a str], tombstones: &[&'a str]) -> Vec<(&'a str, bool, bool)> {
    let mut c = contents.to_vec();
    c.sort_unstable();
    let mut t = tombstones.to_vec();
    t.sort_unstable();
    let mut entries: Vec<(&'a str, bool, bool)> =
        c.into_iter().map(|g| (g, false, false)).collect();
    for tid in t {
        if entries.last().is_none_or(|&(last, _, _)| tid > last) {
            entries.push((tid, true, false));
        }
    }
    entries.reverse();
    entries
}

fn replay_versions<'a>(
    rows: &[(&'a str, &'a VersionAttrs<'a>, Option<&'a str>)],
    recorded: &[&'a str],
    found: &mut BTreeMap<&'static str, TallyAcc>,
    notes: &mut NotesMap,
) {
    // Fast path: single live non-marker versioned object with no tombstones has zero findings.
    if rows.len() == 1 && recorded.is_empty() {
        let (_, a, by) = rows[0];
        if a.state == "live" && !a.delete_marker && a.versioned == 1 && by.is_none() {
            return;
        }
    }

    let contents: Vec<&'a str> = rows
        .iter()
        .filter(|&&(_, a, by)| !was_marker(a, by))
        .map(|&(g, _, _)| g)
        .collect();
    let mut sizes: FxHashMap<&'a str, i64> = FxHashMap::default();
    for &(gid, a, _) in rows {
        sizes.insert(gid, a.size);
    }

    let mut sorted_rows: Vec<_> = rows.to_vec();
    sorted_rows.sort_by(|a, b| b.0.cmp(a.0));
    let listed: Vec<(&'a str, bool, bool)> = sorted_rows
        .iter()
        .filter(|&&(_, a, _)| a.state == "live" || a.delete_marker)
        .map(|&(gid, a, _)| (gid, a.delete_marker, a.versioned != 1))
        .collect();

    let mut suffix_non_marker = vec![0i64; listed.len() + 1];
    for i in (0..listed.len()).rev() {
        let (gid, marker, _) = listed[i];
        suffix_non_marker[i] = suffix_non_marker[i + 1] + if marker { 0 } else { sizes[gid] };
    }
    let sum_listed_below = |target: &str| -> i64 {
        let idx = listed.partition_point(|&(g, _, _)| g >= target);
        suffix_non_marker[idx]
    };

    let replay = replayed(&contents, recorded);
    let before: usize = found.values().map(|v| v.count).sum();

    let mut removed: Vec<&'a str> = Vec::new();
    let mut removed_set: FxHashSet<&'a str> = FxHashSet::default();
    for &(gid, a, by) in rows {
        if was_marker(a, by) && !a.delete_marker {
            removed.push(gid);
            removed_set.insert(gid);
        }
    }

    let mut deletes: FxHashMap<Option<&'a str>, Vec<(&'a str, &'a VersionAttrs<'a>)>> =
        FxHashMap::default();
    for &(gid, a, by) in rows {
        if is_deletion(a) && !removed_set.contains(gid) {
            let key = if was_marker(a, by) { Some(gid) } else { by };
            deletes.entry(key).or_default().push((gid, a));
        }
    }

    let recorded_set: FxHashSet<&'a str> = recorded.iter().copied().collect();
    let max_recorded = recorded.iter().copied().max();
    let markers: FxHashSet<&'a str> = listed
        .iter()
        .filter(|&&(_, m, _)| m)
        .map(|&(g, _, _)| g)
        .collect();

    for (t_opt, rows_deleted) in deletes {
        let missing = match t_opt {
            None => {
                let min_gid = rows_deleted.iter().map(|&(g, _)| g).min();
                match (max_recorded, min_gid) {
                    (Some(r), Some(mg)) => r < mg,
                    _ => true,
                }
            }
            Some(t) => {
                if recorded_set.contains(t) {
                    false
                } else if markers.contains(t) {
                    true
                } else if replay != listed {
                    let mut with_t: Vec<&'a str> = recorded_set.iter().copied().collect();
                    with_t.push(t);
                    replayed(&contents, &with_t) != replay
                } else {
                    false
                }
            }
        };
        if missing {
            let acc = found.entry("recovery_missing.tombstone").or_default();
            for &(_, a) in &rows_deleted {
                acc.push(Some(a.size));
            }
        }
    }

    let shown: FxHashSet<&'a str> = replay.iter().map(|&(g, _, _)| g).collect();
    for (idx, &(gid, marker, null)) in listed.iter().enumerate() {
        if !shown.contains(gid) && marker && recorded_set.contains(gid) {
            let mut next_idx = idx + 1;
            while next_idx < listed.len() && listed[next_idx].0 == gid {
                next_idx += 1;
            }
            found
                .entry("replay_differs")
                .or_default()
                .push(Some(suffix_non_marker[next_idx]));
            note_inc(notes, "replay_differs", "evidence", "marker_dropped", 1);
        } else if shown.contains(gid) && null {
            found
                .entry("replay_differs")
                .or_default()
                .push(Some(sizes[gid]));
            note_inc(notes, "replay_differs", "evidence", "null_version", 1);
        }
    }

    let entries: FxHashSet<&'a str> = listed.iter().map(|&(g, _, _)| g).collect();
    for gid in removed {
        found
            .entry("marker_removal_unrecorded")
            .or_default()
            .push(Some(sum_listed_below(gid)));
    }
    for &(gid, marker, _) in &replay {
        if marker && !sizes.contains_key(gid) {
            found.entry("replay_differs").or_default().push(Some(0));
            note_inc(notes, "replay_differs", "evidence", "marker_added", 1);
        } else if !entries.contains(gid) && !marker {
            found
                .entry("replay_differs")
                .or_default()
                .push(Some(sizes[gid]));
            note_inc(notes, "replay_differs", "evidence", "version_removed", 1);
        }
    }
    let after: usize = found.values().map(|v| v.count).sum();
    if replay != listed && before == after {
        found.entry("replay_differs").or_default().push(None);
        note_inc(notes, "replay_differs", "evidence", "other", 1);
    }
}

enum Inline2<T> {
    One(T),
    Two(T, T),
    Many(Vec<T>),
}

impl<T: Copy> Inline2<T> {
    #[inline]
    fn push(&mut self, item: T) {
        match self {
            Inline2::One(a) => *self = Inline2::Two(*a, item),
            Inline2::Two(a, b) => *self = Inline2::Many(vec![*a, *b, item]),
            Inline2::Many(v) => v.push(item),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Inline2::One(_) => 1,
            Inline2::Two(_, _) => 2,
            Inline2::Many(v) => v.len(),
        }
    }
}

enum Inline1<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: Copy + Ord> Inline1<T> {
    #[inline]
    fn push(&mut self, item: T) {
        match self {
            Inline1::One(a) => *self = Inline1::Many(vec![*a, item]),
            Inline1::Many(v) => v.push(item),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[T] {
        match self {
            Inline1::One(a) => std::slice::from_ref(a),
            Inline1::Many(v) => v.as_slice(),
        }
    }

    #[inline]
    fn max_val(&self) -> T {
        match self {
            Inline1::One(a) => *a,
            Inline1::Many(v) => v.iter().copied().max().unwrap_or(v[0]),
        }
    }
}

#[inline]
fn compare_sorted_placements_with_gen(
    ps: &[(i64, &str, i64, i64)],
    extents: &GenExtents<'_>,
    records: &RecordsData<'_>,
) -> bool {
    match extents {
        GenExtents::Inline {
            extents,
            sorted_override,
        } => {
            if let Some(ref ov) = sorted_override {
                ps.len() == ov.len()
                    && ps
                        .iter()
                        .zip(ov.iter())
                        .all(|(&(s1, p1, o1, z1), &(s2, ref p2, o2, z2))| {
                            s1 == s2 && p1 == p2.as_ref() && o1 == o2 && z1 == z2
                        })
            } else {
                ps.len() == extents.len()
                    && ps.iter().zip(extents.iter()).all(|(&(s1, p1, o1, z1), e)| {
                        s1 == e.seq
                            && p1 == e.id.as_ref()
                            && o1 == e.plain_offset
                            && z1 == e.plain_size
                    })
            }
        }
        GenExtents::Segments {
            seg_indices,
            total_extents,
            sorted_override,
        } => {
            if let Some(ref ov) = sorted_override {
                ps.len() == ov.len()
                    && ps
                        .iter()
                        .zip(ov.iter())
                        .all(|(&(s1, p1, o1, z1), &(s2, ref p2, o2, z2))| {
                            s1 == s2 && p1 == p2.as_ref() && o1 == o2 && z1 == z2
                        })
            } else {
                if ps.len() != *total_extents {
                    return false;
                }
                let mut off = 0usize;
                for &sidx in seg_indices {
                    let seg_exts = &records.segments[sidx].extents;
                    let slice = &ps[off..off + seg_exts.len()];
                    if !slice
                        .iter()
                        .zip(seg_exts.iter())
                        .all(|(&(s1, p1, o1, z1), e)| {
                            s1 == e.seq
                                && p1 == e.id.as_ref()
                                && o1 == e.plain_offset
                                && z1 == e.plain_size
                        })
                    {
                        return false;
                    }
                    off += seg_exts.len();
                }
                true
            }
        }
    }
}

fn check_extents_match<'a>(
    placed: Option<&Inline2<(i64, &'a str, i64, i64)>>,
    record: &GenerationRecord<'a>,
    records: &RecordsData<'a>,
    scratch: &mut Vec<(i64, &'a str, i64, i64)>,
) -> bool {
    let want_len = match &record.extents {
        GenExtents::Inline { extents, .. } => extents.len(),
        GenExtents::Segments { total_extents, .. } => *total_extents,
    };
    let Some(slot) = placed else {
        return want_len == 0;
    };
    if slot.len() != want_len {
        return false;
    }
    match slot {
        Inline2::One(a) => {
            compare_sorted_placements_with_gen(std::slice::from_ref(a), &record.extents, records)
        }
        Inline2::Two(a, b) => {
            let pair = if a <= b { [*a, *b] } else { [*b, *a] };
            compare_sorted_placements_with_gen(&pair, &record.extents, records)
        }
        Inline2::Many(ps) => {
            if ps.windows(2).all(|w| w[0] <= w[1]) {
                compare_sorted_placements_with_gen(ps, &record.extents, records)
            } else {
                scratch.clear();
                scratch.extend_from_slice(ps);
                scratch.sort_unstable();
                compare_sorted_placements_with_gen(scratch, &record.extents, records)
            }
        }
    }
}

// Reuses actual's pre-indexed piece_idx, versions, and placed maps from recovery
// instead of rebuilding 46k HashMap entries a second time.
fn integrity_actual<'a>(
    actual: &'a CatalogueData<'a>,
    versions: &FxHashMap<&'a str, VersionEntry<'a>>,
    placed: &FxHashMap<&'a str, Inline2<(i64, &'a str, i64, i64)>>,
    revoked: &FxHashSet<&str>,
    uploading: &FxHashSet<&str>,
    dropped: &FxHashMap<&str, &'static str>,
) -> BTreeMap<&'static str, TallyAcc> {
    let facts = &actual.core;
    // Fast path requires 1:1 alignment between actual.piece_idx and facts.piece (true whenever every extent has a bucket).
    if facts.piece.len() != actual.content.len() || actual.piece_idx.len() != facts.piece.len() {
        return integrity(facts, revoked, uploading, dropped);
    }
    let mut found: BTreeMap<&'static str, TallyAcc> = BTreeMap::new();
    let piece_idx = &actual.piece_idx;
    let mut referenced = vec![false; facts.piece.len()];
    for &u in uploading {
        if let Some(&idx) = piece_idx.get(u) {
            referenced[idx as usize] = true;
        }
    }
    for ((ver, _), a) in &facts.placement {
        let v = ver.as_ref();
        let p = a.piece.as_ref();
        match (versions.get(v), piece_idx.get(p)) {
            (Some(&(_, vident, _)), Some(&pidx)) => {
                referenced[pidx as usize] = true;
                let (pident, _) = &facts.piece[pidx as usize];
                if (pident.0.as_ref(), pident.1.as_ref()) != (vident.0.as_ref(), vident.1.as_ref())
                {
                    found
                        .entry("foreign_placement")
                        .or_default()
                        .push(Some(a.size));
                }
            }
            (None, Some(&pidx)) => {
                referenced[pidx as usize] = true;
                found
                    .entry("dangling_placement")
                    .or_default()
                    .push(Some(a.size));
            }
            _ => {
                found
                    .entry("dangling_placement")
                    .or_default()
                    .push(Some(a.size));
            }
        }
    }

    let mut mwk = TallyAcc::default();
    for (_, a) in &facts.bucket {
        if !a.wrapped_key {
            mwk.push(Some(0));
        }
    }
    for (_, a) in &facts.key {
        if !a.wrapped_secret {
            mwk.push(Some(0));
        }
    }
    for (idx, ((_, _, pid), a)) in facts.piece.iter().enumerate() {
        if !referenced[idx] && a.protection != "deleted" {
            let label = dropped
                .get(pid.as_ref())
                .copied()
                .unwrap_or("orphaned_piece");
            found.entry(label).or_default().push(Some(a.plain_size));
        }
        if !a.wrapped_key && a.protection != "deleted" {
            mwk.push(Some(a.plain_size));
        }
    }
    if !mwk.is_empty() {
        found.insert("missing_wrapped_key", mwk);
    }

    let mut dup_counts: FxHashMap<&str, usize> = FxHashMap::default();
    for (&ver, &(_, _, a)) in versions {
        let (cnt, total_sz) = match placed.get(ver) {
            None => (0usize, 0i64),
            Some(Inline2::One(p)) => (1, p.3),
            Some(Inline2::Two(p1, p2)) => {
                if p1.1 == p2.1 {
                    let sz = piece_idx
                        .get(p1.1)
                        .map_or(0, |&i| facts.piece[i as usize].1.plain_size);
                    found
                        .entry("duplicate_placement")
                        .or_default()
                        .extend_known(sz, 1);
                }
                (2, p1.3 + p2.3)
            }
            Some(Inline2::Many(ps)) => {
                dup_counts.clear();
                let mut sum = 0i64;
                for p in ps {
                    sum += p.3;
                    *dup_counts.entry(p.1).or_insert(0) += 1;
                }
                for (&piece, &n) in &dup_counts {
                    if n > 1 {
                        let sz = piece_idx
                            .get(piece)
                            .map_or(0, |&i| facts.piece[i as usize].1.plain_size);
                        found
                            .entry("duplicate_placement")
                            .or_default()
                            .extend_known(sz, n - 1);
                    }
                }
                (ps.len(), sum)
            }
        };
        if !is_deletion(a) && (cnt as i64 != a.pieces || total_sz != a.size) {
            found
                .entry("placement_mismatch")
                .or_default()
                .push(Some(a.size));
        }
    }

    let mut rar = TallyAcc::default();
    for ((ak, _, _), _) in &facts.grant {
        if revoked.contains(ak.as_ref()) {
            rar.push(Some(0));
        }
    }
    if !rar.is_empty() {
        found.insert("revoked_access_restored", rar);
    }
    let mut rkp = TallyAcc::default();
    for ((ak, _), _) in &facts.key {
        if revoked.contains(ak.as_ref()) {
            rkp.push(Some(0));
        }
    }
    if !rkp.is_empty() {
        found.insert("revoked_key_present", rkp);
    }
    found
}

fn recovery_and_integrity<'a>(
    actual: &'a CatalogueData<'a>,
    records: &'a RecordsData<'a>,
    revoked: &FxHashSet<&str>,
    uploading: &FxHashSet<&str>,
    dropped: &FxHashMap<&str, &'static str>,
) -> (
    BTreeMap<&'static str, TallyAcc>,
    BTreeMap<&'static str, TallyAcc>,
    RecoveryOut,
) {
    let (versions_and_rows, placed) = rayon::join(
        || {
            let mut versions: FxHashMap<&'a str, VersionEntry<'a>> = FxHashMap::default();
            versions.reserve(actual.core.version.len());
            let mut rows_on: FxHashMap<KeyTriple<'a>, Inline1<&'a str>> = FxHashMap::default();
            rows_on.reserve(actual.core.version.len());
            for (vi, (ident, a)) in actual.core.version.iter().enumerate() {
                let gid = ident.3.as_ref();
                versions.insert(gid, (vi, ident, a));
                let key = (ident.0.as_ref(), ident.1.as_ref(), ident.2.as_ref());
                rows_on
                    .entry(key)
                    .and_modify(|slot| slot.push(gid))
                    .or_insert(Inline1::One(gid));
            }
            (versions, rows_on)
        },
        || {
            let mut placed: FxHashMap<&'a str, Inline2<(i64, &'a str, i64, i64)>> =
                FxHashMap::default();
            placed.reserve(actual.core.version.len());
            for ((ver, seq), a) in &actual.core.placement {
                let tup = (*seq, a.piece.as_ref(), a.offset, a.size);
                placed
                    .entry(ver.as_ref())
                    .and_modify(|slot| slot.push(tup))
                    .or_insert(Inline2::One(tup));
            }
            placed
        },
    );
    let (versions, rows_on) = versions_and_rows;

    let mut floors: FxHashMap<KeyTriple<'a>, &'a FloorAttrs<'a>> = FxHashMap::default();
    for ((acc, bkt, k), a) in &actual.core.floor {
        floors.insert((acc.as_ref(), bkt.as_ref(), k.as_ref()), a);
    }

    let mut places: FxHashMap<&'a str, (&'a str, &'a str)> = FxHashMap::default();
    let mut buckets: FxHashMap<(&'a str, &'a str), &'a BucketRef<'a>> = FxHashMap::default();
    for b in &actual.bucket_ref {
        places.insert(b.id, (b.account, b.bucket));
        buckets.insert((b.account, b.bucket), b);
    }

    let meta = &actual.generation_meta;
    let piece_idx = &actual.piece_idx;
    let content = &actual.content;
    let gen_idx = &records.gen_idx;
    let gens = &records.gens;

    let check_version_slice = |(base_idx, slice): (
        usize,
        &[(VersionIdent<'a>, VersionAttrs<'a>)],
    )|
     -> (BTreeMap<&'static str, TallyAcc>, NotesMap) {
        let mut found: BTreeMap<&'static str, TallyAcc> = BTreeMap::new();
        let mut notes: NotesMap = BTreeMap::new();
        let mut scratch_extents: Vec<(i64, &'a str, i64, i64)> = Vec::new();
        let mut scratch_content: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut wrong_bkt: Vec<&'static str> = Vec::with_capacity(5);
        let mut diff_summary: Vec<&'static str> = Vec::with_capacity(7);

        for (off, (ident, a)) in slice.iter().enumerate() {
            let gid = ident.3.as_ref();
            let gm: Option<&GenerationMeta<'a>> = meta.get(base_idx + off);
            let del_by = gm.and_then(|m| m.deleted_by);
            if was_marker(a, del_by) {
                continue;
            }
            let Some(&gidx) = gen_idx.get(gid) else {
                found
                    .entry("recovery_missing.generation")
                    .or_default()
                    .push(Some(a.size));
                continue;
            };
            let record = &gens[gidx as usize].1;
            let owner = record.ident.0.as_ref();
            let tenant_ok = match named_owner(record.tenant.as_deref()) {
                None => true,
                Some(t) => t == owner,
            };
            if record.ident.1 != ident.1
                || record.ident.2 != ident.2
                || record.ident.3 != ident.3
                || !tenant_ok
            {
                found
                    .entry("recovery_wrong_version")
                    .or_default()
                    .push(Some(a.size));
                continue;
            }

            let bkt_opt = buckets.get(&(ident.0.as_ref(), ident.1.as_ref())).copied();
            wrong_bkt.clear();
            match bkt_opt {
                None => {
                    wrong_bkt.extend_from_slice(&["id", "key", "kek_version", "disposable", "at"])
                }
                Some(b) => {
                    if b.id != record.bucket_id.as_ref() {
                        wrong_bkt.push("id");
                    }
                    if b.key_bytes != records.blob(record.bucket_key_arena, record.bucket_key) {
                        wrong_bkt.push("key");
                    }
                    if b.kek_version != record.bucket_kek_version {
                        wrong_bkt.push("kek_version");
                    }
                    if b.disposable != record.bucket_disposable {
                        wrong_bkt.push("disposable");
                    }
                    if b.at != record.bucket_at {
                        wrong_bkt.push("at");
                    }
                }
            }
            if !wrong_bkt.is_empty() {
                found
                    .entry("recovery_wrong_bucket")
                    .or_default()
                    .push(Some(a.size));
                for &f in &wrong_bkt {
                    note_inc(&mut notes, "recovery_wrong_bucket", "fields", f, 1);
                }
                continue;
            }

            if owner != ident.0.as_ref() {
                found
                    .entry("owner_unconfirmed")
                    .or_default()
                    .push(Some(a.size));
                note_inc(
                    &mut notes,
                    "owner_unconfirmed",
                    "evidence",
                    "record_names_another_owner",
                    1,
                );
            }

            if !record.unreadable.is_empty() {
                found
                    .entry("recovery_unreadable")
                    .or_default()
                    .push(Some(a.size));
                for (&chk, &cnt) in &record.unreadable {
                    note_inc(&mut notes, "recovery_unreadable", "checks", chk, cnt);
                }
                continue;
            }

            diff_summary.clear();
            if a.size != record.size {
                diff_summary.push("size");
            }
            if a.etag != record.etag {
                diff_summary.push("etag");
            }
            if a.at != record.at {
                diff_summary.push("at");
            }
            if !check_extents_match(placed.get(gid), record, records, &mut scratch_extents) {
                diff_summary.push("extents");
            }
            if let Some(m) = gm {
                if m.content_json != record.content_json.as_ref() {
                    diff_summary.push("content_json");
                }
                if m.user_meta_json != record.user_meta_json.as_ref() {
                    diff_summary.push("user_meta_json");
                }
                if m.checksum_json != record.checksum_json.as_deref() {
                    diff_summary.push("checksum_json");
                }
            }
            if !diff_summary.is_empty() {
                found
                    .entry("recovery_stale")
                    .or_default()
                    .push(Some(a.size));
                for &f in &diff_summary {
                    note_inc(&mut notes, "recovery_stale", "fields", f, 1);
                }
            }
            if !record.key_covered {
                found
                    .entry("recovery_key_uncovered")
                    .or_default()
                    .push(Some(a.size));
            }
            scratch_content.clear();
            if content_faults_for_gen(
                &record.extents,
                records,
                piece_idx,
                content,
                &mut scratch_content,
            ) {
                found
                    .entry("recovery_wrong_content")
                    .or_default()
                    .push(Some(a.size));
                for (&f, &cnt) in &scratch_content {
                    note_inc(&mut notes, "recovery_wrong_content", "fields", f, cnt);
                }
            }
        }
        (found, notes)
    };

    let ((act_int, got_inv_base), (mut found, mut notes)) = rayon::join(
        || {
            (
                integrity_actual(actual, &versions, &placed, revoked, uploading, dropped),
                build_inventory(&actual.core),
            )
        },
        || {
            if actual.core.version.len() >= 512 {
                actual
                    .core
                    .version
                    .par_chunks(256)
                    .enumerate()
                    .map(|(ci, sl)| check_version_slice((ci * 256, sl)))
                    .reduce(
                        || (BTreeMap::new(), BTreeMap::new()),
                        |(mut f1, mut n1), (f2, n2)| {
                            for (k, v) in f2 {
                                f1.entry(k).or_default().merge(&v);
                            }
                            merge_notes(&mut n1, n2);
                            (f1, n1)
                        },
                    )
            } else {
                check_version_slice((0, &actual.core.version))
            }
        },
    );

    let mut settled: BTreeMap<String, TallyAcc> = BTreeMap::new();

    let mut writes: FxHashMap<&'a str, FxHashSet<&'a str>> = FxHashMap::default();
    let mut intended: FxHashSet<&'a str> = FxHashSet::default();
    for wi in &actual.write_intent {
        let entry = writes.entry(wi.write).or_default();
        if let Some(g) = wi.generation {
            entry.insert(g);
            intended.insert(g);
        }
    }
    let mut versioning: FxHashMap<(&'a str, &'a str), Option<&'a str>> = FxHashMap::default();
    for ((acc, bkt), a) in &actual.core.bucket {
        versioning.insert((acc.as_ref(), bkt.as_ref()), a.versioning.as_deref());
    }

    for (gid, record) in gens {
        if versions.contains_key(gid.as_ref()) {
            continue;
        }
        let key = (
            record.ident.0.as_ref(),
            record.ident.1.as_ref(),
            record.ident.2.as_ref(),
        );
        let size = record.size;
        if gid.as_ref() != record.ident.3.as_ref() {
            found
                .entry("recovery_wrong_version")
                .or_default()
                .push(Some(size));
            continue;
        }
        if !record.unreadable.is_empty() {
            found
                .entry("recovery_unreadable")
                .or_default()
                .push(Some(size));
            for (&chk, &cnt) in &record.unreadable {
                note_inc(&mut notes, "recovery_unreadable", "checks", chk, cnt);
            }
        }
        let has_newer = rows_on
            .get(&key)
            .is_some_and(|slot| slot.max_val() > gid.as_ref());
        let bkt_ver = versioning.get(&(key.0, key.1)).copied().flatten();
        if has_newer && bkt_ver.is_none() {
            settled
                .entry("records_under_a_newer_version".to_owned())
                .or_default()
                .push(Some(size));
            continue;
        }
        let floor = floors.get(&key).copied();
        let why = if floor.is_some_and(|f| f.floor.as_ref() > gid.as_ref()) {
            "floor_above"
        } else if intended.contains(gid.as_ref()) {
            "open_intent"
        } else if floor.is_some_and(|f| f.unpublished && f.floor.as_ref() == gid.as_ref()) {
            "unpublished_floor"
        } else {
            "no_trace"
        };
        found
            .entry("unpublished_record")
            .or_default()
            .push(Some(size));
        note_inc(&mut notes, "unpublished_record", "evidence", why, 1);
    }

    if floors.values().any(|f| f.unpublished) {
        let stored = stored_under(&places, records);
        for (&key, &floor) in &floors {
            if floor.unpublished && !stored.contains(&(key, floor.floor.as_ref())) {
                found.entry("floor_without_record").or_default().push(None);
            }
        }
    }

    for gids in writes.values() {
        let in_versions = gids.iter().any(|g| versions.contains_key(*g));
        let in_gens = !in_versions && gids.iter().any(|g| gen_idx.contains_key(*g));
        if in_versions {
            found.entry("open_write_published").or_default().push(None);
        } else if in_gens {
            settled
                .entry("open_writes_with_a_record".to_owned())
                .or_default()
                .push(None);
        } else {
            found.entry("open_write").or_default().push(None);
            let why = if gids.is_empty() {
                "no_generation"
            } else {
                "record_absent"
            };
            note_inc(&mut notes, "open_write", "evidence", why, 1);
        }
    }

    let mut covering: FxHashMap<KeyTriple<'a>, Vec<&'a str>> = FxHashMap::default();
    if !records.tombstone.is_empty() {
        let mut retired_by: FxHashMap<&'a str, Vec<RetiredEntry<'a>>> = FxHashMap::default();
        for (vi, m) in meta.iter().enumerate() {
            if let Some(by) = m.deleted_by {
                let id = &actual.core.version[vi].0;
                let home = Some((id.0.as_ref(), id.1.as_ref(), id.2.as_ref()));
                retired_by.entry(by).or_default().push((home, m.retired_at));
            }
        }

        for (name_id, t) in &records.tombstone {
            let home = places.get(t.bucket_id.as_ref()).copied();
            let tenant_ok = match (named_owner(t.tenant.as_deref()), home) {
                (Some(ten), Some((acc, _))) => ten == acc,
                _ => true,
            };
            if name_id.as_ref() != t.id.as_ref() || !tenant_ok {
                found
                    .entry("recovery_wrong_version")
                    .or_default()
                    .push(Some(0));
                continue;
            }
            if t.held {
                continue;
            }
            let Some((acc, bkt)) = home else {
                found
                    .entry("tombstone_unconfirmed")
                    .or_default()
                    .push(Some(0));
                note_inc(
                    &mut notes,
                    "tombstone_unconfirmed",
                    "evidence",
                    "bucket_absent",
                    1,
                );
                continue;
            };
            let ident = (acc, bkt, t.key.as_ref());
            let marker = versions.get(t.id.as_ref()).copied();
            let made = retired_by
                .get(t.id.as_ref())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some((mvi, _, ma)) = marker {
                let m_del = meta.get(mvi).and_then(|m| m.deleted_by);
                if !was_marker(ma, m_del) {
                    found
                        .entry("recovery_wrong_tombstone")
                        .or_default()
                        .push(Some(0));
                    note_inc(
                        &mut notes,
                        "recovery_wrong_tombstone",
                        "fields",
                        "marker",
                        1,
                    );
                    continue;
                }
            }
            let bad_key = made.iter().any(|&(h, _)| h != Some(ident))
                || marker.is_some_and(|(_, mid, _)| {
                    (mid.0.as_ref(), mid.1.as_ref(), mid.2.as_ref()) != ident
                });
            if bad_key {
                found
                    .entry("recovery_wrong_tombstone")
                    .or_default()
                    .push(Some(0));
                note_inc(&mut notes, "recovery_wrong_tombstone", "fields", "key", 1);
                continue;
            }
            let m_ms = minted_ms(&t.id);
            let bad_time = t.at > m_ms
                || made.iter().any(|&(_, at)| at != Some(t.at))
                || marker.is_some_and(|(_, _, ma)| ma.at != t.at);
            if bad_time {
                found
                    .entry("recovery_wrong_tombstone")
                    .or_default()
                    .push(Some(0));
                note_inc(
                    &mut notes,
                    "recovery_wrong_tombstone",
                    "fields",
                    "deleted_at",
                    1,
                );
                continue;
            }
            let timed = marker.is_some() || !made.is_empty() || m_ms == t.at;
            let removed = marker.is_some_and(|(_, _, ma)| !ma.delete_marker);
            let live_sum: Option<i64> = if removed {
                None
            } else {
                let mut has_live = false;
                let mut sum = 0i64;
                if let Some(slot) = rows_on.get(&ident) {
                    for &gid in slot.as_slice() {
                        if gid < t.id.as_ref() {
                            let (_, _, va) = versions[gid];
                            if va.current && !is_deletion(va) {
                                has_live = true;
                                sum += va.size;
                            }
                        }
                    }
                }
                has_live.then_some(sum)
            };
            let floor = floors.get(&ident).copied();
            let fenced = floor.is_some_and(|f| f.floor.as_ref() >= t.id.as_ref())
                || rows_on
                    .get(&ident)
                    .is_some_and(|slot| slot.max_val() > t.id.as_ref());
            if live_sum.is_some() || !fenced {
                found
                    .entry("tombstone_unconfirmed")
                    .or_default()
                    .push(Some(live_sum.unwrap_or(0)));
                let why = if live_sum.is_some() {
                    "live_version_below"
                } else {
                    "above_floor"
                };
                note_inc(&mut notes, "tombstone_unconfirmed", "evidence", why, 1);
                let bkt_ver = versioning.get(&(ident.0, ident.1)).copied().flatten();
                if marker.is_some() || bkt_ver.is_none() {
                    continue;
                }
            } else if !timed {
                found
                    .entry("tombstone_time_unproven")
                    .or_default()
                    .push(Some(0));
            }
            covering.entry(ident).or_default().push(t.id.as_ref());
        }
    }

    let mut rv_rows: Vec<(&'a str, &'a VersionAttrs<'a>, Option<&'a str>)> = Vec::new();
    for (&ident, slot) in &rows_on {
        let gids = slot.as_slice();
        let cov = covering.get(&ident).map(Vec::as_slice).unwrap_or(&[]);
        let bkt_ver = versioning.get(&(ident.0, ident.1)).copied().flatten();
        if bkt_ver.is_none() {
            let max_cov = cov.iter().copied().max();
            for &gid in gids {
                let (_, _, va) = versions[gid];
                if is_deletion(va) && max_cov.is_none_or(|t| t < gid) {
                    found
                        .entry("recovery_missing.tombstone")
                        .or_default()
                        .push(Some(va.size));
                }
            }
        } else if gids.len() == 1 && cov.is_empty() {
            let gid = gids[0];
            let (vi, _, va) = versions[gid];
            let by = meta.get(vi).and_then(|m| m.deleted_by);
            if !(va.state == "live" && !va.delete_marker && va.versioned == 1 && by.is_none()) {
                rv_rows.clear();
                rv_rows.push((gid, va, by));
                replay_versions(&rv_rows, cov, &mut found, &mut notes);
            }
        } else {
            rv_rows.clear();
            for &gid in gids {
                let (vi, _, va) = versions[gid];
                let by = meta.get(vi).and_then(|m| m.deleted_by);
                rv_rows.push((gid, va, by));
            }
            replay_versions(&rv_rows, cov, &mut found, &mut notes);
        }
    }
    for (&ident, cov) in &covering {
        if rows_on.contains_key(&ident) {
            continue;
        }
        let bkt_ver = versioning.get(&(ident.0, ident.1)).copied().flatten();
        if bkt_ver.is_some() {
            replay_versions(&[], cov, &mut found, &mut notes);
        }
    }

    if let Some(ref rev_recs) = records.revocation {
        let keys: FxHashSet<&str> = actual
            .core
            .key
            .iter()
            .map(|((k, _), _)| k.as_ref())
            .collect();
        let mut grants: FxHashMap<&str, usize> = FxHashMap::default();
        for ((k, _, _), _) in &actual.core.grant {
            *grants.entry(k.as_ref()).or_insert(0) += 1;
        }
        let mut times: FxHashMap<&str, i64> = FxHashMap::default();
        for (k, a) in &actual.core.revocation {
            times.insert(k.as_ref(), a.at);
        }
        let mut recorded_revs: FxHashSet<&str> = FxHashSet::default();
        for r in rev_recs {
            let ak = r.key.as_ref();
            recorded_revs.insert(ak);
            if r.access_key_id.as_ref() != ak {
                found
                    .entry("recovery_wrong_revocation")
                    .or_default()
                    .push(Some(0));
            } else if let Some(&t) = times.get(ak) {
                if r.revoked_at_ms != t {
                    found
                        .entry("revocation_time_unproven")
                        .or_default()
                        .push(Some(0));
                }
            } else if keys.contains(ak) && !revoked.contains(ak) {
                found
                    .entry("revocation_unconfirmed")
                    .or_default()
                    .push(Some(0));
                note_inc(
                    &mut notes,
                    "revocation_unconfirmed",
                    "grants",
                    "count",
                    grants.get(ak).copied().unwrap_or(0),
                );
            } else if !keys.contains(ak) && !revoked.contains(ak) {
                found
                    .entry("revocation_unproven")
                    .or_default()
                    .push(Some(0));
            }
        }
        for (ak, _) in &actual.core.revocation {
            if !recorded_revs.contains(ak.as_ref()) {
                found
                    .entry("recovery_missing.revocation")
                    .or_default()
                    .push(Some(0));
            }
        }
    }

    if let Some(ref plan_recs) = records.plan {
        let mut plans_map: FxHashMap<&str, (&PgPlan, bool)> = FxHashMap::default();
        plans_map.reserve(actual.plan.len());
        for &(pid, ref p) in &actual.plan {
            plans_map.insert(pid, (p, false));
        }
        for r in plan_recs {
            let piece = r.piece.as_ref();
            let plan = match plans_map.get_mut(piece) {
                Some(&mut (p, ref mut seen)) => {
                    *seen = true;
                    Some(p)
                }
                None => None,
            };
            let (owner, size) = match piece_idx.get(piece) {
                Some(&idx) => {
                    let c = &content[idx as usize];
                    (c.owner, Some(c.plain_size))
                }
                None => (None, None),
            };
            let tenant_ok = match named_owner(r.tenant.as_deref()) {
                None => true,
                Some(t) => match owner {
                    Some(o) => t == o,
                    None => r.tenant.as_deref() == Some(t),
                },
            };
            if r.extent_id.as_ref() != piece || !tenant_ok {
                found.entry("recovery_wrong_plan").or_default().push(size);
            } else if plan.is_none_or(|p| p.rev != r.rev) {
                found.entry("plan_unconfirmed").or_default().push(size);
                let why = if plan.is_none() {
                    "no_plan"
                } else {
                    "revision_differs"
                };
                note_inc(&mut notes, "plan_unconfirmed", "evidence", why, 1);
            } else if let Some(p) = plan {
                let failed = plan_faults(p, r);
                if !failed.is_empty() {
                    found.entry("recovery_wrong_plan").or_default().push(size);
                    for f in failed {
                        note_inc(&mut notes, "recovery_wrong_plan", "checks", f, 1);
                    }
                }
            }
        }
        for (&piece, &(plan, seen)) in &plans_map {
            if !seen {
                let size = piece_idx
                    .get(piece)
                    .map(|&idx| content[idx as usize].plain_size);
                if plan.posted {
                    found.entry("recovery_missing.plan").or_default().push(size);
                } else {
                    found.entry("plan_unconfirmed").or_default().push(size);
                    note_inc(
                        &mut notes,
                        "plan_unconfirmed",
                        "evidence",
                        "record_pending",
                        1,
                    );
                }
            }
        }
    }

    if !records.headless_segments.is_empty() {
        let acc = found.entry("segment_without_head").or_default();
        for &sz in &records.headless_segments {
            acc.push(Some(sz));
        }
    }

    (act_int, got_inv_base, (found, notes, settled))
}

fn build_inventory(facts: &CoreFacts<'_>) -> BTreeMap<&'static str, TallyAcc> {
    let mut inv: BTreeMap<&'static str, TallyAcc> = BTreeMap::new();
    let mut populated: FxHashSet<(&str, &str)> = FxHashSet::default();
    populated.reserve(facts.bucket.len());
    for ((acc, bkt, _, _), _) in &facts.version {
        populated.insert((acc.as_ref(), bkt.as_ref()));
    }

    let mut accounts: FxHashSet<&str> = FxHashSet::default();
    let mut empty_buckets = TallyAcc::default();
    let mut wrapped_buckets = TallyAcc::default();
    for ((acc, bkt), a) in &facts.bucket {
        accounts.insert(acc.as_ref());
        if !populated.contains(&(acc.as_ref(), bkt.as_ref())) {
            empty_buckets.push(Some(0));
        }
        if a.wrapped_key {
            wrapped_buckets.push(Some(0));
        }
    }
    let mut acc_t = TallyAcc::default();
    acc_t.extend_known(0, accounts.len());
    inv.insert("accounts", acc_t);

    let mut bkt_t = TallyAcc::default();
    bkt_t.extend_known(0, facts.bucket.len());
    inv.insert("buckets", bkt_t);
    inv.insert("empty_buckets", empty_buckets);
    inv.insert("buckets_with_wrapped_key", wrapped_buckets);

    let mut ak_t = TallyAcc::default();
    ak_t.extend_known(0, facts.key.len());
    inv.insert("access_keys", ak_t);

    let mut gr_t = TallyAcc::default();
    gr_t.extend_known(0, facts.grant.len());
    inv.insert("grants", gr_t);

    let mut rev_t = TallyAcc::default();
    rev_t.extend_known(0, facts.revocation.len());
    inv.insert("revoked_keys", rev_t);

    let mut cur_v = TallyAcc::default();
    let mut ret_v = TallyAcc::default();
    let mut rtd_v = TallyAcc::default();
    let mut del_v = TallyAcc::default();
    for (_, a) in &facts.version {
        if a.current && !is_deletion(a) {
            cur_v.push(Some(a.size));
        }
        if !a.current && a.state == "live" {
            ret_v.push(Some(a.size));
        }
        if a.state == "superseded" && !is_deletion(a) {
            rtd_v.push(Some(a.size));
        }
        if is_deletion(a) {
            del_v.push(Some(a.size));
        }
    }
    inv.insert("current_versions", cur_v);
    inv.insert("retained_versions", ret_v);
    inv.insert("retired_versions", rtd_v);
    inv.insert("deletion_records", del_v);

    let mut plc_t = TallyAcc::default();
    for (_, a) in &facts.placement {
        plc_t.push(Some(a.size));
    }
    inv.insert("placements", plc_t);

    let mut prot = TallyAcc::default();
    let mut unprot = TallyAcc::default();
    let mut del_p = TallyAcc::default();
    let mut art_p = TallyAcc::default();
    let mut wrap_p = TallyAcc::default();
    for (_, a) in &facts.piece {
        if is_protected(a.protection.as_ref()) {
            prot.push(Some(a.plain_size));
        } else if a.protection == "released" {
            unprot.push(Some(a.plain_size));
        } else if a.protection == "deleted" {
            del_p.push(Some(a.plain_size));
        }
        if a.articles > 0 {
            art_p.push(Some(a.plain_size));
        }
        if a.wrapped_key {
            wrap_p.push(Some(a.plain_size));
        }
    }
    inv.insert("protected_pieces", prot);
    inv.insert("unprotected_pieces", unprot);
    inv.insert("deleted_pieces", del_p);
    inv.insert("pieces_with_article_plan", art_p);
    inv.insert("pieces_with_wrapped_key", wrap_p);

    let mut fl_t = TallyAcc::default();
    fl_t.extend_known(0, facts.floor.len());
    inv.insert("key_floors", fl_t);
    let mut unpub_fl = TallyAcc::default();
    for (_, a) in &facts.floor {
        if a.unpublished {
            unpub_fl.push(Some(0));
        }
    }
    inv.insert("unpublished_floors", unpub_fl);
    inv
}

pub fn compare(
    expected: &CoreFacts<'_>,
    actual: &CatalogueData<'_>,
    records: &RecordsData<'_>,
    offsite: Option<&FxHashSet<Str<'_>>>,
) -> (String, Value) {
    let mut revoked: FxHashSet<&str> = FxHashSet::default();
    for (k, _) in &expected.revocation {
        revoked.insert(k.as_ref());
    }
    for (k, _) in &actual.core.revocation {
        revoked.insert(k.as_ref());
    }

    let mut uploading: FxHashSet<&str> = FxHashSet::default();
    for u in &actual.open_upload {
        if u.own {
            uploading.insert(u.extent_id);
        }
    }

    let dropped: FxHashMap<&str, &'static str> = if actual.cleanup.is_empty() {
        FxHashMap::default()
    } else {
        let confirmed: FxHashSet<&str> = expected
            .placement
            .iter()
            .map(|(_, a)| a.piece.as_ref())
            .collect();
        let mut d = FxHashMap::default();
        for c in &actual.cleanup {
            if c.safety_queued && (c.shred_queued || c.shredded) && !confirmed.contains(c.extent_id)
            {
                d.insert(
                    c.extent_id,
                    if c.marked {
                        "discard_unproven"
                    } else {
                        "discarded_piece"
                    },
                );
            }
        }
        d
    };

    let (kind_findings, (act_int, got_inv_base, rec_out)) = rayon::join(
        || {
            let ((mut f_plc, f_ver), (f_piece, f_small)) = rayon::join(
                || {
                    rayon::join(
                        || {
                            let mut f = FindingsMap::new();
                            compare_kind_borrowed(
                                "placement",
                                &expected.placement,
                                &actual.core.placement,
                                &mut f,
                                |(v, s)| (v.as_ref(), *s),
                                |p| p.size,
                                diff_placement,
                            );
                            f
                        },
                        || {
                            let mut f = FindingsMap::new();
                            compare_kind_borrowed(
                                "version",
                                &expected.version,
                                &actual.core.version,
                                &mut f,
                                |(a, b, c, d)| (a.as_ref(), b.as_ref(), c.as_ref(), d.as_ref()),
                                |v| v.size,
                                diff_version,
                            );
                            f
                        },
                    )
                },
                || {
                    rayon::join(
                        || {
                            let mut f = FindingsMap::new();
                            compare_pieces_fast(&expected.piece, actual, &mut f);
                            f
                        },
                        || {
                            let mut f = FindingsMap::new();
                            compare_kind_borrowed(
                                "bucket",
                                &expected.bucket,
                                &actual.core.bucket,
                                &mut f,
                                |(a, b)| (a.as_ref(), b.as_ref()),
                                |_| 0,
                                diff_bucket,
                            );
                            compare_kind_borrowed(
                                "key",
                                &expected.key,
                                &actual.core.key,
                                &mut f,
                                |(a, b)| (a.as_ref(), b.as_ref()),
                                |_| 0,
                                diff_key,
                            );
                            compare_kind_borrowed(
                                "grant",
                                &expected.grant,
                                &actual.core.grant,
                                &mut f,
                                |(a, b, c)| (a.as_ref(), b.as_ref(), c.as_ref()),
                                |_| 0,
                                diff_grant,
                            );
                            compare_kind_borrowed(
                                "revocation",
                                &expected.revocation,
                                &actual.core.revocation,
                                &mut f,
                                |a| a.as_ref(),
                                |_| 0,
                                diff_revocation,
                            );
                            compare_floors(&expected.floor, actual, records, &mut f);
                            f
                        },
                    )
                },
            );
            f_plc.extend(f_ver);
            f_plc.extend(f_piece);
            f_plc.extend(f_small);
            f_plc
        },
        || recovery_and_integrity(actual, records, &revoked, &uploading, &dropped),
    );

    // When all 8 fact kinds match with zero duplicates, expected and actual.core are identical.
    let (exp_int, mut want_inv) = if kind_findings.is_empty() {
        (act_int.clone(), got_inv_base.clone())
    } else {
        rayon::join(
            || integrity(expected, &revoked, &uploading, &dropped),
            || build_inventory(expected),
        )
    };

    let mut findings = kind_findings;
    if !actual.open_upload.is_empty() {
        let mut foreign_up = TallyAcc::default();
        for u in &actual.open_upload {
            if !u.own {
                foreign_up.push(
                    actual
                        .piece_idx
                        .get(u.extent_id)
                        .map(|&i| actual.content[i as usize].plain_size),
                );
            }
        }
        add_tally_finding(
            &mut findings,
            "foreign_upload_piece.catalogue".to_owned(),
            &foreign_up,
            None,
        );
    }

    let (mut found, notes, mut settled) = rec_out;
    for (label, side) in [("ledger", exp_int), ("catalogue", act_int)] {
        for (&name, acc) in &side {
            if name == "discarded_piece" {
                if !acc.is_empty() {
                    settled
                        .entry(format!("discarded_piece.{label}"))
                        .or_default()
                        .merge(acc);
                }
            } else {
                add_tally_finding(&mut findings, format!("{name}.{label}"), acc, None);
            }
        }
    }

    if let Some(off) = offsite {
        let listed = listed_names(records);
        for name in off {
            if listed.contains(name.as_ref()) {
                settled
                    .entry("offsite_names_also_listed".to_owned())
                    .or_default()
                    .push(None);
            } else {
                found.entry("offsite_only").or_default().push(None);
            }
        }
    }

    for (name, acc) in &found {
        add_tally_finding(&mut findings, (*name).to_owned(), acc, notes.get(*name));
    }

    for &kind in &records.lacks {
        let mut acc = TallyAcc::default();
        match kind {
            "plan" => {
                for &(pid, _) in &actual.plan {
                    acc.push(
                        actual
                            .piece_idx
                            .get(pid)
                            .map(|&i| actual.content[i as usize].plain_size),
                    );
                }
            }
            "revocation" => {
                acc.extend_known(0, actual.core.revocation.len());
            }
            _ => {}
        }
        let mut obj = Map::new();
        obj.insert("bytes".to_owned(), Value::from(acc.bytes));
        if acc.unknown > 0 {
            obj.insert("bytes_unknown".to_owned(), Value::from(acc.unknown));
        }
        obj.insert(
            "collect".to_owned(),
            Value::String(collect_again_text(kind).to_owned()),
        );
        obj.insert("count".to_owned(), Value::from(acc.count));
        findings.insert(format!("listing_lacks.{kind}"), Value::Object(obj));
    }

    let mut got_inv = got_inv_base;

    let mut w_gen = TallyAcc::default();
    let mut w_tomb = TallyAcc::default();
    for (_, a) in &expected.version {
        if !was_marker(a, None) {
            w_gen.push(Some(a.size));
        }
        if is_deletion(a) {
            w_tomb.push(Some(0));
        }
    }
    let mut g_gen = TallyAcc::default();
    let mut g_cov = TallyAcc::default();
    for (_, r) in &records.gens {
        g_gen.push(Some(r.size));
        if r.key_covered {
            g_cov.push(Some(r.size));
        }
    }
    want_inv.insert("generation_records", w_gen.clone());
    got_inv.insert("generation_records", g_gen);
    want_inv.insert("records_with_wrapped_keys", w_gen);
    got_inv.insert("records_with_wrapped_keys", g_cov);
    want_inv.insert("tombstone_records", w_tomb);
    let mut g_tomb = TallyAcc::default();
    g_tomb.extend_known(0, records.tombstone.values().filter(|t| !t.held).count());
    got_inv.insert("tombstone_records", g_tomb);

    let mut w_rev = TallyAcc::default();
    w_rev.extend_known(0, expected.revocation.len());
    want_inv.insert("revocation_records", w_rev);
    if let Some(ref revs) = records.revocation {
        let mut g_rev = TallyAcc::default();
        g_rev.extend_known(0, revs.len());
        got_inv.insert("revocation_records", g_rev);
    }

    let mut w_plan = TallyAcc::default();
    for (_, a) in &expected.piece {
        if a.articles > 0 {
            w_plan.push(Some(a.plain_size));
        }
    }
    want_inv.insert("plan_records", w_plan);
    if let Some(ref plans) = records.plan {
        let mut g_plan = TallyAcc::default();
        for r in plans {
            g_plan.push(
                actual
                    .piece_idx
                    .get(r.piece.as_ref())
                    .map(|&i| actual.content[i as usize].plain_size),
            );
        }
        got_inv.insert("plan_records", g_plan);
    }

    let mut grouped: BTreeMap<&'static str, Map<String, Value>> = BTreeMap::new();
    for (name, val) in findings {
        grouped.entry(outcome(&name)).or_default().insert(name, val);
    }

    let result = ["wrong", "damaged", "unknown"]
        .into_iter()
        .find(|o| grouped.contains_key(o))
        .unwrap_or("confirmed");

    let mut inv_obj = Map::new();
    for (name, w_acc) in &want_inv {
        let mut entry = Map::new();
        let act_val = match got_inv.get(name) {
            Some(g_acc) => g_acc.to_json(),
            None => Value::Null,
        };
        entry.insert("actual".to_owned(), act_val);
        entry.insert("expected".to_owned(), w_acc.to_json());
        inv_obj.insert((*name).to_owned(), Value::Object(entry));
    }

    let mut settled_obj = Map::new();
    for (name, acc) in &settled {
        settled_obj.insert(name.clone(), acc.to_json());
    }

    let mut findings_obj = Map::new();
    for (o, map) in grouped {
        findings_obj.insert(o.to_owned(), Value::Object(map));
    }

    let mut report = Map::new();
    if !records.lacks.is_empty() {
        let mut missing_obj = Map::new();
        for &k in &records.lacks {
            missing_obj.insert(
                k.to_owned(),
                Value::String(collect_again_text(k).to_owned()),
            );
        }
        let mut ca = Map::new();
        ca.insert(
            "listing".to_owned(),
            Value::String(crate::types::RECORDS_FORMAT_2.to_owned()),
        );
        ca.insert("missing".to_owned(), Value::Object(missing_obj));
        report.insert("collect_again".to_owned(), Value::Object(ca));
    }
    report.insert("findings".to_owned(), Value::Object(findings_obj));
    report.insert("inventory".to_owned(), Value::Object(inv_obj));
    report.insert("result".to_owned(), Value::String(result.to_owned()));
    report.insert("settled".to_owned(), Value::Object(settled_obj));

    (result.to_owned(), Value::Object(report))
}
