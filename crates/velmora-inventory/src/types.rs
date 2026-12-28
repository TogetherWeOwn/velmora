use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

pub const FORMAT: &str = "velmora-inventory-ledger/1";
pub const RECORDS_FORMAT_1: &str = "velmora-recovery-listing/1";
pub const RECORDS_FORMAT_2: &str = "velmora-recovery-listing/2";
pub const OFFSITE_FORMAT: &str = "velmora-offsite-names/1";
pub const SAFE_INT: i64 = (1i64 << 53) - 1;
pub const WRAPPED: usize = 73;
pub const RECORD_SEGMENTS_MAX: usize = 192;

pub type Str<'a> = Cow<'a, str>;
pub type BlobSpan = (u32, u32);

#[derive(Debug)]
pub struct Failure(pub String);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Failure {}

pub fn fail(msg: impl Into<String>) -> Failure {
    Failure(msg.into())
}

pub fn require(cond: bool, msg: &str) -> Result<(), Failure> {
    if cond {
        Ok(())
    } else {
        Err(Failure(msg.to_owned()))
    }
}

/// pg_catalog.py `safe_int`: the integers pg_inventory.py accepts from the catalogue and the files.
#[inline]
pub fn is_safe_int(v: i64) -> bool {
    (-SAFE_INT..=SAFE_INT).contains(&v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketAttrs<'a> {
    pub versioning: Option<Str<'a>>,
    pub wrapped_key: bool,
    pub kek_version: i64,
    pub disposable: bool,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAttrs<'a> {
    pub status: Str<'a>,
    pub wrapped_secret: bool,
    pub kek_version: i64,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantAttrs<'a> {
    pub perm: Str<'a>,
    pub key_status: Str<'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationAttrs {
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionAttrs<'a> {
    pub state: Str<'a>,
    pub versioned: i64,
    pub delete_marker: bool,
    pub current: bool,
    pub size: i64,
    pub etag: Str<'a>,
    pub pieces: i64,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementAttrs<'a> {
    pub piece: Str<'a>,
    pub offset: i64,
    pub size: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceAttrs<'a> {
    pub state: Str<'a>,
    pub protection: Str<'a>,
    pub plain_size: i64,
    pub cipher_size: i64,
    pub articles: i64,
    pub wrapped_key: bool,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorAttrs<'a> {
    pub floor: Str<'a>,
    pub unpublished: bool,
}

#[derive(Default, Debug)]
pub struct CoreFacts<'a> {
    pub bucket: Vec<((Str<'a>, Str<'a>), BucketAttrs<'a>)>,
    pub key: Vec<((Str<'a>, Str<'a>), KeyAttrs<'a>)>,
    pub grant: Vec<((Str<'a>, Str<'a>, Str<'a>), GrantAttrs<'a>)>,
    pub revocation: Vec<(Str<'a>, RevocationAttrs)>,
    pub version: Vec<((Str<'a>, Str<'a>, Str<'a>, Str<'a>), VersionAttrs<'a>)>,
    pub placement: Vec<((Str<'a>, i64), PlacementAttrs<'a>)>,
    pub piece: Vec<((Str<'a>, Str<'a>, Str<'a>), PieceAttrs<'a>)>,
    pub floor: Vec<((Str<'a>, Str<'a>, Str<'a>), FloorAttrs<'a>)>,
}

#[derive(Clone, Debug)]
pub struct BucketRef<'a> {
    pub id: &'a str,
    pub account: &'a str,
    pub bucket: &'a str,
    pub key_bytes: &'a [u8],
    pub kek_version: i64,
    pub disposable: bool,
    pub at: i64,
}

#[derive(Clone, Debug)]
pub struct GenerationMeta<'a> {
    pub content_json: &'a str,
    pub user_meta_json: &'a str,
    pub checksum_json: Option<&'a str>,
    pub retired_at: Option<i64>,
    pub deleted_by: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct PieceContent<'a> {
    pub owner: Option<&'a str>,
    pub media_header: &'a [u8],
    pub wrapped_file_key: Option<&'a [u8]>,
    pub plain_md5: &'a [u8],
    pub plain_sha256: &'a [u8],
    pub cipher_sha256: &'a [u8],
    pub plain_size: i64,
    pub cipher_size: i64,
    pub key_mode: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigestBlob {
    Absent,
    EmptyBytes,
    Sha256([u8; 32]),
}

#[derive(Clone, Debug)]
pub struct PgPlan {
    pub rev: i64,
    pub check: Option<[u8; 16]>,
    pub packed: DigestBlob,
    pub parity: DigestBlob,
    pub posted: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct WriteIntent<'a> {
    pub write: &'a str,
    pub generation: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct OpenUpload<'a> {
    pub extent_id: &'a str,
    pub own: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct CleanupInfo<'a> {
    pub extent_id: &'a str,
    pub safety_queued: bool,
    pub shred_queued: bool,
    pub shredded: bool,
    pub marked: bool,
}

#[derive(Default, Debug)]
pub struct CatalogueData<'a> {
    pub core: CoreFacts<'a>,
    pub bucket_ref: Vec<BucketRef<'a>>,
    pub generation_meta: Vec<GenerationMeta<'a>>,
    pub content: Vec<PieceContent<'a>>,
    pub piece_idx: FxHashMap<&'a str, u32>,
    pub plan: Vec<(&'a str, PgPlan)>,
    pub write_intent: Vec<WriteIntent<'a>>,
    pub open_upload: Vec<OpenUpload<'a>>,
    pub cleanup: Vec<CleanupInfo<'a>>,
}

#[derive(Clone, Debug)]
pub struct RecordExtent<'a> {
    pub id: Str<'a>,
    pub seq: i64,
    pub plain_offset: i64,
    pub plain_size: i64,
    pub cipher_size: i64,
    pub key_mode: i64,
    pub arena: u16,
    pub media_header: BlobSpan,
    pub wrapped_file_key: BlobSpan,
    pub plain_md5: BlobSpan,
    pub plain_sha256: BlobSpan,
    pub cipher_sha256: BlobSpan,
}

#[derive(Clone, Debug)]
pub struct SegmentEntry {
    pub seq: i64,
    pub count: i64,
    pub plain_offset: i64,
    pub plain_size: i64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct SegmentHead<'a> {
    pub root: Str<'a>,
    pub set: Str<'a>,
    pub entries: Vec<SegmentEntry>,
}

#[derive(Clone, Debug)]
pub struct SegmentRecord<'a> {
    pub sha256: [u8; 32],
    pub v: i64,
    pub set: Str<'a>,
    pub index: i64,
    pub extents: Vec<RecordExtent<'a>>,
}

#[derive(Debug)]
pub enum GenExtents<'a> {
    Inline {
        extents: Vec<RecordExtent<'a>>,
        sorted_override: Option<Vec<(i64, Str<'a>, i64, i64)>>,
    },
    Segments {
        seg_indices: Vec<usize>,
        total_extents: usize,
        sorted_override: Option<Vec<(i64, Str<'a>, i64, i64)>>,
    },
}

#[derive(Debug)]
pub struct GenerationRecord<'a> {
    pub name: Str<'a>,
    pub tenant: Option<Str<'a>>,
    pub ident: (Str<'a>, Str<'a>, Str<'a>, Str<'a>),
    pub bucket_id: Str<'a>,
    pub bucket_key_arena: u16,
    pub bucket_key: BlobSpan,
    pub bucket_kek_version: i64,
    pub bucket_disposable: bool,
    pub bucket_at: i64,
    pub size: i64,
    pub etag: Str<'a>,
    pub at: i64,
    pub extents: GenExtents<'a>,
    pub content_json: Str<'a>,
    pub user_meta_json: Str<'a>,
    pub checksum_json: Option<Str<'a>>,
    pub key_covered: bool,
    pub unreadable: BTreeMap<&'static str, usize>,
}

#[derive(Debug)]
pub struct TombstoneRecord<'a> {
    pub name: Str<'a>,
    pub tenant: Option<Str<'a>>,
    pub id: Str<'a>,
    pub bucket_id: Str<'a>,
    pub key: Str<'a>,
    pub at: i64,
    /// Version 2: its delete was refused, or is not settled. It deletes nothing.
    pub held: bool,
}

#[derive(Debug)]
pub struct PlanRecord<'a> {
    pub name: Str<'a>,
    pub tenant: Option<Str<'a>>,
    pub piece: Str<'a>,
    pub extent_id: Str<'a>,
    pub rev: i64,
    pub check: [u8; 16],
    pub packed: DigestBlob,
    pub parity: DigestBlob,
    pub own_matches: bool,
}

#[derive(Debug)]
pub struct RevocationRecord<'a> {
    pub name: Str<'a>,
    pub key: Str<'a>,
    pub access_key_id: Str<'a>,
    pub revoked_at_ms: i64,
}

#[derive(Debug)]
pub struct RecordsData<'a> {
    pub gens: Vec<(Str<'a>, GenerationRecord<'a>)>,
    pub gen_idx: FxHashMap<Str<'a>, u32>,
    pub tombstone: FxHashMap<Str<'a>, TombstoneRecord<'a>>,
    pub plan: Option<Vec<PlanRecord<'a>>>,
    pub revocation: Option<Vec<RevocationRecord<'a>>>,
    pub segments: Vec<SegmentRecord<'a>>,
    pub arenas: Vec<Vec<u8>>,
    pub segment_names: Vec<Str<'a>>,
    pub headless_segments: Vec<i64>,
    pub lacks: Vec<&'static str>,
}

impl<'a> RecordsData<'a> {
    #[inline]
    pub fn blob(&self, arena: u16, span: BlobSpan) -> &[u8] {
        let start = span.0 as usize;
        &self.arenas[arena as usize][start..start + span.1 as usize]
    }
}
