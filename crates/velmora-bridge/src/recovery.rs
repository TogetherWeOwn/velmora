//! Catalogue recovery records (DESIGN §A.8).
//!
//! The catalogue database can be lost or rolled back. Every acknowledged
//! PutObject, CopyObject, CompleteMultipartUpload and DeleteObject is
//! therefore also written to `SAFETY`, sealed, **before** its catalogue
//! batch runs:
//!
//! | Blob key | Record | Written |
//! |---|---|---|
//! | `m/<generation_id>` | [`GenerationManifest`]: bucket, generation, every extent | before the publication batch |
//! | `m/del/<tombstone_id>` | [`Tombstone`]: bucket, key | before the delete batch; for a delete of one generation a [`HeldTombstone`] before it, and the tombstone after it |
//! | `m/art/<extent_id>` | [`ArticleManifest`]: the article plan | after the plan is stored, before any POST; a plan that replaces another, before its release |
//! | `m/seg/<set id>/<index>` | [`Segment`]: one run of the extents of a segmented generation record | before the head that names it |
//!
//! Those are the names of the **flat layout**, which every record
//! written before the tenant layout has and keeps: a record is never
//! renamed. The **tenant layout** ([`Layout`]) puts the same names
//! in a directory of their tenant, `m/x/<tenant id>/`, in place of
//! `m/`: `m/x/<tenant id>/g_…`, `m/x/<tenant id>/del/g_…`,
//! `m/x/<tenant id>/art/<extent_id>`, `m/x/<tenant id>/seg/…`. Which of
//! the two a new record gets is a setting (`RECORD_LAYOUT`); every
//! reader reads both, whatever the setting, and for ever.
//!
//! A generation record has one of two formats. **Format 1**
//! ([`GenerationManifest`]) is one document with every extent, and it
//! is used for writes that fit in a single record. **Format 2** is for an object of more
//! extents than one document should hold: the extents are cut into
//! [`Segment`]s in `seq` order, each sealed under its own name, and a
//! [`GenerationHead`] stands where the format-1 record stands. The head
//! has the object without its extents and, for every segment, where it
//! begins, how much it holds and the SHA-256 of its sealed bytes. The
//! segments are stored before the head. A reader takes every count from
//! the head and believes a segment only if it is the one the head
//! names ([`GenerationHead::open_segment`]); a record with a segment
//! that is missing, does not open or does not match is unreadable as a
//! whole. Only the tenant layout can write format 2.
//!
//! Generation and tombstone ids start with their mint time, so the blob
//! keys of one layout list in time order and a replay can start at a restore point.
//! On one key the ids are also in commit order. Before a record is
//! stored, the catalogue raises the key's floor to the record's id
//! ([`Catalog::raise_floor`], inside [`write_generation`] and
//! [`write_tombstone`]), and a publication is refused unless its id
//! sorts after the live generation and is not below the floor
//! ([`id_after`]). Every id therefore sorts after every record stored
//! on the key before it: also after the tombstone of a delete that found
//! nothing left to delete, and after the record of a write whose batch
//! failed or whose record could not be removed. Replaying the records in
//! id order then rebuilds what the catalogue served, whatever the clocks
//! said and whatever became of the other writes.
//! Records are key-bearing copies: they hold wrapped keys, never plain
//! ones, and they open only under the KEK version that sealed them.
//!
//! Two rules are held by types, not by care at the call sites:
//!
//! - **Record before commit.** The catalogue publishes a generation
//!   only against a [`Recorded`], and only [`write_generation`] makes
//!   one, after the record is stored. A delete of one generation stores
//!   a record that deletes nothing ([`hold_tombstone`]). It is made a
//!   tombstone after the batch, unless a replay came first and made it
//!   void ([`decide_tombstone`]): then no late request can.
//! - **No delete removes a record.** [`BlobStore::delete`] refuses every
//!   key under `m/`, in the store adapter itself. The one way to remove
//!   a record is [`discard_generation`], and it takes an
//!   [`Unpublished`]: what the catalogue makes of the [`Recorded`] when
//!   it refused the publication (a definite failure: nothing was
//!   published under that id). A `Recorded` alone does not delete, so a
//!   record cannot be discarded before the catalogue was asked. When the
//!   outcome is unknown the proof is gone with the call, so the record
//!   stays, and so does one whose removal failed. A replay publishes
//!   such a record, in its place in the order: under every write and
//!   delete acknowledged after it.

use futures_util::stream::{self, StreamExt};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use velmora::rng::{FillRandom, SystemRng};

use crate::crypto::{open_manifest, seal_manifest_from};
use crate::plan::StoredPlan;
use crate::ports::{BlobMeta, BlobStore, Catalog, Kek};
use crate::types::{
    valid_yenc_name, ArticleRow, ArticleState, BridgeError, Bucket, BucketId, ExtentId, ExtentRow,
    ExtentState, GenerationDelete, GenerationId, GenerationRow, GenerationState, Result,
    SafetyState, UnixMs,
};

pub const RECORD_PREFIX: &str = "m/";
pub const GENERATION_PREFIX: &str = "m/g_";
pub const TOMBSTONE_PREFIX: &str = "m/del/g_";
/// The records of the tenant layout: `m/x/` + a tenant id + `/`, then
/// what the flat layout has after its `m/`. It lies under
/// [`RECORD_PREFIX`], so no delete removes such a key, in a Worker of
/// any version, and the walk of the recovery copy reaches it. It sorts
/// after every other family under `m/` (`m/art/`, `m/del/`, `m/g_`,
/// `m/rk/`, `m/seg/`, `m/tc/`, `m/td/`, `m/tk/`, and `m/k/`, `m/t/`,
/// `m/tref/`, `m/u/`, which are left free for records about a tenant
/// itself), so the sweep of the recovery copy that ends here passes
/// over all of them, and holds nothing but these records.
pub const TENANT_DIR: &str = "m/x/";
pub const DEFAULT_TENANT: &str = "t_0000000000000000";
const MAX_TENANT_ID_LEN: usize = 64;

const GENERATION_NAME: &str = "g_";
const TOMBSTONE_NAME: &str = "del/g_";
const ARTICLE_NAME: &str = "art/";
const SEGMENT_NAME: &str = "seg/";

const RECORD_VERSION: u32 = 1;
pub const SEGMENTED_VERSION: u32 = 2;
/// A Worker that does not know it reports the record as unreadable and
/// applies nothing.
const HELD_VERSION: u32 = 2;
/// Most segments one head names: a head with more is malformed, and a
/// writer never makes one. Every reader has to get through all the
/// segments of a head in one go (the recovery copy before it sends the
/// head, a replay before it publishes), so this is what one job of each
/// can read, and the one bound for them all. At 4,096 extents to a
/// segment it is 786,432 extents. It bounds the reads, not the memory:
/// a reader holds the extent records of one segment at a time (the
/// call of a replay that publishes also holds a placement for every
/// extent of the record), and nothing here bounds the extents of one
/// segment (the writer does).
pub const MAX_SEGMENTS: usize = 192;
pub(crate) const SEGMENT_EXTENTS: usize = 4_096;
/// Room for the JSON of one [`ExtentRecord`] and its comma, and for the
/// rest of a generation record without the text a client chose.
const EXTENT_JSON_BYTES: usize = 576;
const HEAD_JSON_BYTES: usize = 1024;

const ERR_RECORD: BridgeError = BridgeError::Invalid("recovery record is malformed");
const ERR_VERSION: BridgeError = BridgeError::Invalid("recovery record version is unknown");
const ERR_SEGMENT: BridgeError = BridgeError::Invalid("recovery record segment is missing");
const ERR_SEGMENT_OTHER: BridgeError =
    BridgeError::Invalid("recovery record segment is not the one its head names");

pub fn valid_set_id(id: &str) -> bool {
    id.strip_prefix("s_").is_some_and(|rest| {
        (1..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

pub fn valid_tenant_id(id: &str) -> bool {
    id.strip_prefix("t_").is_some_and(|rest| {
        (1..=MAX_TENANT_ID_LEN).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    root: String,
}

impl Layout {
    pub fn flat() -> Layout {
        Layout {
            root: RECORD_PREFIX.to_owned(),
        }
    }

    pub fn tenant(tenant: &str) -> Option<Layout> {
        valid_tenant_id(tenant).then(|| Layout {
            root: format!("{TENANT_DIR}{tenant}/"),
        })
    }

    pub fn default_tenant() -> Layout {
        Layout {
            root: format!("{TENANT_DIR}{DEFAULT_TENANT}/"),
        }
    }

    pub fn all() -> [Layout; 2] {
        [Layout::flat(), Layout::default_tenant()]
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn is_flat(&self) -> bool {
        self.root == RECORD_PREFIX
    }

    pub fn generation_prefix(&self) -> String {
        format!("{}{GENERATION_NAME}", self.root)
    }

    pub fn tombstone_prefix(&self) -> String {
        format!("{}{TOMBSTONE_NAME}", self.root)
    }

    pub fn generation_key(&self, id: &GenerationId) -> String {
        format!("{}{}", self.root, id.as_str())
    }

    pub fn tombstone_key(&self, id: &GenerationId) -> String {
        format!("{}del/{}", self.root, id.as_str())
    }

    pub fn article_key(&self, extent: &ExtentId) -> String {
        format!("{}{ARTICLE_NAME}{}", self.root, extent.as_str())
    }

    /// Segment `index` of the set `set`: `seg/<set id>/<index>`, the
    /// index in five digits, so the segments of a set list in order.
    pub fn segment_key(&self, set: &str, index: u32) -> String {
        format!("{}{SEGMENT_NAME}{set}/{index:05}", self.root)
    }

    pub fn of_flat(&self, flat: &str) -> String {
        format!(
            "{}{}",
            self.root,
            flat.strip_prefix(RECORD_PREFIX).unwrap_or(flat)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    Generation,
    Tombstone,
    ArticlePlan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordName<'a> {
    pub kind: RecordKind,
    pub layout: Layout,
    pub id: &'a str,
}

impl RecordName<'_> {
    pub fn flat(&self) -> String {
        let dir = match self.kind {
            RecordKind::Generation => "",
            RecordKind::Tombstone => "del/",
            RecordKind::ArticlePlan => ARTICLE_NAME,
        };
        format!("{RECORD_PREFIX}{dir}{}", self.id)
    }
}

pub fn record_name(key: &str) -> Option<RecordName<'_>> {
    let (layout, rest) = match key.strip_prefix(TENANT_DIR) {
        Some(rest) => {
            let (tenant, rest) = rest.split_once('/')?;
            (Layout::tenant(tenant)?, rest)
        }
        None => (Layout::flat(), key.strip_prefix(RECORD_PREFIX)?),
    };
    let (kind, id) = if let Some(id) = rest.strip_prefix(ARTICLE_NAME) {
        (RecordKind::ArticlePlan, id)
    } else if let Some(id) = rest.strip_prefix("del/") {
        (RecordKind::Tombstone, id)
    } else {
        (RecordKind::Generation, rest)
    };
    let named = match kind {
        RecordKind::ArticlePlan => !id.is_empty(),
        RecordKind::Generation | RecordKind::Tombstone => id.starts_with(GENERATION_NAME),
    };
    (named && !id.contains('/')).then_some(RecordName { kind, layout, id })
}

pub fn other_plan_key(key: &str) -> Option<String> {
    let name = record_name(key).filter(|n| n.kind == RecordKind::ArticlePlan)?;
    let [flat, tenant] = Layout::all();
    let other = if name.layout == flat {
        tenant
    } else if name.layout == tenant {
        flat
    } else {
        return None;
    };
    Some(format!("{}{ARTICLE_NAME}{}", other.root, name.id))
}

pub fn generation_key(id: &GenerationId) -> String {
    Layout::flat().generation_key(id)
}

pub fn tombstone_key(id: &GenerationId) -> String {
    Layout::flat().tombstone_key(id)
}

pub fn article_key(extent: &ExtentId) -> String {
    Layout::flat().article_key(extent)
}

pub fn start_after(prefix: &str, since: UnixMs) -> String {
    let ms = since.0.clamp(0, 0x000f_ffff_ffff_ffff);
    format!("{prefix}{ms:013x}")
}

pub fn plan_keys(plain: &[u8], layout: &Layout) -> Option<Vec<String>> {
    #[derive(Deserialize)]
    struct Extent {
        id: String,
    }
    #[derive(Deserialize)]
    struct Named {
        extents: Vec<Extent>,
    }
    let named: Named = serde_json::from_slice(plain).ok()?;
    named
        .extents
        .iter()
        .map(|e| plan_key(&e.id, layout))
        .collect()
}

fn plan_key(id: &str, layout: &Layout) -> Option<String> {
    extent_plan_id(id).then(|| format!("{}{ARTICLE_NAME}{id}", layout.root))
}

pub fn extent_plan_id(id: &str) -> bool {
    id.strip_prefix("x_").is_some_and(|rest| {
        (1..=64).contains(&rest.len())
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

pub fn segment_plan_keys(extents: &[ExtentRecord], layout: &Layout) -> Option<Vec<String>> {
    extents.iter().map(|e| plan_key(&e.id, layout)).collect()
}

/// Reserved for tenant keys. It lies under [`RECORD_PREFIX`], so no
/// delete removes such a key, and none of the record kinds above match
/// it, so a replay does not read one as a record.
pub const TENANT_KEY_PREFIX: &str = "m/tk/";

/// Revoked access keys: `m/rk/` + an access key id. It lies under
/// [`RECORD_PREFIX`], so no delete removes one and the recovery copy
/// carries it, and none of the record kinds a replay reads match it.
pub const REVOKED_KEY_PREFIX: &str = "m/rk/";

/// Created tenants: `m/tc/` + a tenant id ([`crate::tenancy`]). It lies
/// under [`RECORD_PREFIX`], so no delete removes one and the recovery
/// copy carries it, and none of the record kinds a replay of objects
/// reads match it.
pub const TENANT_CREATED_PREFIX: &str = "m/tc/";

/// Disabled management tokens: `m/td/` + the lowercase hex SHA-256 of
/// the token, never the token ([`crate::tenancy`]). Under
/// [`RECORD_PREFIX`] for the same reasons.
pub const TOKEN_DISABLED_PREFIX: &str = "m/td/";

/// Owner changes: `m/oc/` + a sequence number, the request's digest and
/// a nonce ([`crate::reassign`]). It lies under [`RECORD_PREFIX`], so no
/// delete removes one and the recovery copy carries it, and none of the
/// record kinds a replay of objects reads match it. It sorts after the
/// tombstones (`m/del/`) and before the tenant layout ([`TENANT_DIR`]).
pub const OWNER_CHANGE_PREFIX: &str = "m/oc/";

pub const MAX_KEY_ID_LEN: usize = 128;

/// An access key id the admin API accepts: 1 to [`MAX_KEY_ID_LEN`] ASCII
/// letters and digits. Nothing else reaches a catalogue query or a blob
/// name.
pub fn valid_key_id(akid: &str) -> bool {
    (1..=MAX_KEY_ID_LEN).contains(&akid.len()) && akid.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn revocation_key(akid: &str) -> String {
    format!("{REVOKED_KEY_PREFIX}{akid}")
}

pub fn revoked_key_id(name: &str) -> Option<&str> {
    name.strip_prefix(REVOKED_KEY_PREFIX)
        .filter(|akid| valid_key_id(akid))
}

pub fn is_record_key(key: &str) -> bool {
    key.starts_with(RECORD_PREFIX)
}

pub fn is_protected_key(key: &str) -> bool {
    is_record_key(key) || crate::stamp::is_stamp_key(key)
}

pub const ERR_RECORD_DELETE: BridgeError =
    BridgeError::Invalid("recovery records are never deleted");

pub async fn delete_blob<B: BlobStore>(store: &B, key: &str) -> Result<()> {
    if is_protected_key(key) {
        return Err(ERR_RECORD_DELETE);
    }
    store.delete(key).await
}

#[derive(Debug, PartialEq, Eq)]
pub struct Recorded {
    generation: GenerationId,
    key: String,
    quota_fence: Option<QuotaReplayFence>,
}

/// The replay run before an object record was written. An empty mark
/// means the catalogue has never run a replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaReplayFence(pub(crate) Option<UnixMs>);

impl Recorded {
    pub fn generation(&self) -> &GenerationId {
        &self.generation
    }

    pub fn key(&self) -> String {
        self.key.clone()
    }

    pub(crate) fn refused(self, _: crate::sql::GuardRefused) -> Unpublished {
        Unpublished {
            generation: self.generation,
            key: self.key,
            quota_fence: self.quota_fence,
        }
    }

    #[cfg(feature = "testkit")]
    pub fn for_test(generation: &GenerationId) -> Recorded {
        Recorded {
            generation: generation.clone(),
            key: generation_key(generation),
            quota_fence: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Unpublished {
    generation: GenerationId,
    key: String,
    quota_fence: Option<QuotaReplayFence>,
}

impl Unpublished {
    pub(crate) fn quota_fence(&self) -> Option<QuotaReplayFence> {
        self.quota_fence
    }

    pub fn generation(&self) -> &GenerationId {
        &self.generation
    }

    pub fn key(&self) -> String {
        self.key.clone()
    }
}

fn minted_ms(id: &GenerationId) -> Option<i64> {
    let hex = id.as_str().strip_prefix("g_")?.get(..13)?;
    i64::from_str_radix(hex, 16).ok()
}

pub fn id_after(now: UnixMs, newest: Option<&GenerationId>, rand: [u8; 8]) -> GenerationId {
    let floor = newest
        .and_then(minted_ms)
        .map_or(now.0, |ms| ms.saturating_add(1));
    GenerationId::mint(UnixMs(now.0.max(floor)), rand)
}

pub fn tombstone_id(now: UnixMs, newest: &GenerationId, rand: [u8; 8]) -> GenerationId {
    id_after(now, Some(newest), rand)
}

pub async fn discard_generation<B: BlobStore>(safety: &B, refused: &Unpublished) -> Result<()> {
    safety.delete_record(refused).await
}

pub(crate) mod b64 {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

pub(crate) mod opt_b64 {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_str(&STANDARD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        match Option::<String>::deserialize(d)? {
            Some(text) => STANDARD
                .decode(text)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketRecord {
    pub id: String,
    pub name: String,
    pub owner: String,
    #[serde(with = "b64")]
    pub bdk_wrapped: Vec<u8>,
    pub kek_version: u32,
    pub disposable: bool,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationRecord {
    pub id: String,
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub checksum_json: Option<String>,
    pub content_json: String,
    pub user_meta_json: String,
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtentRecord {
    pub id: String,
    pub seq: u32,
    pub plain_offset: u64,
    pub plain_size: u64,
    pub cipher_size: u64,
    #[serde(with = "b64")]
    pub media_header: Vec<u8>,
    pub key_mode: u8,
    #[serde(with = "b64")]
    pub wrapped_file_key: Vec<u8>,
    #[serde(with = "b64")]
    pub plain_md5: Vec<u8>,
    #[serde(with = "b64")]
    pub plain_sha256: Vec<u8>,
    #[serde(with = "b64")]
    pub cipher_sha256: Vec<u8>,
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationManifest {
    pub v: u32,
    pub bucket: BucketRecord,
    pub generation: GenerationRecord,
    pub extents: Vec<ExtentRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentEntry {
    pub seq: u32,
    pub count: u32,
    pub plain_offset: u64,
    pub plain_size: u64,
    #[serde(with = "b64")]
    pub sha256: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationHead {
    pub v: u32,
    pub bucket: BucketRecord,
    pub generation: GenerationRecord,
    pub set: String,
    pub segments: Vec<SegmentEntry>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub v: u32,
    pub set: String,
    pub index: u32,
    pub extents: Vec<ExtentRecord>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum StoredGeneration {
    Single(GenerationManifest),
    Segmented(GenerationHead),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub v: u32,
    pub id: String,
    pub bucket_id: String,
    pub key: String,
    pub deleted_at: i64,
}

/// What is under the name of a tombstone while its delete is not decided:
/// the delete of one generation stores it before its batch. It deletes
/// nothing. One compare-and-swap ends it, as a [`Tombstone`] or `void`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldTombstone {
    pub v: u32,
    pub id: String,
    pub bucket_id: String,
    pub key: String,
    pub deleted_at: i64,
    pub generation: String,
    pub void: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TombstoneRecord {
    Applies(Tombstone),
    Held(HeldTombstone),
    Void,
}

/// `m/rk/<access_key_id>`: the key was revoked. A catalogue export made
/// before that still holds its row; a restore deletes every key named
/// by such a record before it replays anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRevocation {
    pub v: u32,
    pub access_key_id: String,
    pub revoked_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArticleRecord {
    pub idx: u32,
    pub message_id: String,
    pub newsgroup: String,
    #[serde(with = "b64")]
    pub headers: Vec<u8>,
    pub cipher_offset: u64,
    pub cipher_len: u64,
    #[serde(with = "b64")]
    pub payload_sha256: Vec<u8>,
    /// The article's own yEnc name (a standalone single-part article).
    /// Absent in a record of a row planned before standalone articles,
    /// and left out when the row has none, so such a record is the same
    /// bytes as before and a replayed row reposts in the form it was
    /// posted in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yenc_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArticleManifest {
    pub v: u32,
    pub extent_id: String,
    pub plan_rev: u32,
    pub articles: Vec<ArticleRecord>,
    /// The same plan in its seeded packed form ([`crate::plan`]), when
    /// the catalogue holds it that way: a replay gives the catalogue the
    /// small form back, after it has checked it against `articles`. A
    /// reader from before this field skips it.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub packed: Option<Vec<u8>>,
    /// The parity addendum of the plan ([`crate::parity`]), when it has
    /// one: where the extent's parity articles are. `articles` holds the
    /// data articles only. A replay gives the catalogue the addendum
    /// back with the packed plan it is beside, after it has checked it
    /// against that plan. A reader from before this field skips it.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub parity: Option<Vec<u8>>,
}

fn digest<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    <[u8; N]>::try_from(bytes).map_err(|_| ERR_RECORD)
}

impl GenerationManifest {
    pub fn new(bucket: &Bucket, generation: &GenerationRow, extents: &[ExtentRow]) -> Result<Self> {
        let extents = extents
            .iter()
            .map(ExtentRecord::from_row)
            .collect::<Result<Vec<_>>>()?;
        if generation.bucket_id != bucket.id
            || usize::try_from(generation.extent_count).ok() != Some(extents.len())
        {
            return Err(ERR_RECORD);
        }
        Ok(GenerationManifest {
            v: RECORD_VERSION,
            bucket: BucketRecord::from_row(bucket),
            generation: GenerationRecord::from_row(generation),
            extents,
        })
    }

    pub fn bucket(&self) -> Bucket {
        self.bucket.row()
    }

    pub fn generation(&self) -> Result<GenerationRow> {
        let count = u32::try_from(self.extents.len()).map_err(|_| ERR_RECORD)?;
        Ok(self.generation.row(&self.bucket, count))
    }

    pub fn extent(&self, index: usize) -> Result<ExtentRow> {
        self.extents
            .get(index)
            .ok_or(ERR_RECORD)?
            .row(&self.bucket, &self.generation)
    }
}

/// The JSON of a [`GenerationManifest`], written straight from the rows:
/// one [`ExtentRecord`] is made at a time, so a record of 10,000 extents
/// is not held a second time next to them.
#[derive(Serialize)]
struct GenerationDocument<'a> {
    v: u32,
    bucket: BucketRecord,
    generation: GenerationRecord,
    #[serde(serialize_with = "extent_records")]
    extents: &'a [ExtentRow],
}

fn extent_records<S: Serializer>(
    rows: &&[ExtentRow],
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(rows.len()))?;
    for row in *rows {
        let record = ExtentRecord::from_row(row).map_err(serde::ser::Error::custom)?;
        seq.serialize_element(&record)?;
    }
    seq.end()
}

impl<'a> GenerationDocument<'a> {
    /// Refuses what [`GenerationManifest::new`] refuses.
    fn new(bucket: &Bucket, generation: &GenerationRow, extents: &'a [ExtentRow]) -> Result<Self> {
        if generation.bucket_id != bucket.id
            || usize::try_from(generation.extent_count).ok() != Some(extents.len())
            || !extents.iter().all(ExtentRecord::has_row)
        {
            return Err(ERR_RECORD);
        }
        Ok(Self {
            v: RECORD_VERSION,
            bucket: BucketRecord::from_row(bucket),
            generation: GenerationRecord::from_row(generation),
            extents,
        })
    }

    /// The length of the JSON, or a little more. Text of a client is
    /// counted twice, for the escapes.
    fn room(&self) -> usize {
        let g = &self.generation;
        let text = [&g.key, &g.etag, &g.content_json, &g.user_meta_json]
            .into_iter()
            .chain(&g.checksum_json)
            .map(String::len)
            .sum::<usize>();
        HEAD_JSON_BYTES + 2 * text + self.extents.len() * EXTENT_JSON_BYTES
    }
}

impl BucketRecord {
    fn from_row(bucket: &Bucket) -> Self {
        Self {
            id: bucket.id.as_str().to_owned(),
            name: bucket.name.clone(),
            owner: bucket.owner.clone(),
            bdk_wrapped: bucket.bdk_wrapped.clone(),
            kek_version: bucket.kek_version,
            disposable: bucket.disposable,
            created_at: bucket.created_at.0,
        }
    }

    fn row(&self) -> Bucket {
        Bucket {
            id: BucketId::new(self.id.clone()),
            name: self.name.clone(),
            owner: self.owner.clone(),
            bdk_wrapped: self.bdk_wrapped.clone(),
            kek_version: self.kek_version,
            disposable: self.disposable,
            created_at: UnixMs(self.created_at),
        }
    }
}

impl GenerationRecord {
    fn from_row(generation: &GenerationRow) -> Self {
        Self {
            id: generation.id.as_str().to_owned(),
            key: generation.key.clone(),
            size: generation.size,
            etag: generation.etag.clone(),
            checksum_json: generation.checksum_json.clone(),
            content_json: generation.content_json.clone(),
            user_meta_json: generation.user_meta_json.clone(),
            created_at: generation.created_at.0,
        }
    }

    fn row(&self, bucket: &BucketRecord, count: u32) -> GenerationRow {
        GenerationRow {
            id: GenerationId::new(self.id.clone()),
            bucket_id: BucketId::new(bucket.id.clone()),
            key: self.key.clone(),
            state: GenerationState::Live,
            size: self.size,
            etag: self.etag.clone(),
            checksum_json: self.checksum_json.clone(),
            content_json: self.content_json.clone(),
            user_meta_json: self.user_meta_json.clone(),
            extent_count: count,
            created_at: UnixMs(self.created_at),
            retired_at: None,
        }
    }
}

impl ExtentRecord {
    fn from_row(e: &ExtentRow) -> Result<Self> {
        Ok(Self {
            id: e.id.as_str().to_owned(),
            seq: e.seq.ok_or(ERR_RECORD)?,
            plain_offset: e.plain_offset.ok_or(ERR_RECORD)?,
            plain_size: e.plain_size,
            cipher_size: e.cipher_size,
            media_header: e.media_header.clone(),
            key_mode: e.key_mode,
            wrapped_file_key: e.wrapped_file_key.clone().ok_or(ERR_RECORD)?,
            plain_md5: e.plain_md5.to_vec(),
            plain_sha256: e.plain_sha256.to_vec(),
            cipher_sha256: e.cipher_sha256.to_vec(),
            created_at: e.created_at.0,
        })
    }

    /// Whether [`ExtentRecord::from_row`] can make a record of `e`.
    fn has_row(e: &ExtentRow) -> bool {
        e.seq.is_some() && e.plain_offset.is_some() && e.wrapped_file_key.is_some()
    }

    fn has_digests(&self) -> bool {
        digest::<16>(&self.plain_md5).is_ok()
            && digest::<32>(&self.plain_sha256).is_ok()
            && digest::<32>(&self.cipher_sha256).is_ok()
    }

    fn row(&self, bucket: &BucketRecord, generation: &GenerationRecord) -> Result<ExtentRow> {
        Ok(ExtentRow {
            id: ExtentId::new(self.id.clone()),
            bucket_id: BucketId::new(bucket.id.clone()),
            generation_id: Some(GenerationId::new(generation.id.clone())),
            state: ExtentState::Committed,
            seq: Some(self.seq),
            plain_offset: Some(self.plain_offset),
            plain_size: self.plain_size,
            cipher_size: self.cipher_size,
            media_header: self.media_header.clone(),
            key_mode: self.key_mode,
            wrapped_file_key: Some(self.wrapped_file_key.clone()),
            plain_md5: digest(&self.plain_md5)?,
            plain_sha256: digest(&self.plain_sha256)?,
            cipher_sha256: digest(&self.cipher_sha256)?,
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: UnixMs(self.created_at),
        })
    }
}

impl GenerationHead {
    pub fn parse(name: &str, plain: &[u8]) -> Result<GenerationHead> {
        if record_version(plain) != Some(SEGMENTED_VERSION) {
            return Err(ERR_VERSION);
        }
        let head: GenerationHead = serde_json::from_slice(plain).map_err(|_| ERR_RECORD)?;
        if !names(name, RecordKind::Generation, &head.generation.id)
            || !valid_set_id(&head.set)
            || head.segments.is_empty()
            || head.segments.len() > MAX_SEGMENTS
        {
            return Err(ERR_RECORD);
        }
        let (mut seq, mut offset) = (0u32, 0u64);
        for entry in &head.segments {
            if entry.seq != seq
                || entry.plain_offset != offset
                || entry.count == 0
                || entry.sha256.len() != 32
            {
                return Err(ERR_RECORD);
            }
            seq = seq.checked_add(entry.count).ok_or(ERR_RECORD)?;
            offset = offset.checked_add(entry.plain_size).ok_or(ERR_RECORD)?;
        }
        if offset != head.generation.size {
            return Err(ERR_RECORD);
        }
        Ok(head)
    }

    pub fn bucket(&self) -> Bucket {
        self.bucket.row()
    }

    pub fn extent_count(&self) -> u32 {
        self.segments.iter().map(|s| s.count).sum()
    }

    pub fn generation(&self) -> GenerationRow {
        self.generation.row(&self.bucket, self.extent_count())
    }

    pub fn segment_of(&self, seq: u32) -> Option<usize> {
        let after = self.segments.partition_point(|s| s.seq <= seq);
        let index = after.checked_sub(1)?;
        let entry = &self.segments[index];
        (seq - entry.seq < entry.count).then_some(index)
    }

    pub fn segment_key(&self, layout: &Layout, index: usize) -> String {
        layout.segment_key(&self.set, u32::try_from(index).unwrap_or(u32::MAX))
    }

    pub fn open_segment<K: Kek>(
        &self,
        kek: &K,
        layout: &Layout,
        index: usize,
        sealed: &[u8],
    ) -> Result<Vec<ExtentRecord>> {
        let entry = self.segments.get(index).ok_or(ERR_RECORD)?;
        let sha: [u8; 32] = Sha256::digest(sealed).into();
        if sha[..] != entry.sha256[..] {
            return Err(ERR_SEGMENT_OTHER);
        }
        let plain = open_manifest(kek, &self.segment_key(layout, index), sealed)?;
        if record_version(&plain) != Some(SEGMENTED_VERSION) {
            return Err(ERR_VERSION);
        }
        let segment: Segment = serde_json::from_slice(&plain).map_err(|_| ERR_RECORD)?;
        if segment.set != self.set
            || usize::try_from(segment.index).ok() != Some(index)
            || usize::try_from(entry.count).ok() != Some(segment.extents.len())
        {
            return Err(ERR_SEGMENT_OTHER);
        }
        let (mut seq, mut offset) = (entry.seq, entry.plain_offset);
        for e in &segment.extents {
            if e.seq != seq || e.plain_offset != offset || !e.has_digests() {
                return Err(ERR_SEGMENT_OTHER);
            }
            seq = seq.wrapping_add(1);
            offset = offset.checked_add(e.plain_size).ok_or(ERR_SEGMENT_OTHER)?;
        }
        if offset - entry.plain_offset != entry.plain_size {
            return Err(ERR_SEGMENT_OTHER);
        }
        Ok(segment.extents)
    }

    pub fn extent(&self, extent: &ExtentRecord) -> Result<ExtentRow> {
        extent.row(&self.bucket, &self.generation)
    }
}

pub fn record_version(plain: &[u8]) -> Option<u32> {
    #[derive(Deserialize)]
    struct Versioned {
        v: u32,
    }
    serde_json::from_slice::<Versioned>(plain).ok().map(|r| r.v)
}

impl ArticleManifest {
    pub fn of(extent: &ExtentRow, plan: &StoredPlan) -> Self {
        let packed = plan.packed.as_ref();
        ArticleManifest {
            packed: packed
                .filter(|p| crate::plan::seed_of(p).is_some())
                .cloned(),
            parity: packed.and(plan.parity.clone()),
            ..Self::new(extent, &plan.rows)
        }
    }

    pub fn new(extent: &ExtentRow, plan: &[ArticleRow]) -> Self {
        ArticleManifest {
            v: RECORD_VERSION,
            extent_id: extent.id.as_str().to_owned(),
            plan_rev: extent.plan_rev.max(1),
            packed: None,
            parity: None,
            articles: plan
                .iter()
                .map(|a| ArticleRecord {
                    idx: a.idx,
                    message_id: a.message_id.clone(),
                    newsgroup: a.newsgroup.clone(),
                    headers: a.headers.clone(),
                    cipher_offset: a.cipher_offset,
                    cipher_len: a.cipher_len,
                    payload_sha256: a.payload_sha256.to_vec(),
                    yenc_name: a.yenc_name.clone(),
                })
                .collect(),
        }
    }

    pub fn rows(&self, state: ArticleState) -> Result<Vec<ArticleRow>> {
        self.articles
            .iter()
            .map(|a| {
                Ok(ArticleRow {
                    extent_id: ExtentId::new(self.extent_id.clone()),
                    idx: a.idx,
                    message_id: a.message_id.clone(),
                    newsgroup: a.newsgroup.clone(),
                    headers: a.headers.clone(),
                    cipher_offset: a.cipher_offset,
                    cipher_len: a.cipher_len,
                    payload_sha256: digest(&a.payload_sha256)?,
                    // The catalogue would refuse any other name, and a
                    // replay's insert skips a refused row without a word:
                    // such a record is unreadable instead.
                    yenc_name: match &a.yenc_name {
                        Some(name) if !valid_yenc_name(name) => return Err(ERR_RECORD),
                        name => name.clone(),
                    },
                    state,
                    provider_id: None,
                    posted_at: None,
                    reposted_at: None,
                })
            })
            .collect()
    }
}

pub(crate) async fn write<B: BlobStore, K: Kek, R: Serialize>(
    safety: &B,
    kek: &K,
    name: &str,
    bucket: &BucketId,
    subject: &str,
    record: &R,
) -> Result<()> {
    let sealed = seal_record(kek, name, record, 0)?;
    put_sealed(safety, name, bucket, subject, sealed).await
}

/// `record` as it is stored at `name`: its JSON, sealed in the one buffer
/// it was written to. `room` is the length of the JSON to expect.
fn seal_record<K: Kek, R: Serialize>(
    kek: &K,
    name: &str,
    record: &R,
    room: usize,
) -> Result<Vec<u8>> {
    seal_manifest_from(kek, name, room, &mut SystemRng, |out| {
        serde_json::to_writer(out, record).map_err(|_| ERR_RECORD)
    })
}

async fn put_sealed<B: BlobStore>(
    safety: &B,
    name: &str,
    bucket: &BucketId,
    subject: &str,
    sealed: Vec<u8>,
) -> Result<()> {
    let sha: [u8; 32] = Sha256::digest(&sealed).into();
    let meta = BlobMeta {
        bucket,
        extent: &ExtentId::new(subject),
        cipher_sha256: &sha,
    };
    safety.put(name, sealed, &meta).await
}

#[cfg(feature = "tenancy-catalogue")]
pub(crate) async fn write_new<B: BlobStore, K: Kek, R: Serialize>(
    safety: &B,
    kek: &K,
    name: &str,
    bucket: &BucketId,
    subject: &str,
    record: &R,
) -> Result<bool> {
    let stored = store_record(safety, kek, name, bucket, subject, record, None).await?;
    Ok(stored.is_some())
}

/// Stores `record` only if `name` still has what the caller saw there: the
/// blob with the tag `seen`, or none. `None`: it has something else.
async fn store_record<B: BlobStore, K: Kek, R: Serialize>(
    safety: &B,
    kek: &K,
    name: &str,
    bucket: &BucketId,
    subject: &str,
    record: &R,
    seen: Option<&str>,
) -> Result<Option<[u8; 32]>> {
    let sealed = seal_record(kek, name, record, 0)?;
    let sha: [u8; 32] = Sha256::digest(&sealed).into();
    let meta = BlobMeta {
        bucket,
        extent: &ExtentId::new(subject),
        cipher_sha256: &sha,
    };
    let stored = match seen {
        None => safety.put_new(name, sealed, &meta).await?,
        Some(tag) => safety.put_over(name, sealed, &meta, tag).await?,
    };
    Ok(stored.then_some(sha))
}

/// `None` = no record at `name`. A record that does not open or parse is
/// an error, never an empty result.
pub(crate) async fn read<B: BlobStore, K: Kek, R: for<'de> Deserialize<'de>>(
    safety: &B,
    kek: &K,
    name: &str,
) -> Result<Option<R>> {
    let Some(sealed) = safety.get(name, None).await? else {
        return Ok(None);
    };
    let plain = open_manifest(kek, name, &sealed)?;
    match record_version(&plain) {
        Some(RECORD_VERSION) => serde_json::from_slice(&plain)
            .map(Some)
            .map_err(|_| ERR_RECORD),
        Some(_) => Err(ERR_VERSION),
        None => Err(ERR_RECORD),
    }
}

pub async fn write_generation<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    layout: &Layout,
    bucket: &Bucket,
    generation: &GenerationRow,
    extents: &[ExtentRow],
) -> Result<Recorded> {
    write_generation_laps(
        catalog,
        safety,
        kek,
        layout,
        bucket,
        generation,
        extents,
        &mut |_| {},
    )
    .await
}

/// [`write_generation`], calling `lap` with `"floor"` once the floor is
/// raised and with `"record"` once the record is stored: the order and
/// the effects are the same, `lap` only lets a caller time the two steps.
#[allow(clippy::too_many_arguments)]
pub async fn write_generation_laps<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    layout: &Layout,
    bucket: &Bucket,
    generation: &GenerationRow,
    extents: &[ExtentRow],
    lap: &mut dyn FnMut(&'static str),
) -> Result<Recorded> {
    let record = GenerationDocument::new(bucket, generation, extents)?;
    catalog
        .raise_floor(&bucket.id, &generation.key, &generation.id, true)
        .await?;
    lap("floor");
    let quota_fence = catalog.capture_quota_replay_fence().await?;
    let name = layout.generation_key(&generation.id);
    let sealed = seal_record(kek, &name, &record, record.room())?;
    drop(record);
    put_sealed(safety, &name, &bucket.id, generation.id.as_str(), sealed).await?;
    lap("record");
    Ok(Recorded {
        generation: generation.id.clone(),
        key: name,
        quota_fence,
    })
}

/// Builds a format-2 record from ordered windows of extent rows. Only the
/// current segment and the head entries are kept. A failed writer leaves
/// its segments unreachable since a fresh attempt uses a new set name.
pub(crate) struct SegmentWriter<'a, B, K> {
    safety: &'a B,
    kek: &'a K,
    layout: &'a Layout,
    bucket: &'a Bucket,
    set: String,
    open: Vec<ExtentRecord>,
    segments: Vec<SegmentEntry>,
    count: u32,
    offset: u64,
}

impl<'a, B: BlobStore, K: Kek> SegmentWriter<'a, B, K> {
    pub(crate) fn new(
        safety: &'a B,
        kek: &'a K,
        layout: &'a Layout,
        bucket: &'a Bucket,
        now: UnixMs,
    ) -> Result<Self> {
        if layout.is_flat() {
            return Err(BridgeError::Invalid(
                "segmented recovery records require tenant layout",
            ));
        }
        let mut random = [0; 8];
        SystemRng.fill_bytes(&mut random)?;
        let id = GenerationId::mint(now, random);
        let set = format!("s_{}", &id.as_str()[2..]);
        Ok(Self {
            safety,
            kek,
            layout,
            bucket,
            set,
            open: Vec::new(),
            segments: Vec::new(),
            count: 0,
            offset: 0,
        })
    }

    pub(crate) async fn push(&mut self, extent: &ExtentRow) -> Result<()> {
        let record = ExtentRecord::from_row(extent)?;
        if self.segments.len() == MAX_SEGMENTS
            || record.seq != self.count
            || record.plain_offset != self.offset
            || extent.bucket_id != self.bucket.id
        {
            return Err(ERR_RECORD);
        }
        self.count += 1;
        self.offset = self
            .offset
            .checked_add(record.plain_size)
            .ok_or(ERR_RECORD)?;
        self.open.push(record);
        if self.open.len() == SEGMENT_EXTENTS {
            self.flush().await?;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<()> {
        let Some(first) = self.open.first() else {
            return Ok(());
        };
        let mut entry = SegmentEntry {
            seq: first.seq,
            count: self.open.len() as u32,
            plain_offset: first.plain_offset,
            plain_size: self.offset - first.plain_offset,
            sha256: Vec::new(),
        };
        let index = self.segments.len() as u32;
        let key = self.layout.segment_key(&self.set, index);
        let segment = Segment {
            v: SEGMENTED_VERSION,
            set: self.set.clone(),
            index,
            extents: std::mem::take(&mut self.open),
        };
        let sha = store_record(
            self.safety,
            self.kek,
            &key,
            &self.bucket.id,
            &self.set,
            &segment,
            None,
        )
        .await?
        .ok_or_else(|| BridgeError::Blob("recovery segment name already exists".into()))?;
        entry.sha256 = sha.to_vec();
        self.segments.push(entry);
        Ok(())
    }

    /// Publishes the recovery head only after every segment exists. The
    /// caller still needs to commit the generation with the upload fence.
    pub(crate) async fn finish<C: Catalog>(
        mut self,
        catalog: &C,
        generation: &GenerationRow,
    ) -> Result<Recorded> {
        if self.bucket.id != generation.bucket_id
            || self.count != generation.extent_count
            || self.offset != generation.size
            || self.count == 0
        {
            return Err(ERR_RECORD);
        }
        self.flush().await?;
        let head = GenerationHead {
            v: SEGMENTED_VERSION,
            bucket: BucketRecord::from_row(self.bucket),
            generation: GenerationRecord::from_row(generation),
            set: self.set,
            segments: self.segments,
        };
        catalog
            .raise_floor(&self.bucket.id, &generation.key, &generation.id, true)
            .await?;
        let quota_fence = catalog.capture_quota_replay_fence().await?;
        let key = self.layout.generation_key(&generation.id);
        store_record(
            self.safety,
            self.kek,
            &key,
            &self.bucket.id,
            generation.id.as_str(),
            &head,
            None,
        )
        .await?
        .ok_or_else(|| BridgeError::Blob("recovery head name already exists".into()))?;
        Ok(Recorded {
            generation: generation.id.clone(),
            key,
            quota_fence,
        })
    }
}

/// Writes the tombstone (`m/del/<id>` in the flat layout), after it
/// raised the floor of the key to the id. The caller deletes only after
/// this returned `Ok`.
#[allow(clippy::too_many_arguments)]
pub async fn write_tombstone<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    layout: &Layout,
    bucket: &BucketId,
    key: &str,
    id: &GenerationId,
    now: UnixMs,
) -> Result<()> {
    catalog.raise_floor(bucket, key, id, false).await?;
    let record = Tombstone {
        v: RECORD_VERSION,
        id: id.as_str().to_owned(),
        bucket_id: bucket.as_str().to_owned(),
        key: key.to_owned(),
        deleted_at: now.0,
    };
    write(
        safety,
        kek,
        &layout.tombstone_key(id),
        bucket,
        id.as_str(),
        &record,
    )
    .await?;
    catalog.settle_floor(bucket, key, id).await
}

/// Stores `held` under the name of its tombstone. Its catalogue batch
/// runs only after this returned `Ok`.
pub async fn hold_tombstone<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    layout: &Layout,
    delete: &GenerationDelete,
    id: &GenerationId,
    now: UnixMs,
) -> Result<()> {
    let name = layout.tombstone_key(id);
    let record = HeldTombstone {
        v: HELD_VERSION,
        id: id.as_str().to_owned(),
        bucket_id: delete.bucket.as_str().to_owned(),
        key: delete.key.clone(),
        deleted_at: now.0,
        generation: delete.generation.as_str().to_owned(),
        void: false,
    };
    let bucket = &delete.bucket;
    match store_record(safety, kek, &name, bucket, id.as_str(), &record, None).await? {
        Some(_) => Ok(()),
        None => Err(ERR_RECORD),
    }
}

/// Ends a held tombstone: as one that `applies`, or void. Of all who try,
/// the store lets one through and the others get its answer, so a late
/// request cannot revive what a replay made void. `false`: it is void, or
/// there is none. After an error it is not known: ask again.
pub async fn decide_tombstone<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    id: &GenerationId,
    applies: bool,
) -> Result<bool> {
    for layout in Layout::all() {
        let name = layout.tombstone_key(id);
        let Some(seen) = safety.tag(&name).await? else {
            continue;
        };
        let held = match read_tombstone_record(safety, kek, &name).await? {
            Some(TombstoneRecord::Held(held)) => held,
            Some(TombstoneRecord::Applies(_)) => return Ok(true),
            Some(TombstoneRecord::Void) | None => return Ok(false),
        };
        let bucket = &BucketId::new(held.bucket_id.clone());
        let (id, seen) = (id.as_str(), Some(seen.as_str()));
        let stored = if applies {
            let record = Tombstone {
                v: RECORD_VERSION,
                id: held.id,
                bucket_id: held.bucket_id,
                key: held.key,
                deleted_at: held.deleted_at,
            };
            store_record(safety, kek, &name, bucket, id, &record, seen).await?
        } else {
            let record = HeldTombstone { void: true, ..held };
            store_record(safety, kek, &name, bucket, id, &record, seen).await?
        };
        if stored.is_some() {
            return Ok(applies);
        }
        // Somebody else ended it, and that is for good.
        let ended = read_tombstone_record(safety, kek, &name).await?;
        return Ok(matches!(ended, Some(TombstoneRecord::Applies(_))));
    }
    Ok(false)
}

pub struct NewTombstone<'a> {
    pub key: &'a str,
    pub id: GenerationId,
    pub now: UnixMs,
}

const RECORD_WRITES: usize = 6;

/// [`write_tombstone`] for several keys of one bucket, each key once,
/// with the catalogue calls of all of them in one batch each: the
/// floors are raised, then every record is stored, then the floors of
/// the stored ones are settled. The answer has, for each tombstone in
/// its order, what `write_tombstone` would have answered; the caller
/// deletes a key only where it is `Ok`.
///
/// `Err` = a catalogue batch failed. Then no key may be deleted on its
/// tombstone: either no record was stored at all, or the records stand
/// with their floors raised and not settled, as after a
/// `write_tombstone` that failed at the same step.
pub async fn write_tombstones<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    layout: &Layout,
    bucket: &BucketId,
    tombstones: &[NewTombstone<'_>],
) -> Result<Vec<Result<()>>> {
    if tombstones.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<(&str, &GenerationId)> = tombstones.iter().map(|t| (t.key, &t.id)).collect();
    catalog.raise_floors(bucket, &ids).await?;
    let stored: Vec<Result<()>> = stream::iter(tombstones)
        .map(|t| async move {
            let record = Tombstone {
                v: RECORD_VERSION,
                id: t.id.as_str().to_owned(),
                bucket_id: bucket.as_str().to_owned(),
                key: t.key.to_owned(),
                deleted_at: t.now.0,
            };
            write(
                safety,
                kek,
                &layout.tombstone_key(&t.id),
                bucket,
                t.id.as_str(),
                &record,
            )
            .await
        })
        .buffered(RECORD_WRITES)
        .collect()
        .await;
    let on_record: Vec<(&str, &GenerationId)> = ids
        .iter()
        .zip(&stored)
        .filter(|(_, stored)| stored.is_ok())
        .map(|(id, _)| *id)
        .collect();
    if !on_record.is_empty() {
        catalog.settle_floors(bucket, &on_record).await?;
    }
    Ok(stored)
}

/// Writes `m/rk/<access_key_id>`. The caller deletes the key's rows only
/// after this returned `Ok`, so no key is gone from the catalogue
/// without the record that keeps it gone across a restore. Writing it
/// again (a revocation that is retried) stores the same facts.
pub async fn write_key_revocation<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    akid: &str,
    now: UnixMs,
) -> Result<()> {
    if !valid_key_id(akid) {
        return Err(BridgeError::Invalid("access key id is malformed"));
    }
    let record = KeyRevocation {
        v: RECORD_VERSION,
        access_key_id: akid.to_owned(),
        revoked_at: now.0,
    };
    write(
        safety,
        kek,
        &revocation_key(akid),
        &BucketId::new("-"),
        akid,
        &record,
    )
    .await
}

/// Whether a revocation record of `akid` is stored. By its name alone,
/// as a restore reads them: forging one needs write access to `SAFETY`
/// and could only refuse a key.
pub async fn revocation_recorded<B: BlobStore>(safety: &B, akid: &str) -> Result<bool> {
    if !valid_key_id(akid) {
        return Ok(false);
    }
    Ok(safety.head(&revocation_key(akid)).await?.is_some())
}

pub async fn read_key_revocation<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    akid: &str,
) -> Result<Option<KeyRevocation>> {
    read(safety, kek, &revocation_key(akid)).await
}

/// [`write_stored_plan`] for a plan that is not packed.
pub async fn write_article_plan<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    layout: &Layout,
    extent: &ExtentRow,
    plan: &[ArticleRow],
    seen: Option<&str>,
) -> Result<bool> {
    write_stored_plan(
        safety,
        kek,
        layout,
        extent,
        &StoredPlan {
            rows: plan.to_vec(),
            packed: None,
            parity: None,
        },
        seen,
    )
    .await
}

/// Writes the article plan record (`m/art/<extent_id>` in the flat layout)
/// over the one with the tag `seen` ([`BlobStore::tag`]), or where none is.
/// `false`: something else is there by now, and it stays. There is no write
/// without this condition: a late one would undo that of a later plan.
pub async fn write_stored_plan<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    layout: &Layout,
    extent: &ExtentRow,
    plan: &StoredPlan,
    seen: Option<&str>,
) -> Result<bool> {
    let name = layout.article_key(&extent.id);
    let record = ArticleManifest::of(extent, plan);
    let (bucket, subject) = (&extent.bucket_id, extent.id.as_str());
    let stored = store_record(safety, kek, &name, bucket, subject, &record, seen).await?;
    Ok(stored.is_some())
}

fn names(name: &str, kind: RecordKind, id: &str) -> bool {
    record_name(name).is_some_and(|n| n.kind == kind && n.id == id)
}

pub async fn generation_recorded<B: BlobStore>(safety: &B, id: &GenerationId) -> Result<bool> {
    for layout in Layout::all() {
        if safety.head(&layout.generation_key(id)).await?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub async fn read_generation<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    name: &str,
) -> Result<Option<GenerationManifest>> {
    let record: Option<GenerationManifest> = read(safety, kek, name).await?;
    match &record {
        Some(m) if !names(name, RecordKind::Generation, &m.generation.id) => Err(ERR_RECORD),
        _ => Ok(record),
    }
}

pub async fn read_stored_generation<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    name: &str,
) -> Result<Option<StoredGeneration>> {
    let Some(sealed) = safety.get(name, None).await? else {
        return Ok(None);
    };
    let plain = open_manifest(kek, name, &sealed)?;
    match record_version(&plain) {
        Some(RECORD_VERSION) => {
            let m: GenerationManifest = serde_json::from_slice(&plain).map_err(|_| ERR_RECORD)?;
            if !names(name, RecordKind::Generation, &m.generation.id) {
                return Err(ERR_RECORD);
            }
            Ok(Some(StoredGeneration::Single(m)))
        }
        Some(SEGMENTED_VERSION) => {
            GenerationHead::parse(name, &plain).map(|h| Some(StoredGeneration::Segmented(h)))
        }
        Some(_) => Err(ERR_VERSION),
        None => Err(ERR_RECORD),
    }
}

pub async fn read_segment<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    layout: &Layout,
    head: &GenerationHead,
    index: usize,
) -> Result<Vec<ExtentRecord>> {
    let name = head.segment_key(layout, index);
    let Some(sealed) = safety.get(&name, None).await? else {
        return Err(ERR_SEGMENT);
    };
    head.open_segment(kek, layout, index, &sealed)
}

pub async fn read_tombstone<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    name: &str,
) -> Result<Option<Tombstone>> {
    let record: Option<Tombstone> = read(safety, kek, name).await?;
    match &record {
        Some(t) if !names(name, RecordKind::Tombstone, &t.id) => Err(ERR_RECORD),
        _ => Ok(record),
    }
}

impl TombstoneRecord {
    pub fn parse(name: &str, plain: &[u8]) -> Result<TombstoneRecord> {
        let record = match record_version(plain) {
            Some(RECORD_VERSION) => serde_json::from_slice(plain).map(TombstoneRecord::Applies),
            Some(HELD_VERSION) => serde_json::from_slice(plain).map(TombstoneRecord::Held),
            Some(_) => return Err(ERR_VERSION),
            None => return Err(ERR_RECORD),
        };
        let record = record.map_err(|_| ERR_RECORD)?;
        let id = match &record {
            TombstoneRecord::Applies(t) => &t.id,
            TombstoneRecord::Held(t) => {
                if GenerationId::parse(&t.generation).is_none() {
                    return Err(ERR_RECORD);
                }
                &t.id
            }
            TombstoneRecord::Void => return Err(ERR_RECORD),
        };
        if !names(name, RecordKind::Tombstone, id) {
            return Err(ERR_RECORD);
        }
        Ok(match record {
            TombstoneRecord::Held(t) if t.void => TombstoneRecord::Void,
            other => other,
        })
    }
}

pub async fn read_tombstone_record<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    name: &str,
) -> Result<Option<TombstoneRecord>> {
    let Some(sealed) = safety.get(name, None).await? else {
        return Ok(None);
    };
    let plain = open_manifest(kek, name, &sealed)?;
    TombstoneRecord::parse(name, &plain).map(Some)
}

#[derive(Debug, Default)]
pub struct PlanRead {
    pub record: Option<ArticleManifest>,
    pub name: Option<String>,
    pub unreadable: Vec<String>,
    pub missing_kek_version: bool,
}

/// The flat plan record, or the tenant one where that is missing or does
/// not open. They differ when a call that stores a plan again ended between
/// the two. It stores the flat one first, so that one is right. Revisions
/// do not tell: an undo puts back the plan with the lower one.
pub async fn read_article_plan<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    extent: &ExtentId,
) -> Result<PlanRead> {
    let mut found = PlanRead::default();
    for layout in Layout::all() {
        let name = layout.article_key(extent);
        match read::<B, K, ArticleManifest>(safety, kek, &name).await {
            Ok(Some(a)) if a.extent_id == extent.as_str() => {
                found.record = Some(a);
                found.name = Some(name);
                break;
            }
            Ok(Some(_)) => found.unreadable.push(name),
            Ok(None) => {}
            Err(BridgeError::Blob(e)) => return Err(BridgeError::Blob(e)),
            Err(error) => {
                found.missing_kek_version |= matches!(
                    error,
                    BridgeError::Crypto(crate::crypto::KEK_VERSION_UNAVAILABLE)
                );
                found.unreadable.push(name);
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::heap;
    use crate::sql::SqlCatalog;
    use crate::testkit::{MemBlobStore, TestKek, TestSql};

    const CREATED: UnixMs = UnixMs(1_700_000_000_000);

    fn extent(seq: u32) -> ExtentRow {
        ExtentRow {
            id: ExtentId::new(format!("x_0000018bcfe56800{seq:016x}")),
            bucket_id: BucketId::new("b_0123456789abcdef"),
            generation_id: None,
            state: ExtentState::Staged,
            seq: Some(seq),
            plain_offset: Some(u64::from(seq) * 16_777_216),
            plain_size: 16_777_216,
            cipher_size: 16_781_312,
            media_header: vec![seq as u8; 56],
            key_mode: 1,
            wrapped_file_key: Some(vec![seq as u8; 73]),
            plain_md5: [seq as u8; 16],
            plain_sha256: [seq as u8; 32],
            cipher_sha256: [seq as u8; 32],
            safety_state: SafetyState::Held,
            article_count: None,
            plan_rev: 0,
            last_verified_at: None,
            release_evidence: None,
            released_at: None,
            created_at: CREATED,
        }
    }

    #[tokio::test]
    async fn a_generation_record_is_written_from_its_rows_in_one_buffer() {
        let mut extents: Vec<ExtentRow> = (0..10_000).map(extent).collect();
        let bucket = Bucket {
            id: BucketId::new("b_0123456789abcdef"),
            name: "vault".into(),
            owner: "o_1".into(),
            bdk_wrapped: vec![0x42; 73],
            kek_version: 1,
            disposable: false,
            created_at: CREATED,
        };
        let generation = GenerationRow {
            id: GenerationId::new("g_0000018bcfe5680000000000000000ff"),
            bucket_id: bucket.id.clone(),
            key: "dir/a \"large\" file.bin".into(),
            state: GenerationState::Live,
            size: 10_000 * 16_777_216,
            etag: "\"0123456789abcdef0123456789abcdef-10000\"".into(),
            checksum_json: Some("{\"algorithm\":\"SHA256\"}".into()),
            content_json: "{\"type\":\"application/octet-stream\"}".into(),
            user_meta_json: format!("{{\"note\":\"{}\"}}", "\\n".repeat(1_000)),
            extent_count: 10_000,
            created_at: CREATED,
            retired_at: None,
        };
        let catalog = SqlCatalog::new(TestSql::with_schema().unwrap());
        catalog.create_bucket(&bucket).await.unwrap();
        let (safety, kek, layout) = (MemBlobStore::new(), TestKek::new(), Layout::flat());

        let before = heap::mark();
        write_generation(
            &catalog,
            &safety,
            &kek,
            &layout,
            &bucket,
            &generation,
            &extents,
        )
        .await
        .unwrap();
        let grew = (heap::peak() - before) as usize;

        let name = layout.generation_key(&generation.id);
        let sealed = safety.stored(&name).unwrap().bytes;
        let manifest = GenerationManifest::new(&bucket, &generation, &extents).unwrap();
        assert!(
            *open_manifest(&kek, &name, &sealed).unwrap() == serde_json::to_vec(&manifest).unwrap(),
            "the record is not the JSON of its manifest"
        );
        assert!(
            grew < sealed.len() * 5 / 4,
            "a record of {} bytes took {grew} bytes of heap",
            sealed.len()
        );

        safety.lose(&name);
        extents[9_999].wrapped_file_key = None;
        let refused = write_generation(
            &catalog,
            &safety,
            &kek,
            &layout,
            &bucket,
            &generation,
            &extents,
        )
        .await;
        assert!(refused.is_err());
        assert!(safety.keys().is_empty());
    }
}
