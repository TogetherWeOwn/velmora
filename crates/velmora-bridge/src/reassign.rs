//! Reassignment: moves buckets and access keys to another owner
//! (`POST /_admin/tenants/<t>/assign`).
//!
//! `buckets.owner` and `access_keys.principal` are catalogue columns,
//! and every generation record embeds the owner its bucket had when it
//! was written (`recovery::BucketRecord`). A catalogue rebuilt from the
//! records, or restored to an earlier point, would give a moved bucket
//! back to its old owner. So each reassignment stores an owner change
//! record in `SAFETY` **before** its catalogue transaction, as a key
//! revocation does (`m/rk/`), and a replay applies the owner change
//! records after the generations and tombstones:
//!
//! | Blob key | Record | Written |
//! |---|---|---|
//! | `m/oc/<seq>_<request>_<nonce>` | [`OwnerChange`]: owner, bucket ids, key ids, `drop_other_grants`, time | before the catalogue transaction |
//!
//! **Order.** `seq` (16 decimal digits in the name, so names sort in
//! its order) is at least the time of the request and above the
//! sequence number of the last owner change the catalogue committed
//! (kept in `meta`). The transaction commits only while that number is
//! below its own, and then sets it and logs the commit
//! (`meta` row `owner_change:<name>`): owner changes commit in the
//! order of their records. A replay applies the records in name order,
//! so the latest owner change of an object is the one that stands, as
//! it stood in the catalogue. It skips every record at or below the
//! catalogue's own sequence number (the catalogue holds those already,
//! or they can never commit), so a catalogue that holds a move keeps the
//! grants made after it; one rebuilt from the records alone (sequence
//! number 0) gets them all. A replay batch is guarded by the sequence
//! number too, and logs the commit like a transaction.
//!
//! **Withdrawal.** No replay applies a move the catalogue refused.
//! Before a record is put, the catalogue gets a mark of it
//! (`meta` row `owner_change_void:<name>`, holding the time); the batch
//! that commits the record (a transaction or a replay) removes it. A
//! record whose transaction was refused is withdrawn: in one batch the
//! sequence number is raised to its own, so that neither a transaction
//! nor a replay can commit it afterwards, and its mark is kept unless
//! its commit is logged; then the record is stored again marked
//! `withdrawn`, which a replay skips, and the mark goes. Every call
//! first withdraws every record the catalogue holds a mark of (except
//! the one it commits itself) and every record at or above the last
//! commit that it does not commit: those of calls that failed before
//! the catalogue answered, wherever their sequence number falls among
//! the commits, and withdrawals that were cut short. So a call that
//! answers `404`, `409` or `200` leaves no record a replay applies. A
//! mark whose record is not there is kept while the put may still land
//! ([`ORPHAN_MARK_MS`]); then the sequence number is raised past it and
//! it goes. A record whose outcome is unknown stays only until the next
//! call: a replay before that applies it in its place in the order.
//! While a replay is under way the catalogue refuses a withdrawal like
//! any other write (its raise of the sequence number could pass records
//! the replay has still to apply): the call answers `503` and the record
//! stays for the replay. Repeat a call that failed until it answers.
//!
//! **Rollback.** On a catalogue restored to an earlier point, a
//! committed record would look like a failed call's. So the route acts
//! only on a catalogue that is level with its rollback stamp
//! (`Bridge::stamp_checked`), every batch of the call is held to the
//! counter it checked, and every call raises the stamp before it
//! answers `200`, as a PUT does (also one that finds its result already
//! committed, by another call or by an earlier one whose raise failed): a
//! restore to any point before the commit is then found.
//!
//! **Retry.** The same request again changes nothing and stores no
//! record when the catalogue already holds its result. A request whose
//! earlier call left its record pending (it failed before the catalogue
//! answered) commits that record instead of storing another one, as long
//! as it is the newest record; otherwise a new record goes above every
//! pending one, which are withdrawn. A refused transaction whose record
//! turns out committed (by a repeated call of the same request, or by a
//! replay that began after the record was stored) answers `200`.
//!
//! **Grants.** A grant never crosses owners after the call: grants on
//! a moved bucket held by keys of its old owner that stay behind are
//! removed, and a key that is moved and holds a grant on a bucket of
//! another owner that stays behind refuses the call (`409`), unless
//! `drop_other_grants` removes those grants. Key minting and the grant
//! route write a grant only while the bucket's owner is the key's
//! principal, in the same statement (`Catalog::put_grant_if_present`),
//! so no grant written around a reassignment crosses owners either.
//!
//! Two rules are held by types, as for generation records
//! ([`crate::recovery::Recorded`]): the catalogue applies an owner
//! change only against an [`OwnerChangeRecorded`], and only this module
//! makes one, after the record is stored or read back.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use velmora::rng::{FillRandom, SystemRng};

use crate::ports::{BlobStore, Catalog, Guard, Kek};
use crate::recovery::{read, valid_key_id, write, OWNER_CHANGE_PREFIX};
use crate::types::{BridgeError, BucketId, Result, UnixMs};

/// The owner of everything the admin API creates, and the owner a
/// reassignment may move objects back to.
pub const ADMIN_OWNER: &str = "admin";
/// Buckets one call moves at most.
pub const MAX_ASSIGN_BUCKETS: usize = 32;
/// Access keys one call moves at most.
pub const MAX_ASSIGN_KEYS: usize = 32;
/// `meta` row of the sequence number of the last committed owner change.
pub const SEQ_KEY: &str = "owner_change_seq";
/// `meta` rows that log each committed owner change, by the part of its
/// record name after the prefix.
const COMMIT_KEY_PREFIX: &str = "owner_change:";
/// `meta` rows of withdrawals whose record is not stored withdrawn yet,
/// by the same part of the name. The next call finishes them.
pub const VOID_KEY_PREFIX: &str = "owner_change_void:";
/// The first key after every [`VOID_KEY_PREFIX`] key.
pub const VOID_KEY_END: &str = "owner_change_void;";

/// Format version of the record.
const RECORD_VERSION: u32 = 1;
/// Commit attempts one call makes while other owner changes commit
/// first.
const ATTEMPTS: u32 = 4;
/// Pending records one listing reads: those newer than the last commit.
const PENDING_PAGE: u32 = 100;
/// Listings of pending records one call makes at most.
const PENDING_PAGES: u32 = 10;
/// Hex digits of the request digest in a record name.
const REQUEST_HEX: usize = 24;
/// Hex digits of the nonce in a record name.
const NONCE_HEX: usize = 16;
/// The largest sequence number a record name holds (16 digits).
const MAX_SEQ: i64 = 9_999_999_999_999_999;

/// Domain of the request digest. Never changed: names depend on it.
const REQUEST_DOMAIN: &[u8] = b"velmora owner change v1\n";

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// An owner a reassignment takes: [`ADMIN_OWNER`], or a tenant id (`t_`
/// and 16 lowercase hex digits, not all zero).
pub fn valid_owner(owner: &str) -> bool {
    owner == ADMIN_OWNER
        || owner.strip_prefix("t_").is_some_and(|s| {
            s.len() == 16
                && s != "0000000000000000"
                && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_bucket_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// `m/oc/<seq>_<request>_<nonce>`: the buckets and keys named here are
/// given to `owner`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerChange {
    pub v: u32,
    /// Order among owner changes; also in the name.
    pub seq: i64,
    pub owner: String,
    /// Bucket ids, sorted, without repeats.
    pub buckets: Vec<String>,
    /// Access key ids, sorted, without repeats.
    pub keys: Vec<String>,
    pub drop_other_grants: bool,
    /// When the record was stored first.
    pub at: i64,
    /// The transaction was refused and can never commit: a replay
    /// skips the record.
    pub withdrawn: bool,
}

impl OwnerChange {
    fn check(&self) -> Result<()> {
        let ok = self.v == RECORD_VERSION
            && (0..=MAX_SEQ).contains(&self.seq)
            && valid_owner(&self.owner)
            && self.buckets.len() <= MAX_ASSIGN_BUCKETS
            && self.keys.len() <= MAX_ASSIGN_KEYS
            && !(self.buckets.is_empty() && self.keys.is_empty())
            && self.buckets.iter().all(|b| valid_bucket_id(b))
            && self.keys.iter().all(|k| valid_key_id(k))
            && self.buckets.windows(2).all(|w| w[0] < w[1])
            && self.keys.windows(2).all(|w| w[0] < w[1]);
        if ok {
            Ok(())
        } else {
            Err(BridgeError::Invalid("owner change record is malformed"))
        }
    }

    /// The digest that names the request in record names.
    fn request(&self) -> String {
        request_digest(
            &self.owner,
            &self.buckets,
            &self.keys,
            self.drop_other_grants,
        )
    }

    fn same_request(&self, plan: &Plan) -> bool {
        self.owner == plan.owner
            && self.buckets == plan.bucket_ids
            && self.keys == plan.keys
            && self.drop_other_grants == plan.drop_other_grants
    }
}

fn request_digest(owner: &str, buckets: &[String], keys: &[String], drop: bool) -> String {
    let mut hash = Sha256::new();
    hash.update(REQUEST_DOMAIN);
    // Each part is length-prefixed, so no two requests share an input.
    let mut part = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    };
    part(owner.as_bytes());
    part(&(buckets.len() as u64).to_be_bytes());
    for b in buckets {
        part(b.as_bytes());
    }
    part(&(keys.len() as u64).to_be_bytes());
    for k in keys {
        part(k.as_bytes());
    }
    part(&[u8::from(drop)]);
    let digest = hash.finalize();
    hex(&digest)[..REQUEST_HEX].to_owned()
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The parts of a record name: sequence number and request digest.
/// `None` for a name that is not one.
pub fn parse_record_name(name: &str) -> Option<(i64, &str)> {
    let rest = name.strip_prefix(OWNER_CHANGE_PREFIX)?;
    let mut parts = rest.split('_');
    let (seq, request, nonce) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || seq.len() != 16
        || !seq.bytes().all(|b| b.is_ascii_digit())
        || !lowercase_hex(request, REQUEST_HEX)
        || !lowercase_hex(nonce, NONCE_HEX)
    {
        return None;
    }
    Some((seq.parse().ok()?, request))
}

/// The `meta` row that marks an unfinished withdrawal of the record
/// `name`.
pub fn void_key(name: &str) -> String {
    let suffix = name.strip_prefix(OWNER_CHANGE_PREFIX).unwrap_or(name);
    format!("{VOID_KEY_PREFIX}{suffix}")
}

/// The record name a withdrawal mark is of; `None` for a key that is
/// not one.
pub fn void_record(key: &str) -> Option<String> {
    let name = format!(
        "{OWNER_CHANGE_PREFIX}{}",
        key.strip_prefix(VOID_KEY_PREFIX)?
    );
    parse_record_name(&name).map(|_| ()).map(|()| name)
}

fn record_name(seq: i64, request: &str, nonce: &str) -> String {
    format!("{OWNER_CHANGE_PREFIX}{seq:016}_{request}_{nonce}")
}

/// The listing place after every record of sequence number `seq`: the
/// records listed from it are those of a higher one.
fn after_seq(seq: i64) -> String {
    format!("{OWNER_CHANGE_PREFIX}{:016}_~", seq.clamp(0, MAX_SEQ))
}

/// Proof that an owner change record is stored under its name. Only
/// this module makes one: after storing the record, or after reading
/// it back. The catalogue applies an owner change only against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerChangeRecorded {
    name: String,
    record: OwnerChange,
}

impl OwnerChangeRecorded {
    /// The record's blob key.
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn seq(&self) -> i64 {
        self.record.seq
    }
    pub fn owner(&self) -> &str {
        &self.record.owner
    }
    pub fn buckets(&self) -> &[String] {
        &self.record.buckets
    }
    pub fn keys(&self) -> &[String] {
        &self.record.keys
    }
    pub fn drop_other_grants(&self) -> bool {
        self.record.drop_other_grants
    }
    pub fn withdrawn(&self) -> bool {
        self.record.withdrawn
    }
    /// The `meta` row that marks an unfinished withdrawal of it.
    pub fn void_key(&self) -> String {
        void_key(&self.name)
    }

    /// The `meta` row that logs the commit of this owner change.
    pub fn commit_key(&self) -> String {
        let suffix = self
            .name
            .strip_prefix(OWNER_CHANGE_PREFIX)
            .unwrap_or(&self.name);
        format!("{COMMIT_KEY_PREFIX}{suffix}")
    }

    /// A proof without a record, for catalogue tests. Never compiled
    /// into the Worker.
    #[cfg(feature = "testkit")]
    pub fn for_test(
        seq: i64,
        owner: &str,
        buckets: &[&str],
        keys: &[&str],
        drop_other_grants: bool,
    ) -> OwnerChangeRecorded {
        let mut buckets: Vec<String> = buckets.iter().map(|s| (*s).to_owned()).collect();
        let mut keys: Vec<String> = keys.iter().map(|s| (*s).to_owned()).collect();
        buckets.sort();
        buckets.dedup();
        keys.sort();
        keys.dedup();
        let record = OwnerChange {
            v: RECORD_VERSION,
            seq,
            owner: owner.to_owned(),
            buckets,
            keys,
            drop_other_grants,
            at: seq,
            withdrawn: false,
        };
        let name = record_name(seq, &record.request(), &"0".repeat(NONCE_HEX));
        OwnerChangeRecorded { name, record }
    }
}

/// The records belong to no one bucket: the descriptive metadata says
/// "-", as for a revocation.
fn no_bucket() -> BucketId {
    BucketId::new("-")
}

async fn store<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    name: &str,
    record: &OwnerChange,
) -> Result<()> {
    record.check()?;
    write(safety, kek, name, &no_bucket(), "-", record).await
}

/// Reads the record stored under `name`; `None` when there is none. One
/// that does not open (it is sealed to its own name), does not parse,
/// or does not match its name is an error.
pub async fn read_owner_change<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    name: &str,
) -> Result<Option<OwnerChangeRecorded>> {
    let (seq, request) =
        parse_record_name(name).ok_or(BridgeError::Invalid("owner change name is malformed"))?;
    let record: Option<OwnerChange> = read(safety, kek, name).await?;
    match record {
        None => Ok(None),
        Some(r) if r.check().is_err() || r.seq != seq || r.request() != request => {
            Err(BridgeError::Invalid("owner change record is malformed"))
        }
        Some(record) => Ok(Some(OwnerChangeRecorded {
            name: name.to_owned(),
            record,
        })),
    }
}

// ---------------------------------------------------------------------------
// The call
// ---------------------------------------------------------------------------

/// A reassignment as the admin route resolved it.
#[derive(Clone, Debug)]
pub struct Plan {
    owner: String,
    /// `(id, name)` of each bucket, in id order, without repeats.
    buckets: Vec<(BucketId, String)>,
    bucket_ids: Vec<String>,
    /// Access key ids, sorted, without repeats.
    keys: Vec<String>,
    drop_other_grants: bool,
}

impl Plan {
    pub fn new(
        owner: &str,
        buckets: Vec<(BucketId, String)>,
        keys: Vec<String>,
        drop_other_grants: bool,
    ) -> Result<Plan> {
        let mut buckets = buckets;
        buckets.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        buckets.dedup_by(|a, b| a.0 == b.0);
        let mut keys = keys;
        keys.sort();
        keys.dedup();
        let ok = valid_owner(owner)
            && buckets.len() <= MAX_ASSIGN_BUCKETS
            && keys.len() <= MAX_ASSIGN_KEYS
            && !(buckets.is_empty() && keys.is_empty())
            && buckets.iter().all(|(id, _)| valid_bucket_id(id.as_str()))
            && keys.iter().all(|k| valid_key_id(k));
        if !ok {
            return Err(BridgeError::Invalid("reassignment is malformed"));
        }
        let bucket_ids = buckets
            .iter()
            .map(|(id, _)| id.as_str().to_owned())
            .collect();
        Ok(Plan {
            owner: owner.to_owned(),
            buckets,
            bucket_ids,
            keys,
            drop_other_grants,
        })
    }

    /// The new owner.
    pub fn owner(&self) -> &str {
        &self.owner
    }
    /// `(id, name)` of each bucket, in id order, without repeats: the
    /// list the checks and the record are made from. Fixed once made.
    pub fn buckets(&self) -> &[(BucketId, String)] {
        &self.buckets
    }
    /// Access key ids, sorted, without repeats.
    pub fn keys(&self) -> &[String] {
        &self.keys
    }
    pub fn drop_other_grants(&self) -> bool {
        self.drop_other_grants
    }

    fn request(&self) -> String {
        request_digest(
            &self.owner,
            &self.bucket_ids,
            &self.keys,
            self.drop_other_grants,
        )
    }
}

/// A grant that would cross owners after the call: the key and the
/// bucket's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossGrant {
    pub access_key_id: String,
    pub bucket: String,
}

/// How a reassignment ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Assigned {
    /// The catalogue holds the result (now, or already before the call).
    /// `committed`: this call's transaction committed it. The route raises
    /// the rollback stamp before the answer either way (see the module
    /// docs, Rollback).
    Done {
        committed: bool,
    },
    /// A bucket of the plan is gone, or holds its name under another id.
    NoSuchBucket,
    NoSuchAccessKey,
    /// Keys of the plan hold these grants on buckets of other owners,
    /// and `drop_other_grants` was not set. Nothing was written.
    CrossGrants(Vec<CrossGrant>),
    /// Other owner changes kept committing first, a replay began, or the
    /// catalogue refused a write. The outcome is not known: the move may
    /// be committed already, or a replay may apply its record. Send the
    /// same call again until it answers.
    Busy,
}

/// What the catalogue holds of the plan's objects.
struct Check {
    missing_bucket: bool,
    missing_key: bool,
    crossing: Vec<CrossGrant>,
    /// Every object has the owner and no grant crosses owners.
    applied: bool,
}

async fn check<C: Catalog>(catalog: &C, plan: &Plan) -> Result<Check> {
    let mut out = Check {
        missing_bucket: false,
        missing_key: false,
        crossing: Vec::new(),
        applied: true,
    };
    for (id, name) in &plan.buckets {
        match catalog.bucket_by_name(name).await? {
            Some(b) if &b.id == id => out.applied &= b.owner == plan.owner,
            _ => {
                out.missing_bucket = true;
                return Ok(out);
            }
        }
    }
    for akid in &plan.keys {
        let Some(key) = catalog.access_key_owner(akid).await? else {
            out.missing_key = true;
            return Ok(out);
        };
        out.applied &= key.principal == plan.owner;
        for (bucket, name, owner) in &key.grants {
            let moved = plan.bucket_ids.iter().any(|b| b == bucket.as_str());
            if !moved && *owner != plan.owner {
                out.crossing.push(CrossGrant {
                    access_key_id: akid.clone(),
                    bucket: name.clone(),
                });
            }
        }
    }
    out.applied &= out.crossing.is_empty();
    Ok(out)
}

/// Moves the plan's buckets and keys to its owner: the record first,
/// then one catalogue transaction ([`Catalog::assign_owner`]). See the
/// module docs for the order, the retry and what a record means. An
/// error leaves the outcome unknown; repeat the call.
///
/// `stamp` is the rollback stamp counter the caller found level with
/// the stamp objects (`Bridge::stamp_checked`): every batch that commits
/// or withdraws is held to it, so a catalogue restored to an earlier
/// point since then changes nothing.
pub async fn assign<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    plan: &Plan,
    now: UnixMs,
    stamp: Option<u64>,
) -> Result<Assigned> {
    let request = plan.request();
    for _ in 0..ATTEMPTS {
        // No record and no withdrawal while the catalogue refuses every
        // write.
        if catalog.is_frozen() {
            return Ok(Assigned::Busy);
        }
        // One view of the catalogue: the checks read each bucket and key
        // on their own, so they are made again when an owner change
        // committed (or was settled) between them.
        let before = catalog.owner_change_seq().await?;
        let found = check(catalog, plan).await?;
        let committed = catalog.owner_change_seq().await?;
        if committed != before {
            continue;
        }
        let live = live_records(catalog, safety, kek, committed).await?;
        let refused = found.missing_bucket
            || found.missing_key
            || (!found.crossing.is_empty() && !plan.drop_other_grants);
        // The newest pending record, if it is of this request (a call of
        // it that failed before the catalogue answered), is committed
        // instead of storing another one, when this call commits at
        // all. One below another pending record is not: that one is
        // withdrawn first, which leaves the older one below the last
        // commit.
        let newest = live.iter().rev().find(|r| r.seq() > committed);
        let keep = newest
            .filter(|r| !refused && !found.applied && r.record.same_request(plan))
            .map(|r| r.name.clone());
        // Every other record that a replay would apply is withdrawn
        // before this call answers or stores its own: the catalogue
        // never committed them, and this call does not. First those the
        // catalogue holds a mark of (every record has one from before
        // its put until its commit or withdrawal, wherever its sequence
        // number lies), then those the listing found.
        let Some(done) =
            finish_withdrawals(catalog, safety, kek, keep.as_deref(), now, stamp).await?
        else {
            return Ok(Assigned::Busy);
        };
        for r in live
            .iter()
            .filter(|r| Some(&r.name) != keep.as_ref() && !done.contains(&r.name))
        {
            if let Withdrawal::Refused = withdraw(catalog, safety, kek, r, now, stamp).await? {
                return Ok(Assigned::Busy);
            }
        }
        if found.missing_bucket {
            return Ok(Assigned::NoSuchBucket);
        }
        if found.missing_key {
            return Ok(Assigned::NoSuchAccessKey);
        }
        if refused {
            return Ok(Assigned::CrossGrants(found.crossing));
        }
        if found.applied {
            return Ok(Assigned::Done { committed: false });
        }
        let change = match keep.and_then(|k| live.into_iter().find(|r| r.name == k)) {
            Some(r) => r,
            None => {
                // Above the last commit, and above every record that was
                // pending (each withdrawal raised the sequence number to
                // its own).
                let floor = catalog.owner_change_seq().await?;
                let seq = now.0.max(floor.saturating_add(1));
                if seq > MAX_SEQ {
                    return Err(BridgeError::Invalid("owner change sequence is exhausted"));
                }
                let mut raw = [0u8; NONCE_HEX / 2];
                SystemRng
                    .fill_bytes(&mut raw)
                    .map_err(|_| BridgeError::Crypto("rng"))?;
                let record = OwnerChange {
                    v: RECORD_VERSION,
                    seq,
                    owner: plan.owner.clone(),
                    buckets: plan.bucket_ids.clone(),
                    keys: plan.keys.clone(),
                    drop_other_grants: plan.drop_other_grants,
                    at: now.0,
                    withdrawn: false,
                };
                let name = record_name(seq, &request, &hex(&raw));
                let change = OwnerChangeRecorded { name, record };
                // The mark goes first: a record whose call fails from
                // here on is found by the next call through it, however
                // its sequence number falls among the commits.
                catalog.owner_change_register(&change, now).await?;
                store(safety, kek, &change.name, &change.record).await?;
                change
            }
        };
        match catalog.assign_owner(&change, stamp).await? {
            Guard::Applied(()) => return Ok(Assigned::Done { committed: true }),
            Guard::Lost => {
                // Committed after all: by a repeated call of the same
                // request, or by a replay that began after the record was
                // stored. The answer says so.
                match withdraw(catalog, safety, kek, &change, now, stamp).await? {
                    Withdrawal::Committed => return Ok(Assigned::Done { committed: false }),
                    // A replay began: the record stays, and the replay
                    // may apply it; the answer says to send the call
                    // again, which then finds it done.
                    Withdrawal::Refused => return Ok(Assigned::Busy),
                    Withdrawal::Withdrawn => {}
                }
                if catalog.restore_pending().await? {
                    return Ok(Assigned::Busy);
                }
                // Checked again at the top: what refused it decides.
            }
        }
    }
    Ok(Assigned::Busy)
}

/// The records a replay would apply that are at or above the last
/// commit and whose commit is not logged: calls that failed before the
/// catalogue answered, since then, and a record at the last commit
/// whose withdrawal was cut short. A record whose call failed below a
/// commit that overtook it is not among them; the catalogue's mark of
/// it is ([`finish_withdrawals`]). One that does not open is left out:
/// a replay cannot apply it either.
async fn live_records<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    committed: i64,
) -> Result<Vec<OwnerChangeRecorded>> {
    let mut out = Vec::new();
    let mut after = after_seq(committed.saturating_sub(1));
    for _ in 0..PENDING_PAGES {
        let names = safety
            .list(OWNER_CHANGE_PREFIX, &after, PENDING_PAGE)
            .await?;
        let end = names.len() < PENDING_PAGE as usize;
        if let Some(last) = names.last() {
            last.clone_into(&mut after);
        }
        for name in &names {
            if parse_record_name(name).is_none() {
                continue;
            }
            let record = match read_owner_change(safety, kek, name).await {
                Ok(Some(r)) if !r.record.withdrawn => r,
                Ok(_) => continue,
                Err(BridgeError::Blob(e)) => return Err(BridgeError::Blob(e)),
                Err(_) => continue,
            };
            if record.seq() <= committed && catalog.owner_change_logged(&record).await? {
                continue;
            }
            out.push(record);
        }
        if end {
            return Ok(out);
        }
    }
    Err(BridgeError::Invalid(
        "too many owner change records above the last commit",
    ))
}

/// Marks one call looks at, a page at a time.
const VOID_PAGE: u32 = 100;

/// How long a mark whose record is not stored is kept: its put may
/// still land while the call that made it runs. Far longer than any
/// call (a Worker request ends long before).
pub const ORPHAN_MARK_MS: i64 = 60 * 60 * 1000;

/// Withdraws every record the catalogue holds a mark of, except `keep`:
/// records whose call failed before the catalogue answered, and
/// withdrawals that were cut short. A mark is written before a record
/// is put and removed in the batch that commits it, and after its
/// withdrawal is stored. A mark whose record is not there (yet) stays
/// until it is older than [`ORPHAN_MARK_MS`]; then the sequence number
/// is raised past it, so nothing can commit that record, and the mark
/// goes. Answers the names it withdrew; `None` when the catalogue
/// refused a withdrawal (a replay began, or it is behind the stamp).
async fn finish_withdrawals<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    keep: Option<&str>,
    now: UnixMs,
    stamp: Option<u64>,
) -> Result<Option<Vec<String>>> {
    let mut out = Vec::new();
    let mut after = String::new();
    for _ in 0..PENDING_PAGES {
        let marks = catalog.owner_change_voids(&after, VOID_PAGE).await?;
        for (name, made) in &marks {
            if Some(name.as_str()) == keep {
                continue;
            }
            match read_owner_change(safety, kek, name).await {
                Ok(Some(r)) if !r.record.withdrawn => {
                    match withdraw(catalog, safety, kek, &r, now, stamp).await? {
                        Withdrawal::Withdrawn => {}
                        // Its commit is logged: the mark is a leftover.
                        Withdrawal::Committed => catalog.owner_change_void_done(name).await?,
                        Withdrawal::Refused => return Ok(None),
                    }
                    out.push(name.clone());
                }
                Ok(Some(_)) => catalog.owner_change_void_done(name).await?,
                Ok(None) if now.0.saturating_sub(made.0) > ORPHAN_MARK_MS => {
                    catalog.owner_change_forget(name, stamp).await?;
                }
                // Its put may still land: the next call looks again.
                Ok(None) => {}
                Err(BridgeError::Blob(e)) => return Err(BridgeError::Blob(e)),
                // One that does not open now may open later (its KEK
                // version is loaded again): the mark stays, and a call
                // then withdraws it. A replay reports it and applies
                // nothing of it meanwhile.
                Err(_) => {}
            }
        }
        match marks.last() {
            Some((last, _)) if marks.len() >= VOID_PAGE as usize => last.clone_into(&mut after),
            _ => return Ok(Some(out)),
        }
    }
    Err(BridgeError::Invalid("too many owner change marks"))
}

/// How a withdrawal ended.
enum Withdrawal {
    /// The record is withdrawn: it never committed and never will.
    Withdrawn,
    /// It committed before it could be withdrawn: by a repeated call of
    /// the same request, or by a replay. It stands.
    Committed,
    /// The catalogue refused the settle (a replay is under way, or it is
    /// behind the stamp): nothing changed, and the call stops with
    /// `Busy`. The record stays as it was; a replay may apply it.
    Refused,
}

/// Makes the change impossible to commit and, unless it committed
/// before, marks its record withdrawn. Idempotent: the catalogue first
/// raises the sequence number to the record's, so no transaction and no
/// replay can commit it afterwards, and keeps its mark, from which the
/// next call finishes if the record cannot be stored now.
async fn withdraw<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    change: &OwnerChangeRecorded,
    now: UnixMs,
    stamp: Option<u64>,
) -> Result<Withdrawal> {
    match catalog.owner_change_settle(change, now, stamp).await? {
        Some(true) => return Ok(Withdrawal::Committed),
        Some(false) => {}
        // Nothing was written; a replay may have committed it already.
        None if catalog.owner_change_logged(change).await? => return Ok(Withdrawal::Committed),
        None => return Ok(Withdrawal::Refused),
    }
    mark_withdrawn(safety, kek, change).await?;
    catalog.owner_change_void_done(&change.name).await?;
    Ok(Withdrawal::Withdrawn)
}

async fn mark_withdrawn<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    change: &OwnerChangeRecorded,
) -> Result<()> {
    let record = OwnerChange {
        withdrawn: true,
        ..change.record.clone()
    };
    store(safety, kek, &change.name, &record).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_sort_by_sequence_and_parse_back() {
        let a = record_name(9, &"a".repeat(REQUEST_HEX), &"f".repeat(NONCE_HEX));
        let b = record_name(10, &"0".repeat(REQUEST_HEX), &"0".repeat(NONCE_HEX));
        assert!(a < b);
        assert!(after_seq(9) > a && after_seq(9) < b);
        assert_eq!(
            parse_record_name(&b),
            Some((10, "0".repeat(REQUEST_HEX).as_str()))
        );
        assert_eq!(parse_record_name("m/oc/1_2_3"), None);
        assert_eq!(parse_record_name(&format!("{b}_x")), None);
    }

    #[test]
    fn owners_are_admin_or_tenant_ids() {
        assert!(valid_owner("admin"));
        assert!(valid_owner("t_0123456789abcdef"));
        assert!(!valid_owner("t_0000000000000000"));
        assert!(!valid_owner("t_0123456789ABCDEF"));
        assert!(!valid_owner("t_0123"));
        assert!(!valid_owner(""));
    }

    #[test]
    fn the_digest_tells_every_part_apart() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let base = request_digest("admin", &s(&["b1"]), &s(&["K1"]), false);
        assert_ne!(
            base,
            request_digest("admin", &s(&["b1"]), &s(&["K1"]), true)
        );
        assert_ne!(base, request_digest("admin", &s(&["b1", "K1"]), &[], false));
        assert_ne!(base, request_digest("admin", &[], &s(&["b1", "K1"]), false));
        assert_eq!(base.len(), REQUEST_HEX);
    }
}
