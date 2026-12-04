//! Recovery records of tenant state: tenant create and management
//! token disable.
//!
//! The `tenants` and `mgmt_tokens_disabled` rows are catalogue rows. A
//! catalogue restored to an earlier point (an export, a point-in-time
//! restore) would lose a tenant created since, orphaning the `owner`
//! of its buckets, and would serve a token disabled since. So each of
//! the two writes stores a recovery record in `SAFETY` **before** its
//! catalogue insert, as a key revocation does (`m/rk/`):
//!
//! | Blob key | Record | Written |
//! |---|---|---|
//! | `m/tc/<tenant id>` | [`TenantCreated`]: id, external reference, display name, time | before the `tenants` insert |
//! | `m/td/<sha256>` | [`TokenDisabled`]: digest, class, reason, time | before the `mgmt_tokens_disabled` insert |
//!
//! Two rules are held by types, not by care at the call sites, as for
//! generation records ([`crate::recovery::Recorded`]):
//!
//! - **Record before insert.** [`Catalog::tenant_create`] takes a
//!   [`TenantRecorded`] and [`Catalog::mgmt_token_disable`] a
//!   [`DisableRecorded`]. Only this module makes them, after the
//!   record is stored or read back.
//! - **Disable wins.** Nothing removes a disable: no catalogue call
//!   deletes the row, and no delete removes a record under `m/`. A
//!   replay only inserts. [`management_token_disabled`] refuses a
//!   digest that has a row **or** a record, so a catalogue restored to
//!   before a disable still refuses the token before any replay ran.
//!   The catalogue's own row lookup has a name that says it is not the
//!   check ([`Catalog::mgmt_token_row_exists`]).
//!
//! **The first record wins.** Both records are stored create-only
//! ([`BlobStore::put_new`]): a call that finds one already there (a
//! concurrent call, or an earlier one whose insert did not happen) reads
//! it and inserts what it says. So the record, the row and what a
//! replay restores are the first call's, whatever the others were given.
//!
//! A tenant id is derived from its external reference
//! ([`tenant_id_for`]), not drawn at random, so concurrent creates of
//! one reference name one record, and a replay cannot bind the
//! reference to an id other than the one its buckets are owned by. A
//! reference is never made again once its tenant is being deleted
//! ([`TenantCreate::Retired`]).
//!
//! A replay begins with the tenant state ([`crate::replay`]): a phase
//! of disables, then one of tenants, at most the replay's record limit
//! of names per call across both ([`replay_disables_page`],
//! [`replay_tenants_page`]), with the place kept in the replay's
//! cursor, before the objects. Every record is
//! applied, not only those newer than the restore point: a row that is
//! present is left as it is (a tenant row is held to its record's
//! reference), so nothing depends on the restore point being right. The
//! replay is on record as started before its first page, so the
//! management entrypoint, which serves only while [`management_open`]
//! says so, stays closed until the replay has ended.
//!
//! What the records do not hold: later changes of a tenant's state
//! (suspension, deletion). Those need records of their own when they
//! are built.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::Maintenance;
use crate::ports::{BlobStore, Catalog, Kek};
use crate::recovery::{read, write_new, TENANT_CREATED_PREFIX, TOKEN_DISABLED_PREFIX};
use crate::types::{BridgeError, BucketId, Result, Tenant, TenantCreate, TenantState, UnixMs};

/// Reserved for the operator's release checks. It is not a managed workspace.
pub(crate) const OPS_TENANT_REF: &str = "ops-canary";

/// Format version of both records.
const RECORD_VERSION: u32 = 1;
/// Domain of the tenant id derivation. Never changed: every id derived
/// so far depends on it.
const TENANT_ID_DOMAIN: &[u8] = b"velmora tenant id v1\n";

const ERR_FROZEN: &str = "catalogue is frozen";
/// The tenant id of a reference is held by another reference.
const ERR_ID_TAKEN: BridgeError = BridgeError::Invalid("tenant id is taken");

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `t_` and 16 lowercase hex digits, not all zero (that one is the
/// default tenant of every bucket made before tenants).
pub fn valid_tenant_id(id: &str) -> bool {
    id.strip_prefix("t_")
        .is_some_and(|s| lowercase_hex(s, 16) && s != "0000000000000000")
}

pub(crate) fn check_tenant_id(id: &str) -> Result<()> {
    if valid_tenant_id(id) {
        Ok(())
    } else {
        Err(BridgeError::Invalid("invalid tenant id"))
    }
}

pub(crate) fn check_external_ref(external_ref: &str) -> Result<()> {
    // Matches the management contract's external reference validator.
    if (1..=126).contains(&external_ref.len())
        && external_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-'))
    {
        Ok(())
    } else {
        Err(BridgeError::Invalid("invalid tenant external reference"))
    }
}

pub(crate) fn check_display_name(display_name: Option<&str>) -> Result<()> {
    if display_name.is_some_and(|name| name.len() > 200 || name.contains('\0')) {
        Err(BridgeError::Invalid("invalid tenant display name"))
    } else {
        Ok(())
    }
}

/// A lowercase hex SHA-256 digest.
pub fn valid_digest(sha256: &str) -> bool {
    lowercase_hex(sha256, 64)
}

pub(crate) fn check_digest(sha256: &str) -> Result<()> {
    if valid_digest(sha256) {
        Ok(())
    } else {
        Err(BridgeError::Invalid("invalid management token digest"))
    }
}

pub(crate) fn check_token_class(token_class: &str) -> Result<()> {
    if matches!(token_class, "standard" | "confirmed") {
        Ok(())
    } else {
        Err(BridgeError::Invalid("invalid management token class"))
    }
}

pub(crate) fn check_disable_reason(reason: &str) -> Result<()> {
    if matches!(reason, "rotated" | "revoked" | "leaked") {
        Ok(())
    } else {
        Err(BridgeError::Invalid(
            "invalid management token disable reason",
        ))
    }
}

/// The tenant id of `external_ref`: `t_` and the first 8 bytes of
/// SHA-256 over a fixed domain and the reference, in lowercase hex.
pub fn tenant_id_for(external_ref: &str) -> Result<String> {
    check_external_ref(external_ref)?;
    let mut hash = Sha256::new();
    hash.update(TENANT_ID_DOMAIN);
    hash.update(external_ref.as_bytes());
    let digest = hash.finalize();
    let mut id = String::with_capacity(18);
    id.push_str("t_");
    for b in &digest[..8] {
        id.push_str(&format!("{b:02x}"));
    }
    // All zero is the default tenant; no reference may take it.
    check_tenant_id(&id)?;
    Ok(id)
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// `m/tc/<tenant id>`: the tenant was created, as the catalogue first
/// stored it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantCreated {
    pub v: u32,
    pub id: String,
    pub external_ref: String,
    pub display_name: Option<String>,
    pub created_at: i64,
}

impl TenantCreated {
    fn of(tenant: &Tenant) -> TenantCreated {
        TenantCreated {
            v: RECORD_VERSION,
            id: tenant.id.clone(),
            external_ref: tenant.external_ref.clone(),
            display_name: tenant.display_name.clone(),
            created_at: tenant.created_at.0,
        }
    }

    fn check(&self) -> Result<()> {
        check_tenant_id(&self.id)?;
        check_external_ref(&self.external_ref)?;
        check_display_name(self.display_name.as_deref())
    }
}

/// `m/td/<sha256>`: the management token of that digest was disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenDisabled {
    pub v: u32,
    pub token_sha256: String,
    pub token_class: String,
    pub reason: String,
    pub disabled_at: i64,
}

impl TokenDisabled {
    fn check(&self) -> Result<()> {
        check_digest(&self.token_sha256)?;
        check_token_class(&self.token_class)?;
        check_disable_reason(&self.reason)
    }
}

/// The name of the record of tenant `id`.
pub fn tenant_record_key(id: &str) -> String {
    format!("{TENANT_CREATED_PREFIX}{id}")
}

/// The name of the disable record of `sha256`.
pub fn disable_record_key(sha256: &str) -> String {
    format!("{TOKEN_DISABLED_PREFIX}{sha256}")
}

/// Proof that the record of a tenant is stored. [`create_tenant`] and
/// the replay are the only places that make one; the catalogue inserts
/// a tenant only against it.
#[derive(Debug, PartialEq, Eq)]
pub struct TenantRecorded {
    record: TenantCreated,
}

impl TenantRecorded {
    pub fn id(&self) -> &str {
        &self.record.id
    }
    pub fn external_ref(&self) -> &str {
        &self.record.external_ref
    }
    pub fn display_name(&self) -> Option<&str> {
        self.record.display_name.as_deref()
    }
    pub fn created_at(&self) -> UnixMs {
        UnixMs(self.record.created_at)
    }

    /// A proof without a record, for catalogue tests that insert rows
    /// directly. Never compiled into the Worker.
    #[cfg(feature = "testkit")]
    pub fn for_test(
        id: &str,
        external_ref: &str,
        display_name: Option<&str>,
        created_at: UnixMs,
    ) -> TenantRecorded {
        TenantRecorded {
            record: TenantCreated {
                v: RECORD_VERSION,
                id: id.to_owned(),
                external_ref: external_ref.to_owned(),
                display_name: display_name.map(str::to_owned),
                created_at: created_at.0,
            },
        }
    }
}

/// Proof that the disable record of a digest is stored.
/// [`disable_management_token`] and the replay are the only places
/// that make one; the catalogue disables a digest only against it.
#[derive(Debug, PartialEq, Eq)]
pub struct DisableRecorded {
    record: TokenDisabled,
}

impl DisableRecorded {
    pub fn token_sha256(&self) -> &str {
        &self.record.token_sha256
    }
    pub fn token_class(&self) -> &str {
        &self.record.token_class
    }
    pub fn reason(&self) -> &str {
        &self.record.reason
    }
    pub fn disabled_at(&self) -> UnixMs {
        UnixMs(self.record.disabled_at)
    }

    /// A proof without a record, for catalogue tests. Never compiled
    /// into the Worker.
    #[cfg(feature = "testkit")]
    pub fn for_test(
        token_sha256: &str,
        token_class: &str,
        reason: &str,
        disabled_at: UnixMs,
    ) -> DisableRecorded {
        DisableRecorded {
            record: TokenDisabled {
                v: RECORD_VERSION,
                token_sha256: token_sha256.to_owned(),
                token_class: token_class.to_owned(),
                reason: reason.to_owned(),
                disabled_at: disabled_at.0,
            },
        }
    }
}

/// The records belong to no bucket: the descriptive metadata says
/// "-", as for a revocation.
fn no_bucket() -> BucketId {
    BucketId::new("-")
}

#[cfg(test)]
async fn store_tenant<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    record: &TenantCreated,
) -> Result<()> {
    record.check()?;
    crate::recovery::write(
        safety,
        kek,
        &tenant_record_key(&record.id),
        &no_bucket(),
        &record.id,
        record,
    )
    .await
}

/// Reads the record of tenant `id`; `None` when there is none. One
/// that does not open, does not parse or names another id is an error.
pub async fn read_tenant_record<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    id: &str,
) -> Result<Option<TenantCreated>> {
    check_tenant_id(id)?;
    let record: Option<TenantCreated> = read(safety, kek, &tenant_record_key(id)).await?;
    match record {
        Some(r) if r.id != id || r.check().is_err() => {
            Err(BridgeError::Invalid("tenant record is malformed"))
        }
        r => Ok(r),
    }
}

/// Reads the disable record of `sha256`; `None` when there is none.
pub async fn read_disable_record<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    sha256: &str,
) -> Result<Option<TokenDisabled>> {
    check_digest(sha256)?;
    let record: Option<TokenDisabled> = read(safety, kek, &disable_record_key(sha256)).await?;
    match record {
        Some(r) if r.token_sha256 != sha256 || r.check().is_err() => {
            Err(BridgeError::Invalid("disable record is malformed"))
        }
        r => Ok(r),
    }
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/// Creates the tenant of `external_ref`, or adopts the one there is:
/// the record first, then the row.
///
/// - A tenant that the catalogue already holds is answered as it is:
///   `Existing`, or `Retired` when it is being deleted (the contract's
///   `409 external_ref_retired`: a reference is never made again). Its
///   record is stored if it is missing.
/// - Otherwise the record of [`tenant_id_for`] the reference is stored
///   **create-only** ([`BlobStore::put_new`]). If one is there already
///   (a concurrent create, or an earlier call whose insert did not
///   happen), that first record is used as it is, so every caller
///   inserts the same fields and a retry keeps the first ones. One of
///   another reference refuses the create. Then the row is inserted.
/// - `Created` only when this call's insert wrote the row (its own
///   count of changed rows), so of concurrent creates exactly one is.
///
/// No record is written while the catalogue is frozen: the insert
/// would be refused.
pub async fn create_tenant<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    external_ref: &str,
    display_name: Option<&str>,
    now: UnixMs,
) -> Result<TenantCreate> {
    check_external_ref(external_ref)?;
    check_display_name(display_name)?;
    if catalog.is_frozen() {
        return Err(BridgeError::Sql(ERR_FROZEN.into()));
    }
    if let Some(row) = catalog.tenant_by_external_ref(external_ref).await? {
        ensure_tenant_record(safety, kek, &row).await?;
        return Ok(found(row));
    }
    let id = tenant_id_for(external_ref)?;
    // A row of another reference under the id (a collision, or a row
    // made without a record): refused before anything is sealed.
    if catalog
        .tenant_get(&id)
        .await?
        .is_some_and(|row| row.external_ref != external_ref)
    {
        return Err(ERR_ID_TAKEN);
    }
    let fresh = TenantCreated {
        v: RECORD_VERSION,
        id: id.clone(),
        external_ref: external_ref.to_owned(),
        display_name: display_name.map(str::to_owned),
        created_at: now.0,
    };
    fresh.check()?;
    let key = tenant_record_key(&id);
    let record = if write_new(safety, kek, &key, &no_bucket(), &id, &fresh).await? {
        fresh
    } else {
        read_tenant_record(safety, kek, &id)
            .await?
            .ok_or(BridgeError::Invalid("tenant record is missing"))?
    };
    if record.external_ref != external_ref {
        return Err(ERR_ID_TAKEN);
    }
    match catalog
        .tenant_create(&TenantRecorded { record })
        .await?
        .ok_or(ERR_ID_TAKEN)?
    {
        TenantCreate::Existing(row) | TenantCreate::Retired(row) => Ok(found(row)),
        created => Ok(created),
    }
}

/// A row this call did not insert.
fn found(row: Tenant) -> TenantCreate {
    // TODO(C4): a deleted tenant keeps its row (or a delete record
    // that a replay applies after `m/tc/`), so that its reference stays
    // retired across a restore: `m/tc/` records are never removed.
    if row.state == TenantState::Deleting {
        TenantCreate::Retired(row)
    } else {
        TenantCreate::Existing(row)
    }
}

/// Stores the record of `row` if none is stored under its id. One that
/// is there is left as it is (the first record wins), and must be of
/// the row's reference: one of another reference is a conflict, never
/// an answer, since a replay would bind the id to it.
async fn ensure_tenant_record<B: BlobStore, K: Kek>(
    safety: &B,
    kek: &K,
    row: &Tenant,
) -> Result<()> {
    let key = tenant_record_key(&row.id);
    let stored = if safety.head(&key).await?.is_none() {
        let record = TenantCreated::of(row);
        record.check()?;
        if write_new(safety, kek, &key, &no_bucket(), &row.id, &record).await? {
            return Ok(());
        }
        // Another call stored one first: it is held to the row too.
        read_tenant_record(safety, kek, &row.id).await?
    } else {
        read_tenant_record(safety, kek, &row.id).await?
    };
    match stored {
        Some(r) if r.external_ref == row.external_ref => Ok(()),
        Some(_) => Err(ERR_ID_TAKEN),
        None => Err(BridgeError::Invalid("tenant record is missing")),
    }
}

/// Disables the management token of digest `sha256`: the record first,
/// then the row. The record is stored create-only: when one is there
/// (a concurrent or earlier disable), it is read and inserted instead,
/// so the first disable's class, reason and time stay, in the record
/// and in the row, whatever later calls are given. A failure after the
/// record leaves the digest refused ([`management_token_disabled`]);
/// the call is repeated to store the row.
///
/// No record is written while the catalogue is frozen.
pub async fn disable_management_token<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    sha256: &str,
    token_class: &str,
    reason: &str,
    now: UnixMs,
) -> Result<()> {
    check_digest(sha256)?;
    check_token_class(token_class)?;
    check_disable_reason(reason)?;
    if catalog.is_frozen() {
        return Err(BridgeError::Sql(ERR_FROZEN.into()));
    }
    let fresh = TokenDisabled {
        v: RECORD_VERSION,
        token_sha256: sha256.to_owned(),
        token_class: token_class.to_owned(),
        reason: reason.to_owned(),
        disabled_at: now.0,
    };
    let key = disable_record_key(sha256);
    let record = if write_new(safety, kek, &key, &no_bucket(), "-", &fresh).await? {
        fresh
    } else {
        read_disable_record(safety, kek, sha256)
            .await?
            .ok_or(BridgeError::Invalid("disable record is missing"))?
    };
    catalog
        .mgmt_token_disable(&DisableRecorded { record })
        .await
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

/// Whether the management token of digest `sha256` is refused: the
/// catalogue has its row, or `SAFETY` has its record. By the record's
/// name alone, as a revocation is read: forging one needs write access
/// to `SAFETY` and could only refuse a token. Any failure is an error,
/// and the caller refuses the request.
///
/// This is the only refusal check there is: the catalogue's own
/// [`Catalog::mgmt_token_row_exists`] answers for the row alone, which a
/// restored catalogue can lack. A caller of the name the row lookup had
/// before does not compile:
///
/// ```compile_fail
/// async fn stale<C: velmora_bridge::Catalog>(c: &C) {
///     let _ = c.mgmt_token_is_disabled("").await;
/// }
/// ```
///
/// ```
/// async fn current<C: velmora_bridge::Catalog>(c: &C) {
///     let _ = c.mgmt_token_row_exists("").await;
/// }
/// ```
pub async fn management_token_disabled<C: Catalog, B: BlobStore>(
    catalog: &C,
    safety: &B,
    sha256: &str,
) -> Result<bool> {
    check_digest(sha256)?;
    if catalog.mgmt_token_row_exists(sha256).await? {
        return Ok(true);
    }
    Ok(safety.head(&disable_record_key(sha256)).await?.is_some())
}

/// Whether the management entrypoint may serve: `MAINTENANCE` is off
/// and no replay is unfinished. Until a restore's replay has ended,
/// the catalogue can lack tenants and disables that the records hold.
pub async fn management_open<C: Catalog>(catalog: &C, maintenance: Maintenance) -> Result<bool> {
    if maintenance != Maintenance::Off {
        return Ok(false);
    }
    Ok(!catalog.restore_pending().await?)
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

/// Most record names one page of a replay phase takes; the most the
/// presence lookup of a page names.
pub const MAX_REPLAY_PAGE: u32 = 500;

/// What one page of a tenant-state replay phase did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantPage {
    /// Names the page listed: what it took of its limit.
    pub listed: u32,
    /// Rows inserted.
    pub inserted: u32,
    /// Ids of tenant records that the catalogue contradicts: it holds
    /// the id under another reference, or the reference under another
    /// id. Nothing was inserted for them; the other rows of the page
    /// that were missing are inserted.
    pub conflicts: Vec<String>,
    /// The last name of the page when the listing may go on after it;
    /// `None` = the phase is done.
    pub next: Option<String>,
}

fn page_limit(limit: u32) -> u32 {
    limit.clamp(1, MAX_REPLAY_PAGE)
}

fn next_after(names: &[String], limit: u32) -> Option<String> {
    (names.len() >= limit as usize)
        .then(|| names.last().cloned())
        .flatten()
}

/// One page of the disable phase of a replay: the next `limit` names
/// under `m/td/` after `after`, one lookup of which of them have a row,
/// and an insert for each that has none. Every name listed counts
/// toward `limit`, a row that is there too. A present row is left as it
/// is: a disable is never undone.
pub async fn replay_disables_page<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    after: &str,
    limit: u32,
) -> Result<TenantPage> {
    let limit = page_limit(limit);
    let names = safety.list(TOKEN_DISABLED_PREFIX, after, limit).await?;
    // A name that is no digest names no token.
    let digests: Vec<String> = names
        .iter()
        .filter_map(|n| n.strip_prefix(TOKEN_DISABLED_PREFIX))
        .filter(|d| valid_digest(d))
        .map(str::to_owned)
        .collect();
    let present: HashSet<String> = catalog
        .mgmt_token_rows_present(&digests)
        .await?
        .into_iter()
        .collect();
    let mut page = TenantPage {
        listed: u32::try_from(names.len()).unwrap_or(u32::MAX),
        next: next_after(&names, limit),
        ..TenantPage::default()
    };
    for digest in digests.iter().filter(|d| !present.contains(*d)) {
        let record = read_disable_record(safety, kek, digest)
            .await?
            .ok_or(BridgeError::Invalid("disable record is missing"))?;
        catalog
            .mgmt_token_disable(&DisableRecorded { record })
            .await?;
        page.inserted += 1;
    }
    Ok(page)
}

/// One page of the tenant phase of a replay: the next `limit` names
/// under `m/tc/` after `after`, one lookup of which ids have a row, and
/// for every record: a present row is held to it (the same reference,
/// or a conflict), a missing one is inserted (a conflict when the
/// catalogue holds the reference under another id). Every name listed
/// counts toward `limit`. A present row is never changed.
pub async fn replay_tenants_page<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    after: &str,
    limit: u32,
) -> Result<TenantPage> {
    let limit = page_limit(limit);
    let names = safety.list(TENANT_CREATED_PREFIX, after, limit).await?;
    let ids: Vec<String> = names
        .iter()
        .filter_map(|n| n.strip_prefix(TENANT_CREATED_PREFIX))
        .filter(|id| valid_tenant_id(id))
        .map(str::to_owned)
        .collect();
    let present: HashMap<String, String> =
        catalog.tenants_present(&ids).await?.into_iter().collect();
    let mut page = TenantPage {
        listed: u32::try_from(names.len()).unwrap_or(u32::MAX),
        next: next_after(&names, limit),
        ..TenantPage::default()
    };
    for id in &ids {
        let record = read_tenant_record(safety, kek, id)
            .await?
            .ok_or(BridgeError::Invalid("tenant record is missing"))?;
        if let Some(external_ref) = present.get(id) {
            if *external_ref != record.external_ref {
                page.conflicts.push(id.clone());
            }
            continue;
        }
        // Whether this insert or another wrote the row does not matter
        // here: only whose id the reference has.
        match catalog.tenant_create(&TenantRecorded { record }).await? {
            // Only this call's insert counts; a row another call wrote
            // after the lookup is fine, but no work of this one.
            Some(TenantCreate::Created(t)) if t.id == *id => page.inserted += 1,
            Some(outcome) if outcome.tenant().id == *id => {}
            _ => page.conflicts.push(id.clone()),
        }
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql::SqlCatalog;
    use crate::testkit::{MemBlobStore, TestKek, TestSql};

    /// Two references whose ids were the same: the second create finds
    /// the record of the first under the id, and neither overwrites it
    /// nor inserts a row.
    #[tokio::test]
    async fn a_record_of_another_reference_under_the_id_refuses_the_create() {
        let catalog = SqlCatalog::new(TestSql::with_schema().unwrap());
        let (safety, kek) = (MemBlobStore::new(), TestKek::new());
        let id = tenant_id_for("ws-b").unwrap();
        let first = TenantCreated {
            v: RECORD_VERSION,
            id: id.clone(),
            external_ref: "ws-a".into(),
            display_name: None,
            created_at: 1,
        };
        store_tenant(&safety, &kek, &first).await.unwrap();
        assert!(matches!(
            create_tenant(&catalog, &safety, &kek, "ws-b", None, UnixMs(2)).await,
            Err(BridgeError::Invalid("tenant id is taken"))
        ));
        assert_eq!(
            read_tenant_record(&safety, &kek, &id).await.unwrap(),
            Some(first)
        );
        assert_eq!(catalog.tenant_by_external_ref("ws-b").await.unwrap(), None);
    }

    /// A record is bound to its name: one stored under another id does
    /// not open there, and one whose body names another id is refused.
    #[tokio::test]
    async fn a_record_under_another_name_is_refused() {
        let (safety, kek) = (MemBlobStore::new(), TestKek::new());
        let id = tenant_id_for("ws-a").unwrap();
        let other = tenant_id_for("ws-c").unwrap();
        let record = TenantCreated {
            v: RECORD_VERSION,
            id: other.clone(),
            external_ref: "ws-c".into(),
            display_name: None,
            created_at: 1,
        };
        crate::recovery::write(
            &safety,
            &kek,
            &tenant_record_key(&id),
            &no_bucket(),
            &id,
            &record,
        )
        .await
        .unwrap();
        assert!(read_tenant_record(&safety, &kek, &id).await.is_err());
        // The same sealed bytes, moved to the name of the id they hold.
        let sealed = safety
            .get(&tenant_record_key(&id), None)
            .await
            .unwrap()
            .unwrap();
        let sha: [u8; 32] = Sha256::digest(&sealed).into();
        safety
            .put(
                &tenant_record_key(&other),
                sealed,
                &crate::ports::BlobMeta {
                    bucket: &no_bucket(),
                    extent: &crate::types::ExtentId::new("-"),
                    cipher_sha256: &sha,
                },
            )
            .await
            .unwrap();
        assert!(read_tenant_record(&safety, &kek, &other).await.is_err());
    }
}
