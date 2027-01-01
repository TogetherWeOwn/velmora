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

pub(crate) use crate::types::OPS_TENANT_REF;

const RECORD_VERSION: u32 = 1;
/// Domain of the tenant id derivation. Never changed: every id derived
/// so far depends on it.
const TENANT_ID_DOMAIN: &[u8] = b"velmora tenant id v1\n";

const ERR_FROZEN: &str = "catalogue is frozen";
const ERR_ID_TAKEN: BridgeError = BridgeError::Invalid("tenant id is taken");

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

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
    check_tenant_id(&id)?;
    Ok(id)
}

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

pub fn tenant_record_key(id: &str) -> String {
    format!("{TENANT_CREATED_PREFIX}{id}")
}

pub fn disable_record_key(sha256: &str) -> String {
    format!("{TOKEN_DISABLED_PREFIX}{sha256}")
}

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

pub async fn management_open<C: Catalog>(catalog: &C, maintenance: Maintenance) -> Result<bool> {
    if maintenance != Maintenance::Off {
        return Ok(false);
    }
    Ok(!catalog.restore_pending().await?)
}

pub const MAX_REPLAY_PAGE: u32 = 500;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantPage {
    pub listed: u32,
    pub opened: bool,
    pub inserted: u32,
    pub conflicts: Vec<String>,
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

pub async fn replay_disables_page<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    after: &str,
    limit: u32,
) -> Result<TenantPage> {
    let limit = page_limit(limit);
    let names = safety.list(TOKEN_DISABLED_PREFIX, after, limit).await?;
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
        page.opened = true;
        page.inserted += 1;
    }
    Ok(page)
}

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
        page.opened = true;
        if let Some(external_ref) = present.get(id) {
            if *external_ref != record.external_ref {
                page.conflicts.push(id.clone());
            }
            continue;
        }
        match catalog.tenant_create(&TenantRecorded { record }).await? {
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

    #[test]
    fn the_tenant_id_of_a_reference_is_pinned() {
        assert_eq!(tenant_id_for("ws_alpha").unwrap(), "t_933b75ef95c609cb");
    }
}
