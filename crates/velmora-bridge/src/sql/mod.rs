//! `SqlCatalog<S: Sql>`: the one `Catalog` implementation (DESIGN §A.11).
//!
//! A trait impl cannot be split across files, so this module holds the
//! whole `impl Catalog` and forwards each method to a free function in the
//! submodule that owns it. Each submodule belongs to one lane:
//!
//! | module | methods |
//! |---|---|
//! | `auth` | buckets, access keys, grants |
//! | `objects` | live object, commit, copy, delete, list, admin status, safety CAS |
//! | `uploads` | multipart (guarded batches, receipt) |
//! | `outbox` | leases, article plan, verification, release, dispatcher reads |
//! | `gc` | due rows, begin, done |
//! | `permits` | provider connection slots, pool-shared limits |
//! | `health` | provider load, failures and cooldown |
//! | `intents` | slices of a multi-extent write: record, publish guard, fence, sweep |
//! | `recovery` | tombstone-ordered delete, upload extent rows |
//! | `replan` | the replacement plan of a scrub repair |
//! | `replay` | recovery replay: extents, article plans, publication |
//!
//! An extent is in service while a live generation references it through
//! `generation_extents`, or a part of an open upload names it. A copy adds
//! such a reference, so every statement that retires a generation, queues
//! or runs garbage collection, or decides a release asks that question
//! (`live_ref!`, `part_ref!`) instead of looking at the one generation the
//! extent was first written for.

/// True while a live generation references the extent `$x` (an SQL
/// expression). With `except`, references from that generation do not
/// count: it is the one being retired.
macro_rules! live_ref {
    ($x:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM generation_extents lr \
               JOIN generations lg ON lg.id = lr.generation_id \
              WHERE lr.extent_id = ",
            $x,
            " AND lg.state = 'live')"
        )
    };
    ($x:literal, except $g:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM generation_extents lr \
               JOIN generations lg ON lg.id = lr.generation_id \
              WHERE lr.extent_id = ",
            $x,
            " AND lg.state = 'live' AND lg.id <> ",
            $g,
            ")"
        )
    };
}

macro_rules! part_ref {
    ($x:literal) => {
        concat!(
            "(EXISTS (SELECT 1 FROM upload_parts pr JOIN uploads pu ON pu.id = pr.upload_id \
              WHERE pr.extent_id = ",
            $x,
            " AND pu.state = 'open') \
             OR EXISTS (SELECT 1 FROM upload_part_extents px \
              JOIN uploads pu ON pu.id = px.upload_id WHERE px.extent_id = ",
            $x,
            " AND pu.state = 'open'))"
        )
    };
}

mod auth;
mod cors;
mod gc;
mod gc_full;
mod generation_delete;
mod health;
mod hot;
mod hotctl;
#[cfg(feature = "tenancy-catalogue")]
mod idem;
mod intents;
#[cfg(feature = "tenancy-catalogue")]
pub(crate) mod mgmt;
#[cfg(feature = "tenancy-catalogue")]
pub(crate) mod mgmt_keys;
#[cfg(feature = "tenancy-catalogue")]
mod mgmt_objects;
mod objects;
mod outbox;
mod permits;
mod publish;
mod read;
mod reassign;
mod recovery;
mod replan;
mod replay;
mod scrub;
#[cfg(feature = "tenancy-catalogue")]
mod tenancy;
mod uploads;
pub mod usage;
mod versioning;

pub(crate) use health::LOGIN_REFUSED_COOLDOWN_MAX_MS;
pub const HOT_EVICT_WINDOWS: [&str; 4] = [
    hot::EVICT_WINDOW_SCRUB,
    hot::EVICT_WINDOW_SCRUB_AFTER,
    hot::EVICT_WINDOW_SCRUB_PG,
    hot::EVICT_WINDOW_SCRUB_AFTER_PG,
];
pub const HOT_INDEX_ONLY: [(&str, &str); 4] = [
    hot::INDEX_ONLY[0],
    hot::INDEX_ONLY[1],
    hot::INDEX_ONLY[2],
    (hotctl::HOT_SHAPE, "extents_evictable"),
];
pub use outbox::{BURY_EXHAUSTED, EXHAUSTED_INDEX_ATTEMPTS};
#[doc(hidden)]
pub const READ_LOOKUP_STATEMENTS: [&str; 4] = [
    read::READ_LOOKUP,
    read::READ_LOOKUP_PG,
    read::READ_LOOKUP_VERSIONED,
    read::READ_LOOKUP_VERSIONED_PG,
];
#[doc(hidden)]
pub use reassign::statements_for_plan_check as reassign_statements;

use std::cell::Cell;
use std::rc::Rc;

use crate::gate::PermitGate;
use crate::plan::{PackReport, StoredPlan};
use crate::ports::{
    Catalog, DeleteView, GrantPut, Guard, KeyHead, Lease, Permit, PermitClass, PublishOutcome, Sql,
    SqlValue, UploadTarget, VerifyRecord,
};
use crate::recovery::Recorded;
use crate::replan::{PlanForm, ReplanCut, ReplanFacts, ReplanMove};
use crate::replay::{
    HeldExtent, ReplayExtent, ReplayMark, ReplayProbe, ReplayPublish, RestoreProgress,
};
use crate::types::{
    AccessKeyRow, AccessKeySummary, ArticleRow, BackboneStatus, BridgeError, Bucket, BucketId,
    CommitGeneration, CompleteUpload, CompleteUploadParts, CopyGeneration, DueRow, EvictCandidate,
    ExtentId, ExtentPlacement, ExtentRow, FailClass, GcRow, GcStep, GenerationId, GenerationRow,
    HotStats, IntentFence, IntentStats, JobExtent, ListEntry, ListPage, ListQuery, ObjectStatus,
    OpenUpload, OutboxStage, OutboxStats, PartExtent, Perm, Precondition, ProviderConfig,
    ProviderFault, ProviderLoad, Result, SafetyState, UnixMs, UploadListQuery, UploadPartRow,
    UploadRow, VerificationRow, VerifyEscalation, WriteId,
};
use crate::types::{
    BucketUsage, RecountState, RecountStep, UsageCounters, UsageRecount, UsageSnapshot,
};
use crate::types::{GenerationDelete, GenerationDeleteState};
use crate::types::{
    ListedVersion, ObjectHead, ObjectVersion, VersionDeleted, VersionQuery, VersionRef,
    VersionStamp, VersioningStatus,
};
use crate::types::{Resend, UploadState};

const GUARD_SELFTEST_KEY: &str = "guard_selftest_marker";

/// Says that a publication batch failed its guard and wrote nothing.
/// The field is private to this module: only the catalogue code in it
/// can make one, and [`Recorded::refused`] asks for it, so no other code
/// in the crate can turn the proof of a record into the one that
/// deletes it.
pub(crate) struct GuardRefused(());

#[doc(hidden)]
pub fn scrub_range_queries(dialect: crate::ports::Dialect) -> [&'static str; 7] {
    scrub::range_queries(dialect)
}

// W1 already serializes this batch with the previous catalogue writer.
// The quota sees each bucket counter after this batch's net change.
// Read at most 101 buckets, even for a tenant created before quotas.
const CHECK_CUSTOMER_QUOTA: &str = "WITH usage AS (
    SELECT totals.buckets, totals.stored
    FROM buckets b JOIN tenants t ON t.id = b.owner
    CROSS JOIN LATERAL (
        SELECT count(*) AS buckets, coalesce(sum(CASE WHEN ?2::bigint IS NOT NULL THEN
            (SELECT u.live_bytes FROM usage_buckets u WHERE u.kind = 1 AND u.bucket_id = owned.id)
        END), 0) AS stored
        FROM (SELECT id FROM buckets WHERE owner = t.id ORDER BY name LIMIT 101) owned
    ) totals
    WHERE b.id = ?1 AND t.external_ref <> ?3
      AND (?4::bigint IS NULL OR t.created_at_ms >= ?4)
), refusal AS (
    SELECT CASE
        WHEN buckets > 100 THEN 1
        WHEN ?2::bigint IS NULL THEN NULL
        WHEN NOT EXISTS (SELECT 1 FROM usage_global WHERE id = 1 AND all_g = 1) THEN 3
        WHEN stored > ?2 THEN 2
    END AS reason FROM usage
)
INSERT INTO tx_customer_quota(reason) SELECT reason FROM refusal WHERE reason IS NOT NULL";

struct CustomerQuotas {
    storage_limit: i64,
    tenant_created_since: Option<UnixMs>,
}

pub struct SqlCatalog<S: Sql> {
    pub sql: S,
    gate: Option<Rc<dyn PermitGate>>,
    nudged: Cell<i64>,
    cors_enabled: bool,
    cors_cache: cors::Cache,
    versioning_puts: bool,
    customer_quotas: Option<CustomerQuotas>,
}

impl<S: Sql> SqlCatalog<S> {
    pub fn enable_bucket_cors(&mut self) -> Result<()> {
        if !self.sql.supports_bucket_cors() {
            return Err(BridgeError::Sql(
                "bucket CORS requires PostgreSQL outside local tests".into(),
            ));
        }
        self.cors_enabled = true;
        Ok(())
    }

    /// Serve PutBucketVersioning (`BUCKET_VERSIONING=on`). Everything else
    /// about versioning follows the catalogue's `bucket_versioning` rows
    /// whether or not this is on: a Worker with it off still keeps the
    /// versions of a bucket configured by another, so the first row can
    /// only appear once a release that understands versioning serves.
    pub fn enable_bucket_versioning(&mut self) -> Result<()> {
        if !self.sql.supports_bucket_versioning() {
            return Err(BridgeError::Sql(
                "bucket versioning requires PostgreSQL outside local tests".into(),
            ));
        }
        self.versioning_puts = true;
        Ok(())
    }

    /// Enable quotas with the usage meter's byte allocation, optionally for
    /// tenants created at or after the given time.
    pub fn enable_customer_quotas(
        &mut self,
        storage_limit: u64,
        tenant_created_since: Option<UnixMs>,
    ) -> Result<()> {
        let Some(storage_limit) = i64::try_from(storage_limit).ok().filter(|limit| *limit > 0)
        else {
            return Err(BridgeError::Invalid("invalid customer storage limit"));
        };
        if self.sql.dialect() != crate::ports::Dialect::Postgres {
            return Err(BridgeError::Invalid("customer quotas require PostgreSQL"));
        }
        self.customer_quotas = Some(CustomerQuotas {
            storage_limit,
            tenant_created_since,
        });
        Ok(())
    }

    fn customer_quota_guard(
        &self,
        bucket: &BucketId,
        create_bucket: bool,
    ) -> Option<objects::Stmt> {
        self.customer_quotas.as_ref().map(|quotas| {
            let allocation = if create_bucket {
                SqlValue::Null
            } else {
                SqlValue::Int(quotas.storage_limit)
            };
            (
                CHECK_CUSTOMER_QUOTA,
                vec![
                    SqlValue::Text(bucket.to_string()),
                    allocation,
                    SqlValue::Text(crate::types::OPS_TENANT_REF.into()),
                    quotas
                        .tenant_created_since
                        .map_or(SqlValue::Null, |since| SqlValue::Int(since.0)),
                ],
            )
        })
    }

    pub fn new(sql: S) -> Self {
        SqlCatalog {
            sql,
            gate: None,
            nudged: Cell::new(0),
            cors_enabled: false,
            cors_cache: cors::Cache::default(),
            versioning_puts: false,
            customer_quotas: None,
        }
    }

    pub fn with_gate(sql: S, gate: Rc<dyn PermitGate>) -> Self {
        SqlCatalog {
            sql,
            gate: Some(gate),
            nudged: Cell::new(0),
            cors_enabled: false,
            cors_cache: cors::Cache::default(),
            versioning_puts: false,
            customer_quotas: None,
        }
    }

    fn active_gate(&self) -> Option<&dyn PermitGate> {
        self.gate.as_deref().filter(|g| g.active())
    }

    /// The gate a permit of `class` is the business of. A drill's slots
    /// (`drill_conns`) are never a gate's: they are rows under a name of
    /// their own that no gate seizes, and a gate asked for one would
    /// hand out a slot of the provider's `max_conns`, which a drill
    /// must not take from reads and jobs.
    fn gate_of(&self, class: PermitClass) -> Option<&dyn PermitGate> {
        self.active_gate().filter(|_| class != PermitClass::Drill)
    }
}

impl<S: Sql> Catalog for SqlCatalog<S> {
    async fn with_read_connection<T>(&self, work: impl std::future::Future<Output = T>) -> T {
        self.sql.with_read_connection(work).await
    }

    fn multipart_sha256_enabled(&self) -> bool {
        self.sql.supports_multipart_sha256()
    }

    fn bucket_versioning_enabled(&self) -> bool {
        self.sql.supports_bucket_versioning()
    }
    fn bucket_versioning_puts(&self) -> bool {
        self.versioning_puts && self.sql.supports_bucket_versioning()
    }
    async fn bucket_versioning(&self, bucket: &BucketId) -> Result<Option<VersioningStatus>> {
        versioning::status(self, bucket).await
    }
    async fn set_bucket_versioning(
        &self,
        bucket: &Bucket,
        status: VersioningStatus,
        now: UnixMs,
    ) -> Result<Guard<()>> {
        versioning::set_status(self, bucket, status, now).await
    }
    async fn object_head(&self, bucket: &BucketId, key: &str) -> Result<ObjectHead> {
        versioning::object_head(self, bucket, key).await
    }
    async fn object_version(
        &self,
        bucket: &BucketId,
        key: &str,
        v: &VersionRef,
    ) -> Result<Option<ObjectVersion>> {
        versioning::object_version(self, bucket, key, v).await
    }
    async fn generation_stamp(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
    ) -> Result<VersionStamp> {
        versioning::generation_stamp(self, bucket, generation).await
    }
    async fn put_delete_marker(
        &self,
        bucket: &BucketId,
        key: &str,
        marker: &GenerationId,
        now: UnixMs,
    ) -> Result<Guard<VersionStamp>> {
        versioning::put_marker(self, bucket, key, marker, now).await
    }
    async fn delete_version(
        &self,
        bucket: &BucketId,
        key: &str,
        v: &VersionRef,
        now: UnixMs,
    ) -> Result<Guard<VersionDeleted>> {
        versioning::delete_version(self, bucket, key, v, now).await
    }
    async fn list_versions(
        &self,
        bucket: &BucketId,
        q: &VersionQuery,
    ) -> Result<Vec<ListedVersion>> {
        versioning::list_versions(self, bucket, q).await
    }

    fn is_frozen(&self) -> bool {
        self.sql.is_frozen()
    }

    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_create(
        &self,
        recorded: &crate::tenancy::TenantRecorded,
    ) -> Result<Option<crate::types::TenantCreate>> {
        tenancy::tenant_create(self, recorded).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_get(&self, id: &str) -> Result<Option<crate::types::Tenant>> {
        tenancy::tenant_get(self, id).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn smoke_tenant_get(&self, id: &str) -> Result<Option<crate::types::Tenant>> {
        tenancy::smoke_tenant_get(self, id).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenant_by_external_ref(
        &self,
        external_ref: &str,
    ) -> Result<Option<crate::types::Tenant>> {
        tenancy::tenant_by_external_ref(self, external_ref).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn buckets_by_owner(
        &self,
        owner: &str,
        after_name: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Bucket>> {
        tenancy::buckets_by_owner(self, owner, after_name, limit).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_row_exists(&self, sha256: &str) -> Result<bool> {
        tenancy::mgmt_token_row_exists(self, sha256).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_rows_present(&self, sha256s: &[String]) -> Result<Vec<String>> {
        tenancy::mgmt_token_rows_present(self, sha256s).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn tenants_present(&self, ids: &[String]) -> Result<Vec<(String, String)>> {
        tenancy::tenants_present(self, ids).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn mgmt_token_disable(&self, recorded: &crate::tenancy::DisableRecorded) -> Result<()> {
        tenancy::mgmt_token_disable(self, recorded).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_find(&self, scope: &crate::idem::Scope) -> Result<Option<crate::idem::IdemRow>> {
        idem::idem_find(self, scope).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn create_once(
        &self,
        once: &crate::idem::Once,
        effect: crate::idem::Effect,
    ) -> Result<crate::idem::OnceOutcome> {
        idem::create_once(self, once, effect).await
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn bucket_create_once(
        &self,
        once: &crate::idem::Once,
        bucket: &Bucket,
    ) -> Result<crate::idem::OnceOutcome> {
        let result = idem::create_once(self, once, idem::bucket_effect(self, bucket)).await;
        if self.cors_enabled {
            self.cors_cache.invalidate(&bucket.name);
        }
        result
    }
    #[cfg(feature = "tenancy-catalogue")]
    async fn idem_sweep(&self, limit: u32) -> Result<u64> {
        idem::idem_sweep(self, limit).await
    }

    async fn create_bucket(&self, b: &Bucket) -> Result<Guard<()>> {
        let result = auth::create_bucket(self, b).await;
        if self.cors_enabled {
            self.cors_cache.invalidate(&b.name);
        }
        result
    }
    async fn create_access_key(&self, k: &AccessKeyRow) -> Result<()> {
        auth::create_access_key(self, k).await
    }
    async fn put_grant(&self, akid: &str, bucket: &BucketId, perm: Perm) -> Result<()> {
        auth::put_grant(self, akid, bucket, perm).await
    }
    async fn put_grant_if_present(
        &self,
        akid: &str,
        bucket: &BucketId,
        perm: Perm,
    ) -> Result<GrantPut> {
        auth::put_grant_if_present(self, akid, bucket, perm).await
    }
    async fn bucket_in_use(&self, bucket: &BucketId) -> Result<bool> {
        auth::bucket_in_use(self, bucket).await
    }
    async fn delete_bucket(&self, bucket: &Bucket) -> Result<Guard<()>> {
        let result = auth::delete_bucket(self, bucket).await;
        if self.cors_enabled {
            self.cors_cache.invalidate(&bucket.name);
        }
        result
    }
    fn bucket_cors_enabled(&self) -> bool {
        self.cors_enabled
    }
    async fn bucket_cors(&self, id: &BucketId) -> Result<Option<String>> {
        cors::document(self, id.as_str()).await
    }
    async fn cached_bucket_cors(
        &self,
        name: &str,
        now: UnixMs,
    ) -> Result<Option<Rc<velmora_s3_proto::mutation::CorsConfiguration>>> {
        cors::cached(self, name, now).await
    }
    async fn set_bucket_cors(
        &self,
        bucket: &Bucket,
        doc_and_rules: Option<(&str, usize)>,
        now: UnixMs,
    ) -> Result<Guard<()>> {
        let result = cors::set(self, bucket, doc_and_rules, now).await;
        self.cors_cache.invalidate(&bucket.name);
        result
    }
    async fn bucket_by_name(&self, name: &str) -> Result<Option<Bucket>> {
        auth::bucket_by_name(self, name).await
    }
    async fn buckets_for(&self, akid: &str) -> Result<Vec<Bucket>> {
        auth::buckets_for(self, akid).await
    }
    async fn access_key(&self, akid: &str) -> Result<Option<AccessKeyRow>> {
        auth::access_key(self, akid).await
    }
    async fn grant(&self, akid: &str, bucket: &BucketId) -> Result<Option<Perm>> {
        auth::grant(self, akid, bucket).await
    }
    async fn authority(&self, akid: &str, bucket: &str) -> Result<crate::ports::Authority> {
        auth::authority(self, akid, bucket).await
    }
    async fn part_authority(
        &self,
        akid: &str,
        bucket: &str,
        key: &str,
        id: &crate::types::UploadId,
    ) -> Result<(crate::ports::Authority, crate::ports::StatusRead)> {
        auth::part_authority(self, akid, bucket, key, id).await
    }
    async fn read_lookup(
        &self,
        akid: &str,
        bucket: &str,
        q: &crate::ports::ReadQuery<'_>,
    ) -> Result<crate::ports::ReadLookup> {
        read::read_lookup(self, akid, bucket, q).await
    }
    async fn pinned_read(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Option<(Bucket, GenerationRow, Vec<crate::ports::ReadExtent>)>> {
        read::pinned_read(self, bucket, generation, start, end).await
    }
    async fn access_key_exists(&self, akid: &str) -> Result<bool> {
        auth::access_key_exists(self, akid).await
    }
    async fn list_access_keys(&self, after: &str, limit: u32) -> Result<Vec<AccessKeySummary>> {
        auth::list_access_keys(self, after, limit).await
    }
    async fn delete_access_keys(&self, akids: &[String], now: UnixMs) -> Result<u64> {
        auth::delete_access_keys(self, akids, now).await
    }

    async fn access_key_owner(&self, akid: &str) -> Result<Option<crate::ports::KeyOwnership>> {
        reassign::access_key_owner(self, akid).await
    }
    async fn owner_change_seq(&self) -> Result<i64> {
        reassign::owner_change_seq(self).await
    }
    async fn assign_owner(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        stamp: Option<u64>,
    ) -> Result<Guard<()>> {
        reassign::assign_owner(self, change, stamp).await
    }
    async fn owner_change_register(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        now: UnixMs,
    ) -> Result<()> {
        reassign::owner_change_register(self, change, now).await
    }
    async fn owner_change_settle(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
        now: UnixMs,
        stamp: Option<u64>,
    ) -> Result<Option<bool>> {
        reassign::owner_change_settle(self, change, now, stamp).await
    }
    async fn owner_change_logged(
        &self,
        change: &crate::reassign::OwnerChangeRecorded,
    ) -> Result<bool> {
        reassign::owner_change_logged(self, change).await
    }
    async fn owner_change_voids(&self, after: &str, limit: u32) -> Result<Vec<(String, UnixMs)>> {
        reassign::owner_change_voids(self, after, limit).await
    }
    async fn owner_change_void_done(&self, name: &str) -> Result<()> {
        reassign::owner_change_void_done(self, name).await
    }
    async fn owner_change_forget(&self, name: &str, stamp: Option<u64>) -> Result<()> {
        reassign::owner_change_forget(self, name, stamp).await
    }
    async fn replay_owner_change(
        &self,
        run: UnixMs,
        change: &crate::reassign::OwnerChangeRecorded,
    ) -> Result<bool> {
        reassign::replay_owner_change(self, run, change).await
    }

    async fn live_object(
        &self,
        bucket: &BucketId,
        key: &str,
    ) -> Result<Option<(GenerationRow, Vec<ExtentRow>)>> {
        objects::live_object(self, bucket, key).await
    }
    async fn live_generation(&self, bucket: &BucketId, key: &str) -> Result<Option<GenerationRow>> {
        objects::live_generation(self, bucket, key).await
    }
    async fn generation_by_id(
        &self,
        bucket: &BucketId,
        generation: &GenerationId,
    ) -> Result<Option<(Bucket, GenerationRow)>> {
        objects::generation_by_id(self, bucket, generation).await
    }
    async fn extents_in(
        &self,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Vec<ExtentRow>> {
        let placed = objects::extents_in(self, generation, start, end).await?;
        Ok(placed.into_iter().map(|extent| extent.row).collect())
    }
    async fn extents_to_serve(
        &self,
        generation: &GenerationId,
        start: u64,
        end: u64,
    ) -> Result<Vec<crate::ports::ReadExtent>> {
        objects::extents_in(self, generation, start, end).await
    }
    async fn commit_generation(
        &self,
        c: &CommitGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome> {
        objects::commit_generation(self, c, None, condition, record)
            .await
            .map(|(outcome, _)| outcome)
    }
    async fn commit_sliced(
        &self,
        c: &CommitGeneration,
        write: &WriteId,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome> {
        objects::commit_generation(self, c, Some(write), condition, record)
            .await
            .map(|(outcome, _)| outcome)
    }
    async fn commit_generation_stamped(
        &self,
        c: &CommitGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        objects::commit_generation(self, c, None, condition, record).await
    }
    async fn commit_sliced_stamped(
        &self,
        c: &CommitGeneration,
        write: &WriteId,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        objects::commit_generation(self, c, Some(write), condition, record).await
    }
    async fn open_intents(
        &self,
        write: &WriteId,
        extents: &[ExtentId],
        now: UnixMs,
    ) -> Result<Guard<()>> {
        intents::open_intents(self, write, extents, now).await
    }
    async fn intents_generation(
        &self,
        write: &WriteId,
        generation: &GenerationId,
        slices: usize,
    ) -> Result<Guard<()>> {
        intents::intents_generation(self, write, generation, slices).await
    }
    async fn abandon_intents(&self, write: &WriteId) -> Result<()> {
        intents::abandon_intents(self, write).await
    }
    async fn due_intents(&self, open_before: UnixMs, limit: u32) -> Result<Vec<WriteId>> {
        intents::due_intents(self, open_before, limit).await
    }
    async fn fence_intents(
        &self,
        write: &WriteId,
        open_before: UnixMs,
        stamp: Option<u64>,
    ) -> Result<IntentFence> {
        intents::fence_intents(self, write, open_before, stamp).await
    }
    async fn hold_intent_fence(
        &self,
        write: &WriteId,
        slices: usize,
        stamp: Option<u64>,
    ) -> Result<bool> {
        intents::hold_intent_fence(self, write, slices, stamp).await
    }
    async fn keep_intents(&self, write: &WriteId) -> Result<()> {
        intents::keep_intents(self, write).await
    }
    async fn drop_intents(&self, write: &WriteId) -> Result<()> {
        intents::drop_intents(self, write).await
    }
    async fn intent_stats(&self, open_before: UnixMs) -> Result<IntentStats> {
        intents::intent_stats(self, open_before).await
    }
    async fn newest_id(&self, bucket: &BucketId, key: &str) -> Result<Option<GenerationId>> {
        objects::newest_id(self, bucket, key).await
    }
    async fn delete_view(&self, bucket: &BucketId, key: &str) -> Result<DeleteView> {
        objects::delete_view(self, bucket, key).await
    }
    async fn raise_floor(
        &self,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
        generation: bool,
    ) -> Result<()> {
        // A record writer asks. Without the bucket there is no floor to
        // hold the record's id, and no record may be stored.
        match objects::raise_floor(self, bucket, key, id, generation).await? {
            0 => Err(BridgeError::Invalid("the bucket of the key does not exist")),
            _ => Ok(()),
        }
    }
    async fn settle_floor(&self, bucket: &BucketId, key: &str, id: &GenerationId) -> Result<()> {
        objects::settle_floor(self, bucket, key, id).await
    }
    async fn unpublished_floor(
        &self,
        bucket: &BucketId,
        key: &str,
    ) -> Result<Option<GenerationId>> {
        objects::unpublished_floor(self, bucket, key).await
    }
    async fn copy_generation(
        &self,
        c: &CopyGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome> {
        objects::copy_generation(self, c, condition, record, false)
            .await
            .map(|(outcome, _)| outcome)
    }
    async fn copy_generation_stamped(
        &self,
        c: &CopyGeneration,
        condition: Option<&Precondition>,
        record: Recorded,
        source_version: bool,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        objects::copy_generation(self, c, condition, record, source_version).await
    }
    async fn delete_object_before(
        &self,
        bucket: &BucketId,
        key: &str,
        before: &GenerationId,
        now: UnixMs,
    ) -> Result<bool> {
        recovery::delete_object_before(self, bucket, key, before, None, now, None).await
    }
    async fn delete_object_if(
        &self,
        bucket: &BucketId,
        key: &str,
        before: &GenerationId,
        condition: &Precondition,
        now: UnixMs,
    ) -> Result<bool> {
        recovery::delete_object_before(self, bucket, key, before, Some(condition), now, None).await
    }
    fn generation_deletes_enabled(&self) -> bool {
        generation_delete::enabled(self)
    }
    async fn generation_delete_state(
        &self,
        delete: &GenerationDelete,
    ) -> Result<GenerationDeleteState> {
        generation_delete::state(self, delete).await
    }
    async fn delete_generation(
        &self,
        delete: &GenerationDelete,
        before: &GenerationId,
        now: UnixMs,
    ) -> Result<bool> {
        generation_delete::delete(self, delete, before, now).await
    }
    async fn owe_tombstone(
        &self,
        delete: &GenerationDelete,
        owed: &GenerationId,
        next: &GenerationId,
    ) -> Result<bool> {
        generation_delete::owe(self, delete, owed, next).await
    }
    async fn key_heads(&self, bucket: &BucketId, keys: &[&str]) -> Result<Vec<KeyHead>> {
        objects::key_heads(self, bucket, keys).await
    }
    async fn raise_floors(&self, bucket: &BucketId, ids: &[(&str, &GenerationId)]) -> Result<()> {
        // As `raise_floor`: without the bucket no record may be stored.
        match objects::raise_floors(self, bucket, ids).await? {
            true => Ok(()),
            false => Err(BridgeError::Invalid("the bucket of the key does not exist")),
        }
    }
    async fn settle_floors(&self, bucket: &BucketId, ids: &[(&str, &GenerationId)]) -> Result<()> {
        objects::settle_floors(self, bucket, ids).await
    }
    async fn delete_objects_before(
        &self,
        bucket: &BucketId,
        deletes: &[(&str, &GenerationId, UnixMs)],
    ) -> Result<bool> {
        recovery::delete_objects_before(self, bucket, deletes).await
    }
    async fn replay_tombstone(
        &self,
        run: UnixMs,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
        deleted_at: UnixMs,
        now: UnixMs,
    ) -> Result<bool> {
        let floor = vec![
            objects::raise_floor_stmt(self.sql.dialect(), bucket, key, id, false),
            objects::settle_floor_stmt(bucket, key, id),
        ];
        replay::replay_batch(self, run, floor).await?;
        // On a bucket with versioning configured (a restored branch) the
        // tombstone is the delete marker it was written for.
        if versioning::status(self, bucket).await?.is_some() {
            return versioning::replay_marker(self, run, bucket, key, (id, deleted_at), now).await;
        }
        recovery::delete_object_before(self, bucket, key, id, None, now, Some(run)).await
    }
    async fn list(&self, bucket: &BucketId, q: &ListQuery) -> Result<ListPage> {
        objects::list(self, bucket, q).await
    }
    async fn list_heads(&self, bucket: &BucketId, q: &ListQuery) -> Result<Vec<ListEntry>> {
        objects::list_heads(self, bucket, q).await
    }
    async fn object_status(&self, bucket: &BucketId, key: &str) -> Result<Option<ObjectStatus>> {
        objects::object_status(self, bucket, key).await
    }
    async fn set_safety_state(
        &self,
        extent: &ExtentId,
        from: SafetyState,
        to: SafetyState,
    ) -> Result<bool> {
        objects::set_safety_state(self, extent, from, to).await
    }

    async fn create_upload(&self, u: &UploadRow) -> Result<()> {
        uploads::create_upload(self, u).await
    }
    async fn upload(
        &self,
        t: &UploadTarget<'_>,
    ) -> Result<Option<(UploadRow, Vec<UploadPartRow>)>> {
        uploads::upload(self, t).await
    }
    async fn upload_row(&self, t: &UploadTarget<'_>) -> Result<Option<UploadRow>> {
        uploads::upload_row(self, t).await
    }
    async fn upload_parts(&self, id: &crate::types::UploadId) -> Result<Vec<UploadPartRow>> {
        uploads::upload_parts(self, id).await
    }
    async fn upload_status(&self, t: &UploadTarget<'_>) -> Result<Option<(UploadState, bool)>> {
        uploads::upload_status(self, t).await
    }
    async fn list_uploads(
        &self,
        bucket: &BucketId,
        q: &UploadListQuery,
    ) -> Result<Vec<OpenUpload>> {
        uploads::list_uploads(self, bucket, q).await
    }
    async fn put_upload_part(
        &self,
        t: &UploadTarget<'_>,
        part: &UploadPartRow,
        extent: &ExtentRow,
        now: UnixMs,
    ) -> Result<Guard<()>> {
        uploads::put_upload_part(self, t, part, extent, now).await
    }
    async fn put_upload_part_sliced(
        &self,
        t: &UploadTarget<'_>,
        part: &UploadPartRow,
        extents: &[ExtentRow],
        write: &WriteId,
        now: UnixMs,
    ) -> Result<Guard<()>> {
        uploads::put_upload_part_sliced(self, t, part, extents, write, now).await
    }
    async fn complete_upload(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome> {
        uploads::complete_upload(self, t, revision, digest, c.into(), condition, record)
            .await
            .map(|(outcome, _)| outcome)
    }
    async fn complete_upload_stamped(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUpload,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        uploads::complete_upload(self, t, revision, digest, c.into(), condition, record).await
    }
    async fn complete_upload_parts_stamped(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUploadParts,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<(PublishOutcome, VersionStamp)> {
        uploads::complete_upload(self, t, revision, digest, c.into(), condition, record).await
    }
    async fn complete_upload_parts(
        &self,
        t: &UploadTarget<'_>,
        revision: u64,
        digest: &[u8; 32],
        c: &CompleteUploadParts,
        condition: Option<&Precondition>,
        record: Recorded,
    ) -> Result<PublishOutcome> {
        uploads::complete_upload(self, t, revision, digest, c.into(), condition, record)
            .await
            .map(|(outcome, _)| outcome)
    }
    async fn upload_extents(&self, t: &UploadTarget<'_>, limit: u32) -> Result<Vec<PartExtent>> {
        recovery::upload_extents(self, t, limit, None).await
    }
    async fn upload_extents_between(
        &self,
        t: &UploadTarget<'_>,
        first: u16,
        last: u16,
        limit: u32,
    ) -> Result<Vec<PartExtent>> {
        recovery::upload_extents(self, t, limit, Some((first, last))).await
    }
    async fn upload_extents_held(
        &self,
        upload: &crate::types::UploadId,
        except: u16,
    ) -> Result<u64> {
        uploads::extents_held(self, upload, except).await
    }
    async fn abort_upload(&self, t: &UploadTarget<'_>, now: UnixMs) -> Result<Guard<()>> {
        uploads::abort_upload(self, t, now).await
    }

    async fn claim(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
        stage: OutboxStage,
        owner: &str,
        now: UnixMs,
    ) -> Result<Option<Lease>> {
        outbox::claim(self, extent, generation, stage, owner, now).await
    }
    async fn renew(&self, l: &Lease, now: UnixMs) -> Result<bool> {
        outbox::renew(self, l, now).await
    }
    async fn advance(
        &self,
        l: &Lease,
        to: OutboxStage,
        next_at: UnixMs,
        now: UnixMs,
    ) -> Result<bool> {
        outbox::advance(self, l, to, next_at, now).await
    }
    async fn fail(
        &self,
        l: &Lease,
        class: FailClass,
        next_at: UnixMs,
        now: UnixMs,
    ) -> Result<bool> {
        outbox::fail(self, l, class, next_at, now).await
    }
    async fn set_cursor(&self, l: &Lease, cursor: u32, now: UnixMs) -> Result<bool> {
        outbox::set_cursor(self, l, cursor, now).await
    }
    async fn defer(&self, l: &Lease, next_at: UnixMs, now: UnixMs) -> Result<bool> {
        outbox::defer(self, l, next_at, now).await
    }
    async fn defer_at(&self, l: &Lease, cursor: u32, next_at: UnixMs, now: UnixMs) -> Result<bool> {
        outbox::defer_at(self, l, cursor, next_at, now).await
    }
    async fn job_extent(
        &self,
        extent: &ExtentId,
        generation: &GenerationId,
    ) -> Result<Option<JobExtent>> {
        outbox::job_extent(self, extent, generation).await
    }
    async fn plan_articles(
        &self,
        l: &Lease,
        rows: &[ArticleRow],
    ) -> Result<Option<Vec<ArticleRow>>> {
        outbox::plan_articles(self, l, rows).await
    }
    async fn plan_packed(
        &self,
        l: &Lease,
        cipher_size: u64,
        plan: &[u8],
        parity: Option<&[u8]>,
    ) -> Result<Option<StoredPlan>> {
        outbox::plan_packed(self, l, cipher_size, plan, parity).await
    }
    async fn articles(&self, extent: &ExtentId) -> Result<Vec<ArticleRow>> {
        Ok(outbox::stored_plan(self, extent).await?.rows)
    }
    async fn stored_plan(&self, extent: &ExtentId) -> Result<StoredPlan> {
        outbox::stored_plan(self, extent).await
    }
    async fn mark_posted(&self, l: &Lease, idx: u32, provider: &str, now: UnixMs) -> Result<bool> {
        outbox::mark_posted(self, l, idx, provider, now).await
    }
    async fn mark_posted_many(
        &self,
        l: &Lease,
        posted: &[(u32, &str)],
        now: UnixMs,
    ) -> Result<bool> {
        outbox::mark_posted_many(self, l, posted, now).await
    }
    async fn mark_reposted_many(&self, l: &Lease, idxs: &[u32], now: UnixMs) -> Result<bool> {
        outbox::mark_reposted_many(self, l, idxs, now).await
    }
    async fn renew_all(
        &self,
        l: &Lease,
        permits: &[Permit],
        now: UnixMs,
    ) -> Result<(bool, Vec<bool>)> {
        debug_assert!(permits.iter().all(|p| p.class != PermitClass::Drill));
        match self.active_gate() {
            Some(gate) => {
                let (lease, held) =
                    futures_util::future::join(outbox::renew(self, l, now), gate.renew(permits))
                        .await;
                Ok((lease?, held?))
            }
            None => outbox::renew_all(self, l, permits, now).await,
        }
    }
    async fn record_verification(&self, l: &Lease, v: &VerificationRow) -> Result<VerifyRecord> {
        outbox::record_verification(self, l, v).await
    }
    async fn backbone_status(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>> {
        outbox::backbone_status(self, extent).await
    }
    async fn body_checks(&self, extent: &ExtentId) -> Result<Vec<BackboneStatus>> {
        outbox::body_checks(self, extent).await
    }
    async fn begin_release(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
    ) -> Result<Guard<()>> {
        outbox::begin_release(self, l, required, counting, evidence_json, now, None, false).await
    }
    async fn begin_release_light(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        need_full: bool,
    ) -> Result<Guard<()>> {
        outbox::begin_release(
            self,
            l,
            required,
            counting,
            evidence_json,
            now,
            Some(need_full),
            false,
        )
        .await
    }
    async fn release_at_verify(
        &self,
        l: &Lease,
        required: u32,
        counting: &[String],
        evidence_json: &str,
        now: UnixMs,
        light: Option<bool>,
    ) -> Result<Guard<()>> {
        outbox::begin_release(self, l, required, counting, evidence_json, now, light, true).await
    }
    async fn escalate_verify(&self, e: &VerifyEscalation, plan_rev: u32) -> Result<()> {
        outbox::escalate_verify(self, e, plan_rev).await
    }
    async fn verify_raised(
        &self,
        extent: &ExtentId,
        backbone: &str,
        plan_rev: u32,
    ) -> Result<bool> {
        outbox::verify_raised(self, extent, backbone, plan_rev).await
    }
    async fn verify_escalations(&self, now: UnixMs) -> Result<Vec<VerifyEscalation>> {
        outbox::verify_escalations(self, now).await
    }
    async fn finish_release(&self, l: &Lease, now: UnixMs) -> Result<bool> {
        outbox::finish_release(self, l, now).await
    }
    async fn reopen_release(&self, l: &Lease, now: UnixMs) -> Result<bool> {
        outbox::reopen_release(self, l, now).await
    }
    async fn due(&self, now: UnixMs, resend: Resend, limit: u32) -> Result<Vec<DueRow>> {
        outbox::due(self, now, resend, limit).await
    }
    async fn mark_sent(&self, extents: &[ExtentId], now: UnixMs) -> Result<u64> {
        outbox::mark_sent(self, extents, now).await
    }
    async fn unmark_sent(&self, jobs: &[crate::types::Job], mark: UnixMs) -> Result<u64> {
        outbox::unmark_sent(self, jobs, mark).await
    }
    async fn bury_exhausted(&self, max_attempts: u32, now: UnixMs) -> Result<u64> {
        outbox::bury_exhausted(self, max_attempts, now).await
    }
    async fn record_dispatch(&self, now: UnixMs) -> Result<()> {
        outbox::record_dispatch(self, now).await
    }
    async fn outbox_stats(&self) -> Result<OutboxStats> {
        outbox::outbox_stats(self).await
    }

    async fn guard_selftest(&self) -> Result<bool> {
        let key = || vec![SqlValue::Text(GUARD_SELFTEST_KEY.to_string())];
        let outcome = self
            .sql
            .batch(vec![
                (
                    self.sql.dialect().pick(SELFTEST_MARKER, SELFTEST_MARKER_PG),
                    key(),
                ),
                (SELFTEST_FAIL, vec![]),
            ])
            .await;
        let guard_fired = match outcome {
            Err(BridgeError::GuardFailed) => true,
            Ok(_) => false,
            Err(e) => return Err(e),
        };
        let marker = self.sql.query(SELFTEST_READ, &key()).await?;
        if !marker.is_empty() {
            self.sql.exec(SELFTEST_CLEAN, &key()).await?;
        }
        Ok(guard_fired && marker.is_empty())
    }

    async fn gc_enqueue_scrub_safety(&self, extent: &ExtentId, now: UnixMs) -> Result<()> {
        gc::gc_enqueue_scrub_safety(self, extent, now).await
    }
    async fn gc_due(&self, now: UnixMs, limit: u32, disposable_only: bool) -> Result<Vec<GcRow>> {
        gc::gc_due(self, now, limit, disposable_only).await
    }
    async fn gc_begin(&self, row: &GcRow, now: UnixMs) -> Result<GcStep> {
        gc::gc_begin(self, row, now).await
    }
    async fn gc_done(&self, id: i64, now: UnixMs) -> Result<()> {
        gc::gc_done(self, id, now).await
    }
    async fn gc_full_window(
        &self,
        after: crate::gc_full::Position,
        cutoff: UnixMs,
        limit: u32,
    ) -> Result<Vec<GcRow>> {
        gc_full::window(self, after, cutoff, limit).await
    }
    async fn gc_full_references(
        &self,
        extent: &ExtentId,
    ) -> Result<Option<crate::gc_full::ExtentEvidence>> {
        gc_full::references(self, extent).await
    }
    async fn gc_full_replay_blocks(&self, cutoff: UnixMs) -> Result<bool> {
        gc_full::replay_blocks(self, cutoff).await
    }
    async fn gc_full_unpublished(&self) -> Result<bool> {
        gc_full::unpublished(self).await
    }
    async fn gc_full_versioning(&self) -> Result<bool> {
        gc_full::versioning(self).await
    }
    async fn gc_full_cursor(&self) -> Result<Option<String>> {
        gc_full::cursor(self).await
    }
    async fn gc_full_save_cursor(&self, previous: Option<&str>, next: &str) -> Result<bool> {
        gc_full::save_cursor(self, previous, next).await
    }
    async fn gc_full_claim(
        &self,
        claims: &[crate::gc_full::Claim],
        cutoff: UnixMs,
        stamp: Option<u64>,
    ) -> Result<()> {
        gc_full::claim(self, claims, cutoff, stamp).await
    }
    async fn gc_orphans_due(&self, now: UnixMs) -> Result<bool> {
        gc::gc_orphans_due(self, now).await
    }
    async fn dropped_parts(&self, ids: &[ExtentId]) -> Result<Vec<ExtentId>> {
        gc::dropped_parts(self, ids).await
    }
    async fn gc_orphans(
        &self,
        now: UnixMs,
        cutoff: UnixMs,
        scan: u32,
        limit: u32,
    ) -> Result<Vec<GcRow>> {
        gc::gc_orphans(self, now, cutoff, scan, limit).await
    }
    async fn gc_orphan_claim(
        &self,
        rows: &[GcRow],
        now: UnixMs,
        cutoff: UnixMs,
    ) -> (Vec<bool>, Result<()>) {
        gc::gc_orphan_claim(self, rows, now, cutoff).await
    }
    async fn gc_orphan_done(&self, id: i64, now: UnixMs) -> Result<()> {
        gc::gc_orphan_done(self, id, now).await
    }

    async fn replay_probe(&self, g: &GenerationRow) -> Result<ReplayProbe> {
        replay::replay_probe(self, g).await
    }
    async fn replay_extents(
        &self,
        run: UnixMs,
        bucket: &Bucket,
        extents: &[ReplayExtent],
        now: UnixMs,
    ) -> Result<Vec<ExtentId>> {
        replay::replay_extents(self, run, bucket, extents, now).await
    }
    async fn held_extents(&self, after: &str, limit: u32) -> Result<Vec<HeldExtent>> {
        replay::held_extents(self, after, limit).await
    }
    async fn lost_parts(&self, limit: u32) -> Result<(u32, Vec<ExtentId>)> {
        replay::lost_parts(self, limit).await
    }
    async fn restore_begin(
        &self,
        since: UnixMs,
        now: UnixMs,
    ) -> Result<std::result::Result<UnixMs, UnixMs>> {
        replay::restore_begin(self, since, now, false).await
    }
    async fn restore_begin_read_only(
        &self,
        since: UnixMs,
        now: UnixMs,
    ) -> Result<std::result::Result<UnixMs, UnixMs>> {
        replay::restore_begin(self, since, now, true).await
    }
    async fn restore_finish(
        &self,
        run: UnixMs,
        now: UnixMs,
        stamp: u64,
        seen: Option<u64>,
        catalogue: &str,
    ) -> Result<bool> {
        replay::restore_finish(self, run, now, stamp, seen, catalogue).await
    }
    async fn stamp(&self, catalogue: &str) -> Result<crate::stamp::StampRow> {
        replay::stamp(self, catalogue).await
    }
    async fn stamp_advance(&self, from: Option<u64>, catalogue: &str) -> Result<bool> {
        replay::stamp_advance(self, from, catalogue).await
    }
    async fn stamp_rolled_back(
        &self,
        seen: Option<u64>,
        now: UnixMs,
        catalogue: &str,
    ) -> Result<bool> {
        replay::stamp_rolled_back(self, seen, now, catalogue).await
    }
    async fn restore_pending(&self) -> Result<bool> {
        replay::restore_pending(self).await
    }
    async fn write_fence(&self) -> Result<Option<UnixMs>> {
        replay::write_fence(self).await
    }
    async fn raise_write_fence(&self, now: UnixMs, catalogue: &str) -> Result<Guard<UnixMs>> {
        replay::raise_write_fence(self, now, catalogue).await
    }
    async fn lift_write_fence(&self, mark: UnixMs) -> Result<Guard<()>> {
        replay::lift_write_fence(self, mark).await
    }

    async fn capture_quota_replay_fence(
        &self,
    ) -> Result<Option<crate::recovery::QuotaReplayFence>> {
        if self.customer_quotas.is_none() {
            return Ok(None);
        }
        replay::capture_quota_replay_fence(self).await.map(Some)
    }

    async fn check_quota_replay_fence(
        &self,
        fence: crate::recovery::QuotaReplayFence,
    ) -> Result<()> {
        replay::check_quota_replay_fence(self, fence).await
    }
    async fn restore_import_incomplete(&self) -> Result<bool> {
        let rows = self
            .sql
            .query(
                self.sql
                    .dialect()
                    .pick(IMPORT_INCOMPLETE, IMPORT_INCOMPLETE_PG),
                &[],
            )
            .await?;
        Ok(!rows.is_empty())
    }
    async fn restore_progress(&self, run: UnixMs) -> Result<Option<RestoreProgress>> {
        replay::restore_progress(self, run).await
    }
    async fn restore_advance(&self, run: UnixMs, next: &ReplayMark, read_only: bool) -> Result<()> {
        replay::restore_advance(self, run, next, read_only).await
    }
    async fn replay_floor(
        &self,
        run: UnixMs,
        bucket: &BucketId,
        key: &str,
        id: &GenerationId,
    ) -> Result<()> {
        let floor = objects::raise_floor_stmt(self.sql.dialect(), bucket, key, id, true);
        replay::replay_batch(self, run, vec![floor])
            .await
            .map(|_| ())
    }
    async fn replay_damaged(&self, limit: u32) -> Result<(u64, Vec<GenerationId>)> {
        replay::replay_damaged(self, limit).await
    }
    async fn replay_unchecked(&self) -> Result<u64> {
        replay::replay_unchecked(self).await
    }
    async fn replay_unchecked_page(&self, after: &str, limit: u32) -> Result<Vec<ExtentRow>> {
        replay::replay_unchecked_page(self, after, limit).await
    }
    async fn replay_unchecked_among(&self, extents: &[String]) -> Result<Vec<ExtentRow>> {
        replay::replay_unchecked_among(self, extents).await
    }
    async fn extent_files(
        &self,
        extent: &ExtentId,
        limit: u32,
    ) -> Result<(u64, Vec<crate::replay::RecordRef>)> {
        replay::extent_files(self, extent, limit).await
    }
    async fn replay_ended(&self) -> Result<Option<UnixMs>> {
        replay::replay_ended(self).await
    }
    async fn replay_publish(
        &self,
        run: UnixMs,
        g: &GenerationRow,
        placements: &[ExtentPlacement],
        now: UnixMs,
    ) -> Result<ReplayPublish> {
        replay::replay_publish(self, run, g, placements, now).await
    }
    async fn replay_twin(
        &self,
        g: &GenerationRow,
        placements: &[ExtentPlacement],
    ) -> Result<Option<GenerationId>> {
        replay::replay_twin(self, g, placements).await
    }

    async fn seed_permits(&self, providers: &[ProviderConfig]) -> Result<()> {
        permits::seed_permits(self, providers).await?;
        let _ = permits::sweep_gates(self, self.gate.as_deref()).await;
        Ok(())
    }
    async fn acquire_permit(
        &self,
        p: &ProviderConfig,
        class: PermitClass,
        holder: &str,
        now: UnixMs,
    ) -> Result<Option<Permit>> {
        let permit = match self.gate_of(class) {
            Some(gate) => gate.acquire(p, class, holder).await?,
            None => permits::acquire_permit(self, p, class, holder, now).await?,
        };
        let gate = self.gate.as_deref().filter(|_| class != PermitClass::Drill);
        if let (None, Some(gate)) = (&permit, gate) {
            let due = match gate.active() {
                true => gate.unowned(),
                false => true,
            };
            if due && (now.0 - self.nudged.get()).abs() >= permits::NUDGE_EVERY_MS {
                self.nudged.set(now.0);
                let _ = permits::sweep_gates(self, Some(gate)).await;
            }
        }
        Ok(permit)
    }
    async fn renew_permit(&self, p: &Permit, now: UnixMs) -> Result<bool> {
        match self.gate_of(p.class) {
            Some(gate) => Ok(gate
                .renew(core::slice::from_ref(p))
                .await?
                .first()
                .copied()
                .unwrap_or(false)),
            None => permits::renew_permit(self, p, now).await,
        }
    }
    async fn release_permit(&self, p: &Permit) -> Result<()> {
        match self.gate_of(p.class) {
            Some(gate) => gate.release(p).await,
            None => permits::release_permit(self, p).await,
        }
    }
    fn forget_permit(&self, p: &Permit) {
        if let Some(gate) = self.gate_of(p.class) {
            gate.forget(p);
        }
    }

    async fn provider_load(&self, now: UnixMs) -> Result<Vec<ProviderLoad>> {
        let Some(gate) = self.active_gate() else {
            return health::provider_load(self, now).await;
        };
        let load = health::provider_health(self).await?;
        Ok(health::merge_gate_load(load, gate.hint(now)))
    }
    async fn provider_status(&self, now: UnixMs) -> Result<Vec<ProviderLoad>> {
        let Some(gate) = self.active_gate() else {
            return health::provider_load(self, now).await;
        };
        let load = health::provider_health(self).await?;
        Ok(health::merge_gate_load(load, gate.load().await?))
    }
    async fn provider_failed(
        &self,
        provider: &str,
        fault: ProviderFault,
        now: UnixMs,
    ) -> Result<()> {
        health::provider_failed(self, provider, fault, now).await
    }
    async fn provider_recovered(&self, provider: &str, now: UnixMs) -> Result<()> {
        health::provider_recovered(self, provider, now).await
    }
    async fn providers_to_probe(
        &self,
        now: UnixMs,
        quiet_since: UnixMs,
        login_quiet_since: UnixMs,
    ) -> Result<Vec<String>> {
        health::providers_to_probe(self, now, quiet_since, login_quiet_since).await
    }
    async fn redrive_underverified(
        &self,
        backbones: &[String],
        required: u32,
        limit: u32,
        now: UnixMs,
    ) -> Result<u64> {
        outbox::redrive_underverified(self, backbones, required, limit, now).await
    }
    async fn revive_referenced(&self, limit: u32, now: UnixMs) -> Result<u64> {
        outbox::revive_referenced(self, limit, now).await
    }
    async fn pack_plans(&self, limit: u32) -> Result<PackReport> {
        outbox::pack_plans(self, limit).await
    }

    async fn usage_counters(&self) -> Result<UsageCounters> {
        usage::counters(self).await
    }
    async fn usage_snapshot(&self, hours: u32) -> Result<UsageSnapshot> {
        usage::snapshot(self, hours).await
    }
    async fn usage_buckets(&self, after: &str, limit: u32) -> Result<(bool, Vec<BucketUsage>)> {
        usage::buckets(self, after, limit).await
    }
    async fn usage_recount_start(
        &self,
        now: UnixMs,
        adopt: bool,
        restart: bool,
        only_on: bool,
    ) -> Result<bool> {
        usage::recount_start(self, now, adopt, restart, only_on).await
    }
    async fn usage_recount_step(&self, chunk: u32, now: UnixMs) -> Result<RecountStep> {
        usage::recount_step(self, chunk, now).await
    }
    async fn usage_recounts(&self) -> Result<(RecountState, Option<UsageRecount>)> {
        usage::recounts(self).await
    }
    async fn usage_off(&self) -> Result<()> {
        usage::off(self).await
    }

    async fn scrub_take(&self, now: UnixMs, until: UnixMs) -> Result<Option<u64>> {
        scrub::take(self, now, until).await
    }
    async fn scrub_state(&self) -> Result<crate::types::ScrubState> {
        scrub::state(self).await
    }
    async fn scrub_enroll(
        &self,
        token: u64,
        backbones: &[String],
        now: UnixMs,
        intervals_ms: [i64; 2],
    ) -> Result<bool> {
        scrub::enroll(self, token, backbones, now, intervals_ms).await
    }
    async fn scrub_due(
        &self,
        backbones: &[String],
        now: UnixMs,
        limit: u32,
    ) -> Result<Vec<crate::types::ScrubCandidate>> {
        scrub::due(self, backbones, now, limit).await
    }
    async fn scrub_losses_due(
        &self,
        backbone: &str,
        counted: &[String],
        now: UnixMs,
        limit: u32,
    ) -> Result<Vec<crate::types::ScrubCandidate>> {
        scrub::losses_due(self, backbone, counted, now, limit).await
    }
    async fn scrub_requeue(
        &self,
        token: u64,
        extent: &ExtentId,
        checks: &[crate::types::ScrubCheck],
        next: UnixMs,
    ) -> Result<bool> {
        scrub::requeue(self, token, extent, checks, next).await
    }
    async fn scrub_sample_page(
        &self,
        backbone: &str,
        after: Option<&(i64, String)>,
        limit: u32,
    ) -> Result<Vec<(i64, bool, crate::types::ScrubCandidate)>> {
        scrub::sample_page(self, backbone, after, limit).await
    }
    async fn scrub_sample_state(
        &self,
        backbone: &str,
    ) -> Result<Option<crate::types::ScrubSampleState>> {
        scrub::sample_state(self, backbone).await
    }
    async fn scrub_sample_unkeyed(&self, backbone: &str) -> Result<bool> {
        scrub::sample_unkeyed(self, backbone).await
    }
    async fn scrub_sample_save(
        &self,
        token: u64,
        backbone: &str,
        state: &crate::types::ScrubSampleState,
    ) -> Result<bool> {
        scrub::sample_save(self, token, backbone, state).await
    }
    async fn scrub_advance(
        &self,
        token: u64,
        extent: &ExtentId,
        updates: &[(crate::types::ScrubCheck, UnixMs, Option<UnixMs>)],
        verified: Option<(UnixMs, u32)>,
    ) -> Result<bool> {
        scrub::advance(self, token, extent, updates, verified).await
    }
    async fn scrub_advance_ok(
        &self,
        token: u64,
        extent: &ExtentId,
        updates: &[(crate::types::ScrubCheck, UnixMs, Option<UnixMs>)],
        verified: Option<(UnixMs, u32)>,
        counted: (&[String], UnixMs),
    ) -> Result<Guard<bool>> {
        scrub::advance_ok(self, token, extent, updates, verified, counted).await
    }
    async fn scrub_has_loss(&self, extent: &ExtentId, backbones: &[String]) -> Result<Vec<String>> {
        scrub::has_loss(self, extent, backbones).await
    }
    async fn scrub_retire(&self, token: u64, extent: &ExtentId) -> Result<bool> {
        scrub::retire(self, token, extent).await
    }
    async fn scrub_record(
        &self,
        token: u64,
        extent: &ExtentId,
        result: crate::types::ScrubResult,
        now: UnixMs,
        next_at: Option<UnixMs>,
    ) -> Result<bool> {
        scrub::record(self, token, extent, result, now, next_at).await
    }
    async fn scrub_live(&self, extent: &ExtentId) -> Result<bool> {
        scrub::live(self, extent).await
    }
    async fn scrub_drop(&self, token: u64, extent: &ExtentId) -> Result<bool> {
        scrub::drop_due(self, token, extent).await
    }
    async fn scrub_put_intent(&self, extent: &ExtentId, until: UnixMs) -> Result<()> {
        scrub::put_intent(self, extent, until).await
    }
    async fn scrub_put_intents_due(
        &self,
        now: UnixMs,
        limit: u32,
    ) -> Result<Vec<(String, ExtentId)>> {
        scrub::put_intents_due(self, now, limit).await
    }
    async fn scrub_drop_put_intent(&self, key: &str) -> Result<()> {
        scrub::drop_put_intent(self, key).await
    }
    async fn replan_facts(&self, extent: &ExtentId) -> Result<Option<ReplanFacts>> {
        replan::facts(self, extent).await
    }
    async fn replan_save(
        &self,
        l: &Lease,
        rev: u32,
        texts: (&str, &str),
        now: UnixMs,
    ) -> Result<bool> {
        replan::save(self, l, rev, texts, now).await
    }
    async fn replan_passes(
        &self,
        extent: &ExtentId,
        plan: &PlanForm,
        counting: &[String],
    ) -> Result<u32> {
        replan::passes(self, extent, plan, counting).await
    }
    async fn replan_cut_over(&self, l: &Lease, cut: &ReplanCut<'_>, now: UnixMs) -> Result<bool> {
        replan::cut_over(self, l, cut, now).await
    }
    async fn replan_move(
        &self,
        extent: &ExtentId,
        row: &ReplanMove<'_>,
        now: UnixMs,
    ) -> Result<bool> {
        replan::move_row(self, extent, row, now).await
    }
    async fn scrub_repin_landed(&self, extent: &ExtentId, at: UnixMs) -> Result<bool> {
        scrub::repin_landed(self, extent, at).await
    }
    async fn scrub_repin(
        &self,
        token: u64,
        extent: &ExtentId,
        (now, next_at): (UnixMs, UnixMs),
        unread: &[String],
    ) -> Result<bool> {
        scrub::repin(self, token, extent, (now, next_at), unread).await
    }
    async fn scrub_free(&self, token: u64, now: UnixMs) -> Result<bool> {
        scrub::free(self, token, now).await
    }
    async fn scrub_block(&self, token: u64, blocked: &[String], body: &[String]) -> Result<bool> {
        scrub::block(self, token, blocked, body).await
    }
    async fn scrub_defer(&self, token: u64, extent: &ExtentId, next_at: UnixMs) -> Result<bool> {
        scrub::defer(self, token, extent, next_at).await
    }
    async fn scrub_end(
        &self,
        token: u64,
        run: &crate::types::ScrubRun,
        now: UnixMs,
    ) -> Result<bool> {
        scrub::end(self, token, run, now).await
    }

    async fn hot_stats(&self) -> Result<HotStats> {
        hot::hot_stats(self).await
    }
    async fn evictable_bytes(&self) -> Result<u64> {
        hot::evictable_bytes(self).await
    }
    async fn hot_shape(&self) -> Result<crate::types::HotShape> {
        hotctl::shape(self).await
    }
    async fn hot_counters_add(&self, counters: &crate::hotctl::Counters) -> Result<()> {
        hotctl::add(self, counters).await
    }
    async fn hot_ctl_load(&self, keys: &[&str]) -> Result<Vec<Option<i64>>> {
        hotctl::load(self, keys).await
    }
    async fn hot_ctl_store(
        &self,
        expected_at: Option<UnixMs>,
        entries: &[(&str, i64)],
    ) -> Result<bool> {
        hotctl::store(self, expected_at, entries).await
    }
    async fn evict_candidates(&self, limit: u32) -> Result<Vec<EvictCandidate>> {
        hot::evict_candidates(self, limit).await
    }
    async fn evict_window(
        &self,
        cursor: &crate::types::EvictCursor,
        window: u32,
        take: u32,
        rule: &crate::types::EvictRule,
    ) -> Result<crate::types::EvictWindow> {
        hot::evict_window(self, cursor, window, take, rule).await
    }
    async fn scrub_watch_soon(&self, extents: &[ExtentId], at: UnixMs) -> Result<()> {
        hot::scrub_watch_soon(self, extents, at).await
    }
    async fn extent_cipher(&self, extent: &ExtentId) -> Result<Option<crate::types::ExtentCipher>> {
        hot::extent_cipher(self, extent).await
    }
    async fn evict_point(
        &self,
        extent: &ExtentId,
        rule: &crate::types::EvictRule,
    ) -> Result<Option<(u64, bool, crate::types::ExtentCipher)>> {
        hot::evict_point(self, extent, rule).await
    }
    async fn safety_copy_written(&self, extent: &ExtentId) -> Result<()> {
        hot::safety_copy_written(self, extent).await
    }
    async fn evict_rule_seen(&self) -> Result<Option<String>> {
        hot::evict_rule_seen(self).await
    }
    async fn set_evict_rule_seen(&self, fingerprint: &str) -> Result<()> {
        hot::set_evict_rule_seen(self, fingerprint).await
    }
    async fn evict_promoted(&self, x: &EvictCandidate) -> Result<bool> {
        hot::evict_promoted(self, x).await
    }
    async fn evict_cursor(&self) -> Result<crate::types::EvictCursor> {
        hot::evict_cursor(self).await
    }
    async fn set_evict_cursor(&self, cursor: &crate::types::EvictCursor) -> Result<()> {
        hot::set_evict_cursor(self, cursor).await
    }
    async fn begin_evict(&self, x: &EvictCandidate) -> Result<bool> {
        hot::begin_evict(self, x).await
    }
    async fn finish_evict(&self, x: &EvictCandidate) -> Result<bool> {
        hot::finish_evict(self, x).await
    }
    async fn evict_safety_still_ok(
        &self,
        x: &EvictCandidate,
        scrub: Option<&[String]>,
    ) -> Result<crate::types::EvictCheck> {
        hot::evict_safety_still_ok(self, x, scrub).await
    }
    async fn record_cache_fill(&self, extent: &ExtentId, now: UnixMs) -> Result<()> {
        hot::record_cache_fill(self, extent, now).await
    }
    async fn touch_read(
        &self,
        extent: &ExtentId,
        now: UnixMs,
        min_gap_ms: i64,
        from_cache: bool,
    ) -> Result<UnixMs> {
        hot::touch_read(self, extent, now, min_gap_ms, from_cache).await
    }
    async fn last_read_at(&self, extent: &ExtentId) -> Result<Option<UnixMs>> {
        hot::last_read_at(self, extent).await
    }
    async fn hot_check_due(&self, now: UnixMs, every_ms: i64) -> Result<bool> {
        hot::hot_check_due(self, now, every_ms).await
    }
    async fn hot_checked(&self, now: UnixMs) -> Result<()> {
        hot::hot_checked(self, now).await
    }
    async fn hot_drain_set(&self, left: u64) -> Result<()> {
        hot::hot_drain_set(self, left).await
    }
    async fn hot_drain_claim(&self, left: u64) -> Result<bool> {
        hot::hot_drain_claim(self, left).await
    }
    async fn hot_seq(&self, extent: &ExtentId) -> Result<u64> {
        hot::hot_seq(self, extent).await
    }
    async fn hot_forget(
        &self,
        extent: &ExtentId,
        seq: u64,
        safety: bool,
        cache: bool,
    ) -> Result<bool> {
        hot::hot_forget(self, extent, seq, safety, cache).await
    }
}

const SELFTEST_MARKER_PG: &str = "INSERT INTO meta(k, v) VALUES (?1, 1) \
                  ON CONFLICT (k) DO UPDATE SET v = excluded.v";

const SELFTEST_MARKER: &str = "INSERT OR REPLACE INTO meta(k, v) VALUES (?1, 1)";

const SELFTEST_FAIL: &str = "INSERT INTO tx_guard(ok) SELECT 0";

const SELFTEST_READ: &str = "SELECT 1 FROM meta WHERE k = ?1";

const SELFTEST_CLEAN: &str = "DELETE FROM meta WHERE k = ?1";

const IMPORT_INCOMPLETE_PG: &str = "SELECT 1 FROM pg_catalog.pg_class c \
                  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                  WHERE n.nspname = current_schema() \
                    AND c.relname = '_velmora_import_incomplete' AND c.relkind = 'r'";

const IMPORT_INCOMPLETE: &str =
    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='_velmora_import_incomplete'";

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
fn pg_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    self::pg_manifest(&[
        (SELFTEST_MARKER_PG, "T"),
        (SELFTEST_FAIL, ""),
        (SELFTEST_READ, "T"),
        (SELFTEST_CLEAN, "T"),
        (IMPORT_INCOMPLETE_PG, ""),
        (CHECK_CUSTOMER_QUOTA, "TITI"),
        (CHECK_CUSTOMER_QUOTA, "TITN"),
        (CHECK_CUSTOMER_QUOTA, "TNTI"),
        (CHECK_CUSTOMER_QUOTA, "TNTN"),
    ])
}

#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
fn pg_manifest(statements: &[(&'static str, &str)]) -> Vec<(&'static str, Vec<SqlValue>)> {
    statements
        .iter()
        .map(|&(sql, kinds)| {
            let params = kinds
                .bytes()
                .map(|kind| match kind {
                    b'T' => SqlValue::Text(String::new()),
                    b'I' => SqlValue::Int(0),
                    b'B' => SqlValue::Blob(Vec::new()),
                    b'N' => SqlValue::Null,
                    _ => unreachable!("unknown PG statement parameter kind"),
                })
                .collect();
            (sql, params)
        })
        .collect()
}

#[doc(hidden)]
#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub fn pg_datapath_statements() -> Vec<(&'static str, Vec<SqlValue>)> {
    [
        pg_statements(),
        auth::pg_statements(),
        cors::pg_statements(),
        intents::pg_statements(),
        #[cfg(feature = "tenancy-catalogue")]
        mgmt::pg_statements(),
        #[cfg(feature = "tenancy-catalogue")]
        mgmt_keys::pg_statements(),
        objects::pg_statements(),
        publish::pg_statements(),
        read::pg_statements(),
        reassign::pg_statements(),
        recovery::pg_statements(),
        generation_delete::pg_statements(),
        versioning::pg_statements(),
        #[cfg(feature = "tenancy-catalogue")]
        idem::pg_statements(),
        #[cfg(feature = "tenancy-catalogue")]
        tenancy::pg_statements(),
        uploads::pg_statements(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[cfg(all(test, feature = "pg-test-record", not(target_arch = "wasm32")))]
mod pg_manifest_tests {
    use super::{pg_background_statements, pg_datapath_statements};

    fn assert_bind_arity(sql: &str, bind_count: usize) {
        // A typed PREPARE alone may infer missing trailing types. Check
        // arity after rewriting both anonymous and numbered bind markers.
        let normalized = crate::pg::normalize_statement(sql).unwrap_or_else(|error| {
            panic!("invalid PostgreSQL inventory statement: {sql}: {error}")
        });
        let highest = normalized
            .split('\'')
            .step_by(2)
            .flat_map(|code| code.split('$').skip(1))
            .filter_map(|tail| {
                let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
                tail[..digits].parse::<usize>().ok()
            })
            .max()
            .unwrap_or(0);
        assert_eq!(bind_count, highest, "inventory bind count: {sql}");
    }

    #[test]
    fn declared_binds_cover_every_statement_position() {
        for (sql, params) in pg_datapath_statements() {
            assert_bind_arity(sql, params.len());
        }
    }

    #[test]
    fn declared_background_binds_cover_every_statement_position() {
        let statements = pg_background_statements();
        assert_eq!(statements.len(), 444, "background inventory entry count");
        for (sql, params) in statements {
            assert_bind_arity(&sql, params.len());
        }
    }
}

#[doc(hidden)]
#[cfg(all(feature = "pg-test-record", not(target_arch = "wasm32")))]
pub fn pg_background_statements() -> Vec<(String, Vec<SqlValue>)> {
    [
        outbox::pg_statements(),
        replan::pg_statements(),
        replay::pg_statements(),
        gc::pg_statements(),
        gc_full::pg_statements(),
        usage::pg_statements(),
        hot::pg_statements(),
        hotctl::pg_statements(),
        scrub::pg_statements(),
        health::pg_statements(),
        permits::pg_statements(),
        crate::gate::pg_statements(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
