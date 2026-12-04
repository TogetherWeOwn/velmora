//! Management catalogue routes, reached only after the entrypoint gate.
//!
//! In the initial release, `DELETE …/buckets/{b}` only removes pristine
//! buckets. A bucket with retained history answers `409 bucket_not_empty`
//! even when it has no live objects. The plane keeps that history so a
//! recovery replay cannot recreate a deleted bucket, as on the S3 path.

use serde::Serialize;
use velmora::rng::{FillRandom, SystemRng};
use velmora_mgmt_types::{
    idem::key_hash,
    ids::{valid_smoke_tenant_ref, MAX_SAFE_INTEGER, SMOKE_TENANT_PREFIX},
    position::{NamePosition, ObjectPosition},
    query::{BucketQuery, List, UsageDaysQuery},
    wire::{self, parse_request},
    Code,
};

use super::{
    gate::{Admitted, Answer, Plane, CLOSED_RETRY_AFTER_SECS, NOT_NOW_RETRY_AFTER_SECS},
    keys, presign,
    route::Call,
    usage,
};
use crate::{
    config::REAL_DATA_READY,
    crypto::{wrap_bdk, DataKey},
    idem::{self, Admit, Once, OnceOutcome, Scope, StoredAnswer, SWEEP_LIMIT},
    ports::{BlobStore, Catalog, Guard, Kek, Sql},
    sql::{mgmt::OwnedBucket, SqlCatalog},
    tenancy,
    types::{
        BridgeError, Bucket, BucketId, ListQuery, Result as CatalogueResult, Tenant, TenantCreate,
        UnixMs,
    },
};

/// Keys per tenant (`Limits.active_keys`): every key that is not
/// revoked counts. A create past it answers `409 key_limit_reached`
/// (`super::keys`).
pub const MAX_ACTIVE_KEYS: u32 = 20;

pub(super) async fn dispatch<S: Sql, B: BlobStore, K: Kek>(
    plane: &Plane<'_, SqlCatalog<S>, B>,
    admitted: Admitted,
    now: UnixMs,
    kek: &K,
    log_event: impl FnOnce(&'static str),
    schedule_idem_sweep: impl FnOnce(u32),
) -> Answer {
    if matches!(
        admitted.call,
        Call::KeyList { .. }
            | Call::KeyRead { .. }
            | Call::KeyCreate { .. }
            | Call::KeyUpdate { .. }
            | Call::KeyRevoke { .. }
    ) {
        let Some(tenant) = admitted.tenant.as_ref() else {
            return Answer::refused(Code::ServiceUnavailable);
        };
        return keys::serve(plane, &admitted, tenant, now, kek, schedule_idem_sweep)
            .await
            .unwrap_or_else(Answer::refused);
    }
    run(plane, admitted, now, kek, log_event, schedule_idem_sweep)
        .await
        .unwrap_or_else(Answer::refused)
}

async fn run<S: Sql, B: BlobStore, K: Kek>(
    plane: &Plane<'_, SqlCatalog<S>, B>,
    admitted: Admitted,
    now: UnixMs,
    kek: &K,
    log_event: impl FnOnce(&'static str),
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let catalog = plane.catalog;
    if !admitted.query.is_empty()
        && matches!(
            admitted.call,
            Call::Readiness
                | Call::TenantCreate
                | Call::SmokeTenantErase
                | Call::TenantRead { .. }
                | Call::BucketCreate { .. }
                | Call::BucketRead { .. }
                | Call::BucketDelete { .. }
                | Call::Usage { .. }
                | Call::ObjectList { .. }
        )
    {
        return Err(Code::BadRequest);
    }
    if admitted.call == Call::Readiness {
        return json(200, &serde_json::json!({ "status": "ready" }));
    }
    if admitted.call == Call::SmokeTenantErase {
        let input: wire::SmokeTenantErase = parse_request(&admitted.body)?;
        if admitted.idempotency_key.as_deref() != Some(input.external_ref.as_str()) {
            return Err(Code::BadRequest);
        }
        let counts = from_store(catalog.smoke_tenant_erase(&input.external_ref).await)?;
        return json(200, &counts);
    }
    if admitted.call == Call::TenantCreate {
        let input: wire::TenantCreate = parse_request(&admitted.body)?;
        if input.external_ref == tenancy::OPS_TENANT_REF {
            return Err(Code::BadRequest);
        }
        if input
            .jurisdiction
            .as_deref()
            .is_some_and(|j| j != wire::JURISDICTION_NONE)
        {
            return Err(Code::JurisdictionNotServed);
        }
        let smoke = input.external_ref.starts_with(SMOKE_TENANT_PREFIX);
        if (!smoke && input.limits.is_some())
            || (smoke && input.limits.as_ref() != Some(&wire::SMOKE_TENANT_LIMITS))
        {
            return Err(Code::LimitsNotServed);
        }
        if input.rate_class.is_some() {
            return Err(Code::RateClassNotServed);
        }
        if smoke {
            if !valid_smoke_tenant_ref(&input.external_ref)
                || admitted.idempotency_key.as_deref() != Some(input.external_ref.as_str())
            {
                return Err(Code::BadRequest);
            }
            let tenant = from_store(catalog.smoke_tenant_create(&input.external_ref, now).await)?;
            return json(
                if tenant.created() { 201 } else { 200 },
                &tenant_answer(tenant.tenant(), plane.meter, true)?,
            );
        }
        // A pre-read cannot decide which concurrent request created the tenant.
        return match tenancy::create_tenant(
            catalog,
            plane.safety,
            kek,
            &input.external_ref,
            None,
            now,
        )
        .await
        {
            Ok(TenantCreate::Created(tenant)) => {
                json(201, &tenant_answer(&tenant, plane.meter, false)?)
            }
            Ok(TenantCreate::Existing(tenant)) => {
                json(200, &tenant_answer(&tenant, plane.meter, false)?)
            }
            Ok(TenantCreate::Retired(_)) => Err(Code::ExternalRefRetired),
            Err(BridgeError::Invalid("tenant id is taken")) => {
                log_event("mgmt_tenant_id_conflict");
                Err(Code::InternalError)
            }
            Err(_) => Err(Code::ServiceUnavailable),
        };
    }
    let tenant = admitted.tenant.as_ref().ok_or(Code::ServiceUnavailable)?;
    let owner = tenant.id.as_str();
    match admitted.call {
        Call::TenantRead { .. } => json(
            200,
            &tenant_answer(tenant, plane.meter, admitted.smoke_tenant)?,
        ),
        Call::BucketCreate { .. } => {
            create_bucket(catalog, owner, &admitted, now, kek, schedule_idem_sweep).await
        }
        Call::BucketList { .. } => {
            let (rows, next) = match BucketQuery::parse(&admitted.query)? {
                BucketQuery::Page(q) => bucket_page(catalog, owner, &q).await?,
                BucketQuery::Names(names) => {
                    let mut rows = Vec::new();
                    for name in BucketQuery::lookup_names(&names) {
                        if let Some(row) =
                            from_store(catalog.mgmt_bucket_by_name(owner, name).await)?
                        {
                            rows.push(row);
                        }
                    }
                    (rows, None)
                }
            };
            let items = rows
                .into_iter()
                .map(bucket_answer)
                .collect::<Result<Vec<_>, _>>()?;
            json(200, &wire::Page { items, next })
        }
        Call::BucketRead { bucket, .. } => {
            json(200, &bucket_answer(owned(catalog, owner, &bucket).await?)?)
        }
        Call::BucketDelete { bucket, .. } => {
            // The initial release deletes only pristine buckets. Retained
            // history would let a replay recreate a retired bucket, so it
            // preserves that history and returns bucket_not_empty instead.
            let row = owned(catalog, owner, &bucket).await?;
            match from_store(catalog.mgmt_delete_bucket(owner, &row).await)? {
                Guard::Applied(()) => Ok(Answer {
                    status: 204,
                    code: "",
                    body: Vec::new(),
                    retry_after: None,
                    allow: None,
                }),
                Guard::Lost => {
                    let row = owned(catalog, owner, &bucket).await?;
                    if from_store(catalog.bucket_in_use(&row.id).await)? {
                        Err(Code::BucketNotEmpty)
                    } else {
                        // E.g. a recovery replay is in progress.
                        Err(Code::ServiceUnavailable)
                    }
                }
            }
        }
        Call::Usage { .. } => json(
            200,
            &tenant_usage(catalog, owner, now, plane.meter, admitted.smoke_tenant).await?,
        ),
        Call::UsageDays { .. } => {
            let query = UsageDaysQuery::parse(&admitted.query)?;
            let meter = plane.meter.ok_or(Code::ServiceUnavailable)?;
            json(200, &usage::days(meter, tenant, query, now).await?)
        }
        Call::UsageBuckets { .. } => {
            let as_of_ms = timestamp(now)?;
            let (rows, next) = bucket_page(catalog, owner, &List::parse(&admitted.query)?).await?;
            let items = rows
                .into_iter()
                .map(|row| {
                    Ok(wire::BucketUsage {
                        bucket_id: row.id.to_string(),
                        bucket: row.name,
                        stored_bytes: safe_integer(row.bytes)?,
                        object_count: safe_integer(row.objects)?,
                        as_of_ms,
                    })
                })
                .collect::<Result<Vec<_>, Code>>()?;
            json(200, &wire::Page { items, next })
        }
        Call::ObjectList { .. } => {
            let input: wire::ObjectList = parse_request(&admitted.body)?;
            json(200, &list_objects(catalog, owner, input).await?)
        }
        Call::Presign { .. } => match plane.presign {
            Some(cfg) => presign::serve(catalog, cfg, owner, &admitted, now, kek, log_event).await,
            None => Ok(Answer::unavailable(NOT_NOW_RETRY_AFTER_SECS)),
        },
        _ => Ok(Answer::unavailable(NOT_NOW_RETRY_AFTER_SECS)),
    }
}

/// Apply a fresh create and its exact success answer in one catalogue batch.
async fn create_bucket<C: Catalog, K: Kek>(
    catalog: &C,
    owner: &str,
    admitted: &Admitted,
    now: UnixMs,
    kek: &K,
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let key = admitted
        .idempotency_key
        .as_deref()
        .ok_or(Code::IdempotencyKeyRequired)?;
    let fingerprint = admitted
        .bucket_create_fingerprint
        .ok_or(Code::InternalError)?;
    // Acting refs are not resolved to principals in the initial release.
    let scope = Scope::new(owner, None, &key_hash(key));
    let rid = match from_store(idem::admit(catalog, &scope, &fingerprint).await)? {
        Admit::Replay(answer) => return Ok(stored_response(&answer)),
        Admit::Reused => return Err(Code::IdempotencyKeyReused),
        Admit::Fresh(rid) => rid,
    };
    let input: wire::BucketCreate = parse_request(&admitted.body)?;
    if !REAL_DATA_READY {
        return Err(Code::ServiceUnavailable);
    }
    let mut rng = SystemRng;
    let mut random_id = [0u8; 8];
    rng.fill_bytes(&mut random_id)
        .map_err(|_| Code::InternalError)?;
    let id = BucketId::mint(random_id);
    let bdk = DataKey::generate(&mut rng).map_err(|_| Code::InternalError)?;
    let (kek_version, wrapped) =
        wrap_bdk(kek, &id, &bdk, &mut rng).map_err(|_| Code::InternalError)?;
    let bucket = Bucket {
        id,
        name: input.name,
        owner: owner.to_owned(),
        bdk_wrapped: wrapped.to_vec(),
        kek_version,
        disposable: false,
        created_at: now,
    };
    let response = wire::Bucket {
        id: bucket.id.to_string(),
        name: bucket.name.clone(),
        created_at_ms: timestamp(now)?,
        stored_bytes: 0,
        object_count: 0,
    };
    let body = serde_json::to_string(&response).map_err(|_| Code::InternalError)?;
    let answer = StoredAnswer::new(201, body).map_err(|_| Code::InternalError)?;
    let once = Once {
        scope,
        fingerprint,
        rid,
        answer,
    };
    let created = catalog.bucket_create_once(&once, &bucket).await;
    if matches!(
        created,
        Err(BridgeError::CustomerQuota(
            crate::types::CustomerQuotaRefusal::BucketLimit
        ))
    ) {
        return Err(Code::BucketLimitReached);
    }
    match from_store(created)? {
        OnceOutcome::Applied => {
            schedule_idem_sweep(SWEEP_LIMIT);
            Ok(stored_response(&once.answer))
        }
        OnceOutcome::Replay(answer) => Ok(stored_response(&answer)),
        OnceOutcome::Reused => Err(Code::IdempotencyKeyReused),
        OnceOutcome::Refused => Err(Code::BucketAlreadyExists),
        OnceOutcome::Closed => Ok(Answer::unavailable(CLOSED_RETRY_AFTER_SECS)),
    }
}

fn stored_response(answer: &StoredAnswer) -> Answer {
    Answer {
        status: answer.status(),
        code: "",
        body: answer.body().as_bytes().to_vec(),
        retry_after: None,
        allow: None,
    }
}

pub(super) fn from_store<T>(result: CatalogueResult<T>) -> Result<T, Code> {
    result.map_err(|_| Code::ServiceUnavailable)
}

fn safe_integer(value: u64) -> Result<u64, Code> {
    (value <= MAX_SAFE_INTEGER)
        .then_some(value)
        .ok_or(Code::InternalError)
}

pub(super) fn timestamp(instant: UnixMs) -> Result<u64, Code> {
    safe_integer(u64::try_from(instant.0).map_err(|_| Code::InternalError)?)
}

pub(super) fn json(status: u16, value: &impl Serialize) -> Result<Answer, Code> {
    Ok(Answer {
        status,
        code: "",
        body: serde_json::to_vec(value).map_err(|_| Code::ServiceUnavailable)?,
        retry_after: None,
        allow: None,
    })
}

fn tenant_answer(
    t: &Tenant,
    meter: Option<&dyn usage::Meter>,
    smoke: bool,
) -> Result<wire::Tenant, Code> {
    // Current management routes only serve active tenants. Adoption can
    // return an existing row, so don't turn a non-active row into active.
    match (t.state, t.suspension_mode) {
        (crate::TenantState::Active, _) => {}
        (crate::TenantState::Suspended, Some(crate::TenantSuspensionMode::ReadOnly)) => {
            return Err(Code::TenantReadOnly)
        }
        _ => return Err(Code::TenantUnavailable),
    }
    Ok(wire::Tenant {
        id: t.id.clone(),
        state: wire::TenantState::Active,
        access: if smoke {
            wire::TenantAccess::ReadOnly
        } else {
            wire::TenantAccess::Full
        },
        limits: if smoke {
            wire::SMOKE_TENANT_LIMITS.into()
        } else {
            wire::Limits {
                storage_bytes: meter.and_then(|m| m.storage_limit_bytes()),
                upload_24h_bytes: None,
                download_allowance_bytes: None,
                active_keys: MAX_ACTIVE_KEYS,
            }
        },
        suspension: None,
        deletion: None,
        created_at_ms: timestamp(t.created_at)?,
    })
}

fn bucket_answer(row: OwnedBucket) -> Result<wire::Bucket, Code> {
    Ok(wire::Bucket {
        id: row.id.to_string(),
        name: row.name,
        created_at_ms: timestamp(row.created_at)?,
        stored_bytes: safe_integer(row.bytes)?,
        object_count: safe_integer(row.objects)?,
    })
}

pub(super) async fn owned<S: Sql>(
    catalog: &SqlCatalog<S>,
    owner: &str,
    id: &str,
) -> Result<OwnedBucket, Code> {
    from_store(catalog.mgmt_bucket_by_id(owner, id).await)?.ok_or(Code::BucketNotFound)
}

async fn bucket_page<S: Sql>(
    catalog: &SqlCatalog<S>,
    owner: &str,
    query: &List,
) -> Result<(Vec<OwnedBucket>, Option<String>), Code> {
    let position = query.after_as(NamePosition::parse)?;
    let after = position.as_ref().map_or("", |p| p.name.as_str());
    // Valid names are ASCII and contain no NUL. Trimming at the first NUL
    // gives the same exclusive bound and also works with PostgreSQL TEXT.
    let after = after.split_once('\0').map_or(after, |(before, _)| before);
    let mut rows = from_store(
        catalog
            .mgmt_bucket_page(owner, after, query.limit + 1)
            .await,
    )?;
    let next = if rows.len() > query.limit as usize {
        rows.pop();
        rows.last().map(|last| {
            NamePosition {
                name: last.name.clone(),
            }
            .encode()
        })
    } else {
        None
    };
    Ok((rows, next))
}

async fn tenant_usage<S: Sql>(
    catalog: &SqlCatalog<S>,
    owner: &str,
    now: UnixMs,
    meter: Option<&dyn usage::Meter>,
    smoke: bool,
) -> Result<wire::Usage, Code> {
    let (stored_bytes, object_count) = from_store(catalog.mgmt_usage_total(owner).await)?;
    let downloads = match meter {
        Some(meter) => {
            let mut downloads = usage::downloads(meter, owner, now).await?;
            if smoke {
                downloads.allowance_bytes = wire::SMOKE_TENANT_LIMITS.download_allowance_bytes;
            }
            Some(downloads)
        }
        None => None,
    };
    Ok(wire::Usage {
        as_of_ms: timestamp(now)?,
        stored_bytes: safe_integer(stored_bytes)?,
        object_count: safe_integer(object_count)?,
        storage_limit_bytes: if smoke {
            wire::SMOKE_TENANT_LIMITS.storage_bytes
        } else {
            meter.and_then(|m| m.storage_limit_bytes())
        },
        upload_24h: None,
        downloads,
        open_uploads: None,
    })
}

async fn list_objects<S: Sql>(
    catalog: &SqlCatalog<S>,
    owner: &str,
    input: wire::ObjectList,
) -> Result<wire::ObjectPage, Code> {
    let (after, skip_prefix) = match input
        .after
        .as_deref()
        .map(ObjectPosition::parse)
        .transpose()
        .map_err(|_| Code::InvalidPosition)?
    {
        Some(ObjectPosition::Key(key)) => (Some(key), None),
        Some(ObjectPosition::Prefix(prefix)) => (None, Some(prefix)),
        None => (None, None),
    };
    let page = from_store(
        catalog
            .mgmt_list_owned(
                owner,
                &input.bucket_id,
                &ListQuery {
                    prefix: input.prefix.unwrap_or_default(),
                    delimiter: input.delimiter,
                    after,
                    skip_prefix,
                    max_keys: input.limit,
                },
            )
            .await,
    )?
    .ok_or(Code::BucketNotFound)?;
    // The ordered walk records the last item actually returned, not its
    // lookahead row or the last raw object below a common prefix.
    let next = page.next.map(|last| {
        last.skip_prefix
            .map_or(ObjectPosition::Key(last.after), ObjectPosition::Prefix)
            .encode()
    });
    let objects = page
        .entries
        .into_iter()
        .map(|row| {
            Ok(wire::ObjectEntry {
                key: row.key,
                size_bytes: safe_integer(row.size)?,
                last_modified_ms: timestamp(row.last_modified)?,
            })
        })
        .collect::<Result<Vec<_>, Code>>()?;
    Ok(wire::ObjectPage {
        objects,
        prefixes: page.common_prefixes,
        next,
    })
}
