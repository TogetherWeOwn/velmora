//! Management catalogue routes, reached only after the entrypoint gate.

use serde::Serialize;
use velmora_mgmt_types::{
    position::{NamePosition, ObjectPosition},
    query::{BucketQuery, List},
    wire::{self, parse_request},
    Code,
};

use super::{
    gate::{Admitted, Answer, NOT_NOW_RETRY_AFTER_SECS},
    route::Call,
};
use crate::{
    ports::{Catalog, Guard, Sql},
    sql::{mgmt::OwnedBucket, SqlCatalog},
    types::{ListQuery, Result as CatalogueResult, Tenant, UnixMs},
};

/// Active management keys per tenant. The key-create handler enforces this cap.
pub const MAX_ACTIVE_KEYS: u32 = 20;

pub(super) async fn dispatch<S: Sql>(
    catalog: &SqlCatalog<S>,
    admitted: Admitted,
    now: UnixMs,
    create: impl AsyncFn(&str, UnixMs) -> CatalogueResult<(Tenant, bool)>,
) -> Answer {
    run(catalog, admitted, now, create)
        .await
        .unwrap_or_else(Answer::refused)
}

async fn run<S: Sql>(
    catalog: &SqlCatalog<S>,
    admitted: Admitted,
    now: UnixMs,
    create: impl AsyncFn(&str, UnixMs) -> CatalogueResult<(Tenant, bool)>,
) -> Result<Answer, Code> {
    if admitted.call == Call::TenantCreate {
        let input: wire::TenantCreate = parse_request(&admitted.body)?;
        if input
            .jurisdiction
            .as_deref()
            .is_some_and(|j| j != wire::JURISDICTION_NONE)
        {
            return Err(Code::JurisdictionNotServed);
        }
        if input.limits.is_some() {
            return Err(Code::LimitsNotServed);
        }
        if input.rate_class.is_some() {
            return Err(Code::RateClassNotServed);
        }
        // Record-first tenant create integration point. The caller supplies
        // the authoritative created outcome; a pre-read cannot decide it.
        let (tenant, created) = from_store(create(&input.external_ref, now).await)?;
        return json(if created { 201 } else { 200 }, &tenant_answer(&tenant)?);
    }
    let tenant = admitted.tenant.as_ref().ok_or(Code::ServiceUnavailable)?;
    let owner = tenant.id.as_str();
    match admitted.call {
        Call::TenantRead { .. } => json(200, &tenant_answer(tenant)?),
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
        Call::Usage { .. } => json(200, &tenant_usage(catalog, owner, now).await?),
        Call::UsageBuckets { .. } => {
            let as_of_ms = timestamp(now)?;
            let (rows, next) = bucket_page(catalog, owner, &List::parse(&admitted.query)?).await?;
            let items = rows
                .into_iter()
                .map(|row| wire::BucketUsage {
                    bucket_id: row.id.to_string(),
                    bucket: row.name,
                    stored_bytes: row.bytes,
                    object_count: row.objects,
                    as_of_ms,
                })
                .collect();
            json(200, &wire::Page { items, next })
        }
        Call::ObjectList { .. } => {
            let input: wire::ObjectList = parse_request(&admitted.body)?;
            let bucket = owned(catalog, owner, &input.bucket_id).await?;
            json(200, &list_objects(catalog, owner, bucket, input).await?)
        }
        // Bucket create needs durable reservations. Keep the admitted but
        // unimplemented answer until that handler and its port are added.
        _ => Ok(Answer::unavailable(NOT_NOW_RETRY_AFTER_SECS)),
    }
}

fn from_store<T>(result: CatalogueResult<T>) -> Result<T, Code> {
    result.map_err(|_| Code::ServiceUnavailable)
}

fn timestamp(instant: UnixMs) -> Result<u64, Code> {
    u64::try_from(instant.0).map_err(|_| Code::ServiceUnavailable)
}

fn json(status: u16, value: &impl Serialize) -> Result<Answer, Code> {
    Ok(Answer {
        status,
        code: "",
        body: serde_json::to_vec(value).map_err(|_| Code::ServiceUnavailable)?,
        retry_after: None,
        allow: None,
    })
}

fn tenant_answer(t: &Tenant) -> Result<wire::Tenant, Code> {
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
        access: wire::TenantAccess::Full,
        limits: wire::Limits {
            storage_bytes: None,
            upload_24h_bytes: None,
            download_allowance_bytes: None,
            active_keys: MAX_ACTIVE_KEYS,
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
        stored_bytes: row.bytes,
        object_count: row.objects,
    })
}

async fn owned<S: Sql>(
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
) -> Result<wire::Usage, Code> {
    // Exact totals without an operator-wide aggregate or an unbounded SQL
    // statement. Each batch is a seek on (owner, name) with usage PK probes.
    const BATCH: u32 = 256;
    let (mut stored_bytes, mut object_count) = (0u64, 0u64);
    let mut after = String::new();
    loop {
        let rows = from_store(catalog.mgmt_bucket_page(owner, &after, BATCH).await)?;
        for row in &rows {
            stored_bytes = stored_bytes
                .checked_add(row.bytes)
                .ok_or(Code::ServiceUnavailable)?;
            object_count = object_count
                .checked_add(row.objects)
                .ok_or(Code::ServiceUnavailable)?;
        }
        if rows.len() < BATCH as usize {
            break;
        }
        after = rows
            .into_iter()
            .last()
            .ok_or(Code::ServiceUnavailable)?
            .name;
    }
    Ok(wire::Usage {
        as_of_ms: timestamp(now)?,
        stored_bytes,
        object_count,
        storage_limit_bytes: None,
        upload_24h: None,
        downloads: None,
        open_uploads: None,
    })
}

async fn list_objects<S: Sql>(
    catalog: &SqlCatalog<S>,
    owner: &str,
    bucket: OwnedBucket,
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
                &bucket.id,
                &ListQuery {
                    prefix: input.prefix.unwrap_or_default(),
                    delimiter: input.delimiter,
                    after,
                    skip_prefix,
                    max_keys: input.limit,
                },
            )
            .await,
    )?;
    let next = if page.next.is_some() {
        match (page.entries.last(), page.common_prefixes.last()) {
            (Some(entry), Some(prefix)) if entry.key.as_bytes() < prefix.as_bytes() => {
                Some(ObjectPosition::Prefix(prefix.clone()).encode())
            }
            (Some(entry), _) => Some(ObjectPosition::Key(entry.key.clone()).encode()),
            (None, Some(prefix)) => Some(ObjectPosition::Prefix(prefix.clone()).encode()),
            (None, None) => return Err(Code::ServiceUnavailable),
        }
    } else {
        None
    };
    let objects = page
        .entries
        .into_iter()
        .map(|row| {
            Ok(wire::ObjectEntry {
                key: row.key,
                size_bytes: row.size,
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
