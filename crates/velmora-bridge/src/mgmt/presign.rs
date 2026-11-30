//! Issues short-lived, path-style S3 download URLs for an owned bucket.

use velmora_mgmt_types::{wire, Code};
use velmora_s3_proto::{
    sign::{object_path, presign_get, valid_presign_host, SigningKey},
    storable_key, Target,
};

use super::gate::{Admitted, Answer, RETRY_AFTER_SECS};
use super::routes::{from_store, json, owned, timestamp};
use crate::config::{BridgeConfig, HostClass};
use crate::crypto::unwrap_secret;
use crate::entry::INTERNAL_KEY_PREFIX;
use crate::ports::{Catalog, GrantPut, Guard, Kek, Sql};
use crate::service::{admin::mint_key, s3_policy};
use crate::sql::SqlCatalog;
use crate::types::{Perm, UnixMs};

pub(super) async fn serve<S: Sql, K: Kek>(
    catalog: &SqlCatalog<S>,
    cfg: &BridgeConfig,
    owner: &str,
    admitted: &Admitted,
    now: UnixMs,
    kek: &K,
    log_event: impl FnOnce(&'static str),
) -> Result<Answer, Code> {
    if !admitted.query.is_empty() {
        return Err(Code::BadRequest);
    }
    let input: wire::Presign = wire::parse_request(&admitted.body)?;
    if !storable_key(&input.key) || matches!(input.key.as_str(), "." | "..") {
        return Err(Code::BadRequest);
    }

    let origin = match cfg.s3_hosts.iter().find(|h| h.class == HostClass::Customer) {
        Some(host) if !host.name.ends_with(".workers.dev") && host.name != "workers.dev" => {
            Some(("https", host.name.as_str(), false))
        }
        None if cfg.dev_trust_http => Some(("http", cfg.s3_host.as_str(), true)),
        _ => None,
    };
    let Some((scheme, host, dev_host)) =
        origin.filter(|(_, host, dev)| valid_presign_host(host, *dev))
    else {
        log_event("mgmt_presign_no_customer_host");
        return Err(Code::ServiceUnavailable);
    };
    let policy = s3_policy(cfg, host).map_err(|_| Code::InternalError)?;
    let bucket = owned(catalog, owner, &input.bucket_id).await?;
    let path = object_path(&bucket.name, &input.key).map_err(|_| Code::InternalError)?;

    let row = match from_store(catalog.internal_key(owner).await)? {
        Some(row) => row,
        None => {
            let Ok(minted) = mint_key(kek, INTERNAL_KEY_PREFIX, owner, now) else {
                log_event("mgmt_presign_mint");
                return Err(Code::InternalError);
            };
            drop(minted.secret);
            match from_store(catalog.create_internal_key(&minted.row).await)? {
                Guard::Applied(()) => minted.row,
                Guard::Lost => match from_store(catalog.internal_key(owner).await)? {
                    Some(winner) => winner,
                    None => return Ok(Answer::unavailable(RETRY_AFTER_SECS)),
                },
            }
        }
    };
    let akid = &row.access_key_id;
    if from_store(catalog.grant(akid, &bucket.id).await)? != Some(Perm::Ro) {
        match from_store(
            catalog
                .put_grant_if_present(akid, &bucket.id, Perm::Ro)
                .await,
        )? {
            GrantPut::Applied => {}
            GrantPut::CrossOwner => return Err(Code::BucketNotFound),
            GrantPut::Lost => return Ok(Answer::unavailable(RETRY_AFTER_SECS)),
            GrantPut::Narrowing => {
                log_event("mgmt_presign_internal_rw");
                return Err(Code::InternalError);
            }
        }
    }

    let secs = now.0.div_euclid(1000);
    let target = {
        let secret = match unwrap_secret(kek, row.kek_version, akid, &row.secret_wrapped) {
            Ok(secret) => secret,
            Err(_) => {
                log_event("mgmt_presign_unwrap");
                return Err(Code::InternalError);
            }
        };
        let signing_key = SigningKey {
            access_key: akid,
            secret: &secret,
            region: &cfg.region,
        };
        presign_get(&signing_key, host, dev_host, secs, input.expires_s, &path)
            .map_err(|_| Code::InternalError)?
    };
    if !Target::parse(&target, &policy)
        .is_ok_and(|t| t.bucket == bucket.name && t.key.as_deref() == Some(&input.key))
    {
        log_event("mgmt_presign_selfcheck");
        return Err(Code::InternalError);
    }

    json(
        200,
        &wire::Presigned {
            url: format!("{scheme}://{host}{target}"),
            expires_at_ms: timestamp(UnixMs((secs + i64::from(input.expires_s)) * 1000))?,
        },
    )
}
