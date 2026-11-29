//! `/v1/tenants/{t}/keys`: a tenant's S3 keys.
//!
//! | Call | Answer |
//! |---|---|
//! | `GET …/keys?kind=&after=&limit=` | `200`, a page in (`created_at_ms`, id) order; never a revoked key or a secret |
//! | `GET …/keys/{k}` | `200` the key, never its secret, `revoked` once revoked; `404 key_not_found` for any key of another tenant |
//! | `POST …/keys` | `201` the key and its secret, once; a replay `201` with `secret_access_key: null` |
//! | `PATCH …/keys/{k}` | `200` the key: a rename, a grant list, or both |
//! | `DELETE …/keys/{k}` | `204`, first or repeat |
//!
//! **Create** is a capped opening call (`crate::idem`, case 1). The plane
//! checks the body, the scope (`keys:write_rw`, confirmed, when any grant
//! is `rw`), then the stored answer of the `Idempotency-Key`, then that
//! every granted bucket is the tenant's (`404 bucket_not_found`
//! otherwise, the answer for a missing bucket) and that the tenant has
//! fewer than [`MAX_ACTIVE_KEYS`] keys (`409 key_limit_reached`). It
//! mints the key (`service::admin::mint_key`, the one minting path) and
//! writes, in one batch, the idempotency row, the key row, its name and
//! revision, each grant by the owner-checked grant write, a guard on the
//! number of grants and a guard on the tenant's number of keys
//! ([`SqlCatalog::mgmt_key_create_once`]). The secret is in the answer
//! of the call that applied, and nowhere else: the stored answer has
//! `secret_access_key: null`, the key row holds it wrapped under the KEK,
//! and no log line, error or `Debug` carries it. An applied create asks
//! for the bounded sweep of expired idempotency rows after the answer
//! (`schedule_idem_sweep`, which the Worker runs under `waitUntil`).
//!
//! **The key cap** counts every key of the tenant that is not revoked,
//! active or disabled, keys moved in by `/_admin/tenants/<t>/assign`
//! too. The batch's guard counts again after its own insert, so
//! concurrent creates never pass 20: on PostgreSQL each write batch
//! holds the W1 lock and the guard reads every batch committed before.
//!
//! **Update** follows the contract's order (`wire::KeyUpdate`): the stored
//! answer of the same request; the key already as asked (`200`, nothing
//! written); another request under the key (`422`); `if_seq` not the
//! key's revision (`409 key_changed`); then the change. A change that is
//! not a narrowing of the current grants (a bucket added, or `ro` to
//! `rw`) is a widening: `principals:write`, the confirmed token, and a
//! capped opening call with a stored answer. A rename or a narrowing is a
//! closing call on the standard token and keeps no row.
//!
//! **Not durable across a restore** (an M1 known limit): a narrowing or a
//! rename is a catalogue change only. A catalogue restored to a point
//! before it has the old grants and name again; the operator re-applies
//! them from `kofra-api`'s audit log (`workers/s3-bridge/ops/README.md`).
//! A revoke is durable: its record comes first.
//!
//! **Revoke** stores the recovery record `m/rk/<id>` first
//! (`service::admin::record_revocation`), then deletes the key's grants
//! and its row and marks it revoked under the tenant, in one batch
//! guarded on the key being the tenant's. The next request with the key,
//! signed or presigned, finds no key. A repeat answers `204`; a key of
//! another tenant, revoked or not, answers `404 key_not_found`.
//!
//! **The internal key** (id prefix `AIVL`, velmora's own signing key of
//! the tenant, not minted yet) is never listed or counted against the cap; a read,
//! update or revoke of it answers `403 internal_key_refused` and writes
//! nothing.
//!
//! **Not served in M1:** disabling and enabling a key (the contract has
//! no such field); a key of kind `app_password` is never created here,
//! only shown when it exists.

use velmora_mgmt_types::{
    idem::{fingerprint, key_hash},
    position::KeyPosition,
    query::KeyQuery,
    wire::{self, parse_request, Access},
    Code,
};

use super::gate::{Admitted, Answer, Plane, CLOSED_RETRY_AFTER_SECS, RETRY_AFTER_SECS};
use super::route::Call;
use super::routes::MAX_ACTIVE_KEYS;
use super::token::{allows, Scope};
use crate::entry::{KeyKind, INTERNAL_KEY_PREFIX};
use crate::idem::{admit, Admit, Once, OnceOutcome, Scope as IdemScope, StoredAnswer, SWEEP_LIMIT};
use crate::ports::{BlobStore, Catalog, Guard, Kek, Sql};
use crate::service::admin::{mint_key, record_revocation, MintedKey};
use crate::sql::mgmt_keys::{KeyChange, KindFilter, MgmtGrant, MgmtKey};
use crate::sql::SqlCatalog;
use crate::types::{KeyStatus, Perm, Tenant, UnixMs};

fn store<T>(result: crate::types::Result<T>) -> Result<T, Code> {
    result.map_err(|_| Code::ServiceUnavailable)
}

fn perm(access: Access) -> Perm {
    match access {
        Access::Ro => Perm::Ro,
        Access::Rw => Perm::Rw,
    }
}

fn access(perm: Perm) -> Access {
    match perm {
        Perm::Ro => Access::Ro,
        Perm::Rw => Access::Rw,
    }
}

fn timestamp(instant: UnixMs) -> Result<u64, Code> {
    u64::try_from(instant.0)
        .ok()
        .filter(|ms| *ms <= velmora_mgmt_types::ids::MAX_SAFE_INTEGER)
        .ok_or(Code::InternalError)
}

fn key_answer(key: &MgmtKey) -> Result<wire::Key, Code> {
    Ok(wire::Key {
        id: key.id.clone(),
        kind: match KeyKind::of(&key.id) {
            KeyKind::S3 => wire::KeyKind::S3,
            KeyKind::AppPassword => wire::KeyKind::AppPassword,
        },
        name: key.name.clone(),
        status: match (key.revoked, key.status) {
            (true, _) => wire::KeyStatus::Revoked,
            (false, KeyStatus::Active) => wire::KeyStatus::Active,
            (false, KeyStatus::Disabled) => wire::KeyStatus::Disabled,
        },
        grants: key
            .grants
            .iter()
            .map(|g| wire::Grant {
                bucket_id: g.bucket_id.clone(),
                bucket_name: g.bucket_name.clone(),
                access: access(g.perm),
            })
            .collect(),
        created_at_ms: timestamp(key.created_at)?,
        last_used_at_ms: None,
        seq: key.seq,
    })
}

fn json(status: u16, value: &impl serde::Serialize) -> Result<Answer, Code> {
    Ok(Answer {
        status,
        code: "",
        body: serde_json::to_vec(value).map_err(|_| Code::InternalError)?,
        retry_after: None,
        allow: None,
    })
}

fn stored(answer: &StoredAnswer) -> Answer {
    Answer {
        status: answer.status(),
        code: "",
        body: answer.body().as_bytes().to_vec(),
        retry_after: None,
        allow: None,
    }
}

fn no_content() -> Answer {
    Answer {
        status: 204,
        code: "",
        body: Vec::new(),
        retry_after: None,
        allow: None,
    }
}

fn not_now(code: Code) -> Answer {
    match code {
        Code::ServiceUnavailable => Answer::unavailable(RETRY_AFTER_SECS),
        code => Answer::refused(code),
    }
}

/// The grant list of a request, by bucket id (a list holds a bucket once).
fn grant_list(grants: &[wire::GrantIn]) -> Vec<(String, Perm)> {
    let mut list: Vec<(String, Perm)> = grants
        .iter()
        .map(|g| (g.bucket_id.clone(), perm(g.access)))
        .collect();
    list.sort_by(|a, b| a.0.cmp(&b.0));
    list
}

/// The grants of `list` with their bucket names, when every bucket is the
/// tenant's; `None` when one is not (missing, or another tenant's: the
/// same answer).
async fn owned_grants<S: Sql>(
    catalog: &SqlCatalog<S>,
    tenant: &str,
    list: &[(String, Perm)],
) -> Result<Option<Vec<MgmtGrant>>, Code> {
    let ids: Vec<&str> = list.iter().map(|(id, _)| id.as_str()).collect();
    let owned = store(catalog.mgmt_owned_buckets(tenant, &ids).await)?;
    if owned.len() != list.len() {
        return Ok(None);
    }
    Ok(Some(
        list.iter()
            .zip(owned)
            .map(|((id, perm), (owned_id, name))| {
                debug_assert_eq!(*id, owned_id);
                MgmtGrant {
                    bucket_id: owned_id,
                    bucket_name: Some(name),
                    perm: *perm,
                }
            })
            .collect(),
    ))
}

/// The idempotency scope and fingerprint of an admitted write. The
/// fingerprint takes `body` (for a key update, its fingerprint body).
fn idem(admitted: &Admitted, tenant: &str, body: &[u8]) -> Result<(IdemScope, [u8; 32]), Code> {
    let key = admitted
        .idempotency_key
        .as_deref()
        .ok_or(Code::IdempotencyKeyRequired)?;
    let scope = IdemScope::new(tenant, None, &key_hash(key));
    let fp = fingerprint(
        admitted.class,
        admitted.call.route().0,
        &admitted.target,
        admitted.acting.as_deref(),
        body,
    );
    Ok((scope, fp))
}

/// Serves a key call of an admitted request for its (active) tenant.
pub(super) async fn serve<S: Sql, B: BlobStore, K: Kek>(
    plane: &Plane<'_, SqlCatalog<S>, B>,
    admitted: &Admitted,
    tenant: &Tenant,
    now: UnixMs,
    kek: &K,
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let catalog = plane.catalog;
    let t = tenant.id.as_str();
    if !matches!(admitted.call, Call::KeyList { .. }) && !admitted.query.is_empty() {
        return Err(Code::BadRequest);
    }
    match &admitted.call {
        Call::KeyList { .. } => list(catalog, t, &admitted.query).await,
        Call::KeyRead { key, .. } => {
            let key = match live(catalog, t, key).await? {
                Some(key) => key,
                None => store(catalog.mgmt_key_revoked(t, key).await)?.ok_or(Code::KeyNotFound)?,
            };
            json(200, &key_answer(&key)?)
        }
        Call::KeyCreate { .. } => create(catalog, admitted, t, now, kek, schedule_idem_sweep).await,
        Call::KeyUpdate { key, .. } => update(catalog, admitted, t, key, schedule_idem_sweep).await,
        Call::KeyRevoke { key, .. } => revoke(plane, t, key, now, kek).await,
        _ => Err(Code::InternalError),
    }
}

/// The live key `akid` of `t`. The tenant's internal key answers `403
/// internal_key_refused`: no call of this plane reads, changes or revokes
/// it. A key of another tenant, or of none, is `None` ("not found").
async fn live<S: Sql>(
    catalog: &SqlCatalog<S>,
    t: &str,
    akid: &str,
) -> Result<Option<MgmtKey>, Code> {
    let key = store(catalog.mgmt_key(t, akid).await)?;
    if key.is_some() && akid.starts_with(INTERNAL_KEY_PREFIX) {
        return Err(Code::InternalKeyRefused);
    }
    Ok(key)
}

async fn list<S: Sql>(catalog: &SqlCatalog<S>, t: &str, query: &str) -> Result<Answer, Code> {
    let query = KeyQuery::parse(query)?;
    let after = query.list.after_as(KeyPosition::parse)?;
    let kind = match query.kind {
        None => KindFilter::All,
        Some(wire::KeyKind::S3) => KindFilter::S3,
        Some(wire::KeyKind::AppPassword) => KindFilter::AppPassword,
    };
    let limit = query.list.limit;
    let mut keys = store(
        catalog
            .mgmt_key_page(
                t,
                kind,
                after.as_ref().map(|p| (p.created_ms, p.id.as_str())),
                limit + 1,
            )
            .await,
    )?;
    let next = if keys.len() > limit as usize {
        keys.truncate(limit as usize);
        match keys.last() {
            Some(last) => Some(
                KeyPosition {
                    created_ms: timestamp(last.created_at)?,
                    id: last.id.clone(),
                }
                .encode(),
            ),
            None => None,
        }
    } else {
        None
    };
    let items = keys.iter().map(key_answer).collect::<Result<Vec<_>, _>>()?;
    json(200, &wire::Page { items, next })
}

/// The answer of a create with its secret: the stored answer's bytes
/// with the secret in place of its one `"secret_access_key":null`. Built
/// by hand, so the secret is copied once, into the answer, and never
/// through a JSON tree. The pattern occurs once: inside a JSON string a
/// `"` is escaped, so no name can hold it.
fn with_secret(stored: &str, secret: &[u8]) -> Result<Vec<u8>, Code> {
    const FIELD: &str = "\"secret_access_key\":null";
    let mut found = stored.match_indices(FIELD);
    let (Some((at, _)), None) = (found.next(), found.next()) else {
        return Err(Code::InternalError);
    };
    // A minted secret is ASCII letters and digits: nothing to escape.
    if !secret.iter().all(u8::is_ascii_alphanumeric) {
        return Err(Code::InternalError);
    }
    let mut out = Vec::with_capacity(stored.len() + secret.len() + 2);
    out.extend_from_slice(&stored.as_bytes()[..at]);
    out.extend_from_slice(b"\"secret_access_key\":\"");
    out.extend_from_slice(secret);
    out.push(b'"');
    out.extend_from_slice(&stored.as_bytes()[at + FIELD.len()..]);
    Ok(out)
}

async fn create<S: Sql, K: Kek>(
    catalog: &SqlCatalog<S>,
    admitted: &Admitted,
    t: &str,
    now: UnixMs,
    kek: &K,
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let input: wire::KeyCreate = parse_request(&admitted.body)?;
    if input.grants.iter().any(|g| g.access == Access::Rw)
        && !allows(admitted.class, Scope::KeysWriteRw)
    {
        return Err(Code::InsufficientScope);
    }
    let (scope, fp) = idem(admitted, t, &admitted.body)?;
    let rid = match store(admit(catalog, &scope, &fp).await)? {
        Admit::Replay(answer) => return Ok(stored(&answer)),
        Admit::Reused => return Err(Code::IdempotencyKeyReused),
        Admit::Fresh(rid) => rid,
    };
    let list = grant_list(&input.grants);
    let grants = match create_checks(catalog, t, &list).await? {
        Ok(grants) => grants,
        // An identical request may have applied since the admit (and
        // reached the cap itself): its answer wins over the refusal.
        Err(code) => {
            return match store(admit(catalog, &scope, &fp).await)? {
                Admit::Replay(answer) => Ok(stored(&answer)),
                Admit::Reused => Err(Code::IdempotencyKeyReused),
                Admit::Fresh(_) => Err(code),
            }
        }
    };

    let MintedKey { row, secret } =
        mint_key(kek, KeyKind::S3.prefix(), t, now).map_err(|_| Code::ServiceUnavailable)?;
    let key = MgmtKey {
        id: row.access_key_id.clone(),
        status: KeyStatus::Active,
        revoked: false,
        created_at: row.created_at,
        name: input.name.clone(),
        seq: 1,
        grants,
    };
    let without = serde_json::to_vec(&wire::KeyCreated {
        key: key_answer(&key)?,
        secret_access_key: None,
    })
    .map_err(|_| Code::InternalError)?;
    let answer = std::str::from_utf8(&without)
        .ok()
        .and_then(|body| StoredAnswer::new(201, body).ok())
        .ok_or(Code::InternalError)?;
    let once = Once {
        scope,
        fingerprint: fp,
        rid,
        answer,
    };
    let outcome = store(
        catalog
            .mgmt_key_create_once(&once, &row, input.name.as_deref(), &list, MAX_ACTIVE_KEYS)
            .await,
    )?;
    match outcome {
        OnceOutcome::Applied => {
            let answer = Answer {
                status: 201,
                code: "",
                body: with_secret(once.answer.body(), &secret[..])?,
                retry_after: None,
                allow: None,
            };
            schedule_idem_sweep(SWEEP_LIMIT);
            Ok(answer)
        }
        OnceOutcome::Replay(answer) => Ok(stored(&answer)),
        OnceOutcome::Reused => Err(Code::IdempotencyKeyReused),
        OnceOutcome::Closed => Ok(Answer::unavailable(CLOSED_RETRY_AFTER_SECS)),
        // A guard failed: the cap was reached, or a bucket moved away,
        // since the checks above. Nothing was written.
        OnceOutcome::Refused => match create_checks(catalog, t, &list).await? {
            Err(code) => Err(code),
            Ok(_) => Err(Code::ServiceUnavailable),
        },
    }
}

/// The refusals of a key create, before anything is written: a granted
/// bucket that is not the tenant's (`404 bucket_not_found`, as for one
/// that does not exist), then the key cap (`409 key_limit_reached`).
/// `Ok(Ok(grants))` with the bucket names when the create may go ahead.
async fn create_checks<S: Sql>(
    catalog: &SqlCatalog<S>,
    t: &str,
    list: &[(String, Perm)],
) -> Result<Result<Vec<MgmtGrant>, Code>, Code> {
    let Some(grants) = owned_grants(catalog, t, list).await? else {
        return Ok(Err(Code::BucketNotFound));
    };
    if store(catalog.mgmt_key_count(t).await)? >= u64::from(MAX_ACTIVE_KEYS) {
        return Ok(Err(Code::KeyLimitReached));
    }
    Ok(Ok(grants))
}

/// Whether `new` gives no more than `current`: every bucket of it is in
/// `current`, with the same access or `ro` where `current` has `rw`.
fn narrows(new: &[(String, Perm)], current: &[MgmtGrant]) -> bool {
    new.iter().all(|(id, perm)| {
        current
            .iter()
            .any(|g| g.bucket_id == *id && (g.perm == *perm || *perm == Perm::Ro))
    })
}

async fn update<S: Sql>(
    catalog: &SqlCatalog<S>,
    admitted: &Admitted,
    t: &str,
    akid: &str,
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let input: wire::KeyUpdate = parse_request(&admitted.body)?;
    let current = live(catalog, t, akid).await?.ok_or(Code::KeyNotFound)?;
    let (scope, fp) = idem(admitted, t, &input.fingerprint_body())?;
    // (1) The same request, applied: its stored answer.
    let row = store(catalog.idem_find(&scope).await)?;
    if let Some(row) = &row {
        if row.fingerprint == fp {
            return Ok(stored(&row.answer));
        }
    }
    let list = input.grants.as_deref().map(grant_list);
    let current_list: Vec<(String, Perm)> = current
        .grants
        .iter()
        .map(|g| (g.bucket_id.clone(), g.perm))
        .collect();
    // (2) The key already as asked: its state, and nothing is written.
    let same_name = input.name.is_none() || input.name == current.name;
    let same_grants = list.as_ref().is_none_or(|l| *l == current_list);
    if same_name && same_grants {
        return json(200, &key_answer(&current)?);
    }
    // (3) Another request under this key.
    if row.is_some() {
        return Err(Code::IdempotencyKeyReused);
    }
    // (4) A revision the caller did not read.
    if input.if_seq != current.seq {
        return Err(Code::KeyChanged);
    }
    // (5) The change.
    let widening = list.as_ref().is_some_and(|l| !narrows(l, &current.grants));
    if widening && !allows(admitted.class, Scope::PrincipalsWrite) {
        return Err(Code::InsufficientScope);
    }
    let grants = match &list {
        Some(l) => owned_grants(catalog, t, l)
            .await?
            .ok_or(Code::BucketNotFound)?,
        None => current.grants.clone(),
    };
    let name = input.name.clone().or_else(|| current.name.clone());
    let changed = MgmtKey {
        name: name.clone(),
        seq: current.seq + 1,
        grants,
        ..current.clone()
    };
    let body = key_answer(&changed)?;
    let change = KeyChange {
        tenant: t,
        key: akid,
        if_seq: input.if_seq,
        name: name.as_deref(),
        grants: list.as_deref(),
        read_grants: &current_list,
    };
    let once = if widening {
        let text = serde_json::to_string(&body).map_err(|_| Code::InternalError)?;
        Some(Once {
            scope,
            fingerprint: fp,
            rid: crate::idem::Rid::random().map_err(|_| Code::ServiceUnavailable)?,
            answer: StoredAnswer::new(200, text).map_err(|_| Code::InternalError)?,
        })
    } else {
        None
    };
    match store(catalog.mgmt_key_update(&change, once.as_ref()).await)? {
        // A widening answers its stored bytes, as its replay will.
        OnceOutcome::Applied => match &once {
            Some(once) => {
                schedule_idem_sweep(SWEEP_LIMIT);
                Ok(stored(&once.answer))
            }
            None => json(200, &body),
        },
        OnceOutcome::Replay(answer) => Ok(stored(&answer)),
        OnceOutcome::Reused => Err(Code::IdempotencyKeyReused),
        OnceOutcome::Closed => Ok(Answer::unavailable(CLOSED_RETRY_AFTER_SECS)),
        // A guard failed: nothing was written. Say why, from a re-read.
        OnceOutcome::Refused => {
            let Some(now) = store(catalog.mgmt_key(t, akid).await)? else {
                return Err(Code::KeyNotFound);
            };
            // A newer revision, or grants changed outside this plane
            // (`/_admin`) since they were read: the caller re-reads.
            let now_list: Vec<(String, Perm)> = now
                .grants
                .iter()
                .map(|g| (g.bucket_id.clone(), g.perm))
                .collect();
            if now.seq != input.if_seq || now_list != current_list {
                return Err(Code::KeyChanged);
            }
            match &list {
                Some(l) if owned_grants(catalog, t, l).await?.is_none() => {
                    Err(Code::BucketNotFound)
                }
                _ => Err(Code::ServiceUnavailable),
            }
        }
    }
}

async fn revoke<S: Sql, B: BlobStore, K: Kek>(
    plane: &Plane<'_, SqlCatalog<S>, B>,
    t: &str,
    akid: &str,
    now: UnixMs,
    kek: &K,
) -> Result<Answer, Code> {
    let catalog = plane.catalog;
    let revoked = || async {
        match store(catalog.mgmt_key_revoked(t, akid).await)? {
            Some(_) => Ok(no_content()),
            None => Err(Code::KeyNotFound),
        }
    };
    if live(catalog, t, akid).await?.is_none() {
        return revoked().await;
    }
    match record_revocation(catalog, plane.safety, kek, akid, now).await {
        Ok(true) => {}
        Ok(false) | Err(_) => return Ok(not_now(Code::ServiceUnavailable)),
    }
    match store(catalog.mgmt_key_revoke(t, akid, now).await)? {
        Guard::Applied(()) => Ok(no_content()),
        // Revoked by a call that ran beside this one, or moved away.
        Guard::Lost => revoked().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secret_takes_the_place_of_the_null_and_nothing_else_changes() {
        let stored = r#"{"id":"AKVLX","secret_access_key":null,"seq":1}"#;
        let with = with_secret(stored, b"Abc123").unwrap();
        assert_eq!(
            with,
            br#"{"id":"AKVLX","secret_access_key":"Abc123","seq":1}"#.to_vec()
        );
        // No field, or two, or a secret that would need escaping.
        for stored in [
            r#"{"id":"x"}"#,
            r#"{"a":{"secret_access_key":null},"secret_access_key":null}"#,
        ] {
            assert_eq!(with_secret(stored, b"s"), Err(Code::InternalError));
        }
        assert_eq!(
            with_secret(r#"{"secret_access_key":null}"#, b"a\"b"),
            Err(Code::InternalError)
        );
        // A name that spells the field is escaped, so it is no match.
        let name = serde_json::to_string(&serde_json::json!({
            "name": "\"secret_access_key\":null",
            "secret_access_key": null,
        }))
        .unwrap();
        let with = with_secret(&name, b"S").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&with).unwrap();
        assert_eq!(v["secret_access_key"], "S");
        assert_eq!(v["name"], "\"secret_access_key\":null");
    }

    #[test]
    fn a_narrowing_gives_no_bucket_and_no_access_the_key_lacks() {
        let current = [
            MgmtGrant {
                bucket_id: "b_1".into(),
                bucket_name: None,
                perm: Perm::Rw,
            },
            MgmtGrant {
                bucket_id: "b_2".into(),
                bucket_name: None,
                perm: Perm::Ro,
            },
        ];
        let l = |v: &[(&str, Perm)]| -> Vec<(String, Perm)> {
            v.iter().map(|(b, p)| ((*b).to_string(), *p)).collect()
        };
        assert!(narrows(&l(&[]), &current));
        assert!(narrows(&l(&[("b_1", Perm::Ro)]), &current));
        assert!(narrows(
            &l(&[("b_1", Perm::Rw), ("b_2", Perm::Ro)]),
            &current
        ));
        assert!(!narrows(&l(&[("b_2", Perm::Rw)]), &current));
        assert!(!narrows(&l(&[("b_3", Perm::Ro)]), &current));
    }
}
