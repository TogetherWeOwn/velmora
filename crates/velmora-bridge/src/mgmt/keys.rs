//! Changes to grants are catalogue-only. Before restoring an older copy,
//! revoke keys narrowed since that snapshot and retain the independent
//! revocation records (see the restore procedure in the ops guide).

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
use crate::crypto::{bind_prefixes, GrantPrefixes};
use crate::entry::{is_internal_key, KeyKind};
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
                prefix: g.prefix.clone(),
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

fn limits(grants: &[wire::GrantIn]) -> GrantPrefixes {
    grants
        .iter()
        .filter_map(|g| Some((g.bucket_id.clone(), g.prefix.clone()?)))
        .collect()
}

fn grant_list(grants: &[wire::GrantIn]) -> Vec<(String, Perm)> {
    let mut list: Vec<(String, Perm)> = grants
        .iter()
        .map(|g| (g.bucket_id.clone(), perm(g.access)))
        .collect();
    list.sort_by(|a, b| a.0.cmp(&b.0));
    list
}

async fn owned_grants<S: Sql>(
    catalog: &SqlCatalog<S>,
    tenant: &str,
    list: &[(String, Perm)],
    prefixes: &GrantPrefixes,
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
                    prefix: prefixes.get(id).cloned(),
                }
            })
            .collect(),
    ))
}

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
        Call::KeyCreate { .. } => create(plane, admitted, t, now, kek, schedule_idem_sweep).await,
        Call::KeyUpdate { key, .. } => {
            update(plane, admitted, t, key, kek, schedule_idem_sweep).await
        }
        Call::KeyRevoke { key, .. } => revoke(plane, t, key, now, kek).await,
        _ => Err(Code::InternalError),
    }
}

async fn live<S: Sql>(
    catalog: &SqlCatalog<S>,
    t: &str,
    akid: &str,
) -> Result<Option<MgmtKey>, Code> {
    let key = store(catalog.mgmt_key(t, akid).await)?;
    if key.is_some() && is_internal_key(akid) {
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

async fn create<S: Sql, B: BlobStore, K: Kek>(
    plane: &Plane<'_, SqlCatalog<S>, B>,
    admitted: &Admitted,
    t: &str,
    now: UnixMs,
    kek: &K,
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let catalog = plane.catalog;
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
    let prefixes = limits(&input.grants);
    if !plane.grant_prefix_writes && !prefixes.is_empty() {
        return Err(Code::GrantLimitsNotServed);
    }
    let grants = match create_checks(catalog, t, &list, &prefixes).await? {
        Ok(grants) => grants,
        Err(code) => {
            return match store(admit(catalog, &scope, &fp).await)? {
                Admit::Replay(answer) => Ok(stored(&answer)),
                Admit::Reused => Err(Code::IdempotencyKeyReused),
                Admit::Fresh(_) => Err(code),
            }
        }
    };

    let (prefix, limits) = if let Some(scope) = &input.scope {
        let issued = timestamp(now)?;
        if scope.expires_at_ms <= issued || scope.expires_at_ms - issued > 3_600_000 {
            return Err(Code::BadRequest);
        }
        let limits =
            serde_json::to_vec(&(&grants[0].bucket_id, scope)).map_err(|_| Code::InternalError)?;
        if limits.len() + crate::service::admin::SECRET_LEN > crate::crypto::MAX_SECRET_LEN {
            return Err(Code::BadRequest);
        }
        (crate::entry::SCOPED_KEY_PREFIX, limits)
    } else {
        (KeyKind::S3.prefix(), Vec::new())
    };
    let MintedKey { mut row, secret } =
        mint_key(kek, prefix, &limits, t, now).map_err(|_| Code::ServiceUnavailable)?;
    if !prefixes.is_empty() {
        row.secret_wrapped = store(bind_prefixes(kek, &row, &prefixes))?;
    }
    let key = MgmtKey {
        id: row.access_key_id.clone(),
        status: KeyStatus::Active,
        revoked: false,
        created_at: row.created_at,
        name: input.name.clone(),
        seq: 1,
        grants,
        limits: prefixes.clone(),
    };
    let without = serde_json::to_vec(&wire::KeyCreated {
        key: key_answer(&key)?,
        scope: input.scope,
        secret_access_key: None,
    })
    .map_err(|_| Code::InternalError)?;
    if without.len() > wire::MAX_STORED_ANSWER_BYTES {
        return Err(Code::BadRequest);
    }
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
        OnceOutcome::Refused => match create_checks(catalog, t, &list, &prefixes).await? {
            Err(code) => Err(code),
            Ok(_) => Err(Code::ServiceUnavailable),
        },
    }
}

async fn create_checks<S: Sql>(
    catalog: &SqlCatalog<S>,
    t: &str,
    list: &[(String, Perm)],
    prefixes: &GrantPrefixes,
) -> Result<Result<Vec<MgmtGrant>, Code>, Code> {
    let Some(grants) = owned_grants(catalog, t, list, prefixes).await? else {
        return Ok(Err(Code::BucketNotFound));
    };
    if store(catalog.mgmt_key_count(t).await)? >= u64::from(MAX_ACTIVE_KEYS) {
        return Ok(Err(Code::KeyLimitReached));
    }
    Ok(Ok(grants))
}

fn narrows(new: &[(String, Perm)], prefixes: &GrantPrefixes, current: &[MgmtGrant]) -> bool {
    new.iter().all(|(id, perm)| {
        current.iter().any(|g| {
            g.bucket_id == *id
                && (g.perm == *perm || *perm == Perm::Ro)
                && g.prefix
                    .as_ref()
                    .is_none_or(|p| prefixes.get(id).is_some_and(|n| n.starts_with(p)))
        })
    })
}

async fn update<S: Sql, B: BlobStore, K: Kek>(
    plane: &Plane<'_, SqlCatalog<S>, B>,
    admitted: &Admitted,
    t: &str,
    akid: &str,
    kek: &K,
    schedule_idem_sweep: impl FnOnce(u32),
) -> Result<Answer, Code> {
    let catalog = plane.catalog;
    let input: wire::KeyUpdate = parse_request(&admitted.body)?;
    let current = live(catalog, t, akid).await?.ok_or(Code::KeyNotFound)?;
    let (scope, fp) = idem(admitted, t, &input.fingerprint_body())?;
    let row = store(catalog.idem_find(&scope).await)?;
    if let Some(row) = &row {
        if row.fingerprint == fp {
            return Ok(stored(&row.answer));
        }
    }
    let list = input.grants.as_deref().map(grant_list);
    #[expect(clippy::disallowed_methods)]
    let prefixes = input.grants.as_deref().map(limits).unwrap_or_default();
    let old: GrantPrefixes = current
        .grants
        .iter()
        .filter_map(|g| Some((g.bucket_id.clone(), g.prefix.clone()?)))
        .collect();
    let current_list: Vec<(String, Perm)> = current
        .grants
        .iter()
        .map(|g| (g.bucket_id.clone(), g.perm))
        .collect();
    let same_name = input.name.is_none() || input.name == current.name;
    let same_grants = list
        .as_ref()
        .is_none_or(|l| *l == current_list && prefixes == current.limits);
    if same_name && same_grants {
        return json(200, &key_answer(&current)?);
    }
    if row.is_some() {
        return Err(Code::IdempotencyKeyReused);
    }
    if input.if_seq != current.seq {
        return Err(Code::KeyChanged);
    }
    let widening = list
        .as_ref()
        .is_some_and(|l| !narrows(l, &prefixes, &current.grants));
    if widening && !allows(admitted.class, Scope::PrincipalsWrite) {
        return Err(Code::InsufficientScope);
    }
    if let Some(grants) = &input.grants {
        if !plane.grant_prefix_writes && (!old.is_empty() || !prefixes.is_empty()) {
            return Err(Code::GrantLimitsNotServed);
        }
        // Older clients omit every prefix when editing another bucket.
        // Confirmation authorizes widening, but cannot resolve that omission.
        if grants
            .iter()
            .any(|g| g.prefix.is_none() && old.contains_key(&g.bucket_id))
        {
            return Err(Code::BadRequest);
        }
    }
    let grants = match &list {
        Some(l) => owned_grants(catalog, t, l, &prefixes)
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
    let rewrap = if list.is_some() && current.limits != prefixes {
        let row = store(catalog.access_key(akid).await)?.ok_or(Code::KeyNotFound)?;
        let new = store(bind_prefixes(kek, &row, &prefixes))?;
        Some((row.secret_wrapped, new))
    } else {
        None
    };
    let change = KeyChange {
        rewrap,
        tenant: t,
        key: akid,
        if_seq: input.if_seq,
        name: name.as_deref(),
        grants: list.as_deref(),
        read_grants: &current_list,
    };
    let once = if widening {
        let text = serde_json::to_string(&body).map_err(|_| Code::InternalError)?;
        if text.len() > wire::MAX_STORED_ANSWER_BYTES {
            return Err(Code::BadRequest);
        }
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
        OnceOutcome::Refused => {
            let Some(now) = store(catalog.mgmt_key(t, akid).await)? else {
                return Err(Code::KeyNotFound);
            };
            let now_list: Vec<(String, Perm)> = now
                .grants
                .iter()
                .map(|g| (g.bucket_id.clone(), g.perm))
                .collect();
            if now.seq != input.if_seq || now_list != current_list {
                return Err(Code::KeyChanged);
            }
            match &list {
                Some(l) if owned_grants(catalog, t, l, &prefixes).await?.is_none() => {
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
        let name = serde_json::to_string(&serde_json::json!({
            "name": "\"secret_access_key\":null",
            "secret_access_key": null,
        }))
        .unwrap();
        let with = with_secret(&name, b"S").unwrap();
        #[expect(clippy::disallowed_types)]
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
                prefix: None,
                perm: Perm::Rw,
            },
            MgmtGrant {
                bucket_id: "b_2".into(),
                bucket_name: None,
                prefix: None,
                perm: Perm::Ro,
            },
        ];
        let l = |v: &[(&str, Perm)]| -> Vec<(String, Perm)> {
            v.iter().map(|(b, p)| ((*b).to_string(), *p)).collect()
        };
        let none = GrantPrefixes::new();
        assert!(narrows(&l(&[]), &none, &current));
        assert!(narrows(&l(&[("b_1", Perm::Ro)]), &none, &current));
        assert!(narrows(
            &l(&[("b_1", Perm::Rw), ("b_2", Perm::Ro)]),
            &none,
            &current
        ));
        assert!(!narrows(&l(&[("b_2", Perm::Rw)]), &none, &current));
        assert!(!narrows(&l(&[("b_3", Perm::Ro)]), &none, &current));
    }
}
