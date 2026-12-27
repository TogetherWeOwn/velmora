use futures_util::StreamExt;
#[expect(clippy::disallowed_types)]
use serde_json::Value;
use velmora_mgmt_types::headers::{ACTING_OWNER_REF, IDEMPOTENCY_KEY};
use velmora_mgmt_types::idem::{fingerprint, TokenClass as WireTokenClass};
use velmora_mgmt_types::ids::{valid_idempotency_key, valid_owner_ref};
use velmora_mgmt_types::wire::MAX_REQUEST_BYTES;
use velmora_mgmt_types::Code;

use crate::config::Maintenance;
use crate::mgmt::route::{route, Call};
use crate::mgmt::token::{allows, Presented, Scope, TokenClass, TokenHashes};
use crate::ports::{BlobStore, Catalog};
use crate::tenancy::{management_open, management_token_disabled};
use crate::types::{Body, S3Request, Tenant, TenantState, TenantSuspensionMode};

pub const SWITCH: &str = "MGMT_ENTRY";

pub const PRESIGN_SWITCH: &str = "MGMT_OBJECTS_PRESIGN";

pub fn presign_enabled(value: Option<&str>) -> bool {
    value == Some("true")
}

pub const MAX_TARGET_BYTES: usize = 8 * 1024;

pub const RETRY_AFTER_SECS: u32 = 5;

pub const NOT_NOW_RETRY_AFTER_SECS: u32 = 3600;

pub const CLOSED_RETRY_AFTER_SECS: u32 = 60;

pub struct Plane<'a, C, B> {
    pub catalog: &'a C,
    pub safety: &'a B,
    pub maintenance: Maintenance,
    pub grant_prefix_writes: bool,
    pub presign: Option<&'a crate::config::BridgeConfig>,
    pub meter: Option<&'a dyn super::usage::Meter>,
}

#[derive(Clone, Debug)]
pub enum MgmtConfig {
    Off,
    On(TokenHashes),
}

impl MgmtConfig {
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<MgmtConfig, &'static str> {
        MgmtConfig::from_parts(get(SWITCH), get)
    }

    pub fn from_parts(
        switch: Option<String>,
        secret: impl Fn(&str) -> Option<String>,
    ) -> Result<MgmtConfig, &'static str> {
        match switch.as_deref().map(str::trim) {
            None | Some("off") => Ok(MgmtConfig::Off),
            Some("on") => TokenHashes::from_vars(secret).map(MgmtConfig::On),
            Some(_) => Err(SWITCH),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub code: &'static str,
    pub body: Vec<u8>,
    pub retry_after: Option<u32>,
    pub allow: Option<String>,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answer")
            .field("status", &self.status)
            .field("code", &self.code)
            .field("body_len", &self.body.len())
            .field("retry_after", &self.retry_after)
            .field("allow", &self.allow)
            .finish()
    }
}

impl Answer {
    pub fn refused(code: Code) -> Answer {
        let retry_after = code.retry_after().then_some(RETRY_AFTER_SECS);
        Answer {
            status: code.status(),
            code: code.as_str(),
            #[expect(clippy::disallowed_methods)]
            body: serde_json::to_vec(&code.body()).unwrap_or_default(),
            retry_after,
            allow: None,
        }
    }

    pub fn unavailable(secs: u32) -> Answer {
        Answer {
            retry_after: Some(secs),
            ..Answer::refused(Code::ServiceUnavailable)
        }
    }
}

pub fn off() -> Answer {
    Answer::unavailable(NOT_NOW_RETRY_AFTER_SECS)
}

pub fn misconfigured() -> Answer {
    Answer::unavailable(RETRY_AFTER_SECS)
}

#[derive(Debug)]
pub struct Admitted {
    pub call: Call,
    pub class: TokenClass,
    pub tenant: Option<Tenant>,
    pub(crate) smoke_tenant: bool,
    pub acting: Option<String>,
    pub idempotency_key: Option<String>,
    pub(super) bucket_create_fingerprint: Option<[u8; 32]>,
    pub query: String,
    pub target: String,
    pub body: Vec<u8>,
}

impl Admitted {
    pub fn require(&self, scope: Scope) -> Result<(), Answer> {
        if allows(self.class, scope) {
            Ok(())
        } else {
            Err(Answer::refused(Code::InsufficientScope))
        }
    }
}

#[derive(Debug)]
pub struct Served {
    pub answer: Answer,
    pub route: String,
}

impl Served {
    pub fn log_line(&self, request_id: &str) -> String {
        format!(
            "mgmt {} {} {} {}",
            self.route, self.answer.status, self.answer.code, request_id
        )
    }
}

pub async fn serve<S: crate::ports::Sql, B: BlobStore, K: crate::ports::Kek>(
    plane: &Plane<'_, crate::sql::SqlCatalog<S>, B>,
    config: &MgmtConfig,
    req: S3Request,
    now: crate::UnixMs,
    kek: &K,
    log_event: impl FnOnce(&'static str),
    schedule_idem_sweep: impl FnOnce(u32),
) -> Served {
    let MgmtConfig::On(hashes) = config else {
        return Served {
            answer: off(),
            route: "-".to_string(),
        };
    };
    match admit(plane, hashes, req).await {
        Ok(admitted) => {
            let (method, template) = admitted.call.route();
            Served {
                answer: super::routes::dispatch(
                    plane,
                    admitted,
                    now,
                    kek,
                    log_event,
                    schedule_idem_sweep,
                )
                .await,
                route: format!("{method} {template}"),
            }
        }
        Err((answer, route)) => Served {
            answer,
            route: route.map_or_else(|| "-".to_string(), |(m, t)| format!("{m} {t}")),
        },
    }
}

type Refusal = (Answer, Option<(&'static str, &'static str)>);

pub async fn admit<C: Catalog, B: BlobStore>(
    plane: &Plane<'_, C, B>,
    hashes: &TokenHashes,
    req: S3Request,
) -> Result<Admitted, Refusal> {
    let catalog = plane.catalog;
    match management_open(catalog, plane.maintenance).await {
        Ok(true) => {}
        Ok(false) | Err(_) => return Err((Answer::unavailable(CLOSED_RETRY_AFTER_SECS), None)),
    }
    let refuse = |code: Code| (Answer::refused(code), None);
    if req.raw_target.len() > MAX_TARGET_BYTES {
        return Err(refuse(Code::BadRequest));
    }
    let (path, query) = req
        .raw_target
        .split_once('?')
        .unwrap_or((req.raw_target.as_str(), ""));
    let call = route(req.method.as_str(), path).map_err(|no| {
        let answer = Answer {
            allow: no.allow(),
            ..Answer::refused(no.code())
        };
        (answer, None)
    })?;
    let at = Some(call.route());
    let refuse = |answer: Answer| (answer, at);

    let class = Presented::from_authorization(req.header("authorization"))
        .and_then(|token| Some((hashes.identify(&token)?, token)));
    let Some((class, token)) = class else {
        return Err(refuse(Answer::refused(Code::Unauthenticated)));
    };
    match management_token_disabled(catalog, plane.safety, &token.digest_hex()).await {
        Ok(false) => {}
        Ok(true) => return Err(refuse(Answer::refused(Code::Unauthenticated))),
        Err(_) => return Err(refuse(Answer::unavailable(RETRY_AFTER_SECS))),
    }
    if !allows(class, call.scope()) {
        return Err(refuse(Answer::refused(Code::InsufficientScope)));
    }

    let acting = match req.header(&ACTING_OWNER_REF.to_ascii_lowercase()) {
        Some(v) if valid_owner_ref(v) => Some(v.to_string()),
        Some(_) => return Err(refuse(Answer::refused(Code::BadRequest))),
        None if call.needs_acting() => return Err(refuse(Answer::refused(Code::BadRequest))),
        None => None,
    };
    let idempotency_key = match req.header(&IDEMPOTENCY_KEY.to_ascii_lowercase()) {
        Some(v) if !valid_idempotency_key(v) => {
            return Err(refuse(Answer::refused(Code::BadRequest)))
        }
        Some(v) if call.needs_idempotency_key() => Some(v.to_string()),
        Some(_) => None,
        None if call.needs_idempotency_key() => {
            return Err(refuse(Answer::refused(Code::IdempotencyKeyRequired)))
        }
        None => None,
    };
    let query = query.to_string();
    let target = req.raw_target.clone();

    let body = if call.takes_body() {
        object_body(req.body)
            .await
            .map_err(|code| refuse(Answer::refused(code)))?
    } else {
        Vec::new()
    };

    use velmora_mgmt_types::ids::valid_smoke_tenant_id;
    let (tenant, smoke_tenant) = match call.tenant() {
        None => (None, false),
        Some(id) if valid_smoke_tenant_id(id) => match catalog.smoke_tenant_get(id).await {
            Ok(Some(_)) if call.writes() => {
                return Err(refuse(Answer::refused(Code::TenantReadOnly)));
            }
            Ok(Some(tenant)) => (Some(tenant), true),
            Ok(None) => return Err(refuse(Answer::refused(Code::TenantNotFound))),
            Err(_) => return Err(refuse(Answer::unavailable(RETRY_AFTER_SECS))),
        },
        Some(id) => match catalog.tenant_get(id).await {
            Ok(Some(tenant)) if tenant.external_ref == crate::tenancy::OPS_TENANT_REF => {
                return Err(refuse(Answer::refused(Code::TenantNotFound)));
            }
            Ok(Some(tenant)) => (
                Some(active(tenant, &call).map_err(|c| refuse(Answer::refused(c)))?),
                false,
            ),
            Ok(None) => return Err(refuse(Answer::refused(Code::TenantNotFound))),
            Err(_) => return Err(refuse(Answer::unavailable(RETRY_AFTER_SECS))),
        },
    };

    let bucket_create_fingerprint = matches!(&call, Call::BucketCreate { .. }).then(|| {
        let class = match class {
            TokenClass::Standard => WireTokenClass::Standard,
            TokenClass::Confirmed => WireTokenClass::Confirmed,
        };
        fingerprint(
            class,
            req.method.as_str(),
            &req.raw_target,
            acting.as_deref(),
            &body,
        )
    });
    Ok(Admitted {
        call,
        class,
        tenant,
        smoke_tenant,
        acting,
        idempotency_key,
        bucket_create_fingerprint,
        query,
        target,
        body,
    })
}

fn active(tenant: Tenant, call: &Call) -> Result<Tenant, Code> {
    match (tenant.state, tenant.suspension_mode) {
        (TenantState::Active, _) => Ok(tenant),
        (TenantState::Suspended, Some(TenantSuspensionMode::ReadOnly)) if call.writes() => {
            Err(Code::TenantReadOnly)
        }
        _ => Err(Code::TenantUnavailable),
    }
}

/// serde would otherwise take a JSON array for a struct, field by position.
pub async fn object_body(body: Body) -> Result<Vec<u8>, Code> {
    let bytes = read_bounded(body, MAX_REQUEST_BYTES).await?;
    #[expect(clippy::disallowed_types)]
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(_)) => Ok(bytes),
        _ => Err(Code::BadRequest),
    }
}

async fn read_bounded(body: Body, max: usize) -> Result<Vec<u8>, Code> {
    let mut stream = match body {
        Body::Empty => return Ok(Vec::new()),
        Body::Stream {
            declared_len: Some(n),
            ..
        } if n > max as u64 => return Err(Code::BadRequest),
        Body::Stream { stream, .. } => stream,
    };
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Code::BadRequest)?;
        if chunk.len() > max - out.len() {
            return Err(Code::BadRequest);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use crate::mgmt::token::{CONFIRMED_HASHES, STANDARD_HASHES};

    /// The token digests reach the gate only through the Worker's secret
    /// reader, and no configuration sets them as a var. The second half is
    /// the guarantee: at runtime a var of the same name would pass the
    /// reader too.
    #[test]
    fn the_token_digests_are_secrets_only() {
        let worker = include_str!("../../../../workers/s3-bridge/src/mgmt.rs");
        assert!(worker.contains("MgmtConfig::from_parts(switch, secret)"));
        assert!(worker.contains("let secret = |name: &str| env.secret(name)"));
        assert!(worker.contains("let switch = crate::env::lookup(env, SWITCH);"));
        assert!(
            !worker.contains("from_vars("),
            "the Worker must not read them as vars"
        );
        let wrangler = include_str!("../../../../workers/s3-bridge/wrangler.toml");
        for var in [STANDARD_HASHES, CONFIRMED_HASHES] {
            assert!(!wrangler.contains(var), "{var} in wrangler.toml");
        }
    }
}
