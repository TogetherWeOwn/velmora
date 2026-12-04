//! What every management call passes before its handler runs, and the
//! answer when it does not.
//!
//! In this order, each step answering before the next is tried:
//!
//! 1. **The switch** ([`MgmtConfig`]): with `MGMT_ENTRY` not `on`, every
//!    call answers `503 service_unavailable`.
//! 2. **The entry point is open** (`tenancy::management_open`): not under
//!    `MAINTENANCE=restore`, and no replay unfinished or rollback found
//!    since the last replay ended, when the catalogue can lack tenants
//!    and disables that the recovery records hold. Closed, or a check
//!    that fails: `503` with `Retry-After` ([`CLOSED_RETRY_AFTER_SECS`]).
//! 3. **The request target is bounded** ([`MAX_TARGET_BYTES`]): `400`.
//! 4. **The path is a served call** ([`route`]): `404` (also for the
//!    contract's `NOT_SERVED` routes) or `405` with `Allow`, the methods
//!    served on the path.
//! 5. **The token is of a class** ([`TokenHashes::identify`], constant
//!    time): `401`.
//! 6. **The token is not disabled** (`tenancy::management_token_disabled`),
//!    on every call: a point lookup of its SHA-256 in `mgmt_tokens_disabled`
//!    and, when there is no row, a head of its disable record in `SAFETY`,
//!    so a disable that only its record holds (a catalogue restored to
//!    before it) still refuses. Disabled: `401`, the same answer as an
//!    unknown token. A check that fails: `503` with `Retry-After`; the
//!    plane fails closed.
//! 7. **The class carries the call's least scope** ([`Call::scope`]):
//!    `403 insufficient_scope`. A handler whose body asks for more checks
//!    the wider scope itself ([`Admitted::require`]).
//! 8. **`Kofra-Acting-Owner-Ref`** is of its form wherever it is sent,
//!    and present on the calls that need it ([`Call::needs_acting`]):
//!    `400`. It is not resolved against any principal. It is kept only
//!    by recovery records whose schema carries it; the v1 tenant-create
//!    record does not store it. `kofra-api` owns the customer-facing audit.
//! 9. **`Idempotency-Key`** is of its form wherever it is sent (`400`),
//!    and present on every write but `objects/presign`
//!    ([`Call::needs_idempotency_key`]): `400 idempotency_key_required`.
//!    `objects/list` is a read sent as a `POST`.
//! 10. **The body** of a `POST` or `PATCH` is at most
//!     [`MAX_REQUEST_BYTES`], is JSON, and its top-level value is an
//!     object: `400 bad_request`, before any handler deserializes it.
//!     serde would otherwise take a JSON array for a struct, field by
//!     position. The body of any other call is not read.
//! 11. **The tenant** the path names exists (`404 tenant_not_found`) and
//!     is `active` (`409 tenant_read_only` for a write while suspended
//!     `read_only`, `409 tenant_unavailable` otherwise): a point lookup by
//!     id (`Catalog::tenant_get`). Smoke IDs use the isolated catalogue
//!     and reject every write on a tenant path. The operator's monitoring
//!     tenant is hidden from the management plane. A lookup failure returns `503`.
//!
//! An answer is a status, the contract's `{"code": "<code>"}` and, for a
//! code that has one, `Retry-After`. Nothing of the request, the token or
//! a store's own text is ever in it, or in [`Served::log_line`].

use futures_util::StreamExt;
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

/// The switch of the entry point: `on` serves; absent or `off` answers
/// every call `503`. Any other value refuses the configuration.
pub const SWITCH: &str = "MGMT_ENTRY";

/// Separate opt-in for issuing new console download links.
pub const PRESIGN_SWITCH: &str = "MGMT_OBJECTS_PRESIGN";

pub fn presign_enabled(value: Option<&str>) -> bool {
    value == Some("true")
}

/// The most bytes of a request target (path and query).
pub const MAX_TARGET_BYTES: usize = 8 * 1024;

/// Seconds a `503` asks the caller to wait when a store did not answer.
pub const RETRY_AFTER_SECS: u32 = 5;

/// Seconds a `503` asks the caller to wait while the entry point is off,
/// or the call's handler is not built.
pub const NOT_NOW_RETRY_AFTER_SECS: u32 = 3600;

/// Seconds a `503` asks the caller to wait while the entry point is closed
/// for a restore or its replay.
pub const CLOSED_RETRY_AFTER_SECS: u32 = 60;

/// What the gate reads: the catalogue, the recovery records (`SAFETY`)
/// and the Worker's `MAINTENANCE` mode.
pub struct Plane<'a, C, B> {
    pub catalog: &'a C,
    pub safety: &'a B,
    pub maintenance: Maintenance,
    /// S3 endpoint configuration, provided only when issuance is enabled.
    pub presign: Option<&'a crate::config::BridgeConfig>,
    pub meter: Option<&'a dyn super::usage::Meter>,
}

/// The configuration of the entry point, read per request (vars and
/// secrets; no I/O).
#[derive(Clone, Debug)]
pub enum MgmtConfig {
    /// `MGMT_ENTRY` absent or `off`.
    Off,
    On(TokenHashes),
}

impl MgmtConfig {
    /// From the Worker's vars and secrets. `Err` names the variable that
    /// is refused, never its value. The token secrets are not read while
    /// the switch is off.
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<MgmtConfig, &'static str> {
        MgmtConfig::from_parts(get(SWITCH), get)
    }

    /// From the value of [`SWITCH`] (a var) and a reader of the token
    /// digests. **Deployment constraint:** the digests are provisioned as
    /// Worker secrets (`wrangler secret put`, the value on stdin), never in
    /// `[vars]`, where they would sit in the deployed configuration in the
    /// clear. The runtime cannot tell the two apart (a secret and a var are
    /// the same string binding), so the constraint is held by the
    /// configuration: no `wrangler.toml` table names them (a test checks).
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

/// The answer to one management request. Its `Debug` shows the body's
/// length only: a key create's body holds the key's secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The code the body names, for the log.
    pub code: &'static str,
    pub body: Vec<u8>,
    /// `Retry-After`, in seconds.
    pub retry_after: Option<u32>,
    /// `Allow`, on a `405`: the methods served on the path.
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
    /// The contract's answer for `code`. A code that takes `Retry-After`
    /// gets [`RETRY_AFTER_SECS`].
    pub fn refused(code: Code) -> Answer {
        let retry_after = code.retry_after().then_some(RETRY_AFTER_SECS);
        Answer {
            status: code.status(),
            code: code.as_str(),
            body: serde_json::to_vec(&code.body()).unwrap_or_default(),
            retry_after,
            allow: None,
        }
    }

    /// `503 service_unavailable` with `Retry-After: secs`.
    pub fn unavailable(secs: u32) -> Answer {
        Answer {
            retry_after: Some(secs),
            ..Answer::refused(Code::ServiceUnavailable)
        }
    }
}

/// The answer while the entry point is off.
pub fn off() -> Answer {
    Answer::unavailable(NOT_NOW_RETRY_AFTER_SECS)
}

/// The answer when the configuration is refused: no token can be checked,
/// so nothing is served.
pub fn misconfigured() -> Answer {
    Answer::unavailable(RETRY_AFTER_SECS)
}

/// A call that passed the gate: what its handler starts from.
#[derive(Debug)]
pub struct Admitted {
    pub call: Call,
    pub class: TokenClass,
    /// The tenant the path names, when the call targets a tenant.
    pub tenant: Option<Tenant>,
    pub(crate) smoke_tenant: bool,
    /// Validated `Kofra-Acting-Owner-Ref`; `None` when absent. Not a
    /// principal. Only recovery records whose schema carries it keep it;
    /// tenant-create v1 does not. `kofra-api` owns the customer-facing audit.
    pub acting: Option<String>,
    /// `Idempotency-Key` of a write that keeps one, of its form. `None` on
    /// a read and on `objects/presign`, which keep no record of it.
    pub idempotency_key: Option<String>,
    /// For bucket create, binds the admitted class and the exact request bytes.
    pub(super) bucket_create_fingerprint: Option<[u8; 32]>,
    /// The query, without its `?` (empty without one).
    pub query: String,
    /// The path with its query, as sent: what an `Idempotency-Key`
    /// fingerprint takes.
    pub target: String,
    /// The body of a `POST` or `PATCH`: JSON whose top-level value is an
    /// object, at most [`MAX_REQUEST_BYTES`]. Empty for other calls.
    pub body: Vec<u8>,
}

impl Admitted {
    /// `Ok` when the token's class also carries `scope`: for a handler
    /// whose body asks for more than the call's least scope.
    pub fn require(&self, scope: Scope) -> Result<(), Answer> {
        if allows(self.class, scope) {
            Ok(())
        } else {
            Err(Answer::refused(Code::InsufficientScope))
        }
    }
}

/// An answer and the route it was for, for the log.
#[derive(Debug)]
pub struct Served {
    pub answer: Answer,
    /// `METHOD template` of the call, or `-` when the path is no call.
    pub route: String,
}

impl Served {
    /// The log line of the request: the route template (never the path,
    /// its ids or its query), the status, the code and the request id.
    /// No header of the request is in it.
    pub fn log_line(&self, request_id: &str) -> String {
        format!(
            "mgmt {} {} {} {}",
            self.route, self.answer.status, self.answer.code, request_id
        )
    }
}

/// Serves one request that came in by the management entry point: the
/// gate, then the call's handler. `schedule_idem_sweep` must enqueue the
/// bounded catalogue sweep without waiting for it; only an applied
/// capped opening call (a bucket or key create, or a key update that
/// widens its grants) calls it, with [`crate::idem::SWEEP_LIMIT`].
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

/// Runs the gate for one request. See the [module](self).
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

/// The tenant, if it is `active`. In M1 no call is served for a tenant in
/// any other state; which calls a suspended tenant may still make comes
/// with the tenant states.
fn active(tenant: Tenant, call: &Call) -> Result<Tenant, Code> {
    match (tenant.state, tenant.suspension_mode) {
        (TenantState::Active, _) => Ok(tenant),
        (TenantState::Suspended, Some(TenantSuspensionMode::ReadOnly)) if call.writes() => {
            Err(Code::TenantReadOnly)
        }
        _ => Err(Code::TenantUnavailable),
    }
}

/// The body of a call that takes one: at most [`MAX_REQUEST_BYTES`], JSON,
/// and an object at the top. A declared length over the bound is refused
/// unread. Otherwise the body is read chunk by chunk and refused at the
/// first chunk that would take it past the bound: that chunk is received
/// (the runtime hands chunks out whole) but never kept, and nothing after
/// it is read. Anything else is
/// `bad_request`. The bytes are returned as they came, for the handler
/// to deserialize.
pub async fn object_body(body: Body) -> Result<Vec<u8>, Code> {
    let bytes = read_bounded(body, MAX_REQUEST_BYTES).await?;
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
