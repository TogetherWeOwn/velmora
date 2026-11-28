//! What every management call passes before its handler runs, and the
//! answer when it does not.
//!
//! In this order, each step answering before the next is tried:
//!
//! 1. **The switch** ([`MgmtConfig`]): with `MGMT_ENTRY` not `on`, every
//!    call answers `503 service_unavailable`.
//! 2. **The request target is bounded** ([`MAX_TARGET_BYTES`]): `400`.
//! 3. **The path is a served call** ([`route`]): `404` (also for the
//!    contract's `NOT_SERVED` routes) or `405`.
//! 4. **The token is of a class** ([`TokenHashes::identify`], constant
//!    time): `401`.
//! 5. **The token is not disabled**: a point lookup of its SHA-256 in
//!    `mgmt_tokens_disabled` (`Catalog::mgmt_token_is_disabled`), on
//!    every call. Disabled: `401`, the same answer as an unknown token. A
//!    lookup that fails: `503` with `Retry-After`; the plane fails closed.
//! 6. **The class carries the call's least scope** ([`Call::scope`]):
//!    `403 insufficient_scope`. A handler whose body asks for more checks
//!    the wider scope itself ([`Admitted::require`]).
//! 7. **`Kofra-Acting-Owner-Ref`** is of its form wherever it is sent,
//!    and present on the calls that need it ([`Call::needs_acting`]):
//!    `400`. It is not resolved against any principal (the M1 identity
//!    rule): the handler records it with what the call writes.
//! 8. **The body** of a `POST` or `PATCH` is at most
//!    [`MAX_REQUEST_BYTES`], is JSON, and its top-level value is an
//!    object: `400 bad_request`, before any handler deserializes it.
//!    serde would otherwise take a JSON array for a struct, field by
//!    position. The body of any other call is not read.
//! 9. **The tenant** the path names exists (`404 tenant_not_found`) and
//!    is `active` (`409 tenant_read_only` for a write while suspended
//!    `read_only`, `409 tenant_unavailable` otherwise): a point lookup by
//!    id (`Catalog::tenant_get`). A lookup that fails: `503`.
//!
//! An answer is a status, the contract's `{"code": "<code>"}` and, for a
//! code that has one, `Retry-After`. Nothing of the request, the token or
//! a store's own text is ever in it, or in [`Served::log_line`].

use futures_util::StreamExt;
use serde_json::Value;
use velmora_mgmt_types::headers::ACTING_OWNER_REF;
use velmora_mgmt_types::ids::valid_owner_ref;
use velmora_mgmt_types::wire::MAX_REQUEST_BYTES;
use velmora_mgmt_types::Code;

use crate::mgmt::route::{route, Call};
use crate::mgmt::token::{allows, Presented, Scope, TokenClass, TokenHashes};
use crate::ports::Catalog;
use crate::types::{Body, S3Request, Tenant, TenantState, TenantSuspensionMode};

/// The switch of the entry point: `on` serves; absent or `off` answers
/// every call `503`. Any other value refuses the configuration.
pub const SWITCH: &str = "MGMT_ENTRY";

/// The most bytes of a request target (path and query).
pub const MAX_TARGET_BYTES: usize = 8 * 1024;

/// Seconds a `503` asks the caller to wait when a store did not answer.
pub const RETRY_AFTER_SECS: u32 = 5;

/// Seconds a `503` asks the caller to wait while the entry point is off,
/// or the call's handler is not built.
pub const NOT_NOW_RETRY_AFTER_SECS: u32 = 3600;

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
        match get(SWITCH).as_deref().map(str::trim) {
            None | Some("off") => Ok(MgmtConfig::Off),
            Some("on") => TokenHashes::from_vars(get).map(MgmtConfig::On),
            Some(_) => Err(SWITCH),
        }
    }
}

/// The answer to one management request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The code the body names, for the log.
    pub code: &'static str,
    pub body: Vec<u8>,
    /// `Retry-After`, in seconds.
    pub retry_after: Option<u32>,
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
    /// The tenant the path names, as read by the gate; `None` for tenant
    /// create.
    pub tenant: Option<Tenant>,
    /// `Kofra-Acting-Owner-Ref`, of its form; `None` when absent. Not a
    /// principal: the handler records it with what the call writes.
    pub acting: Option<String>,
    /// The query, without its `?` (empty without one).
    pub query: String,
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
/// gate, then the call's handler. **No handler is built yet** (they come
/// with the tenant, bucket and key packages): a call that passes the gate
/// answers `503 service_unavailable` with a long `Retry-After`.
pub async fn serve<C: Catalog>(catalog: &C, config: &MgmtConfig, req: S3Request) -> Served {
    let MgmtConfig::On(hashes) = config else {
        return Served {
            answer: off(),
            route: "-".to_string(),
        };
    };
    match admit(catalog, hashes, req).await {
        Ok(admitted) => {
            let (method, template) = admitted.call.route();
            Served {
                answer: Answer::unavailable(NOT_NOW_RETRY_AFTER_SECS),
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
pub async fn admit<C: Catalog>(
    catalog: &C,
    hashes: &TokenHashes,
    req: S3Request,
) -> Result<Admitted, Refusal> {
    let refuse = |code: Code| (Answer::refused(code), None);
    if req.raw_target.len() > MAX_TARGET_BYTES {
        return Err(refuse(Code::BadRequest));
    }
    let (path, query) = req
        .raw_target
        .split_once('?')
        .unwrap_or((req.raw_target.as_str(), ""));
    let call = route(req.method.as_str(), path).map_err(|no| refuse(no.code()))?;
    let at = Some(call.route());
    let refuse = |answer: Answer| (answer, at);

    let class = Presented::from_authorization(req.header("authorization"))
        .and_then(|token| Some((hashes.identify(&token)?, token)));
    let Some((class, token)) = class else {
        return Err(refuse(Answer::refused(Code::Unauthenticated)));
    };
    match catalog.mgmt_token_is_disabled(&token.digest_hex()).await {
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
    let query = query.to_string();

    let body = if call.takes_body() {
        object_body(req.body)
            .await
            .map_err(|code| refuse(Answer::refused(code)))?
    } else {
        Vec::new()
    };

    let tenant = match call.tenant() {
        None => None,
        Some(id) => match catalog.tenant_get(id).await {
            Ok(Some(tenant)) => {
                Some(active(tenant, &call).map_err(|c| refuse(Answer::refused(c)))?)
            }
            Ok(None) => return Err(refuse(Answer::refused(Code::TenantNotFound))),
            Err(_) => return Err(refuse(Answer::unavailable(RETRY_AFTER_SECS))),
        },
    };

    Ok(Admitted {
        call,
        class,
        tenant,
        acting,
        query,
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

/// The body of a call that takes one: at most [`MAX_REQUEST_BYTES`], read
/// no further than one byte past it (a declared length over it is refused
/// unread), JSON, and an object at the top. Anything else is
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
