//! The management entry point's gate on the selected SQLite or PostgreSQL
//! catalogue: the switch, the restore closure, the token classes, the
//! disabled-token check (catalogue row or recovery record),
//! the scopes, the M1 identity rule, the request bounds, the object-only
//! body, and the contract's `NOT_SERVED` routes.

use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;

use futures_util::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use velmora_bridge::config::Maintenance;
use velmora_bridge::mgmt::contract::paths::NOT_SERVED;
use velmora_bridge::mgmt::gate::{
    self, admit, Admitted, Answer, MgmtConfig, Plane, Served, CLOSED_RETRY_AFTER_SECS,
    MAX_TARGET_BYTES, NOT_NOW_RETRY_AFTER_SECS, RETRY_AFTER_SECS, SWITCH,
};
use velmora_bridge::mgmt::route::SERVED;
use velmora_bridge::mgmt::token::{Scope, TokenClass, CONFIRMED_HASHES, STANDARD_HASHES};
use velmora_bridge::sql::SqlCatalog;
use velmora_bridge::tenancy::{create_tenant, disable_management_token, disable_record_key};
use velmora_bridge::testkit::{MemBlobStore, TestKek, TestSql};
use velmora_bridge::{BlobStore, Body, Method, S3Request, SqlValue, UnixMs};

const STANDARD: &str = "std-token-0123456789abcdef0123456789abcdef";
const STANDARD_NEXT: &str = "std-token-next-0123456789abcdef0123456789";
const CONFIRMED: &str = "conf-token-0123456789abcdef0123456789abcdef";
const ACTING: &str = "usr_01JD2Q9A7M";
const IDEM: &str = "req_01JD2R0001";
const NOW: UnixMs = UnixMs(1_000);
const BUCKET: &str = "b_00aa11bb22cc33dd";
const KEY: &str = "VKEXAMPLE0000001";

fn digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn vars(name: &str) -> Option<String> {
    match name {
        SWITCH => Some("on".into()),
        STANDARD_HASHES => Some(format!("{},{}", digest(STANDARD), digest(STANDARD_NEXT))),
        CONFIRMED_HASHES => Some(digest(CONFIRMED)),
        _ => None,
    }
}

fn on() -> MgmtConfig {
    MgmtConfig::from_vars(vars).unwrap()
}

fn hashes() -> velmora_bridge::mgmt::token::TokenHashes {
    match on() {
        MgmtConfig::On(hashes) => hashes,
        MgmtConfig::Off => unreachable!(),
    }
}

struct Fx {
    cat: SqlCatalog<TestSql>,
    /// The recovery records (`SAFETY`).
    safety: MemBlobStore,
    kek: TestKek,
    maintenance: RefCell<Maintenance>,
    /// An active tenant, created record first.
    tenant: String,
}

async fn fx() -> Fx {
    let cat = SqlCatalog::new(TestSql::with_schema().unwrap());
    let (safety, kek) = (MemBlobStore::new(), TestKek::new());
    let tenant = create_tenant(&cat, &safety, &kek, "workspace-a", None, NOW)
        .await
        .unwrap()
        .into_tenant()
        .id;
    Fx {
        cat,
        safety,
        kek,
        maintenance: RefCell::new(Maintenance::Off),
        tenant,
    }
}

impl Fx {
    fn plane(&self) -> Plane<'_, SqlCatalog<TestSql>, MemBlobStore> {
        Plane {
            catalog: &self.cat,
            safety: &self.safety,
            maintenance: *self.maintenance.borrow(),
            presign: None,
            meter: None,
        }
    }

    /// Disables a token as the plane will: record, then row.
    async fn disable(&self, token: &str, class: &str, reason: &str) {
        disable_management_token(
            &self.cat,
            &self.safety,
            &self.kek,
            &digest(token),
            class,
            reason,
            NOW,
        )
        .await
        .unwrap();
    }

    /// `template` with this fixture's tenant and the example ids.
    fn path(&self, template: &str) -> String {
        template
            .replace("{t}", &self.tenant)
            .replace("{b}", BUCKET)
            .replace("{k}", KEY)
    }

    async fn set_state(&self, state: &str, mode: Option<&str>) {
        self.cat
            .sql
            .fixture_exec(
                "UPDATE tenants SET state = ?1, suspension_mode = ?2 WHERE id = ?3",
                &[
                    SqlValue::Text(state.into()),
                    mode.map_or(SqlValue::Null, |m| SqlValue::Text(m.into())),
                    SqlValue::Text(self.tenant.clone()),
                ],
            )
            .await
            .unwrap();
    }
}

/// A request as the management entry point hands it on.
struct Call_ {
    method: &'static str,
    target: String,
    token: Option<String>,
    acting: Option<String>,
    idem: Option<String>,
    body: Option<Vec<u8>>,
}

fn call(method: &'static str, target: impl Into<String>) -> Call_ {
    let body = matches!(method, "POST" | "PATCH").then(|| b"{}".to_vec());
    Call_ {
        method,
        target: target.into(),
        token: Some(CONFIRMED.into()),
        acting: Some(ACTING.into()),
        idem: Some(IDEM.into()),
        body,
    }
}

impl Call_ {
    fn token(mut self, token: Option<&str>) -> Self {
        self.token = token.map(str::to_string);
        self
    }
    fn acting(mut self, acting: Option<&str>) -> Self {
        self.acting = acting.map(str::to_string);
        self
    }
    fn idem(mut self, idem: Option<&str>) -> Self {
        self.idem = idem.map(str::to_string);
        self
    }
    fn body(mut self, body: &[u8]) -> Self {
        self.body = Some(body.to_vec());
        self
    }

    fn request(&self) -> S3Request {
        let mut headers = vec![
            ("host".to_string(), "mgmt.internal".to_string()),
            ("x-velmora-entry".to_string(), "mgmt".to_string()),
        ];
        if let Some(token) = &self.token {
            headers.push(("authorization".into(), format!("Bearer {token}")));
        }
        if let Some(acting) = &self.acting {
            headers.push(("kofra-acting-owner-ref".into(), acting.clone()));
        }
        if let Some(idem) = &self.idem {
            headers.push(("idempotency-key".into(), idem.clone()));
        }
        let body = match &self.body {
            None => Body::Empty,
            Some(bytes) => {
                headers.push(("content-length".into(), bytes.len().to_string()));
                Body::Stream {
                    declared_len: Some(bytes.len() as u64),
                    stream: stream::iter(vec![Ok(bytes.clone())]).boxed_local(),
                }
            }
        };
        S3Request {
            method: Method::parse(self.method),
            raw_target: self.target.clone(),
            headers,
            body,
        }
    }

    async fn admit(&self, fx: &Fx) -> Result<Admitted, Answer> {
        admit(&fx.plane(), &hashes(), self.request())
            .await
            .map_err(|(answer, _)| answer)
    }

    async fn serve(&self, fx: &Fx) -> Served {
        dispatch(fx, &on(), self.request()).await
    }
}

async fn dispatch(fx: &Fx, config: &MgmtConfig, req: S3Request) -> Served {
    gate::serve(
        &fx.plane(),
        config,
        req,
        NOW,
        &fx.kek,
        |event| panic!("unexpected management event: {event}"),
        |_| panic!("unexpected sweep"),
    )
    .await
}

#[track_caller]
fn refused(result: Result<Admitted, Answer>, status: u16, code: &str) -> Answer {
    let answer = result.expect_err("refused");
    assert_eq!((answer.status, answer.code), (status, code));
    assert_eq!(answer.body, format!("{{\"code\":\"{code}\"}}").into_bytes());
    answer
}

#[track_caller]
fn admitted(result: Result<Admitted, Answer>) -> Admitted {
    match result {
        Ok(admitted) => admitted,
        Err(answer) => panic!("refused: {} {}", answer.status, answer.code),
    }
}

// ---------------------------------------------------------------------------
// The switch
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn off_unless_switched_on_and_no_token_is_checked_while_off() {
    let fx = fx().await;
    for switch in [None, Some("off"), Some(" off ")] {
        let config = MgmtConfig::from_vars(|name| match name {
            SWITCH => switch.map(str::to_string),
            // A refused secret does not matter while off.
            STANDARD_HASHES => Some("not-a-digest".into()),
            _ => None,
        })
        .unwrap();
        assert!(matches!(config, MgmtConfig::Off), "{switch:?}");
        let served = dispatch(&fx, &config, call("POST", "/v1/tenants").request()).await;
        assert_eq!(served.answer, gate::off());
        assert_eq!(
            (
                served.answer.status,
                served.answer.code,
                served.answer.retry_after
            ),
            (503, "service_unavailable", Some(NOT_NOW_RETRY_AFTER_SECS))
        );
        assert_eq!(served.route, "-");
    }
    for bad in ["ON", "yes", "1", ""] {
        let err =
            MgmtConfig::from_vars(|name| (name == SWITCH).then(|| bad.to_string())).unwrap_err();
        assert_eq!(err, SWITCH, "{bad:?}");
    }
    // On with a refused secret: refused by the secret's name.
    let err = MgmtConfig::from_vars(|name| match name {
        SWITCH => Some("on".into()),
        CONFIRMED_HASHES => Some(digest(CONFIRMED).to_uppercase()),
        _ => None,
    })
    .unwrap_err();
    assert_eq!(err, CONFIRMED_HASHES);
    assert_eq!(gate::misconfigured().status, 503);
}

#[tokio::test(flavor = "current_thread")]
async fn an_admitted_call_waits_for_its_handler() {
    let fx = fx().await;
    // `objects/presign` has no handler yet.
    let served = call("POST", fx.path("/v1/tenants/{t}/objects/presign"))
        .serve(&fx)
        .await;
    assert_eq!(
        (
            served.answer.status,
            served.answer.code,
            served.answer.retry_after
        ),
        (503, "service_unavailable", Some(NOT_NOW_RETRY_AFTER_SECS))
    );
    assert_eq!(served.route, "POST /v1/tenants/{t}/objects/presign");
}

// ---------------------------------------------------------------------------
// Token classes, the disabled check, scopes
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn readiness_authenticates_both_classes_without_any_tenant() {
    let stage = Fx {
        cat: SqlCatalog::new(TestSql::with_schema().unwrap()),
        safety: MemBlobStore::new(),
        kek: TestKek::new(),
        maintenance: RefCell::new(Maintenance::Off),
        tenant: String::new(),
    };
    let path = "/v1/readiness";
    let unsigned = call("GET", path).token(None).serve(&stage).await;
    assert_eq!(
        (unsigned.answer.status, unsigned.answer.code),
        (401, "unauthenticated")
    );
    for token in [STANDARD, CONFIRMED] {
        let signed = call("GET", path).token(Some(token));
        let ready = signed.serve(&stage).await;
        assert_eq!(ready.answer.status, 200);
        assert_eq!(ready.answer.body, br#"{"status":"ready"}"#);
        let off = dispatch(&stage, &MgmtConfig::Off, signed.request()).await;
        assert_eq!(
            (off.answer.status, off.answer.code),
            (503, "service_unavailable")
        );
    }
    stage.disable(CONFIRMED, "confirmed", "revoked").await;
    let disabled = call("GET", path).token(Some(CONFIRMED)).serve(&stage).await;
    assert_eq!(
        (disabled.answer.status, disabled.answer.code),
        (401, "unauthenticated")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn each_token_class_is_admitted_to_its_scopes_only() {
    let fx = fx().await;
    for (method, template) in SERVED {
        let path = fx.path(template);
        let scope = velmora_bridge::mgmt::route::route(method, &path)
            .unwrap()
            .scope();
        // The confirmed token: every served call.
        let got = admitted(call(method, &path).token(Some(CONFIRMED)).admit(&fx).await);
        assert_eq!(got.class, TokenClass::Confirmed);
        // The standard token: every call whose scope is not confirmed-only,
        // both of its digests (a rotation).
        for token in [STANDARD, STANDARD_NEXT] {
            let result = call(method, &path).token(Some(token)).admit(&fx).await;
            if scope.confirmed_only() {
                refused(result, 403, "insufficient_scope");
            } else {
                assert_eq!(
                    admitted(result).class,
                    TokenClass::Standard,
                    "{method} {template}"
                );
            }
        }
    }
    // The contract's confirmed calls among the served ones.
    for (method, template) in [
        ("POST", "/v1/tenants"),
        ("DELETE", "/v1/tenants/{t}/buckets/{b}"),
    ] {
        refused(
            call(method, fx.path(template))
                .token(Some(STANDARD))
                .admit(&fx)
                .await,
            403,
            "insufficient_scope",
        );
    }
    // A handler that reads a wider scope from the body asks for it.
    let std = admitted(
        call("POST", fx.path("/v1/tenants/{t}/keys"))
            .token(Some(STANDARD))
            .admit(&fx)
            .await,
    );
    assert_eq!(
        std.require(Scope::KeysWriteRw).unwrap_err().code,
        "insufficient_scope"
    );
    assert!(std.require(Scope::KeysWrite).is_ok());
    let conf = admitted(
        call("POST", fx.path("/v1/tenants/{t}/keys"))
            .admit(&fx)
            .await,
    );
    assert!(conf.require(Scope::KeysWriteRw).is_ok());
    assert!(conf.require(Scope::ObjectsPresignWrite).is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn a_missing_or_unknown_token_is_unauthenticated() {
    let fx = fx().await;
    let path = fx.path("/v1/tenants/{t}");
    let near = format!("{}X", &STANDARD[..STANDARD.len() - 1]);
    for token in [
        None,
        Some("unknown-token-0123456789abcdef0123456789ab"),
        // All but the last byte of a real token.
        Some(near.as_str()),
        // A digest of a token, sent as a token.
        Some(&*Box::leak(digest(STANDARD).into_boxed_str())),
        Some("short"),
    ] {
        refused(
            call("GET", &path).token(token).admit(&fx).await,
            401,
            "unauthenticated",
        );
    }
    // Not `Bearer`, or two values joined.
    let mut req = call("GET", &path).token(None).request();
    req.headers
        .push(("authorization".into(), format!("Basic {STANDARD}")));
    let answer = admit(&fx.plane(), &hashes(), req).await.unwrap_err().0;
    assert_eq!(answer.code, "unauthenticated");
    let mut req = call("GET", &path).token(None).request();
    req.headers.push((
        "authorization".into(),
        format!("Bearer {STANDARD}, Bearer {STANDARD}"),
    ));
    let answer = admit(&fx.plane(), &hashes(), req).await.unwrap_err().0;
    assert_eq!(answer.code, "unauthenticated");
    // No class configured: nothing is admitted.
    let none = MgmtConfig::from_vars(|name| (name == SWITCH).then(|| "on".into())).unwrap();
    let served = dispatch(&fx, &none, call("GET", &path).request()).await;
    assert_eq!(served.answer.code, "unauthenticated");
}

#[tokio::test(flavor = "current_thread")]
async fn a_disabled_token_is_refused_on_the_next_call() {
    let fx = fx().await;
    let path = fx.path("/v1/tenants/{t}");
    admitted(call("GET", &path).token(Some(STANDARD)).admit(&fx).await);
    fx.disable(STANDARD, "standard", "revoked").await;
    refused(
        call("GET", &path).token(Some(STANDARD)).admit(&fx).await,
        401,
        "unauthenticated",
    );
    // The other digest of the class and the other class are not touched.
    admitted(
        call("GET", &path)
            .token(Some(STANDARD_NEXT))
            .admit(&fx)
            .await,
    );
    admitted(call("GET", &path).token(Some(CONFIRMED)).admit(&fx).await);
    fx.disable(CONFIRMED, "confirmed", "leaked").await;
    // Disabled wins over every route and scope.
    for (method, template) in SERVED {
        refused(
            call(method, fx.path(template))
                .token(Some(CONFIRMED))
                .admit(&fx)
                .await,
            401,
            "unauthenticated",
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_disabled_lookup_fails_closed() {
    let fx = fx().await;
    fx.cat
        .sql
        .fixture_script("DROP TABLE mgmt_tokens_disabled;")
        .unwrap();
    let answer = refused(
        call("GET", fx.path("/v1/tenants/{t}")).admit(&fx).await,
        503,
        "service_unavailable",
    );
    assert_eq!(answer.retry_after, Some(RETRY_AFTER_SECS));
}

#[tokio::test(flavor = "current_thread")]
async fn a_disable_only_its_record_holds_is_refused() {
    let fx = fx().await;
    let path = fx.path("/v1/tenants/{t}");
    fx.disable(STANDARD, "standard", "leaked").await;
    // A catalogue restored to before the disable: the row is gone, the
    // record is not.
    fx.cat
        .sql
        .fixture_exec(
            "DELETE FROM mgmt_tokens_disabled WHERE token_sha256 = ?1",
            &[SqlValue::Text(digest(STANDARD))],
        )
        .await
        .unwrap();
    let record = disable_record_key(&digest(STANDARD));
    assert!(fx.safety.head(&record).await.unwrap().is_some());
    refused(
        call("GET", &path).token(Some(STANDARD)).admit(&fx).await,
        401,
        "unauthenticated",
    );
    // The other digest of the class still passes.
    admitted(
        call("GET", &path)
            .token(Some(STANDARD_NEXT))
            .admit(&fx)
            .await,
    );
}

/// Every route, served or not, answers `503` with the closed `Retry-After`.
async fn assert_closed(fx: &Fx, why: &str) {
    for (method, template) in SERVED.iter().chain(NOT_SERVED) {
        let served = call(method, fx.path(template)).serve(fx).await;
        assert_eq!(
            (
                served.answer.status,
                served.answer.code,
                served.answer.retry_after
            ),
            (503, "service_unavailable", Some(CLOSED_RETRY_AFTER_SECS)),
            "{why}: {method} {template}"
        );
        assert_eq!(served.route, "-");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_entry_point_is_closed_while_a_restore_is_unfinished() {
    let fx = fx().await;
    let path = fx.path("/v1/tenants/{t}");
    admitted(call("GET", &path).admit(&fx).await);
    *fx.maintenance.borrow_mut() = Maintenance::Restore;
    assert_closed(&fx, "MAINTENANCE=restore").await;
    *fx.maintenance.borrow_mut() = Maintenance::Off;
    admitted(call("GET", &path).admit(&fx).await);
    fx.cat
        .sql
        .fixture_exec(
            "INSERT INTO restore_state(id,state,since_ms,started_at) VALUES (1,'replaying',0,1)",
            &[],
        )
        .await
        .unwrap();
    assert_closed(&fx, "a replay pending").await;
    fx.cat
        .sql
        .fixture_exec("DELETE FROM restore_state", &[])
        .await
        .unwrap();
    admitted(call("GET", &path).admit(&fx).await);
    fx.cat
        .sql
        .fixture_exec(
            "INSERT INTO rollback_stamp(id, counter, catalogue_id, rolled_back_at) VALUES (1, 0, 'c', 1)",
            &[],
        )
        .await
        .unwrap();
    assert_closed(&fx, "a rollback found").await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_open_check_fails_closed() {
    let fx = fx().await;
    fx.cat
        .sql
        .fixture_script("DROP TABLE restore_state;")
        .unwrap();
    let answer = refused(
        call("GET", fx.path("/v1/tenants/{t}")).admit(&fx).await,
        503,
        "service_unavailable",
    );
    assert_eq!(answer.retry_after, Some(CLOSED_RETRY_AFTER_SECS));
}

// ---------------------------------------------------------------------------
// The M1 identity rule: per tenant, the acting ref checked for form only
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_valid_acting_ref_on_a_write_to_an_active_tenant_passes() {
    let fx = fx().await;
    for (method, template) in SERVED.iter().filter(|(m, _)| *m != "GET") {
        let got = admitted(call(method, fx.path(template)).admit(&fx).await);
        if got.call.tenant().is_none() {
            assert!(got.tenant.is_none());
        } else {
            assert_eq!(got.tenant.as_ref().unwrap().id, fx.tenant);
        }
        // Never looked up: no principal has this ref.
        assert_eq!(got.acting.as_deref(), Some(ACTING));
    }
    // Any ref of the form: the plane does not resolve it.
    let other = "member:ZZ-99_unknown";
    let got = admitted(
        call("POST", fx.path("/v1/tenants/{t}/buckets"))
            .acting(Some(other))
            .admit(&fx)
            .await,
    );
    assert_eq!(got.acting.as_deref(), Some(other));
}

#[tokio::test(flavor = "current_thread")]
async fn a_malformed_acting_ref_is_bad_request_wherever_it_is_sent() {
    let fx = fx().await;
    let long = "a".repeat(129);
    for (method, template) in SERVED {
        for bad in [
            "",
            "has space",
            "a,b",
            "usr_1, usr_2",
            "caf\u{e9}",
            long.as_str(),
        ] {
            refused(
                call(method, fx.path(template))
                    .acting(Some(bad))
                    .admit(&fx)
                    .await,
                400,
                "bad_request",
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_acting_ref_is_required_where_the_contract_lists_it() {
    let fx = fx().await;
    for (method, template) in SERVED {
        let path = fx.path(template);
        let call_ = velmora_bridge::mgmt::route::route(method, &path).unwrap();
        let result = call(method, &path).acting(None).admit(&fx).await;
        if call_.needs_acting() {
            refused(result, 400, "bad_request");
        } else {
            assert_eq!(admitted(result).acting, None);
        }
    }
    // The contract's list: every write but tenant create, objects/list and
    // objects/presign.
    let needs: Vec<_> = SERVED
        .iter()
        .filter(|(m, t)| {
            velmora_bridge::mgmt::route::route(m, &fx.path(t))
                .unwrap()
                .needs_acting()
        })
        .copied()
        .collect();
    assert_eq!(
        needs,
        [
            ("POST", "/v1/tenants/{t}/buckets"),
            ("DELETE", "/v1/tenants/{t}/buckets/{b}"),
            ("POST", "/v1/tenants/{t}/keys"),
            ("PATCH", "/v1/tenants/{t}/keys/{k}"),
            ("DELETE", "/v1/tenants/{t}/keys/{k}"),
            ("POST", "/v1/tenants/{t}/objects/list"),
            ("POST", "/v1/tenants/{t}/objects/presign"),
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_missing_or_inactive_tenant_is_refused() {
    let fx = fx().await;
    let tenant_routes = || SERVED.iter().filter(|(_, t)| t.contains("{t}"));
    // A tenant id of the form that the catalogue does not have.
    for (method, template) in tenant_routes() {
        let path = template
            .replace("{t}", "t_00000000000000ff")
            .replace("{b}", BUCKET)
            .replace("{k}", KEY);
        refused(call(method, path).admit(&fx).await, 404, "tenant_not_found");
    }
    for (state, mode, write, read) in [
        (
            "suspended",
            Some("read_only"),
            "tenant_read_only",
            "tenant_unavailable",
        ),
        (
            "suspended",
            Some("blocked"),
            "tenant_unavailable",
            "tenant_unavailable",
        ),
        ("deleting", None, "tenant_unavailable", "tenant_unavailable"),
    ] {
        fx.set_state(state, mode).await;
        for (method, template) in tenant_routes() {
            let path = fx.path(template);
            let writes = velmora_bridge::mgmt::route::route(method, &path)
                .unwrap()
                .writes();
            let code = if writes { write } else { read };
            refused(call(method, &path).admit(&fx).await, 409, code);
        }
    }
    fx.set_state("active", None).await;
    for (method, template) in tenant_routes() {
        admitted(call(method, fx.path(template)).admit(&fx).await);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_tenant_lookup_fails_closed() {
    let fx = fx().await;
    fx.cat.sql.fixture_script("DROP TABLE tenants;").unwrap();
    let answer = refused(
        call("GET", fx.path("/v1/tenants/{t}")).admit(&fx).await,
        503,
        "service_unavailable",
    );
    assert_eq!(answer.retry_after, Some(RETRY_AFTER_SECS));
}

// ---------------------------------------------------------------------------
// The body: an object at the top, before any handler deserializes it
// ---------------------------------------------------------------------------

/// Every JSON value whose top level is not an object.
const NOT_OBJECTS: &[&[u8]] = &[
    b"[]",
    b"[\"workspace-a\", null]",
    b"[{}]",
    b" [ ] ",
    b"\"workspace-a\"",
    b"1",
    b"null",
    b"true",
];

/// One test per route that takes a body: a non-object body is
/// `400 bad_request` with every other part of the request valid, and the
/// same request with `{}` passes the gate.
async fn non_object_bodies_are_refused(method: &'static str, template: &'static str) {
    let fx = fx().await;
    let path = fx.path(template);
    for body in NOT_OBJECTS {
        refused(
            call(method, &path).body(body).admit(&fx).await,
            400,
            "bad_request",
        );
    }
    let got = admitted(call(method, &path).body(b" {\"a\": [1]} ").admit(&fx).await);
    assert_eq!(got.body, b" {\"a\": [1]} ");
    admitted(call(method, &path).body(b"{}").admit(&fx).await);
}

macro_rules! body_tests {
    ($($name:ident: $method:literal $template:literal,)*) => {
        $(
            #[tokio::test(flavor = "current_thread")]
            async fn $name() {
                non_object_bodies_are_refused($method, $template).await;
            }
        )*

        /// Every served route that takes a body has its test above.
        #[test]
        fn every_route_with_a_body_has_an_array_body_test() {
            let tested = [$(($method, $template)),*];
            let with_body: Vec<_> = SERVED
                .iter()
                .filter(|(m, _)| matches!(*m, "POST" | "PATCH"))
                .copied()
                .collect();
            assert_eq!(with_body, tested);
        }
    };
}

body_tests! {
    array_body_on_tenant_create: "POST" "/v1/tenants",
    array_body_on_smoke_erase: "POST" "/v1/smoke-tenants/erase",
    array_body_on_bucket_create: "POST" "/v1/tenants/{t}/buckets",
    array_body_on_key_create: "POST" "/v1/tenants/{t}/keys",
    array_body_on_key_update: "PATCH" "/v1/tenants/{t}/keys/{k}",
    array_body_on_objects_list: "POST" "/v1/tenants/{t}/objects/list",
    array_body_on_objects_presign: "POST" "/v1/tenants/{t}/objects/presign",
}

#[tokio::test(flavor = "current_thread")]
async fn a_body_is_bounded_and_must_be_json() {
    let fx = fx().await;
    let path = fx.path("/v1/tenants/{t}/buckets");
    let max = velmora_bridge::mgmt::contract::wire::MAX_REQUEST_BYTES;
    let object_of = |len: usize| {
        let pad = len - b"{\"p\":\"\"}".len();
        format!("{{\"p\":\"{}\"}}", "x".repeat(pad)).into_bytes()
    };
    assert_eq!(object_of(max).len(), max);
    admitted(call("POST", &path).body(&object_of(max)).admit(&fx).await);
    refused(
        call("POST", &path)
            .body(&object_of(max + 1))
            .admit(&fx)
            .await,
        400,
        "bad_request",
    );
    for bad in [
        &b""[..],
        b"{",
        b"{} {}",
        b"{}x",
        b"{\"a\":}",
        b"\xef\xbb\xbf{}",
    ] {
        refused(
            call("POST", &path).body(bad).admit(&fx).await,
            400,
            "bad_request",
        );
    }
    // No body at all.
    let mut none = call("POST", &path);
    none.body = None;
    refused(none.admit(&fx).await, 400, "bad_request");

    // A declared length over the bound is refused unread; a body with no
    // declared length is read no further than one chunk past the bound.
    let polled = Rc::new(Cell::new(0usize));
    let watched = |declared: Option<u64>, chunks: Vec<Vec<u8>>| {
        let polled = Rc::clone(&polled);
        let mut req = call("POST", &path).request();
        req.headers.retain(|(n, _)| n != "content-length");
        req.body = Body::Stream {
            declared_len: declared,
            stream: stream::iter(chunks)
                .map(move |c| {
                    polled.set(polled.get() + 1);
                    Ok(c)
                })
                .boxed_local(),
        };
        req
    };
    let req = watched(Some(max as u64 + 1), vec![b"{}".to_vec()]);
    let answer = admit(&fx.plane(), &hashes(), req).await.unwrap_err().0;
    assert_eq!(answer.code, "bad_request");
    assert_eq!(polled.get(), 0);
    let req = watched(None, vec![vec![b' '; max], vec![b' '; 1], vec![b' '; 1]]);
    let answer = admit(&fx.plane(), &hashes(), req).await.unwrap_err().0;
    assert_eq!(answer.code, "bad_request");
    assert_eq!(polled.get(), 2);
    // A chunk that crosses the bound by more than one byte: received
    // whole, refused, and nothing after it is read.
    polled.set(0);
    let req = watched(
        None,
        vec![vec![b' '; max - 10], vec![b' '; 20], vec![b' '; 1]],
    );
    let answer = admit(&fx.plane(), &hashes(), req).await.unwrap_err().0;
    assert_eq!(answer.code, "bad_request");
    assert_eq!(polled.get(), 2);
    // Exactly the bound in chunks is still a body.
    polled.set(0);
    let mut chunks = vec![b"{\"p\":\"".to_vec(), vec![b'x'; max - 8]];
    chunks.push(b"\"}".to_vec());
    let got = admit(&fx.plane(), &hashes(), watched(None, chunks)).await;
    assert_eq!(admitted(got.map_err(|e| e.0)).body.len(), max);

    // A call that takes no body does not read one.
    polled.set(0);
    let mut req = watched(None, vec![b"[]".to_vec()]);
    req.method = Method::Get;
    req.raw_target = fx.path("/v1/tenants/{t}");
    let got = admit(&fx.plane(), &hashes(), req).await.map_err(|e| e.0);
    assert!(admitted(got).body.is_empty());
    assert_eq!(polled.get(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn a_long_target_is_bad_request() {
    let fx = fx().await;
    let base = fx.path("/v1/tenants/{t}/buckets?name=");
    let fits = format!("{base}{}", "a".repeat(MAX_TARGET_BYTES - base.len()));
    assert_eq!(fits.len(), MAX_TARGET_BYTES);
    let got = admitted(call("GET", &fits).admit(&fx).await);
    assert_eq!(
        got.query.len(),
        MAX_TARGET_BYTES - fx.path("/v1/tenants/{t}/buckets?").len()
    );
    refused(
        call("GET", format!("{fits}a")).admit(&fx).await,
        400,
        "bad_request",
    );
}

// ---------------------------------------------------------------------------
// Routes: NOT_SERVED and unknown paths are 404, another method 405
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn not_served_routes_answer_not_found() {
    let fx = fx().await;
    for (method, template) in NOT_SERVED {
        let path = fx.path(template);
        // With every part of the request valid, a confirmed token and a
        // query, and with no token at all: the route is refused first.
        for target in [
            path.clone(),
            format!("{path}?hold_days=30"),
            format!("{path}?limit=10"),
        ] {
            for token in [Some(CONFIRMED), Some(STANDARD), None] {
                let served = call(method, &target).token(token).serve(&fx).await;
                assert_eq!(
                    (served.answer.status, served.answer.code),
                    (404, "not_found"),
                    "{method} {target}"
                );
                assert_eq!(served.answer.retry_after, None);
                assert_eq!(served.route, "-");
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_paths_and_ids_are_not_found_and_other_methods_not_allowed() {
    let fx = fx().await;
    let t = fx.tenant.clone();
    for target in [
        "/".to_string(),
        "/v1".to_string(),
        "/v1/".to_string(),
        "/v1/tenants/".to_string(),
        format!("/v1/tenants/{t}/"),
        "/v1/tenants/t_0000000000000000".to_string(),
        format!("/v1/tenants/{}", t.to_uppercase()),
        format!("/v1/tenants/{}", t.replace('_', "%5F")),
        format!("/v1/tenants/{t}/buckets/photos"),
        format!("/v1/tenants/{t}/keys/a%2Fb"),
        format!("/v1/tenants/{t}/keys/{KEY}/disable"),
        format!("/v1/tenants/{t}/objects/delete"),
        format!("/v1/tenants/{t}/uploads"),
        "/v1/events".to_string(),
        "/_admin/keys".to_string(),
        "/v2/tenants".to_string(),
    ] {
        for method in ["GET", "POST"] {
            let served = call(method, &target).serve(&fx).await;
            assert_eq!(served.answer.code, "not_found", "{method} {target}");
        }
    }
    for (method, template, allow) in [
        ("GET", "/v1/tenants", "POST"),
        ("POST", "/v1/readiness", "GET"),
        // DELETE of a tenant is NOT_SERVED: never in `Allow`.
        ("PUT", "/v1/tenants/{t}", "GET"),
        ("PATCH", "/v1/tenants/{t}/buckets/{b}", "GET, DELETE"),
        ("DELETE", "/v1/tenants/{t}/keys", "GET, POST"),
        ("PUT", "/v1/tenants/{t}/keys/{k}", "GET, PATCH, DELETE"),
        ("POST", "/v1/tenants/{t}/usage", "GET"),
        ("GET", "/v1/tenants/{t}/objects/list", "POST"),
        ("HEAD", "/v1/tenants/{t}", "GET"),
    ] {
        let served = call(method, fx.path(template)).serve(&fx).await;
        assert_eq!(
            (served.answer.status, served.answer.code),
            (405, "method_not_allowed"),
            "{method} {template}"
        );
        assert_eq!(
            served.answer.allow.as_deref(),
            Some(allow),
            "{method} {template}"
        );
    }
    // A 404 has no `Allow`, a NOT_SERVED method included.
    let served = call("DELETE", fx.path("/v1/tenants/{t}")).serve(&fx).await;
    assert_eq!(
        (served.answer.code, served.answer.allow),
        ("not_found", None)
    );
    // A path of which no method is served: 404 for every method.
    for method in ["GET", "POST", "PUT"] {
        let served = call(method, fx.path("/v1/tenants/{t}/reach"))
            .serve(&fx)
            .await;
        assert_eq!(served.answer.code, "not_found", "{method}");
    }
}

// ---------------------------------------------------------------------------
// Idempotency-Key: required on every write but objects/presign
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_covered_write_without_an_idempotency_key_is_refused() {
    let fx = fx().await;
    let mut covered = Vec::new();
    for (method, template) in SERVED {
        let path = fx.path(template);
        let result = call(method, &path).idem(None).admit(&fx).await;
        let needs = velmora_bridge::mgmt::route::route(method, &path)
            .unwrap()
            .needs_idempotency_key();
        if needs {
            covered.push((*method, *template));
            refused(result, 400, "idempotency_key_required");
            // With a key: admitted, and the key is handed on.
            let got = admitted(call(method, &path).admit(&fx).await);
            assert_eq!(got.idempotency_key.as_deref(), Some(IDEM));
        } else {
            assert_eq!(
                admitted(result).idempotency_key,
                None,
                "{method} {template}"
            );
        }
    }
    assert_eq!(
        covered,
        [
            ("POST", "/v1/tenants"),
            ("POST", "/v1/smoke-tenants/erase"),
            ("POST", "/v1/tenants/{t}/buckets"),
            ("DELETE", "/v1/tenants/{t}/buckets/{b}"),
            ("POST", "/v1/tenants/{t}/keys"),
            ("PATCH", "/v1/tenants/{t}/keys/{k}"),
            ("DELETE", "/v1/tenants/{t}/keys/{k}"),
        ]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn objects_list_and_presign_need_no_idempotency_key() {
    let fx = fx().await;
    for template in [
        "/v1/tenants/{t}/objects/list",
        "/v1/tenants/{t}/objects/presign",
    ] {
        let got = admitted(call("POST", fx.path(template)).idem(None).admit(&fx).await);
        assert_eq!(got.idempotency_key, None, "{template}");
        // Sent anyway: of its form, and not kept.
        let got = admitted(call("POST", fx.path(template)).admit(&fx).await);
        assert_eq!(got.idempotency_key, None, "{template}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_malformed_idempotency_key_is_bad_request_wherever_it_is_sent() {
    let fx = fx().await;
    let long = "k".repeat(256);
    for (method, template) in SERVED {
        for bad in ["", "has space", "caf\u{e9}", "tab\tkey", long.as_str()] {
            refused(
                call(method, fx.path(template))
                    .idem(Some(bad))
                    .admit(&fx)
                    .await,
                400,
                "bad_request",
            );
        }
    }
    let longest = "k".repeat(255);
    admitted(
        call("POST", fx.path("/v1/tenants/{t}/buckets"))
            .idem(Some(&longest))
            .admit(&fx)
            .await,
    );
}

// ---------------------------------------------------------------------------
// The log line and Debug carry no secret
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn no_token_digest_or_request_value_in_a_log_line() {
    let fx = fx().await;
    fx.disable(STANDARD_NEXT, "standard", "rotated").await;
    let mut lines = Vec::new();
    let mut shown = Vec::new();
    for (method, template) in SERVED.iter().chain(NOT_SERVED) {
        for token in [
            STANDARD,
            STANDARD_NEXT,
            CONFIRMED,
            "wrong-token-0123456789abcdef0123456789ab",
        ] {
            for body in [&b"{}"[..], b"[]"] {
                let c = call(method, fx.path(template))
                    .token(Some(token))
                    .body(body);
                let served = c.serve(&fx).await;
                lines.push(served.log_line("req-1"));
                shown.push(format!("{served:?}"));
                if let Ok(admitted) = c.admit(&fx).await {
                    shown.push(format!("{admitted:?}"));
                }
            }
        }
    }
    shown.push(format!("{:?}", on()));
    let all = format!("{}\n{}", lines.join("\n"), shown.join("\n"));
    for secret in [STANDARD, STANDARD_NEXT, CONFIRMED] {
        assert!(!all.contains(secret), "a token is shown");
        assert!(!all.contains(&digest(secret)), "a digest is shown");
        assert!(
            !all.contains(&digest(secret)[..16]),
            "part of a digest is shown"
        );
    }
    // The log names the route template, never the path's ids or the
    // acting ref.
    for line in &lines {
        assert!(!line.contains(&fx.tenant), "{line}");
        assert!(!line.contains(ACTING), "{line}");
        assert!(line.starts_with("mgmt "), "{line}");
    }
    assert!(lines.contains(&"mgmt POST /v1/tenants/{t}/keys 400 bad_request req-1".to_string()));
}
