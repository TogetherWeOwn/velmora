//! The calls of the management plane and the paths they are served on.
//!
//! A pure table: a method and a path give a [`Call`], or a refusal. The
//! paths and the scopes are the contract's (`velmora_mgmt_types::paths`):
//!
//! | Method | Path | Call | Scope |
//! |---|---|---|---|
//! | GET | `/v1/readiness` | operator readiness | `tenants:read` |
//! | POST | `/v1/tenants` | tenant create | `tenants:create` (confirmed) |
//! | GET | `/v1/tenants/{t}` | tenant read | `tenants:read` |
//! | POST | `/v1/smoke-tenants/erase` | erase a release fixture | `tenants:delete` (confirmed) |
//! | GET, POST | `/v1/tenants/{t}/buckets` | list, create | `tenants:read`, `buckets:write` |
//! | GET, DELETE | `/v1/tenants/{t}/buckets/{b}` | read, delete an empty bucket | `tenants:read`, `buckets:delete` (confirmed) |
//! | GET, POST | `/v1/tenants/{t}/keys` | list, create | `tenants:read`, `keys:write` |
//! | GET, PATCH, DELETE | `/v1/tenants/{t}/keys/{k}` | read, update, revoke | `tenants:read`, `keys:write`, `keys:write` |
//! | GET | `/v1/tenants/{t}/usage`, `/v1/tenants/{t}/usage/days`, `/v1/tenants/{t}/usage/buckets` | usage | `usage:read` |
//! | POST | `/v1/tenants/{t}/objects/list` | `objects.list` | `objects:list` |
//! | POST | `/v1/tenants/{t}/objects/presign` | `objects.presign` | `objects:presign_read`; `objects:presign_write` (confirmed) for a write op |
//!
//! The readiness route is private operator tooling on the named entry point.
//! It stays outside the client contract.
//!
//! The scope here is the **least** a call needs. Where the body asks for
//! more (a key that can write: `keys:write_rw`; a widening: `principals:write`;
//! a presigned write: `objects:presign_write`), the call's handler asks for
//! the wider scope after it has read the body.
//!
//! **Not served.** A method and path of the contract's `NOT_SERVED` list
//! answer `404 not_found`, as an unknown path does. A known path with
//! another method answers `405 method_not_allowed` when some method of it
//! is served, and `404 not_found` when none is.
//!
//! **Ids.** Each `{t}`, `{b}` and `{k}` must be of the contract's form
//! (`velmora_mgmt_types::ids`); tenant 0 is not one. The path is matched
//! as received, without decoding: no id holds a character that needs
//! encoding, so an encoded one is no path. A trailing `/` is another path.

use velmora_mgmt_types::ids::{
    valid_bucket_id, valid_key_id, valid_smoke_tenant_id, valid_tenant_id,
};
use velmora_mgmt_types::paths::{NOT_SERVED, SMOKE_TENANT_ERASE};
use velmora_mgmt_types::Code;

use crate::mgmt::token::Scope;

/// One call of the plane, with the ids its path names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Readiness,
    TenantCreate,
    SmokeTenantErase,
    TenantRead { tenant: String },
    BucketList { tenant: String },
    BucketCreate { tenant: String },
    BucketRead { tenant: String, bucket: String },
    BucketDelete { tenant: String, bucket: String },
    KeyList { tenant: String },
    KeyCreate { tenant: String },
    KeyRead { tenant: String, key: String },
    KeyUpdate { tenant: String, key: String },
    KeyRevoke { tenant: String, key: String },
    Usage { tenant: String },
    UsageDays { tenant: String },
    UsageBuckets { tenant: String },
    ObjectList { tenant: String },
    Presign { tenant: String },
}

/// The templates of every path the contract names: the served ones
/// ([`SERVED`]) and the ones in its `NOT_SERVED` list.
const READINESS: &str = "/v1/readiness";
const TENANTS: &str = "/v1/tenants";
const TENANT: &str = "/v1/tenants/{t}";
const BUCKETS: &str = "/v1/tenants/{t}/buckets";
const BUCKET: &str = "/v1/tenants/{t}/buckets/{b}";
const KEYS: &str = "/v1/tenants/{t}/keys";
const KEY: &str = "/v1/tenants/{t}/keys/{k}";
const USAGE: &str = "/v1/tenants/{t}/usage";
const USAGE_DAYS: &str = "/v1/tenants/{t}/usage/days";
const USAGE_BUCKETS: &str = "/v1/tenants/{t}/usage/buckets";
const OBJECTS_LIST: &str = "/v1/tenants/{t}/objects/list";
const OBJECTS_PRESIGN: &str = "/v1/tenants/{t}/objects/presign";

/// The served calls: method and path template.
pub const SERVED: &[(&str, &str)] = &[
    ("GET", READINESS),
    ("POST", TENANTS),
    ("POST", SMOKE_TENANT_ERASE),
    ("GET", TENANT),
    ("GET", BUCKETS),
    ("POST", BUCKETS),
    ("GET", BUCKET),
    ("DELETE", BUCKET),
    ("GET", KEYS),
    ("POST", KEYS),
    ("GET", KEY),
    ("PATCH", KEY),
    ("DELETE", KEY),
    ("GET", USAGE),
    ("GET", USAGE_DAYS),
    ("GET", USAGE_BUCKETS),
    ("POST", OBJECTS_LIST),
    ("POST", OBJECTS_PRESIGN),
];

fn management_tenant_id(id: &str) -> bool {
    valid_tenant_id(id) || valid_smoke_tenant_id(id)
}

/// The ids a path names, by placeholder.
#[derive(Default)]
struct Ids {
    t: Option<String>,
    b: Option<String>,
    k: Option<String>,
}

impl Call {
    fn of(method: &str, template: &str, ids: Ids) -> Option<Call> {
        let t = || ids.t.clone().expect("template names {t}");
        let call = match (method, template) {
            ("GET", READINESS) => Call::Readiness,
            ("POST", TENANTS) => Call::TenantCreate,
            ("POST", SMOKE_TENANT_ERASE) => Call::SmokeTenantErase,
            ("GET", TENANT) => Call::TenantRead { tenant: t() },
            ("GET", BUCKETS) => Call::BucketList { tenant: t() },
            ("POST", BUCKETS) => Call::BucketCreate { tenant: t() },
            ("GET", BUCKET) => Call::BucketRead {
                tenant: t(),
                bucket: ids.b.clone()?,
            },
            ("DELETE", BUCKET) => Call::BucketDelete {
                tenant: t(),
                bucket: ids.b.clone()?,
            },
            ("GET", KEYS) => Call::KeyList { tenant: t() },
            ("POST", KEYS) => Call::KeyCreate { tenant: t() },
            ("GET", KEY) => Call::KeyRead {
                tenant: t(),
                key: ids.k.clone()?,
            },
            ("PATCH", KEY) => Call::KeyUpdate {
                tenant: t(),
                key: ids.k.clone()?,
            },
            ("DELETE", KEY) => Call::KeyRevoke {
                tenant: t(),
                key: ids.k.clone()?,
            },
            ("GET", USAGE) => Call::Usage { tenant: t() },
            ("GET", USAGE_DAYS) => Call::UsageDays { tenant: t() },
            ("GET", USAGE_BUCKETS) => Call::UsageBuckets { tenant: t() },
            ("POST", OBJECTS_LIST) => Call::ObjectList { tenant: t() },
            ("POST", OBJECTS_PRESIGN) => Call::Presign { tenant: t() },
            _ => return None,
        };
        Some(call)
    }

    /// The method and path template of the call, as in [`SERVED`]: what
    /// a log line names instead of the path.
    pub fn route(&self) -> (&'static str, &'static str) {
        match self {
            Call::Readiness => ("GET", READINESS),
            Call::TenantCreate => ("POST", TENANTS),
            Call::SmokeTenantErase => ("POST", SMOKE_TENANT_ERASE),
            Call::TenantRead { .. } => ("GET", TENANT),
            Call::BucketList { .. } => ("GET", BUCKETS),
            Call::BucketCreate { .. } => ("POST", BUCKETS),
            Call::BucketRead { .. } => ("GET", BUCKET),
            Call::BucketDelete { .. } => ("DELETE", BUCKET),
            Call::KeyList { .. } => ("GET", KEYS),
            Call::KeyCreate { .. } => ("POST", KEYS),
            Call::KeyRead { .. } => ("GET", KEY),
            Call::KeyUpdate { .. } => ("PATCH", KEY),
            Call::KeyRevoke { .. } => ("DELETE", KEY),
            Call::Usage { .. } => ("GET", USAGE),
            Call::UsageDays { .. } => ("GET", USAGE_DAYS),
            Call::UsageBuckets { .. } => ("GET", USAGE_BUCKETS),
            Call::ObjectList { .. } => ("POST", OBJECTS_LIST),
            Call::Presign { .. } => ("POST", OBJECTS_PRESIGN),
        }
    }

    /// The least scope of the call. See the [module](self).
    pub fn scope(&self) -> Scope {
        match self {
            Call::TenantCreate => Scope::TenantsCreate,
            Call::SmokeTenantErase => Scope::TenantsDelete,
            Call::Readiness
            | Call::TenantRead { .. }
            | Call::BucketList { .. }
            | Call::BucketRead { .. }
            | Call::KeyList { .. }
            | Call::KeyRead { .. } => Scope::TenantsRead,
            Call::BucketCreate { .. } => Scope::BucketsWrite,
            Call::BucketDelete { .. } => Scope::BucketsDelete,
            Call::KeyCreate { .. } | Call::KeyUpdate { .. } | Call::KeyRevoke { .. } => {
                Scope::KeysWrite
            }
            Call::Usage { .. } | Call::UsageDays { .. } | Call::UsageBuckets { .. } => {
                Scope::UsageRead
            }
            Call::ObjectList { .. } => Scope::ObjectsList,
            Call::Presign { .. } => Scope::ObjectsPresignRead,
        }
    }

    /// The tenant the path names, when the call targets a tenant.
    pub fn tenant(&self) -> Option<&str> {
        match self {
            Call::Readiness | Call::TenantCreate | Call::SmokeTenantErase => None,
            Call::TenantRead { tenant }
            | Call::BucketList { tenant }
            | Call::BucketCreate { tenant }
            | Call::BucketRead { tenant, .. }
            | Call::BucketDelete { tenant, .. }
            | Call::KeyList { tenant }
            | Call::KeyCreate { tenant }
            | Call::KeyRead { tenant, .. }
            | Call::KeyUpdate { tenant, .. }
            | Call::KeyRevoke { tenant, .. }
            | Call::Usage { tenant }
            | Call::UsageDays { tenant }
            | Call::UsageBuckets { tenant }
            | Call::ObjectList { tenant }
            | Call::Presign { tenant } => Some(tenant),
        }
    }

    /// Whether the call takes a JSON body: every `POST` and `PATCH`.
    pub fn takes_body(&self) -> bool {
        matches!(self.route().0, "POST" | "PATCH")
    }

    /// Whether the call changes something: every call but the reads
    /// (`GET`) and `objects/list`, a read sent as a `POST`.
    pub fn writes(&self) -> bool {
        self.route().0 != "GET" && !matches!(self, Call::ObjectList { .. })
    }

    /// Whether the call needs an `Idempotency-Key`: every write but
    /// `objects/presign`, which keeps no record.
    pub fn needs_idempotency_key(&self) -> bool {
        self.writes() && !matches!(self, Call::Presign { .. })
    }

    /// Whether the call needs `Kofra-Acting-Owner-Ref`: every write but
    /// tenant create and smoke tenant erase. Object list and presign also
    /// take the ref.
    pub fn needs_acting(&self) -> bool {
        match self {
            Call::TenantCreate | Call::SmokeTenantErase => false,
            Call::ObjectList { .. } | Call::Presign { .. } => true,
            call => call.writes(),
        }
    }
}

/// Why a method and path are no call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoCall {
    /// No served call has this path, an id in it is not of its form, or
    /// the contract does not serve it yet: `404 not_found`.
    NotFound,
    /// A served path, another method: `405 method_not_allowed`, with the
    /// methods served on the path (never a `NOT_SERVED` one), in table
    /// order, for `Allow`.
    Method(Vec<&'static str>),
}

impl NoCall {
    pub fn code(&self) -> Code {
        match self {
            NoCall::NotFound => Code::NotFound,
            NoCall::Method(_) => Code::MethodNotAllowed,
        }
    }

    /// The value of `Allow` for a `405`: the served methods, joined by
    /// `, `. `None` for a `404`.
    pub fn allow(&self) -> Option<String> {
        match self {
            NoCall::NotFound => None,
            NoCall::Method(methods) => Some(methods.join(", ")),
        }
    }
}

/// Every path template the contract names, served or not.
fn templates() -> impl Iterator<Item = &'static str> {
    SERVED
        .iter()
        .chain(NOT_SERVED)
        .map(|(_, template)| *template)
}

/// The ids of `path` if it is of `template`'s shape, each id of its form.
fn matches(template: &str, path: &str) -> Option<Ids> {
    let mut parts = path.split('/');
    let mut ids = Ids::default();
    for want in template.split('/') {
        let got = parts.next()?;
        match want {
            "{t}" if management_tenant_id(got) => ids.t = Some(got.to_string()),
            "{b}" if valid_bucket_id(got) => ids.b = Some(got.to_string()),
            "{k}" if valid_key_id(got) => ids.k = Some(got.to_string()),
            _ if want == got && !want.starts_with('{') => {}
            _ => return None,
        }
    }
    parts.next().is_none().then_some(ids)
}

/// The call of `method` on `path` (no query). See the [module](self).
pub fn route(method: &str, path: &str) -> Result<Call, NoCall> {
    let Some((template, ids)) = templates().find_map(|t| matches(t, path).map(|ids| (t, ids)))
    else {
        return Err(NoCall::NotFound);
    };
    if NOT_SERVED.contains(&(method, template)) {
        return Err(NoCall::NotFound);
    }
    if let Some(call) = Call::of(method, template, ids) {
        return Ok(call);
    }
    let served: Vec<&'static str> = SERVED
        .iter()
        .filter(|(_, t)| *t == template)
        .map(|(m, _)| *m)
        .collect();
    if served.is_empty() {
        Err(NoCall::NotFound)
    } else {
        Err(NoCall::Method(served))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "t_1a2b3c4d5e6f7a8b";

    /// `template` with the example ids in place of its placeholders.
    fn path(template: &str) -> String {
        template
            .replace("{t}", T)
            .replace("{b}", "b_00aa11bb22cc33dd")
            .replace("{k}", "VKEXAMPLE0000001")
    }

    #[test]
    fn every_served_route_is_its_call() {
        for (method, template) in SERVED {
            let call = route(method, &path(template)).unwrap();
            assert_eq!(call.route(), (*method, *template));
            assert_eq!(
                call.tenant().is_none(),
                matches!(*template, TENANTS | READINESS | SMOKE_TENANT_ERASE)
            );
            assert_eq!(call.takes_body(), matches!(*method, "POST" | "PATCH"));
        }
    }

    #[test]
    fn another_method_names_the_served_methods_only() {
        let allow =
            |method: &str, template: &str| route(method, &path(template)).unwrap_err().allow();
        assert_eq!(allow("GET", TENANTS).as_deref(), Some("POST"));
        // DELETE of a tenant is NOT_SERVED: not in `Allow`.
        assert_eq!(allow("PUT", TENANT).as_deref(), Some("GET"));
        assert_eq!(allow("DELETE", TENANT), None);
        assert_eq!(allow("PUT", KEY).as_deref(), Some("GET, PATCH, DELETE"));
        assert_eq!(allow("PATCH", BUCKET).as_deref(), Some("GET, DELETE"));
        assert_eq!(allow("GET", OBJECTS_LIST).as_deref(), Some("POST"));
        // A path with no served method: 404 for every method.
        assert_eq!(allow("POST", "/v1/tenants/{t}/reach"), None);
    }

    #[test]
    fn served_and_not_served_never_overlap() {
        for pair in NOT_SERVED {
            assert!(!SERVED.contains(pair), "{pair:?}");
            assert_eq!(
                route(pair.0, &path(pair.1)),
                Err(NoCall::NotFound),
                "{pair:?}"
            );
        }
    }
}
