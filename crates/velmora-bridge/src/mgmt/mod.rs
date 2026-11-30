//! The management plane (`/v1`): the calls `kofra-api` makes to manage
//! tenants, buckets and keys.
//!
//! **Reached by one entry point only.** The Worker's named entrypoint
//! `MgmtEntry` (`entry.mjs`) has no route, no custom domain and no
//! workers.dev URL; a caller reaches it only through a service binding
//! that names it. It marks the request ([`crate::entry::MGMT`]), and the
//! Worker hands a request that is [`crate::entry::Entry::Mgmt`] to
//! [`gate::serve`] and never to the S3 handler. The default entrypoint,
//! which serves every request from the Internet and every binding that
//! names no entrypoint, deletes the marker, and a marker beside a header
//! the edge adds is refused ([`crate::entry`]). The S3 handler has no
//! `/v1` router: there `/v1/...` is an S3 path (`v1` is no valid bucket
//! name) and is refused as one, whatever token it carries.
//!
//! **Off until switched on, closed while a restore is unfinished.**
//! `MGMT_ENTRY` absent or `off` answers every call `503`
//! ([`gate::MgmtConfig`]). Switched on, the entry point still answers
//! `503` under `MAINTENANCE=restore` and until the replay of a restore has
//! ended (`crate::tenancy::management_open`), and a token is refused when
//! its disable is in the catalogue or only in its recovery record
//! (`crate::tenancy::management_token_disabled`). Disable wins.
//!
//! - [`token`]: the two token classes, their scopes, and the
//!   constant-time check of a presented token.
//! - [`route`]: the served calls, their paths and least scopes; the
//!   contract's `NOT_SERVED` routes answer `404`.
//! - [`gate`]: what every call passes before its handler runs.
//! - `keys`: a tenant's keys (create, list, read, update, revoke); the
//!   secret is in the create answer only.

pub mod gate;
mod keys;
mod presign;
pub mod route;
mod routes;
pub mod token;
pub mod usage;

pub use routes::MAX_ACTIVE_KEYS;

/// The wire contract the plane serves.
pub use velmora_mgmt_types as contract;
