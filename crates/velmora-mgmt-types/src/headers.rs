//! The header names of the contract.
//!
//! - [`AUTHORIZATION`]: `Bearer <service token>`. `kofra-api` picks the
//!   token class (standard or confirmed); the plane checks the scope.
//! - [`ACTING_OWNER_REF`]: the member who acts, by `owner_ref`
//!   ([`crate::ids::valid_owner_ref`]). Required on every write except
//!   tenant create and a principal create with an empty grant list, and
//!   on `objects/list` and `objects/presign`. A value of another form
//!   answers `400 bad_request` wherever it is sent. The plane validates it;
//!   only recovery records whose schema carries it keep it. The v1 tenant
//!   create record does not store it. `kofra-api` owns the customer-facing
//!   audit. In the initial release it is not resolved to a principal: the
//!   plane authorizes per tenant (the tenant in the
//!   path exists and is `active`, and the token's class carries the
//!   call's scope; the confirmed token carries every scope the standard
//!   one does, so it is accepted on standard calls too), and
//!   `acting_principal_unknown` and `acting_principal_inactive` are not
//!   answered. The caller has authenticated the member and chosen the
//!   tenant they act for.
//! - [`IDEMPOTENCY_KEY`]: required on every write except
//!   `objects/presign` ([`crate::ids::valid_idempotency_key`]); missing,
//!   it answers `400 idempotency_key_required`. See [`crate::idem`].
//! - [`RETRY_AFTER`]: seconds, on the answers whose code says so
//!   ([`crate::codes::Code::retry_after`]).

/// `Authorization: Bearer <service token>`.
pub const AUTHORIZATION: &str = "Authorization";

/// The acting member, by `owner_ref`.
pub const ACTING_OWNER_REF: &str = "Kofra-Acting-Owner-Ref";

/// The caller's key for a write.
pub const IDEMPOTENCY_KEY: &str = "Idempotency-Key";

/// Seconds to wait, on a "not now" answer.
pub const RETRY_AFTER: &str = "Retry-After";

/// `application/json`: every body of the plane, both ways.
pub const JSON: &str = "application/json";
