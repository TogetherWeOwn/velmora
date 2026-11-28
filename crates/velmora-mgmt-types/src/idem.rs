//! `Idempotency-Key`: the scope, the fingerprint, and what each call
//! class keeps.
//!
//! The header ([`crate::headers::IDEMPOTENCY_KEY`]) is required on every
//! write of the plane except `objects/presign`, which keeps no record of
//! its key: each call mints a new URL, and a URL is a bearer credential
//! that is never stored. `objects/list` is a read, though it is a `POST`.
//!
//! **Scope:** (tenant, the acting principal's resolved **id** or none,
//! [`key_hash`] of the key). **Fingerprint:** [`fingerprint`] over the
//! token class, method, path with its query, acting header and body. For
//! `PATCH …/keys/{k}` the body is [`KeyUpdate::fingerprint_body`]
//! (without `if_seq`).
//!
//! What keeps the key, per call class:
//!
//! 1. **Capped opening calls** (create a bucket, a key or a principal; a
//!    widening grant change): the reservation holds the scope, the
//!    fingerprint, the random 128-bit `rid` of the attempt that applied,
//!    and the answer (status and body, at most
//!    [`MAX_STORED_ANSWER_BYTES`], **never a secret**). The plane writes
//!    it in the same transaction as the call's effect, so a reservation
//!    exists only once its call applied (`applied`). The `reserved` state
//!    lasts only while an attempt runs and is never stored. A reservation
//!    is kept 24 h after the apply.
//!    - same scope and fingerprint, `applied`: the stored answer, with
//!      `secret_access_key: null` for a key;
//!    - same scope and fingerprint, not applied (an attempt that failed,
//!      or one still running): the call is admitted again. At most one
//!      apply of a scope commits. An attempt that loses to another attempt
//!      of its own request answers from the stored answer (with
//!      `secret_access_key: null` for a key) and never applies its own
//!      bytes. So the plane does not answer `409 idempotency_key_in_use`
//!      for these calls; a caller still handles that code as a "not now";
//!    - same scope, another fingerprint: `422 idempotency_key_reused`,
//!      with no reservation and no record.
//!
//!    A refused call (`4xx`) leaves no row: the effect and the reservation
//!    commit together or not at all, so no unapplied reservation is ever
//!    held or released.
//! 2. **Tenant create:** create or adopt by `external_ref`.
//! 3. **Closing calls** (revoke, disable, narrowing, bucket delete, the
//!    tenant delete request): use the existing result when applicable.
//!    A tenant delete whose key hash equals the set deletion's answers
//!    `200` with the tenant and retries unfinished changes. Otherwise a
//!    reused key on another closing request is not refused: that request
//!    is evaluated on its own. A repeated key revoke answers `204`; a
//!    repeated bucket delete answers `404 bucket_not_found`.
//! 4. **Tenant restore:** bound to the `deletion_seq` it undoes
//!    ([`crate::wire::TenantRestore`]). The key of an undone deletion,
//!    sent again as a delete, answers `409 deletion_replayed`.
//! 5. **Rename and grant changes that set what the key already has:** the
//!    state. `200`, and nothing is written.
//!
//! **Known limit:** a retry more than 24 h after the apply is a new call
//! and can make a second key or bucket. The extra key has a secret nobody
//! holds and counts against the key cap; nothing opens.
//!
//! [`KeyUpdate::fingerprint_body`]: crate::wire::KeyUpdate::fingerprint_body
//! [`MAX_STORED_ANSWER_BYTES`]: crate::wire::MAX_STORED_ANSWER_BYTES

use sha2::{Digest, Sha256};

/// The class of the service token a request came with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenClass {
    Standard,
    Confirmed,
}

impl TokenClass {
    /// The class as the fingerprint takes it.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenClass::Standard => "standard",
            TokenClass::Confirmed => "confirmed",
        }
    }
}

/// SHA-256 of an `Idempotency-Key`: what the scope and a deletion's
/// record keep, never the key itself.
pub fn key_hash(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// The fingerprint of a request: SHA-256 over five fields, each as its
/// length in bytes (8 bytes, big-endian) and then its bytes:
///
/// 1. the token class ([`TokenClass::as_str`]);
/// 2. the method, as sent (`POST`);
/// 3. the path with its query, as sent (`/v1/tenants/t_…/keys`);
/// 4. the value of `Kofra-Acting-Owner-Ref`, empty when absent;
/// 5. the body bytes (for `PATCH …/keys/{k}`:
///    [`KeyUpdate::fingerprint_body`](crate::wire::KeyUpdate::fingerprint_body)).
pub fn fingerprint(
    class: TokenClass,
    method: &str,
    path_and_query: &str,
    acting: Option<&str>,
    body: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    for field in [
        class.as_str().as_bytes(),
        method.as_bytes(),
        path_and_query.as_bytes(),
        acting.unwrap_or("").as_bytes(),
        body,
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field);
    }
    h.finalize().into()
}

/// Lowercase hex of a hash, for a log line or a test.
pub fn hex(hash: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in hash {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0xf)] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "/v1/tenants/t_1a2b3c4d5e6f7a8b/keys";
    const PINNED_BUCKET_CREATE: &str =
        "4502981dd6776212c321be23d8c8e823103efbc00785e8fb8c6d4c8493bb2544";

    #[test]
    fn the_fingerprint_is_fixed() {
        // A change to this value breaks every stored reservation row: it
        // is a breaking change of the crate.
        let f = fingerprint(
            TokenClass::Standard,
            "POST",
            PATH,
            Some("usr_01HZX"),
            br#"{"kind":"s3","grants":[]}"#,
        );
        assert_eq!(
            hex(&f),
            "02713e03b35d0b1fb2f84ebc1ef2281ed80405d5a8bb5cef608cd659ec394d75"
        );
    }

    #[test]
    fn the_fingerprint_of_a_fixed_request_is_unchanged() {
        // Pinned when the reservation text took its transactional form:
        // the wording changed, the bytes did not. Computed independently
        // over the length-prefixed fields.
        let f = fingerprint(
            TokenClass::Confirmed,
            "POST",
            "/v1/tenants/t_1a2b3c4d5e6f7a8b/buckets",
            None,
            br#"{"name":"photos"}"#,
        );
        assert_eq!(hex(&f), PINNED_BUCKET_CREATE);
    }

    #[test]
    fn every_field_binds_the_fingerprint() {
        let base = fingerprint(TokenClass::Standard, "POST", PATH, Some("u1"), b"{}");
        let others = [
            fingerprint(TokenClass::Confirmed, "POST", PATH, Some("u1"), b"{}"),
            fingerprint(TokenClass::Standard, "PATCH", PATH, Some("u1"), b"{}"),
            fingerprint(
                TokenClass::Standard,
                "POST",
                "/v1/tenants/t_1a2b3c4d5e6f7a8b/keys?x",
                Some("u1"),
                b"{}",
            ),
            fingerprint(TokenClass::Standard, "POST", PATH, Some("u2"), b"{}"),
            fingerprint(TokenClass::Standard, "POST", PATH, None, b"{}"),
            fingerprint(TokenClass::Standard, "POST", PATH, Some("u1"), b"{ }"),
        ];
        for o in others {
            assert_ne!(o, base);
        }
        // An absent header is the empty value.
        assert_eq!(
            fingerprint(TokenClass::Standard, "POST", PATH, None, b"{}"),
            fingerprint(TokenClass::Standard, "POST", PATH, Some(""), b"{}")
        );
    }

    #[test]
    fn the_length_prefix_keeps_fields_apart() {
        // Without the prefix both would hash the bytes "POST/v1/x".
        assert_ne!(
            fingerprint(TokenClass::Standard, "POST", "/v1/x", None, b""),
            fingerprint(TokenClass::Standard, "POS", "T/v1/x", None, b"")
        );
        assert_ne!(
            fingerprint(TokenClass::Standard, "POST", "/v1/x", Some("a"), b""),
            fingerprint(TokenClass::Standard, "POST", "/v1/x", None, b"a")
        );
    }

    #[test]
    fn the_key_hash_is_sha256() {
        assert_eq!(
            hex(&key_hash("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
