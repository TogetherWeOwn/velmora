//! The service tokens of the management plane.
//!
//! `kofra-api` is the plane's only caller. It reaches the plane through a
//! service binding to the named entrypoint and sends one of two service
//! tokens, `Authorization: Bearer <token>`. The class of the token fixes
//! what it may do ([`allows`]); nothing a request sends can widen it.
//!
//! | Class | Used for |
//! |---|---|
//! | standard | every call whose scope is not confirmed-only |
//! | confirmed | every call; the only class for the confirmed-only scopes ([`Scope::confirmed_only`]) |
//!
//! **Velmora holds no token.** It holds the SHA-256 of each, as Worker
//! secrets: [`STANDARD_HASHES`] and [`CONFIRMED_HASHES`], each one or two
//! digests in lowercase hex separated by a comma (two during a rotation).
//! A presented token is hashed once ([`Presented`]) and its digest is
//! compared with every configured digest in constant time, whichever
//! matched ([`TokenHashes::identify`]). The digests compared are always
//! 32 bytes, so neither the length nor a matching prefix of a presented
//! token changes the time of the comparison.
//!
//! **Disable wins.** A token whose digest is in the catalogue's
//! `mgmt_tokens_disabled` table is refused like an unknown one, checked on
//! every call by a point lookup on the table's primary key
//! (`crate::mgmt::gate`). Removing a digest from the secret at a rotation
//! is the other way a token stops working.
//!
//! Nothing here prints a token or a digest: `Debug` of [`TokenHashes`]
//! shows counts and `Debug` of [`Presented`] shows nothing, and a refused
//! configuration names the variable, never its value.

use std::fmt;
use std::ops::RangeInclusive;

use sha2::{Digest, Sha256};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

pub use velmora_mgmt_types::TokenClass;

/// Worker secret: the SHA-256 digests of the standard token.
pub const STANDARD_HASHES: &str = "MGMT_TOKEN_SHA256_STANDARD";
/// Worker secret: the SHA-256 digests of the confirmed token.
pub const CONFIRMED_HASHES: &str = "MGMT_TOKEN_SHA256_CONFIRMED";

/// Digests per class: the current one and, during a rotation, the next.
pub const MAX_HASHES_PER_CLASS: usize = 2;

/// Bytes of a presented token, at least and at most. A value outside is
/// refused before it is hashed.
pub const TOKEN_LEN: RangeInclusive<usize> = 32..=512;

/// Both classes, in a fixed order.
pub const CLASSES: [TokenClass; 2] = [TokenClass::Standard, TokenClass::Confirmed];

/// The secret that holds the digests of `class`.
pub fn hashes_var(class: TokenClass) -> &'static str {
    match class {
        TokenClass::Standard => STANDARD_HASHES,
        TokenClass::Confirmed => CONFIRMED_HASHES,
    }
}

/// A scope of the plane: what a call needs of the token's class. The
/// contract's table (`velmora_mgmt_types::paths`) names the scope of each
/// call and which calls take the confirmed token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// Read a tenant, its buckets and its keys (never a secret).
    TenantsRead,
    /// Create a tenant.
    TenantsCreate,
    /// Ask for a tenant's deletion, or undo one.
    TenantsDelete,
    /// Create a bucket.
    BucketsWrite,
    /// Delete an empty bucket.
    BucketsDelete,
    /// Create a key whose grants are all `ro`; rename, narrow or revoke a
    /// key.
    KeysWrite,
    /// Create a key that can write.
    KeysWriteRw,
    /// Create a principal; widen a key's grants.
    PrincipalsWrite,
    UsageRead,
    EventsRead,
    /// `objects/list`.
    ObjectsList,
    /// A presigned GET.
    ObjectsPresignRead,
    /// A presigned PUT.
    ObjectsPresignWrite,
}

impl Scope {
    pub const ALL: [Scope; 13] = [
        Scope::TenantsRead,
        Scope::TenantsCreate,
        Scope::TenantsDelete,
        Scope::BucketsWrite,
        Scope::BucketsDelete,
        Scope::KeysWrite,
        Scope::KeysWriteRw,
        Scope::PrincipalsWrite,
        Scope::UsageRead,
        Scope::EventsRead,
        Scope::ObjectsList,
        Scope::ObjectsPresignRead,
        Scope::ObjectsPresignWrite,
    ];

    /// The scope's name in the contract.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::TenantsRead => "tenants:read",
            Scope::TenantsCreate => "tenants:create",
            Scope::TenantsDelete => "tenants:delete",
            Scope::BucketsWrite => "buckets:write",
            Scope::BucketsDelete => "buckets:delete",
            Scope::KeysWrite => "keys:write",
            Scope::KeysWriteRw => "keys:write_rw",
            Scope::PrincipalsWrite => "principals:write",
            Scope::UsageRead => "usage:read",
            Scope::EventsRead => "events:read",
            Scope::ObjectsList => "objects:list",
            Scope::ObjectsPresignRead => "objects:presign_read",
            Scope::ObjectsPresignWrite => "objects:presign_write",
        }
    }

    /// Whether only the confirmed token carries this scope: the calls
    /// behind an action a signed-in person confirmed.
    pub fn confirmed_only(self) -> bool {
        matches!(
            self,
            Scope::TenantsCreate
                | Scope::TenantsDelete
                | Scope::BucketsDelete
                | Scope::KeysWriteRw
                | Scope::PrincipalsWrite
                | Scope::ObjectsPresignWrite
        )
    }
}

/// Whether a token of `class` carries `scope`. Fixed here; no
/// configuration or request changes it. The confirmed token carries
/// every scope the standard one does.
pub fn allows(class: TokenClass, scope: Scope) -> bool {
    class == TokenClass::Confirmed || !scope.confirmed_only()
}

/// A presented token, kept as its SHA-256 digest only.
pub struct Presented {
    digest: [u8; 32],
}

impl fmt::Debug for Presented {
    /// Nothing of the token or its digest.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Presented(..)")
    }
}

impl Presented {
    /// The token of an `Authorization` value: the scheme `Bearer` in any
    /// case (scheme names are case-insensitive), one space, and a token of
    /// [`TOKEN_LEN`] printable ASCII bytes with no space, taken as sent. `None` for any
    /// other value, and for none. A header sent twice arrives joined by
    /// `, ` and so is no token.
    pub fn from_authorization(value: Option<&str>) -> Option<Presented> {
        let (scheme, token) = value?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return None;
        }
        if !TOKEN_LEN.contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        Some(Presented {
            digest: Sha256::digest(token.as_bytes()).into(),
        })
    }

    /// The digest in lowercase hex: the key of `mgmt_tokens_disabled`.
    /// For that lookup only; never logged.
    pub fn digest_hex(&self) -> String {
        hex(&self.digest)
    }
}

/// The digests of the service tokens, read from the Worker secrets.
#[derive(Clone, Default)]
pub struct TokenHashes {
    hashes: Vec<(TokenClass, [u8; 32])>,
}

impl fmt::Debug for TokenHashes {
    /// Counts only: a digest is not printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = |c| self.hashes.iter().filter(|(k, _)| *k == c).count();
        f.debug_struct("TokenHashes")
            .field("standard", &n(TokenClass::Standard))
            .field("confirmed", &n(TokenClass::Confirmed))
            .finish()
    }
}

impl TokenHashes {
    /// From the value of each class's secret (`None` or empty: that class
    /// has no token and refuses every one). Refused, with the name of the
    /// variable and never its value: a digest that is not 64 lowercase
    /// hex characters, more than [`MAX_HASHES_PER_CLASS`] in one class,
    /// and the same digest twice anywhere (one token would have two
    /// classes).
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<TokenHashes, &'static str> {
        let mut hashes: Vec<(TokenClass, [u8; 32])> = Vec::new();
        for class in CLASSES {
            let var = hashes_var(class);
            let Some(raw) = get(var) else {
                continue;
            };
            let list: Vec<&str> = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if list.len() > MAX_HASHES_PER_CLASS {
                return Err(var);
            }
            for text in list {
                let digest = parse_digest(text).ok_or(var)?;
                if hashes.iter().any(|(_, d)| *d == digest) {
                    return Err(var);
                }
                hashes.push((class, digest));
            }
        }
        Ok(TokenHashes { hashes })
    }

    /// Whether neither class has a token.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// The class of the presented token, or `None`. Every configured
    /// digest is compared, in constant time, and the result is selected
    /// without a branch on any comparison: the time does not depend on
    /// which digest matched, or whether one did.
    pub fn identify(&self, presented: &Presented) -> Option<TokenClass> {
        let mut found = NO_CLASS;
        for (class, digest) in &self.hashes {
            found.conditional_assign(&class_code(*class), compare(&presented.digest, digest));
        }
        match found {
            STANDARD_CODE => Some(TokenClass::Standard),
            CONFIRMED_CODE => Some(TokenClass::Confirmed),
            _ => None,
        }
    }
}

const NO_CLASS: u8 = 0;
const STANDARD_CODE: u8 = 1;
const CONFIRMED_CODE: u8 = 2;

fn class_code(class: TokenClass) -> u8 {
    match class {
        TokenClass::Standard => STANDARD_CODE,
        TokenClass::Confirmed => CONFIRMED_CODE,
    }
}

/// One constant-time comparison of two digests.
fn compare(a: &[u8; 32], b: &[u8; 32]) -> Choice {
    #[cfg(test)]
    tests::COMPARES.with(|n| n.set(n.get() + 1));
    a.ct_eq(b)
}

fn parse_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0xf)] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        /// Digest comparisons made on this thread.
        pub(super) static COMPARES: Cell<usize> = const { Cell::new(0) };
    }

    const STANDARD: &str = "standard-token-0123456789abcdef0123456789";
    const STANDARD_NEXT: &str = "standard-token-next-0123456789abcdef01234";
    const CONFIRMED: &str = "confirmed-token-0123456789abcdef012345678";
    const CONFIRMED_NEXT: &str = "confirmed-token-next-0123456789abcdef0123";

    fn digest(token: &str) -> String {
        hex(&Sha256::digest(token.as_bytes()))
    }

    fn hashes() -> TokenHashes {
        TokenHashes::from_vars(|name| match name {
            STANDARD_HASHES => Some(format!("{},{}", digest(STANDARD), digest(STANDARD_NEXT))),
            CONFIRMED_HASHES => Some(format!("{}, {}", digest(CONFIRMED), digest(CONFIRMED_NEXT))),
            _ => None,
        })
        .unwrap()
    }

    fn bearer(token: &str) -> Presented {
        Presented::from_authorization(Some(&format!("Bearer {token}"))).unwrap()
    }

    /// Comparisons made by one `identify`, and its result.
    fn counted(hashes: &TokenHashes, presented: &Presented) -> (usize, Option<TokenClass>) {
        COMPARES.with(|n| n.set(0));
        let class = hashes.identify(presented);
        (COMPARES.with(Cell::get), class)
    }

    #[test]
    fn identify_compares_every_digest_whatever_matched() {
        let hashes = hashes();
        assert_eq!(hashes.hashes.len(), 4);
        for (token, class) in [
            // The first configured digest, the last, one in between, none.
            (STANDARD, Some(TokenClass::Standard)),
            (STANDARD_NEXT, Some(TokenClass::Standard)),
            (CONFIRMED, Some(TokenClass::Confirmed)),
            (CONFIRMED_NEXT, Some(TokenClass::Confirmed)),
            ("no-such-token-0123456789abcdef0123456789", None),
            // A long common prefix with a real token: still 4 comparisons
            // of 32-byte digests, never of the token text.
            ("standard-token-0123456789abcdef012345678X", None),
        ] {
            assert_eq!(counted(&hashes, &bearer(token)), (4, class), "{token}");
        }
    }

    #[test]
    fn each_class_has_its_own_tokens() {
        let hashes = hashes();
        assert_eq!(
            hashes.identify(&bearer(STANDARD)),
            Some(TokenClass::Standard)
        );
        assert_eq!(
            hashes.identify(&bearer(CONFIRMED)),
            Some(TokenClass::Confirmed)
        );
        // A class with no secret has no token.
        let standard_only =
            TokenHashes::from_vars(|name| (name == STANDARD_HASHES).then(|| digest(STANDARD)))
                .unwrap();
        assert_eq!(standard_only.identify(&bearer(CONFIRMED)), None);
        assert_eq!(
            standard_only.identify(&bearer(STANDARD)),
            Some(TokenClass::Standard)
        );
        assert!(TokenHashes::from_vars(|_| None).unwrap().is_empty());
    }

    #[test]
    fn the_class_fixes_the_scopes() {
        for scope in Scope::ALL {
            assert!(allows(TokenClass::Confirmed, scope), "{}", scope.as_str());
            assert_eq!(
                allows(TokenClass::Standard, scope),
                !scope.confirmed_only(),
                "{}",
                scope.as_str()
            );
        }
        // The contract's confirmed calls.
        for scope in [
            Scope::TenantsCreate,
            Scope::TenantsDelete,
            Scope::BucketsDelete,
            Scope::KeysWriteRw,
            Scope::PrincipalsWrite,
            Scope::ObjectsPresignWrite,
        ] {
            assert!(!allows(TokenClass::Standard, scope), "{}", scope.as_str());
        }
        let names: std::collections::BTreeSet<_> = Scope::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(names.len(), Scope::ALL.len());
    }

    #[test]
    fn a_token_is_bearer_and_printable_within_its_length() {
        let ok = "a".repeat(*TOKEN_LEN.start());
        assert!(Presented::from_authorization(Some(&format!("Bearer {ok}"))).is_some());
        // The scheme in any case; the token as sent.
        for scheme in ["bearer", "BEARER", "BeArEr"] {
            let lower = Presented::from_authorization(Some(&format!("{scheme} {ok}"))).unwrap();
            assert_eq!(lower.digest_hex(), hex(&Sha256::digest(ok.as_bytes())));
        }
        let longest = "a".repeat(*TOKEN_LEN.end());
        assert!(Presented::from_authorization(Some(&format!("Bearer {longest}"))).is_some());
        for bad in [
            None,
            Some(String::new()),
            Some(format!("Basic {ok}")),
            Some(format!("Bearer  {ok}")),
            Some(format!("Bearer {}", "a".repeat(TOKEN_LEN.start() - 1))),
            Some(format!("Bearer {}", "a".repeat(TOKEN_LEN.end() + 1))),
            Some(format!("Bearer {ok} x")),
            Some(format!("Bearer {ok}, Bearer {ok}")),
            Some(format!("Bearer {ok}\u{e9}")),
        ] {
            assert!(
                Presented::from_authorization(bad.as_deref()).is_none(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_bad_secret_is_refused_by_its_name_alone() {
        let good = digest(STANDARD);
        let refuse = |standard: String, confirmed: Option<String>| {
            TokenHashes::from_vars(|name| match name {
                STANDARD_HASHES => Some(standard.clone()),
                CONFIRMED_HASHES => confirmed.clone(),
                _ => None,
            })
            .unwrap_err()
        };
        for (standard, confirmed, var) in [
            (good.to_uppercase(), None, STANDARD_HASHES),
            (good[..63].to_string(), None, STANDARD_HASHES),
            (format!("{good}0"), None, STANDARD_HASHES),
            ("g".repeat(64), None, STANDARD_HASHES),
            (
                format!("{good},{},{}", digest("x"), digest("y")),
                None,
                STANDARD_HASHES,
            ),
            (format!("{good},{good}"), None, STANDARD_HASHES),
            // One token in both classes.
            (good.clone(), Some(good.clone()), CONFIRMED_HASHES),
            (good.clone(), Some("nothex".into()), CONFIRMED_HASHES),
        ] {
            let err = refuse(standard.clone(), confirmed);
            assert_eq!(err, var);
            assert!(!err.contains(&good));
        }
    }

    #[test]
    fn debug_prints_no_token_and_no_digest() {
        let hashes = hashes();
        let shown = format!("{hashes:?} {:?}", bearer(STANDARD));
        for secret in [STANDARD, CONFIRMED, &digest(STANDARD), &digest(CONFIRMED)] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert_eq!(bearer(STANDARD).digest_hex(), digest(STANDARD));
    }
}
