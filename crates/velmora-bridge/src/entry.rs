//! Which entry point a request came in by, and which kind of credential
//! each entry point accepts.
//!
//! An access key has a kind, fixed when it is minted and never changed:
//!
//! | Kind | Id prefix | Accepted by |
//! |---|---|---|
//! | S3 key | anything but [`APP_PASSWORD_PREFIX`] (minted with [`S3_KEY_PREFIX`]) | the S3 entry point only |
//! | App password | [`APP_PASSWORD_PREFIX`] | the WebDAV entry point only |
//!
//! The kind is read from the id, so it needs no column and no extra read,
//! cannot be changed after the key is minted, and every key minted
//! before app passwords existed (`AKVL…`) stays an S3 key.
//!
//! **The entry point.** A WebDAV gateway calls this Worker over a service
//! binding to a named entrypoint (`DavEntry` in the Worker's
//! `entry.mjs`; the header in `entry-marker.mjs`). That entrypoint sets [`ENTRY_HEADER`] to `webdav`; the
//! default entrypoint, which serves every request from the Internet and
//! the Worker's own binding to itself, deletes the header before the
//! request reaches Rust. As a second guard the header counts only when
//! the request carries none of the headers the edge adds
//! ([`from_edge`]): a request from the Internet always carries some, a
//! request over a service binding carries none. A request without the
//! header is an S3 request; one that carries it but fails either test
//! admits no key at all ([`Entry::Refused`]).
//!
//! A credential of the wrong kind for its entry point is treated as an
//! unknown key (`InvalidAccessKeyId`): it says nothing about whether the
//! key exists.
//!
//! **The management entry point.** `MgmtEntry` in `entry.mjs` sets the
//! marker to [`MGMT`]. The Worker hands a request that is
//! [`Entry::Mgmt`] to the management plane (`crate::mgmt`) and never to
//! the S3 handler; every other request goes to the S3 handler, which has
//! no `/v1` router. The same two tests apply: the default entrypoint
//! deletes the marker, and a marker beside an edge header is
//! [`Entry::Refused`]. [`Entry::Mgmt`] admits no access key: its caller
//! holds a service token.
//!
//! **After a rollback.** An app password's secret is wrapped under its own
//! AAD domain (`crate::crypto`), which a build from before key kinds
//! cannot open: on such a build an app password fails closed instead of
//! passing as an S3 key.

/// Set by the named WebDAV entrypoint, deleted by the default one.
pub const ENTRY_HEADER: &str = "x-velmora-entry";

/// The value of [`ENTRY_HEADER`] that names the WebDAV entry point.
pub const WEBDAV: &str = "webdav";

/// The value of [`ENTRY_HEADER`] that names the management entry point.
pub const MGMT: &str = "mgmt";

/// Id prefix of an S3 key minted by the admin API.
pub const S3_KEY_PREFIX: &str = "AKVL";

/// Id prefix of an app password: a key pair for the WebDAV entry point.
pub const APP_PASSWORD_PREFIX: &str = "APVL";

/// Id prefix reserved for a tenant's internal key, which velmora alone
/// holds to sign presigned URLs. Tenant key routes do not list, count,
/// read, change or revoke these keys.
pub const INTERNAL_KEY_PREFIX: &str = "AIVL";

pub(crate) fn is_internal_key(access_key_id: &str) -> bool {
    access_key_id.starts_with(INTERNAL_KEY_PREFIX)
}

/// Longest validity of an internal key's presigned download URL.
pub(crate) const INTERNAL_PRESIGN_MAX_S: u32 = 900;

#[cfg(feature = "tenancy-catalogue")]
const _: () = assert!(INTERNAL_PRESIGN_MAX_S == velmora_mgmt_types::wire::MAX_PRESIGN_EXPIRES_S);

/// What a credential is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    S3,
    AppPassword,
}

impl KeyKind {
    /// The kind of the key with this id.
    pub fn of(access_key_id: &str) -> KeyKind {
        if access_key_id.starts_with(APP_PASSWORD_PREFIX) {
            KeyKind::AppPassword
        } else {
            KeyKind::S3
        }
    }

    /// The prefix the admin API mints ids of this kind with.
    pub fn prefix(self) -> &'static str {
        match self {
            KeyKind::S3 => S3_KEY_PREFIX,
            KeyKind::AppPassword => APP_PASSWORD_PREFIX,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyKind::S3 => "s3",
            KeyKind::AppPassword => "app_password",
        }
    }

    pub fn parse(s: &str) -> Option<KeyKind> {
        match s {
            "s3" => Some(KeyKind::S3),
            "app_password" => Some(KeyKind::AppPassword),
            _ => None,
        }
    }
}

/// The entry point a request came in by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// The public S3 endpoint (and anything that is not provably WebDAV).
    S3,
    /// The named entrypoint the WebDAV gateway is bound to.
    WebDav,
    /// The named entrypoint of the management plane (`MgmtEntry`). Served
    /// by `crate::mgmt` alone; admits no access key.
    Mgmt,
    /// A request whose marker contradicts itself or its other headers
    /// (a marker beside an edge header, two markers, another value). No
    /// honest request looks like this: the default entrypoint deletes the
    /// marker and `DavEntry` sets exactly one. It admits no key, so a
    /// request that is neither provably S3 nor provably WebDAV is refused
    /// rather than guessed.
    Refused,
}

/// A header the edge adds to every request from the Internet. The same
/// list as the one dropped before signature verification.
pub fn edge_header(name: &str) -> bool {
    name.starts_with("cf-")
        || name.starts_with("x-forwarded-")
        || matches!(name, "cdn-loop" | "x-real-ip" | "true-client-ip")
}

/// Whether the request carries a header that only the edge adds. Header
/// names arrive in lower case (`S3Request::headers`); a name in any other
/// case is no edge header here, and no entry marker either
/// ([`Entry::of`] compares the same way).
pub fn from_edge(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, _)| edge_header(name))
}

/// A header that is dropped before signature verification: one the edge
/// adds, or the entry marker. Dropping a header can only fail a
/// signature, never satisfy one.
pub fn dropped_header(name: &str) -> bool {
    edge_header(name) || name == ENTRY_HEADER
}

/// What the Worker does with a request, by its entry point: one of
/// three outcomes, and a refusal is terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatch {
    /// The S3 handler: no marker (S3), or the WebDAV marker.
    S3,
    /// The management plane (`crate::mgmt`), never the S3 handler.
    Mgmt,
    /// [`Entry::Refused`]: answered at once with [`refused_response`],
    /// never handed to the S3 handler or the management plane. Without
    /// this, an anonymous call (a public bucket's object) would still be
    /// served to a request that is neither provably S3 nor provably one
    /// of the named entry points.
    Refused,
}

impl Dispatch {
    pub fn of(headers: &[(String, String)]) -> Dispatch {
        match Entry::of(headers) {
            Entry::S3 | Entry::WebDav => Dispatch::S3,
            Entry::Mgmt => Dispatch::Mgmt,
            Entry::Refused => Dispatch::Refused,
        }
    }
}

/// The answer to a [`Dispatch::Refused`] request: `400 InvalidRequest`,
/// naming nothing of the request ([`crate::ingress::IngressError::EntryRefused`]).
pub fn refused_response() -> crate::types::S3Response {
    crate::ingress::IngressError::EntryRefused.response()
}

impl Entry {
    /// The entry point of a request with these headers: S3 when there is
    /// no [`ENTRY_HEADER`]; WebDAV or the management plane only when
    /// exactly one says so and nothing says the request came from the
    /// edge; [`Entry::Refused`] for any other request that carries the
    /// marker.
    pub fn of(headers: &[(String, String)]) -> Entry {
        let mut marks = headers.iter().filter(|(name, _)| name == ENTRY_HEADER);
        match (marks.next(), marks.next()) {
            (None, _) => Entry::S3,
            (Some((_, value)), None) if value == WEBDAV && !from_edge(headers) => Entry::WebDav,
            (Some((_, value)), None) if value == MGMT && !from_edge(headers) => Entry::Mgmt,
            _ => Entry::Refused,
        }
    }

    /// Whether this entry point accepts the key with this id.
    pub fn admits(self, access_key_id: &str) -> bool {
        matches!(
            (self, KeyKind::of(access_key_id)),
            (Entry::S3, KeyKind::S3) | (Entry::WebDav, KeyKind::AppPassword)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn kind_comes_from_the_id() {
        assert_eq!(KeyKind::of("AKVLABCDEFGH12345678"), KeyKind::S3);
        assert_eq!(KeyKind::of("APVLABCDEFGH12345678"), KeyKind::AppPassword);
        // Ids from before app passwords, and test ids, are S3 keys.
        assert_eq!(KeyKind::of("AKIDTESTKEY000000001"), KeyKind::S3);
        assert_eq!(KeyKind::of("apvlLOWERCASE"), KeyKind::S3);
        assert_eq!(KeyKind::of(""), KeyKind::S3);
        for kind in [KeyKind::S3, KeyKind::AppPassword] {
            assert_eq!(KeyKind::parse(kind.as_str()), Some(kind));
            assert_eq!(KeyKind::of(&format!("{}X", kind.prefix())), kind);
        }
        assert_eq!(KeyKind::parse("internal"), None);
    }

    #[test]
    fn webdav_only_by_the_marker_and_never_from_the_edge() {
        assert_eq!(Entry::of(&h(&[("host", "s3.test")])), Entry::S3);
        assert_eq!(
            Entry::of(&h(&[("host", "s3.test"), (ENTRY_HEADER, WEBDAV)])),
            Entry::WebDav
        );
        // Any edge header: the marker is forged, the wrapper is missing, or
        // a caller of `DavEntry` passed edge headers on. Refused, not S3:
        // an S3 key must not get in through the WebDAV entrypoint either.
        for edge in [
            "cf-connecting-ip",
            "cf-ray",
            "x-forwarded-proto",
            "cdn-loop",
            "x-real-ip",
            "true-client-ip",
        ] {
            assert_eq!(
                Entry::of(&h(&[(ENTRY_HEADER, WEBDAV), (edge, "1")])),
                Entry::Refused,
                "{edge}"
            );
        }
        // Another value, a value with other case or spaces, or two markers.
        for value in ["WebDAV", " webdav", "webdav ", "s3", ""] {
            assert_eq!(Entry::of(&h(&[(ENTRY_HEADER, value)])), Entry::Refused);
        }
        assert_eq!(
            Entry::of(&h(&[(ENTRY_HEADER, WEBDAV), (ENTRY_HEADER, WEBDAV)])),
            Entry::Refused
        );
        // Names arrive in lower case; another case is no marker.
        assert_eq!(Entry::of(&h(&[("X-Velmora-Entry", WEBDAV)])), Entry::S3);
    }

    #[test]
    fn mgmt_only_by_the_marker_and_never_from_the_edge() {
        assert_eq!(Entry::of(&h(&[(ENTRY_HEADER, MGMT)])), Entry::Mgmt);
        assert_eq!(
            Entry::of(&h(&[("host", "mgmt.internal"), (ENTRY_HEADER, MGMT)])),
            Entry::Mgmt
        );
        for edge in [
            "cf-connecting-ip",
            "cf-ray",
            "x-forwarded-for",
            "cdn-loop",
            "x-real-ip",
            "true-client-ip",
        ] {
            assert_eq!(
                Entry::of(&h(&[(ENTRY_HEADER, MGMT), (edge, "1")])),
                Entry::Refused,
                "{edge}"
            );
        }
        for value in [
            "MGMT",
            " mgmt",
            "mgmt ",
            "mgmt, mgmt",
            "webdav,mgmt",
            "management",
        ] {
            assert_eq!(
                Entry::of(&h(&[(ENTRY_HEADER, value)])),
                Entry::Refused,
                "{value}"
            );
        }
        for pair in [[MGMT, MGMT], [MGMT, WEBDAV], [WEBDAV, MGMT]] {
            assert_eq!(
                Entry::of(&h(&[(ENTRY_HEADER, pair[0]), (ENTRY_HEADER, pair[1])])),
                Entry::Refused
            );
        }
        assert_eq!(Entry::of(&h(&[("X-Velmora-Entry", MGMT)])), Entry::S3);
    }

    #[test]
    fn dispatch_has_three_outcomes_and_refusal_is_its_own() {
        assert_eq!(Dispatch::of(&h(&[("host", "s3.test")])), Dispatch::S3);
        assert_eq!(Dispatch::of(&h(&[(ENTRY_HEADER, WEBDAV)])), Dispatch::S3);
        assert_eq!(Dispatch::of(&h(&[(ENTRY_HEADER, MGMT)])), Dispatch::Mgmt);
        for refused in [
            h(&[(ENTRY_HEADER, MGMT), ("cf-ray", "1")]),
            h(&[(ENTRY_HEADER, WEBDAV), ("cf-connecting-ip", "1")]),
            h(&[(ENTRY_HEADER, MGMT), (ENTRY_HEADER, MGMT)]),
            h(&[(ENTRY_HEADER, "s3")]),
            h(&[(ENTRY_HEADER, "")]),
        ] {
            assert_eq!(Dispatch::of(&refused), Dispatch::Refused, "{refused:?}");
        }
        assert_eq!(refused_response().status, 400);
    }

    /// The Worker answers a refused request at once, through the request
    /// log like any early refusal: `Dispatch::Refused` takes the place of
    /// the request's conversion, so it never reaches a router.
    #[test]
    fn the_worker_answers_a_refused_entry_at_once() {
        let lib = include_str!("../../../workers/s3-bridge/src/lib.rs");
        assert!(lib.contains("if dispatch == Dispatch::Mgmt {"));
        assert!(lib.contains(
            "Dispatch::Refused | Dispatch::Mgmt => Err(ingress::IngressError::EntryRefused),"
        ));
        assert!(lib.contains("Dispatch::S3 => http::to_s3_request(req),"));
        assert!(!lib.contains("Dispatch::Refused => {}"));
        // The conversion arm is the only place a refused entry is handled,
        // and no answer of its own is built: an early return, logged or
        // not, would bypass the request log.
        assert_eq!(lib.matches("Dispatch::Refused").count(), 1);
        assert_eq!(lib.matches("refused_response()").count(), 0);
    }

    #[test]
    fn each_entry_admits_its_own_kind_only() {
        assert!(Entry::S3.admits("AKVL0000000000000000"));
        assert!(!Entry::S3.admits("APVL0000000000000000"));
        assert!(Entry::WebDav.admits("APVL0000000000000000"));
        assert!(!Entry::WebDav.admits("AKVL0000000000000000"));
        assert!(!Entry::WebDav.admits("AKIDTESTKEY000000001"));
        assert!(!Entry::Refused.admits("AKVL0000000000000000"));
        assert!(!Entry::Refused.admits("APVL0000000000000000"));
        assert!(!Entry::Refused.admits("AKIDTESTKEY000000001"));
        for akid in [
            "AKVL0000000000000000",
            "APVL0000000000000000",
            "AKIDTESTKEY000000001",
            "",
        ] {
            assert!(!Entry::Mgmt.admits(akid), "{akid}");
        }
    }

    /// The Worker's main module is the wrapper (a revert to the generated
    /// shim would drop the marker deletion and `DavEntry`), and its marker
    /// module sets and deletes the same header with the same value.
    #[test]
    fn the_entry_module_agrees() {
        let wrangler = include_str!("../../../workers/s3-bridge/wrangler.toml");
        assert!(wrangler.lines().any(|l| l.trim() == "main = \"entry.mjs\""));
        let main = include_str!("../../../workers/s3-bridge/entry.mjs");
        assert!(main.contains("export class DavEntry extends WorkerEntrypoint"));
        assert!(main.contains("marked(request, null)"));
        assert!(main.contains("marked(request, WEBDAV)"));
        assert!(main.contains("export class MgmtEntry extends WorkerEntrypoint"));
        assert!(main.contains("marked(request, MGMT)"));
        let module = include_str!("../../../workers/s3-bridge/entry-marker.mjs");
        assert!(module.contains(&format!("ENTRY_HEADER = \"{ENTRY_HEADER}\";")));
        assert!(module.contains(&format!("WEBDAV = \"{WEBDAV}\";")));
        assert!(module.contains(&format!("MGMT = \"{MGMT}\";")));
    }

    #[test]
    fn the_marker_is_dropped_before_verification() {
        assert!(dropped_header(ENTRY_HEADER));
        assert!(dropped_header("cf-ray"));
        assert!(!dropped_header("x-amz-date"));
        assert!(!dropped_header("host"));
    }
}
