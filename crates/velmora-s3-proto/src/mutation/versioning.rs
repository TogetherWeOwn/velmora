//! PutBucketVersioning / GetBucketVersioning documents.

use super::control::tree_expanding_empty;
use crate::{listing::NS, xml_response, ErrorCode, Response, Result};

/// A versioning document is a few dozen bytes; anything far larger is not one.
pub const MAX_VERSIONING_BYTES: usize = 1024;

/// The versioning state of a bucket. A bucket that never had versioning
/// enabled has none (`Option::None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersioningStatus {
    Enabled,
    Suspended,
}

impl VersioningStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Suspended => "Suspended",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "Enabled" => Some(Self::Enabled),
            "Suspended" => Some(Self::Suspended),
            _ => None,
        }
    }
}

/// Parse a bounded VersioningConfiguration. `Status` absent = no change
/// (`None`). MFA delete is refused when asked for, never ignored.
pub fn parse_versioning(bytes: &[u8]) -> Result<Option<VersioningStatus>> {
    if bytes.len() > MAX_VERSIONING_BYTES {
        return Err(ErrorCode::MalformedXML);
    }
    // The root and its two fields; a third child is malformed anyway.
    // `<VersioningConfiguration/>` (what GetBucketVersioning answers for
    // a bucket without versioning) is the empty root; an empty `<Status/>`
    // stays malformed.
    let root = tree_expanding_empty(bytes, MAX_VERSIONING_BYTES, 3)
        .map_err(|_| ErrorCode::MalformedXML)?;
    if root.name != "VersioningConfiguration" {
        return Err(ErrorCode::MalformedXML);
    }
    root.container()?;
    let mut status = None;
    let mut mfa = None;
    for node in &root.children {
        let text = node.leaf()?;
        match node.name.as_str() {
            "Status" if status.is_none() => {
                status = Some(VersioningStatus::parse(text).ok_or(ErrorCode::MalformedXML)?)
            }
            "MfaDelete" if mfa.is_none() => {
                mfa = Some(match text {
                    "Enabled" => true,
                    "Disabled" => false,
                    _ => return Err(ErrorCode::MalformedXML),
                })
            }
            _ => return Err(ErrorCode::MalformedXML),
        }
    }
    if mfa == Some(true) {
        return Err(ErrorCode::NotImplemented);
    }
    Ok(status)
}

/// The GetBucketVersioning document; no `Status` for a bucket that never
/// had versioning enabled.
pub fn versioning_response(status: Option<VersioningStatus>) -> Response {
    xml_response(match status {
        Some(s) => format!(
            "<VersioningConfiguration xmlns=\"{NS}\"><Status>{}</Status></VersioningConfiguration>",
            s.as_str()
        ),
        None => format!("<VersioningConfiguration xmlns=\"{NS}\"/>"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(inner: &str) -> String {
        format!("<VersioningConfiguration xmlns=\"{NS}\">{inner}</VersioningConfiguration>")
    }

    fn parse(inner: &str) -> Result<Option<VersioningStatus>> {
        parse_versioning(doc(inner).as_bytes())
    }

    #[test]
    fn status_and_mfa_delete_disabled_parse() {
        assert_eq!(
            parse("<Status>Enabled</Status>"),
            Ok(Some(VersioningStatus::Enabled))
        );
        assert_eq!(
            parse("<Status>Suspended</Status>"),
            Ok(Some(VersioningStatus::Suspended))
        );
        assert_eq!(
            parse("<MfaDelete>Disabled</MfaDelete><Status>Enabled</Status>"),
            Ok(Some(VersioningStatus::Enabled))
        );
        assert_eq!(
            parse_versioning(
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VersioningConfiguration>\n  <Status>Suspended</Status>\n</VersioningConfiguration>"
            ),
            Ok(Some(VersioningStatus::Suspended))
        );
        assert_eq!(parse(""), Ok(None));
        assert_eq!(parse("<MfaDelete>Disabled</MfaDelete>"), Ok(None));
    }

    #[test]
    fn a_self_closing_root_changes_nothing() {
        assert_eq!(parse_versioning(b"<VersioningConfiguration/>"), Ok(None));
        let got = versioning_response(None);
        assert_eq!(parse_versioning(&got.body), Ok(None));
        assert_eq!(parse("<Status/>"), Err(ErrorCode::MalformedXML));
        assert_eq!(parse("<MfaDelete/>"), Err(ErrorCode::MalformedXML));
    }

    #[test]
    fn mfa_delete_is_refused_not_ignored() {
        assert_eq!(
            parse("<Status>Enabled</Status><MfaDelete>Enabled</MfaDelete>"),
            Err(ErrorCode::NotImplemented)
        );
    }

    #[test]
    fn anything_else_is_malformed() {
        for inner in [
            "<Status>enabled</Status>",
            "<Status>Disabled</Status>",
            "<Status></Status>",
            "<Status>Enabled</Status><Status>Enabled</Status>",
            "<MfaDelete>Maybe</MfaDelete>",
            "<Status><Enabled/></Status>",
            "<Other>x</Other>",
            "text",
        ] {
            assert_eq!(parse(inner), Err(ErrorCode::MalformedXML), "{inner}");
        }
        for body in [
            &b""[..],
            b"not xml",
            b"<Versioning><Status>Enabled</Status></Versioning>",
            b"<VersioningConfiguration><Status>Enabled</Status>",
            b"<VersioningConfiguration xmlns=\"urn:other\"/>",
        ] {
            assert_eq!(parse_versioning(body), Err(ErrorCode::MalformedXML));
        }
        let mut big = doc("<Status>Enabled</Status>").into_bytes();
        big.resize(MAX_VERSIONING_BYTES + 1, b' ');
        assert_eq!(parse_versioning(&big), Err(ErrorCode::MalformedXML));
    }

    #[test]
    fn response_names_the_status_or_none() {
        let body = |s| String::from_utf8(versioning_response(s).body).unwrap();
        assert_eq!(
            body(Some(VersioningStatus::Enabled)),
            doc("<Status>Enabled</Status>")
        );
        assert_eq!(
            body(Some(VersioningStatus::Suspended)),
            doc("<Status>Suspended</Status>")
        );
        assert_eq!(
            body(None),
            format!("<VersioningConfiguration xmlns=\"{NS}\"/>")
        );
        assert_eq!(versioning_response(None).status, 200);
    }
}
