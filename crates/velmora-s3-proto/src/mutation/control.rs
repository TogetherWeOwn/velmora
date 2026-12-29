// Provenance: copied from TogetherWeOwn/qerith at commit fc09396c,
// original path crates/qerith-core/src/s3/mutation/control.rs. License: MIT.

use quick_xml::{events::Event, Reader};

use super::{MultipartChecksum, PartEvidence};
use crate::{decimal, upload::digest_value, ChecksumAlgorithm, ErrorCode, Policy, Result};

#[derive(Clone, Debug)]
pub struct DeleteRequest {
    pub keys: Vec<String>,
    /// The `VersionId` of each entry, parallel to `keys`.
    pub version_ids: Vec<Option<String>>,
    /// The `ETag` of each entry as sent, parallel to `keys`. The caller
    /// must hold the delete of the key to it or refuse the request.
    pub etags: Vec<Option<String>>,
    /// The `Generation` of each entry as sent, parallel to `keys`, held as
    /// `etags` is: the one object, not another with the same bytes.
    pub generations: Vec<Option<String>>,
    /// The `WhileCopied` of each entry, parallel to `keys`: only beside a
    /// `Generation`, and the delete is held to it as well.
    pub copies: Vec<Option<CopiedTo>>,
    pub quiet: bool,
}

/// The object a completed multipart upload left at one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopiedTo {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
}

/// `Bucket`, `Key`, `UploadId`: each once, in that order, none empty.
fn copied_to(node: &Node) -> Result<CopiedTo> {
    node.container()?;
    let [bucket, key, upload_id] = node.children.as_slice() else {
        return Err(ErrorCode::InvalidRequest);
    };
    let field = |node: &Node, name: &str| match node.leaf()? {
        text if node.name == name && !text.is_empty() => Ok(text.to_owned()),
        _ => Err(ErrorCode::InvalidRequest),
    };
    Ok(CopiedTo {
        bucket: field(bucket, "Bucket")?,
        key: field(key, "Key")?,
        upload_id: field(upload_id, "UploadId")?,
    })
}

pub(super) struct Node {
    pub name: String,
    text: String,
    pub children: Vec<Node>,
}

impl Node {
    pub(super) fn leaf(&self) -> Result<&str> {
        if !self.children.is_empty() {
            return Err(ErrorCode::MalformedXML);
        }
        Ok(&self.text)
    }
    pub(super) fn container(&self) -> Result<()> {
        if !xml_space(&self.text) {
            return Err(ErrorCode::MalformedXML);
        }
        Ok(())
    }
}

fn xml_space(text: &str) -> bool {
    text.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
}

pub(super) fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

/// Bounded control XML, not a general XML object mapper. No DTD, external
/// entities, CDATA, PI, comments, unknown namespaces or mixed-content fields.
/// Preserve key whitespace; decode only XML predefined/numeric references.
///
/// `max_nodes` caps the elements the document may open: a document of
/// tiny elements would otherwise build a tree many times its own size
/// before any count of its entries is taken.
pub(super) fn tree(bytes: &[u8], max_bytes: usize, max_nodes: usize) -> Result<Node> {
    read_tree(bytes, max_bytes, max_nodes, MAX_DEPTH, false)
}

const MAX_DEPTH: usize = 3;

pub(super) fn tree_expanding_empty(
    bytes: &[u8],
    max_bytes: usize,
    max_nodes: usize,
) -> Result<Node> {
    read_tree(bytes, max_bytes, max_nodes, MAX_DEPTH, true)
}

fn read_tree(
    bytes: &[u8],
    max_bytes: usize,
    max_nodes: usize,
    max_depth: usize,
    expand_empty: bool,
) -> Result<Node> {
    if bytes.len() > max_bytes {
        return Err(ErrorCode::InvalidRequest);
    }
    let mut nodes = 0usize;
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().expand_empty_elements = expand_empty;
    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    let mut declared = false;
    loop {
        match reader.read_event().map_err(|_| ErrorCode::MalformedXML)? {
            Event::Start(e) => {
                if stack.len() >= max_depth || (stack.is_empty() && root.is_some()) {
                    return Err(ErrorCode::MalformedXML);
                }
                nodes += 1;
                if nodes > max_nodes {
                    return Err(ErrorCode::MalformedXML);
                }
                for attr in e.attributes() {
                    let attr = attr.map_err(|_| ErrorCode::MalformedXML)?;
                    if !stack.is_empty()
                        || attr.key.as_ref() != "xmlns"
                        || attr.value.as_ref() != "http://s3.amazonaws.com/doc/2006-03-01/"
                    {
                        return Err(ErrorCode::InvalidRequest);
                    }
                }
                stack.push(Node {
                    name: e.name().as_ref().to_owned(),
                    text: String::new(),
                    children: vec![],
                });
            }
            Event::Text(e) => {
                let text = e.xml10_content();
                if !text.chars().all(xml_char) {
                    return Err(ErrorCode::MalformedXML);
                }
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&text);
                } else if !xml_space(&text) {
                    return Err(ErrorCode::MalformedXML);
                }
            }
            Event::GeneralRef(e) => {
                let entity = e.as_ref();
                let c = match entity {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    s if s.starts_with('#') => {
                        let (digits, radix) = if let Some(digits) = s.strip_prefix("#x") {
                            (digits, 16)
                        } else {
                            (&s[1..], 10)
                        };
                        if digits.is_empty()
                            || !digits.bytes().all(|b| {
                                if radix == 16 {
                                    b.is_ascii_hexdigit()
                                } else {
                                    b.is_ascii_digit()
                                }
                            })
                        {
                            return Err(ErrorCode::MalformedXML);
                        }
                        u32::from_str_radix(digits, radix)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or(ErrorCode::MalformedXML)?
                    }
                    _ => return Err(ErrorCode::InvalidRequest),
                };
                if !xml_char(c) {
                    return Err(ErrorCode::MalformedXML);
                }
                stack
                    .last_mut()
                    .ok_or(ErrorCode::MalformedXML)?
                    .text
                    .push(c);
            }
            Event::End(_) => {
                let node = stack.pop().ok_or(ErrorCode::MalformedXML)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.replace(node).is_some() {
                    return Err(ErrorCode::MalformedXML);
                }
            }
            Event::Decl(e) => {
                if declared || root.is_some() || !stack.is_empty() {
                    return Err(ErrorCode::MalformedXML);
                }
                declared = true;
                let attrs = quick_xml::events::BytesStart::from_content(e.as_ref(), 3);
                let mut position = 0;
                for attr in attrs.attributes() {
                    let attr = attr.map_err(|_| ErrorCode::MalformedXML)?;
                    position = match attr.key.as_ref() {
                        "version" if position == 0 && attr.value == "1.0" => 1,
                        "encoding" if position == 1 && attr.value.eq_ignore_ascii_case("UTF-8") => {
                            2
                        }
                        "standalone"
                            if (1..=2).contains(&position)
                                && matches!(attr.value.as_ref(), "yes" | "no") =>
                        {
                            3
                        }
                        _ => return Err(ErrorCode::MalformedXML),
                    };
                }
                if position == 0 {
                    return Err(ErrorCode::MalformedXML);
                }
            }
            Event::Eof => break,
            _ => return Err(ErrorCode::InvalidRequest),
        }
    }
    if !stack.is_empty() {
        return Err(ErrorCode::MalformedXML);
    }
    root.ok_or(ErrorCode::MalformedXML)
}

pub fn parse_delete(bytes: &[u8], policy: &Policy, maximum: usize) -> Result<DeleteRequest> {
    // The longest entry has seven elements: itself, `Key`, `Generation`,
    // `WhileCopied` and its three. Those three are at depth four.
    let root = read_tree(
        bytes,
        policy.limits.control_xml_bytes,
        7 * maximum.min(1000) + 2,
        4,
        false,
    )?;
    if root.name != "Delete" {
        return Err(ErrorCode::MalformedXML);
    }
    root.container()?;
    let mut quiet = None;
    let mut keys = Vec::new();
    let mut version_ids = Vec::new();
    let mut etags = Vec::new();
    let mut generations = Vec::new();
    let mut copies = Vec::new();
    for node in root.children {
        match node.name.as_str() {
            "Quiet" if quiet.is_none() => {
                quiet = Some(match node.leaf()? {
                    "true" => true,
                    "false" => false,
                    _ => return Err(ErrorCode::InvalidArgument),
                })
            }
            "Object" => {
                node.container()?;
                if node
                    .children
                    .iter()
                    .any(|c| matches!(c.name.as_str(), "LastModifiedTime" | "Size"))
                {
                    return Err(ErrorCode::NotImplemented);
                }
                let mut key = None;
                let mut version_id = None;
                let mut etag = None;
                let mut generation = None;
                let mut copy = None;
                for field in &node.children {
                    match field.name.as_str() {
                        "Key" if key.is_none() => key = Some(field.leaf()?),
                        "VersionId" if version_id.is_none() => version_id = Some(field.leaf()?),
                        "ETag" if etag.is_none() => etag = Some(field.leaf()?),
                        "Generation" if generation.is_none() => generation = Some(field.leaf()?),
                        "WhileCopied" if copy.is_none() => copy = Some(copied_to(field)?),
                        _ => return Err(ErrorCode::InvalidRequest),
                    }
                }
                let key = key
                    .filter(|k| !k.is_empty())
                    .ok_or(ErrorCode::InvalidRequest)?;
                if version_id == Some("") || generation == Some("") {
                    return Err(ErrorCode::InvalidArgument);
                }
                if copy.is_some() && generation.is_none() {
                    return Err(ErrorCode::InvalidRequest);
                }
                if generation.is_some() && (etag.is_some() || version_id.is_some()) {
                    return Err(ErrorCode::NotImplemented);
                }
                if keys.len() >= maximum.min(1000) {
                    return Err(ErrorCode::MalformedXML);
                }
                keys.push(key.to_owned());
                version_ids.push(version_id.map(str::to_owned));
                etags.push(etag.map(str::to_owned));
                generations.push(generation.map(str::to_owned));
                copies.push(copy);
            }
            _ => return Err(ErrorCode::InvalidRequest),
        }
    }
    if keys.is_empty() {
        return Err(ErrorCode::MalformedXML);
    }
    Ok(DeleteRequest {
        keys,
        version_ids,
        etags,
        generations,
        copies,
        quiet: quiet.unwrap_or(false),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    Removed {
        version_id: Option<String>,
        delete_marker: bool,
        delete_marker_version_id: Option<String>,
    },
    Failed {
        code: &'static str,
        message: &'static str,
    },
}

pub fn delete_result(
    keys: &[String],
    outcomes: &[DeleteOutcome],
    quiet: bool,
) -> Result<crate::Response> {
    delete_result_versions(keys, &[], outcomes, quiet)
}

pub fn delete_result_versions(
    keys: &[String],
    version_ids: &[Option<String>],
    outcomes: &[DeleteOutcome],
    quiet: bool,
) -> Result<crate::Response> {
    if keys.len() != outcomes.len() {
        return Err(ErrorCode::InternalError);
    }
    let mut out = format!("<DeleteResult xmlns=\"{}\">", crate::listing::NS);
    let versions = version_ids
        .iter()
        .map(Option::as_deref)
        .chain(std::iter::repeat(None));
    for ((key, outcome), version) in keys.iter().zip(outcomes).zip(versions) {
        match outcome {
            DeleteOutcome::Deleted | DeleteOutcome::Removed { .. } if quiet => {}
            DeleteOutcome::Deleted => {
                out.push_str(&format!(
                    "<Deleted><Key>{}</Key></Deleted>",
                    crate::xml(key)
                ));
            }
            DeleteOutcome::Removed {
                version_id,
                delete_marker,
                delete_marker_version_id,
            } => {
                out.push_str(&format!("<Deleted><Key>{}</Key>", crate::xml(key)));
                if let Some(v) = version_id {
                    out.push_str(&format!("<VersionId>{}</VersionId>", crate::xml(v)));
                }
                if *delete_marker {
                    out.push_str("<DeleteMarker>true</DeleteMarker>");
                }
                if let Some(m) = delete_marker_version_id {
                    out.push_str(&format!(
                        "<DeleteMarkerVersionId>{}</DeleteMarkerVersionId>",
                        crate::xml(m)
                    ));
                }
                out.push_str("</Deleted>");
            }
            DeleteOutcome::Failed { code, message } => {
                out.push_str(&format!("<Error><Key>{}</Key>", crate::xml(key)));
                if let Some(v) = version {
                    out.push_str(&format!("<VersionId>{}</VersionId>", crate::xml(v)));
                }
                out.push_str(&format!(
                    "<Code>{}</Code><Message>{}</Message></Error>",
                    crate::xml(code),
                    crate::xml(message)
                ));
            }
        }
    }
    out.push_str("</DeleteResult>");
    Ok(crate::xml_response(out))
}

/// Version IDs, unknown integrity algorithms and duplicate/missing part fields
/// are rejected. The adapter compares every returned field to stored evidence.
pub fn parse_complete(
    bytes: &[u8],
    policy: &Policy,
    maximum: u16,
    checksum: MultipartChecksum,
) -> Result<Vec<PartEvidence>> {
    let root = tree(bytes, policy.limits.control_xml_bytes, usize::MAX)?;
    if root.name != "CompleteMultipartUpload" {
        return Err(ErrorCode::MalformedXML);
    }
    root.container()?;
    let mut parts = Vec::new();
    for node in root.children {
        if node.name != "Part" {
            return Err(ErrorCode::InvalidPart);
        }
        if parts.len() >= usize::from(maximum.min(10_000)) {
            return Err(ErrorCode::InvalidArgument);
        }
        node.container()?;
        let mut number = None;
        let mut etag = None;
        let mut value = None;
        for field in node.children {
            let text = field.leaf()?;
            match field.name.as_str() {
                "PartNumber" if number.is_none() => {
                    let n = decimal(text)?;
                    if n > u64::from(maximum) {
                        return Err(ErrorCode::InvalidArgument);
                    }
                    if n == 0 {
                        return Err(ErrorCode::InvalidPart);
                    }
                    number = Some(u16::try_from(n).map_err(|_| ErrorCode::InvalidArgument)?);
                }
                "ETag" if etag.is_none() => etag = Some(text.to_owned()),
                name if value.is_none() => {
                    let algorithm = name
                        .strip_prefix("Checksum")
                        .and_then(ChecksumAlgorithm::from_name)
                        .ok_or(ErrorCode::InvalidRequest)?;
                    let expected = match checksum {
                        MultipartChecksum::None => false,
                        MultipartChecksum::CompositeSha256 => {
                            algorithm == ChecksumAlgorithm::Sha256
                        }
                        MultipartChecksum::Optional => true,
                        MultipartChecksum::Full(full) => algorithm == full,
                    };
                    if !expected {
                        return Err(ErrorCode::InvalidRequest);
                    }
                    value = Some((algorithm, digest_value(text, algorithm.size())?));
                }
                _ => return Err(ErrorCode::InvalidRequest),
            }
        }
        if matches!(
            checksum,
            MultipartChecksum::Full(_) | MultipartChecksum::CompositeSha256
        ) && value.is_none()
        {
            return Err(ErrorCode::InvalidPart);
        }
        parts.push(PartEvidence {
            number: number.ok_or(ErrorCode::InvalidPart)?,
            etag: etag.ok_or(ErrorCode::InvalidPart)?,
            checksum: value,
        });
    }
    if parts.is_empty() {
        return Err(ErrorCode::InvalidPart);
    }
    if parts.windows(2).any(|w| w[0].number >= w[1].number) {
        return Err(ErrorCode::InvalidPartOrder);
    }
    Ok(parts)
}

/// Client-side classification: an HTTP 200 with an embedded Error is failure,
/// not a completed upload. This reference server never emits an early 200.
pub fn completion_result(status: u16, bytes: &[u8], policy: &Policy) -> Result<String> {
    let root = tree(bytes, policy.limits.control_xml_bytes, usize::MAX)?;
    root.container()?;
    if root.name == "Error" {
        let code = root
            .children
            .iter()
            .find(|n| n.name == "Code")
            .ok_or(ErrorCode::MalformedXML)?
            .leaf()?;
        return Err(match code {
            "InvalidPart" => ErrorCode::InvalidPart,
            "InvalidPartOrder" => ErrorCode::InvalidPartOrder,
            "EntityTooSmall" => ErrorCode::EntityTooSmall,
            "BadDigest" => ErrorCode::BadDigest,
            "AccessDenied" => ErrorCode::AccessDenied,
            "SlowDown" => ErrorCode::SlowDown,
            "PreconditionFailed" => ErrorCode::PreconditionFailed,
            "ConditionalRequestConflict" => ErrorCode::ConditionalRequestConflict,
            "NoSuchUpload" => ErrorCode::NoSuchUpload,
            _ => ErrorCode::InternalError,
        });
    }
    if status != 200 || root.name != "CompleteMultipartUploadResult" {
        return Err(ErrorCode::InternalError);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut etag = None;
    for field in &root.children {
        let known = matches!(
            field.name.as_str(),
            "Location" | "Bucket" | "Key" | "ETag" | "ChecksumType"
        ) || field
            .name
            .strip_prefix("Checksum")
            .is_some_and(|alg| crate::ChecksumAlgorithm::from_name(alg).is_some());
        if !known || !seen.insert(field.name.as_str()) {
            return Err(ErrorCode::MalformedXML);
        }
        let text = field.leaf()?;
        if field.name == "ETag" {
            if text.is_empty() {
                return Err(ErrorCode::MalformedXML);
            }
            etag = Some(text.to_owned());
        }
    }
    etag.ok_or(ErrorCode::MalformedXML)
}
