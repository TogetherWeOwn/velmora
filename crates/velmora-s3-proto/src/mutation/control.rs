// Provenance: copied from TogetherWeOwn/qerith at commit fc09396c,
// original path crates/qerith-core/src/s3/mutation/control.rs. License: MIT.

use quick_xml::{events::Event, Reader};

use super::{MultipartChecksum, PartEvidence};
use crate::{decimal, upload::digest_value, ErrorCode, Policy, Result};

#[derive(Clone, Debug)]
pub struct DeleteRequest {
    pub keys: Vec<String>,
    /// The `VersionId` of each entry, parallel to `keys`.
    pub version_ids: Vec<Option<String>>,
    pub quiet: bool,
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
    read_tree(bytes, max_bytes, max_nodes, false)
}

pub(super) fn tree_expanding_empty(
    bytes: &[u8],
    max_bytes: usize,
    max_nodes: usize,
) -> Result<Node> {
    read_tree(bytes, max_bytes, max_nodes, true)
}

fn read_tree(bytes: &[u8], max_bytes: usize, max_nodes: usize, expand_empty: bool) -> Result<Node> {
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
                if stack.len() >= 3 || (stack.is_empty() && root.is_some()) {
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
    let root = tree(
        bytes,
        policy.limits.control_xml_bytes,
        3 * maximum.min(1000) + 2,
    )?;
    if root.name != "Delete" {
        return Err(ErrorCode::MalformedXML);
    }
    root.container()?;
    let mut quiet = None;
    let mut keys = Vec::new();
    let mut version_ids = Vec::new();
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
                    .any(|c| matches!(c.name.as_str(), "ETag" | "LastModifiedTime" | "Size"))
                {
                    return Err(ErrorCode::NotImplemented);
                }
                let mut key = None;
                let mut version_id = None;
                for field in &node.children {
                    match field.name.as_str() {
                        "Key" if key.is_none() => key = Some(field.leaf()?),
                        "VersionId" if version_id.is_none() => version_id = Some(field.leaf()?),
                        _ => return Err(ErrorCode::InvalidRequest),
                    }
                }
                let key = key
                    .filter(|k| !k.is_empty())
                    .ok_or(ErrorCode::InvalidRequest)?;
                if version_id == Some("") {
                    return Err(ErrorCode::InvalidArgument);
                }
                if keys.len() >= maximum.min(1000) {
                    return Err(ErrorCode::MalformedXML);
                }
                keys.push(key.to_owned());
                version_ids.push(version_id.map(str::to_owned));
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

fn decode_entity(entity: &str) -> Result<char> {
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
    Ok(c)
}

fn validate_decl(decl: &str) -> Result<()> {
    let attrs = quick_xml::events::BytesStart::from_content(decl, 3);
    let mut position = 0;
    for attr in attrs.attributes() {
        let attr = attr.map_err(|_| ErrorCode::MalformedXML)?;
        position = match attr.key.as_ref() {
            "version" if position == 0 && attr.value == "1.0" => 1,
            "encoding" if position == 1 && attr.value.eq_ignore_ascii_case("UTF-8") => 2,
            "standalone"
                if (1..=2).contains(&position) && matches!(attr.value.as_ref(), "yes" | "no") =>
            {
                3
            }
            _ => return Err(ErrorCode::MalformedXML),
        };
    }
    if position == 0 {
        return Err(ErrorCode::MalformedXML);
    }
    Ok(())
}

/// Incremental, zero-DOM parser for `CompleteMultipartUpload` bodies.
/// Preserves the exact error precedence of whole-document validation while
/// keeping only one bounded chunk window in memory.
pub struct CompletePartStream {
    max_bytes: usize,
    maximum: u16,
    max_parts: usize,
    checksum: MultipartChecksum,
    total_bytes: usize,
    pending: Vec<u8>,
    parsed_any: bool,
    saw_part_open: bool,
    tail: [u8; 4],
    tail_len: usize,
    stack: Vec<String>,
    declared: bool,
    root_opened: bool,
    root_closed: bool,
    root_bad: bool,
    first_err: Option<ErrorCode>,
    part_count: usize,
    prev_number: Option<u16>,
    out_of_order: bool,
    in_part: bool,
    part_text_bad: bool,
    part_err: Option<ErrorCode>,
    part_number: Option<u16>,
    part_etag: Option<String>,
    part_checksum: Option<Vec<u8>>,
    field_text: String,
}

impl CompletePartStream {
    pub fn new(policy: &Policy, maximum: u16, checksum: MultipartChecksum) -> Self {
        Self {
            max_bytes: policy.limits.control_xml_bytes,
            maximum,
            max_parts: usize::from(maximum.min(10_000)),
            checksum,
            total_bytes: 0,
            pending: Vec::new(),
            parsed_any: false,
            saw_part_open: false,
            tail: [0; 4],
            tail_len: 0,
            stack: Vec::with_capacity(3),
            declared: false,
            root_opened: false,
            root_closed: false,
            root_bad: false,
            first_err: None,
            part_count: 0,
            prev_number: None,
            out_of_order: false,
            in_part: false,
            part_text_bad: false,
            part_err: None,
            part_number: None,
            part_etag: None,
            part_checksum: None,
            field_text: String::new(),
        }
    }

    pub fn saw_part_open(&self) -> bool {
        self.saw_part_open
    }

    fn note_part_marker(&mut self, chunk: &[u8]) {
        if self.saw_part_open || chunk.is_empty() {
            return;
        }
        if self.tail_len > 0 {
            let mut bridge = [0u8; 8];
            let take = chunk.len().min(4);
            bridge[..self.tail_len].copy_from_slice(&self.tail[..self.tail_len]);
            bridge[self.tail_len..self.tail_len + take].copy_from_slice(&chunk[..take]);
            if bridge[..self.tail_len + take]
                .windows(5)
                .any(|w| w == b"<Part")
            {
                self.saw_part_open = true;
                return;
            }
        }
        if chunk.windows(5).any(|w| w == b"<Part") {
            self.saw_part_open = true;
            return;
        }
        if chunk.len() >= 4 {
            self.tail.copy_from_slice(&chunk[chunk.len() - 4..]);
            self.tail_len = 4;
        } else {
            let mut merged = [0u8; 8];
            merged[..self.tail_len].copy_from_slice(&self.tail[..self.tail_len]);
            merged[self.tail_len..self.tail_len + chunk.len()].copy_from_slice(chunk);
            let total = self.tail_len + chunk.len();
            let start = total.saturating_sub(4);
            self.tail_len = total - start;
            self.tail[..self.tail_len].copy_from_slice(&merged[start..total]);
        }
    }

    pub fn push<F>(&mut self, chunk: &[u8], mut on_part: F) -> Result<()>
    where
        F: FnMut(u16, &str, Option<&[u8]>),
    {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if self.total_bytes > self.max_bytes {
            return Err(ErrorCode::InvalidRequest);
        }
        self.note_part_marker(chunk);
        self.pending.extend_from_slice(chunk);
        if let Some(cut) = safe_part_cut(&self.pending) {
            let slice = std::mem::take(&mut self.pending);
            let res = self.parse_slice(&slice[..cut], &mut on_part);
            self.pending.extend_from_slice(&slice[cut..]);
            res?;
        }
        Ok(())
    }

    pub fn finish<F>(mut self, mut on_part: F) -> Result<()>
    where
        F: FnMut(u16, &str, Option<&[u8]>),
    {
        let tail = std::mem::take(&mut self.pending);
        if !tail.is_empty() {
            self.parse_slice(&tail, &mut on_part)?;
        }
        if !self.stack.is_empty() || !self.root_closed {
            return Err(ErrorCode::MalformedXML);
        }
        if self.root_bad {
            return Err(ErrorCode::MalformedXML);
        }
        if let Some(err) = self.first_err {
            return Err(err);
        }
        if self.part_count == 0 {
            return Err(ErrorCode::InvalidPart);
        }
        if self.out_of_order {
            return Err(ErrorCode::InvalidPartOrder);
        }
        Ok(())
    }

    fn note_err(&mut self, err: ErrorCode) {
        if self.first_err.is_none() {
            self.first_err = Some(err);
        }
    }

    fn note_part_err(&mut self, err: ErrorCode) {
        if self.part_err.is_none() {
            self.part_err = Some(err);
        }
    }

    fn parse_slice<F>(&mut self, slice: &[u8], on_part: &mut F) -> Result<()>
    where
        F: FnMut(u16, &str, Option<&[u8]>),
    {
        if self.parsed_any && slice.starts_with(b"\xEF\xBB\xBF") {
            return Err(ErrorCode::MalformedXML);
        }
        self.parsed_any = true;
        let mut reader = Reader::from_reader(slice);
        reader.config_mut().expand_empty_elements = false;
        reader.config_mut().check_end_names = false;
        reader.config_mut().allow_unmatched_ends = true;
        loop {
            match reader.read_event().map_err(|_| ErrorCode::MalformedXML)? {
                Event::Start(e) => {
                    if self.stack.len() >= 3 || (self.stack.is_empty() && self.root_closed) {
                        return Err(ErrorCode::MalformedXML);
                    }
                    for attr in e.attributes() {
                        let attr = attr.map_err(|_| ErrorCode::MalformedXML)?;
                        if !self.stack.is_empty()
                            || attr.key.as_ref() != "xmlns"
                            || attr.value.as_ref() != "http://s3.amazonaws.com/doc/2006-03-01/"
                        {
                            return Err(ErrorCode::InvalidRequest);
                        }
                    }
                    let name = e.name().as_ref().to_owned();
                    match self.stack.len() {
                        0 => {
                            self.root_opened = true;
                            if name != "CompleteMultipartUpload" {
                                self.root_bad = true;
                            }
                        }
                        1 => {
                            if name != "Part" {
                                self.in_part = false;
                                self.note_err(ErrorCode::InvalidPart);
                            } else if self.part_count >= self.max_parts {
                                self.in_part = false;
                                self.note_err(ErrorCode::InvalidArgument);
                            } else {
                                self.in_part = true;
                                self.part_text_bad = false;
                                self.part_err = None;
                                self.part_number = None;
                                self.part_etag = None;
                                self.part_checksum = None;
                            }
                        }
                        2 => {
                            self.field_text.clear();
                        }
                        _ => unreachable!(),
                    }
                    self.stack.push(name);
                }
                Event::Text(e) => {
                    let text = e.xml10_content();
                    if !text.chars().all(xml_char) {
                        return Err(ErrorCode::MalformedXML);
                    }
                    match self.stack.len() {
                        0 => {
                            if !xml_space(&text) {
                                return Err(ErrorCode::MalformedXML);
                            }
                        }
                        1 => {
                            if !xml_space(&text) {
                                self.root_bad = true;
                            }
                        }
                        2 => {
                            if self.in_part && !xml_space(&text) {
                                self.part_text_bad = true;
                            }
                        }
                        3 => {
                            if self.in_part && self.first_err.is_none() && self.part_err.is_none() {
                                self.field_text.push_str(&text);
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                Event::GeneralRef(e) => {
                    let c = decode_entity(e.as_ref())?;
                    match self.stack.len() {
                        0 => return Err(ErrorCode::MalformedXML),
                        1 => {
                            if !matches!(c, ' ' | '\t' | '\n' | '\r') {
                                self.root_bad = true;
                            }
                        }
                        2 => {
                            if self.in_part && !matches!(c, ' ' | '\t' | '\n' | '\r') {
                                self.part_text_bad = true;
                            }
                        }
                        3 => {
                            if self.in_part && self.first_err.is_none() && self.part_err.is_none() {
                                self.field_text.push(c);
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                Event::End(e) => {
                    let open = self.stack.pop().ok_or(ErrorCode::MalformedXML)?;
                    if e.name().as_ref() != open {
                        return Err(ErrorCode::MalformedXML);
                    }
                    match self.stack.len() {
                        2 => {
                            if self.in_part && self.first_err.is_none() && self.part_err.is_none() {
                                self.finish_field(&open);
                            }
                        }
                        1 => {
                            if self.in_part {
                                self.finish_part(on_part);
                                self.in_part = false;
                            }
                        }
                        0 => {
                            if self.root_closed {
                                return Err(ErrorCode::MalformedXML);
                            }
                            self.root_closed = true;
                        }
                        _ => unreachable!(),
                    }
                }
                Event::Decl(e) => {
                    if self.declared || self.root_opened || !self.stack.is_empty() {
                        return Err(ErrorCode::MalformedXML);
                    }
                    self.declared = true;
                    validate_decl(e.as_ref())?;
                }
                Event::Eof => break,
                _ => return Err(ErrorCode::InvalidRequest),
            }
        }
        Ok(())
    }

    fn finish_field(&mut self, name: &str) {
        let text = self.field_text.as_str();
        match name {
            "PartNumber" if self.part_number.is_none() => match decimal(text) {
                Ok(n) if n > u64::from(self.maximum) => {
                    self.note_part_err(ErrorCode::InvalidArgument)
                }
                Ok(0) => self.note_part_err(ErrorCode::InvalidPart),
                Ok(n) => self.part_number = Some(n as u16),
                Err(e) => self.note_part_err(e),
            },
            "ETag" if self.part_etag.is_none() => {
                self.part_etag = Some(text.to_owned());
            }
            other if self.part_checksum.is_none() => {
                let algorithm = match self.checksum {
                    MultipartChecksum::None => {
                        self.note_part_err(ErrorCode::InvalidRequest);
                        return;
                    }
                    MultipartChecksum::CompositeSha256
                    | MultipartChecksum::OptionalCompositeSha256 => {
                        super::ChecksumAlgorithm::Sha256
                    }
                    MultipartChecksum::Full(algorithm) => algorithm,
                };
                if other.strip_prefix("Checksum") != Some(algorithm.name()) {
                    self.note_part_err(ErrorCode::InvalidRequest);
                    return;
                }
                match digest_value(text, algorithm.size()) {
                    Ok(v) => self.part_checksum = Some(v),
                    Err(e) => self.note_part_err(e),
                }
            }
            _ => self.note_part_err(ErrorCode::InvalidRequest),
        }
    }

    fn finish_part<F>(&mut self, on_part: &mut F)
    where
        F: FnMut(u16, &str, Option<&[u8]>),
    {
        if self.first_err.is_some() {
            return;
        }
        if self.part_text_bad {
            self.note_err(ErrorCode::MalformedXML);
            return;
        }
        if let Some(err) = self.part_err.take() {
            self.note_err(err);
            return;
        }
        if matches!(
            self.checksum,
            MultipartChecksum::Full(_) | MultipartChecksum::CompositeSha256
        ) && self.part_checksum.is_none()
        {
            self.note_err(ErrorCode::InvalidPart);
            return;
        }
        let (Some(number), Some(etag)) = (self.part_number.take(), self.part_etag.take()) else {
            self.note_err(ErrorCode::InvalidPart);
            return;
        };
        let checksum = self.part_checksum.take();
        if self.prev_number.is_some_and(|prev| prev >= number) {
            self.out_of_order = true;
        }
        self.prev_number = Some(number);
        self.part_count += 1;
        on_part(number, &etag, checksum.as_deref());
    }
}

fn safe_part_cut(buf: &[u8]) -> Option<usize> {
    if buf.len() < 7 || buf.windows(2).any(|w| w == b"<!") {
        return None;
    }
    let mut in_tag = false;
    let mut quote: Option<u8> = None;
    let mut cut = None;
    for (i, &b) in buf.iter().enumerate() {
        if !in_tag {
            if b == b'<' {
                in_tag = true;
            }
        } else if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            in_tag = false;
            if i + 1 >= 7 && &buf[i + 1 - 7..=i] == b"</Part>" {
                cut = Some(i + 1);
            }
        }
    }
    cut
}

/// Version IDs, unknown integrity algorithms and duplicate/missing part fields
/// are rejected. The adapter compares every returned field to stored evidence.
pub fn parse_complete(
    bytes: &[u8],
    policy: &Policy,
    maximum: u16,
    checksum: MultipartChecksum,
) -> Result<Vec<PartEvidence>> {
    let mut parts = Vec::new();
    let mut parser = CompletePartStream::new(policy, maximum, checksum);
    parser.push(bytes, |number, etag, value| {
        parts.push(PartEvidence {
            number,
            etag: etag.to_owned(),
            checksum: value.map(ToOwned::to_owned),
        });
    })?;
    parser.finish(|number, etag, value| {
        parts.push(PartEvidence {
            number,
            etag: etag.to_owned(),
            checksum: value.map(ToOwned::to_owned),
        });
    })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;

    #[test]
    fn complete_part_stream_matches_parse_complete_across_chunk_splits() {
        let policy = Policy::new(
            "s3.test".into(),
            "us-east-1".into(),
            Limits {
                target_bytes: 1024,
                control_xml_bytes: 2 * 1024 * 1024,
                header_bytes: 8192,
                header_count: 64,
                query_pairs: 64,
                upload_bytes: 1024 * 1024,
                clock_skew_seconds: 900,
                presign_seconds: 3600,
            },
        )
        .unwrap();
        let valid = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
<Part><PartNumber>1</PartNumber><ETag>&quot;0123456789abcdef0123456789abcdef&quot;</ETag></Part>\
<Part><ETag>\"fedcba9876543210fedcba9876543210\"</ETag><PartNumber>2</PartNumber></Part>\
</CompleteMultipartUpload>";
        let expected = parse_complete(valid, &policy, 10_000, MultipartChecksum::None).unwrap();
        for step in [1usize, 2, 3, 7, 17, 64, 4096] {
            let mut stream = CompletePartStream::new(&policy, 10_000, MultipartChecksum::None);
            let mut got = Vec::new();
            for chunk in valid.chunks(step) {
                stream
                    .push(chunk, |number, etag, checksum| {
                        got.push(PartEvidence {
                            number,
                            etag: etag.to_owned(),
                            checksum: checksum.map(ToOwned::to_owned),
                        });
                    })
                    .unwrap();
            }
            stream
                .finish(|number, etag, checksum| {
                    got.push(PartEvidence {
                        number,
                        etag: etag.to_owned(),
                        checksum: checksum.map(ToOwned::to_owned),
                    });
                })
                .unwrap();
            assert_eq!(got, expected, "step={step}");
        }
        let bad = b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>";
        let bad_err = parse_complete(bad, &policy, 10_000, MultipartChecksum::None).unwrap_err();
        for step in [1usize, 3, 19] {
            let mut stream = CompletePartStream::new(&policy, 10_000, MultipartChecksum::None);
            let mut res = Ok(());
            for chunk in bad.chunks(step) {
                if let Err(e) = stream.push(chunk, |_, _, _| {}) {
                    res = Err(e);
                    break;
                }
            }
            if res.is_ok() {
                res = stream.finish(|_, _, _| {});
            }
            assert_eq!(res.unwrap_err(), bad_err, "bad step={step}");
        }
    }
}
