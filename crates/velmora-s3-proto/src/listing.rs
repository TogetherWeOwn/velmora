// Provenance: the delimiter fold, lookahead and listing field rules are carved
// from TogetherWeOwn/qerith at commit fc09396c,
// crates/qerith-core/src/s3/archive/listing.rs (the `Cursor` type, the body of
// `Adapter::list` and the two helpers), and the ListBuckets XML from
// crates/qerith-core/src/s3/archive/mod.rs lines 231-243. License: MIT.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::{decimal, iso_date_ms, xml, xml_response, ErrorCode, Response, Result, Target};

const MAX_KEYS: u32 = 1000;
const TOKEN_VERSION: u8 = 1;
const TAG_LEN: usize = 32;
const MAX_TOKEN_CHARS: usize = 8192;
const MIN_TOKEN_KEY: usize = 32;
pub(crate) const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenScope {
    pub bucket: String,
    pub prefix: String,
    pub delimiter: String,
    pub start_after: Option<String>,
    pub url_encoding: bool,
}

impl TokenScope {
    fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"velmora-list-scope-v1");
        let start_after = self.start_after.as_deref();
        for field in [
            Some(self.bucket.as_str()),
            Some(self.prefix.as_str()),
            Some(self.delimiter.as_str()),
            start_after,
        ] {
            match field {
                Some(v) => {
                    h.update([1]);
                    h.update((v.len() as u64).to_be_bytes());
                    h.update(v.as_bytes());
                }
                None => h.update([0]),
            }
        }
        h.update([u8::from(self.url_encoding)]);
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub after: String,
    pub skip_prefix: Option<String>,
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if bytes.len() < n {
        return None;
    }
    let (head, tail) = bytes.split_at(n);
    *bytes = tail;
    Some(head)
}

fn take_str(bytes: &mut &[u8]) -> Option<String> {
    let len = u32::from_be_bytes(take(bytes, 4)?.try_into().ok()?) as usize;
    String::from_utf8(take(bytes, len)?.to_vec()).ok()
}

fn mac(key: &[u8]) -> Result<Hmac<Sha256>> {
    if key.len() < MIN_TOKEN_KEY {
        return Err(ErrorCode::InternalError);
    }
    Hmac::<Sha256>::new_from_slice(key).map_err(|_| ErrorCode::InternalError)
}

pub fn issue_token(key: &[u8], scope: &TokenScope, cursor: &Cursor) -> Result<String> {
    let mut body = vec![TOKEN_VERSION];
    put_str(&mut body, &cursor.after);
    match &cursor.skip_prefix {
        Some(p) => {
            body.push(1);
            put_str(&mut body, p);
        }
        None => body.push(0),
    }
    body.extend_from_slice(&scope.hash());
    let mut m = mac(key)?;
    m.update(&body);
    body.extend_from_slice(&m.finalize().into_bytes());
    let token = URL_SAFE_NO_PAD.encode(body);
    if token.len() > MAX_TOKEN_CHARS {
        return Err(ErrorCode::InternalError);
    }
    Ok(token)
}

pub fn resolve_token(key: &[u8], token: &str, scope: &TokenScope) -> Result<Cursor> {
    let mut m = mac(key)?;
    if token.len() > MAX_TOKEN_CHARS {
        return Err(ErrorCode::InvalidArgument);
    }
    let raw = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| ErrorCode::InvalidArgument)?;
    if raw.len() < TAG_LEN {
        return Err(ErrorCode::InvalidArgument);
    }
    let (body, tag) = raw.split_at(raw.len() - TAG_LEN);
    m.update(body);
    m.verify_slice(tag)
        .map_err(|_| ErrorCode::InvalidArgument)?;
    let parse = || {
        let mut rest = body;
        if take(&mut rest, 1)? != [TOKEN_VERSION] {
            return None;
        }
        let after = take_str(&mut rest)?;
        let skip_prefix = match take(&mut rest, 1)? {
            [0] => None,
            [1] => Some(take_str(&mut rest)?),
            _ => return None,
        };
        (rest == scope.hash()).then_some(Cursor { after, skip_prefix })
    };
    parse().ok_or(ErrorCode::InvalidArgument)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectEntry {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub last_modified_ms: i64,
}

#[derive(Clone, Debug)]
enum Entry {
    Object(ObjectEntry, Option<String>),
    CommonPrefix(String),
}

#[derive(Clone, Debug)]
pub struct ListObjectsV2 {
    scope: TokenScope,
    max_keys: u32,
    token: Option<String>,
    cursor: Cursor,
    has_after: bool,
    scanned: usize,
    entries: Vec<(Entry, Cursor)>,
    v1: bool,
}

impl ListObjectsV2 {
    pub fn parse(target: &Target, token_key: &[u8]) -> Result<Self> {
        let max_keys = target
            .one("max-keys")?
            .map(decimal)
            .transpose()?
            .map_or(MAX_KEYS, |n| n.min(u64::from(MAX_KEYS)) as u32);
        let encoding = target.one("encoding-type")?;
        if !matches!(encoding, None | Some("url")) {
            return Err(ErrorCode::InvalidArgument);
        }
        // minio-go (restic) always asks for owners. Objects carry no
        // owner of their own here, so the field is accepted and the page
        // renders without `Owner`, which S3 clients treat as absent.
        if !matches!(target.one("fetch-owner")?, None | Some("true" | "false")) {
            return Err(ErrorCode::InvalidArgument);
        }
        let scope = TokenScope {
            bucket: target.bucket.clone(),
            prefix: target.one("prefix")?.unwrap_or("").into(),
            delimiter: target.one("delimiter")?.unwrap_or("").into(),
            start_after: target.one("start-after")?.map(str::to_owned),
            url_encoding: encoding.is_some(),
        };
        let token = target.one("continuation-token")?.map(str::to_owned);
        let cursor = match &token {
            Some(t) => resolve_token(token_key, t, &scope)?,
            None => Cursor {
                after: scope.start_after.clone().unwrap_or_default(),
                skip_prefix: marker_group(&scope),
            },
        };
        Ok(Self {
            has_after: token.is_some() || scope.start_after.is_some(),
            scope,
            max_keys,
            token,
            cursor,
            scanned: 0,
            entries: Vec::new(),
            v1: false,
        })
    }

    pub fn parse_v1(target: &Target) -> Result<Self> {
        let max_keys = target
            .one("max-keys")?
            .map(decimal)
            .transpose()?
            .map_or(MAX_KEYS, |n| n.min(u64::from(MAX_KEYS)) as u32);
        let encoding = target.one("encoding-type")?;
        if !matches!(encoding, None | Some("url")) {
            return Err(ErrorCode::InvalidArgument);
        }
        let marker = target.one("marker")?.filter(|m| !m.is_empty());
        let scope = TokenScope {
            bucket: target.bucket.clone(),
            prefix: target.one("prefix")?.unwrap_or("").into(),
            delimiter: target.one("delimiter")?.unwrap_or("").into(),
            start_after: marker.map(str::to_owned),
            url_encoding: encoding.is_some(),
        };
        let skip_prefix = marker_group(&scope);
        Ok(Self {
            has_after: scope.start_after.is_some(),
            cursor: Cursor {
                after: scope.start_after.clone().unwrap_or_default(),
                skip_prefix,
            },
            scope,
            max_keys,
            token: None,
            scanned: 0,
            entries: Vec::new(),
            v1: true,
        })
    }

    pub fn scope(&self) -> &TokenScope {
        &self.scope
    }
    pub fn prefix(&self) -> &str {
        &self.scope.prefix
    }
    pub fn skip_prefix(&self) -> Option<&str> {
        self.cursor.skip_prefix.as_deref()
    }
    pub fn after(&self) -> Option<&str> {
        self.has_after.then_some(self.cursor.after.as_str())
    }
    pub fn wants_more(&self) -> bool {
        self.max_keys > 0 && self.entries.len() <= self.max_keys as usize
    }

    pub fn wanted(&self) -> u32 {
        (self.max_keys + 1).saturating_sub(self.entries.len() as u32)
    }
    pub fn delimiter(&self) -> Option<&str> {
        (!self.scope.delimiter.is_empty()).then_some(self.scope.delimiter.as_str())
    }

    pub fn push(&mut self, row: ObjectEntry) -> Result<()> {
        self.push_with_generation(row, None)
    }

    pub fn push_with_generation(
        &mut self,
        row: ObjectEntry,
        generation: Option<String>,
    ) -> Result<()> {
        if !self.wants_more()
            || !row.key.starts_with(&self.scope.prefix)
            || self.after().is_some_and(|a| row.key.as_str() <= a)
        {
            return Err(ErrorCode::InternalError);
        }
        self.scanned += 1;
        self.has_after = true;
        self.cursor.after = row.key.clone();
        if self
            .cursor
            .skip_prefix
            .as_ref()
            .is_some_and(|p| row.key.starts_with(p))
        {
            return Ok(());
        }
        self.cursor.skip_prefix = None;
        let plen = self.scope.prefix.len();
        let common = (!self.scope.delimiter.is_empty())
            .then(|| {
                row.key[plen..]
                    .find(&self.scope.delimiter)
                    .map(|i| row.key[..plen + i + self.scope.delimiter.len()].to_owned())
            })
            .flatten();
        // As at S3, a group is skipped only when the marker (start-after) is
        // that CommonPrefix itself, which is what a resumed page sends. A
        // marker inside a group (`a/5`) still rolls later members (`a/6`)
        // into `a/`.
        if common.is_some() && common == self.scope.start_after {
            return Ok(());
        }
        self.cursor = Cursor {
            after: row.key.clone(),
            skip_prefix: common.clone(),
        };
        let entry = match common {
            Some(p) => Entry::CommonPrefix(p),
            None => Entry::Object(row, generation),
        };
        self.entries.push((entry, self.cursor.clone()));
        Ok(())
    }

    pub fn finish(mut self, exhausted: bool, token_key: &[u8]) -> Result<Response> {
        let max = self.max_keys as usize;
        let overflow = self.entries.len() > max;
        let budget = !overflow && !exhausted && max > 0;
        if budget && self.scanned == 0 {
            return Err(ErrorCode::InternalError);
        }
        let truncated = overflow || budget;
        if overflow {
            self.entries.pop();
            self.cursor = self
                .entries
                .last()
                .ok_or(ErrorCode::InternalError)?
                .1
                .clone();
        }
        let scope = &self.scope;
        let field = |s: &str| listing_field(s, scope.url_encoding);
        let mut out = if self.v1 {
            let mut head = format!(
                "<ListBucketResult xmlns=\"{NS}\"><Name>{}</Name><Prefix>{}</Prefix><Marker>{}</Marker>",
                xml(&scope.bucket),
                field(&scope.prefix)?,
                field(scope.start_after.as_deref().unwrap_or(""))?
            );
            // S3 sends NextMarker only with a delimiter; without one the
            // last key is the marker. After a CommonPrefix the marker is the
            // prefix itself, so the next page skips the whole group (and the
            // caller seeks past it); otherwise it is the last key scanned,
            // which is also right for a page cut short by the query budget.
            if truncated && !scope.delimiter.is_empty() {
                let next = self
                    .cursor
                    .skip_prefix
                    .as_deref()
                    .unwrap_or(&self.cursor.after);
                if scope.start_after.as_deref() == Some(next) {
                    return Err(ErrorCode::InternalError);
                }
                head.push_str(&format!("<NextMarker>{}</NextMarker>", field(next)?));
            }
            head.push_str(&format!(
                "<MaxKeys>{max}</MaxKeys><IsTruncated>{truncated}</IsTruncated>"
            ));
            head
        } else {
            format!(
                "<ListBucketResult xmlns=\"{NS}\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{max}</MaxKeys><IsTruncated>{truncated}</IsTruncated>",
                xml(&scope.bucket),
                field(&scope.prefix)?,
                self.entries.len()
            )
        };
        if !scope.delimiter.is_empty() {
            out.push_str(&format!(
                "<Delimiter>{}</Delimiter>",
                field(&scope.delimiter)?
            ));
        }
        if let (false, Some(start)) = (self.v1, &scope.start_after) {
            out.push_str(&format!("<StartAfter>{}</StartAfter>", field(start)?));
        }
        if scope.url_encoding {
            out.push_str("<EncodingType>url</EncodingType>");
        }
        if let Some(token) = &self.token {
            out.push_str(&format!(
                "<ContinuationToken>{}</ContinuationToken>",
                xml(token)
            ));
        }
        for (entry, _) in &self.entries {
            match entry {
                Entry::Object(o, generation) => out.push_str(&format!(
                    "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass>{}</Contents>",
                    field(&o.key)?,
                    iso_date_ms(o.last_modified_ms)?,
                    xml(&o.etag),
                    o.size,
                    generation.as_ref().map(|id| format!("<Generation>{}</Generation>", xml(id))).unwrap_or_default()
                )),
                Entry::CommonPrefix(p) => out.push_str(&format!(
                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                    field(p)?
                )),
            }
        }
        if truncated && !self.v1 {
            out.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                xml(&issue_token(token_key, scope, &self.cursor)?)
            ));
        }
        out.push_str("</ListBucketResult>");
        Ok(xml_response(out))
    }
}

fn marker_group(scope: &TokenScope) -> Option<String> {
    let marker = scope.start_after.as_deref()?;
    let d = scope.delimiter.as_str();
    let rest = marker.strip_prefix(scope.prefix.as_str())?;
    (!d.is_empty() && rest.find(d) == Some(rest.len().checked_sub(d.len())?))
        .then(|| marker.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketEntry {
    pub name: String,
    pub created_ms: i64,
}

pub fn list_buckets_response(buckets: &[BucketEntry]) -> Result<Response> {
    let mut out = format!("<ListAllMyBucketsResult xmlns=\"{NS}\"><Buckets>");
    for b in buckets {
        out.push_str(&format!(
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            xml(&b.name),
            iso_date_ms(b.created_ms)?
        ));
    }
    out.push_str("</Buckets></ListAllMyBucketsResult>");
    Ok(xml_response(out))
}

pub(crate) fn xml_character(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

pub(crate) fn listing_field(value: &str, url_encoding: bool) -> Result<String> {
    if url_encoding {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut encoded = String::with_capacity(value.len());
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                encoded.push(char::from(byte));
            } else {
                encoded.push('%');
                encoded.push(char::from(HEX[usize::from(byte >> 4)]));
                encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
            }
        }
        Ok(encoded)
    } else if value.chars().all(xml_character) {
        Ok(xml(value))
    } else {
        Err(ErrorCode::InvalidArgument)
    }
}
