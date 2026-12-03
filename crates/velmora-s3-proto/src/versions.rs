//! ListObjectVersions (`GET /bucket?versions`): request parsing, the
//! delimiter fold over version rows the caller fetches in order, and the XML.
//! Modelled on the ListObjects V1 page in `listing`. Pure: no I/O.

use crate::listing::{url_encode, xml_character, NS};
use crate::{decimal, iso_date_ms, xml, xml_response, ErrorCode, Response, Result, Target};

const MAX_KEYS: u32 = 1000;

/// One version row as the catalogue returns it: an object version or a
/// delete marker. `version_id` is `"null"` for the null version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRow {
    pub key: String,
    pub version_id: String,
    pub is_latest: bool,
    pub delete_marker: bool,
    pub last_modified_ms: i64,
    pub etag: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
enum Entry {
    Version(VersionRow),
    CommonPrefix(String),
}

impl Entry {
    /// Where a page that ends on this entry resumes.
    fn marker(&self) -> (&str, Option<&str>) {
        match self {
            Self::Version(v) => (&v.key, Some(&v.version_id)),
            Self::CommonPrefix(p) => (p, None),
        }
    }
}

/// One ListObjectVersions page. The caller loops: query rows with
/// `key starts_with prefix()` after the marker position (`key_marker()` and
/// `version_id_marker()`), key ascending then newest version first, `push`
/// each while `wants_more()` (rows under `skip_prefix()` may be left out:
/// they would be ignored), then `finish(exhausted)`, where `exhausted` means
/// the scan reached the end of the prefix range (false = the caller's query
/// budget ran out, which yields a valid truncated page).
#[derive(Clone, Debug)]
pub struct ListObjectVersions {
    bucket: String,
    prefix: String,
    delimiter: String,
    key_marker: Option<String>,
    version_id_marker: Option<String>,
    url_encoding: bool,
    max_keys: u32,
    /// CommonPrefix already emitted (or named by the key-marker).
    skip: Option<String>,
    /// The group of the last row scanned, when that row was skipped.
    last_skipped: Option<String>,
    scanned: usize,
    entries: Vec<Entry>,
}

impl ListObjectVersions {
    /// `prefix`, `delimiter`, `key-marker`, `version-id-marker`, `max-keys`,
    /// `encoding-type`. An empty marker is an absent one.
    pub fn parse(target: &Target) -> Result<Self> {
        let max_keys = target
            .one("max-keys")?
            .map(decimal)
            .transpose()?
            .map_or(MAX_KEYS, |n| n.min(u64::from(MAX_KEYS)) as u32);
        let encoding = target.one("encoding-type")?;
        if !matches!(encoding, None | Some("url")) {
            return Err(ErrorCode::InvalidArgument);
        }
        let key_marker = target
            .one("key-marker")?
            .filter(|m| !m.is_empty())
            .map(str::to_owned);
        let version_id_marker = target
            .one("version-id-marker")?
            .filter(|m| !m.is_empty())
            .map(str::to_owned);
        if version_id_marker.is_some() && key_marker.is_none() {
            return Err(ErrorCode::InvalidArgument);
        }
        // Echoed back as is: a version id XML cannot carry is no version id.
        if version_id_marker
            .as_deref()
            .is_some_and(|v| !v.chars().all(xml_character))
        {
            return Err(ErrorCode::InvalidArgument);
        }
        let mut page = Self {
            bucket: target.bucket.clone(),
            prefix: target.one("prefix")?.unwrap_or("").into(),
            delimiter: target.one("delimiter")?.unwrap_or("").into(),
            key_marker,
            version_id_marker,
            url_encoding: encoding.is_some(),
            max_keys,
            skip: None,
            last_skipped: None,
            scanned: 0,
            entries: Vec::new(),
        };
        page.skip = page.marker_group();
        Ok(page)
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }
    /// The delimiter the page folds at; None = no folding.
    pub fn delimiter(&self) -> Option<&str> {
        (!self.delimiter.is_empty()).then_some(self.delimiter.as_str())
    }
    pub fn key_marker(&self) -> Option<&str> {
        self.key_marker.as_deref()
    }
    /// Only ever set together with `key_marker()`.
    pub fn version_id_marker(&self) -> Option<&str> {
        self.version_id_marker.as_deref()
    }
    /// CommonPrefix already emitted, or the key-marker when it is one;
    /// rows under it are skipped, so the caller may seek past it.
    pub fn skip_prefix(&self) -> Option<&str> {
        self.skip.as_deref()
    }
    /// False once the page holds `max-keys` entries plus one lookahead.
    pub fn wants_more(&self) -> bool {
        self.max_keys > 0 && self.entries.len() <= self.max_keys as usize
    }
    /// Rows the page can still take: what is missing to `max-keys`
    /// entries plus the one lookahead.
    pub fn wanted(&self) -> u32 {
        (self.max_keys + 1).saturating_sub(self.entries.len() as u32)
    }

    pub fn push(&mut self, row: VersionRow) -> Result<()> {
        if !self.wants_more()
            || !row.key.starts_with(&self.prefix)
            || self
                .key_marker
                .as_deref()
                .is_some_and(|m| row.key.as_str() < m)
        {
            return Err(ErrorCode::InternalError);
        }
        self.scanned += 1;
        if let Some(p) = self.skip.as_ref().filter(|p| row.key.starts_with(*p)) {
            self.last_skipped = Some(p.clone());
            return Ok(());
        }
        self.skip = None;
        let plen = self.prefix.len();
        let common = (!self.delimiter.is_empty())
            .then(|| {
                row.key[plen..]
                    .find(&self.delimiter)
                    .map(|i| row.key[..plen + i + self.delimiter.len()].to_owned())
            })
            .flatten();
        // A group at or before the key-marker was delivered on an earlier
        // page (S3 lists no CommonPrefix that sorts at or before it); the
        // rest of the group is skipped, so the caller may seek past it.
        if let Some(p) = common
            .as_ref()
            .filter(|p| self.key_marker.as_deref().is_some_and(|m| p.as_str() <= m))
        {
            self.skip = Some(p.clone());
            self.last_skipped = Some(p.clone());
            return Ok(());
        }
        self.last_skipped = None;
        let entry = match common {
            Some(p) => {
                // Every later version of every key in the group folds in.
                self.skip = Some(p.clone());
                Entry::CommonPrefix(p)
            }
            None => Entry::Version(row),
        };
        self.entries.push(entry);
        Ok(())
    }

    pub fn finish(mut self, exhausted: bool) -> Result<Response> {
        let max = self.max_keys as usize;
        let overflow = self.entries.len() > max;
        let budget = !overflow && !exhausted && max > 0;
        if budget && self.scanned == 0 {
            // A truncated page that scanned nothing would loop the client forever.
            return Err(ErrorCode::InternalError);
        }
        let truncated = overflow || budget;
        if overflow {
            // Only delivered entries are consumed; the lookahead comes again.
            self.entries.pop();
        }
        // XML 1.0 cannot represent every valid UTF-8 object key. Require URL
        // encoding for those pages; do not replace/control-normalize key bytes.
        let url_encoding = self.url_encoding;
        let field = |s: &str| -> Result<String> {
            if url_encoding {
                Ok(xml(&url_encode(s)))
            } else if s.chars().all(xml_character) {
                Ok(xml(s))
            } else {
                Err(ErrorCode::InvalidArgument)
            }
        };
        let mut out = format!(
            "<ListVersionsResult xmlns=\"{NS}\"><Name>{}</Name><Prefix>{}</Prefix><KeyMarker>{}</KeyMarker><VersionIdMarker>{}</VersionIdMarker>",
            xml(&self.bucket),
            field(&self.prefix)?,
            field(self.key_marker.as_deref().unwrap_or(""))?,
            xml(self.version_id_marker.as_deref().unwrap_or(""))
        );
        if truncated {
            let (key, version) = match (&self.last_skipped, budget) {
                (Some(group), true) => (group.as_str(), None),
                _ => self
                    .entries
                    .last()
                    .ok_or(ErrorCode::InternalError)?
                    .marker(),
            };
            // A page that names its own marker would loop the client;
            // a caller that seeks past `skip_prefix` never gets here.
            if self.key_marker.as_deref() == Some(key)
                && self.version_id_marker.as_deref() == version
            {
                return Err(ErrorCode::InternalError);
            }
            out.push_str(&format!("<NextKeyMarker>{}</NextKeyMarker>", field(key)?));
            if let Some(v) = version {
                out.push_str(&format!(
                    "<NextVersionIdMarker>{}</NextVersionIdMarker>",
                    xml(v)
                ));
            }
        }
        out.push_str(&format!("<MaxKeys>{max}</MaxKeys>"));
        if !self.delimiter.is_empty() {
            out.push_str(&format!(
                "<Delimiter>{}</Delimiter>",
                field(&self.delimiter)?
            ));
        }
        if url_encoding {
            out.push_str("<EncodingType>url</EncodingType>");
        }
        out.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
        for entry in &self.entries {
            match entry {
                Entry::Version(v) if v.delete_marker => out.push_str(&format!(
                    "<DeleteMarker><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified></DeleteMarker>",
                    field(&v.key)?,
                    xml(&v.version_id),
                    v.is_latest,
                    iso_date_ms(v.last_modified_ms)?
                )),
                Entry::Version(v) => out.push_str(&format!(
                    "<Version><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{}</IsLatest><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Version>",
                    field(&v.key)?,
                    xml(&v.version_id),
                    v.is_latest,
                    iso_date_ms(v.last_modified_ms)?,
                    xml(&v.etag),
                    v.size
                )),
                Entry::CommonPrefix(p) => out.push_str(&format!(
                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                    field(p)?
                )),
            }
        }
        out.push_str("</ListVersionsResult>");
        Ok(xml_response(out))
    }

    /// The key-marker when it is exactly one CommonPrefix under the
    /// request's prefix and delimiter, i.e. a resumed page's `NextKeyMarker`
    /// after a CommonPrefix.
    fn marker_group(&self) -> Option<String> {
        let marker = self.key_marker.as_deref()?;
        let d = self.delimiter.as_str();
        let rest = marker.strip_prefix(self.prefix.as_str())?;
        (!d.is_empty() && rest.find(d) == Some(rest.len().checked_sub(d.len())?))
            .then(|| marker.to_owned())
    }
}
