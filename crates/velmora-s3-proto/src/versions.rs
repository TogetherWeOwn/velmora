use crate::listing::{listing_field, xml_character, NS};
use crate::{decimal, iso_date_ms, xml, xml_response, ErrorCode, Response, Result, Target};

const MAX_KEYS: u32 = 1000;

/// One version row as the catalogue returns it: an object version or a
/// delete marker. `version_id` is `"null"` for the null version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionRow {
    pub key: String,
    pub version_id: String,
    /// The row's own id, null version or not: the next page starts below
    /// it even when the row is deleted before that page is asked for.
    pub position: String,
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
    fn marker(&self) -> (&str, Option<&str>) {
        match self {
            Self::Version(v) => (&v.key, Some(&v.position)),
            Self::CommonPrefix(p) => (p, None),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ListObjectVersions {
    bucket: String,
    prefix: String,
    delimiter: String,
    key_marker: Option<String>,
    version_id_marker: Option<String>,
    url_encoding: bool,
    max_keys: u32,
    skip: Option<String>,
    last_skipped: Option<String>,
    scanned: usize,
    entries: Vec<Entry>,
}

impl ListObjectVersions {
    pub fn parse(target: &Target) -> Result<Self> {
        let max_keys = target
            .one("max-keys")?
            .map(decimal)
            .transpose()?
            .map_or(MAX_KEYS, |n| {
                u32::try_from(n.min(u64::from(MAX_KEYS))).unwrap_or(MAX_KEYS)
            });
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
    pub fn delimiter(&self) -> Option<&str> {
        (!self.delimiter.is_empty()).then_some(self.delimiter.as_str())
    }
    pub fn key_marker(&self) -> Option<&str> {
        self.key_marker.as_deref()
    }
    pub fn version_id_marker(&self) -> Option<&str> {
        self.version_id_marker.as_deref()
    }
    pub fn skip_prefix(&self) -> Option<&str> {
        self.skip.as_deref()
    }
    pub fn wants_more(&self) -> bool {
        self.max_keys > 0 && self.entries.len() <= self.max_keys as usize
    }
    pub fn wanted(&self) -> u32 {
        (self.max_keys + 1).saturating_sub(u32::try_from(self.entries.len()).unwrap_or(u32::MAX))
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
            return Err(ErrorCode::InternalError);
        }
        let truncated = overflow || budget;
        if overflow {
            self.entries.pop();
        }
        let url_encoding = self.url_encoding;
        let field = |s: &str| listing_field(s, url_encoding);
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

    fn marker_group(&self) -> Option<String> {
        let marker = self.key_marker.as_deref()?;
        let d = self.delimiter.as_str();
        let rest = marker.strip_prefix(self.prefix.as_str())?;
        (!d.is_empty() && rest.find(d) == Some(rest.len().checked_sub(d.len())?))
            .then(|| marker.to_owned())
    }
}
