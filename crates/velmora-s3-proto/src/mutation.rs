// Provenance: carved (not verbatim) from TogetherWeOwn/qerith at commit fc09396c,
// original path crates/qerith-core/src/s3/mutation.rs. License: MIT.

mod control;
mod cors;
mod versioning;
pub use control::{
    completion_result, delete_result, delete_result_versions, parse_complete, parse_delete,
    CopiedTo, DeleteOutcome, DeleteRequest,
};
pub use cors::{
    valid_cors_header, valid_cors_origin, CorsConfiguration, CorsMatch, MAX_CORS_BYTES,
};
pub use versioning::{
    parse_versioning, versioning_response, VersioningStatus, MAX_VERSIONING_BYTES,
};

use std::collections::BTreeMap;

use crate::{
    iso_date_ms, read::validate_content_headers, xml, xml_response, ChecksumAlgorithm, ErrorCode,
    Headers, ObjectMetadata, Policy, Response, Result, StoredChecksum, Target,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DestinationConditions {
    pub if_match: Option<String>,
    pub if_none_match: bool,
}

impl DestinationConditions {
    pub fn from_headers(headers: &Headers) -> Result<Self> {
        if headers.get("if-modified-since").is_some()
            || headers.get("if-unmodified-since").is_some()
            || headers.get("if-none-match").is_some_and(|v| v != "*")
        {
            return Err(ErrorCode::InvalidRequest);
        }
        Ok(Self {
            if_match: headers.get("if-match").map(str::to_owned),
            if_none_match: headers.get("if-none-match").is_some(),
        })
    }

    pub fn evaluate(&self, view: Option<&str>) -> Result<()> {
        if self.if_none_match && self.if_match.is_some() {
            return Err(ErrorCode::InvalidRequest);
        }
        if let Some(tag) = &self.if_match {
            ObjectMetadata::new("predicate".into(), 0, tag.clone(), 0, vec![], None)?;
            if view.is_none_or(|v| v != tag) {
                return Err(ErrorCode::PreconditionFailed);
            }
        }
        if self.if_none_match && view.is_some() {
            return Err(ErrorCode::PreconditionFailed);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultipartChecksum {
    None,
    Full(ChecksumAlgorithm),
    CompositeSha256,
    /// A part may name a checksum, of any algorithm.
    Optional,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartEvidence {
    pub number: u16,
    pub etag: String,
    pub checksum: Option<(ChecksumAlgorithm, Vec<u8>)>,
}

// Provenance: carved from TogetherWeOwn/qerith at commit fc09396c,
// crates/qerith-core/src/s3/mutation.rs lines 107-148 (`UploadMetadata`). License: MIT.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadMetadata {
    pub headers: BTreeMap<String, String>,
}

impl UploadMetadata {
    pub fn from_headers(headers: &Headers) -> Result<Self> {
        headers.validate_features()?;
        let value = Self {
            headers: headers
                .iter()
                .filter(|(k, _)| crate::wire::persistent_metadata(k))
                .filter_map(|(k, v)| {
                    if k != "content-encoding" {
                        return Some((k.to_owned(), v.to_owned()));
                    }
                    // `aws-chunked` is the transfer framing, not a coding of
                    // the stored object: S3 drops it from the metadata.
                    let kept: Vec<_> = v
                        .split(',')
                        .filter(|e| !e.trim().eq_ignore_ascii_case("aws-chunked"))
                        .collect();
                    (!kept.is_empty()).then(|| (k.to_owned(), kept.join(",")))
                })
                .collect(),
        };
        validate_content_headers(value.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())))?;
        Ok(value)
    }
}

// Provenance: carved from TogetherWeOwn/qerith at commit fc09396c,
// crates/qerith-core/src/s3/mutation.rs lines 261-340 (`CommitResult`) and the
// helper `checksum_value` (lines 342-349). License: MIT.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitResult {
    pub bucket: String,
    pub key: String,
    pub etag: String,
    pub checksum: Option<StoredChecksum>,
    pub modified_ms: i64,
}

pub fn copy_part_response(
    etag: &str,
    modified_ms: i64,
    checksum_sha256: Option<&str>,
) -> Result<Response> {
    let checksum = checksum_sha256.map_or(String::new(), |sum| {
        format!("<ChecksumSHA256>{}</ChecksumSHA256>", xml(sum))
    });
    Ok(xml_response(format!(
        "<CopyPartResult><LastModified>{}</LastModified><ETag>{}</ETag>{checksum}</CopyPartResult>",
        iso_date_ms(modified_ms)?,
        xml(etag)
    )))
}

impl CommitResult {
    /// Render the committed destination, never a caller-selected replacement key.
    /// The policy host is trusted ingress configuration, not a request Host header.
    pub fn complete_response(&self, target: &Target, policy: &Policy) -> Result<Response> {
        let key = target.key.as_deref().ok_or(ErrorCode::InvalidArgument)?;
        if target.bucket != self.bucket || key != self.key {
            return Err(ErrorCode::InvalidArgument);
        }
        let location = format!("https://{}{}", policy.host, target.canonical_path());
        let mut response = self.result_response(
            "CompleteMultipartUploadResult",
            &format!(
                "<Location>{}</Location><Bucket>{}</Bucket><Key>{}</Key>",
                xml(&location),
                xml(&target.bucket),
                xml(key)
            ),
        );
        if let Some(checksum) = &self.checksum {
            response.headers.push((
                checksum.algorithm().header().into(),
                checksum.value().into(),
            ));
            response.headers.push((
                "x-amz-checksum-type".into(),
                checksum.checksum_type().into(),
            ));
        }
        Ok(response)
    }

    pub fn copy_response(&self) -> Result<Response> {
        Ok(self.result_response(
            "CopyObjectResult",
            &format!(
                "<LastModified>{}</LastModified>",
                iso_date_ms(self.modified_ms)?
            ),
        ))
    }

    fn result_response(&self, root: &str, fields: &str) -> Response {
        let checksum = self.checksum.as_ref().map_or(String::new(), |c| {
            let name = checksum_name(c.algorithm());
            format!(
                "<Checksum{name}>{}</Checksum{name}><ChecksumType>{}</ChecksumType>",
                xml(c.value()),
                c.checksum_type()
            )
        });
        xml_response(format!(
            "<{root}>{fields}<ETag>{}</ETag>{checksum}</{root}>",
            xml(&self.etag)
        ))
    }

    pub fn put_response(&self) -> Response {
        let mut headers = vec![("etag".into(), self.etag.clone())];
        if let Some(c) = &self.checksum {
            headers.push((c.algorithm().header().into(), c.value().into()));
            headers.push(("x-amz-checksum-type".into(), c.checksum_type().into()));
        }
        Response {
            status: 200,
            headers,
            body: vec![],
        }
    }
}

fn checksum_name(algorithm: ChecksumAlgorithm) -> &'static str {
    algorithm.name()
}
