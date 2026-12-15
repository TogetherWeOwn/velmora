//! A scoped key wraps its fixed-length signing secret followed by its
//! immutable bucket id and limits. Check them after SigV4 and the current
//! grant, including on a verified-key cache hit and on multipart writes.

use velmora_s3_proto::{ErrorCode, Headers, Target};

use super::admin::SECRET_LEN;
use crate::entry::SCOPED_KEY_PREFIX;
use crate::types::{Bucket, S3Request, UnixMs};

pub(super) fn signing_secret<'a>(id: &str, payload: &'a [u8]) -> Option<&'a [u8]> {
    if id.starts_with(SCOPED_KEY_PREFIX) {
        payload.get(..SECRET_LEN)
    } else {
        Some(payload)
    }
}

pub(super) fn check(
    payload: &[u8],
    bucket: Option<&Bucket>,
    req: &S3Request,
    target: &Target,
    headers: &Headers,
    now: UnixMs,
) -> Result<(), ErrorCode> {
    let id = allowed_bucket(payload, req, target, headers, now)?;
    if bucket.is_some_and(|b| b.id.as_str() == id) {
        Ok(())
    } else {
        Err(ErrorCode::AccessDenied)
    }
}

#[cfg(not(feature = "tenancy-catalogue"))]
pub(super) fn allowed_bucket<'a>(
    _: &'a [u8],
    _: &S3Request,
    _: &Target,
    _: &Headers,
    _: UnixMs,
) -> Result<&'a str, ErrorCode> {
    Err(ErrorCode::AccessDenied)
}

#[cfg(feature = "tenancy-catalogue")]
pub(super) fn allowed_bucket<'a>(
    payload: &'a [u8],
    req: &S3Request,
    target: &Target,
    headers: &Headers,
    now: UnixMs,
) -> Result<&'a str, ErrorCode> {
    use super::{classify, lists_v2, Route};
    use velmora_mgmt_types::wire::{KeyOperations, KeyScope};
    use ErrorCode::AccessDenied;

    let (id, scope): (&str, KeyScope) =
        serde_json::from_slice(payload.get(SECRET_LEN..).ok_or(AccessDenied)?)
            .map_err(|_| AccessDenied)?;
    if u64::try_from(now.0).map_err(|_| AccessDenied)? >= scope.expires_at_ms
        || headers.get("x-amz-copy-source").is_some()
        || target.query().iter().any(|(name, _)| name == b"versionId")
    {
        return Err(AccessDenied);
    }

    let multipart = scope.operations == KeyOperations::Multipart;
    let list = scope.operations != KeyOperations::Objects;
    let listing = match classify(&req.method, &req.raw_target) {
        Route::GetObject { .. } | Route::PutObject { .. } | Route::DeleteObject { .. } => false,
        Route::ListObjects { .. } if list && lists_v2(&req.raw_target) => true,
        Route::ListMultipartUploads { .. } if multipart => true,
        Route::HeadObject { .. }
        | Route::CreateMultipartUpload { .. }
        | Route::UploadPart { .. }
        | Route::CompleteMultipartUpload { .. }
        | Route::AbortMultipartUpload { .. }
            if multipart =>
        {
            false
        }
        _ => return Err(AccessDenied),
    };
    let path = if listing {
        let mut prefixes = target.query().iter().filter(|(name, _)| name == b"prefix");
        match (prefixes.next(), prefixes.next()) {
            (Some((_, value)), None) => value.as_slice(),
            _ => return Err(AccessDenied),
        }
    } else {
        target.key.as_deref().ok_or(AccessDenied)?.as_bytes()
    };
    if scope
        .prefixes
        .iter()
        .any(|p| path.starts_with(p.as_bytes()))
    {
        Ok(id)
    } else {
        Err(AccessDenied)
    }
}
