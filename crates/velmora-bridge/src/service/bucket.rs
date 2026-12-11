use std::rc::Rc;

use velmora_s3_proto::ErrorCode;

use super::common::{authenticate_observed, internal, s3_error};
use crate::metrics::RequestObservation;
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::types::{RespBody, S3Request, S3Response};

pub(super) async fn head_bucket<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    match authenticate_observed(bridge, &req, observed).await {
        Ok(_) => S3Response {
            status: 200,
            headers: vec![("x-amz-bucket-region".into(), bridge.cfg.region.clone())],
            body: RespBody::Empty,
        },
        // HEAD answers carry no body.
        Err(resp) => S3Response {
            body: RespBody::Empty,
            ..resp
        },
    }
}

pub(super) async fn get_bucket_location<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    if let Err(resp) = authenticate_observed(bridge, &req, observed).await {
        return resp;
    }
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{}</LocationConstraint>",
        bridge.cfg.region
    );
    S3Response {
        status: 200,
        headers: vec![("content-type".into(), "application/xml".into())],
        body: RespBody::Bytes(body.into_bytes()),
    }
}

/// `PUT /bucket` signed with an access key. Keys cannot create buckets
/// (that stays an admin call), but clients such as rclone create the
/// bucket before every upload and accept `BucketAlreadyOwnedByYou`. A key
/// with write on an existing bucket gets exactly that. A name the key
/// holds no grant on, existing or not, is `AccessDenied` with a message
/// that says who creates buckets (never `NoSuchBucket`, which no client
/// expects of a create). The request body (a
/// `CreateBucketConfiguration`) is never read.
pub(super) async fn create_bucket_signed<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    match authenticate_observed(bridge, &req, observed).await {
        Ok(_) => S3Response::error(
            409,
            "BucketAlreadyOwnedByYou",
            "The bucket you tried to create already exists, and you own it.",
        ),
        Err(resp) if resp.status == 404 => S3Response::error(
            403,
            "AccessDenied",
            "Only the administrator can create a bucket.",
        ),
        Err(resp) => resp,
    }
}

pub(super) async fn delete_bucket_signed<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    observed: &mut RequestObservation,
) -> S3Response {
    let authed = match authenticate_observed(bridge, &req, observed).await {
        Ok(authed) => authed,
        Err(resp) => return resp,
    };
    let Some(bucket) = &authed.bucket else {
        return s3_error(ErrorCode::InvalidRequest);
    };
    match bridge.catalog.bucket_in_use(&bucket.id).await {
        Ok(true) => bucket_not_empty(),
        Ok(false) => S3Response::error(
            403,
            "AccessDenied",
            "Only the administrator can delete a bucket.",
        ),
        Err(_) => internal(),
    }
}

pub(super) fn bucket_not_empty() -> S3Response {
    S3Response::error(
        409,
        "BucketNotEmpty",
        "The bucket you tried to delete is not empty, or has held data: a bucket that ever \
         stored an object or opened a multipart upload is kept.",
    )
}

pub(super) fn is_sigv4(req: &S3Request) -> bool {
    let header = req.headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("authorization") && v.trim_start().starts_with("AWS4-HMAC-SHA256")
    });
    let presigned = req
        .raw_target
        .split_once('?')
        .and_then(|(_, q)| super::query_names(q))
        .is_some_and(|names| names.iter().any(|n| n == b"X-Amz-Algorithm"));
    header || presigned
}
