//! Request router: path-style S3 and `/_admin` (DESIGN §A.3–§A.6, §A.10).
//!
//! [`classify`] maps method, path shape and sub-resource query names to a
//! [`Route`]. It never decodes the bucket or key: the handlers parse and
//! authenticate the raw target themselves. Every operation that is not
//! served is `NotImplemented`.

pub(crate) mod admin;
mod bucket;
mod common;
#[cfg(feature = "tenancy-catalogue")]
pub(crate) use common::policy as s3_policy;
mod copy;
mod cors;
pub(crate) use cors::{preflight_bucket, ActualRequest};
mod delete;
mod generation_delete;
mod get;
#[cfg(feature = "testkit")]
pub(crate) use get::take_hot_counters;
pub use get::{INTERRUPTED_RETRIES, PIECE_WAIT_MS, READ_STAMP_MS};
mod list;
mod multipart;
mod multipart_list;
mod part_copy;
mod put;
mod scope;
mod slices;
mod streamed_parts;
mod timing;
mod versioning;

use std::rc::Rc;

use crate::metrics::download::observe_metadata;
use crate::metrics::ServeTier;
use crate::ports::{BlobStore, Bridge, Catalog, Clock, JobSink, Kek, NntpConnector};
use crate::types::{Method, S3Request, S3Response};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route<'a> {
    Admin { rest: &'a str },
    ListBuckets,
    CreateBucket { bucket: &'a str },
    DeleteBucket { bucket: &'a str },
    HeadBucket { bucket: &'a str },
    GetBucketLocation { bucket: &'a str },
    BucketCors { bucket: &'a str },
    BucketVersioning { bucket: &'a str },
    ListObjectVersions { bucket: &'a str },
    ListObjects { bucket: &'a str },
    DeleteObjects { bucket: &'a str },
    ListMultipartUploads { bucket: &'a str },
    PutObject { bucket: &'a str, key: &'a str },
    GetObject { bucket: &'a str, key: &'a str },
    HeadObject { bucket: &'a str, key: &'a str },
    DeleteObject { bucket: &'a str, key: &'a str },
    CreateMultipartUpload { bucket: &'a str, key: &'a str },
    UploadPart { bucket: &'a str, key: &'a str },
    CompleteMultipartUpload { bucket: &'a str, key: &'a str },
    AbortMultipartUpload { bucket: &'a str, key: &'a str },
    ListParts { bucket: &'a str, key: &'a str },
    NotImplemented,
}

pub(crate) fn uses_versioning(route: &Route<'_>, raw_target: &str) -> bool {
    match route {
        Route::BucketVersioning { .. } | Route::ListObjectVersions { .. } => true,
        Route::GetObject { .. } | Route::HeadObject { .. } | Route::DeleteObject { .. } => {
            let query = raw_target.split_once('?').map_or("", |(_, q)| q);
            query_names(query).is_some_and(|names| names.iter().any(|n| n == b"versionId"))
        }
        _ => false,
    }
}

impl Route<'_> {
    pub fn name(&self) -> &'static str {
        match self {
            Route::Admin { .. } => "Admin",
            Route::ListBuckets => "ListBuckets",
            Route::CreateBucket { .. } => "CreateBucket",
            Route::DeleteBucket { .. } => "DeleteBucket",
            Route::HeadBucket { .. } => "HeadBucket",
            Route::GetBucketLocation { .. } => "GetBucketLocation",
            Route::BucketCors { .. } => "BucketCors",
            Route::BucketVersioning { .. } => "BucketVersioning",
            Route::ListObjectVersions { .. } => "ListObjectVersions",
            Route::ListObjects { .. } => "ListObjects",
            Route::DeleteObjects { .. } => "DeleteObjects",
            Route::ListMultipartUploads { .. } => "ListMultipartUploads",
            Route::PutObject { .. } => "PutObject",
            Route::GetObject { .. } => "GetObject",
            Route::HeadObject { .. } => "HeadObject",
            Route::DeleteObject { .. } => "DeleteObject",
            Route::CreateMultipartUpload { .. } => "CreateMultipartUpload",
            Route::UploadPart { .. } => "UploadPart",
            Route::CompleteMultipartUpload { .. } => "CompleteMultipartUpload",
            Route::AbortMultipartUpload { .. } => "AbortMultipartUpload",
            Route::ListParts { .. } => "ListParts",
            Route::NotImplemented => "NotImplemented",
        }
    }
}

/// Query parameter names that select an S3 sub-resource. A request
/// carrying one the slice does not serve is `NotImplemented`, never
/// silently treated as the plain operation.
const SUBRESOURCES: &[&str] = &[
    "accelerate",
    "acl",
    "analytics",
    "attributes",
    "cors",
    "delete",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "legal-hold",
    "lifecycle",
    "location",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "ownershipControls",
    "partNumber",
    "policy",
    "policyStatus",
    "publicAccessBlock",
    "replication",
    "requestPayment",
    "restore",
    "retention",
    "select",
    "session",
    "tagging",
    "torrent",
    "uploadId",
    "uploads",
    "versionId",
    "versioning",
    "versions",
    "website",
];

/// Percent-decodes a query parameter name the way the SigV4 target parser
/// does (`%XX` in either case, `+` literal). `None` on a malformed escape.
fn decode_name(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(name.len());
    let mut bytes = name.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = (bytes.next()? as char).to_digit(16)?;
            let lo = (bytes.next()? as char).to_digit(16)?;
            out.push(u8::try_from(hi * 16 + lo).ok()?);
        } else {
            out.push(b);
        }
    }
    Some(out)
}

pub(crate) fn query_names(query: &str) -> Option<Vec<Vec<u8>>> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| decode_name(p.split_once('=').map_or(p, |(n, _)| n)))
        .collect()
}

fn subresources(names: &[Vec<u8>]) -> impl Iterator<Item = &'static str> + '_ {
    SUBRESOURCES
        .iter()
        .copied()
        .filter(|s| names.iter().any(|n| n.as_slice() == s.as_bytes()))
}

fn unsupported_route(target: &str, versioning_disabled: bool) -> &'static str {
    if versioning_disabled {
        return "VersioningDisabled";
    }
    let query = target.split_once('?').map_or("", |(_, query)| query);
    let Some(names) = query_names(query) else {
        return "MalformedQuery";
    };
    let mut matched = subresources(&names);
    match (matched.next(), matched.next()) {
        (Some(_), Some(_)) => "UnsupportedSubresourceCombination",
        (Some(name), None) => name,
        _ => "UnsupportedRoute",
    }
}

pub fn lists_v2(raw_target: &str) -> bool {
    let query = raw_target.split_once('?').map_or("", |(_, q)| q);
    let mut values = query.split('&').filter(|p| !p.is_empty()).filter_map(|p| {
        let (name, value) = p.split_once('=').unwrap_or((p, ""));
        (decode_name(name)?.as_slice() == b"list-type").then(|| decode_name(value))
    });
    matches!((values.next(), values.next()), (Some(Some(v)), None) if v.as_slice() == b"2")
}

pub fn classify<'a>(method: &Method, raw_target: &'a str) -> Route<'a> {
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    if path == "/_admin" || path.starts_with("/_admin/") {
        return Route::Admin {
            rest: &path["/_admin".len()..],
        };
    }
    let Some(path) = path.strip_prefix('/') else {
        return Route::NotImplemented;
    };
    // Names are compared decoded and exactly (case-sensitive), as the
    // handlers' target parser will see them: `?%75ploads` is `uploads`.
    let Some(names) = query_names(query) else {
        return Route::NotImplemented;
    };
    let mut sub: Vec<&str> = subresources(&names).collect();
    sub.sort_unstable();
    sub.dedup();

    let (bucket, key) = match path.split_once('/') {
        Some((b, k)) if !k.is_empty() => (b, Some(k)),
        Some((b, _)) => (b, None),
        None => (path, None),
    };

    if bucket.is_empty() {
        return match (method, sub.as_slice(), path.is_empty()) {
            (Method::Get, [], true) => Route::ListBuckets,
            _ => Route::NotImplemented,
        };
    }

    let Some(key) = key else {
        return match (method, sub.as_slice()) {
            (Method::Get, []) => Route::ListObjects { bucket },
            (Method::Put, []) => Route::CreateBucket { bucket },
            (Method::Head, []) => Route::HeadBucket { bucket },
            (Method::Get, ["location"]) => Route::GetBucketLocation { bucket },
            (Method::Get | Method::Put | Method::Delete, ["cors"]) => Route::BucketCors { bucket },
            (Method::Get | Method::Put, ["versioning"]) => Route::BucketVersioning { bucket },
            (Method::Get, ["versions"]) => Route::ListObjectVersions { bucket },
            (Method::Delete, []) => Route::DeleteBucket { bucket },
            (Method::Post, ["delete"]) => Route::DeleteObjects { bucket },
            (Method::Get, ["uploads"]) => Route::ListMultipartUploads { bucket },
            _ => Route::NotImplemented,
        };
    };

    match (method, sub.as_slice()) {
        (Method::Put, []) => Route::PutObject { bucket, key },
        (Method::Put, ["partNumber", "uploadId"]) => Route::UploadPart { bucket, key },
        (Method::Get, [] | ["versionId"]) => Route::GetObject { bucket, key },
        (Method::Head, [] | ["versionId"]) => Route::HeadObject { bucket, key },
        (Method::Delete, [] | ["versionId"]) => Route::DeleteObject { bucket, key },
        (Method::Delete, ["uploadId"]) => Route::AbortMultipartUpload { bucket, key },
        (Method::Post, ["uploads"]) => Route::CreateMultipartUpload { bucket, key },
        (Method::Post, ["uploadId"]) => Route::CompleteMultipartUpload { bucket, key },
        (Method::Get, ["uploadId"]) => Route::ListParts { bucket, key },
        _ => Route::NotImplemented,
    }
}

/// Seed diagnostics before ingress or Worker configuration can fail.
/// The target only selects the route; it is never stored in the observation.
pub fn initial_observation(method: &str, target: &str) -> crate::metrics::RequestObservation {
    let mut observed = crate::metrics::RequestObservation::default();
    if method == "POST"
        && matches!(
            classify(&Method::Post, target),
            Route::CompleteMultipartUpload { .. }
        )
    {
        observed.mark_complete_multipart();
    }
    observed
}

impl<C, B, N, J, K, T> Bridge<C, B, N, J, K, T>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
{
    pub async fn handle(self: Rc<Self>, req: S3Request) -> S3Response
    where
        Self: 'static,
    {
        self.handle_observed(req, &mut crate::metrics::RequestObservation::default())
            .await
    }

    pub async fn handle_observed(
        self: Rc<Self>,
        req: S3Request,
        observed: &mut crate::metrics::RequestObservation,
    ) -> S3Response
    where
        Self: 'static,
    {
        self.handle_observed_with_background(req, observed, None)
            .await
    }

    pub async fn handle_observed_with_background(
        self: Rc<Self>,
        req: S3Request,
        observed: &mut crate::metrics::RequestObservation,
        background: Option<crate::ingress::Spawner>,
    ) -> S3Response
    where
        Self: 'static,
    {
        if self.cfg.hot_ctl.mode != crate::config::HotCtlMode::Fixed {
            if let Some(spawner) = &background {
                get::record_hit(&self, spawner, 0);
            }
        }
        let target = req.raw_target.clone();
        let cors_enabled = self.catalog.bucket_cors_enabled();
        let vary_read = cors_enabled && matches!(req.method, Method::Get | Method::Head);
        // A sub-range of a large GET, asked for by another invocation of
        // this Worker. It is told apart by its target alone and admitted
        // by its token alone, before any S3 routing.
        if crate::fanout::is_internal_target(&target) {
            let mut response = get::fanout_piece(&self, req, observed, background).await;
            if vary_read {
                response.vary_on_origin();
            }
            return response;
        }
        let actual_cors = if cors_enabled {
            if let Some(bucket) = preflight_bucket(&self.cfg, &req) {
                return cors::preflight(&self, &req, &bucket).await;
            }
            cors::ActualRequest::from_request(&self.cfg, &req)
        } else {
            None
        };
        let mut route = classify(&req.method, &target);
        let versioning_disabled =
            !self.catalog.bucket_versioning_enabled() && uses_versioning(&route, &target);
        if versioning_disabled {
            route = Route::NotImplemented;
        }
        let operation = route.name();
        // Bucket sub-resource reads are answered from the catalogue alone,
        // like a listing, and never reach the object body path.
        if req.method == Method::Get
            && matches!(
                route,
                Route::GetBucketLocation { .. }
                    | Route::BucketCors { .. }
                    | Route::BucketVersioning { .. }
            )
        {
            observed.mark_tier(ServeTier::List);
        }
        let mut response = match route {
            Route::Admin { rest } => admin::handle(&self, req, rest).await,
            Route::ListBuckets => {
                observed.mark_tier(ServeTier::List);
                observe_metadata(operation, list::list_buckets(&self, req, observed)).await
            }
            Route::CreateBucket { bucket } => {
                if bucket::is_sigv4(&req) {
                    bucket::create_bucket_signed(&self, req, observed).await
                } else {
                    admin::create_bucket_s3(&self, req, bucket).await
                }
            }
            Route::DeleteBucket { bucket } => {
                if bucket::is_sigv4(&req) {
                    bucket::delete_bucket_signed(&self, req, observed).await
                } else {
                    admin::delete_bucket_s3(&self, req, bucket).await
                }
            }
            Route::DeleteObjects { bucket } => {
                delete::delete_objects(&self, req, observed, bucket).await
            }
            Route::ListMultipartUploads { bucket } => {
                observed.mark_tier(ServeTier::List);
                observe_metadata(
                    operation,
                    multipart_list::list_uploads(&self, req, observed, bucket),
                )
                .await
            }
            Route::ListParts { bucket, key } => {
                observed.mark_tier(ServeTier::List);
                observe_metadata(
                    operation,
                    multipart_list::list_parts(&self, req, observed, bucket, key),
                )
                .await
            }
            Route::HeadBucket { .. } => {
                observe_metadata(operation, bucket::head_bucket(&self, req, observed)).await
            }
            Route::GetBucketLocation { .. } => {
                bucket::get_bucket_location(&self, req, observed).await
            }
            Route::BucketCors { .. } if cors_enabled => {
                cors::configuration(&self, req, observed).await
            }
            Route::BucketVersioning { .. } => versioning::configuration(&self, req, observed).await,
            Route::ListObjectVersions { .. } => {
                observed.mark_tier(ServeTier::List);
                observe_metadata(operation, versioning::list_versions(&self, req, observed)).await
            }
            Route::ListObjects { bucket } => {
                observed.mark_tier(ServeTier::List);
                observe_metadata(operation, list::list_objects(&self, req, observed, bucket)).await
            }
            Route::PutObject { .. } => put::put_object(&self, req, observed, background).await,
            Route::GetObject { .. } => {
                let response = get::get_object(&self, req, observed, background).await;
                if matches!(response.status, 200 | 206) {
                    observed.mark_object_download();
                }
                response
            }
            Route::HeadObject { .. } => {
                observe_metadata(operation, get::head_object(&self, req, observed)).await
            }
            Route::DeleteObject { bucket, key } => {
                delete::delete_object(&self, req, observed, bucket, key).await
            }
            Route::CreateMultipartUpload { bucket, key } => {
                multipart::create(&self, req, observed, bucket, key).await
            }
            Route::UploadPart { .. } => multipart::upload_part(&self, req, observed).await,
            Route::CompleteMultipartUpload { .. } => {
                observed.mark_complete_multipart();
                multipart::complete(&self, req, observed).await
            }
            Route::AbortMultipartUpload { bucket, key } => {
                multipart::abort(&self, req, observed, bucket, key).await
            }
            Route::NotImplemented | Route::BucketCors { .. } => req
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                .and_then(|(_, host)| common::host_value_refused(host, &self.cfg))
                .unwrap_or_else(|| {
                    observed.mark_fault(
                        crate::metrics::FailureStage::Other,
                        crate::metrics::Fault::named(unsupported_route(
                            &target,
                            versioning_disabled,
                        )),
                    );
                    S3Response::not_implemented()
                }),
        };
        if let Some(actual) = actual_cors {
            actual.apply(&self, &mut response).await;
        }
        if vary_read {
            response.vary_on_origin();
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::{classify, Route};
    use crate::types::Method;

    #[test]
    fn unsupported_route_diagnostics_only_name_known_subresources() {
        use super::unsupported_route;

        assert_eq!(unsupported_route("/bucket/key?%61cl=private", false), "acl");
        assert_eq!(
            unsupported_route("/bucket/key?private=acl", false),
            "UnsupportedRoute"
        );
        assert_eq!(
            unsupported_route("/bucket/key?acl&versionId=private", false),
            "UnsupportedSubresourceCombination"
        );
        assert_eq!(
            unsupported_route("/bucket?versioning", true),
            "VersioningDisabled"
        );
    }

    #[test]
    fn route_table() {
        use Method::*;
        let cases: &[(Method, &str, Route<'_>)] = &[
            (Get, "/", Route::ListBuckets),
            (Get, "/_admin/status", Route::Admin { rest: "/status" }),
            (Post, "/_admin", Route::Admin { rest: "" }),
            (
                Get,
                "/_adminx/k",
                Route::GetObject {
                    bucket: "_adminx",
                    key: "k",
                },
            ),
            (Get, "/b", Route::ListObjects { bucket: "b" }),
            (
                Get,
                "/b/?list-type=2&prefix=a%2F",
                Route::ListObjects { bucket: "b" },
            ),
            (Put, "/b", Route::CreateBucket { bucket: "b" }),
            (
                Put,
                "/b/a/k",
                Route::PutObject {
                    bucket: "b",
                    key: "a/k",
                },
            ),
            (
                Get,
                "/b/a/../k",
                Route::GetObject {
                    bucket: "b",
                    key: "a/../k",
                },
            ),
            (
                Head,
                "/b/k%2Fx",
                Route::HeadObject {
                    bucket: "b",
                    key: "k%2Fx",
                },
            ),
            (
                Get,
                "/b//double",
                Route::GetObject {
                    bucket: "b",
                    key: "/double",
                },
            ),
            (
                Delete,
                "/b/k",
                Route::DeleteObject {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Post,
                "/b/k?uploads",
                Route::CreateMultipartUpload {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Put,
                "/b/k?partNumber=1&uploadId=u",
                Route::UploadPart {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Put,
                "/b/k?uploadId=u&partNumber=1",
                Route::UploadPart {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Post,
                "/b/k?uploadId=u",
                Route::CompleteMultipartUpload {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Delete,
                "/b/k?uploadId=u",
                Route::AbortMultipartUpload {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Get,
                "/b/k?x-id=GetObject",
                Route::GetObject {
                    bucket: "b",
                    key: "k",
                },
            ),
            (Get, "/b/k?acl", Route::NotImplemented),
            (
                Get,
                "/b/k?versionId=1",
                Route::GetObject {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Head,
                "/b/k?versionId=null",
                Route::HeadObject {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Delete,
                "/b/k?versionId=g_1",
                Route::DeleteObject {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Get,
                "/b?versions",
                Route::ListObjectVersions { bucket: "b" },
            ),
            (
                Get,
                "/b/?versions&prefix=a%2F&key-marker=k",
                Route::ListObjectVersions { bucket: "b" },
            ),
            (
                Get,
                "/b?versioning",
                Route::BucketVersioning { bucket: "b" },
            ),
            (
                Put,
                "/b?versioning",
                Route::BucketVersioning { bucket: "b" },
            ),
            (Delete, "/b?versioning", Route::NotImplemented),
            (Put, "/b?versions", Route::NotImplemented),
            (Get, "/b/k?versions", Route::NotImplemented),
            (Get, "/b/k?versioning", Route::NotImplemented),
            (Put, "/b/k?versionId=1", Route::NotImplemented),
            (Post, "/b/k?uploads&versionId=1", Route::NotImplemented),
            (Get, "/b/k?versionId=1&acl", Route::NotImplemented),
            (
                Get,
                "/b?uploads",
                Route::ListMultipartUploads { bucket: "b" },
            ),
            (
                Get,
                "/b/?uploads&prefix=a%2F&max-uploads=2",
                Route::ListMultipartUploads { bucket: "b" },
            ),
            (
                Get,
                "/b/k?uploadId=u",
                Route::ListParts {
                    bucket: "b",
                    key: "k",
                },
            ),
            (Post, "/b?delete", Route::DeleteObjects { bucket: "b" }),
            (Post, "/b/?%64elete", Route::DeleteObjects { bucket: "b" }),
            (Put, "/b?delete", Route::NotImplemented),
            (Get, "/b?delete", Route::NotImplemented),
            (Post, "/b/k?delete", Route::NotImplemented),
            (Post, "/b?delete&versionId=1", Route::NotImplemented),
            (Post, "/b?uploads", Route::NotImplemented),
            (Get, "/b/k?uploads", Route::NotImplemented),
            (Get, "/b?uploadId=u", Route::NotImplemented),
            (Get, "/b/k?uploadId=u&partNumber=1", Route::NotImplemented),
            (Delete, "/b?delete", Route::NotImplemented),
            (Delete, "/b?versionId=1", Route::NotImplemented),
            (Put, "/b/k?tagging", Route::NotImplemented),
            (Put, "/b/k?uploadId=u", Route::NotImplemented),
            (Post, "/b/k", Route::NotImplemented),
            (Delete, "/b", Route::DeleteBucket { bucket: "b" }),
            (Delete, "/b/", Route::DeleteBucket { bucket: "b" }),
            (Head, "/b", Route::HeadBucket { bucket: "b" }),
            (Head, "/b/", Route::HeadBucket { bucket: "b" }),
            (Get, "/b?location", Route::GetBucketLocation { bucket: "b" }),
            (
                Get,
                "/b/?location=",
                Route::GetBucketLocation { bucket: "b" },
            ),
            (Put, "/b?location", Route::NotImplemented),
            (Get, "/b/k?location", Route::NotImplemented),
            (Other("PATCH".into()), "/b/k", Route::NotImplemented),
            (Get, "b/k", Route::NotImplemented),
            (Get, "//k", Route::NotImplemented),
            (Get, "//", Route::NotImplemented),
            (Get, "/?x-id=ListBuckets", Route::ListBuckets),
            (
                Post,
                "/b/k?%75ploads",
                Route::CreateMultipartUpload {
                    bucket: "b",
                    key: "k",
                },
            ),
            (
                Delete,
                "/b/k?upload%49d=u",
                Route::AbortMultipartUpload {
                    bucket: "b",
                    key: "k",
                },
            ),
            (Get, "/b/k?%61cl", Route::NotImplemented),
            (Get, "/b/k?%zz", Route::NotImplemented),
            (
                Get,
                "/b/k?ACL",
                Route::GetObject {
                    bucket: "b",
                    key: "k",
                },
            ),
            (Post, "/b/k?Uploads", Route::NotImplemented),
        ];
        for (method, target, want) in cases {
            assert_eq!(&classify(method, target), want, "{method:?} {target}");
        }
    }

    #[test]
    fn versioning_routes_are_told_apart() {
        use super::uses_versioning;
        use Method::*;
        for (method, target, versioned) in [
            (Get, "/b?versioning", true),
            (Put, "/b?versioning", true),
            (Get, "/b?versions", true),
            (Get, "/b/k?versionId=null", true),
            (Head, "/b/k?version%49d=g_1", true),
            (Delete, "/b/k?versionId=g_1", true),
            (Get, "/b/k", false),
            (Delete, "/b/k", false),
            (Get, "/b?list-type=2", false),
            (Put, "/b/k", false),
        ] {
            let route = classify(&method, target);
            assert_eq!(uses_versioning(&route, target), versioned, "{target}");
        }
    }
}
