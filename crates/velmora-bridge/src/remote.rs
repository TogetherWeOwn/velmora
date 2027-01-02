#![allow(async_fn_in_trait)]

use std::fmt;

use base64::Engine;
use quick_xml::{events::Event, Reader};
use sha2::{Digest, Sha256};
pub use velmora_s3_proto::sign::MAX_LIST_BYTES;
use velmora_s3_proto::sign::{
    parse_list, sign_request, Listed, SigningKey, Unsigned, EMPTY_SHA256,
};

use crate::config::ConfigError;
use crate::ports::Clock;
use crate::types::Secret;

pub const TRIES: u32 = 4;
pub const FIRST_PAUSE_MS: u64 = 200;
pub const LIST_LIMIT: u32 = 1000;
pub const MAX_KEY_BYTES: usize = 1024;
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;

pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub max_answer: usize,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.url)
    }
}

#[derive(Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({} bytes)", self.status, self.body.len())
    }
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    NoAnswer,
    BodyTooLong,
}

pub trait HttpSend {
    async fn send(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;
    async fn pause(&self, ms: u64);
    fn observe(&self, _: Problem) {}
}

/// Safe diagnostic fields only, never a key, URL, or provider text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Problem {
    pub operation: &'static str,
    pub kind: &'static str,
    pub status: Option<u16>,
    pub code: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Put,
    Verify,
    Plan,
    List,
    Get,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Verify => "verify",
            Self::Plan => "plan",
            Self::List => "list",
            Self::Get => "get",
        }
    }

    fn method(self) -> &'static str {
        match self {
            Self::Put => "PUT",
            Self::Verify | Self::Plan => "HEAD",
            Self::List | Self::Get => "GET",
        }
    }
}

pub const MAX_AUDIT_BYTES: usize = 1 << 20;

fn known_s3_error_code(value: &str) -> Option<&'static str> {
    [
        "AccessDenied",
        "AccountProblem",
        "AllAccessDisabled",
        "AuthorizationHeaderMalformed",
        "BucketNotFound",
        "ExpiredToken",
        "InvalidAccessKeyId",
        "InvalidArgument",
        "InvalidBucketName",
        "InvalidRequest",
        "InvalidToken",
        "MethodNotAllowed",
        "NoSuchBucket",
        "NoSuchKey",
        "NotImplemented",
        "QuotaExceeded",
        "RequestTimeTooSkewed",
        "ServiceUnavailable",
        "SignatureDoesNotMatch",
        "SlowDown",
        "StorageQuotaExceeded",
        "SubscriptionExpired",
    ]
    .into_iter()
    .find(|code| *code == value)
}

pub fn s3_error_code(response: &HttpResponse) -> Option<&'static str> {
    response
        .header("x-amz-error-code")
        .and_then(known_s3_error_code)
        .or_else(|| {
            let body = std::str::from_utf8(&response.body).ok()?;
            let (_, error) = body.split_once("<Error>")?;
            let (error, _) = error.split_once("</Error>")?;
            let (_, code) = error.split_once("<Code>")?;
            let (code, _) = code.split_once("</Code>")?;
            known_s3_error_code(code.trim())
        })
}

pub fn s3_audit_error_code(prefix: &[u8]) -> Option<&'static str> {
    let mut xml = Reader::from_reader(prefix);
    xml.config_mut().trim_text(true);
    loop {
        match xml.read_event().ok()? {
            Event::Decl(_) | Event::Comment(_) => {}
            Event::Start(tag) if tag.name().as_ref() == "Error" => break,
            _ => return None,
        }
    }
    loop {
        match xml.read_event().ok()? {
            Event::Start(tag) if tag.name().as_ref() == "Code" => {
                let code = xml.read_text(tag.name()).ok()?;
                return known_s3_error_code(code.trim());
            }
            Event::Start(tag) => {
                xml.read_to_end(tag.name()).ok()?;
            }
            Event::Empty(tag) if tag.name().as_ref() == "Code" => return None,
            Event::Empty(_) | Event::Comment(_) => {}
            _ => return None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteError {
    Refused(u16),
    Unavailable,
    Mismatch,
    Unsignable,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyPage {
    pub objects: Vec<Listed>,
    pub foreign: Vec<String>,
    pub truncated: bool,
    pub last: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RemoteConfig {
    pub host: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key: Secret,
    pub secret_key: Secret,
    parallel_fresh: bool,
}

fn safe(value: &str, extra: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(&c))
}

/// A bucket or region name that a URL parser leaves as it is: no port,
/// no `..`, a letter or digit at both ends. What is signed is what is
/// sent.
fn name(value: &str) -> bool {
    let ends = |c: Option<u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    safe(value, b".-")
        && !value.contains("..")
        && ends(value.bytes().next())
        && ends(value.bytes().last())
}

/// A host name that a URL parser neither rewrites nor reads as an
/// address: a [`name`] of two labels or more whose last label is
/// letters only (`1.2.3`, `0x7f.1` and `127.0.0.1` are refused, and so
/// is a single label such as `localhost`).
fn host_name(value: &str) -> bool {
    name(value)
        && value
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.bytes().all(|c| c.is_ascii_lowercase()))
}

/// A key of this module (without bucket and store prefix) that stays
/// under the store prefix whatever reads the path: segments of
/// unreserved characters (letters, digits, `-`, `_`, `.`, `~`), none
/// empty, `.` or `..`. The signer has the same rule for a path; this
/// one also holds for a key that a listing names, which is not signed.
fn key_ok(key: &str) -> bool {
    key.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.~".contains(&c))
    })
}

impl RemoteConfig {
    pub fn from_vars(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<RemoteConfig>, ConfigError> {
        let invalid = |name: &str| ConfigError::Invalid(name.to_string());
        match get("RECOVERY_COPY").as_deref().map(str::trim) {
            None | Some("") | Some("off") => return Ok(None),
            Some("on") => {}
            Some(_) => return Err(invalid("RECOVERY_COPY")),
        }
        let need = |name: &str| match get(name) {
            Some(v) if !v.trim().is_empty() => Ok(v.trim().to_string()),
            _ => Err(ConfigError::Missing(name.to_string())),
        };
        let endpoint = need("E2_ENDPOINT")?;
        let host = endpoint
            .strip_prefix("https://")
            .map(|h| h.trim_end_matches('/'))
            .filter(|h| host_name(h))
            .ok_or_else(|| invalid("E2_ENDPOINT"))?
            .to_string();
        let region = need("E2_REGION")?;
        let bucket = need("E2_BUCKET")?;
        let prefix = need("RECOVERY_PREFIX")?;
        let access_key = Secret::new(need("E2_ACCESS_KEY")?);
        let secret_key = Secret::new(need("E2_SECRET_KEY")?);
        if !name(&region) || region.contains('.') {
            return Err(invalid("E2_REGION"));
        }
        if !name(&bucket) {
            return Err(invalid("E2_BUCKET"));
        }
        if !prefix.ends_with('/')
            || prefix.starts_with('/')
            || prefix.contains("//")
            || !safe(&prefix, b"-_/")
        {
            return Err(invalid("RECOVERY_PREFIX"));
        }
        if !access_key
            .expose()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric())
        {
            return Err(invalid("E2_ACCESS_KEY"));
        }
        Ok(Some(RemoteConfig {
            host,
            region,
            bucket,
            prefix,
            access_key,
            secret_key,
            parallel_fresh: get("RECOVERY_COPY_PARALLEL_FRESH").is_some_and(|v| v.trim() == "on"),
        }))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// MD5 of `bytes` in hex: what a store reports as the ETag of a single put.
pub fn md5_hex(bytes: &[u8]) -> String {
    hex(&md5::compute(bytes).0)
}

pub struct S3Remote<H: HttpSend> {
    cfg: RemoteConfig,
    http: H,
}

impl<H: HttpSend> S3Remote<H> {
    pub fn new(cfg: RemoteConfig, http: H) -> Self {
        S3Remote { cfg, http }
    }

    /// Names the place the copy goes to (host, bucket and prefix), so
    /// that what is saved about one place is not read as being about
    /// another. No secret is in it.
    pub fn place(&self) -> String {
        let cfg = &self.cfg;
        let named = [cfg.host.as_str(), cfg.bucket.as_str(), cfg.prefix.as_str()].join("\n");
        hex(&Sha256::digest(named.as_bytes())[..8])
    }

    pub(crate) fn parallel_fresh(&self) -> bool {
        self.cfg.parallel_fresh
    }

    pub fn transport(&self) -> &H {
        &self.http
    }

    fn problem(
        &self,
        op: Operation,
        kind: &'static str,
        status: Option<u16>,
        code: Option<&'static str>,
    ) {
        self.http.observe(Problem {
            operation: op.name(),
            kind,
            status,
            code,
        });
    }

    fn mismatch(&self, op: Operation, status: u16) -> RemoteError {
        self.problem(op, "mismatch", Some(status), None);
        RemoteError::Mismatch
    }

    fn refused(&self, op: Operation, response: &HttpResponse) -> RemoteError {
        self.problem(
            op,
            "refused",
            Some(response.status),
            s3_error_code(response),
        );
        RemoteError::Refused(response.status)
    }

    #[allow(clippy::too_many_arguments)]
    async fn call<T: Clock>(
        &self,
        clock: &T,
        op: Operation,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
        max_answer: usize,
    ) -> Result<HttpResponse, RemoteError> {
        let payload_sha256 = if body.is_empty() {
            EMPTY_SHA256.to_string()
        } else {
            hex(&Sha256::digest(body))
        };
        let key = SigningKey {
            access_key: self.cfg.access_key.expose(),
            secret: self.cfg.secret_key.expose().as_bytes(),
            region: &self.cfg.region,
        };
        let method = op.method();
        let unsigned = Unsigned {
            method,
            path,
            query,
            headers,
            payload_sha256: &payload_sha256,
        };
        let tries = if op == Operation::Get { 1 } else { TRIES };
        let mut pause = FIRST_PAUSE_MS;
        for attempt in 1..=tries {
            // Signed anew for each try: the date is part of the signature.
            let now = clock.now().0;
            let signed = sign_request(&key, &self.cfg.host, now.div_euclid(1000), &unsigned)
                .map_err(|_| {
                    self.problem(op, "unsignable", None, None);
                    RemoteError::Unsignable
                })?;
            let request = HttpRequest {
                method,
                url: format!("https://{}{}", self.cfg.host, signed.target),
                headers: signed.headers,
                body: body.to_vec(),
                max_answer,
            };
            let exhausted = match self.http.send(&request).await {
                Err(TransportError::BodyTooLong) if op == Operation::Get => {
                    return Err(self.mismatch(op, 200));
                }
                Err(_) => None,
                Ok(r) if r.body.len() > max_answer => {
                    if op == Operation::Get && r.status == 200 {
                        return Err(self.mismatch(op, r.status));
                    }
                    None
                }
                Ok(r) if matches!(r.status, 429 | 500..=599) => Some(r),
                Ok(r)
                    if op == Operation::Get
                        && matches!(r.status, 400..=499)
                        && r.status != 404
                        && s3_error_code(&r) == Some("SlowDown") =>
                {
                    Some(r)
                }
                Ok(r) if matches!(r.status, 200..=299 | 404) => return Ok(r),
                Ok(r) => return Err(self.refused(op, &r)),
            };
            if attempt < tries {
                let jitter = now
                    .rem_euclid(1 + i64::try_from(pause / 2).expect("half of u64 fits i64"))
                    .unsigned_abs();
                self.http.pause(pause + jitter).await;
                pause *= 4;
            } else if let Some(r) = exhausted {
                self.problem(op, "retry_exhausted", Some(r.status), s3_error_code(&r));
            } else {
                self.problem(op, "no_answer", None, None);
            }
        }
        Err(RemoteError::Unavailable)
    }

    fn path(&self, op: Operation, key: &str) -> Result<String, RemoteError> {
        if !key_ok(key) {
            self.problem(op, "unsignable", None, None);
            return Err(RemoteError::Unsignable);
        }
        Ok(format!("/{}/{}{key}", self.cfg.bucket, self.cfg.prefix))
    }

    pub async fn head<T: Clock>(
        &self,
        clock: &T,
        key: &str,
    ) -> Result<Option<Listed>, RemoteError> {
        Ok(self.head_for(clock, key, Operation::Plan).await?.0)
    }

    async fn head_for<T: Clock>(
        &self,
        clock: &T,
        key: &str,
        op: Operation,
    ) -> Result<(Option<Listed>, u16), RemoteError> {
        let r = self
            .call(
                clock,
                op,
                &self.path(op, key)?,
                &[],
                &[],
                &[],
                MAX_ANSWER_BYTES,
            )
            .await?;
        if r.status == 404 {
            return Ok((None, r.status));
        }
        let size = r.header("content-length").and_then(|v| v.parse().ok());
        let etag = r.header("etag").map(|v| v.trim_matches('"').to_string());
        match (size, etag) {
            (Some(size), Some(etag)) => Ok((
                Some(Listed {
                    key: key.to_string(),
                    size,
                    etag,
                }),
                r.status,
            )),
            _ => Err(self.mismatch(op, r.status)),
        }
    }

    pub async fn get<T: Clock>(
        &self,
        clock: &T,
        key: &str,
    ) -> Result<Option<Vec<u8>>, RemoteError> {
        let op = Operation::Get;
        let r = self
            .call(
                clock,
                op,
                &self.path(op, key)?,
                &[],
                &[],
                &[],
                MAX_AUDIT_BYTES,
            )
            .await?;
        match r.status {
            200 => Ok(Some(r.body)),
            404 => {
                let code = s3_error_code(&r);
                if matches!(code, Some("NoSuchBucket" | "BucketNotFound")) {
                    self.problem(op, "refused", Some(404), code);
                    return Err(RemoteError::Refused(404));
                }
                self.problem(op, "missing", Some(404), code);
                Ok(None)
            }
            status => {
                self.problem(op, "unexpected_status", Some(status), None);
                Err(RemoteError::Unavailable)
            }
        }
    }

    pub async fn put<T: Clock>(
        &self,
        clock: &T,
        key: &str,
        bytes: &[u8],
    ) -> Result<(), RemoteError> {
        let md5 = md5::compute(bytes).0;
        let content_md5 = base64::engine::general_purpose::STANDARD.encode(md5);
        let sha256 = hex(&Sha256::digest(bytes));
        let headers = [
            ("content-md5", content_md5.as_str()),
            ("x-amz-meta-sha256", sha256.as_str()),
        ];
        let op = Operation::Put;
        let path = self.path(op, key)?;
        let r = self
            .call(clock, op, &path, &[], &headers, bytes, MAX_ANSWER_BYTES)
            .await?;
        if r.status == 404 {
            return Err(self.refused(op, &r));
        }
        let (stored, status) = self.head_for(clock, key, Operation::Verify).await?;
        match stored {
            Some(stored)
                if stored.size == bytes.len() as u64
                    && stored.etag.eq_ignore_ascii_case(&hex(&md5)) =>
            {
                Ok(())
            }
            _ => Err(self.mismatch(Operation::Verify, status)),
        }
    }

    /// An object that is the store's prefix itself
    /// (a "folder" made in a console) is left out altogether.
    pub async fn list<T: Clock>(
        &self,
        clock: &T,
        prefix: &str,
        start_after: &str,
    ) -> Result<CopyPage, RemoteError> {
        let own = &self.cfg.prefix;
        let full_prefix = format!("{own}{prefix}");
        let full_after = format!("{own}{start_after}");
        let limit = LIST_LIMIT.to_string();
        let mut query = vec![
            ("list-type", "2"),
            ("max-keys", limit.as_str()),
            ("prefix", full_prefix.as_str()),
        ];
        if !start_after.is_empty() {
            query.push(("start-after", full_after.as_str()));
        }
        let op = Operation::List;
        let path = format!("/{}", self.cfg.bucket);
        let r = self
            .call(clock, op, &path, &query, &[], &[], MAX_LIST_BYTES)
            .await?;
        if r.status == 404 {
            return Err(self.refused(op, &r));
        }
        let listed = parse_list(&r.body).map_err(|_| self.mismatch(op, r.status))?;
        let mut page = CopyPage {
            truncated: listed.truncated,
            ..CopyPage::default()
        };
        let mut last = start_after.to_string();
        for object in listed.objects {
            if object.key == *own {
                continue;
            }
            let key = Some(object.key.as_str())
                .filter(|k| k.len() <= MAX_KEY_BYTES)
                .and_then(|k| k.strip_prefix(own.as_str()))
                .filter(|k| k.starts_with(prefix) && *k > last.as_str())
                .ok_or_else(|| self.mismatch(op, r.status))?
                .to_string();
            last.clone_from(&key);
            if key_ok(&key) {
                page.objects.push(Listed { key, ..object });
            } else {
                page.foreign.push(key);
            }
            page.last = Some(last.clone());
        }
        if page.truncated && page.last.is_none() {
            return Err(self.mismatch(op, r.status));
        }
        Ok(page)
    }
}
