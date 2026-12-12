//! Client-side SigV4 for header authorization and presigned object requests.
//! The counterpart of [`crate::verify`].
//!
//! Narrow on purpose: what is signed must be what is sent, byte for
//! byte, whatever HTTP client sends it. So a request that a client or
//! the store could write in another form is refused instead of signed:
//! For header authorization:
//! - the path holds only the characters this service uses in its own
//!   blob keys, and no empty, `.` or `..` segment (a URL parser removes
//!   those);
//! - the host is a lower-case name without a port;
//! - only the headers of [`SIGNED_HEADERS`] and `x-amz-meta-*` are
//!   taken, never one the client or the signer sets itself;
//! - a query key is given once, and is not an `X-Amz-` parameter.
//!
//! Query keys and values are escaped by the signer.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::auth::signing_key;
use super::wire::{storable_key, valid_bucket};
use super::{hex, ErrorCode, Result};

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Deliberately not Debug: the secret must not enter logs.
pub struct SigningKey<'a> {
    pub access_key: &'a str,
    pub secret: &'a [u8],
    pub region: &'a str,
}

pub struct SignedRequest {
    pub target: String,
    pub headers: Vec<(String, String)>,
}

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~".contains(&c)
}

/// `/`, or a path of segments of unreserved characters, each led by one
/// `/`, none empty, `.` or `..`: it is its own canonical form, and a URL
/// parser leaves it as it is.
fn valid_path(path: &str) -> bool {
    match path.strip_prefix('/') {
        Some("") => true,
        Some(rest) => rest.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(unreserved)
        }),
        None => false,
    }
}

/// A lower-case host name without a port: a URL parser leaves it as it
/// is. Labels of letters, digits and `-`, none empty, and the last one
/// starts with a letter: a parser reads a last label that is a number
/// (`127.1`, `0x7f.1`, `2130706433`) as an address and rewrites the host.
fn valid_host(host: &str) -> bool {
    host.split('.').all(valid_name)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_lowercase()))
}

/// Headers a caller may have signed, besides `x-amz-meta-*`. The signer
/// adds `host`, `x-amz-date` and `x-amz-content-sha256` itself and
/// writes `authorization`; a header the HTTP client owns
/// (`content-length`, `connection`, ...) is never signed.
pub const SIGNED_HEADERS: [&str; 3] = ["content-md5", "content-type", "range"];

fn allowed_header(name: &str) -> bool {
    SIGNED_HEADERS.contains(&name) || name.strip_prefix("x-amz-meta-").is_some_and(valid_name)
}

fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.bytes() {
        if unreserved(c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn valid_value(value: &str) -> bool {
    // Printable ASCII, not empty, without leading, trailing or repeated
    // spaces: the value is its own canonical form.
    !value.is_empty()
        && value.bytes().all(|c| (0x20..0x7f).contains(&c))
        && value == value.trim()
        && !value.contains("  ")
}

fn amz_date(unix_secs: i64) -> Result<String> {
    crate::civil::amz_date(unix_secs).ok_or(ErrorCode::InvalidArgument)
}

/// Encodes a path-style object target. Encode every key slash when a
/// segment is empty or a dot segment so clients preserve the key.
pub fn object_path(bucket: &str, key: &str) -> Result<String> {
    if !valid_bucket(bucket) || key.is_empty() || matches!(key, "." | "..") || !storable_key(key) {
        return Err(ErrorCode::InvalidArgument);
    }
    let key = if key.split('/').any(|s| matches!(s, "" | "." | "..")) {
        encode(key)
    } else {
        key.split('/').map(encode).collect::<Vec<_>>().join("/")
    };
    Ok(format!("/{bucket}/{key}"))
}

/// An authority that a client can use without rewriting the signed Host.
/// Canonical IPv4 and explicit non-default ports are available for HTTP dev.
pub fn valid_presign_host(host: &str, dev_host: bool) -> bool {
    let (name, port) = host
        .split_once(':')
        .map_or((host, None), |(name, port)| (name, Some(port)));
    let dns_name = name.len() <= 253
        && valid_host(name)
        && name
            .split('.')
            .all(|l| l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'));
    let ipv4 = dev_host
        && name
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.to_string() == name);
    (dns_name || ipv4)
        && port.is_none_or(|p| {
            dev_host
                && p.parse::<u16>()
                    .is_ok_and(|n| n != 0 && n != 80 && n.to_string() == p)
        })
}

fn valid_presign_segment(segment: &str) -> bool {
    if matches!(
        segment,
        "" | "." | ".." | "%2E" | "%2E." | ".%2E" | "%2E%2E"
    ) {
        return false;
    }
    let mut bytes = segment.bytes();
    let upper_hex = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
    while let Some(b) = bytes.next() {
        if !unreserved(b)
            && !(b == b'%'
                && bytes.next().is_some_and(upper_hex)
                && bytes.next().is_some_and(upper_hex))
        {
            return false;
        }
    }
    true
}

pub fn presign_get(
    key: &SigningKey<'_>,
    host: &str,
    dev_host: bool,
    unix_secs: i64,
    expires_s: u32,
    path: &str,
) -> Result<String> {
    presign(key, host, dev_host, unix_secs, expires_s, "GET", path, &[])
}

/// Pass the encoded path from [`object_path`] and raw subresources. Empty values
/// appear bare on the wire but include the equals sign in the canonical query.
#[allow(clippy::too_many_arguments)]
pub fn presign(
    key: &SigningKey<'_>,
    host: &str,
    dev_host: bool,
    unix_secs: i64,
    expires_s: u32,
    method: &str,
    path: &str,
    subresources: &[(&str, &str)],
) -> Result<String> {
    if !matches!(method, "GET" | "PUT" | "POST" | "DELETE")
        || !valid_presign_host(host, dev_host)
        || !path
            .strip_prefix('/')
            .is_some_and(|p| p.split('/').all(valid_presign_segment))
        || !valid_credentials(key)
        || !(1..=604_800).contains(&expires_s)
        || subresources
            .iter()
            .any(|(k, _)| k.is_empty() || k.to_ascii_lowercase().starts_with("x-amz-"))
    {
        return Err(ErrorCode::InvalidArgument);
    }
    let date = amz_date(unix_secs)?;
    let scope = format!("{}/{}/s3/aws4_request", &date[..8], key.region);
    let credential = encode(&format!("{}/{scope}", key.access_key));
    let expires = expires_s.to_string();
    let mut pairs: Vec<(String, String)> = [
        ("X-Amz-Algorithm", ALGORITHM),
        ("X-Amz-Credential", credential.as_str()),
        ("X-Amz-Date", date.as_str()),
        ("X-Amz-Expires", expires.as_str()),
        ("X-Amz-SignedHeaders", "host"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .chain(subresources.iter().map(|(k, v)| (encode(k), encode(v))))
    .collect();
    pairs.sort();
    if pairs.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(ErrorCode::InvalidArgument);
    }
    let query = |bare: bool| {
        pairs
            .iter()
            .map(|(k, v)| {
                if bare && v.is_empty() {
                    k.clone()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let canonical = format!(
        "{method}\n{path}\n{}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD",
        query(false)
    );
    let signature = request_signature(key, &date, &scope, &canonical)?;
    Ok(format!(
        "{path}?{}&X-Amz-Signature={signature}",
        query(true)
    ))
}

fn valid_credentials(key: &SigningKey<'_>) -> bool {
    !key.access_key.is_empty()
        && key.access_key.bytes().all(|c| c.is_ascii_alphanumeric())
        && valid_name(key.region)
}

fn request_signature(
    key: &SigningKey<'_>,
    date: &str,
    scope: &str,
    canonical: &str,
) -> Result<String> {
    let string_to_sign = format!(
        "{ALGORITHM}\n{date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let derived = Zeroizing::new(signing_key(key.secret, &date[..8], key.region));
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&derived[..]).map_err(|_| ErrorCode::InternalError)?;
    mac.update(string_to_sign.as_bytes());
    Ok(hex(&mac.finalize().into_bytes()))
}

pub struct Unsigned<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a [(&'a str, &'a str)],
    pub headers: &'a [(&'a str, &'a str)],
    pub payload_sha256: &'a str,
}

pub fn sign_request(
    key: &SigningKey<'_>,
    host: &str,
    unix_secs: i64,
    request: &Unsigned<'_>,
) -> Result<SignedRequest> {
    let Unsigned {
        method,
        path,
        query,
        headers,
        payload_sha256,
    } = *request;
    if !matches!(method, "GET" | "HEAD" | "PUT")
        || !valid_path(path)
        || !valid_host(host)
        || !valid_credentials(key)
        || payload_sha256.len() != 64
        || !payload_sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || headers.iter().any(|(name, _)| !allowed_header(name))
        || headers
            .iter()
            .any(|(name, value)| name.starts_with("x-amz-meta-") && value.contains(','))
    {
        return Err(ErrorCode::InvalidArgument);
    }
    let date = amz_date(unix_secs)?;

    let mut pairs: Vec<(String, String)> =
        query.iter().map(|(k, v)| (encode(k), encode(v))).collect();
    pairs.sort();
    if pairs.windows(2).any(|w| w[0].0 == w[1].0)
        || query
            .iter()
            .any(|(k, _)| k.is_empty() || k.to_ascii_lowercase().starts_with("x-amz-"))
    {
        return Err(ErrorCode::InvalidArgument);
    }
    let canonical_query = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut signed: Vec<(&str, &str)> = headers.to_vec();
    signed.push(("host", host));
    signed.push(("x-amz-content-sha256", payload_sha256));
    signed.push(("x-amz-date", &date));
    signed.sort();
    if signed.windows(2).any(|w| w[0].0 == w[1].0)
        || signed
            .iter()
            .any(|(name, value)| !valid_name(name) || !valid_value(value))
    {
        return Err(ErrorCode::InvalidArgument);
    }
    let names = signed
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical = format!("{method}\n{path}\n{canonical_query}\n");
    for (name, value) in &signed {
        canonical.push_str(&format!("{name}:{value}\n"));
    }
    canonical.push_str(&format!("\n{names}\n{payload_sha256}"));

    let day = &date[..8];
    let scope = format!("{day}/{}/s3/aws4_request", key.region);
    let signature = request_signature(key, &date, &scope, &canonical)?;

    let authorization = format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        key.access_key
    );
    let mut out: Vec<(String, String)> = signed
        .iter()
        .filter(|(name, _)| *name != "host")
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    out.push(("authorization".to_owned(), authorization));
    let target = if canonical_query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{canonical_query}")
    };
    Ok(SignedRequest {
        target,
        headers: out,
    })
}

pub const MAX_LIST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Listed {
    pub key: String,
    pub size: u64,
    pub etag: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ListedPage {
    pub objects: Vec<Listed>,
    pub truncated: bool,
    pub next_token: Option<String>,
}

fn reference(entity: &str) -> Result<char> {
    Ok(match entity {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        s => {
            let code = match s.strip_prefix("#x") {
                Some(hex) if hex.bytes().all(|c| c.is_ascii_hexdigit()) => {
                    u32::from_str_radix(hex, 16).ok()
                }
                Some(_) => None,
                None => s
                    .strip_prefix('#')
                    .and_then(digits)
                    .and_then(|c| u32::try_from(c).ok()),
            };
            code.and_then(char::from_u32)
                .filter(|c| *c >= ' ')
                .ok_or(ErrorCode::MalformedXML)?
        }
    })
}

fn digits(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|c| c.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Truncated,
    Token,
    Encoded,
    Contents,
    Key,
    Size,
    ETag,
}

fn field(at: &[String], name: &str) -> Option<Field> {
    let at: Vec<&str> = at.iter().map(String::as_str).collect();
    Some(match (at.as_slice(), name) {
        (["ListBucketResult"], "IsTruncated") => Field::Truncated,
        (["ListBucketResult"], "NextContinuationToken") => Field::Token,
        (["ListBucketResult"], "EncodingType") => Field::Encoded,
        (["ListBucketResult"], "Contents") => Field::Contents,
        (["ListBucketResult", "Contents"], "Key") => Field::Key,
        (["ListBucketResult", "Contents"], "Size") => Field::Size,
        (["ListBucketResult", "Contents"], "ETag") => Field::ETag,
        _ => return None,
    })
}

fn once<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(ErrorCode::MalformedXML),
    }
}

pub fn parse_list(body: &[u8]) -> Result<ListedPage> {
    use quick_xml::{events::Event, Reader};

    if body.len() > MAX_LIST_BYTES {
        return Err(ErrorCode::InvalidRequest);
    }
    let bad = ErrorCode::MalformedXML;
    let mut reader = Reader::from_reader(body);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut page = ListedPage::default();
    let mut truncated = None;
    let (mut key, mut size, mut etag) = (None, None, None);
    let mut rooted = false;
    let mut leaf = false;
    loop {
        match reader.read_event().map_err(|_| bad)? {
            Event::Start(e) => {
                if path.len() >= 8 || (path.is_empty() && rooted) || leaf {
                    return Err(bad);
                }
                rooted = true;
                let name = e.local_name().as_ref().to_owned();
                let field = field(&path, &name);
                if field == Some(Field::Encoded) {
                    return Err(bad);
                }
                leaf = matches!(field, Some(f) if f != Field::Contents);
                path.push(name);
                text.clear();
            }
            Event::Empty(e) => {
                let name = e.local_name().as_ref().to_owned();
                if path.is_empty() || leaf || field(&path, &name).is_some() {
                    return Err(bad);
                }
            }
            Event::Decl(_) if !rooted => {}
            Event::Comment(_) if !leaf => {}
            Event::Text(e) => {
                let part = e.xml10_content();
                if (path.is_empty() && !part.trim().is_empty())
                    || (leaf && part.chars().any(|c| c < ' '))
                {
                    return Err(bad);
                }
                text.push_str(&part);
            }
            Event::GeneralRef(e) => {
                if path.is_empty() {
                    return Err(bad);
                }
                text.push(reference(e.as_ref())?);
            }
            Event::End(_) => {
                let name = path.pop().ok_or(bad)?;
                let value = std::mem::take(&mut text);
                leaf = false;
                match field(&path, &name) {
                    Some(Field::Truncated) => once(
                        &mut truncated,
                        match value.as_str() {
                            "true" => true,
                            "false" => false,
                            _ => return Err(bad),
                        },
                    )?,
                    Some(Field::Token) if value.is_empty() => return Err(bad),
                    Some(Field::Token) => once(&mut page.next_token, value)?,
                    Some(Field::Key) if value.is_empty() => return Err(bad),
                    Some(Field::Key) => once(&mut key, value)?,
                    Some(Field::Size) => once(&mut size, digits(&value).ok_or(bad)?)?,
                    Some(Field::ETag) => {
                        let tag = value.trim_matches('"');
                        if tag.is_empty() {
                            return Err(bad);
                        }
                        once(&mut etag, tag.to_owned())?;
                    }
                    Some(Field::Contents) => page.objects.push(Listed {
                        key: key.take().ok_or(bad)?,
                        size: size.take().ok_or(bad)?,
                        etag: etag.take().ok_or(bad)?,
                    }),
                    Some(Field::Encoded) | None => {}
                }
            }
            Event::Eof => break,
            _ => return Err(bad),
        }
    }
    if !path.is_empty() {
        return Err(bad);
    }
    page.truncated = truncated.ok_or(bad)?;
    if page.truncated && page.objects.is_empty() && page.next_token.is_none() {
        return Err(bad);
    }
    Ok(page)
}
