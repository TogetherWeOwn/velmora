//! Ingress: raw target, headers-only precheck, counted read, byte budget,
//! redacted log line, and the `VELMORA_KEK_ACTIVE` bound.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use base64::Engine as _;
use futures_util::stream;
use futures_util::StreamExt as _;
use velmora_bridge::config::{BridgeConfig, ConfigError, KekRing, MAX_KEK_VERSION};
use velmora_bridge::ingress::{
    self, declared_length, origin_form, precheck, read_capped, ByteBudget, Charge, IngressError,
    Sleeper, CHARGE_POLL_MS, CHARGE_WAIT_MS,
};
use velmora_bridge::service::{classify, Route};
use velmora_bridge::{Body, BridgeError, Method, S3Request};

const HOST: &str = "https://velmora-s3.example.workers.dev";
const ADMIN: &str = "admin-token-fixture-admin-token-fixture";
const MAX: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn vars(dev_trust_http: bool) -> BTreeMap<String, String> {
    let mut v = BTreeMap::new();
    for (k, val) in [
        ("ENVIRONMENT", "dev"),
        ("S3_HOST", "127.0.0.1:8787"),
        ("S3_REGION", "auto"),
        ("MAX_EXTENT_BYTES", "16777216"),
        ("REQUIRED_BACKBONES", "1"),
        ("SAFETY_MIN_AGE_SECS", "0"),
        ("VERIFY_DELAY_SECS", "1"),
        ("NEWSGROUPS", "alt.binaries.test"),
        ("VELMORA_KEK_ACTIVE", "1"),
        ("INFLIGHT_BUDGET_BYTES", "50331648"),
        ("GC_MODE", "disposable"),
        ("MAINTENANCE", "off"),
        ("SERVER_SIDE_COPY", "off"),
        ("ADMIN_TOKEN", ADMIN),
        (
            "NNTP_PROVIDERS",
            r#"[{"id":"p1","host":"127.0.0.1","port":11119,"tls":false,"user":"u","pass":"p","backbone":"fake","post":true,"read":true,"max_conns":2}]"#,
        ),
    ] {
        v.insert(k.to_string(), val.to_string());
    }
    v.insert(
        "VELMORA_KEK_1".into(),
        base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]),
    );
    if dev_trust_http {
        v.insert("DEV_TRUST_HTTP".into(), "1".into());
    }
    v
}

fn cfg(dev_trust_http: bool) -> BridgeConfig {
    let v = vars(dev_trust_http);
    BridgeConfig::from_vars(|k| v.get(k).cloned()).expect("fixture config")
}

/// A body stream that records whether anyone polled it.
fn watched_body(declared_len: Option<u64>, chunks: Vec<Vec<u8>>, polled: Rc<Cell<u32>>) -> Body {
    let s = stream::iter(chunks).map(move |c| {
        polled.set(polled.get() + 1);
        Ok::<_, BridgeError>(c)
    });
    Body::Stream {
        declared_len,
        stream: Box::pin(s),
    }
}

fn request(method: Method, target: &str, headers: &[(&str, &str)], body: Body) -> S3Request {
    S3Request {
        method,
        raw_target: target.to_string(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        body,
    }
}

const SIGV4: &str = "AWS4-HMAC-SHA256 Credential=AKVLEXAMPLEEXAMPLE00/20261113/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=00";

fn check(req: &S3Request, cfg: &BridgeConfig, https: bool) -> Result<(), IngressError> {
    let route = classify(&req.method, &req.raw_target);
    precheck(&route, req, cfg, https)
}

// ---------------------------------------------------------------------------
// Raw target
// ---------------------------------------------------------------------------

/// The measured workers.dev table: what `req.inner().url()` delivered for
/// each target sent. `origin_form` must return the path and query byte for
/// byte (no dot-segment removal, no `//` collapse, no decoding, no case
/// change of escapes, query untouched).
#[test]
fn raw_target_vectors() {
    let table: &[(&str, &str)] = &[
        ("/raw/b/a/../k", "/raw/b/a/../k"),
        ("/raw/b/a/%2E%2E/k", "/raw/b/a/%2E%2E/k"),
        ("/raw/b/a/%2e%2e/k", "/raw/b/a/%2e%2e/k"),
        ("/raw/b/a/./k", "/raw/b/a/./k"),
        ("/raw/b/a/%2E/k", "/raw/b/a/%2E/k"),
        ("/raw/b/x%2Fy", "/raw/b/x%2Fy"),
        ("/raw/b/a+b%20c", "/raw/b/a+b%20c"),
        ("/raw/b//double", "/raw/b//double"),
        ("/raw/b/%E2%82%AC", "/raw/b/%E2%82%AC"),
        // Raw UTF-8 `€` arrives percent-encoded in lowercase hex.
        ("/raw/b/€", "/raw/b/%e2%82%ac"),
        ("/raw/b/%41%7e", "/raw/b/%41%7e"),
        ("/raw/b/a\\b", "/raw/b/a\\b"),
        ("/raw/b/a%5Cb", "/raw/b/a%5Cb"),
        ("/raw/b/a;b,c$d", "/raw/b/a;b,c$d"),
        ("/raw/b/sp%20ace%3A%40%21", "/raw/b/sp%20ace%3A%40%21"),
        ("/raw/b/k?x=a%2Bb&y=a+b", "/raw/b/k?x=a%2Bb&y=a+b"),
        ("/raw/b/k?uploads", "/raw/b/k?uploads"),
        ("/raw/b/k?x=a%2fb&z=%7E~", "/raw/b/k?x=a%2fb&z=%7E~"),
        ("/raw/b/k?a=%20&b=c%3Dd&&e", "/raw/b/k?a=%20&b=c%3Dd&&e"),
    ];
    for (sent, inner_url_target) in table {
        let url = format!("{HOST}{inner_url_target}");
        assert_eq!(
            origin_form(&url),
            Ok(*inner_url_target),
            "sent {sent:?}, runtime url {url:?}"
        );
    }
    // Other URL shapes the runtime can produce.
    assert_eq!(origin_form("http://127.0.0.1:8798/b/k?x"), Ok("/b/k?x"));
    assert_eq!(origin_form("https://h/"), Ok("/"));
    assert_eq!(
        origin_form("https://h:443/?list-type=2"),
        Ok("/?list-type=2")
    );
}

/// `%00` is refused by the edge; the parser still refuses raw NUL, other
/// controls, space, DEL, raw non-ASCII, fragments and non-absolute input.
#[test]
fn origin_form_refuses_malformed_urls() {
    for bad in [
        "https://h/b/a\0b",
        "https://h/b/a\rb",
        "https://h/b/a\nb",
        "https://h/b/a\tb",
        "https://h/b/a b",
        "https://h/b/a\x7fb",
        "https://h/b/€",
        "https://h/b/k#frag",
        "/b/k",
        "b/k",
        "",
        "https://",
        "https:///b/k",
        "https://h",
        "https://h?x",
        "ht tp://h/b",
    ] {
        assert_eq!(
            origin_form(bad),
            Err(IngressError::InvalidTarget),
            "{bad:?}"
        );
    }
    // Literal `%00` text is three printable bytes; the edge rejects it
    // before the Worker runs, and the key parser refuses the decoded NUL.
    assert_eq!(origin_form("https://h/b/a%00b"), Ok("/b/a%00b"));
}

#[test]
fn https_comes_from_the_runtime_scheme() {
    assert!(ingress::is_https("https://h/b"));
    assert!(ingress::is_https("HTTPS://h/b"));
    assert!(!ingress::is_https("http://h/b"));
    assert!(!ingress::is_https("http"));
    // Never panics on a multi-byte character across byte 8.
    assert!(!ingress::is_https("https:/€/h"));
    assert!(!ingress::is_https("httpsé://h/"));
}

// ---------------------------------------------------------------------------
// Headers-only precheck
// ---------------------------------------------------------------------------

#[test]
fn declared_length_is_strict() {
    let h = |v: &str| vec![("content-length".to_string(), v.to_string())];
    assert_eq!(declared_length(&[]), Ok(None));
    assert_eq!(declared_length(&h("0")), Ok(Some(0)));
    assert_eq!(declared_length(&h("16777216")), Ok(Some(16_777_216)));
    for bad in [
        "",
        "-1",
        "+5",
        "5, 5",
        "5,5",
        "0x10",
        "1e3",
        "18446744073709551616",
        "123456789012345678901",
    ] {
        assert_eq!(
            declared_length(&h(bad)),
            Err(IngressError::InvalidContentLength),
            "{bad:?}"
        );
    }
    let twice = vec![
        ("content-length".to_string(), "5".to_string()),
        ("content-length".to_string(), "5".to_string()),
    ];
    assert_eq!(
        declared_length(&twice),
        Err(IngressError::InvalidContentLength)
    );
}

#[test]
fn unauthenticated_body_never_read() {
    let cfg = cfg(true);
    let polled = Rc::new(Cell::new(0));
    let req = request(
        Method::Put,
        "/bucket/key",
        &[("content-length", "4")],
        watched_body(Some(4), vec![b"abcd".to_vec()], polled.clone()),
    );
    let err = check(&req, &cfg, true).unwrap_err();
    assert_eq!(err, IngressError::AccessDenied);
    let resp = err.response();
    assert_eq!(resp.status, 403);
    assert_eq!(polled.get(), 0, "body must not be read");

    // Every unsigned S3 shape is AccessDenied, not NotImplemented.
    for (m, t) in [
        (Method::Get, "/"),
        (Method::Get, "/bucket"),
        (Method::Get, "/bucket/key"),
        (Method::Head, "/bucket/key"),
        (Method::Delete, "/bucket/key"),
        (Method::Post, "/bucket/key?uploads"),
        (Method::Get, "/bucket/key?acl"),
    ] {
        let req = request(m.clone(), t, &[], Body::Empty);
        assert_eq!(
            check(&req, &cfg, true),
            Err(IngressError::AccessDenied),
            "{m:?} {t}"
        );
    }

    // A credential (header or presigned query) passes the presence gate;
    // the handler verifies it.
    let signed = request(
        Method::Get,
        "/bucket/key",
        &[("authorization", SIGV4)],
        Body::Empty,
    );
    assert_eq!(check(&signed, &cfg, true), Ok(()));
    let presigned = request(
        Method::Get,
        "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=00",
        &[],
        Body::Empty,
    );
    assert_eq!(check(&presigned, &cfg, true), Ok(()));
    // Names are matched decoded, as the SigV4 target parser reads them.
    let encoded = request(
        Method::Get,
        "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signatur%65=00",
        &[],
        Body::Empty,
    );
    assert_eq!(check(&encoded, &cfg, true), Ok(()));
    let lookalike = request(
        Method::Get,
        "/bucket/key?x-amz-signature=00&X-Amz-Signature-x=1",
        &[],
        Body::Empty,
    );
    assert_eq!(
        check(&lookalike, &cfg, true),
        Err(IngressError::AccessDenied)
    );
}

#[test]
fn a_raised_put_limit_covers_parts_and_leaves_every_other_body_at_one_extent() {
    const PUT: u64 = 99 * 1024 * 1024;
    let mut v = vars(true);
    v.insert("MAX_PUT_BYTES".into(), PUT.to_string());
    let cfg = BridgeConfig::from_vars(|k| v.get(k).cloned()).expect("fixture config");
    assert_eq!((cfg.max_put_bytes, cfg.max_extent_bytes), (PUT, MAX));
    let decide = |method: Method, target: &str, len: u64, extra: &[(&str, &str)]| {
        let len = len.to_string();
        let mut headers = vec![("authorization", SIGV4), ("content-length", len.as_str())];
        headers.extend(extra.iter().copied());
        check(&request(method, target, &headers, Body::Empty), &cfg, true)
    };
    let too_large = Err(IngressError::EntityTooLarge);

    // PutObject and UploadPart, and nothing else, take up to the raised
    // limit.
    let part = "/bucket/key?partNumber=1&uploadId=u";
    let chunked = |target: &str, decoded: u64| {
        let decoded = decoded.to_string();
        let headers = [
            ("authorization", SIGV4),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", decoded.as_str()),
        ];
        let req = request(Method::Put, target, &headers, Body::Empty);
        check(&req, &cfg, true)
    };
    for (target, oversized) in [
        ("/bucket/key", too_large),
        (part, Err(IngressError::UploadPartTooLarge(PUT))),
    ] {
        assert_eq!(decide(Method::Put, target, PUT, &[]), Ok(()), "{target}");
        assert_eq!(decide(Method::Put, target, PUT + 1, &[]), oversized);
        assert_eq!(chunked(target, PUT), Ok(()), "{target}");
        assert_eq!(chunked(target, PUT + 1), oversized, "{target}");
    }

    // A copy that declares a length, and a body of any other operation,
    // stay at one extent.
    let copy = [("x-amz-copy-source", "/bucket/src")];
    assert_eq!(
        decide(Method::Put, "/bucket/key", MAX + 1, &copy),
        too_large
    );
    assert_eq!(decide(Method::Put, part, MAX + 1, &copy), too_large);
    assert_eq!(
        decide(Method::Post, "/bucket/key?uploadId=u", MAX + 1, &[]),
        too_large
    );
    assert_eq!(
        decide(Method::Post, "/bucket?delete", MAX + 1, &[]),
        too_large
    );
}

#[test]
fn oversized_declared_length_rejected_unread() {
    let cfg = cfg(true);
    let over = (MAX + 1).to_string();
    for (method, target, expected) in [
        (Method::Put, "/bucket/key", IngressError::EntityTooLarge),
        (
            Method::Put,
            "/bucket/key?partNumber=1&uploadId=u",
            IngressError::UploadPartTooLarge(MAX),
        ),
        (
            Method::Post,
            "/bucket/key?uploadId=u",
            IngressError::EntityTooLarge,
        ),
    ] {
        let polled = Rc::new(Cell::new(0));
        let req = request(
            method.clone(),
            target,
            &[("authorization", SIGV4), ("content-length", &over)],
            watched_body(Some(MAX + 1), vec![vec![0; 8]], polled.clone()),
        );
        let err = check(&req, &cfg, true).unwrap_err();
        assert_eq!(err, expected, "{method:?} {target}");
        let response = err.response();
        assert_eq!(response.status, 400);
        if err == IngressError::UploadPartTooLarge(MAX) {
            let velmora_bridge::RespBody::Bytes(body) = response.body else {
                panic!("S3 error response must contain XML");
            };
            let xml = std::str::from_utf8(&body).unwrap();
            assert!(xml.contains("<Code>EntityTooLarge</Code>"));
            assert!(xml.contains(&format!(
                "<Message>UploadPart accepts up to {MAX} decoded bytes per part. Use smaller parts.</Message>"
            )));
        }
        assert_eq!(polled.get(), 0, "body must not be read");
    }

    // At the cap is fine.
    let at = MAX.to_string();
    let req = request(
        Method::Put,
        "/bucket/key",
        &[("authorization", SIGV4), ("content-length", &at)],
        Body::Empty,
    );
    assert_eq!(check(&req, &cfg, true), Ok(()));
}

#[test]
fn aws_chunked_uploads_are_capped_by_the_decoded_length() {
    let cfg = cfg(true);
    let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    let max = MAX.to_string();
    let over = (MAX + 1).to_string();
    let encoded = (MAX + 4096).to_string();
    // Decoded at the cap, encoded above it or absent: accepted.
    for pairs in [
        vec![
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", max.as_str()),
        ],
        vec![
            ("content-encoding", "gzip, aws-chunked"),
            ("x-amz-decoded-content-length", max.as_str()),
            ("content-length", encoded.as_str()),
        ],
    ] {
        let lengths = ingress::upload_lengths(&h(&pairs), MAX).unwrap();
        assert_eq!(lengths.decoded, MAX);
        let mut all = vec![("authorization", SIGV4)];
        all.extend(pairs.iter().copied());
        let req = request(Method::Put, "/bucket/key", &all, Body::Empty);
        assert_eq!(check(&req, &cfg, true), Ok(()), "{pairs:?}");
    }
    for (pairs, err) in [
        (
            vec![
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", over.as_str()),
            ],
            IngressError::EntityTooLarge,
        ),
        (
            vec![
                ("content-encoding", "aws-chunked"),
                ("content-length", "10"),
            ],
            IngressError::MissingContentLength,
        ),
        (
            vec![
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "11"),
                ("content-length", "10"),
            ],
            IngressError::InvalidContentLength,
        ),
        (
            vec![
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "+1"),
            ],
            IngressError::InvalidContentLength,
        ),
        // Without aws-chunked the decoded-length header does not count.
        (
            vec![("x-amz-decoded-content-length", "10")],
            IngressError::MissingContentLength,
        ),
    ] {
        assert_eq!(
            ingress::upload_lengths(&h(&pairs), MAX),
            Err(err),
            "{pairs:?}"
        );
        let mut all = vec![("authorization", SIGV4)];
        all.extend(pairs.iter().copied());
        let req = request(
            Method::Put,
            "/bucket/key?partNumber=1&uploadId=u",
            &all,
            Body::Empty,
        );
        let part_error = match err {
            IngressError::EntityTooLarge => IngressError::UploadPartTooLarge(MAX),
            error => error,
        };
        assert_eq!(check(&req, &cfg, true), Err(part_error), "{pairs:?}");
    }
}

/// A copy names its source in a header and sends no body, so it passes
/// without a declared length. One that declares a body is the handler's
/// to refuse; a declared body over the cap is still refused here.
#[test]
fn a_copy_needs_no_declared_length() {
    let cfg = cfg(false);
    for target in ["/bucket/key", "/bucket/key?partNumber=1&uploadId=u"] {
        let plain = request(
            Method::Put,
            target,
            &[("authorization", SIGV4)],
            Body::Empty,
        );
        assert_eq!(
            check(&plain, &cfg, true),
            Err(IngressError::MissingContentLength)
        );
        let copy = [
            ("authorization", SIGV4),
            ("x-amz-copy-source", "/bucket/src"),
        ];
        let req = request(Method::Put, target, &copy, Body::Empty);
        assert_eq!(check(&req, &cfg, true), Ok(()), "{target}");
        let mut over = copy.to_vec();
        let len = (cfg.max_extent_bytes + 1).to_string();
        over.push(("content-length", &len));
        let req = request(Method::Put, target, &over, Body::Empty);
        assert_eq!(
            check(&req, &cfg, true),
            Err(IngressError::EntityTooLarge),
            "{target}"
        );
    }
}

#[test]
fn upload_without_content_length_is_411() {
    let cfg = cfg(true);
    for target in ["/bucket/key", "/bucket/key?partNumber=1&uploadId=u"] {
        let polled = Rc::new(Cell::new(0));
        let req = request(
            Method::Put,
            target,
            &[("authorization", SIGV4)],
            watched_body(None, vec![vec![0; 8]], polled.clone()),
        );
        let err = check(&req, &cfg, true).unwrap_err();
        assert_eq!(err, IngressError::MissingContentLength, "{target}");
        assert_eq!(err.response().status, 411);
        assert_eq!(polled.get(), 0);
    }
    // A merged duplicate is refused rather than guessed.
    let req = request(
        Method::Put,
        "/bucket/key",
        &[("authorization", SIGV4), ("content-length", "4, 4")],
        Body::Empty,
    );
    assert_eq!(
        check(&req, &cfg, true),
        Err(IngressError::InvalidContentLength)
    );
}

#[test]
fn admin_requires_the_bearer() {
    let cfg = cfg(true);
    let admin = |headers: &[(&str, &str)]| {
        let req = request(Method::Get, "/_admin/status", headers, Body::Empty);
        assert!(matches!(
            classify(&req.method, &req.raw_target),
            Route::Admin { .. }
        ));
        check(&req, &cfg, true)
    };
    let missing = admin(&[]).unwrap_err();
    assert_eq!(missing, IngressError::AdminUnauthenticated);
    let resp = missing.response();
    assert_eq!(resp.status, 401);
    assert!(resp
        .headers
        .iter()
        .any(|(n, v)| n == "www-authenticate" && v == "Bearer"));

    assert_eq!(
        admin(&[("authorization", "Bearer ")]),
        Err(IngressError::AdminUnauthenticated)
    );
    assert_eq!(
        admin(&[("authorization", SIGV4)]),
        Err(IngressError::AdminUnauthenticated)
    );
    let wrong = format!("Bearer {}x", ADMIN);
    assert_eq!(
        admin(&[("authorization", &wrong)]),
        Err(IngressError::AdminForbidden)
    );
    assert_eq!(
        admin(&[("authorization", "Bearer admin-token-fixture")]),
        Err(IngressError::AdminForbidden)
    );
    assert_eq!(IngressError::AdminForbidden.response().status, 403);
    let right = format!("Bearer {ADMIN}");
    assert_eq!(admin(&[("authorization", &right)]), Ok(()));
    let right_lower = format!("bearer {ADMIN}");
    assert_eq!(admin(&[("authorization", &right_lower)]), Ok(()));
}

#[test]
fn plain_http_needs_dev_trust() {
    let req = request(
        Method::Get,
        "/bucket/key",
        &[("authorization", SIGV4)],
        Body::Empty,
    );
    assert_eq!(
        check(&req, &cfg(false), false),
        Err(IngressError::InsecureTransport)
    );
    assert_eq!(check(&req, &cfg(false), true), Ok(()));
    assert_eq!(check(&req, &cfg(true), false), Ok(()));
    // Admin too.
    let right = format!("Bearer {ADMIN}");
    let admin = request(
        Method::Get,
        "/_admin/status",
        &[("authorization", &right)],
        Body::Empty,
    );
    assert_eq!(
        check(&admin, &cfg(false), false),
        Err(IngressError::InsecureTransport)
    );
}

#[test]
fn error_responses_never_echo_request_data() {
    for e in [
        IngressError::InvalidTarget,
        IngressError::InsecureTransport,
        IngressError::AccessDenied,
        IngressError::AdminUnauthenticated,
        IngressError::AdminForbidden,
        IngressError::InvalidContentLength,
        IngressError::MissingContentLength,
        IngressError::EntityTooLarge,
        IngressError::IncompleteBody,
        IngressError::SlowDown,
        IngressError::Internal,
    ] {
        let resp = e.response();
        assert_eq!(resp.status, e.status());
        let velmora_bridge::RespBody::Bytes(body) = resp.body else {
            panic!("xml body");
        };
        let body = String::from_utf8(body).unwrap();
        assert!(
            body.contains(&format!("<Code>{}</Code>", e.code())),
            "{body}"
        );
    }
    let slow = IngressError::SlowDown.response();
    assert_eq!(slow.status, 503);
    assert!(slow.headers.iter().any(|(n, _)| n == "retry-after"));
}

// ---------------------------------------------------------------------------
// Counted read
// ---------------------------------------------------------------------------

fn charge_for(budget: &ByteBudget, len: u64) -> Charge {
    budget.try_charge(len * 2).expect("fits")
}

#[tokio::test]
async fn read_capped_reads_exactly_the_declared_length() {
    let budget = ByteBudget::new(1 << 20);
    let charge = charge_for(&budget, 10);
    let polled = Rc::new(Cell::new(0));
    let body = watched_body(
        Some(10),
        vec![b"0123".to_vec(), vec![], b"456789".to_vec()],
        polled,
    );
    assert_eq!(
        read_capped(body, 10, &charge).await.unwrap(),
        b"0123456789".to_vec()
    );
    assert_eq!(read_capped(Body::Empty, 0, &charge).await.unwrap(), b"");
    let empty_stream = watched_body(Some(0), vec![], Rc::new(Cell::new(0)));
    assert_eq!(read_capped(empty_stream, 0, &charge).await.unwrap(), b"");
}

/// The cap holds whatever the header (or its absence) says: the read stops
/// at the first byte past `declared_len`, and the surplus is not kept.
#[tokio::test]
async fn read_capped_enforces_the_cap_with_and_without_content_length() {
    let budget = ByteBudget::new(1 << 20);
    let charge = charge_for(&budget, 8);
    for header in [Some(8), None, Some(4), Some(1 << 30)] {
        // Long: an endless stream is cut on the chunk that crosses the cap.
        let polled = Rc::new(Cell::new(0u32));
        let p = polled.clone();
        let endless = stream::repeat_with(move || {
            p.set(p.get() + 1);
            Ok::<_, BridgeError>(vec![7u8; 3])
        });
        let body = Body::Stream {
            declared_len: header,
            stream: Box::pin(endless),
        };
        assert_eq!(
            read_capped(body, 8, &charge).await,
            Err(IngressError::EntityTooLarge),
            "header {header:?}"
        );
        assert_eq!(polled.get(), 3, "stops at the chunk crossing the cap");

        // One byte over in a single chunk.
        let body = watched_body(header, vec![vec![1; 9]], Rc::new(Cell::new(0)));
        assert_eq!(
            read_capped(body, 8, &charge).await,
            Err(IngressError::EntityTooLarge)
        );

        // Short.
        let body = watched_body(header, vec![vec![1; 7]], Rc::new(Cell::new(0)));
        assert_eq!(
            read_capped(body, 8, &charge).await,
            Err(IngressError::IncompleteBody)
        );
    }
    assert_eq!(
        read_capped(Body::Empty, 8, &charge).await,
        Err(IngressError::IncompleteBody)
    );
}

#[tokio::test]
async fn read_capped_maps_stream_failure_and_needs_a_covering_charge() {
    let budget = ByteBudget::new(1 << 20);
    let charge = charge_for(&budget, 8);
    let failing = stream::iter(vec![
        Ok(vec![1u8; 4]),
        Err(BridgeError::Invalid("request body stream")),
    ]);
    let body = Body::Stream {
        declared_len: Some(8),
        stream: Box::pin(failing),
    };
    assert_eq!(
        read_capped(body, 8, &charge).await,
        Err(IngressError::IncompleteBody)
    );

    // A charge smaller than the body is a caller bug: refuse, read nothing.
    let small = budget.try_charge(4).unwrap();
    let polled = Rc::new(Cell::new(0));
    let body = watched_body(Some(8), vec![vec![1; 8]], polled.clone());
    assert_eq!(
        read_capped(body, 8, &small).await,
        Err(IngressError::Internal)
    );
    assert_eq!(polled.get(), 0);
}

// ---------------------------------------------------------------------------
// Byte budget
// ---------------------------------------------------------------------------

#[tokio::test]
async fn byte_budget_caps_inflight() {
    const MIB: u64 = 1024 * 1024;
    let budget = ByteBudget::new(48 * MIB);
    // Three 8 MiB parts (2 x 8 MiB each) fill it.
    let a = budget.charge_body(8 * MIB).await.unwrap();
    let b = budget.charge_body(8 * MIB).await.unwrap();
    let c = budget.charge_body(8 * MIB).await.unwrap();
    assert_eq!(budget.in_use(), 48 * MIB);
    // A fourth is refused without waiting (no sleeper): 503 SlowDown.
    let err = budget.charge_body(8 * MIB).await.unwrap_err();
    assert_eq!(err, IngressError::SlowDown);
    assert_eq!(err.response().status, 503);
    assert!(budget.try_charge(1).is_none());
    assert_eq!(budget.in_use(), 48 * MIB);
    drop((a, b, c));
    // One 16 MiB plus one 8 MiB body also fits.
    let big = budget.charge_body(16 * MIB).await.unwrap();
    let part = budget.charge_body(8 * MIB).await.unwrap();
    assert_eq!(budget.in_use(), 48 * MIB);
    assert_eq!(budget.peak(), 48 * MIB);
    drop((big, part));
    // A charge over the whole capacity can never fit.
    assert_eq!(
        budget.charge(48 * MIB + 1).await.unwrap_err(),
        IngressError::SlowDown
    );
    assert!(budget.try_charge(u64::MAX).is_none());
}

/// Requests charge against the capacity, jobs against the job capacity,
/// and a charge fits while the two shares sum to at most one.
#[tokio::test]
async fn byte_budget_weighs_requests_and_jobs() {
    const MIB: u64 = 1024 * 1024;
    let budget = ByteBudget::new(48 * MIB).with_job_capacity(72 * MIB);
    assert_eq!(
        (budget.capacity(), budget.job_capacity()),
        (48 * MIB, 72 * MIB)
    );

    // Jobs alone: three 22 MiB jobs and a 2 MiB job fit, a fourth 22 MiB
    // job does not; the limit is 72 MiB exactly.
    let jobs: Vec<_> = (0..3)
        .map(|_| budget.try_charge_job(22 * MIB).unwrap())
        .collect();
    let small = budget.try_charge_job(2 * MIB).unwrap();
    assert!(budget.try_charge_job(22 * MIB).is_none());
    let rest = budget.try_charge_job(4 * MIB).unwrap();
    assert_eq!(budget.in_use(), 72 * MIB);
    assert!(budget.try_charge_job(1).is_none());
    // No request fits beside a full job limit.
    assert!(budget.try_charge(1).is_none());
    assert_eq!(
        budget.charge_job(1).await.unwrap_err(),
        IngressError::SlowDown
    );
    drop((jobs, small, rest));
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.peak(), 72 * MIB);

    // Requests alone keep the capacity: 48 MiB and not a byte more.
    let requests = budget.charge_body(24 * MIB).await.unwrap();
    assert!(budget.try_charge(1).is_none());
    // No job fits beside a full capacity.
    assert!(budget.try_charge_job(1).is_none());
    drop(requests);

    // A mix: a request byte weighs 1.5 job bytes. 16 MiB of requests
    // (a third of the capacity) leave jobs two thirds of theirs, 48 MiB.
    let request = budget.try_charge(16 * MIB).unwrap();
    let jobs = budget.try_charge_job(48 * MIB).unwrap();
    assert!(budget.try_charge_job(1).is_none());
    assert!(budget.try_charge(1).is_none());
    assert_eq!(budget.in_use(), 64 * MIB);
    // One job fewer leaves room for 2/3 as many request bytes.
    drop(jobs);
    let jobs = budget.try_charge_job(24 * MIB).unwrap();
    let more = budget.try_charge(16 * MIB).unwrap();
    assert!(budget.try_charge(1).is_none());
    assert!(budget.try_charge_job(1).is_none());

    // One charge that took over another gives both kinds back.
    let mut request = request;
    request.absorb(jobs);
    assert_eq!(request.bytes(), 40 * MIB);
    drop((request, more));
    assert_eq!(budget.in_use(), 0);

    // A charge over its own limit can never fit and fails at once.
    assert_eq!(
        budget.charge(48 * MIB + 1).await.unwrap_err(),
        IngressError::SlowDown
    );
    assert_eq!(
        budget.charge_job(72 * MIB + 1).await.unwrap_err(),
        IngressError::SlowDown
    );
    assert!(budget.try_charge_job(u64::MAX).is_none());
    assert!(budget.charge_job(72 * MIB).await.is_ok());

    // Without a job capacity the two kinds share the one limit, and a
    // job capacity under the capacity is raised to it.
    for budget in [
        ByteBudget::new(48 * MIB),
        ByteBudget::new(48 * MIB).with_job_capacity(MIB),
    ] {
        assert_eq!(budget.job_capacity(), 48 * MIB);
        let job = budget.try_charge_job(40 * MIB).unwrap();
        let request = budget.try_charge(8 * MIB).unwrap();
        assert!(budget.try_charge(1).is_none());
        assert!(budget.try_charge_job(1).is_none());
        drop((job, request));
    }
}

/// With the job limit above 1.5 times the request limit (90 MiB beside
/// 48 MiB, as shipped), a request byte weighs more than the 1.5 bytes a
/// request holds, so whatever the mix, 1.5 times what requests charge
/// plus what jobs charge stays within the job limit, and requests alone
/// still stop at their own limit.
#[test]
fn byte_budget_above_three_halves_bounds_every_mix() {
    const MIB: u64 = 1024 * 1024;
    let request_capacity = 48 * MIB;
    let job_capacity = 90 * MIB;
    let budget = ByteBudget::new(request_capacity).with_job_capacity(job_capacity);
    // Requests alone: 48 MiB.
    let all = budget.try_charge(request_capacity).unwrap();
    assert!(budget.try_charge(1).is_none());
    drop(all);
    // Jobs alone: 90 MiB.
    let all = budget.try_charge_job(job_capacity).unwrap();
    assert!(budget.try_charge_job(1).is_none());
    drop(all);
    // Include a one-byte request to exercise rounding down job room.
    for requests in (0..=request_capacity).step_by(MIB as usize / 2).chain([1]) {
        let held = (requests > 0).then(|| budget.try_charge(requests).unwrap());
        // The most a job may charge beside them.
        let (mut lo, mut hi) = (0, job_capacity + 1);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            match budget.try_charge_job(mid) {
                Some(_) => lo = mid,
                None => hi = mid,
            }
        }
        // Jobs can use the remaining request share, rounded down to whole bytes.
        let expected = (request_capacity - requests) * job_capacity / request_capacity;
        assert_eq!(
            lo, expected,
            "{requests} B of requests left room for the wrong number of job bytes"
        );
        assert!(
            requests * 3 + lo * 2 <= job_capacity * 2,
            "{requests} B of requests and {lo} B of jobs"
        );
        drop(held);
        assert_eq!(budget.in_use(), 0);
    }

    let _requests = budget.try_charge(24 * MIB).unwrap();
    assert!(budget.try_charge_job(45 * MIB).is_some());
}

#[tokio::test]
async fn byte_budget_releases_on_drop() {
    let budget = ByteBudget::new(100);
    {
        let _a = budget.try_charge(60).unwrap();
        assert_eq!(budget.in_use(), 60);
        assert!(budget.try_charge(41).is_none());
        let b = budget.try_charge(40).unwrap();
        assert_eq!(b.bytes(), 40);
        assert_eq!(budget.in_use(), 100);
    }
    assert_eq!(budget.in_use(), 0);
    assert_eq!(budget.peak(), 100);

    // Released on an early return / error path too.
    async fn fails_after_charging(budget: &ByteBudget) -> Result<(), IngressError> {
        let charge = budget.charge(50).await?;
        let body = watched_body(Some(10), vec![vec![0; 3]], Rc::new(Cell::new(0)));
        read_capped(body, 10, &charge).await?;
        Ok(())
    }
    assert_eq!(
        fails_after_charging(&budget).await,
        Err(IngressError::IncompleteBody)
    );
    assert_eq!(budget.in_use(), 0);
}

/// Sleeper that records each wait and runs a hook (no real time passes).
fn fake_sleeper(calls: Rc<Cell<u32>>, on_sleep: Rc<dyn Fn(u32)>) -> Sleeper {
    Rc::new(move |ms| {
        assert_eq!(ms, CHARGE_POLL_MS);
        calls.set(calls.get() + 1);
        on_sleep(calls.get());
        Box::pin(async {})
    })
}

#[tokio::test]
async fn byte_budget_waits_then_slows_down() {
    let calls = Rc::new(Cell::new(0));
    let budget = ByteBudget::new(100).with_sleeper(fake_sleeper(calls.clone(), Rc::new(|_| {})));
    let _held = budget.try_charge(100).unwrap();
    assert_eq!(budget.charge(1).await.unwrap_err(), IngressError::SlowDown);
    assert_eq!(calls.get(), CHARGE_WAIT_MS / CHARGE_POLL_MS);
}

#[tokio::test]
async fn byte_budget_waiter_gets_released_bytes() {
    let held: Rc<RefCell<Option<Charge>>> = Rc::new(RefCell::new(None));
    let calls = Rc::new(Cell::new(0));
    let h = held.clone();
    let budget = ByteBudget::new(100).with_sleeper(fake_sleeper(
        calls.clone(),
        Rc::new(move |n| {
            if n == 3 {
                h.borrow_mut().take();
            }
        }),
    ));
    *held.borrow_mut() = Some(budget.try_charge(80).unwrap());
    let c = budget.charge(50).await.unwrap();
    assert_eq!(calls.get(), 3);
    assert_eq!(budget.in_use(), 50);
    drop(c);
    assert_eq!(budget.in_use(), 0);
}

/// Sleeper whose wait is one turn of the executor.
fn turn_sleeper() -> Sleeper {
    Rc::new(|_| Box::pin(tokio::task::yield_now()))
}

/// A charge that takes its turn is not served while one that waited
/// before it, and that only its request keeps out, is not: even when it
/// would fit. A request that charges again and again cannot keep taking
/// the room a waiting request needs. A plain charge is not held back.
#[tokio::test]
async fn a_charge_in_turn_is_served_after_those_that_waited_before_it() {
    let budget = ByteBudget::new(100).with_sleeper(turn_sleeper());
    let request = budget.for_request();
    let held = RefCell::new(Some(request.try_charge(60).unwrap()));
    assert!(request.try_charge_in_turn(40).is_some(), "nobody waits");
    let order = RefCell::new(Vec::new());
    let first = async {
        let charge = budget.charge(70).await.unwrap();
        order.borrow_mut().push("first");
        tokio::task::yield_now().await;
        drop(charge);
    };
    let second = async {
        // The first one is waiting by now.
        tokio::task::yield_now().await;
        assert!(request.try_charge_in_turn(40).is_none(), "someone waits");
        assert!(budget.try_charge(40).is_some(), "a plain charge fits");
        let charge = request.charge_in_turn(40).await.unwrap();
        order.borrow_mut().push("second");
        charge
    };
    let release = async {
        for _ in 0..5 {
            assert!(order.borrow().is_empty(), "40 fit all along");
            tokio::task::yield_now().await;
        }
        held.borrow_mut().take();
    };
    let ((), b, ()) = futures_util::future::join3(first, second, release).await;
    assert_eq!(*order.borrow(), ["first", "second"]);
    assert_eq!(budget.in_use(), 40);
    drop(b);
    assert!(request.try_charge_in_turn(100).is_some(), "nobody waits");
}

/// A charge in turn is held back only by a waiting charge that its
/// request alone keeps out. One that others keep out is not waited
/// for, nor one that fits beside the request: a small read goes on
/// while a large upload waits. What the request holds already is
/// weighed with the charge.
#[tokio::test]
async fn a_charge_in_turn_is_not_held_back_by_one_it_does_not_keep_out() {
    use futures_util::FutureExt;
    let budget = ByteBudget::new(100).with_sleeper(turn_sleeper());
    let request = budget.for_request();
    let other = budget.try_charge(60).unwrap();
    let mut waiting = Box::pin(budget.charge(80));
    assert!(waiting.as_mut().now_or_never().is_none());
    // The other one keeps it out, whatever this request does.
    assert!(request.try_charge_in_turn(40).is_some(), "not in its way");
    let free = request.charge_in_turn(40).now_or_never();
    assert!(free.is_some_and(|c| c.is_ok()), "served at once");
    drop(other);
    // Now 80 and 20 fit together, and no more.
    assert!(request.try_charge_in_turn(20).is_some(), "leaves room");
    assert!(request.try_charge_in_turn(21).is_none(), "leaves none");
    let small = request.charge_in_turn(20).now_or_never();
    assert!(small.is_some_and(|c| c.is_ok()), "served at once");

    // A request that holds 15 already keeps the waiting one out with
    // 10 more, and not once it holds nothing.
    let mut first = request.try_charge(10).unwrap();
    first.absorb(request.try_charge(5).unwrap());
    assert_eq!(first.bytes(), 15);
    assert!(request.try_charge_in_turn(10).is_none(), "holds 15");
    assert!(request.try_charge_in_turn(5).is_some(), "80 + 15 + 5");
    // So would another request: the waiting one has room beside the
    // 15, and none beside 10 more.
    assert!(budget.for_request().try_charge_in_turn(10).is_none());
    assert!(budget.for_request().try_charge_in_turn(5).is_some());
    drop(first);
    assert!(request.try_charge_in_turn(10).is_some(), "holds nothing");

    // A charge taken over by one of another request is counted there:
    // the others then hold 26 and keep the waiting one out themselves.
    let mut theirs = budget.for_request().try_charge(11).unwrap();
    let mine = request.try_charge(15).unwrap();
    assert!(request.try_charge_in_turn(20).is_none(), "holds 15");
    theirs.absorb(mine);
    assert_eq!(theirs.bytes(), 26);
    assert!(request.try_charge_in_turn(20).is_some(), "gave 15 away");
    drop(theirs);
    let served = waiting.await.unwrap();
    assert_eq!((served.bytes(), budget.in_use()), (80, 80));
}

/// A charge that is listed as waiting but is not polled any more holds
/// a charge in turn back for `TURN_WAIT_MS` and no longer.
#[tokio::test]
async fn a_charge_in_turn_waits_no_longer_than_its_turn() {
    use futures_util::FutureExt;
    // The first sleep never ends, the others end at once.
    let calls = Rc::new(Cell::new(0u32));
    let c = calls.clone();
    let budget = ByteBudget::new(100).with_sleeper(Rc::new(move |_| {
        c.set(c.get() + 1);
        match c.get() {
            1 => Box::pin(std::future::pending()),
            _ => Box::pin(async {}),
        }
    }));
    let request = budget.for_request();
    let held = request.try_charge(50).unwrap();
    // Polled once, then left: it stays listed.
    let mut stale = Box::pin(budget.charge(70));
    assert!(stale.as_mut().now_or_never().is_none());
    let before = calls.get();
    let charge = request.charge_in_turn(40).await.unwrap();
    assert_eq!(
        calls.get() - before,
        ingress::TURN_WAIT_MS / ingress::CHARGE_POLL_MS
    );
    assert_eq!(charge.bytes(), 40);
    drop((held, stale));
}

/// A charge that gave up waiting, or was dropped while it waited, holds
/// nobody back.
#[tokio::test]
async fn a_charge_that_no_longer_waits_holds_nobody_back() {
    use futures_util::FutureExt;
    let budget = ByteBudget::new(100).with_sleeper(turn_sleeper());
    let request = budget.for_request();
    let held = request.try_charge(60).unwrap();
    let mut waiting = Box::pin(budget.charge(90));
    assert!(waiting.as_mut().now_or_never().is_none());
    assert!(request.try_charge_in_turn(20).is_none(), "someone waits");
    drop(waiting);
    assert!(request.try_charge_in_turn(20).is_some(), "dropped");

    assert_eq!(budget.charge(90).await.unwrap_err(), IngressError::SlowDown);
    assert!(request.try_charge_in_turn(20).is_some(), "gave up");
    // One that takes its turn does not wait for itself.
    drop(held);
    let all = budget.try_charge(100).unwrap();
    let mut own = Box::pin(request.charge_in_turn(50));
    assert!(own.as_mut().now_or_never().is_none());
    drop(all);
    assert_eq!(own.await.unwrap().bytes(), 50);
}

// ---------------------------------------------------------------------------
// Log redaction
// ---------------------------------------------------------------------------

#[test]
fn log_redacts_credentials() {
    let presigned = "/photos/2026/a.jpg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKVLSECRETID0000000%2F20261113%2Fauto%2Fs3%2Faws4_request&X-Amz-Signature=deadbeefcafe&x-amz-security-token=tok";
    let line = ingress::log_line("GET", presigned, 200, "8f1c2a3b4c5d6e7f-AMS");
    assert!(
        line.starts_with("req method=GET bucket=photos key#="),
        "{line}"
    );
    assert!(
        line.ends_with("status=200 id=8f1c2a3b4c5d6e7f-AMS"),
        "{line}"
    );
    for leak in [
        "X-Amz",
        "AKVL",
        "deadbeef",
        "tok",
        "2026/a.jpg",
        "a.jpg",
        "Signature",
    ] {
        assert!(!line.contains(leak), "{leak} leaked: {line}");
    }
    // Same key, same hash; different key, different hash.
    let a = ingress::log_line("PUT", "/b/k1", 200, "-");
    assert_eq!(a, ingress::log_line("PUT", "/b/k1?x=1", 200, "-"));
    assert_ne!(a, ingress::log_line("PUT", "/b/k2", 200, "-"));

    // Hostile bucket, method or request id never reach the log verbatim.
    let line = ingress::log_line("G\nET", "/b%0A=evil/k", 403, "id\r\nx");
    assert_eq!(line, {
        let key = ingress::log_line("GET", "/b/k", 403, "-");
        let hash = key
            .split("key#=")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .to_string();
        format!("req method=- bucket=- key#={hash} status=403 id=-")
    });
    let admin = ingress::log_line("POST", "/_admin/keys", 201, "-");
    assert!(admin.contains("bucket=_admin"), "{admin}");
}

#[test]
fn a_server_error_line_names_what_failed_and_nothing_else() {
    use velmora_bridge::metrics::{FailureStage, RequestObservation};
    let mut observed = RequestObservation::default();
    observed.mark_error(
        FailureStage::Commit,
        &BridgeError::Sql("d1: overloaded".into()),
    );
    let target = "/photos/holiday/secret.jpg?X-Amz-Signature=abc";
    let line = ingress::log_line_with("PUT", target, 500, "ray-1", Some(&observed));
    assert!(
        line.ends_with(" status=500 id=ray-1 stage=commit err=Sql code=d1_overloaded"),
        "{line}"
    );
    for leak in ["holiday", "secret", "Signature"] {
        assert!(!line.contains(leak), "{leak} leaked: {line}");
    }
    // An observed 5xx never logs an all-dash reason.
    assert!(
        !line.contains("stage=-") && !line.contains("err=-"),
        "{line}"
    );
    // A request that did not convert to a handler request: its 500 is
    // named, never left as dashes. Below 500 the line is as it was.
    let mut early = RequestObservation::default();
    early.mark_fault(
        FailureStage::Other,
        velmora_bridge::metrics::Fault::named("RequestConversion"),
    );
    let (_, line) = ingress::settled_log_line("GET", "-", "ray-1", false, 500, 500, &mut early);
    assert!(
        line.ends_with(" status=500 id=ray-1 stage=other err=RequestConversion code=-"),
        "{line}"
    );
    assert_eq!(
        ingress::log_line_with("PUT", target, 404, "ray-1", Some(&observed)),
        ingress::log_line("PUT", target, 404, "ray-1")
    );
}

// ---------------------------------------------------------------------------
// Config bound
// ---------------------------------------------------------------------------

#[test]
fn kek_active_is_bounded() {
    let key = base64::engine::general_purpose::STANDARD.encode([0x22u8; 32]);
    let mut v = vars(true);
    v.insert(
        "VELMORA_KEK_ACTIVE".into(),
        (MAX_KEK_VERSION + 1).to_string(),
    );
    v.insert(format!("VELMORA_KEK_{}", MAX_KEK_VERSION + 1), key.clone());
    assert_eq!(
        BridgeConfig::from_vars(|k| v.get(k).cloned()).unwrap_err(),
        ConfigError::Invalid("VELMORA_KEK_ACTIVE".into())
    );
    let probes = Cell::new(0u32);
    let err = KekRing::from_vars(u32::MAX, |_| {
        probes.set(probes.get() + 1);
        Some(key.clone())
    })
    .unwrap_err();
    assert_eq!(err, ConfigError::Invalid("VELMORA_KEK_ACTIVE".into()));
    assert_eq!(probes.get(), 0, "no lookups for an out-of-range version");

    // The highest allowed version loads.
    let mut v = vars(true);
    v.insert("VELMORA_KEK_ACTIVE".into(), MAX_KEK_VERSION.to_string());
    v.insert(format!("VELMORA_KEK_{MAX_KEK_VERSION}"), key.clone());
    let cfg = BridgeConfig::from_vars(|k| v.get(k).cloned()).unwrap();
    assert_eq!(cfg.kek_active, MAX_KEK_VERSION);
    let ring = KekRing::from_vars(cfg.kek_active, |k| v.get(k).cloned()).unwrap();
    use velmora_bridge::Kek as _;
    assert_eq!(ring.active().0, MAX_KEK_VERSION);
    assert!(ring.version(1).is_some());
}

#[test]
fn tls_provider_port_must_be_119_or_563() {
    let provider = |port: u16, tls: bool| {
        format!(
            r#"[{{"id":"p1","host":"nntp.invalid","port":{port},"tls":{tls},"user":"u","pass":"p","backbone":"bb1","post":true,"read":true,"max_conns":2}}]"#
        )
    };
    let load = |providers: String| {
        let mut v = vars(true);
        v.insert("NNTP_PROVIDERS".into(), providers);
        BridgeConfig::from_vars(|k| v.get(k).cloned())
    };
    assert_eq!(velmora_bridge::config::TLS_PORTS, [119, 563]);
    for port in [119, 563] {
        assert!(load(provider(port, true)).is_ok(), "tls port {port}");
    }
    for port in [1, 443, 562, 564, 8563, 11119, 65535] {
        assert_eq!(
            load(provider(port, true)).unwrap_err(),
            ConfigError::Invalid("NNTP_PROVIDERS".into()),
            "tls port {port}"
        );
    }
    // Plaintext (dev only) is not bound by the TLS policy.
    assert!(load(provider(11119, false)).is_ok());
}

/// DeleteObjects carries a control document with a limit of its own: the
/// extent limit does not apply to it, in either direction.
#[test]
fn a_delete_objects_body_has_its_own_limit() {
    let mut cfg = cfg(false);
    let post = |len: Option<u64>| {
        let len = len.map(|n| n.to_string());
        let mut headers = vec![("authorization", SIGV4)];
        if let Some(len) = &len {
            headers.push(("content-length", len));
        }
        request(Method::Post, "/bucket?delete", &headers, Body::Empty)
    };
    for extent in [64 * 1024, 16 * 1024 * 1024] {
        cfg.max_extent_bytes = extent;
        cfg.max_put_bytes = extent;
        for len in [1, 65 * 1024, ingress::MAX_DELETE_BODY_BYTES] {
            assert_eq!(
                check(&post(Some(len)), &cfg, true),
                Ok(()),
                "{extent} {len}"
            );
        }
        assert_eq!(
            check(&post(Some(ingress::MAX_DELETE_BODY_BYTES + 1)), &cfg, true),
            Err(IngressError::EntityTooLarge),
            "{extent}"
        );
        assert_eq!(
            check(&post(None), &cfg, true),
            Err(IngressError::MissingContentLength),
            "{extent}"
        );
    }
}

/// A budget of nothing admits nothing, for requests and for jobs.
#[test]
fn an_empty_budget_takes_no_charge() {
    let budget = ByteBudget::new(0);
    assert!(budget.try_charge(1).is_none());
    assert!(budget.try_charge_job(1).is_none());
    let jobs_only = ByteBudget::new(0).with_job_capacity(1024);
    assert!(jobs_only.try_charge(1).is_none());
    assert!(jobs_only.try_charge_job(1).is_none());
}

// ---------------------------------------------------------------------------
// The budget counts what waiting for room costs
// ---------------------------------------------------------------------------

/// A budget whose sleeps return at once and drop `held` at the
/// `release_at`-th sleep (never, for 0).
fn budget_that_frees(
    capacity: u64,
    held: &std::rc::Rc<std::cell::RefCell<Option<Charge>>>,
    release_at: u32,
) -> ByteBudget {
    let (held, slept) = (
        std::rc::Rc::clone(held),
        std::rc::Rc::new(std::cell::Cell::new(0u32)),
    );
    let sleeper: Sleeper = std::rc::Rc::new(move |_ms| {
        slept.set(slept.get() + 1);
        if slept.get() == release_at {
            held.borrow_mut().take();
        }
        Box::pin(async {})
    });
    ByteBudget::new(capacity).with_sleeper(sleeper)
}

#[tokio::test]
async fn the_budget_counts_waits_and_refusals_of_requests_and_jobs_apart() {
    use velmora_bridge::ingress::Pressure;
    let poll = u64::from(CHARGE_POLL_MS);
    let full_wait = u64::from(CHARGE_WAIT_MS);

    // Room at once: nothing is counted.
    let held = std::rc::Rc::new(std::cell::RefCell::new(None));
    let budget = budget_that_frees(10, &held, 3);
    let first = budget.charge(4).await.unwrap();
    assert_eq!(budget.pressure(), Pressure::default());

    // A request that waits three sleeps for a job to end, and is served.
    *held.borrow_mut() = Some(budget.try_charge_job(6).unwrap());
    let served = budget.charge(6).await.unwrap();
    assert_eq!(
        budget.pressure(),
        Pressure {
            request_waits: 1,
            request_wait_ms: 3 * poll,
            ..Pressure::default()
        }
    );

    // A job that waits the full time behind the requests, and is refused.
    assert_eq!(
        budget.charge_job(1).await.unwrap_err(),
        IngressError::SlowDown
    );
    // And a request likewise.
    assert_eq!(budget.charge(1).await.unwrap_err(), IngressError::SlowDown);
    // More than the whole budget is refused without a wait.
    assert_eq!(budget.charge(11).await.unwrap_err(), IngressError::SlowDown);
    assert_eq!(
        budget.pressure(),
        Pressure {
            request_waits: 2,
            request_wait_ms: 3 * poll + full_wait,
            request_refused: 1,
            job_waits: 1,
            job_wait_ms: full_wait,
            job_refused: 1,
            too_large: 1,
        }
    );
    // The total that was counted before says the same.
    assert_eq!(budget.refused(), 2);
    // Counting changed nothing of what is held.
    assert_eq!(budget.in_use(), 10);
    drop((first, served));
    assert_eq!(budget.in_use(), 0);
}

#[test]
fn the_settled_line_has_the_wire_status_and_its_reason() {
    use velmora_bridge::metrics::{FailureStage, RequestObservation};
    // The handler meant 200; HTTP conversion answered 500 instead.
    let mut observed = RequestObservation::default();
    let (counted, line) = ingress::settled_log_line(
        "GET",
        "/b/secret-key",
        "ray-1",
        false,
        200,
        500,
        &mut observed,
    );
    assert_eq!(counted, 500);
    assert!(
        line.ends_with(" status=500 id=ray-1 stage=other err=ResponseConversion code=-"),
        "{line}"
    );
    assert!(!line.contains("secret-key"), "{line}");

    // A 5xx the handler observed keeps its reason: never all dashes.
    let mut observed = RequestObservation::default();
    observed.mark_error(
        FailureStage::R2,
        &BridgeError::Blob("r2: put failed: internal (10001)".into()),
    );
    let (counted, line) =
        ingress::settled_log_line("PUT", "/b/k", "ray-1", false, 500, 500, &mut observed);
    assert_eq!(counted, 500);
    assert!(
        line.ends_with(" status=500 id=ray-1 stage=r2 err=Blob code=r2_put_internal_10001"),
        "{line}"
    );
    assert!(!line.contains("err=- code=-"), "{line}");

    // Below 500 the line has no reason, whatever was observed.
    let (_, line) =
        ingress::settled_log_line("PUT", "/b/k", "ray-1", false, 404, 404, &mut observed);
    assert!(line.ends_with(" status=404 id=ray-1"), "{line}");
}

// ---------------------------------------------------------------------------
// The structured request record (Workers Logs)
// ---------------------------------------------------------------------------

fn record_json(
    method: &str,
    target: &str,
    id: &str,
    status: u16,
    answer: &ingress::Answer<'_>,
) -> serde_json::Value {
    let line = ingress::record(method, target, id, status, answer, None);
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"))
}

#[test]
fn record_names_the_operation_and_hashes_the_bucket() {
    let presigned = "/photos/2026/a.jpg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKVLSECRETID0000000%2F20261113%2Fauto%2Fs3%2Faws4_request&X-Amz-Signature=deadbeefcafe&x-amz-security-token=tok";
    let answer = ingress::Answer {
        colo: "AMS",
        elapsed_ms: 42,
        bytes_in: 0,
        bytes_out: 1234,
        s3_code: None,
        copy: false,
    };
    let line = ingress::record("GET", presigned, "8f1c2a3b4c5d6e7f", 200, &answer, None);
    for fragment in [
        "photos", "2026", "a.jpg", "AKVL", "deadbeef", "tok", "X-Amz",
    ] {
        assert!(
            !line.contains(fragment),
            "a target fragment is in the record"
        );
    }
    let r: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(r["msg"], "req");
    assert_eq!(r["requestId"], "8f1c2a3b4c5d6e7f");
    assert_eq!(r["cfRay"], "8f1c2a3b4c5d6e7f-AMS");
    assert_eq!(r["op"], "GetObject");
    assert_eq!(r["method"], "GET");
    assert_eq!(r["status"], 200);
    assert_eq!(r["durationMs"], 42);
    assert_eq!(r["bytesOut"], 1234);
    assert_eq!(r["errorClass"], serde_json::Value::Null);
    // The same bucket hashes the same, whatever the key; another differs.
    let hash = r["bucketHash"].as_str().unwrap().to_owned();
    assert_eq!(hash.len(), 16);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        record_json("PUT", "/photos/other", "-", 200, &answer)["bucketHash"],
        hash.as_str()
    );
    assert_ne!(
        record_json("PUT", "/videos/a.jpg", "-", 200, &answer)["bucketHash"],
        hash.as_str()
    );

    for (method, target, op) in [
        ("GET", "/", "ListBuckets"),
        ("GET", "/b?list-type=2", "ListObjectsV2"),
        ("GET", "/b?list-type=%32", "ListObjectsV2"),
        ("GET", "/b?%6cist-type=2", "ListObjectsV2"),
        ("GET", "/b?list-type=2&list-type=2", "ListObjects"),
        ("GET", "/_fanout/sub?x=1", "FanoutSubrange"),
        ("GET", "/b", "ListObjects"),
        ("PUT", "/b/k", "PutObject"),
        ("HEAD", "/b/k", "HeadObject"),
        ("DELETE", "/b/k", "DeleteObject"),
        ("POST", "/b/k?uploads", "CreateMultipartUpload"),
        ("PUT", "/b/k?partNumber=1&uploadId=x", "UploadPart"),
        ("POST", "/b/k?uploadId=x", "CompleteMultipartUpload"),
        ("POST", "/b?delete", "DeleteObjects"),
        ("OPTIONS", "/b/k", "PreflightRequest"),
        ("GET", "/b/k?acl", "NotImplemented"),
        ("PUT", "-", "unrouted"),
    ] {
        assert_eq!(
            record_json(method, target, "-", 200, &answer)["op"],
            op,
            "{method} {target}"
        );
    }
    let copy = ingress::Answer {
        copy: true,
        ..answer
    };
    assert_eq!(
        record_json("PUT", "/b/k", "-", 200, &copy)["op"],
        "CopyObject"
    );
    assert_eq!(
        record_json("PUT", "/b/k?partNumber=1&uploadId=x", "-", 200, &copy)["op"],
        "UploadPartCopy"
    );
}

#[test]
fn record_error_class_is_the_s3_code_or_the_status() {
    let mut answer = ingress::Answer {
        s3_code: Some("NoSuchKey"),
        ..Default::default()
    };
    assert_eq!(
        record_json("GET", "/b/k", "-", 404, &answer)["errorClass"],
        "NoSuchKey"
    );
    // Not an S3 code: request data never becomes the class.
    answer.s3_code = Some("No Such<Key>");
    assert_eq!(
        record_json("GET", "/b/k", "-", 404, &answer)["errorClass"],
        "http_404"
    );
    answer.s3_code = None;
    assert_eq!(
        record_json("HEAD", "/b/k", "-", 403, &answer)["errorClass"],
        "http_403"
    );
    // A 5xx carries the observed failure fields.
    let r = record_json("GET", "/b/k", "-", 503, &answer);
    assert_eq!(
        (&r["stage"], &r["err"], &r["code"]),
        (&"-".into(), &"-".into(), &"-".into())
    );
}

#[test]
fn record_keeps_request_data_out() {
    let answer = ingress::Answer {
        colo: "A\"B",
        ..Default::default()
    };
    let r = record_json("G\nET", "/b%0A=evil/k", "id\r\nx", 403, &answer);
    assert_eq!(r["method"], "-");
    assert_eq!(r["requestId"], serde_json::Value::Null);
    assert_eq!(r["cfRay"], serde_json::Value::Null);
    assert!(!r.to_string().contains("evil"), "{r}");
    // A service-binding request ID is no ray ID; a ray ID without a valid
    // colo is logged bare.
    assert_eq!(
        record_json("GET", "/b/k", "18f1c2a3b4c5d6e7f0-local", 200, &answer)["cfRay"],
        serde_json::Value::Null
    );
    assert_eq!(
        record_json("GET", "/b/k", "8f1c2a3b4c5d6e7f", 200, &answer)["cfRay"],
        "8f1c2a3b4c5d6e7f"
    );
    // Reserved internal buckets (no customer bucket starts with `_`) are named.
    let r = record_json("GET", "/_fanout/x", "-", 200, &answer);
    assert_eq!(r["bucket"], "_fanout");
    assert_eq!(r["bucketHash"], serde_json::Value::Null);
    // Any other `_` segment is request text: hashed, never named.
    let r = record_json("GET", "/_secret-text/x", "-", 403, &answer);
    assert_eq!(r.get("bucket"), None, "{r}");
    assert!(!r.to_string().contains("secret"), "{r}");
    assert_eq!(r["bucketHash"].as_str().map(str::len), Some(16));
}

#[test]
fn error_code_reads_only_error_documents() {
    let doc = velmora_bridge::S3Response::error(404, "NoSuchKey", "The key <k> does not exist");
    assert_eq!(doc.error_code(), Some("NoSuchKey"));
    let with_id = doc.with_request_id("8f1c2a3b4c5d6e7f");
    assert_eq!(with_id.error_code(), Some("NoSuchKey"));
    let ok = velmora_bridge::S3Response::error(200, "NoSuchKey", "m");
    assert_eq!(ok.error_code(), None);
}

#[test]
fn a_passed_on_error_names_this_request_id_only() {
    let child =
        velmora_bridge::S3Response::error(503, "SlowDown", "Please reduce your request rate.")
            .with_request_id("18f1c2a3b4c5d6e7f0-local");
    let parent = child.with_request_id("8f1c2a3b4c5d6e7f");
    let velmora_bridge::RespBody::Bytes(body) = &parent.body else {
        panic!("an error has a body")
    };
    let text = String::from_utf8_lossy(body).into_owned();
    assert!(!text.contains("-local"), "{text}");
    assert!(
        text.ends_with("<Message>Please reduce your request rate.</Message><RequestId>8f1c2a3b4c5d6e7f</RequestId><HostId>8f1c2a3b4c5d6e7f</HostId></Error>"),
        "{text}"
    );
    assert_eq!(parent.error_code(), Some("SlowDown"));

    // A document whose `<RequestId>` is not the trailing pair this method
    // writes is left whole: no field after it is lost.
    let foreign = velmora_bridge::S3Response::error_with(
        400,
        "AuthorizationHeaderMalformed",
        "m",
        &[("RequestId", "r-1"), ("Region", "auto")],
    );
    let velmora_bridge::RespBody::Bytes(before) = &foreign.body else {
        panic!("an error has a body")
    };
    let before = before.clone();
    let after = foreign.with_request_id("8f1c2a3b4c5d6e7f");
    let velmora_bridge::RespBody::Bytes(after) = &after.body else {
        panic!("an error has a body")
    };
    assert_eq!(after, &before);
}
