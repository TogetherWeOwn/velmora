use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use velmora::nntp::{NntpClient, NntpConfig};
use velmora::pinned_transport::{
    validate_nntp_endpoint, with_cancel, TransportRejection, ValidatedEndpoint, ALLOWED_NNTP_PORTS,
    CANCEL_BOUND_MS,
};
use velmora::transport::Transport;

struct StallTransport {
    to_client: VecDeque<u8>,
    written: Vec<u8>,
}

impl StallTransport {
    fn new(readable: &[u8]) -> Self {
        StallTransport {
            to_client: readable.iter().cloned().collect(),
            written: Vec::new(),
        }
    }
}

impl Transport for StallTransport {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.to_client.is_empty() {
            std::future::pending::<()>().await;
            unreachable!("pending never resolves");
        }
        let n = buf.len().min(self.to_client.len());
        for (i, slot) in buf[..n].iter_mut().enumerate() {
            *slot = self.to_client[i];
        }
        self.to_client.drain(..n);
        Ok(n)
    }

    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.written.extend_from_slice(buf);
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Never;

impl Future for Never {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

fn config_with(host: &str, port: u16, tls: bool) -> NntpConfig {
    NntpConfig {
        host: host.into(),
        port,
        tls,
        username: Some("sentinel-user-9x".into()),
        password: Some("sentinel-pass-9x".into()),
        timeout: Duration::from_secs(5),
        max_pipelined: 4,
        ..NntpConfig::default()
    }
}

#[test]
fn contract_numbers_and_stable_codes_are_pinned() {
    assert_eq!(ALLOWED_NNTP_PORTS, [119, 563]);
    assert_eq!(CANCEL_BOUND_MS, 1_000);

    let cases = [
        (TransportRejection::TlsRequired, "transport_tls_required"),
        (
            TransportRejection::PortNotAllowed(80),
            "transport_port_not_allowed",
        ),
        (TransportRejection::Cancelled, "transport_cancelled"),
    ];
    for (rejection, code) in cases {
        assert_eq!(rejection.code(), code, "stable code for {rejection:?}");
    }
    assert_eq!(
        TransportRejection::PortNotAllowed(22).code(),
        "transport_port_not_allowed"
    );
}

#[test]
fn tls_off_rejected_before_connect() {
    let err = validate_nntp_endpoint(&config_with("nntp.example.com", 563, false))
        .expect_err("TLS-off must be rejected before connect");
    assert_eq!(err, TransportRejection::TlsRequired);
    assert_eq!(err.code(), "transport_tls_required");
}

#[test]
fn tls_off_rejected_regardless_of_port() {
    for port in [119, 563, 80, 443, 8080] {
        let err = validate_nntp_endpoint(&config_with("nntp.example.com", port, false))
            .expect_err("TLS-off must be rejected on any port");
        assert_eq!(
            err,
            TransportRejection::TlsRequired,
            "port {port}: TLS check must win"
        );
    }
}

#[test]
fn port_allowlist_enforced() {
    for port in [119, 563] {
        let endpoint = validate_nntp_endpoint(&config_with("nntp.example.com", port, true))
            .expect("allowlisted port must validate");
        assert_eq!(
            endpoint,
            ValidatedEndpoint {
                host: "nntp.example.com".into(),
                port,
            }
        );
    }
    for port in [0, 22, 80, 443, 444, 8080, 8000, 65535] {
        let err = validate_nntp_endpoint(&config_with("nntp.example.com", port, true))
            .expect_err("off-allowlist port must be rejected");
        assert_eq!(
            err,
            TransportRejection::PortNotAllowed(port),
            "port {port} must echo the offending value"
        );
        assert_eq!(err.code(), "transport_port_not_allowed");
    }
}

#[test]
fn rejections_never_carry_credentials() {
    let rejections = [
        TransportRejection::TlsRequired,
        TransportRejection::PortNotAllowed(8080),
        TransportRejection::Cancelled,
    ];
    for rejection in rejections {
        for rendered in [rejection.to_string(), format!("{rejection:?}")] {
            assert!(
                !rendered.contains("sentinel-user-9x"),
                "username leaked in {rendered:?}"
            );
            assert!(
                !rendered.contains("sentinel-pass-9x"),
                "password leaked in {rendered:?}"
            );
        }
    }
    let err = validate_nntp_endpoint(&config_with("nntp.example.com", 80, false))
        .expect_err("must reject");
    for rendered in [err.to_string(), format!("{err:?}")] {
        assert!(
            !rendered.contains("sentinel-user-9x") && !rendered.contains("sentinel-pass-9x"),
            "validation rejection leaked credentials: {rendered:?}"
        );
    }
}

#[test]
fn validated_endpoint_carries_no_secrets() {
    let endpoint = validate_nntp_endpoint(&config_with("nntp.example.com", 563, true))
        .expect("allowlisted config must validate");
    let rendered = format!("{endpoint:?}");
    assert!(
        rendered.contains("nntp.example.com"),
        "host pinned: {rendered:?}"
    );
    assert!(
        !rendered.contains("sentinel-user-9x") && !rendered.contains("sentinel-pass-9x"),
        "endpoint leaked credentials: {rendered:?}"
    );
}

#[test]
fn validation_touches_no_network() {
    let start = Instant::now();
    let err = validate_nntp_endpoint(&config_with("invalid.invalid", 80, false))
        .expect_err("must reject without I/O");
    assert_eq!(err, TransportRejection::TlsRequired);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "validation must not perform network I/O"
    );
}

#[tokio::test]
async fn cancellation_aborts_in_flight_fetch_within_bound() {
    let handshake = b"200 news.example.com ready\r\n200 reader mode\r\n";
    let transport = StallTransport::new(handshake);
    let plain = NntpConfig {
        host: "nntp.example.com".into(),
        port: 563,
        tls: true,
        username: None,
        password: None,
        timeout: Duration::from_secs(5),
        max_pipelined: 4,
        ..NntpConfig::default()
    };
    let mut client = NntpClient::connect(transport, &plain)
        .await
        .expect("handshake over stalled transport");

    let mut out = Vec::new();
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let start = Instant::now();
    let err = with_cancel(client.article_to("stalled@example", &mut out), cancel)
        .await
        .expect_err("stalled fetch must be cancellable");
    let elapsed = start.elapsed();
    assert_eq!(err, TransportRejection::Cancelled);
    assert_eq!(err.code(), "transport_cancelled");
    assert!(
        elapsed < Duration::from_millis(CANCEL_BOUND_MS),
        "cancel took {elapsed:?}, bound is {CANCEL_BOUND_MS} ms"
    );
    assert!(out.is_empty(), "cancelled fetch must append no bytes");
    let wire = client.into_inner().written;
    assert!(
        wire.windows(b"ARTICLE <stalled@example>".len())
            .any(|w| w == b"ARTICLE <stalled@example>"),
        "ARTICLE must have been sent before the stall"
    );
}

#[tokio::test]
async fn successful_fetch_unaffected_when_cancel_never_fires() {
    let script = b"200 news.example.com ready\r\n\
        200 reader mode\r\n\
        220 42 <a@x> article follows\r\n\
        Subject: t\r\n\
        \r\n\
        hello\r\n\
        .\r\n";
    let transport = StallTransport::new(script);
    let plain = NntpConfig {
        host: "nntp.example.com".into(),
        port: 119,
        tls: true,
        username: None,
        password: None,
        timeout: Duration::from_secs(5),
        max_pipelined: 4,
        ..NntpConfig::default()
    };
    let mut client = NntpClient::connect(transport, &plain)
        .await
        .expect("handshake");

    let mut out = Vec::new();
    let inner = with_cancel(client.article_to("a@x", &mut out), Never)
        .await
        .expect("cancel never fires: combinator must resolve the fetch");
    inner.expect("scripted fetch must succeed");
    assert_eq!(out, b"Subject: t\r\n\r\nhello\r\n");
}
