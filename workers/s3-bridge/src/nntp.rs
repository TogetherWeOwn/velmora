//! `impl NntpConnector` over `velmora::transports::WorkerTransport`.
//!
//! TLS policy (fail closed, checked before any socket opens):
//! - A TLS provider passes the engine's pinned policy
//!   (`velmora::pinned_transport`: TLS, port 119 or 563) and is opened with
//!   `WorkerTransport::connect_pinned`.
//! - A plaintext provider is accepted only on a loopback host: the local
//!   fake server under `wrangler dev`. `BridgeConfig` already refuses
//!   `tls: false` outside `ENVIRONMENT=dev`, and the deployed runtime cannot
//!   reach loopback.
//!
//! A provider with several host names (`hosts`) is connected through
//! `velmora_bridge::hosts::HostPicker`: the fastest endpoint by a TLS and
//! greeting probe, kept per isolate, with fallback to the others. The TLS
//! policy is checked for every endpoint before any socket opens.
//!
//! A provider with `proxies` is reached through them only ([`open_routed`]):
//! each in order, TLS to the provider inside the proxied connection. When
//! none can be used the connect fails as a proxy failure. No direct
//! socket is ever opened for such a provider.
//!
//! Sessions read at most 1 MiB per article body. Policy refusals and
//! socket-open failures are class-only (no host or credential). Later
//! session errors are the engine's own: their `Debug` redacts auth reply
//! text, but `Display` may carry a runtime I/O message or a server reply.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::Duration;

use futures_util::future::{select, Either};
use velmora::nntp::{NntpClient, NntpConfig, PostOutcome};
use velmora::pinned_transport::pinned_rejection_message;
use velmora::socks5::{self, Progress, Socks5Proxy};
use velmora_bridge::hosts::{
    self, DialError, Dialer, HostPicker, Picked, HOST_CONNECT_SECS, PROBE_GOODBYE_MS,
    PROBE_TIMEOUT_MS, PROXY_CONNECT_SECS, PROXY_DOWN_MS,
};
use velmora_bridge::{
    BodyOutcome, BridgeError, NntpConnector, NntpSession, Permit, PermitClass, ProviderConfig,
    ProxyConfig, Result, SizeCommand, SizeOutcome, UnixMs, QUIT_SECS,
};

pub const MAX_ARTICLE_BYTES: usize = 1024 * 1024;

const OP_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(target_arch = "wasm32")]
type Socket = routed::Socket;
#[cfg(not(target_arch = "wasm32"))]
type Socket = native::NoSocket;

/// The port's bound on one whole call. The per-operation timeout alone
/// does not give it: a POST is several operations, each of which may
/// take almost [`OP_TIMEOUT`]. A call that runs out of time is dropped,
/// which poisons its session, and ends as a timed-out transport error:
/// the caller reconnects and looks the article up before sending again.
async fn within_call<T>(secs: u32, call: impl Future<Output = Result<T>>) -> Result<T> {
    within(after(secs), call).await
}

async fn within<T>(
    limit: impl Future<Output = ()>,
    call: impl Future<Output = Result<T>>,
) -> Result<T> {
    let call = std::pin::pin!(call);
    let limit = std::pin::pin!(limit);
    match select(call, limit).await {
        Either::Left((out, _)) => out,
        Either::Right(_) => Err(BridgeError::Nntp(velmora::Error::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "nntp call ran out of time",
        )))),
    }
}

async fn after(secs: u32) {
    after_ms(secs.saturating_mul(1000)).await
}

#[cfg(target_arch = "wasm32")]
async fn after_ms(ms: u32) {
    worker::Delay::from(Duration::from_millis(u64::from(ms))).await;
}

#[cfg(not(target_arch = "wasm32"))]
async fn after_ms(_ms: u32) {
    std::future::pending().await
}

/// The runtime's clock. It moves on with I/O, which is what a probe times.
#[cfg(target_arch = "wasm32")]
fn now() -> UnixMs {
    crate::unix_ms_from_u64(worker::Date::now().as_millis())
}

#[cfg(not(target_arch = "wasm32"))]
fn now() -> UnixMs {
    UnixMs(0)
}

/// One authenticated session, and the class of the permit it was opened
/// under, which bounds its calls. A thin wrapper: the port is foreign to
/// this crate, so it cannot be implemented on `NntpClient` here.
pub struct WorkerSession(NntpClient<Socket>, PermitClass);

impl NntpSession for WorkerSession {
    async fn post(&mut self, message_id: &str, article: &[u8]) -> Result<PostOutcome> {
        let call = async { Ok(self.0.post_article(message_id, article).await?) };
        within_call(self.1.call_secs(), call).await
    }

    async fn post_observed(
        &mut self,
        message_id: &str,
        article: &[u8],
        written: impl FnOnce(),
    ) -> Result<PostOutcome> {
        let call = async {
            Ok(self
                .0
                .post_article_observed(message_id, article, written)
                .await?)
        };
        within_call(self.1.call_secs(), call).await
    }

    async fn stat(&mut self, message_id: &str) -> Result<bool> {
        within_call(self.1.call_secs(), async {
            match self.0.stat(message_id).await {
                Ok(_) => Ok(true),
                Err(velmora::Error::ArticleNotFound(_)) => Ok(false),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }

    async fn head_exists(&mut self, message_id: &str) -> Result<Option<bool>> {
        within_call(self.1.call_secs(), async {
            Ok(self.0.head_exists(message_id).await?)
        })
        .await
    }

    async fn body_exists(&mut self, message_id: &str) -> Result<Option<bool>> {
        within_call(self.1.call_secs(), async {
            Ok(Some(self.0.body_exists(message_id).await?))
        })
        .await
    }

    async fn size(&mut self, message_id: &str, how: SizeCommand) -> Result<SizeOutcome> {
        let call = velmora_bridge::post::stored_size(&mut self.0, message_id, how);
        within_call(self.1.call_secs(), call).await
    }

    async fn ask_many(
        &mut self,
        message_ids: &[&str],
        how: Option<SizeCommand>,
    ) -> Result<Vec<SizeOutcome>> {
        let call = velmora_bridge::post::stored_sizes(&mut self.0, message_ids, how);
        within_call(self.1.call_secs(), call).await
    }

    async fn body(&mut self, message_id: &str, out: &mut Vec<u8>) -> Result<BodyOutcome> {
        within_call(self.1.call_secs(), async {
            match self.0.body_to(message_id, out).await {
                Ok(()) => Ok(BodyOutcome::Found),
                Err(velmora::Error::ArticleNotFound(_)) => Ok(BodyOutcome::Missing),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }

    async fn quit(self) {
        let _ = within_call(QUIT_SECS, async {
            self.0.quit().await;
            Ok(())
        })
        .await;
    }
}

pub struct WorkerConnector {
    hosts: HostPicker,
}

impl WorkerConnector {
    pub fn new() -> Self {
        WorkerConnector {
            hosts: HostPicker::new(),
        }
    }
}

impl WorkerConnector {
    /// `connect`, and which endpoint it got. A provider with several
    /// endpoints logs the pick when this connect probed or fell back: the
    /// endpoint's index, never its name.
    pub async fn connect_traced(
        &self,
        provider: &ProviderConfig,
        permit: &Permit,
    ) -> Result<(WorkerSession, Picked)> {
        if permit.provider != provider.id {
            return Err(BridgeError::Invalid("permit is for another provider"));
        }
        for host in provider.endpoints() {
            nntp_config(provider, host)?;
        }
        let class = permit.class;
        let dial = Dial { provider, class };
        let (session, picked) =
            within_call(class.call_secs(), self.hosts.connect(provider, &dial)).await?;
        if picked.probed || picked.fallback {
            log_pick(&provider.id, &picked);
        }
        Ok((session, picked))
    }
}

#[cfg(target_arch = "wasm32")]
fn log_pick(provider: &str, picked: &Picked) {
    worker::console_log!("nntp connect provider={provider} {picked}");
}

#[cfg(not(target_arch = "wasm32"))]
fn log_pick(_provider: &str, _picked: &Picked) {}

/// One line for a proxy that was found unusable: the provider's id, the
/// proxy's place in its `proxies` (from 0) and the outcome. Never the
/// proxy's host or login.
#[cfg(target_arch = "wasm32")]
fn log_proxy(provider: &str, index: usize, outcome: &str) {
    worker::console_log!("nntp proxy provider={provider} index={index} outcome={outcome}");
}

#[cfg(not(target_arch = "wasm32"))]
fn log_proxy(_provider: &str, _index: usize, _outcome: &str) {}

impl NntpConnector for WorkerConnector {
    type Session = WorkerSession;

    async fn connect(&self, provider: &ProviderConfig, permit: &Permit) -> Result<WorkerSession> {
        Ok(self.connect_traced(provider, permit).await?.0)
    }
}

struct Dial<'a> {
    provider: &'a ProviderConfig,
    class: PermitClass,
}

impl Dialer for Dial<'_> {
    type Session = WorkerSession;

    async fn probe(&self, host: &str, limit_ms: u32) -> Option<u32> {
        let cfg = nntp_config(self.provider, host).ok()?;
        let start = now();
        let memory = proxy_memory();
        let net = WorkerNet(&self.provider.id);
        if memory.all_down(&self.provider.proxies, start.0) {
            return None;
        }
        let (code, ms) = {
            let mut opened = None;
            let code = within(after_ms(limit_ms), async {
                let socket = open_routed(&net, &memory, &self.provider.proxies, &cfg).await?;
                Ok(hosts::greeting(opened.insert(socket)).await)
            })
            .await
            .ok()
            .flatten();
            let mut socket = opened?;
            let ms = now().0.saturating_sub(start.0);
            let _ = within(after_ms(PROBE_GOODBYE_MS), async {
                hosts::goodbye(&mut socket, code.is_some()).await;
                Ok(())
            })
            .await;
            (code, ms)
        };
        if hosts::ready(code) {
            u32::try_from(ms).ok()
        } else {
            None
        }
    }

    async fn dial(
        &self,
        host: &str,
        bounded: bool,
    ) -> core::result::Result<WorkerSession, DialError> {
        let cfg = nntp_config(self.provider, host).map_err(DialError::Account)?;
        let net = WorkerNet(&self.provider.id);
        let socket = open_routed(&net, &proxy_memory(), &self.provider.proxies, &cfg)
            .await
            .map_err(|e| DialError::classify(e, false))?;
        let class = self.class;
        let greeted = Cell::new(false);
        let handshake = async {
            let client = NntpClient::connect_with_auth_guard(socket, &cfg, || {
                greeted.set(true);
                Ok(())
            })
            .await?;
            Ok(WorkerSession(client, class))
        };
        let out = if bounded {
            within_call(HOST_CONNECT_SECS, handshake).await
        } else {
            handshake.await
        };
        out.map_err(|e| DialError::classify(e, greeted.get()))
    }

    async fn pause(&self, ms: u32) {
        after_ms(ms).await
    }

    fn now(&self) -> UnixMs {
        now()
    }
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn refused(msg: String) -> BridgeError {
    BridgeError::Nntp(velmora::Error::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        msg,
    )))
}

fn nntp_config(p: &ProviderConfig, host: &str) -> Result<NntpConfig> {
    let with_auth = !p.user.is_empty();
    let cfg = NntpConfig {
        host: host.to_string(),
        port: p.port,
        tls: p.tls,
        allow_insecure_plaintext: !p.tls,
        username: with_auth.then(|| p.user.clone()),
        password: with_auth.then(|| p.pass.clone()),
        timeout: OP_TIMEOUT,
        max_article_bytes: MAX_ARTICLE_BYTES,
        ..NntpConfig::default()
    };
    if !p.tls {
        if !p.proxies.is_empty() {
            return Err(refused(
                "transport_tls_required: no plaintext through a proxy".into(),
            ));
        }
        if !is_loopback(host) {
            return Err(refused(
                "transport_tls_required: plaintext only on loopback".into(),
            ));
        }
    } else if let Some(msg) = pinned_rejection_message(&cfg) {
        return Err(refused(msg));
    }
    Ok(cfg)
}

/// A socket could not be opened, or a proxy reported that it did not
/// connect to the host. The runtime's message may name the host: the
/// class only.
fn open_failed() -> BridgeError {
    BridgeError::Nntp(velmora::Error::Io(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "workers socket open failed",
    )))
}

fn proxies_failed() -> BridgeError {
    BridgeError::Nntp(velmora::Error::Io(socks5::proxy_failure(
        io::ErrorKind::ConnectionRefused,
        socks5::ERR_IO,
    )))
}

fn socks5_proxy(p: &ProxyConfig) -> Socks5Proxy {
    Socks5Proxy {
        host: p.host.clone(),
        port: p.port,
        username: p.user.clone(),
        password: p.pass.clone(),
    }
}

trait Net {
    type Socket;

    fn direct(&self, cfg: &NntpConfig) -> Result<Self::Socket>;

    async fn via_proxy(
        &self,
        cfg: &NntpConfig,
        proxy: &Socks5Proxy,
        progress: &Progress,
    ) -> io::Result<Self::Socket>;

    async fn limit(&self, ms: u32);

    fn now_ms(&self) -> i64;

    /// The proxy at `index` of the configured list was found unusable,
    /// and why. For the log, which names no proxy host and no login.
    fn note(&self, index: usize, outcome: &'static str);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    Failed,
    Demoted,
    Waited(u32),
}

#[derive(Default)]
struct ProxyMemory(RefCell<Vec<(String, u16, i64, Hold)>>);

impl ProxyMemory {
    fn hold(&self, proxy: &ProxyConfig, now_ms: i64) -> Option<Hold> {
        self.0
            .borrow()
            .iter()
            .find(|(host, port, until, _)| {
                *host == proxy.host && *port == proxy.port && now_ms < *until
            })
            .map(|(_, _, _, hold)| *hold)
    }

    fn is_down(&self, proxy: &ProxyConfig, now_ms: i64) -> bool {
        self.hold(proxy, now_ms) == Some(Hold::Failed)
    }

    fn is_last(&self, proxy: &ProxyConfig, now_ms: i64) -> bool {
        matches!(self.hold(proxy, now_ms), Some(Hold::Failed | Hold::Demoted))
    }

    fn all_down(&self, proxies: &[ProxyConfig], now_ms: i64) -> bool {
        !proxies.is_empty() && proxies.iter().all(|p| self.is_down(p, now_ms))
    }

    fn set(&self, proxy: &ProxyConfig, hold: Option<Hold>, now_ms: i64) {
        let mut held = self.0.borrow_mut();
        held.retain(|(host, port, until, _)| {
            now_ms < *until && !(*host == proxy.host && *port == proxy.port)
        });
        if let Some(hold) = hold {
            held.push((proxy.host.clone(), proxy.port, now_ms + PROXY_DOWN_MS, hold));
        }
    }
}

thread_local! {
    static PROXY_MEMORY: Rc<ProxyMemory> = Rc::default();
}

fn proxy_memory() -> Rc<ProxyMemory> {
    PROXY_MEMORY.with(Rc::clone)
}

const PROXY_CONNECT_MS: u32 = PROXY_CONNECT_SECS * 1_000;

const NAMED_REPLIES_END: u32 = 2;

#[derive(Clone, Copy)]
enum End {
    Connected,
    Failed,
    Target,
}

struct Try<'a, N: Net> {
    net: &'a N,
    memory: &'a ProxyMemory,
    proxy: &'a ProxyConfig,
    index: usize,
    progress: Progress,
    before: Option<Hold>,
    start_ms: i64,
    end: Option<End>,
}

impl<N: Net> Try<'_, N> {
    fn waited_ms(&self) -> u32 {
        match self.before {
            Some(Hold::Waited(ms)) => ms,
            _ => 0,
        }
    }
}

impl<N: Net> Drop for Try<'_, N> {
    fn drop(&mut self) {
        let now_ms = self.net.now_ms();
        let unreached = if self.progress.logged_in() {
            Hold::Demoted
        } else {
            Hold::Failed
        };
        let hold = match self.end {
            Some(End::Connected) => None,
            Some(End::Failed) => Some(Hold::Failed),
            Some(End::Target) => Some(Hold::Demoted),
            None => {
                let waited = match self.memory.hold(self.proxy, now_ms) {
                    Some(Hold::Failed | Hold::Demoted) => return,
                    Some(Hold::Waited(ms)) => ms,
                    None => 0,
                };
                let this = u32::try_from(now_ms.saturating_sub(self.start_ms)).unwrap_or(0);
                match waited.saturating_add(this) {
                    ms if ms < PROXY_CONNECT_MS => Some(Hold::Waited(ms)),
                    _ => Some(unreached),
                }
            }
        };
        match hold {
            Some(Hold::Failed) => self.net.note(self.index, "proxy_failed"),
            Some(Hold::Demoted) => self.net.note(self.index, "host_unreached"),
            Some(Hold::Waited(_)) | None => {}
        }
        self.memory.set(self.proxy, hold, now_ms);
    }
}

/// One proxy answering that the host itself cannot be reached (RFC
/// 1928, replies 4 and 5) does not end the connect: that proxy may be
/// the one at fault, and the next may connect. When a second proxy
/// says the same, the connect ends: a third would be told the same,
/// and the next host is tried sooner. A reply about the proxy's own
/// way to the host (3 and 6) is not counted.
async fn open_routed<N: Net>(
    net: &N,
    memory: &ProxyMemory,
    proxies: &[ProxyConfig],
    cfg: &NntpConfig,
) -> Result<N::Socket> {
    if proxies.is_empty() {
        return net.direct(cfg);
    }
    if !cfg.tls {
        return Err(refused(
            "transport_tls_required: no plaintext through a proxy".into(),
        ));
    }
    let start = net.now_ms();
    let (first, last): (Vec<_>, Vec<_>) = proxies
        .iter()
        .enumerate()
        .partition(|(_, p)| !memory.is_last(p, start));
    let mut host_refused = false;
    let mut named = 0;
    for (index, proxy) in first.into_iter().chain(last) {
        let start_ms = net.now_ms();
        let mut attempt = Try {
            net,
            memory,
            proxy,
            index,
            progress: Progress::new(),
            before: memory.hold(proxy, start_ms),
            start_ms,
            end: None,
        };
        let login = socks5_proxy(proxy);
        let stage = async { Ok(net.via_proxy(cfg, &login, &attempt.progress).await) };
        let left_ms = PROXY_CONNECT_MS
            .saturating_sub(attempt.waited_ms())
            .max(PROBE_TIMEOUT_MS);
        let out = within(net.limit(left_ms), stage).await;
        match out {
            Ok(Ok(socket)) => {
                attempt.end = Some(End::Connected);
                return Ok(socket);
            }
            Ok(Err(e)) if socks5::is_target_failure(&e) => {
                attempt.end = Some(End::Target);
                host_refused = true;
                named += u32::from(socks5::is_target_reply(&e));
                if named >= NAMED_REPLIES_END {
                    break;
                }
            }
            Err(_) if attempt.progress.logged_in() => {
                attempt.end = Some(End::Target);
                host_refused = true;
            }
            Ok(Err(_)) | Err(_) => attempt.end = Some(End::Failed),
        }
    }
    Err(if host_refused {
        open_failed()
    } else {
        proxies_failed()
    })
}

struct WorkerNet<'a>(&'a str);

#[cfg(target_arch = "wasm32")]
use velmora::transports::{WorkerProxiedTransport, WorkerTransport};

#[cfg(target_arch = "wasm32")]
impl Net for WorkerNet<'_> {
    type Socket = Socket;

    fn direct(&self, cfg: &NntpConfig) -> Result<Socket> {
        let socket = if cfg.tls {
            WorkerTransport::connect_pinned(cfg)
        } else {
            WorkerTransport::connect(cfg)
        };
        socket.map(Socket::Direct).map_err(|_| open_failed())
    }

    async fn via_proxy(
        &self,
        cfg: &NntpConfig,
        proxy: &Socks5Proxy,
        progress: &Progress,
    ) -> io::Result<Socket> {
        WorkerProxiedTransport::connect_pinned(cfg, proxy, progress)
            .await
            .map(|t| Socket::Proxied(Box::new(t)))
    }

    async fn limit(&self, ms: u32) {
        after_ms(ms).await
    }

    fn now_ms(&self) -> i64 {
        now().0
    }

    fn note(&self, index: usize, outcome: &'static str) {
        log_proxy(self.0, index, outcome);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Net for WorkerNet<'_> {
    type Socket = Socket;

    fn direct(&self, _cfg: &NntpConfig) -> Result<Socket> {
        Err(BridgeError::NotImplemented(
            "nntp: sockets exist only on wasm32",
        ))
    }

    async fn via_proxy(
        &self,
        _cfg: &NntpConfig,
        _proxy: &Socks5Proxy,
        _progress: &Progress,
    ) -> io::Result<Socket> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "nntp: sockets exist only on wasm32",
        ))
    }

    async fn limit(&self, ms: u32) {
        after_ms(ms).await
    }

    fn now_ms(&self) -> i64 {
        now().0
    }

    fn note(&self, index: usize, outcome: &'static str) {
        log_proxy(self.0, index, outcome);
    }
}

#[cfg(target_arch = "wasm32")]
mod routed {
    use std::io;
    use velmora::transport::Transport;
    use velmora::transports::{WorkerProxiedTransport, WorkerTransport};

    pub enum Socket {
        Direct(WorkerTransport),
        Proxied(Box<WorkerProxiedTransport>),
    }

    impl Transport for Socket {
        async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self {
                Socket::Direct(t) => t.read(buf).await,
                Socket::Proxied(t) => t.read(buf).await,
            }
        }
        async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
            match self {
                Socket::Direct(t) => t.write_all(buf).await,
                Socket::Proxied(t) => t.write_all(buf).await,
            }
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            match self {
                Socket::Direct(t) => t.shutdown().await,
                Socket::Proxied(t) => t.shutdown().await,
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io;
    use velmora::transport::Transport;

    pub enum NoSocket {}

    impl Transport for NoSocket {
        async fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            match *self {}
        }
        async fn write_all(&mut self, _buf: &[u8]) -> io::Result<()> {
            match *self {}
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(host: &str, port: u16, tls: bool) -> ProviderConfig {
        serde_json::from_value(serde_json::json!({
            "id": "p1", "host": host, "port": port, "tls": tls, "user": "u", "pass": "pw",
            "backbone": "bb", "post": true, "read": true, "max_conns": 2
        }))
        .unwrap()
    }

    fn timed_out<T: std::fmt::Debug>(out: Option<Result<T>>) -> bool {
        matches!(
            out,
            Some(Err(BridgeError::Nntp(velmora::Error::Io(e)))) if e.kind() == io::ErrorKind::TimedOut
        )
    }

    #[test]
    fn a_call_is_cut_at_its_limit() {
        use futures_util::FutureExt;
        use std::future::{pending, ready};

        let hung = within(ready(()), pending::<Result<u8>>());
        assert!(timed_out(hung.now_or_never()));
        let done = within(pending(), ready(Ok(7u8)));
        assert!(matches!(done.now_or_never(), Some(Ok(7))));
        let tie = within(ready(()), ready(Ok(7u8)));
        assert!(matches!(tie.now_or_never(), Some(Ok(7))));
        let native = within_call(0, ready(Ok(7u8)));
        assert!(matches!(native.now_or_never(), Some(Ok(7))));
    }

    #[test]
    fn the_bounds_follow_the_class_of_the_permit() {
        use velmora_bridge::{NNTP_CALL_SECS, READ_CALL_SECS};
        assert_eq!(PermitClass::Read.call_secs(), READ_CALL_SECS);
        assert_eq!(PermitClass::Background.call_secs(), NNTP_CALL_SECS);
        assert!(READ_CALL_SECS + QUIT_SECS < PermitClass::Read.permit_secs());
        assert!(NNTP_CALL_SECS + QUIT_SECS < PermitClass::Background.permit_secs());
    }

    #[test]
    fn tls_provider_follows_the_pinned_policy() {
        let cfg = nntp_config(&provider("news.example", 563, true), "news.example").unwrap();
        assert!(cfg.tls && !cfg.allow_insecure_plaintext);
        assert_eq!(cfg.max_article_bytes, 1 << 20);
        assert_eq!(
            (cfg.username.as_deref(), cfg.password.as_deref()),
            (Some("u"), Some("pw"))
        );
        assert!(nntp_config(&provider("news.example", 8080, true), "news.example").is_err());
    }

    #[test]
    fn plaintext_only_on_loopback_and_refusals_are_redacted() {
        for host in ["127.0.0.1", "localhost", "::1", "[::1]"] {
            assert!(
                nntp_config(&provider(host, 11119, false), host)
                    .unwrap()
                    .allow_insecure_plaintext
            );
        }
        for host in ["secret-host.example", "10.0.0.1", "127.0.0.1.example"] {
            let err = nntp_config(&provider(host, 119, false), host).unwrap_err();
            let text = format!("{err} {err:?}");
            assert!(!text.contains(host) && !text.contains("pw"), "{text}");
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Via {
        Connects,
        Down,
        Reply(u8),
        HostSilent,
        Hangs,
    }

    struct FakeNet {
        via: Vec<(&'static str, Via)>,
        direct: Cell<u32>,
        proxied: std::cell::RefCell<Vec<String>>,
        cut: bool,
        limits: std::cell::RefCell<Vec<u32>>,
        notes: std::cell::RefCell<Vec<(usize, &'static str)>>,
        now_ms: Cell<i64>,
        memory: ProxyMemory,
    }

    impl FakeNet {
        fn new(via: &[(&'static str, Via)]) -> Self {
            FakeNet {
                via: via.to_vec(),
                direct: Cell::new(0),
                proxied: Default::default(),
                cut: false,
                limits: Default::default(),
                notes: Default::default(),
                now_ms: Cell::new(1_000),
                memory: ProxyMemory::default(),
            }
        }
    }

    impl Net for FakeNet {
        type Socket = String;

        fn direct(&self, _cfg: &NntpConfig) -> Result<String> {
            self.direct.set(self.direct.get() + 1);
            Ok("direct".into())
        }

        async fn via_proxy(
            &self,
            cfg: &NntpConfig,
            proxy: &Socks5Proxy,
            progress: &Progress,
        ) -> io::Result<String> {
            self.proxied.borrow_mut().push(proxy.host.clone());
            let handshake = |replies: &'static [u8], hangs: bool| async move {
                let mut script = Script(replies, hangs);
                let (user, pass) = (proxy.username.as_str(), proxy.password.as_str());
                socks5::connect_tracked(&mut script, user, pass, &cfg.host, cfg.port, progress)
                    .await
            };
            let (_, via) = self.via.iter().find(|(h, _)| *h == proxy.host).unwrap();
            match via {
                Via::Connects => Ok(format!("{} via {}", cfg.host, proxy.host)),
                Via::Down => Err(socks5::proxy_failure(
                    io::ErrorKind::ConnectionRefused,
                    socks5::ERR_IO,
                )),
                Via::Reply(code) => {
                    let replies = vec![5, 2, 1, 0, 5, *code, 0, 1, 0, 0, 0, 0, 0, 0];
                    let e = handshake(replies.leak(), false).await.unwrap_err();
                    assert!(socks5::is_target_failure(&e));
                    Err(e)
                }
                Via::HostSilent => {
                    handshake(&[5, 2, 1, 0], true).await?;
                    unreachable!("the proxy never answers the request")
                }
                Via::Hangs => std::future::pending().await,
            }
        }

        async fn limit(&self, ms: u32) {
            self.limits.borrow_mut().push(ms);
            if !self.cut {
                std::future::pending().await
            }
        }

        fn now_ms(&self) -> i64 {
            self.now_ms.get()
        }

        fn note(&self, index: usize, outcome: &'static str) {
            self.notes.borrow_mut().push((index, outcome));
        }
    }

    struct Script(&'static [u8], bool);

    impl velmora::transport::Transport for Script {
        async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() && self.1 {
                std::future::pending::<()>().await;
            }
            // One reply per read: method (2 bytes), login (2), connect (10).
            let n = if self.0.len() != 10 {
                self.0.len().min(2)
            } else {
                10
            };
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
        async fn write_all(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    use futures_util::FutureExt;

    fn proxied(proxy_hosts: &[&str]) -> (ProviderConfig, NntpConfig) {
        let mut p = provider("news.example", 563, true);
        p.proxies = proxy_hosts
            .iter()
            .map(|host| {
                serde_json::from_value(serde_json::json!({
                    "host": host, "port": 1080, "user": "proxy-user", "pass": "proxy-pass"
                }))
                .unwrap()
            })
            .collect();
        let cfg = nntp_config(&p, "news.example").unwrap();
        (p, cfg)
    }

    fn route(net: &FakeNet, p: &ProviderConfig, cfg: &NntpConfig) -> Result<String> {
        open_routed(net, &net.memory, &p.proxies, cfg)
            .now_or_never()
            .unwrap()
    }

    fn tried(net: &FakeNet) -> Vec<String> {
        std::mem::take(&mut *net.proxied.borrow_mut())
    }

    #[test]
    fn a_provider_goes_the_way_it_is_configured() {
        let (p, cfg) = proxied(&[]);
        let net = FakeNet::new(&[]);
        assert_eq!(route(&net, &p, &cfg).unwrap(), "direct");
        assert_eq!((net.direct.get(), net.proxied.borrow().len()), (1, 0));

        let (p, cfg) = proxied(&["a.proxy.example", "b.proxy.example"]);
        let net = FakeNet::new(&[
            ("a.proxy.example", Via::Connects),
            ("b.proxy.example", Via::Connects),
        ]);
        assert_eq!(
            route(&net, &p, &cfg).unwrap(),
            "news.example via a.proxy.example"
        );
        assert_eq!(*net.proxied.borrow(), ["a.proxy.example"]);
        assert_eq!(net.direct.get(), 0);
    }

    #[test]
    fn the_next_proxy_takes_over() {
        for first in [
            Via::Down,
            Via::Hangs,
            Via::Reply(1),
            Via::Reply(3),
            Via::Reply(6),
            Via::HostSilent,
        ] {
            let (p, cfg) = proxied(&["a.proxy.example", "b.proxy.example"]);
            let mut net = FakeNet::new(&[
                ("a.proxy.example", first),
                ("b.proxy.example", Via::Connects),
            ]);
            net.cut = matches!(first, Via::Hangs | Via::HostSilent);
            assert_eq!(
                route(&net, &p, &cfg).unwrap(),
                "news.example via b.proxy.example"
            );
            assert_eq!(
                *net.proxied.borrow(),
                ["a.proxy.example", "b.proxy.example"]
            );
            assert_eq!(net.direct.get(), 0);
        }
    }

    #[test]
    fn no_direct_connect_when_every_proxy_is_down() {
        for down in [Via::Down, Via::Hangs] {
            let (p, cfg) = proxied(&["a.proxy.example", "b.proxy.example"]);
            let mut net = FakeNet::new(&[("a.proxy.example", down), ("b.proxy.example", down)]);
            net.cut = true;
            let err = route(&net, &p, &cfg).unwrap_err();
            assert_eq!(net.direct.get(), 0, "a direct socket was opened");
            assert_eq!(
                *net.proxied.borrow(),
                ["a.proxy.example", "b.proxy.example"]
            );
            assert!(hosts::proxy_failure(&err));
            assert!(matches!(
                DialError::classify(err, false),
                DialError::Proxy(_)
            ));
            let err = route(&net, &p, &cfg).unwrap_err();
            assert_eq!(net.direct.get(), 0, "a direct socket was opened");
            assert_eq!(net.proxied.borrow().len(), 4);
            let text = format!("{err} {err:?}");
            for secret in ["proxy.example", "proxy-user", "proxy-pass", "news.example"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }

    #[test]
    fn a_host_the_proxy_cannot_reach_is_a_host_failure() {
        for unreached in [Via::Reply(5), Via::Reply(1), Via::HostSilent] {
            let (p, cfg) = proxied(&["a.proxy.example", "b.proxy.example"]);
            let mut net = FakeNet::new(&[
                ("a.proxy.example", Via::Down),
                ("b.proxy.example", unreached),
            ]);
            net.cut = matches!(unreached, Via::HostSilent);
            let err = route(&net, &p, &cfg).unwrap_err();
            assert_eq!(net.direct.get(), 0);
            assert!(!hosts::proxy_failure(&err) && hosts::host_failure(&err));
            assert!(matches!(
                DialError::classify(err, false),
                DialError::Unreachable(_)
            ));
            assert!(net.memory.is_down(&p.proxies[0], net.now_ms()));
            assert!(!net.memory.is_down(&p.proxies[1], net.now_ms()));
            assert!(!net.memory.all_down(&p.proxies, net.now_ms()));
            assert_eq!(
                *net.notes.borrow(),
                [(0, "proxy_failed"), (1, "host_unreached")]
            );
        }
    }

    #[test]
    fn a_proxy_that_does_not_reach_the_host_is_tried_last() {
        let (a, b) = ("a.proxy.example", "b.proxy.example");
        for unreached in [Via::HostSilent, Via::Reply(1)] {
            let (p, cfg) = proxied(&[a, b]);
            let mut net = FakeNet::new(&[(a, unreached), (b, Via::Connects)]);
            net.cut = matches!(unreached, Via::HostSilent);
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [a, b]);
            assert_eq!(*net.notes.borrow(), [(0, "host_unreached")]);
            assert!(net.memory.is_last(&p.proxies[0], net.now_ms()));
            assert!(!net.memory.is_down(&p.proxies[0], net.now_ms()));
            for _ in 0..3 {
                route(&net, &p, &cfg).unwrap();
                assert_eq!(tried(&net), [b]);
            }
            net.via = vec![(a, Via::Connects), (b, Via::Down)];
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [b, a]);
            assert!(!net.memory.is_last(&p.proxies[0], net.now_ms()));
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [a]);
        }
        let (p, cfg) = proxied(&[a, b]);
        let mut net = FakeNet::new(&[(a, Via::HostSilent), (b, Via::Connects)]);
        net.cut = true;
        route(&net, &p, &cfg).unwrap();
        net.now_ms.set(net.now_ms() + PROXY_DOWN_MS);
        assert!(!net.memory.is_last(&p.proxies[0], net.now_ms()));
    }

    #[test]
    fn a_second_reply_that_names_the_host_ends_the_connect() {
        let (a, b, c) = ("a.proxy.example", "b.proxy.example", "c.proxy.example");
        for code in [1, 3, 4, 5, 6] {
            let (p, cfg) = proxied(&[a, b, c]);
            let net = FakeNet::new(&[
                (a, Via::Reply(code)),
                (b, Via::Connects),
                (c, Via::Connects),
            ]);
            assert_eq!(
                route(&net, &p, &cfg).unwrap(),
                "news.example via b.proxy.example",
                "reply {code}"
            );
            assert_eq!(tried(&net), [a, b]);
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [b]);
        }
        for (first, second) in [(4, 4), (4, 5), (5, 4), (5, 5)] {
            let (p, cfg) = proxied(&[a, b, c]);
            let net = FakeNet::new(&[
                (a, Via::Reply(first)),
                (b, Via::Reply(second)),
                (c, Via::Connects),
            ]);
            let err = route(&net, &p, &cfg).unwrap_err();
            assert_eq!(tried(&net), [a, b], "replies {first}, {second}");
            assert!(!hosts::proxy_failure(&err) && hosts::host_failure(&err));
            assert_eq!(net.direct.get(), 0);
            assert_eq!(
                *net.notes.borrow(),
                [(0, "host_unreached"), (1, "host_unreached")]
            );
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [c]);
        }
        for (first, second) in [(4, 1), (3, 5), (6, 3), (1, 4)] {
            let (p, cfg) = proxied(&[a, b, c]);
            let net = FakeNet::new(&[
                (a, Via::Reply(first)),
                (b, Via::Reply(second)),
                (c, Via::Connects),
            ]);
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [a, b, c], "replies {first}, {second}");
        }
        let (p, cfg) = proxied(&[a, b, c]);
        let net = FakeNet::new(&[(a, Via::Reply(1)), (b, Via::Reply(1)), (c, Via::Connects)]);
        route(&net, &p, &cfg).unwrap();
        assert_eq!(tried(&net), [a, b, c]);
    }

    #[test]
    fn a_proxy_that_failed_is_tried_last_for_a_while() {
        let (a, b) = ("a.proxy.example", "b.proxy.example");
        for failed in [Via::Down, Via::Hangs] {
            let (p, cfg) = proxied(&[a, b]);
            let mut net = FakeNet::new(&[(a, failed), (b, Via::Connects)]);
            net.cut = matches!(failed, Via::Hangs);
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [a, b]);
            assert!(!net.memory.all_down(&p.proxies, net.now_ms()));
            for _ in 0..3 {
                route(&net, &p, &cfg).unwrap();
                assert_eq!(tried(&net), [b]);
            }
            net.via[1].1 = Via::Down;
            assert!(route(&net, &p, &cfg).is_err());
            assert_eq!(tried(&net), [b, a]);
            assert!(net.memory.all_down(&p.proxies, net.now_ms()));
            assert_eq!(
                net.notes.borrow()[1..],
                [(1, "proxy_failed"), (0, "proxy_failed")]
            );
            assert!(route(&net, &p, &cfg).is_err());
            assert_eq!(tried(&net), [a, b]);
            net.now_ms.set(net.now_ms() + PROXY_DOWN_MS);
            assert!(!net.memory.is_down(&p.proxies[0], net.now_ms()));
            net.via = vec![(a, Via::Down), (b, Via::Connects)];
            route(&net, &p, &cfg).unwrap();
            net.via[0].1 = Via::Connects;
            net.via[1].1 = Via::Down;
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [a, b, b, a]);
            assert!(!net.memory.is_down(&p.proxies[0], net.now_ms()));
            assert!(net.memory.is_down(&p.proxies[1], net.now_ms()));
        }
        assert!(!ProxyMemory::default().all_down(&[], 0));
    }

    #[test]
    fn a_connect_cut_off_from_outside_counts_the_time() {
        let (a, b) = ("a.proxy.example", "b.proxy.example");
        let half = i64::from(PROXY_CONNECT_MS / 2);
        for (waits, outcome) in [
            (Via::Hangs, "proxy_failed"),
            (Via::HostSilent, "host_unreached"),
        ] {
            let (p, cfg) = proxied(&[a, b]);
            let net = FakeNet::new(&[(a, waits), (b, Via::Connects)]);
            let cut_after = |ms: i64| {
                let mut connect = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
                assert!(connect.as_mut().now_or_never().is_none());
                net.now_ms.set(net.now_ms() + ms);
                drop(connect);
                assert_eq!(tried(&net), [a]);
            };
            cut_after(half - 1);
            assert!(!net.memory.is_last(&p.proxies[0], net.now_ms()));
            assert!(net.notes.borrow().is_empty());
            cut_after(1);
            assert!(!net.memory.is_last(&p.proxies[0], net.now_ms()));
            cut_after(half - 1);
            assert!(!net.memory.is_last(&p.proxies[0], net.now_ms()));
            cut_after(1);
            assert!(net.memory.is_last(&p.proxies[0], net.now_ms()));
            assert_eq!(
                net.memory.is_down(&p.proxies[0], net.now_ms()),
                waits == Via::Hangs
            );
            assert_eq!(*net.notes.borrow(), [(0, outcome)]);
            let m = PROXY_CONNECT_MS;
            let floor = PROBE_TIMEOUT_MS;
            assert!(floor > 1 && floor <= m / 2);
            assert_eq!(
                *net.limits.borrow(),
                [m, m / 2 + 1, m / 2, floor],
                "{waits:?}"
            );
            route(&net, &p, &cfg).unwrap();
            assert_eq!(tried(&net), [b]);
        }
    }

    #[test]
    fn a_cut_does_not_undo_what_is_known() {
        let (a, b) = ("a.proxy.example", "b.proxy.example");
        let (p, cfg) = proxied(&[a, b]);
        let mut net = FakeNet::new(&[(a, Via::Down), (b, Via::Hangs)]);
        let cut_after = |net: &FakeNet, ms: i64| {
            let mut connect = std::pin::pin!(open_routed(net, &net.memory, &p.proxies, &cfg));
            assert!(connect.as_mut().now_or_never().is_none());
            net.now_ms.set(net.now_ms() + ms);
        };
        cut_after(&net, 10);
        assert_eq!(tried(&net), [a, b]);
        assert!(net.memory.is_down(&p.proxies[0], net.now_ms()));
        net.via = vec![(a, Via::Hangs), (b, Via::Down)];
        cut_after(&net, 10);
        assert_eq!(tried(&net), [b, a]);
        assert!(net.memory.is_down(&p.proxies[0], net.now_ms()));
        assert!(net.memory.all_down(&p.proxies, net.now_ms()));

        let (p, cfg) = proxied(&[a]);
        let net = FakeNet::new(&[(a, Via::Hangs)]);
        let mut cut = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
        assert!(cut.as_mut().now_or_never().is_none());
        for (known, down) in [(Hold::Failed, true), (Hold::Demoted, false)] {
            net.memory.set(&p.proxies[0], Some(known), net.now_ms());
            let mut cut = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
            assert!(cut.as_mut().now_or_never().is_none());
            drop(cut);
            assert!(net.memory.is_last(&p.proxies[0], net.now_ms()));
            assert_eq!(net.memory.is_down(&p.proxies[0], net.now_ms()), down);
            net.memory.set(&p.proxies[0], None, net.now_ms());
        }
        net.memory
            .set(&p.proxies[0], Some(Hold::Failed), net.now_ms());
        net.now_ms.set(net.now_ms() + 10);
        drop(cut);
        assert!(net.memory.is_down(&p.proxies[0], net.now_ms()));
        let net = FakeNet::new(&[(a, Via::Hangs)]);
        let mut one = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
        let mut two = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
        assert!(one.as_mut().now_or_never().is_none());
        assert!(two.as_mut().now_or_never().is_none());
        net.now_ms
            .set(net.now_ms() + i64::from(PROXY_CONNECT_MS / 2));
        drop(one);
        assert!(!net.memory.is_last(&p.proxies[0], net.now_ms()));
        drop(two);
        assert!(net.memory.is_down(&p.proxies[0], net.now_ms()));

        let (p, cfg) = proxied(&[a]);
        let mut net = FakeNet::new(&[(a, Via::Hangs)]);
        let mut connect = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
        assert!(connect.as_mut().now_or_never().is_none());
        net.now_ms.set(net.now_ms() + 1_000);
        drop(connect);
        net.via[0].1 = Via::Connects;
        route(&net, &p, &cfg).unwrap();
        net.via[0].1 = Via::Hangs;
        let mut connect = Box::pin(open_routed(&net, &net.memory, &p.proxies, &cfg));
        assert!(connect.as_mut().now_or_never().is_none());
        drop(connect);
        assert_eq!(*net.limits.borrow(), [PROXY_CONNECT_MS, PROXY_CONNECT_MS]);
    }

    #[test]
    fn no_plaintext_through_a_proxy() {
        let (mut p, _) = proxied(&["a.proxy.example"]);
        (p.tls, p.host, p.port) = (false, "127.0.0.1".into(), 11119);
        assert!(nntp_config(&p, "127.0.0.1").is_err());
        let mut cfg = nntp_config(&provider("127.0.0.1", 11119, false), "127.0.0.1").unwrap();
        cfg.tls = false;
        let net = FakeNet::new(&[("a.proxy.example", Via::Connects)]);
        assert!(route(&net, &p, &cfg).is_err());
        assert_eq!((net.direct.get(), net.proxied.borrow().len()), (0, 0));
    }

    #[test]
    fn the_worker_network_routes_through_the_proxies() {
        let (p, cfg) = proxied(&["a.proxy.example"]);
        let net = WorkerNet("p1");
        let err = open_routed(&net, &ProxyMemory::default(), &p.proxies, &cfg)
            .now_or_never()
            .unwrap()
            .err()
            .unwrap();
        assert!(hosts::proxy_failure(&err), "{err:?}");
    }
}
