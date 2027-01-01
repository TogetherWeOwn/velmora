//! Endpoint selection for a provider with several host names.
//!
//! A provider may list more host names of one account (`hosts`, next to
//! `host`): the regional servers of one service. Which one to use is set
//! per provider by `host_select`:
//!
//! - **`fastest`** (the default): the nearest server, measured, since a
//!   queue consumer has no `request.cf` to guess from. On first use in an
//!   isolate the connector probes up to [`PROBE_HOSTS`] endpoints one
//!   after the other: the time to TLS and a `200`/`201` greeting, then
//!   `QUIT` (not timed). A probe is cut once it is slower than the best so
//!   far, or after [`PROBE_TIMEOUT_MS`]. The fastest wins; a tie goes to
//!   the earlier one. A host that greets with a refusal (`400`, `502`)
//!   does not win. The winner is kept for [`HOST_PICK_TTL_MS`] per
//!   provider per isolate: no probing on every connect.
//! - **`ordered`**: no probe. `host` first, then `hosts`, in order. For a
//!   provider whose nearest server is not its fastest for posting.
//!
//! In both modes:
//!
//! - **Fallback:** a connect that cannot reach its host (socket, TLS,
//!   timeout, a dropped connection) or that the host refuses at its
//!   greeting moves on to the next endpoint, in configuration order. The
//!   one that gets through is used for [`SHORT_PICK_TTL_MS`], so that one
//!   failure does not pin a slower host for long. A reply after the
//!   greeting (a refused login, a full account) is the account's answer,
//!   not the host's: it is returned as it is, with no second connection.
//! - **A pick that goes bad is replaced:** when the endpoint tried first
//!   cannot be reached, its pick is dropped, so the next connect probes
//!   (or starts over in order). When it fails in any other way, its pick
//!   is kept at most [`SHORT_PICK_TTL_MS`] more.
//! - **No answer at all** keeps the configuration order for
//!   [`SHORT_PICK_TTL_MS`]: a provider that is down is not probed on every
//!   connect.
//! - **Concurrent connects** of one isolate do not probe again while a
//!   probe runs: they wait for its result, at most [`PROBE_WAIT_MS`]. A
//!   probe whose connect is dropped withdraws itself, so nobody waits for
//!   it.
//!
//! Probing runs inside the caller's `connect`, so under its permit, one
//! socket at a time, from the address of the same invocation: it counts
//! against `max_conns` and `max_ips` like the connect it is part of. A
//! provider with one host name is never probed and connects as before.

// No `Send` bound is intended, as in `ports`: workers-rs futures are `!Send`.
#![allow(async_fn_in_trait)]

use core::fmt;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;

use velmora::transport::Transport;

use crate::types::{BridgeError, HostSelect, ProviderConfig, Result, UnixMs};

pub const PROBE_HOSTS: usize = 4;

pub const PROBE_TIMEOUT_MS: u32 = 2_000;

pub const HOST_PICK_TTL_MS: i64 = 600_000;

pub const SHORT_PICK_TTL_MS: i64 = 60_000;

pub const PROBE_GOODBYE_MS: u32 = 1_000;

#[expect(clippy::cast_possible_wrap, reason = "four probe hosts")]
pub const PROBE_WAIT_MS: i64 =
    PROBE_HOSTS as i64 * (PROBE_TIMEOUT_MS as i64 + PROBE_GOODBYE_MS as i64) + 500;

pub const PROBE_POLL_MS: u32 = 50;

pub const HOST_CONNECT_SECS: u32 = 10;

pub const PROXY_CONNECT_SECS: u32 = 4;

pub const PROXY_DOWN_MS: i64 = 60_000;

const MAX_GREETING_BYTES: usize = 512;

#[derive(Debug)]
pub enum DialError {
    Unreachable(BridgeError),
    Refused(BridgeError),
    Account(BridgeError),
    Proxy(BridgeError),
}

impl DialError {
    pub fn classify(e: BridgeError, greeted: bool) -> DialError {
        if proxy_failure(&e) {
            return DialError::Proxy(e);
        }
        if host_failure(&e) {
            return DialError::Unreachable(e);
        }
        match e {
            BridgeError::Nntp(velmora::Error::NoPermission(text)) if !greeted => {
                DialError::Refused(BridgeError::Nntp(velmora::Error::NntpReply {
                    code: 502,
                    text,
                }))
            }
            BridgeError::Nntp(velmora::Error::NntpReply { .. }) if !greeted => {
                DialError::Refused(e)
            }
            e => DialError::Account(e),
        }
    }

    pub fn into_inner(self) -> BridgeError {
        match self {
            DialError::Unreachable(e)
            | DialError::Refused(e)
            | DialError::Account(e)
            | DialError::Proxy(e) => e,
        }
    }
}

pub trait Dialer {
    type Session;
    async fn probe(&self, host: &str, limit_ms: u32) -> Option<u32>;
    async fn dial(
        &self,
        host: &str,
        bounded: bool,
    ) -> core::result::Result<Self::Session, DialError>;
    async fn pause(&self, ms: u32);
    fn now(&self) -> UnixMs;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Picked {
    pub endpoint: usize,
    pub probed: bool,
    pub fallback: bool,
}

impl fmt::Display for Picked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "endpoint={} probed={} fallback={}",
            self.endpoint, self.probed, self.fallback
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pick {
    Probing(UnixMs),
    Chosen {
        host: String,
        until: UnixMs,
        answered: bool,
    },
}

#[derive(Debug, Default)]
pub struct HostPicker {
    picks: RefCell<BTreeMap<String, Pick>>,
}

pub fn host_failure(e: &BridgeError) -> bool {
    match e {
        BridgeError::Nntp(velmora::Error::Io(io)) => io.kind() != io::ErrorKind::InvalidInput,
        _ => false,
    }
}

pub fn proxy_failure(e: &BridgeError) -> bool {
    matches!(e, BridgeError::Nntp(velmora::Error::Io(io)) if velmora::socks5::is_proxy_failure(io))
}

impl HostPicker {
    pub fn new() -> Self {
        HostPicker::default()
    }

    pub fn chosen(&self, provider: &str, now: UnixMs) -> Option<String> {
        match self.picks.borrow().get(provider) {
            Some(Pick::Chosen { host, until, .. }) if *until > now => Some(host.clone()),
            _ => None,
        }
    }

    pub async fn connect<D: Dialer>(
        &self,
        provider: &ProviderConfig,
        d: &D,
    ) -> Result<(D::Session, Picked)> {
        let endpoints = provider.endpoints();
        if endpoints.len() == 1 {
            let session = d
                .dial(endpoints[0], false)
                .await
                .map_err(DialError::into_inner)?;
            let picked = Picked {
                endpoint: 0,
                probed: false,
                fallback: false,
            };
            return Ok((session, picked));
        }
        let (order, probed) = self.order(provider, &endpoints, d).await;
        let mut failure = None;
        for (i, &endpoint) in order.iter().enumerate() {
            let host = endpoints[endpoint];
            let last = i + 1 == order.len();
            match d.dial(host, !last).await {
                Ok(session) => {
                    if i > 0 {
                        self.choose(&provider.id, host, d.now(), SHORT_PICK_TTL_MS, true);
                    }
                    let picked = Picked {
                        endpoint,
                        probed,
                        fallback: i > 0,
                    };
                    return Ok((session, picked));
                }
                Err(e) => {
                    if i == 0 {
                        self.demote(&provider.id, host, &e, d.now());
                    }
                    match e {
                        DialError::Account(e) | DialError::Proxy(e) => return Err(e),
                        other => failure = Some(other.into_inner()),
                    }
                }
            }
        }
        Err(failure.unwrap_or(BridgeError::Invalid("no endpoint")))
    }

    fn choose(&self, provider: &str, host: &str, now: UnixMs, ttl: i64, answered: bool) {
        self.picks.borrow_mut().insert(
            provider.to_string(),
            Pick::Chosen {
                host: host.to_string(),
                until: UnixMs(now.0.saturating_add(ttl)),
                answered,
            },
        );
    }

    fn demote(&self, provider: &str, host: &str, e: &DialError, now: UnixMs) {
        let mut picks = self.picks.borrow_mut();
        let Some(Pick::Chosen {
            host: picked,
            until,
            answered,
        }) = picks.get_mut(provider)
        else {
            return;
        };
        if picked != host {
            return;
        }
        if matches!(e, DialError::Unreachable(_)) && *answered {
            picks.remove(provider);
        } else {
            *until = UnixMs(until.0.min(now.0.saturating_add(SHORT_PICK_TTL_MS)));
        }
    }

    async fn order<D: Dialer>(
        &self,
        provider: &ProviderConfig,
        endpoints: &[&str],
        d: &D,
    ) -> (Vec<usize>, bool) {
        let started = d.now();
        let (first, probed) = loop {
            let now = d.now();
            let pick = self.picks.borrow().get(&provider.id).cloned();
            match pick {
                Some(Pick::Chosen { host, until, .. }) if until > now => {
                    if let Some(i) = endpoints.iter().position(|e| *e == host) {
                        break (i, false);
                    }
                }
                Some(Pick::Probing(since))
                    if now.within(since, PROBE_WAIT_MS)
                        && now.0.saturating_sub(started.0) < PROBE_WAIT_MS =>
                {
                    d.pause(PROBE_POLL_MS).await;
                    continue;
                }
                _ => {}
            }
            break match provider.host_select {
                HostSelect::Ordered => (0, false),
                HostSelect::Fastest => (self.probe(provider, endpoints, d).await, true),
            };
        };
        let mut order = vec![first];
        order.extend((0..endpoints.len()).filter(|i| *i != first));
        (order, probed)
    }

    async fn probe<D: Dialer>(
        &self,
        provider: &ProviderConfig,
        endpoints: &[&str],
        d: &D,
    ) -> usize {
        let since = d.now();
        self.picks
            .borrow_mut()
            .insert(provider.id.clone(), Pick::Probing(since));
        let mut guard = ProbeGuard {
            picks: &self.picks,
            provider: &provider.id,
            since,
            done: false,
        };
        let mut best: Option<(usize, u32)> = None;
        for (i, host) in endpoints.iter().enumerate().take(PROBE_HOSTS) {
            let limit = best.map_or(PROBE_TIMEOUT_MS, |(_, ms)| ms.min(PROBE_TIMEOUT_MS));
            if let Some(ms) = d.probe(host, limit).await {
                if ms <= limit && best.is_none_or(|(_, b)| ms < b) {
                    best = Some((i, ms));
                }
            }
        }
        guard.done = true;
        let now = d.now();
        match best {
            Some((i, _)) => {
                self.choose(&provider.id, endpoints[i], now, HOST_PICK_TTL_MS, true);
                i
            }
            None => {
                self.choose(&provider.id, endpoints[0], now, SHORT_PICK_TTL_MS, false);
                0
            }
        }
    }
}

struct ProbeGuard<'a> {
    picks: &'a RefCell<BTreeMap<String, Pick>>,
    provider: &'a str,
    since: UnixMs,
    done: bool,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut picks = self.picks.borrow_mut();
        if picks.get(self.provider) == Some(&Pick::Probing(self.since)) {
            picks.remove(self.provider);
        }
    }
}

pub async fn greeting<T: Transport>(socket: &mut T) -> Option<u16> {
    let mut line = Vec::with_capacity(64);
    let mut buf = [0u8; 128];
    loop {
        match socket.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                line.extend_from_slice(&buf[..n]);
                if let Some(end) = line.windows(2).position(|w| w == b"\r\n") {
                    let line = &line[..end];
                    let code = line.get(..3)?;
                    if !code.iter().all(u8::is_ascii_digit)
                        || !matches!(line.get(3), None | Some(b' '))
                    {
                        return None;
                    }
                    return core::str::from_utf8(code).ok()?.parse().ok();
                }
                if line.len() > MAX_GREETING_BYTES {
                    return None;
                }
            }
        }
    }
}

pub fn ready(code: Option<u16>) -> bool {
    matches!(code, Some(200 | 201))
}

pub async fn goodbye<T: Transport>(socket: &mut T, greeted: bool) {
    if greeted {
        let _ = socket.write_all(b"QUIT\r\n").await;
    }
    let _ = socket.shutdown().await;
}

pub fn timed_out() -> BridgeError {
    BridgeError::Nntp(velmora::Error::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "nntp connect ran out of time",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::cell::Cell;
    use std::collections::VecDeque;

    fn provider(host: &str, hosts: &[&str]) -> ProviderConfig {
        let mut p: ProviderConfig = serde_json::from_value(serde_json::json!({
            "id": "p6", "host": host, "port": 563, "tls": true, "user": "u", "pass": "pw",
            "backbone": "bb", "post": true, "read": false, "max_conns": 8
        }))
        .unwrap();
        p.hosts = hosts.iter().map(|h| h.to_string()).collect();
        p
    }

    #[derive(Default)]
    struct Net {
        probe_ms: BTreeMap<&'static str, Option<u32>>,
        down: RefCell<Vec<&'static str>>,
        refuses: Vec<&'static str>,
        now: Cell<i64>,
        calls: RefCell<Vec<String>>,
        paused: Cell<u32>,
        finish_probe: RefCell<Option<(std::rc::Rc<HostPicker>, &'static str)>>,
        yields: bool,
        greets_502: RefCell<Vec<&'static str>>,
        proxies_down: Cell<bool>,
    }

    trait ConnectHost {
        async fn connect_host(&self, p: &ProviderConfig, n: &Net) -> Result<String>;
    }

    impl ConnectHost for HostPicker {
        async fn connect_host(&self, p: &ProviderConfig, n: &Net) -> Result<String> {
            self.connect(p, n).await.map(|(session, _)| session)
        }
    }

    impl Net {
        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
        fn probes(&self) -> usize {
            self.calls()
                .iter()
                .filter(|c| c.starts_with("probe"))
                .count()
        }
    }

    impl Dialer for Net {
        type Session = String;
        async fn probe(&self, host: &str, limit_ms: u32) -> Option<u32> {
            self.calls
                .borrow_mut()
                .push(format!("probe {host} {limit_ms}"));
            if self.yields {
                tokio::task::yield_now().await;
            }
            let ms = self.probe_ms.get(host).copied().flatten();
            match ms {
                Some(ms) if ms <= limit_ms => {
                    self.now.set(self.now.get() + i64::from(ms));
                    Some(ms)
                }
                _ => {
                    self.now.set(self.now.get() + i64::from(limit_ms));
                    None
                }
            }
        }
        async fn dial(&self, host: &str, bounded: bool) -> core::result::Result<String, DialError> {
            self.calls
                .borrow_mut()
                .push(format!("dial {host} {bounded}"));
            if self.proxies_down.get() {
                return Err(DialError::classify(proxies_down(), false));
            }
            if self.down.borrow().contains(&host) {
                return Err(DialError::classify(timed_out(), false));
            }
            if self.greets_502.borrow().contains(&host) {
                let e = BridgeError::Nntp(velmora::Error::NoPermission("502".into()));
                return Err(DialError::classify(e, false));
            }
            if self.refuses.contains(&host) {
                let e = BridgeError::Nntp(velmora::Error::NoPermission("502".into()));
                return Err(DialError::classify(e, true));
            }
            Ok(host.to_string())
        }
        async fn pause(&self, ms: u32) {
            if let Some((picker, host)) = self.finish_probe.borrow_mut().take() {
                picker.choose("p6", host, self.now(), HOST_PICK_TTL_MS, true);
            }
            if self.yields {
                tokio::task::yield_now().await;
            }
            self.paused.set(self.paused.get() + ms);
            self.now.set(self.now.get() + i64::from(ms));
        }
        fn now(&self) -> UnixMs {
            UnixMs(self.now.get())
        }
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        f.now_or_never().expect("the fake network never waits")
    }

    fn net(probes: &[(&'static str, Option<u32>)]) -> Net {
        Net {
            probe_ms: probes.iter().copied().collect(),
            now: Cell::new(1_000_000),
            ..Net::default()
        }
    }

    #[test]
    fn one_host_is_dialled_without_a_probe() {
        let n = net(&[]);
        let picker = HostPicker::new();
        let s = run(picker.connect_host(&provider("a", &[]), &n)).unwrap();
        assert_eq!(s, "a");
        assert_eq!(n.calls(), ["dial a false"]);
        assert_eq!(picker.chosen("p6", n.now()), None);
    }

    #[test]
    fn the_fastest_host_wins_and_slower_probes_are_cut_at_the_best() {
        let n = net(&[("a", Some(400)), ("b", Some(150)), ("c", Some(300))]);
        let picker = HostPicker::new();
        let s = run(picker.connect_host(&provider("a", &["b", "c"]), &n)).unwrap();
        assert_eq!(s, "b");
        assert_eq!(
            n.calls(),
            ["probe a 2000", "probe b 400", "probe c 150", "dial b true"]
        );
        assert_eq!(picker.chosen("p6", n.now()).as_deref(), Some("b"));
    }

    #[test]
    fn a_tie_goes_to_the_earlier_host() {
        let n = net(&[("a", Some(200)), ("b", Some(200))]);
        let picker = HostPicker::new();
        assert_eq!(
            run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap(),
            "a"
        );
    }

    #[test]
    fn the_winner_is_kept_for_the_ttl_then_probed_again() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        run(picker.connect_host(&p, &n)).unwrap();
        assert_eq!(n.probes(), 2);
        n.now.set(n.now.get() + HOST_PICK_TTL_MS - 1_000);
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "b");
        assert_eq!(n.probes(), 2);
        assert_eq!(n.calls().last().unwrap(), "dial b true");
        n.now.set(n.now.get() + 2_000);
        run(picker.connect_host(&p, &n)).unwrap();
        assert_eq!(n.probes(), 4);
    }

    #[test]
    fn the_cache_is_per_provider() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap();
        let mut other = provider("a", &["b"]);
        other.id = "p7".into();
        run(picker.connect_host(&other, &n)).unwrap();
        assert_eq!(n.probes(), 4);
    }

    #[test]
    fn a_failed_winner_falls_back_in_order_and_the_next_becomes_the_winner() {
        let n = net(&[("a", Some(300)), ("b", Some(100)), ("c", Some(200))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b", "c"]);
        run(picker.connect_host(&p, &n)).unwrap();
        n.down.borrow_mut().push("b");
        n.calls.borrow_mut().clear();
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "a");
        assert_eq!(n.calls(), ["dial b true", "dial a true"]);
        assert_eq!(picker.chosen("p6", n.now()).as_deref(), Some("a"));
        n.calls.borrow_mut().clear();
        run(picker.connect_host(&p, &n)).unwrap();
        assert_eq!(n.calls(), ["dial a true"]);
        n.down.borrow_mut().clear();
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS);
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "b");
        assert_eq!(n.probes(), 3);
    }

    #[test]
    fn only_the_last_attempt_runs_unbounded_and_every_host_down_is_the_last_error() {
        let n = net(&[("a", Some(100)), ("b", Some(200))]);
        n.down.borrow_mut().extend(["a", "b"]);
        let picker = HostPicker::new();
        let err = run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap_err();
        assert!(host_failure(&err));
        assert_eq!(
            n.calls(),
            ["probe a 2000", "probe b 100", "dial a true", "dial b false"]
        );
    }

    #[test]
    fn a_refusal_by_the_account_is_not_a_host_failure() {
        let mut n = net(&[("a", Some(100)), ("b", Some(200))]);
        n.refuses = vec!["a"];
        let picker = HostPicker::new();
        let err = run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap_err();
        assert!(!host_failure(&err));
        assert_eq!(n.calls().last().unwrap(), "dial a true");
        assert_eq!(picker.chosen("p6", n.now()).as_deref(), Some("a"));
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS);
        assert_eq!(picker.chosen("p6", n.now()), None);
    }

    #[test]
    fn a_winner_that_refuses_at_its_greeting_falls_back_and_is_replaced() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "b");
        n.greets_502.borrow_mut().push("b");
        n.calls.borrow_mut().clear();
        let (session, picked) = run(picker.connect(&p, &n)).unwrap();
        assert_eq!(session, "a");
        assert_eq!(
            picked,
            Picked {
                endpoint: 0,
                probed: false,
                fallback: true
            }
        );
        assert_eq!(n.calls(), ["dial b true", "dial a false"]);
        assert_eq!(picker.chosen("p6", n.now()).as_deref(), Some("a"));
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS);
        assert_eq!(picker.chosen("p6", n.now()), None);
    }

    #[test]
    fn every_endpoint_refusing_at_its_greeting_returns_the_refusal() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        run(picker.connect_host(&p, &n)).unwrap();
        n.greets_502.borrow_mut().extend(["a", "b"]);
        let err = run(picker.connect_host(&p, &n)).unwrap_err();
        assert!(matches!(
            err,
            BridgeError::Nntp(velmora::Error::NntpReply { code: 502, .. })
        ));
        assert_eq!(picker.chosen("p6", n.now()).as_deref(), Some("b"));
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS);
        assert_eq!(picker.chosen("p6", n.now()), None);
    }

    #[test]
    fn an_unreachable_winner_is_dropped_even_when_the_fallback_fails_too() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        run(picker.connect_host(&p, &n)).unwrap();
        n.down.borrow_mut().extend(["a", "b"]);
        assert!(host_failure(&run(picker.connect_host(&p, &n)).unwrap_err()));
        assert_eq!(picker.chosen("p6", n.now()), None);
        n.down.borrow_mut().clear();
        n.calls.borrow_mut().clear();
        let (_, picked) = run(picker.connect(&p, &n)).unwrap();
        assert!(picked.probed);
        assert_eq!(n.probes(), 2);
    }

    #[test]
    fn an_outage_is_not_probed_on_every_connect() {
        let n = net(&[("a", None), ("b", None)]);
        n.down.borrow_mut().extend(["a", "b"]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        assert!(run(picker.connect_host(&p, &n)).is_err());
        assert_eq!(n.probes(), 2);
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS - 1_000);
        assert!(run(picker.connect_host(&p, &n)).is_err());
        assert_eq!(n.probes(), 2, "{:?}", n.calls());
        n.now.set(n.now.get() + 2_000);
        assert!(run(picker.connect_host(&p, &n)).is_err());
        assert_eq!(n.probes(), 4);
    }

    #[test]
    fn ordered_dials_in_configuration_order_without_probing() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let mut p = provider("a", &["b"]);
        p.host_select = HostSelect::Ordered;
        let (session, picked) = run(picker.connect(&p, &n)).unwrap();
        assert_eq!(session, "a");
        assert_eq!(
            picked,
            Picked {
                endpoint: 0,
                probed: false,
                fallback: false
            }
        );
        n.down.borrow_mut().push("a");
        let (session, picked) = run(picker.connect(&p, &n)).unwrap();
        assert_eq!(
            (session.as_str(), picked.endpoint, picked.fallback),
            ("b", 1, true)
        );
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "b");
        n.down.borrow_mut().clear();
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS);
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "a");
        assert_eq!(n.probes(), 0);
    }

    #[test]
    fn a_greeting_refusal_is_the_hosts_and_a_login_refusal_the_accounts() {
        let no = || BridgeError::Nntp(velmora::Error::NoPermission("502".into()));
        match DialError::classify(no(), false) {
            DialError::Refused(BridgeError::Nntp(velmora::Error::NntpReply { code, text })) => {
                assert_eq!((code, text.as_str()), (502, "502"));
            }
            _ => panic!("a greeting 502 is the host's refusal"),
        }
        assert!(matches!(
            DialError::classify(no(), true),
            DialError::Account(BridgeError::Nntp(velmora::Error::NoPermission(_)))
        ));
        let busy = || {
            BridgeError::Nntp(velmora::Error::NntpReply {
                code: 400,
                text: "busy".into(),
            })
        };
        assert!(matches!(
            DialError::classify(busy(), false),
            DialError::Refused(_)
        ));
        assert!(matches!(
            DialError::classify(timed_out(), true),
            DialError::Unreachable(_)
        ));
        let auth = BridgeError::Nntp(velmora::Error::AuthFailed("481".into()));
        assert!(matches!(
            DialError::classify(auth, true),
            DialError::Account(_)
        ));
        assert!(!ready(Some(502)) && !ready(Some(400)));
    }

    fn proxies_down() -> BridgeError {
        BridgeError::Nntp(velmora::Error::Io(velmora::socks5::proxy_failure(
            std::io::ErrorKind::ConnectionRefused,
            velmora::socks5::ERR_IO,
        )))
    }

    #[test]
    fn a_proxy_failure_is_its_own_class() {
        for greeted in [false, true] {
            assert!(matches!(
                DialError::classify(proxies_down(), greeted),
                DialError::Proxy(_)
            ));
        }
        assert!(proxy_failure(&proxies_down()));
        let plain = BridgeError::Nntp(velmora::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            velmora::socks5::ERR_IO,
        )));
        assert!(!proxy_failure(&plain) && host_failure(&plain));
        assert!(matches!(
            DialError::classify(plain, false),
            DialError::Unreachable(_)
        ));
        assert!(!proxy_failure(&timed_out()));
    }

    #[test]
    fn a_proxy_failure_tries_no_other_endpoint() {
        let n = net(&[("a", Some(30)), ("b", Some(10)), ("c", Some(20))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b", "c"]);
        n.proxies_down.set(true);
        let err = run(picker.connect_host(&p, &n)).unwrap_err();
        assert!(proxy_failure(&err));
        let dials = |n: &Net| n.calls().iter().filter(|c| c.starts_with("dial")).count();
        assert_eq!(dials(&n), 1);
        n.proxies_down.set(false);
        let probes = n.probes();
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "b");
        assert_eq!((n.probes(), dials(&n)), (probes, 2));
    }

    #[test]
    fn no_answer_keeps_configuration_order_briefly() {
        let n = net(&[("a", None), ("b", None)]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "a");
        assert_eq!(n.probes(), 2);
        n.now.set(n.now.get() + SHORT_PICK_TTL_MS - 1_000);
        run(picker.connect_host(&p, &n)).unwrap();
        assert_eq!(n.probes(), 2);
        n.now.set(n.now.get() + 2_000);
        run(picker.connect_host(&p, &n)).unwrap();
        assert_eq!(n.probes(), 4);
    }

    #[test]
    fn at_most_probe_hosts_are_probed_and_later_ones_are_fallbacks() {
        let n = net(&[
            ("a", Some(500)),
            ("b", Some(400)),
            ("c", Some(300)),
            ("d", Some(200)),
            ("e", Some(10)),
        ]);
        let picker = HostPicker::new();
        let p = provider("a", &["b", "c", "d", "e"]);
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "d");
        assert_eq!(n.probes(), PROBE_HOSTS);
        assert!(!n.calls().iter().any(|c| c.starts_with("probe e")));
        n.down.borrow_mut().extend(["a", "b", "c", "d"]);
        n.calls.borrow_mut().clear();
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "e");
        assert_eq!(
            n.calls(),
            [
                "dial d true",
                "dial a true",
                "dial b true",
                "dial c true",
                "dial e false"
            ]
        );
    }

    #[test]
    fn a_connect_waits_for_a_running_probe_and_uses_its_winner() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = std::rc::Rc::new(HostPicker::new());
        picker
            .picks
            .borrow_mut()
            .insert("p6".into(), Pick::Probing(n.now()));
        *n.finish_probe.borrow_mut() = Some((picker.clone(), "b"));
        assert_eq!(
            run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap(),
            "b"
        );
        assert_eq!(n.paused.get(), PROBE_POLL_MS);
        assert_eq!(n.probes(), 0);
        assert_eq!(n.calls(), ["dial b true"]);
    }

    #[test]
    fn a_lost_probe_is_given_up_after_the_wait() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        picker
            .picks
            .borrow_mut()
            .insert("p6".into(), Pick::Probing(n.now()));
        assert_eq!(run(picker.connect_host(&p, &n)).unwrap(), "b");
        assert!(n.paused.get() as i64 >= PROBE_WAIT_MS - i64::from(PROBE_POLL_MS));
        assert!((n.paused.get() as i64) < PROBE_WAIT_MS + i64::from(PROBE_POLL_MS));
        assert_eq!(n.probes(), 2);
    }

    #[test]
    fn a_cached_host_no_longer_listed_is_probed_again() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        picker.choose("p6", "gone", n.now(), HOST_PICK_TTL_MS, true);
        assert_eq!(
            run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap(),
            "b"
        );
        assert_eq!(n.probes(), 2);
    }

    #[test]
    fn the_wait_covers_a_whole_probe_and_leaves_a_read_time() {
        let probe = PROBE_HOSTS as i64 * i64::from(PROBE_TIMEOUT_MS + PROBE_GOODBYE_MS);
        assert!(probe < PROBE_WAIT_MS);
        let read_ms = i64::from(crate::ports::READ_CALL_SECS) * 1000;
        assert!(read_ms - PROBE_WAIT_MS >= 5_000);
    }

    #[test]
    fn host_failure_classes() {
        assert!(host_failure(&timed_out()));
        let refused_policy = BridgeError::Nntp(velmora::Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "policy",
        )));
        assert!(!host_failure(&refused_policy));
        let eof = BridgeError::Nntp(velmora::Error::Io(io::ErrorKind::UnexpectedEof.into()));
        assert!(host_failure(&eof));
        assert!(!host_failure(&BridgeError::Nntp(
            velmora::Error::AuthFailed("481".into())
        )));
        assert!(!host_failure(&BridgeError::Nntp(
            velmora::Error::NntpReply {
                code: 400,
                text: "busy".into()
            }
        )));
    }

    struct Script {
        reads: VecDeque<io::Result<Vec<u8>>>,
        written: Vec<u8>,
        shut: bool,
    }

    impl Script {
        fn new(reads: Vec<io::Result<&[u8]>>) -> Self {
            Script {
                reads: reads.into_iter().map(|r| r.map(<[u8]>::to_vec)).collect(),
                written: Vec::new(),
                shut: false,
            }
        }
    }

    impl Transport for Script {
        async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.reads.pop_front() {
                None => Ok(0),
                Some(Err(e)) => Err(e),
                Some(Ok(chunk)) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.reads.push_front(Ok(chunk[n..].to_vec()));
                    }
                    Ok(n)
                }
            }
        }
        async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
            self.written.extend_from_slice(buf);
            Ok(())
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            self.shut = true;
            Ok(())
        }
    }

    #[test]
    fn greeting_reads_one_reply_line_and_goodbye_says_quit() {
        let mut s = Script::new(vec![Ok(b"200 news.example rea"), Ok(b"dy\r\n")]);
        let code = run(greeting(&mut s));
        assert_eq!(code, Some(200));
        assert!(ready(code));
        run(goodbye(&mut s, code.is_some()));
        assert_eq!(s.written, b"QUIT\r\n");
        assert!(s.shut);
        assert!(ready(Some(201)));
    }

    #[test]
    fn greeting_requires_a_space_or_end_of_line_after_the_code() {
        let mut malformed = Script::new(vec![Ok(b"2000 same\r\n")]);
        assert_eq!(run(greeting(&mut malformed)), None);

        let mut split = Script::new(vec![Ok(b"201"), Ok(b"x same\r\n")]);
        assert_eq!(run(greeting(&mut split)), None);

        let mut bare = Script::new(vec![Ok(b"201\r\n")]);
        assert_eq!(run(greeting(&mut bare)), Some(201));
    }

    #[test]
    fn a_refusing_greeting_is_not_ready() {
        for (line, code) in [
            (&b"502 too many connections\r\n"[..], 502),
            (&b"400 service unavailable\r\n"[..], 400),
        ] {
            let mut s = Script::new(vec![Ok(line)]);
            assert_eq!(run(greeting(&mut s)), Some(code));
            assert!(!ready(Some(code)));
        }
        assert!(!ready(None));
    }

    #[test]
    fn greeting_refuses_silence_garbage_and_errors() {
        for reads in [
            vec![],
            vec![Ok(&b"HTTP/1.1 400 Bad\r\n"[..])],
            vec![Ok(&b"2\r\n"[..])],
            vec![Err(io::ErrorKind::ConnectionReset.into())],
            vec![Ok(&[b'2'; 600][..])],
        ] {
            let mut s = Script::new(reads);
            assert_eq!(run(greeting(&mut s)), None);
            run(goodbye(&mut s, false));
            assert!(s.written.is_empty());
            assert!(s.shut);
        }
    }

    fn yielding(probes: &[(&'static str, Option<u32>)]) -> Net {
        Net {
            yields: true,
            ..net(probes)
        }
    }

    #[tokio::test]
    async fn concurrent_connects_probe_once() {
        let n = yielding(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        let (x, y, z) = tokio::join!(
            picker.connect_host(&p, &n),
            picker.connect_host(&p, &n),
            picker.connect_host(&p, &n)
        );
        assert_eq!(
            (x.unwrap(), y.unwrap(), z.unwrap()),
            ("b".into(), "b".into(), "b".into())
        );
        assert_eq!(n.probes(), 2, "{:?}", n.calls());
        assert!(n.paused.get() > 0);
        let picks = tokio::join!(picker.connect(&p, &n), picker.connect(&p, &n));
        assert!(!picks.0.unwrap().1.probed && !picks.1.unwrap().1.probed);
    }

    #[tokio::test]
    async fn a_dropped_probe_does_not_hold_up_the_next_connect() {
        let n = yielding(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        let p = provider("a", &["b"]);
        {
            let first = picker.connect_host(&p, &n);
            let mut first = std::pin::pin!(first);
            assert!(first.as_mut().now_or_never().is_none());
            assert!(matches!(
                picker.picks.borrow().get("p6"),
                Some(Pick::Probing(_))
            ));
        }
        assert!(picker.picks.borrow().get("p6").is_none());
        assert_eq!(picker.connect_host(&p, &n).await.unwrap(), "b");
        assert_eq!(n.paused.get(), 0);
        assert_eq!(n.probes(), 3);
    }

    #[test]
    fn a_probe_a_moment_ahead_is_waited_for() {
        for ahead in [1, 24, 5_000] {
            let n = net(&[("a", Some(400)), ("b", Some(150))]);
            let picker = std::rc::Rc::new(HostPicker::new());
            picker
                .picks
                .borrow_mut()
                .insert("p6".into(), Pick::Probing(UnixMs(n.now().0 + ahead)));
            *n.finish_probe.borrow_mut() = Some((picker.clone(), "b"));
            assert_eq!(
                run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap(),
                "b"
            );
            assert_eq!(n.paused.get(), PROBE_POLL_MS, "{ahead} ms ahead");
            assert_eq!(n.probes(), 0, "{ahead} ms ahead");
        }
    }

    #[test]
    fn a_lost_probe_marked_ahead_is_given_up_after_one_wait() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        picker
            .picks
            .borrow_mut()
            .insert("p6".into(), Pick::Probing(UnixMs(n.now().0 + 5_000)));
        assert_eq!(
            run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap(),
            "b"
        );
        assert!(n.paused.get() as i64 >= PROBE_WAIT_MS - i64::from(PROBE_POLL_MS));
        assert!((n.paused.get() as i64) < PROBE_WAIT_MS + i64::from(PROBE_POLL_MS));
        assert_eq!(n.probes(), 2);
    }

    #[test]
    fn a_probe_from_the_future_is_not_waited_for() {
        let n = net(&[("a", Some(400)), ("b", Some(150))]);
        let picker = HostPicker::new();
        picker
            .picks
            .borrow_mut()
            .insert("p6".into(), Pick::Probing(UnixMs(n.now().0 + 60_000)));
        assert_eq!(
            run(picker.connect_host(&provider("a", &["b"]), &n)).unwrap(),
            "b"
        );
        assert_eq!(n.paused.get(), 0);
    }
}
