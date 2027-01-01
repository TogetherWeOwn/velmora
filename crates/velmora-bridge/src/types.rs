//! Contract types shared by every bridge lane (frozen with the contract).
//!
//! Conventions:
//! - Every stored or compared time is [`UnixMs`]. [`UnixSecs`] exists only at
//!   protocol edges (SigV4, `Last-Modified`, NNTP dates). No bare `i64`
//!   timestamp crosses a port.
//! - Enums that mirror a D1 `CHECK (… IN (…))` column carry the exact
//!   column strings (`as_str` / `parse` / `ALL`); `tests/contract.rs` checks
//!   them against `migrations/0001_init.sql`.
//! - Nothing here holds plaintext secrets in `Debug` output.

use core::fmt;

use futures_util::stream::LocalBoxStream;
use serde::{Deserialize, Serialize};
use velmora_s3_proto::ChecksumAlgorithm;
use zeroize::Zeroize;

pub type Result<T> = core::result::Result<T, BridgeError>;

/// Reserved for the operator's release checks. It is not a managed workspace.
pub(crate) const OPS_TENANT_REF: &str = "ops-canary";

/// Why a managed customer's catalogue transaction rolled back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomerQuotaRefusal {
    BucketLimit,
    StorageLimit,
    UsageNotReady,
}

/// Every failure a port or the service core reports. Messages are classes
/// or SQL text only: never request secrets, key material or provider reply
/// text with credentials.
#[derive(Debug)]
#[non_exhaustive]
pub enum BridgeError {
    /// The `tx_guard` CHECK of a guarded batch fired; the batch wrote
    /// nothing (`Catalog` maps this to [`crate::ports::Guard::Lost`]).
    GuardFailed,
    /// The `tx_closed` CHECK of a batch fired: a replay of the recovery
    /// records is under way, and the batch wrote nothing. A distinct
    /// failure, so the caller knows the reason without reading it again.
    CatalogueClosed,
    /// A write of a replay came after that replay had ended, or after a
    /// later one had taken its place. Its batch wrote nothing.
    ReplayOver,
    /// The customer quota check rejected the transaction.
    CustomerQuota(CustomerQuotaRefusal),
    NotImplemented(&'static str),
    Sql(String),
    Blob(String),
    /// NNTP failure from the engine. Its `Debug` redacts auth reply text.
    Nntp(velmora::Error),
    Queue(String),
    /// Key wrap / unwrap / seal / open failure (class only).
    Crypto(&'static str),
    Config(crate::config::ConfigError),
    Invalid(&'static str),
}

impl BridgeError {
    pub fn is_pg_overloaded(&self) -> bool {
        matches!(self, Self::Sql(class) if class == "pg: overloaded")
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BridgeError::GuardFailed => f.write_str("guarded batch lost its guard"),
            BridgeError::CatalogueClosed => {
                f.write_str("the catalogue takes no create while a replay is under way")
            }
            BridgeError::ReplayOver => {
                f.write_str("the replay this write belongs to is no longer under way")
            }
            BridgeError::CustomerQuota(reason) => f.write_str(match reason {
                CustomerQuotaRefusal::BucketLimit => "customer bucket limit reached",
                CustomerQuotaRefusal::StorageLimit => "customer storage limit reached",
                CustomerQuotaRefusal::UsageNotReady => "customer usage counters are not ready",
            }),
            BridgeError::NotImplemented(what) => write!(f, "not implemented: {what}"),
            BridgeError::Sql(m) => write!(f, "sql: {m}"),
            BridgeError::Blob(m) => write!(f, "blob: {m}"),
            BridgeError::Nntp(e) => write!(f, "nntp: {e}"),
            BridgeError::Queue(m) => write!(f, "queue: {m}"),
            BridgeError::Crypto(c) => write!(f, "crypto: {c}"),
            BridgeError::Config(e) => write!(f, "config: {e}"),
            BridgeError::Invalid(c) => write!(f, "invalid: {c}"),
        }
    }
}

impl std::error::Error for BridgeError {}

impl From<velmora::Error> for BridgeError {
    fn from(e: velmora::Error) -> Self {
        BridgeError::Nntp(e)
    }
}

impl From<crate::config::ConfigError> for BridgeError {
    fn from(e: crate::config::ConfigError) -> Self {
        BridgeError::Config(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMs(pub i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixSecs(pub i64);

impl UnixMs {
    pub const ZERO: UnixMs = UnixMs(0);

    pub fn secs(self) -> UnixSecs {
        UnixSecs(self.0.div_euclid(1000))
    }

    pub fn plus_secs(self, secs: u32) -> UnixMs {
        UnixMs(self.0.saturating_add(i64::from(secs) * 1000))
    }

    pub fn plus_ms(self, ms: i64) -> UnixMs {
        UnixMs(self.0.saturating_add(ms))
    }

    /// The invocations of one isolate each read a clock of their own,
    /// which stands still between that invocation's events, so `self`
    /// can be a few milliseconds less than an `at` written a moment
    /// before: a negative age is recent, not old. An `at` a whole
    /// `window` or more ahead is no such reading order but a clock that
    /// jumped, and counts as old, so it cannot be kept forever.
    pub fn within(self, at: UnixMs, window: i64) -> bool {
        self.0.saturating_sub(at.0).saturating_abs() < window
    }

    /// For a `since` this same invocation read from its own clock. A clock
    /// that went back says nothing about how long the wait was, so a negative
    /// age counts as too long. For any other time use [`Self::within`].
    pub fn own_wait_under(self, since: UnixMs, limit: i64) -> bool {
        let waited = self.0.saturating_sub(since.0);
        waited >= 0 && waited < limit
    }
}

impl UnixSecs {
    pub fn ms(self) -> UnixMs {
        UnixMs(self.0.saturating_mul(1000))
    }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
}

macro_rules! id_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Wraps an id read from the catalogue or a job. Not validated:
            /// the catalogue is trusted and jobs only name rows.
            pub fn new(s: impl Into<String>) -> Self {
                $name(s.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(
    /// `b_<16 hex>`.
    BucketId
);
id_type!(
    /// `g_<13 hex ms><16 hex rand>`: sorts by creation time.
    GenerationId
);
id_type!(
    /// `x_<26 hex>`.
    ExtentId
);
id_type!(
    /// 32 hex, random. Never an authorization boundary (§A.4).
    UploadId
);
id_type!(
    /// `w_<32 hex>`, random: one request that stores its body as several
    /// slices.
    WriteId
);

impl BucketId {
    pub fn mint(rand: [u8; 8]) -> Self {
        let mut s = String::with_capacity(18);
        s.push_str("b_");
        push_hex(&mut s, &rand);
        BucketId(s)
    }
}

impl GenerationId {
    /// `now` is clamped to `0..16^13` so the id is always 31 characters.
    pub fn mint(now: UnixMs, rand: [u8; 8]) -> Self {
        let ms = now.0.clamp(0, 0x000f_ffff_ffff_ffff);
        let mut s = format!("g_{ms:013x}");
        push_hex(&mut s, &rand);
        GenerationId(s)
    }
}

/// `len` lowercase hexadecimal digits, as every id is minted with.
fn hex_digits(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl GenerationId {
    /// An id a client names. Only the form is checked.
    pub fn parse(s: &str) -> Option<Self> {
        hex_digits(s.strip_prefix("g_")?, 29).then(|| GenerationId(s.to_owned()))
    }

    /// `g_` and 29 zeros. No delete held to it deletes anything: a client
    /// asks with it whether the copy of an upload is in its place.
    pub fn is_zero(&self) -> bool {
        self.0.bytes().skip(2).all(|b| b == b'0')
    }
}

impl ExtentId {
    pub fn mint(rand: [u8; 13]) -> Self {
        let mut s = String::with_capacity(28);
        s.push_str("x_");
        push_hex(&mut s, &rand);
        ExtentId(s)
    }

    pub fn safety_key(&self) -> String {
        format!("x/{}", self.0)
    }

    pub fn cache_key(&self) -> String {
        format!("c/{}", self.0)
    }
}

impl WriteId {
    pub fn mint(rand: [u8; 16]) -> Self {
        let mut s = String::with_capacity(34);
        s.push_str("w_");
        push_hex(&mut s, &rand);
        WriteId(s)
    }
}

impl UploadId {
    pub fn mint(rand: [u8; 16]) -> Self {
        let mut s = String::with_capacity(32);
        push_hex(&mut s, &rand);
        UploadId(s)
    }

    /// An id a client names. Only the form is checked.
    pub fn parse(s: &str) -> Option<Self> {
        hex_digits(s, 32).then(|| UploadId(s.to_owned()))
    }
}

macro_rules! db_enum {
    ($(#[$doc:meta])* $name:ident { $($variant:ident => $s:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $s)] $variant),+
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $s),+ }
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s { $($s => Some($name::$variant),)+ _ => None }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

db_enum!(
    OutboxStage { Post => "post", Verify => "verify", Release => "release", Done => "done", Cancelled => "cancelled", Dead => "dead" }
);
db_enum!(
    SafetyState { Held => "held", Releasing => "releasing", Released => "released", Deleted => "deleted" }
);
db_enum!(
    Perm { Rw => "rw", Ro => "ro" }
);
db_enum!(
    KeyStatus { Active => "active", Disabled => "disabled" }
);
db_enum!(
    GenerationState { Live => "live", Superseded => "superseded", Deleted => "deleted" }
);
db_enum!(
    ExtentState { Staged => "staged", Committed => "committed" }
);
db_enum!(
    ArticleState { Planned => "planned", Posted => "posted" }
);
db_enum!(
    VerifyResult { Ok => "ok", Missing => "missing", Corrupt => "corrupt", Error => "error" }
);
db_enum!(
    /// How a verification row checked the articles.
    ///
    /// - `Body`: every article was read and its payload hash compared.
    /// - `Sampled`: the same full read, made because the extent fell in
    ///   the sample of the light check (`VERIFY_MODE=light`) or because
    ///   its backbone is read in full for a while after a failed read.
    /// - `Stat`: the provider only said that it has the articles.
    /// - `Size`: the provider has every article and the size it stores
    ///   for each is the size of the article that was posted
    ///   ([`crate::verify::size_bounds`]).
    ///
    /// A `Stat` pass is never a check of the bytes: a provider can answer
    /// `STAT` for an article whose `BODY` it no longer serves. A `Size`
    /// pass says that the provider stores articles of the right length,
    /// not that their bytes were read.
    ///
    /// In the catalogue the `kind` column keeps its two values: `Body`
    /// and `Sampled` are `body` rows, `Stat` and `Size` are `stat` rows,
    /// and the `mode` column tells them apart
    /// ([`VerifyKind::column`], [`VerifyKind::mode_column`]). So a Worker
    /// from before the light check reads every row as what it also is.
    VerifyKind { Body => "body", Stat => "stat", Size => "size", Sampled => "sampled" }
);

impl VerifyKind {
    pub fn is_full(self) -> bool {
        matches!(self, VerifyKind::Body | VerifyKind::Sampled)
    }

    pub fn column(self) -> &'static str {
        match self.is_full() {
            true => "body",
            false => "stat",
        }
    }

    pub fn mode_column(self) -> Option<&'static str> {
        match self {
            VerifyKind::Body | VerifyKind::Stat => None,
            VerifyKind::Size => Some("size"),
            VerifyKind::Sampled => Some("sampled"),
        }
    }

    /// From the two columns. A `mode` this code does not know (a row of
    /// a later version) leaves what `kind` says, which every version
    /// wrote the same way.
    pub fn from_columns(kind: &str, mode: Option<&str>) -> Option<Self> {
        match (kind, mode) {
            ("body", Some("sampled")) => Some(VerifyKind::Sampled),
            ("body", _) => Some(VerifyKind::Body),
            ("stat", Some("size")) => Some(VerifyKind::Size),
            ("stat", _) => Some(VerifyKind::Stat),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyEscalation {
    pub backbone: String,
    pub until: UnixMs,
    pub raised_at: UnixMs,
    pub extent_id: ExtentId,
    pub result: VerifyResult,
}

db_enum!(
    /// The command that asks a provider for the size it stores for one
    /// article, by message-id (`VERIFY_SIZE_COMMANDS`). Each one also
    /// says whether the article is there, so it replaces the `STAT`.
    ///
    /// - `Hdr`: `HDR :bytes <message-id>` (RFC 3977).
    /// - `Over`: `OVER <message-id>`, the bytes field of the overview
    ///   line, taken only if the line names the message-id asked for.
    /// - `Head`: `HEAD <message-id>` and its `Bytes:` header, or else its
    ///   `X-Received-Bytes:` header. The second one is written by the
    ///   server that took the post and travels with the article, so it
    ///   says what was posted, not what this provider stores.
    ///
    /// `XHDR` and `XOVER` are not offered: asked by message-id, one
    /// provider answered them for another article.
    SizeCommand { Hdr => "hdr", Over => "over", Head => "head" }
);

db_enum!(
    UploadState { Open => "open", Completed => "completed", Aborted => "aborted" }
);
db_enum!(
    GcAction { DeleteCache => "delete_cache", DeleteSafety => "delete_safety", ShredKey => "shred_key", DropArticlesMeta => "drop_articles_meta" }
);

/// One key-encryption key (32 bytes). Zeroed on drop; `Debug` is redacted.
#[derive(Clone)]
pub struct KekBytes([u8; 32]);

impl KekBytes {
    pub fn new(bytes: [u8; 32]) -> Self {
        KekBytes(bytes)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for KekBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for KekBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KekBytes(<redacted>)")
    }
}

/// A secret string (admin token). Zeroed on drop; `Debug` is redacted.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: String) -> Self {
        Secret(s)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

pub const DRILL_KEY_SUFFIX: &str = "/drill";

/// One entry of the `NNTP_PROVIDERS` secret (JSON array). Deserialize
/// only: credentials are never serialized back out.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub id: String,
    pub host: String,
    /// More host names of the same account, on the same `port`. With them
    /// the bridge picks one endpoint of `host` and these per isolate (see
    /// `host_select` and `hosts::HostPicker`) and falls back to the others
    /// when it cannot be reached. Empty = `host` only.
    ///
    /// Rollout: deploy a Worker that knows this field before the secret
    /// carries it; an older Worker refuses the whole secret. Rollback:
    /// take `hosts` (and `host_select`) out of the secret first.
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub host_select: HostSelect,
    pub port: u16,
    pub tls: bool,
    pub user: String,
    pub pass: String,
    pub backbone: String,
    pub post: bool,
    pub read: bool,
    pub max_conns: u32,
    /// Source addresses the account may be connected from at once. One
    /// job or request (one Worker invocation) leaves from one address
    /// with all its connections, so this caps the jobs and requests that
    /// hold connections on the provider together, each with as many as
    /// `max_conns` leaves. `None` = no such limit: `max_conns` alone.
    #[serde(default)]
    pub max_ips: Option<u32>,
    /// Connections a drill (`POST /_admin/drill`) may hold on this
    /// account beside `max_conns`: what the account allows less what
    /// `max_conns` already hands out. `0` (the default) = none: a drill
    /// then reads this provider over one connection taken from
    /// `max_conns`, as a read does.
    ///
    /// These are slots of their own ([`PermitClass::Drill`]). No read
    /// and no job ever takes one, and a drill that has them takes none
    /// of `max_conns`, so a drill of any size leaves every slot of
    /// `max_conns` to reads and jobs. They are outside `pool_max_conns`.
    ///
    /// A drill is one more invocation, so on an account with `max_ips`
    /// this needs `proxies`: the provider then sees the proxies'
    /// addresses, however many invocations there are.
    ///
    /// Rollout and rollback as for `hosts`: an older Worker refuses a
    /// secret that carries this field.
    ///
    /// [`PermitClass::Drill`]: crate::ports::PermitClass::Drill
    #[serde(default)]
    pub drill_conns: u32,
    #[serde(default)]
    pub priority: u8,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub pool: Option<String>,
    #[serde(default)]
    pub pool_max_conns: Option<u32>,
    /// SOCKS5 proxies every connection to this provider goes through,
    /// tried in order: the next one when one cannot be used. The
    /// provider then counts the proxy's address, not the changing
    /// address of each invocation. TLS runs from the bridge to the
    /// provider through the proxy, which relays ciphertext.
    ///
    /// With this set the provider is never connected directly: when no
    /// proxy can be used the connect fails
    /// ([`ProviderFault::ProxyFailed`]). Absent = direct connections; a
    /// list that is there and empty is refused, so that a list emptied
    /// by mistake does not turn into direct connections.
    ///
    /// The provider sees one address per proxy in use, whatever the
    /// number of invocations, and all the proxies may be in use at the
    /// same time. So `max_ips`, the number of addresses the provider
    /// allows, must be stated with this field, and a list longer than
    /// it is refused. `max_ips` goes on counting invocations, which is
    /// never the looser count.
    ///
    /// Rollout and rollback as for `hosts`: an older Worker refuses a
    /// secret that carries this field.
    #[serde(default, deserialize_with = "some_proxies")]
    pub proxies: Vec<ProxyConfig>,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Whether this provider's backbone counts toward the release of a
    /// safety copy. `false` for a backbone that does not keep articles
    /// long enough to be a durable copy: it is still posted to and read
    /// from, but it is never verified and never evidence. One provider
    /// that says `false` takes its whole backbone out, whatever the
    /// backbone's other providers say.
    ///
    /// The default is `true`: every provider added without the field
    /// counts. A provider on a short-retention backbone must say
    /// `"release": false`, or its copy is taken for a durable one.
    ///
    /// With fewer backbones that count than `REQUIRED_BACKBONES` the
    /// Worker keeps serving and releases nothing
    /// ([`crate::config::Config::release_paused`]).
    ///
    /// Rollout: deploy a Worker that knows this field before the secret
    /// carries it; an older Worker refuses the whole secret. Rollback:
    /// take `release` out of the secret first.
    #[serde(default = "enabled_by_default")]
    pub release: bool,
}

fn some_proxies<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> core::result::Result<Vec<ProxyConfig>, D::Error> {
    let list = Vec::<ProxyConfig>::deserialize(d)?;
    if list.is_empty() {
        return Err(serde::de::Error::custom("proxies: empty list"));
    }
    Ok(list)
}

/// One SOCKS5 proxy of a provider (`proxies`), with its
/// username/password login (RFC 1929). Deserialize only. `Debug` shows
/// no field: the address of a proxy is as private as its login.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// A DNS name or a public IP address.
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyConfig(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostSelect {
    #[default]
    Fastest,
    Ordered,
}

fn enabled_by_default() -> bool {
    true
}

const DAY_MS: i64 = 86_400_000;

impl ProviderConfig {
    pub fn retains(&self, posted_at: Option<UnixMs>, now: UnixMs) -> bool {
        match (self.retention_days, posted_at) {
            (Some(days), Some(at)) => {
                now.0.saturating_sub(at.0) <= i64::from(days).saturating_mul(DAY_MS)
            }
            _ => true,
        }
    }
}

impl ProviderConfig {
    pub fn endpoints(&self) -> Vec<&str> {
        core::iter::once(self.host.as_str())
            .chain(self.hosts.iter().map(String::as_str))
            .collect()
    }

    pub fn background_conns(&self) -> u32 {
        let reserve = self.max_conns >= 2 && self.max_ips != Some(1);
        self.max_conns - u32::from(reserve)
    }

    pub fn background_ips(&self) -> Option<u32> {
        self.max_ips.map(|max| max - u32::from(max >= 2))
    }

    pub fn drill_key(&self) -> String {
        format!("{}{DRILL_KEY_SUFFIX}", self.id)
    }
}

/// Why a session with a provider counts as a strike. The code is all
/// that is stored and shown: never the provider's own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderFault {
    ConnectRefused,
    LoginRefused,
    SessionFailed,
    ProxyFailed,
}

impl ProviderFault {
    const ALL: [ProviderFault; 4] = [
        ProviderFault::ConnectRefused,
        ProviderFault::LoginRefused,
        ProviderFault::SessionFailed,
        ProviderFault::ProxyFailed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ProviderFault::ConnectRefused => "connect_refused",
            ProviderFault::LoginRefused => "login_refused",
            ProviderFault::SessionFailed => "session_failed",
            ProviderFault::ProxyFailed => "proxy_failed",
        }
    }

    pub fn parse(code: &str) -> Option<ProviderFault> {
        Self::ALL.into_iter().find(|f| f.as_str() == code)
    }

    pub fn is_refusal(self) -> bool {
        match self {
            ProviderFault::ConnectRefused
            | ProviderFault::LoginRefused
            | ProviderFault::ProxyFailed => true,
            ProviderFault::SessionFailed => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProviderLoad {
    pub provider_id: String,
    pub held: u32,
    pub holders: u32,
    pub background_holders: u32,
    pub uses: u64,
    pub failures: u32,
    pub cooldowns: u32,
    pub cooldown_until: UnixMs,
    pub fault: Option<ProviderFault>,
}

impl ProviderLoad {
    pub fn healthy(&self) -> bool {
        self.failures == 0 && self.cooldowns == 0
    }
}

/// Redacts host and credentials: provider identity in logs is `id` and
/// `backbone` only.
impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("id", &self.id)
            .field("host", &"<redacted>")
            .field("hosts", &self.hosts.len())
            .field("host_select", &self.host_select)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("user", &"<redacted>")
            .field("pass", &"<redacted>")
            .field("backbone", &self.backbone)
            .field("post", &self.post)
            .field("read", &self.read)
            .field("max_conns", &self.max_conns)
            .field("max_ips", &self.max_ips)
            .field("drill_conns", &self.drill_conns)
            .field("priority", &self.priority)
            .field("retention_days", &self.retention_days)
            .field("pool", &self.pool)
            .field("pool_max_conns", &self.pool_max_conns)
            .field("proxies", &self.proxies.len())
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ByteSpan {
    pub start: u64,
    pub len: u64,
}

impl ByteSpan {
    pub fn end(self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// State stored by the management catalogue. Enforcement is a caller concern.
#[cfg(feature = "tenancy-catalogue")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantState {
    Active,
    Suspended,
    Deleting,
}

#[cfg(feature = "tenancy-catalogue")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantSuspensionMode {
    ReadOnly,
    Blocked,
}

#[cfg(feature = "tenancy-catalogue")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tenant {
    pub id: String,
    pub external_ref: String,
    pub state: TenantState,
    pub suspension_mode: Option<TenantSuspensionMode>,
    pub display_name: Option<String>,
    pub created_at: UnixMs,
    pub updated_at: UnixMs,
}

#[cfg(feature = "tenancy-catalogue")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantCreate {
    Created(Tenant),
    Existing(Tenant),
    Retired(Tenant),
}

#[cfg(feature = "tenancy-catalogue")]
impl TenantCreate {
    pub fn tenant(&self) -> &Tenant {
        match self {
            TenantCreate::Created(t) | TenantCreate::Existing(t) | TenantCreate::Retired(t) => t,
        }
    }
    pub fn into_tenant(self) -> Tenant {
        match self {
            TenantCreate::Created(t) | TenantCreate::Existing(t) | TenantCreate::Retired(t) => t,
        }
    }
    pub fn created(&self) -> bool {
        matches!(self, TenantCreate::Created(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bucket {
    pub id: BucketId,
    pub name: String,
    pub owner: String,
    pub bdk_wrapped: Vec<u8>,
    pub kek_version: u32,
    pub disposable: bool,
    pub created_at: UnixMs,
}

/// `access_keys` row. `Debug` hides the wrapped secret.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessKeyRow {
    pub access_key_id: String,
    pub principal: String,
    pub secret_wrapped: Vec<u8>,
    pub kek_version: u32,
    pub status: KeyStatus,
    pub created_at: UnixMs,
}

impl fmt::Debug for AccessKeyRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessKeyRow")
            .field("access_key_id", &self.access_key_id)
            .field("principal", &self.principal)
            .field("secret_wrapped", &"<redacted>")
            .field("kek_version", &self.kek_version)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// What the admin API lists of an access key: never its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessKeySummary {
    pub access_key_id: String,
    pub status: KeyStatus,
    pub created_at: UnixMs,
    pub grants: Vec<(String, Perm)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationRow {
    pub id: GenerationId,
    pub bucket_id: BucketId,
    pub key: String,
    pub state: GenerationState,
    pub size: u64,
    pub etag: String,
    pub checksum_json: Option<String>,
    pub content_json: String,
    pub user_meta_json: String,
    pub extent_count: u32,
    pub created_at: UnixMs,
    pub retired_at: Option<UnixMs>,
}

/// The R2 copies of an extent that the catalogue counts
/// (`hot_cache_bytes`, `hot_safety_bytes`). A cache fill is counted
/// before its write and a released safety copy from its release, so a
/// counted copy can be gone (an eviction raced the read) but a copy
/// that is not counted is rare (see `sql/hot.rs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct R2Copies {
    pub cache: bool,
    pub safety: bool,
}

/// `extents` row. `Debug` hides the wrapped file key.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtentRow {
    pub id: ExtentId,
    pub bucket_id: BucketId,
    pub generation_id: Option<GenerationId>,
    pub state: ExtentState,
    pub seq: Option<u32>,
    pub plain_offset: Option<u64>,
    pub plain_size: u64,
    pub cipher_size: u64,
    pub media_header: Vec<u8>,
    /// `1` = `KeyMode::Random`.
    pub key_mode: u8,
    /// `None` = shredded.
    pub wrapped_file_key: Option<Vec<u8>>,
    pub plain_md5: [u8; 16],
    pub plain_sha256: [u8; 32],
    pub cipher_sha256: [u8; 32],
    pub safety_state: SafetyState,
    /// Set by `plan_articles`; a verification counts only if it matches.
    pub article_count: Option<u32>,
    pub plan_rev: u32,
    pub last_verified_at: Option<UnixMs>,
    pub release_evidence: Option<String>,
    pub released_at: Option<UnixMs>,
    pub created_at: UnixMs,
}

impl fmt::Debug for ExtentRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtentRow")
            .field("id", &self.id)
            .field("bucket_id", &self.bucket_id)
            .field("generation_id", &self.generation_id)
            .field("state", &self.state)
            .field("seq", &self.seq)
            .field("plain_offset", &self.plain_offset)
            .field("plain_size", &self.plain_size)
            .field("cipher_size", &self.cipher_size)
            .field("key_mode", &self.key_mode)
            .field(
                "wrapped_file_key",
                &self.wrapped_file_key.as_ref().map(|_| "<redacted>"),
            )
            .field("safety_state", &self.safety_state)
            .field("article_count", &self.article_count)
            .field("plan_rev", &self.plan_rev)
            .field("last_verified_at", &self.last_verified_at)
            .field("released_at", &self.released_at)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArticleRow {
    pub extent_id: ExtentId,
    pub idx: u32,
    /// Bare, without `<>`.
    pub message_id: String,
    pub newsgroup: String,
    /// Rendered obfuscated headers: a repost is byte-identical.
    pub headers: Vec<u8>,
    pub cipher_offset: u64,
    pub cipher_len: u64,
    pub payload_sha256: [u8; 32],
    /// The article's own random yEnc name: it is posted as one standalone
    /// single-part yEnc file. `None` is a row planned before standalone
    /// articles, posted (and reposted) in the multi-part form under a name
    /// taken from the message-id. See `post::render_article`.
    pub yenc_name: Option<String>,
    pub state: ArticleState,
    pub provider_id: Option<String>,
    /// The first post. The provider's retention counts from here.
    pub posted_at: Option<UnixMs>,
    pub reposted_at: Option<UnixMs>,
}

impl ArticleRow {
    pub fn last_posted_at(&self) -> Option<UnixMs> {
        self.posted_at.max(self.reposted_at)
    }
}

pub const MAX_YENC_NAME_LEN: usize = 64;

/// A stored yEnc name is 1 to [`MAX_YENC_NAME_LEN`] lowercase ASCII
/// letters and digits, as the `articles.yenc_name` CHECK requires. The
/// post stage renders only such a name, and a plan record with any other
/// is not read.
pub fn valid_yenc_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_YENC_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationRow {
    pub extent_id: ExtentId,
    pub backbone: String,
    pub provider_id: String,
    pub verified_at: UnixMs,
    pub plan_rev: u32,
    pub articles_ok: u32,
    pub articles_total: u32,
    pub result: VerifyResult,
    pub kind: VerifyKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BackboneStatus {
    pub backbone: String,
    pub provider_id: String,
    pub verified_at: UnixMs,
    pub plan_rev: u32,
    pub articles_ok: u32,
    pub articles_total: u32,
    pub result: VerifyResult,
    pub kind: VerifyKind,
    /// `result = ok` and `articles_ok = articles_total` = every article
    /// of the plan (`article_count`, and `parity_count` when the plan has
    /// parity articles): a complete pass of its `kind`. Whether that is enough for a
    /// release is `verify::releasable`'s decision, never this flag's.
    pub counts: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadRow {
    pub id: UploadId,
    pub bucket_id: BucketId,
    pub key: String,
    pub content_json: String,
    pub user_meta_json: String,
    pub state: UploadState,
    pub revision: u64,
    pub completed_generation_id: Option<GenerationId>,
    pub complete_digest: Option<[u8; 32]>,
    pub result_etag: Option<String>,
    pub result_checksum_json: Option<String>,
    pub sha256_composite: bool,
    pub initiated_at: UnixMs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadPartRow {
    pub upload_id: UploadId,
    pub part_number: u16,
    pub extent_id: ExtentId,
    pub size: u64,
    pub etag: String,
    /// Base64 SHA-256, present only when validated against the upload body.
    pub checksum_sha256: Option<String>,
    /// The checksum of another algorithm the upload body was validated
    /// against. Only CompleteMultipartUpload compares it.
    pub checksum_other: Option<(ChecksumAlgorithm, String)>,
    pub uploaded_at: UnixMs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartExtent {
    pub part_number: u16,
    pub piece: u32,
    pub extent: ExtentRow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcRow {
    pub id: i64,
    pub extent_id: ExtentId,
    pub action: GcAction,
    pub due_at: UnixMs,
    pub done_at: Option<UnixMs>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobStoreKind {
    Safety,
    Cache,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GcStep {
    /// Delete this blob, then call `gc_done`.
    DeleteBlob { store: BlobStoreKind, key: String },
    /// A catalogue-only action was applied and the row closed.
    Done,
    /// A live generation still references the extent: nothing was done.
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueRow {
    pub extent_id: ExtentId,
    pub generation_id: GenerationId,
    pub stage: OutboxStage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobExtent {
    pub extent: ExtentRow,
    pub bucket: Bucket,
    pub generation_state: GenerationState,
    pub parity_count: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentStatus {
    pub extent_id: ExtentId,
    pub seq: Option<u32>,
    pub stage: Option<OutboxStage>,
    pub attempts: u32,
    pub safety_state: SafetyState,
    /// Failure class only.
    pub last_error: Option<String>,
    pub backbones: Vec<BackboneStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectStatus {
    pub generation: GenerationRow,
    pub extents: Vec<ExtentStatus>,
}

/// The condition of a conditional write (`If-None-Match: *`, `If-Match`)
/// on the live object of the key it writes or deletes. A publication or
/// delete batch that carries one holds it in a guard statement of the
/// batch itself, so it is judged against the object the batch replaces
/// and not against one read earlier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Precondition {
    Absent,
    Exists,
    Etag(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreconditionError {
    Failed,
    NoSuchKey,
}

impl Precondition {
    /// The condition against the ETag of the key's live object (`None` =
    /// the key has none). The guard of the batch
    /// (`sql::objects::guard_precondition`) decides the same way.
    pub fn check(&self, live_etag: Option<&str>) -> std::result::Result<(), PreconditionError> {
        match (self, live_etag) {
            (Precondition::Absent, None) | (Precondition::Exists, Some(_)) => Ok(()),
            (Precondition::Absent, Some(_)) => Err(PreconditionError::Failed),
            (Precondition::Exists | Precondition::Etag(_), None) => {
                Err(PreconditionError::NoSuchKey)
            }
            (Precondition::Etag(want), Some(live)) if want == live => Ok(()),
            (Precondition::Etag(_), Some(_)) => Err(PreconditionError::Failed),
        }
    }
}

/// A delete of one generation and no other. With `copy` it is the end of
/// a move: held as well to the object that upload left at its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationDelete {
    pub bucket: BucketId,
    pub key: String,
    pub generation: GenerationId,
    pub copy: Option<CompletedCopy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedCopy {
    pub bucket: BucketId,
    pub key: String,
    pub upload: UploadId,
}

/// What one read of the catalogue says about a [`GenerationDelete`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationDeleteState {
    /// The upload is completed and its generation is the live object of
    /// its key. True where the delete names no copy.
    pub copied: bool,
    pub live: Option<GenerationId>,
    /// The live generation or the floor of the key, the later of the two.
    pub newest: Option<GenerationId>,
    /// The tombstone the generation was deleted under, and when.
    pub deleted: Option<(GenerationId, UnixMs)>,
    /// The key carries the mark of a record that may be missing.
    pub unrecorded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitGeneration {
    pub generation: GenerationRow,
    pub extents: Vec<ExtentRow>,
    pub now: UnixMs,
}

/// Input of a copy publication batch: the new generation, and the
/// generation whose extents it references. The source must still be the
/// live object of `(generation.bucket_id, source_key)` when the batch
/// runs; `generation` repeats its size, ETag and extent count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyGeneration {
    pub generation: GenerationRow,
    pub source: GenerationId,
    pub source_key: String,
    pub now: UnixMs,
}

db_enum!(
    /// `bucket_versioning.status`. A bucket without a row never had
    /// versioning configured, and S3 never returns it to that state.
    VersioningStatus { Enabled => "Enabled", Suspended => "Suspended" }
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionStamp {
    Unversioned,
    Null,
    Id(GenerationId),
}

impl VersionStamp {
    pub fn of(id: &GenerationId, versioned: bool, configured: bool) -> Self {
        match (versioned, configured) {
            (true, _) => Self::Id(id.clone()),
            (false, true) => Self::Null,
            (false, false) => Self::Unversioned,
        }
    }

    pub fn header(&self) -> Option<&str> {
        match self {
            Self::Unversioned => None,
            Self::Null => Some("null"),
            Self::Id(id) => Some(id.as_str()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionRef {
    Null,
    Id(GenerationId),
}

impl VersionRef {
    pub fn parse(value: &str) -> Option<Self> {
        if value == "null" {
            return Some(Self::Null);
        }
        let hex = value.strip_prefix("g_")?;
        (hex.len() == 29 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| Self::Id(GenerationId::new(value)))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Null => "null",
            Self::Id(id) => id.as_str(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersion {
    pub generation: GenerationRow,
    pub versioned: bool,
    pub delete_marker: bool,
}

impl ObjectVersion {
    pub fn version_id(&self) -> &str {
        if self.versioned {
            self.generation.id.as_str()
        } else {
            "null"
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectHead {
    pub status: Option<VersioningStatus>,
    pub current: Option<GenerationRow>,
    pub current_versioned: bool,
    pub marker: Option<VersionStamp>,
}

impl ObjectHead {
    pub fn current_stamp(&self) -> VersionStamp {
        match &self.current {
            Some(g) => VersionStamp::of(&g.id, self.current_versioned, self.status.is_some()),
            None => VersionStamp::Unversioned,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedVersion {
    pub id: GenerationId,
    pub key: String,
    pub versioned: bool,
    pub delete_marker: bool,
    pub size: u64,
    pub etag: String,
    pub created_at: UnixMs,
}

impl ListedVersion {
    pub fn version_id(&self) -> &str {
        if self.versioned {
            self.id.as_str()
        } else {
            "null"
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionQuery {
    pub prefix: String,
    pub after: Option<(String, Option<GenerationId>)>,
    pub skip_prefix: Option<String>,
    pub limit: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionDeleted {
    pub version: VersionStamp,
    pub delete_marker: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentPlacement {
    pub extent_id: ExtentId,
    pub seq: u32,
    pub plain_offset: u64,
}

/// Input of a multipart Complete publication batch. The catalogue only
/// sets `generation_id`, `seq`, `plain_offset` and `state = 'committed'` on
/// the existing staged extents; it never rewrites their hashes, keys or
/// headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteUpload {
    pub generation: GenerationRow,
    pub placements: Vec<ExtentPlacement>,
    pub now: UnixMs,
    /// The answer's headers were sent before the publication (a deferred
    /// Complete) and carry no version id: the batch is refused where the
    /// bucket has versioning configured, and the client tries again.
    pub headers_sent: bool,
}

#[derive(Debug)]
pub struct PartPlacement {
    pub number: u16,
    pub first: ExtentId,
    pub seq: u32,
    pub plain_offset: u64,
}

pub struct CompleteUploadParts {
    pub generation: GenerationRow,
    pub parts: Vec<PartPlacement>,
    pub now: UnixMs,
    pub headers_sent: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OutboxStats {
    pub by_stage: Vec<(OutboxStage, u64)>,
    pub dead: u64,
    pub last_dispatch_at: Option<UnixMs>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HotStats {
    pub pinned_bytes: u64,
    pub pinned_extents: u64,
    pub evictable_bytes: u64,
    pub evictable_extents: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HotShape {
    pub evictable_bytes: u64,
    pub never_read_bytes: u64,
    pub oldest_read_at: Option<UnixMs>,
}

/// Where the eviction job's listing is in the eviction order, between the
/// steps of one drain (`scan_cursors`, key `evict`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvictCursor {
    Start,
    After(i64, String),
    AfterUnread(String),
    /// Kept fills from this cursor on are still to be written to the
    /// safety store: the next step does that first, even when the tier is
    /// no longer over its cap.
    Promote(Box<EvictCursor>),
    /// A promote-only sweep of the whole eviction order under the rule
    /// with this fingerprint, at this cursor: after a change of the
    /// rule's inputs, every kept fill is written to the safety store,
    /// whatever the cap.
    Sweep(String, Box<EvictCursor>),
}

impl EvictCursor {
    /// A value this code did not write reads as the start.
    pub fn parse(v: &str) -> EvictCursor {
        if let Some(rest) = v.strip_prefix("sweep:") {
            return match rest.split_once(':') {
                Some((fp, inner)) if !fp.is_empty() => match EvictCursor::parse(inner) {
                    inner @ (EvictCursor::Start
                    | EvictCursor::After(..)
                    | EvictCursor::AfterUnread(_)) => {
                        EvictCursor::Sweep(fp.to_owned(), Box::new(inner))
                    }
                    _ => EvictCursor::Start,
                },
                _ => EvictCursor::Start,
            };
        }
        if let Some(rest) = v.strip_prefix("promote:") {
            return match EvictCursor::parse(rest) {
                // Never nested: a value this code did not write.
                EvictCursor::Promote(_) | EvictCursor::Sweep(..) => EvictCursor::Start,
                inner => EvictCursor::Promote(Box::new(inner)),
            };
        }
        match v.split_once(':') {
            Some(("unread", id)) if !id.is_empty() => EvictCursor::AfterUnread(id.to_owned()),
            Some(("after", rest)) => match rest.split_once(':') {
                Some((read, id)) if !id.is_empty() => read
                    .parse()
                    .map(|read| EvictCursor::After(read, id.to_owned()))
                    .unwrap_or(EvictCursor::Start),
                _ => EvictCursor::Start,
            },
            _ => EvictCursor::Start,
        }
    }

    pub fn encode(&self) -> String {
        match self {
            EvictCursor::Start => "start".to_owned(),
            EvictCursor::AfterUnread(id) => format!("unread:{id}"),
            EvictCursor::After(read, id) => format!("after:{read}:{id}"),
            EvictCursor::Promote(inner) => format!("promote:{}", inner.encode()),
            EvictCursor::Sweep(fp, inner) => format!("sweep:{fp}:{}", inner.encode()),
        }
    }
}

/// What lets a row of the eviction order go when it would delete the
/// extent's last R2 copy: the release rule over its stored evidence
/// ([`crate::verify::evidence_releasable`]) under the `counting`
/// backbones, `required` and `mode`, and, with `scrub`, no scrub loss on
/// record on them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictRule {
    pub counting: Vec<String>,
    pub required: u32,
    pub scrub: bool,
    pub mode: crate::config::VerifyMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictWindow {
    pub rows: Vec<EvictCandidate>,
    pub next: EvictCursor,
    pub more: bool,
    pub unproven: Vec<EvictKept>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictKept {
    pub row: EvictCandidate,
    pub resume: EvictCursor,
    pub promote: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentCipher {
    pub bucket: BucketId,
    pub size: u64,
    pub sha256: [u8; 32],
    pub released: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictCheck {
    Delete,
    /// Unchanged since the begin, but the scrub has a loss of it on
    /// record: both copies stay and the drain goes on past it.
    Keep,
    /// Its sequence moved since the begin (a re-pin, a refill, another
    /// job): nothing is deleted, and the drain's target is no longer
    /// known.
    Moved,
}

/// An evictable extent as the catalogue listed it. `begin_evict` refuses
/// it if anything here has changed since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictCandidate {
    pub extent: ExtentId,
    pub safety_bytes: u64,
    pub cache_bytes: u64,
    pub seq: u64,
    /// The safety copy was pinned when listed: only the cache fill may
    /// go, and the eviction must not touch the safety copy.
    pub pinned: bool,
}

impl EvictCandidate {
    pub fn evictable_bytes(&self) -> u64 {
        match self.pinned {
            true => self.cache_bytes,
            false => self.safety_bytes.saturating_add(self.cache_bytes),
        }
    }
}

db_enum!(
    /// Failure class stored in `outbox.last_error`. A class only: provider
    /// reply text can carry credentials and is never stored.
    FailClass {
        DupUnconfirmed => "dup-unconfirmed",
        MissingPending => "missing-pending",
        Corrupt => "corrupt",
        NntpError => "nntp-error",
        PostRefused => "post-refused",
        BlobError => "blob-error",
        CryptoError => "crypto-error",
        QueueError => "queue-error",
        Internal => "internal",
    }
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListQuery {
    pub prefix: String,
    pub delimiter: Option<String>,
    pub after: Option<String>,
    pub skip_prefix: Option<String>,
    pub max_keys: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadListQuery {
    pub prefix: String,
    pub after: Option<(String, Option<String>)>,
    pub skip_prefix: Option<String>,
    pub limit: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenUpload {
    pub key: String,
    pub id: UploadId,
    pub initiated_at: UnixMs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEntry {
    pub key: String,
    pub size: u64,
    pub etag: String,
    pub last_modified: UnixMs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListCursor {
    pub after: String,
    pub skip_prefix: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ListPage {
    pub entries: Vec<ListEntry>,
    pub common_prefixes: Vec<String>,
    pub next: Option<ListCursor>,
}

pub const JOB_VERSION: u8 = 1;

pub const MAX_POSTS_PER_MESSAGE: usize = 5;

/// Queue message carrying references to durable catalogue obligations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Job {
    Extent {
        v: u8,
        extent: ExtentId,
        generation: GenerationId,
        stage: OutboxStage,
    },
    /// An extent job that is due at `at`, further out than a queue
    /// delay reaches. It is sent with the longest delay; delivered
    /// before `at` it is sent on for the rest of the wait, at `at` or
    /// later it runs as the `Extent` job of the same fields. `at` is a
    /// hint only: the claim of the outbox row decides what is due.
    Wake {
        v: u8,
        extent: ExtentId,
        generation: GenerationId,
        stage: OutboxStage,
        at: UnixMs,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_extents: Vec<ExtentId>,
    },
    Gc {
        v: u8,
    },
    Evict {
        v: u8,
        remaining: u64,
    },
    Sweep {
        v: u8,
        write: WriteId,
    },
    RecoveryCopy {
        v: u8,
        pass: UnixMs,
        cursor: String,
    },
    Scrub {
        v: u8,
    },
}

impl Job {
    pub fn extent(&self) -> Option<&ExtentId> {
        match self {
            Job::Extent { extent, .. } | Job::Wake { extent, .. } => Some(extent),
            _ => None,
        }
    }

    pub(crate) fn groups_posts(&self) -> bool {
        self.is_wake_group()
            && matches!(
                self,
                Self::Wake {
                    stage: OutboxStage::Post,
                    ..
                }
            )
    }

    pub(crate) fn is_wake_group(&self) -> bool {
        matches!(self, Self::Wake {
            v: JOB_VERSION, stage: OutboxStage::Post | OutboxStage::Verify, additional_extents, ..
        } if !additional_extents.is_empty() && additional_extents.len() < MAX_POSTS_PER_MESSAGE)
    }

    /// Runs the extents of a due wake in order, retaining the per-extent
    /// lease, trace and recovery hint. A retry replays the envelope, so
    /// completed extents are skipped by their outbox claims.
    pub async fn deliver<F, Fut>(
        &self,
        mut can_start: impl FnMut() -> bool,
        mut run: F,
    ) -> JobOutcome
    where
        F: FnMut(Job) -> Fut,
        Fut: core::future::Future<Output = JobOutcome>,
    {
        let Self::Wake {
            v,
            extent,
            generation,
            stage,
            additional_extents,
            ..
        } = self
        else {
            return run(self.clone()).await;
        };
        if additional_extents.is_empty() {
            return run(self.clone()).await;
        }
        if !matches!(stage, OutboxStage::Post | OutboxStage::Verify)
            || *v != JOB_VERSION
            || additional_extents.len() >= MAX_POSTS_PER_MESSAGE
        {
            return JobOutcome::Ack;
        }
        let mut retry = None::<u32>;
        for extent in core::iter::once(extent).chain(additional_extents) {
            if !can_start() {
                let delay_secs = crate::jobs::INFRA_RETRY_SECS;
                return JobOutcome::Retry {
                    delay_secs: retry.map_or(delay_secs, |prev| prev.max(delay_secs)),
                };
            }
            let job = Self::Extent {
                v: *v,
                extent: extent.clone(),
                generation: generation.clone(),
                stage: *stage,
            };
            if let JobOutcome::Retry { delay_secs } = run(job).await {
                retry = Some(retry.map_or(delay_secs, |prev| prev.max(delay_secs)));
            }
        }
        retry.map_or(JobOutcome::Ack, |delay_secs| JobOutcome::Retry {
            delay_secs,
        })
    }
}

impl Job {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("jobs contain only strings and integers")
    }

    pub fn from_json(s: &str) -> Result<Job> {
        serde_json::from_str(s).map_err(|_| BridgeError::Invalid("job json"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobOutcome {
    Ack,
    Retry { delay_secs: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum HotCtlMax {
    Bytes(u64),
    Unbounded(&'static str),
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct HotCtlReport {
    pub mode: &'static str,
    pub cap_before: u64,
    pub cap_after: u64,
    pub target_before: u64,
    pub target: u64,
    pub max: HotCtlMax,
    pub step: &'static str,
    pub reason: &'static str,
    pub cap_reason: &'static str,
    pub at: Option<i64>,
    pub actual_evictable_bytes: u64,
    pub tau_h: Option<f64>,
    pub rho_gib_h: Option<f64>,
    #[serde(rename = "H")]
    pub hit_ratio: Option<f64>,
    pub hit_floor_breached: bool,
    pub reads_day: Option<f64>,
    pub save_usd_mo: Option<f64>,
    pub input_rates: Option<HotCtlRates>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct HotCtlRates {
    pub hit_bytes_day: f64,
    pub miss_bytes_day: [f64; crate::hotctl::MISS_BUCKETS],
}

impl HotCtlReport {
    pub fn log_line(&self) -> serde_json::Result<String> {
        #[derive(Serialize)]
        struct LogLine<'a> {
            hot_ctl: &'a HotCtlReport,
        }
        serde_json::to_string(&LogLine { hot_ctl: self })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DispatchReport {
    pub enqueued: u32,
    pub gc_enqueued: bool,
    pub evict_enqueued: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_ctl: Option<HotCtlReport>,
    pub buried: u64,
    pub permits_seeded: bool,
    pub redriven: u64,
    pub mark_failed: bool,
    pub redrive_failed: bool,
    pub evict_failed: bool,
    pub rolled_back: bool,
    pub write_fence: bool,
    pub stamp_failed: bool,
    pub sweeps_enqueued: u32,
    pub sweep_failed: bool,
    pub release_paused: bool,
    pub verify_escalated: Vec<String>,
    pub plans_packed: u32,
    pub pack_failed: bool,
    pub resend_post_secs: u32,
    pub resend_verify_secs: u32,
    pub recount_rows: u64,
    pub recount_drift: Option<u64>,
    pub recount_failed: bool,
    pub scrub_enqueued: bool,
    pub scrub_failed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrubResult {
    Ok,
    Suspect,
    Repairing,
    Stalled,
    Unrecoverable,
    Skipped,
    Deferred,
}

impl ScrubResult {
    pub fn as_str(self) -> &'static str {
        match self {
            ScrubResult::Ok => "ok",
            ScrubResult::Suspect => "suspect",
            ScrubResult::Repairing => "repairing",
            ScrubResult::Stalled => "stalled",
            ScrubResult::Unrecoverable => "unrecoverable",
            ScrubResult::Skipped => "skipped",
            ScrubResult::Deferred => "deferred",
        }
    }

    pub fn parse(s: &str) -> Option<ScrubResult> {
        Some(match s {
            "ok" => ScrubResult::Ok,
            "suspect" => ScrubResult::Suspect,
            "repairing" => ScrubResult::Repairing,
            "stalled" => ScrubResult::Stalled,
            "unrecoverable" => ScrubResult::Unrecoverable,
            "skipped" => ScrubResult::Skipped,
            "deferred" => ScrubResult::Deferred,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ScrubCandidate {
    pub extent: ExtentRow,
    /// `None` = never checked, or a value this version does not know.
    pub last: Option<ScrubResult>,
    pub last_scrubbed_at: Option<UnixMs>,
    pub watch_at: Option<UnixMs>,
    pub checks: Vec<ScrubCheck>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubSampleState {
    pub week: i64,
    pub taken: u32,
    pub after: Option<(i64, String)>,
    pub ok: u32,
    pub missing: u32,
    pub oldest_ok_ms: Option<i64>,
    pub youngest_missing_ms: Option<i64>,
    #[serde(default)]
    pub unknown_age: u32,
}

#[derive(Clone, Debug)]
pub struct ScrubCheck {
    pub backbone: String,
    pub full: bool,
    pub due_at: UnixMs,
    pub phase_at: UnixMs,
    pub loss_at: Option<UnixMs>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubRun {
    pub checked: u32,
    pub ok: u32,
    pub suspect: u32,
    pub repaired: u32,
    pub unrecoverable: u32,
    pub stalled: u32,
    pub incident: Option<String>,
    pub blocked: Vec<String>,
    pub incident_clean: u64,
    pub incident_clean_by: Vec<(String, u64)>,
    pub incident_body_by: Vec<String>,
    pub bytes_read: u64,
    pub refetched: u32,
    pub ended: ScrubEnd,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScrubEnd {
    #[default]
    Idle,
    Quota,
    Time,
    Busy,
    Incident,
    Stopped,
}

impl ScrubEnd {
    pub fn as_str(self) -> &'static str {
        match self {
            ScrubEnd::Idle => "idle",
            ScrubEnd::Quota => "quota",
            ScrubEnd::Time => "time",
            ScrubEnd::Busy => "busy",
            ScrubEnd::Incident => "incident",
            ScrubEnd::Stopped => "stopped",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubState {
    pub lease_token: u64,
    pub lease_until: Option<UnixMs>,
    pub runs: u64,
    pub checked: u64,
    pub ok: u64,
    pub suspect: u64,
    pub repaired: u64,
    pub unrecoverable: u64,
    pub stalled: u64,
    pub incidents: u64,
    pub bytes_read: u64,
    pub last_run_at: Option<UnixMs>,
    pub last_unrecoverable_at: Option<UnixMs>,
    pub last_incident_at: Option<UnixMs>,
    pub last_incident: Option<String>,
    pub incident_clean: u64,
    pub incident_clean_by: Vec<(String, u64)>,
    pub incident_body_by: Vec<String>,
}

impl ScrubState {
    pub fn blocked(&self) -> Vec<String> {
        match self.last_incident.as_deref() {
            None => Vec::new(),
            Some(text) => serde_json::from_str(text).unwrap_or_else(|_| vec![text.to_owned()]),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Oldest {
    #[default]
    Unknown,
    Empty,
    At(UnixMs),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backlog {
    pub post: Oldest,
    pub verify: Oldest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resend {
    pub post_secs: u32,
    pub verify_secs: u32,
}

impl Resend {
    pub fn after(secs: u32) -> Self {
        Resend {
            post_secs: secs,
            verify_secs: secs,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentFence {
    /// The rows are `sweeping`: no publication of this write can commit
    /// any more. `generation` is the id its recovery record would have.
    Fenced {
        generation: Option<GenerationId>,
        extents: Vec<ExtentId>,
    },
    Gone,
    Refused,
    /// The write has a generation or an extent row: it was published
    /// after all. Its intent rows were deleted; no blob may be touched.
    Published,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IntentStats {
    /// Writes whose blobs the sweep left in place because a recovery
    /// record of the write exists. Nothing reclaims them yet.
    pub kept_writes: u64,
    pub kept_slices: u64,
    /// `created_at` of the oldest of them: its request began then, and
    /// its recovery record is not older. A replay that starts no later
    /// reads the record of every kept write.
    pub oldest_kept_at: Option<UnixMs>,
    pub waiting_writes: u64,
    pub oldest_waiting_at: Option<UnixMs>,
    pub open_writes: u64,
    pub anomalies: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Put,
    Post,
    Delete,
    Other(String),
}

impl Method {
    pub fn parse(s: &str) -> Method {
        match s {
            "GET" => Method::Get,
            "HEAD" => Method::Head,
            "PUT" => Method::Put,
            "POST" => Method::Post,
            "DELETE" => Method::Delete,
            other => Method::Other(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Put => "PUT",
            Method::Post => "POST",
            Method::Delete => "DELETE",
            Method::Other(s) => s,
        }
    }
}

pub type ByteStream = LocalBoxStream<'static, Result<Vec<u8>>>;

/// Request body. The adapter never buffers it; only
/// `ingress::read_capped` or `ingress::read_upload` does, after auth and the
/// budget charge.
#[non_exhaustive]
pub enum Body {
    Empty,
    Stream {
        /// `Content-Length` as declared (not trusted).
        declared_len: Option<u64>,
        stream: ByteStream,
    },
}

pub struct S3Request {
    pub method: Method,
    /// Origin-form target (path and query) exactly as received.
    pub raw_target: String,
    /// Header names lowercase; values untouched.
    pub headers: Vec<(String, String)>,
    pub body: Body,
}

impl S3Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// `Debug` lists header names only: values may carry credentials.
impl fmt::Debug for S3Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("S3Request")
            .field("method", &self.method)
            .field("header_names", &names)
            .finish_non_exhaustive()
    }
}

pub enum RespBody {
    Empty,
    Bytes(Vec<u8>),
    Stream(ByteStream),
    Deferred(crate::keepalive::Deferred),
    Fanout(crate::fanout::Fanout),
}

pub struct S3Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: RespBody,
}

fn xml_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{fffe}' | '\u{ffff}' => out.push('\u{fffd}'),
            c if c >= ' ' => out.push(c),
            _ => out.push('\u{fffd}'),
        }
    }
    out
}

const ERROR_OPEN: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>";
const ERROR_CLOSE: &str = "</Error>";

/// The ID a request is logged under, if it is fit to be sent back: 1 to
/// 64 ASCII letters, digits, `.`, `_` or `-`, which is also what the log
/// line prints. Anything else is no ID (it would not match a log line,
/// and it is request data that must not reach a header or a document).
pub fn safe_request_id(id: &str) -> Option<&str> {
    (!id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    .then_some(id)
}

/// The ray ID in a `cf-ray` value, without the data center suffix it has in
/// answers (`<16 hex>-XXX`). `None` for any other value; `entry.mjs` reads
/// the same two forms.
pub fn ray_id(value: &str) -> Option<&str> {
    let (id, colo) = match value.split_once('-') {
        Some((id, colo)) => (id, Some(colo)),
        None => (value, None),
    };
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let is_colo = |c: &str| c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase());
    (id.len() == 16 && id.bytes().all(hex) && colo.is_none_or(is_colo)).then_some(id)
}

pub fn local_request_id(now_ms: u64, random: u32) -> String {
    format!("{now_ms:011x}{random:08x}-local")
}

fn written_ids(tail: &[u8]) -> bool {
    let Ok(tail) = std::str::from_utf8(tail) else {
        return false;
    };
    let Some(rest) = tail.strip_prefix("<RequestId>") else {
        return false;
    };
    let Some((id, rest)) = rest.split_once("</RequestId><HostId>") else {
        return false;
    };
    safe_request_id(id).is_some() && rest == format!("{id}</HostId>{ERROR_CLOSE}")
}

impl S3Response {
    pub fn vary_on_origin(&mut self) {
        if !self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("vary")
                && value
                    .split(',')
                    .any(|v| v.trim() == "*" || v.trim().eq_ignore_ascii_case("Origin"))
        }) {
            self.headers.push(("vary".into(), "Origin".into()));
        }
    }

    /// S3 XML error document. `code` and `message` must be static text,
    /// never request data.
    pub fn error(status: u16, code: &str, message: &str) -> S3Response {
        S3Response::error_with(status, code, message, &[])
    }

    /// [`S3Response::error`] with more elements, as S3 adds them to some
    /// errors (`<Header>`, `<Region>`, `<ArgumentName>`). `code` and the
    /// element names must be static text. The message and the element
    /// values may hold request data: they are escaped here.
    pub fn error_with(
        status: u16,
        code: &str,
        message: &str,
        fields: &[(&str, &str)],
    ) -> S3Response {
        let mut body = format!(
            "{ERROR_OPEN}{code}</Code><Message>{}</Message>",
            xml_text(message)
        );
        for (name, value) in fields {
            body.push_str(&format!("<{name}>{}</{name}>", xml_text(value)));
        }
        body.push_str(ERROR_CLOSE);
        S3Response {
            status,
            headers: vec![("content-type".to_string(), "application/xml".to_string())],
            body: RespBody::Bytes(body.into_bytes()),
        }
    }

    /// The response as it leaves the service: with `x-amz-request-id`
    /// and `x-amz-id-2`, and, when it is an error document, with
    /// `<RequestId>` and `<HostId>` in it. `id` is the ID the request is
    /// logged under; one that is not [`safe_request_id`] adds nothing.
    ///
    /// Only an error status with an XML body that [`S3Response::error`]
    /// built is rewritten. An object body is never touched: no object is
    /// served with an error status.
    pub fn with_request_id(mut self, id: &str) -> S3Response {
        let Some(id) = safe_request_id(id) else {
            return self;
        };
        self.headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("x-amz-request-id") && !n.eq_ignore_ascii_case("x-amz-id-2")
        });
        self.headers
            .push(("x-amz-request-id".to_string(), id.to_string()));
        self.headers
            .push(("x-amz-id-2".to_string(), id.to_string()));
        let xml = self.headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("content-type") && v.eq_ignore_ascii_case("application/xml")
        });
        if let (true, true, RespBody::Bytes(body)) = (self.status >= 400, xml, &mut self.body) {
            if body.starts_with(ERROR_OPEN.as_bytes()) && body.ends_with(ERROR_CLOSE.as_bytes()) {
                let end = match body
                    .windows(b"<RequestId>".len())
                    .rposition(|w| w == b"<RequestId>")
                {
                    None => Some(body.len() - ERROR_CLOSE.len()),
                    Some(at) if written_ids(&body[at..]) => Some(at),
                    Some(_) => None,
                };
                if let Some(end) = end {
                    body.truncate(end);
                    body.extend_from_slice(
                        format!("<RequestId>{id}</RequestId><HostId>{id}</HostId>{ERROR_CLOSE}")
                            .as_bytes(),
                    );
                    self.headers
                        .retain(|(n, _)| !n.eq_ignore_ascii_case("content-length"));
                }
            }
        }
        self
    }

    pub fn error_code(&self) -> Option<&str> {
        let RespBody::Bytes(body) = &self.body else {
            return None;
        };
        if self.status < 400 {
            return None;
        }
        let rest = body.strip_prefix(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>".as_slice())?;
        let rest = rest.strip_prefix(b"\n".as_slice()).unwrap_or(rest);
        let rest = rest.strip_prefix(b"<Error><Code>".as_slice())?;
        let end = rest.iter().position(|&b| b == b'<')?;
        std::str::from_utf8(&rest[..end])
            .ok()
            .filter(|code| !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric()))
    }

    pub fn not_implemented() -> S3Response {
        S3Response::error(
            501,
            "NotImplemented",
            "A header or operation you provided implies functionality that is not implemented.",
        )
    }
}

impl fmt::Debug for S3Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Response")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UsageCounters {
    pub seeded: bool,
    pub extents_unreleased: i64,
    pub unreleased_bytes: i64,
    pub extents_released: i64,
    pub released_bytes: i64,
    pub extents_deleted: i64,
    pub outbox_post: i64,
    pub outbox_verify: i64,
    pub outbox_release: i64,
    pub outbox_done: i64,
    pub outbox_cancelled: i64,
    pub outbox_dead: i64,
    pub posts_total: i64,
    pub verifies_total: i64,
    pub releases_total: i64,
    pub dead_total: i64,
    pub failures_total: i64,
    pub current: UsageHour,
}

impl UsageCounters {
    pub fn outbox(&self, stage: OutboxStage) -> i64 {
        match stage {
            OutboxStage::Post => self.outbox_post,
            OutboxStage::Verify => self.outbox_verify,
            OutboxStage::Release => self.outbox_release,
            OutboxStage::Done => self.outbox_done,
            OutboxStage::Cancelled => self.outbox_cancelled,
            OutboxStage::Dead => self.outbox_dead,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UsageHour {
    pub hour: i64,
    pub posts: i64,
    pub verifies: i64,
    pub releases: i64,
    pub dead: i64,
    pub failures: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsageRecount {
    pub started_at: UnixMs,
    pub finished_at: UnixMs,
    pub rows: u64,
    pub adopted: bool,
    pub drift: u64,
    pub detail: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RecountState {
    pub running: bool,
    pub started_at: UnixMs,
    pub rows_seen: u64,
    pub table: &'static str,
    pub adopt: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecountStep {
    pub idle: bool,
    pub rows: u64,
    pub finished: Option<UsageRecount>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsageSnapshot {
    pub counters: UsageCounters,
    pub live_objects: i64,
    pub live_bytes: i64,
    pub buckets_counted: u64,
    pub oldest_post: Option<UnixMs>,
    pub oldest_verify: Option<UnixMs>,
    pub oldest_release: Option<UnixMs>,
    pub hours: Vec<UsageHour>,
    pub recount: RecountState,
    pub last_recount: Option<UsageRecount>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BucketUsage {
    pub bucket_id: String,
    pub name: String,
    pub live_objects: i64,
    pub live_bytes: i64,
}

#[cfg(test)]
mod tests {
    use super::UnixMs;

    #[test]
    fn a_stamp_a_moment_ahead_is_within_the_window() {
        let now = UnixMs(1_000_000);
        for ahead in [1, 2, 24, 5_000] {
            assert!(now.within(now.plus_ms(ahead), 10_000), "{ahead} ms ahead");
        }
        assert!(now.within(now, 10_000));
        assert!(now.within(now.plus_ms(-9_999), 10_000));
        assert!(!now.within(now.plus_ms(-10_000), 10_000), "old");
    }

    #[test]
    fn a_stamp_far_ahead_is_bounded() {
        let now = UnixMs(1_000_000);
        assert!(now.within(now.plus_ms(9_999), 10_000));
        assert!(!now.within(now.plus_ms(10_000), 10_000));
        assert!(!now.within(UnixMs(i64::MAX), 10_000));
        assert!(!UnixMs(i64::MIN).within(UnixMs(i64::MAX), 10_000));
        assert!(!UnixMs(i64::MAX).within(UnixMs(i64::MIN), 10_000));
    }

    #[test]
    fn a_clock_that_went_back_ends_an_own_wait() {
        let now = UnixMs(1_762_992_000_123);
        for (since, under) in [(0, true), (-9_999, true), (-10_000, false), (1, false)] {
            assert_eq!(now.own_wait_under(now.plus_ms(since), 10_000), under);
        }
    }
}
