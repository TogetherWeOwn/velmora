//! Validated configuration (frozen with the contract, DESIGN §A.8, §A.12).
//!
//! [`BridgeConfig::from_vars`] reads Worker vars and secrets through one
//! lookup function and fails closed: a missing, unparsable or unsafe value
//! is an error naming the variable, never echoing its value.

use core::fmt;
use core::net::IpAddr;
use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;

use crate::ports::Kek;
use crate::types::{KekBytes, ProviderConfig, Secret, SizeCommand, MAX_POSTS_PER_MESSAGE};

/// Real-data gate. While `false`, `create_bucket` refuses
/// `disposable = false` and `GC_MODE=full` is rejected. Open since the
/// catalogue recovery protocol landed and its drills passed (see
/// `workers/s3-bridge/ops/README.md`).
pub const REAL_DATA_READY: bool = true;

/// Largest plaintext extent, independent of the upload request limit.
pub const MAX_EXTENT_BYTES_LIMIT: u64 = 16 * 1024 * 1024;

/// Largest decoded S3 PutObject or UploadPart body. Set `MAX_PUT_BYTES`
/// below the ingress limit to leave room for transfer framing.
pub const MAX_PUT_BYTES_LIMIT: u64 = 5 * 1024 * 1024 * 1024;
/// Largest logical object the service can publish.
pub const MAX_OBJECT_BYTES_LIMIT: u64 = 5 * 1024 * 1024 * 1024 * 1024;
const STANDARD_EDGE_PUT_BYTES: u64 = 99 * 1024 * 1024;

/// Default PutObject slice size when `SLICE_BYTES` is absent, capped by
/// the configured extent size.
pub const DEFAULT_SLICE_BYTES: u64 = 8 * 1024 * 1024;

/// Most slices one PutObject is cut into. Their ids travel in single
/// catalogue batches, and one generation holds them.
pub(crate) const MAX_WRITE_SLICES: u64 = 640;

/// Most extents one recovery record names in a single document. A
/// CopyObject writes such a record for all the extents of its source, so
/// a source of more is refused (`service/copy.rs`); it is copied in parts.
pub const SINGLE_RECORD_EXTENTS: u32 = 10_000;

/// Capacity of a segmented recovery record written by this build.
pub const MAX_OBJECT_EXTENTS_LIMIT: u32 =
    (crate::recovery::MAX_SEGMENTS * crate::recovery::SEGMENT_EXTENTS) as u32;

/// Upper bound for `max_conns` of one provider.
pub const MAX_CONNS_LIMIT: u32 = 64;

/// Most entries `NNTP_PROVIDERS` may hold.
pub const MAX_PROVIDERS: usize = 32;

/// Most entries a provider's `hosts` may hold (next to `host`).
pub const MAX_HOSTS: usize = 8;

/// Most entries a provider's `proxies` may hold. Each one that cannot
/// be used costs the callers its time limit
/// ([`crate::hosts::PROXY_CONNECT_SECS`]) once, over all the connects
/// and probes that wait for it: the time a probe gave up after counts
/// into it. No try is shorter than a probe's limit
/// ([`crate::hosts::PROBE_TIMEOUT_MS`]), so the last one may end that
/// much late at most. All of that together must leave room inside one
/// call of a read.
pub const MAX_PROXIES: usize = 3;
const _: () = assert!(
    MAX_PROXIES as u32
        * (crate::hosts::PROXY_CONNECT_SECS * 1_000 + crate::hosts::PROBE_TIMEOUT_MS)
        < crate::ports::READ_CALL_SECS * 1_000
);

/// Longest name, user name or password SOCKS5 carries, in bytes.
const SOCKS_FIELD_MAX: usize = 255;

/// Longest accepted provider `pool` name (bytes).
pub const MAX_POOL_NAME_LEN: usize = 64;

/// Highest accepted `VELMORA_KEK_ACTIVE`. `KekRing::from_vars` probes every
/// version up to the active one, so the loop must stay bounded.
pub const MAX_KEK_VERSION: u32 = 1024;

/// Ports a TLS provider may use (the engine's pinned-TLS policy).
pub const TLS_PORTS: [u16; 2] = [119, 563];

/// Shortest accepted `ADMIN_TOKEN` (characters).
pub const MIN_ADMIN_TOKEN_LEN: usize = 32;

/// Deployment environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    Dev,
    Prod,
}

/// `GC_MODE`, the policy for the whole-object GC queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcMode {
    /// `gc` rows accumulate; nothing is deleted.
    Off,
    /// The GC job acts only for extents in `disposable = 1` buckets.
    Disposable,
    /// Delete only R2 ciphertext covered by an aged object tombstone.
    Full,
}

impl GcMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Disposable => "disposable",
            Self::Full => "full",
        }
    }
}

/// How long an upload part stays after it stopped being part of its
/// upload (replaced, aborted, or left out of the part list at
/// completion) before `GC_ORPHANS` deletes its safety copy: 31 days.
///
/// Requests and jobs never bring such a part back: its extent id is
/// never issued again and only an open upload that lists an extent can
/// publish it. A catalogue from before the drop does list it, and its
/// upload is open there. The database can be taken back at most 30 days
/// (D1 Time Travel), so once a part has been dropped for longer, no
/// state the database can return to lists it. The 31st day is the
/// margin between the clocks compared: the Worker's, which dated the
/// drop and runs the collector, and the database's.
///
/// The same wait makes a deletion safe to lose: a catalogue taken back
/// to before a part was collected still has the part dropped, with its
/// row open, and the collector deletes the absent copy once more.
/// And it ends every request that could still name the part: a
/// completion that read the part list before the drop has stored its
/// recovery record, or never will, long before the wait is over.
///
/// What it assumes: the database stayed on one history for that long.
/// A restore that is undone leaves a second history that Time Travel
/// can still return to for 30 days, with states of before the restore
/// point in it. So the collector waits the same time once more after
/// every replay: no claim is granted until this long after the last
/// one ended (`sql/gc.rs`, "After a replay"). A restore that was undone
/// before a replay ended on it, or within the minutes before the
/// rollback stamp was next raised, leaves nothing in the catalogue to
/// tell by: for that one the ops notes keep the rule that the switch
/// stays off for this long ("After a restore").
pub const ORPHAN_GRACE_MS: i64 = 31 * 24 * 60 * 60 * 1000;

/// The same restore window applies to explicitly deleted objects.
pub const FULL_GC_GRACE_MS: i64 = ORPHAN_GRACE_MS;

/// What a host name the service answers on is for. `S3_HOST` is always
/// [`HostClass::Legacy`]; the hosts of `S3_HOSTS` name their class.
///
/// For now both classes admit every key: there is one tenant, so the
/// class changes no answer yet. It is parsed, validated and resolved
/// per request now, so that binding tenants to classes later is a
/// change to one rule and not to the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostClass {
    /// The endpoint the existing keys were given.
    Legacy,
    /// The endpoint for customer tenants.
    Customer,
}

/// One more host the S3 surface answers on, besides `S3_HOST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Host {
    /// As configured: lowercase, with an optional `:port`.
    pub name: String,
    pub class: HostClass,
}

/// Most hosts `S3_HOSTS` may list.
pub const MAX_EXTRA_S3_HOSTS: usize = 8;

/// `MAINTENANCE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Maintenance {
    Off,
    /// Every mutation answers 503; jobs and the dispatcher no-op.
    Restore,
}

/// Why configuration was refused. Carries variable names only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// A required var or secret is absent or empty.
    Missing(String),
    /// A value does not parse or is out of range.
    Invalid(String),
    /// A value is well-formed but refused by a safety rule.
    Refused(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Missing(name) => write!(f, "missing {name}"),
            ConfigError::Invalid(name) => write!(f, "invalid {name}"),
            ConfigError::Refused(rule) => write!(f, "refused: {rule}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// `HOT_CAP_BYTES` when the variable is absent: 100 GiB.
pub const DEFAULT_HOT_CAP_BYTES: u64 = 100 * 1024 * 1024 * 1024;

/// Estimated CPU, R2, and catalogue cost of filling a GiB on a cold GET.
pub const MISS_USD_PER_GIB: f64 = 0.0016;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ColdFill {
    #[default]
    Reread,
    Always,
}

/// A cold read fills the cache under [`ColdFill::Reread`] only if the
/// extent's previous read stamp is at most this old.
pub const COLD_FILL_REREAD_MS: i64 = 24 * 3_600_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HotCtlMode {
    #[default]
    Fixed,
    Shadow,
    Adaptive,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HotCtlConfig {
    pub mode: HotCtlMode,
    pub min_bytes: u64,
    /// None requests unlimited sizing, subject to the signal coverage guard.
    pub max_bytes: Option<u64>,
    pub hit_floor: f64,
    pub hit_margin: f64,
    pub horizon_h: u32,
    pub min_reads: u64,
}

impl Default for HotCtlConfig {
    fn default() -> Self {
        Self {
            mode: HotCtlMode::Fixed,
            min_bytes: 10 << 30,
            max_bytes: Some(1 << 40),
            hit_floor: 0.95,
            hit_margin: 0.02,
            horizon_h: 7 * 24,
            min_reads: 200,
        }
    }
}

impl HotCtlConfig {
    fn from_vars(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        let mode = match get("HOT_CAP_MODE").as_deref().map(str::trim) {
            None | Some("" | "fixed") => HotCtlMode::Fixed,
            Some("shadow") => HotCtlMode::Shadow,
            Some("adaptive") => HotCtlMode::Adaptive,
            _ => return Err(ConfigError::Invalid("HOT_CAP_MODE".into())),
        };
        let min_bytes = optional_u64(get, "HOT_CAP_MIN_BYTES")?.unwrap_or(defaults.min_bytes);
        let max_bytes = match get("HOT_CAP_MAX_BYTES").as_deref().map(str::trim) {
            None | Some("") => defaults.max_bytes,
            Some("none") => None,
            Some(v) => Some(
                v.parse::<u64>()
                    .ok()
                    .filter(|&n| i64::try_from(n).is_ok())
                    .ok_or_else(|| ConfigError::Invalid("HOT_CAP_MAX_BYTES".into()))?,
            ),
        };
        if min_bytes == 0
            || min_bytes > crate::hotctl::MEASURABLE_MAX_BYTES
            || max_bytes.is_some_and(|max| min_bytes > max)
        {
            return Err(ConfigError::Invalid("HOT_CAP_MIN_BYTES".into()));
        }
        let fraction = |var: &str, default| match get(var) {
            Some(v) if !v.trim().is_empty() => v
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|v| (0. ..=1.).contains(v))
                .ok_or_else(|| ConfigError::Invalid(var.into())),
            _ => Ok(default),
        };
        let hit_floor = fraction("HOT_HIT_FLOOR", defaults.hit_floor)?;
        let hit_margin = fraction("HOT_HIT_MARGIN", defaults.hit_margin)?;
        let min_reads = optional_u64(get, "MIN_READS")?.unwrap_or(defaults.min_reads);
        if min_reads == 0 {
            return Err(ConfigError::Invalid("MIN_READS".into()));
        }
        if !(0. < hit_floor && hit_floor <= 1.) {
            return Err(ConfigError::Invalid("HOT_HIT_FLOOR".into()));
        }
        let horizon_h =
            optional_u64(get, "HOT_CX_HORIZON_H")?.unwrap_or(u64::from(defaults.horizon_h));
        // Only edges in the fixed reuse histogram can represent the active window exactly.
        let horizon_h = crate::hotctl::REUSE_HOURS
            .into_iter()
            .find(|&edge| u64::from(edge) == horizon_h)
            .ok_or_else(|| ConfigError::Invalid("HOT_CX_HORIZON_H".into()))?;
        Ok(Self {
            mode,
            min_bytes,
            max_bytes,
            hit_floor,
            hit_margin,
            horizon_h,
            min_reads,
        })
    }
}

/// Sockets of one post job when `POST_SOCKETS` is unset. The sockets of
/// one job leave from one address, which matters for providers that limit
/// the addresses an account connects from; each socket also holds one
/// article in memory.
pub const DEFAULT_POST_SOCKETS: u32 = 4;
/// Sockets of one invocation's cold reads when `COLD_SOCKETS` is unset
/// (see [`crate::fetch::ColdFetch`]). They leave from one address, as a
/// post job's do, and each holds the wire text of one article
/// ([`crate::fetch::COLD_SOCKET_BYTES`]).
pub const DEFAULT_COLD_SOCKETS: u32 = 4;
/// Most `COLD_SOCKETS`. A deployment whose `INFLIGHT_BUDGET_BYTES` has
/// no room for that many beside one extent and its copy for the cache
/// reads over as many as fit ([`crate::fetch::cold_read_bytes`]).
pub const MAX_COLD_SOCKETS: u32 = 8;
/// `JOB_BUDGET_BYTES` may be at most `INFLIGHT_BUDGET_BYTES` times this
/// ratio (3/2), or [`MAX_JOB_BUDGET_BYTES`] where that is more.
///
/// A request holds up to 1.5 bytes for each byte it charges: an upload
/// charges plaintext plus ciphertext and the ciphertext is copied once
/// more when it is handed to the blob store. A job holds about what it
/// charges. The budget weighs a request byte at `JOB_BUDGET_BYTES /
/// INFLIGHT_BUDGET_BYTES` job bytes. Up to 3/2 that weight is what a
/// request holds; above it, jobs may charge more than requests alone
/// could reach, which only [`MAX_JOB_BUDGET_BYTES`] allows.
pub const MAX_JOB_BUDGET_NUM: u64 = 3;
pub const MAX_JOB_BUDGET_DEN: u64 = 2;
/// `JOB_BUDGET_BYTES` may be up to this much (90 MiB) whatever
/// `INFLIGHT_BUDGET_BYTES` is, when 3/2 of that is less.
///
/// It is what three post jobs of a full extent with parity (29.13 MiB
/// each at 6 sockets) and a verify job charge at once, so that one post
/// queue's three invocations run together in their isolate with parity
/// as they do without it; at 6 sockets a fourth post job, with parity or
/// without, waits.
///
/// The charges bound what the jobs and requests of an isolate hold at
/// once, not the wasm memory the allocator keeps: that only grows, a
/// whole extent at a time once its free space is split. Measured on a
/// deployed Worker (2026-11-22, one post queue, about 60 jobs per run): with
/// three post jobs at once the wasm memory reached 78 to 92 MiB without
/// parity and 85 to 103 MiB with it; with four jobs with parity at once
/// (4 sockets each, 104.5 MiB charged), 119 MiB, and no invocation ran out
/// of memory. Raise this limit only after measuring again.
pub const MAX_JOB_BUDGET_BYTES: u64 = 90 * 1024 * 1024;

/// Propagation grace when `PROPAGATION_GRACE_SECS` is unset: six hours.
pub const DEFAULT_PROPAGATION_GRACE_SECS: u32 = 21_600;

/// Validated settings for one isolate.
#[derive(Clone, Debug)]
pub struct BridgeConfig {
    pub environment: Environment,
    /// The host clients sign (`policy.host`), class
    /// [`HostClass::Legacy`].
    pub s3_host: String,
    /// More hosts clients may sign for (`S3_HOSTS`), each with its
    /// class. Empty when the variable is unset: the service answers on
    /// `s3_host` alone, as before the variable existed.
    pub s3_hosts: Vec<S3Host>,
    pub region: String,
    /// Largest logical object a write can publish, including multipart uploads.
    pub max_object_bytes: u64,
    pub max_extent_bytes: u64,
    /// Largest PutObject body. A body above `max_extent_bytes` is cut
    /// into slices of `slice_bytes`, each its own extent. Equal to
    /// `max_extent_bytes` = no body is sliced.
    pub max_put_bytes: u64,
    /// Plaintext bytes of one slice of a sliced PutObject.
    pub slice_bytes: u64,
    /// Plaintext bytes of one slice of a streamed UploadPart. A full
    /// extent by default since the writer only buffers bounded chunks.
    pub multipart_slice_bytes: u64,
    /// Most extents CompleteMultipartUpload publishes as one object.
    pub max_object_extents: u32,
    /// Delete the safety blobs of sliced writes that were never
    /// published. Off: their `write_intents` rows stay and can be swept
    /// later.
    pub intent_sweep: bool,
    /// Delete the safety copies of upload parts that no upload and no
    /// object refers to, [`ORPHAN_GRACE_MS`] after they were dropped
    /// (`GC_ORPHANS`). Independent of `gc_mode`. Off: they stay, and a
    /// later run with the switch on takes them.
    pub gc_orphans: bool,
    /// Leave the rollback stamp of a sliced UploadPart to the raise
    /// before its CompleteMultipartUpload publishes it
    /// (`DEFER_PART_STAMPS`). A stamp raise is one list and one put in
    /// `SAFETY`, two Class A operations per part. No recovery record
    /// names a part and a restore does not bring back open uploads, so
    /// a rollback into an unpublished part costs its client a failed
    /// completion, not data; a part of one extent has never raised one.
    /// Off: every sliced part raises the stamp before its answer. Only
    /// with `GC_MODE=off` and `INTENT_SWEEP=off`: either could otherwise
    /// delete slices before any raise covers what named them.
    pub defer_part_stamps: bool,
    /// Store the article plan of a new extent packed on its row
    /// (`PACKED_PLANS`, [`crate::plan`]) instead of as one row per
    /// article. Every Worker from the one that knows this switch reads
    /// both forms; one from before cannot read a packed plan. So the
    /// switch goes on only once no older version can come back, and a
    /// rollback after that is to a version that knows it, with it off.
    pub packed_plans: bool,
    /// Give the plan of a new extent a parity addendum (`PARITY`,
    /// [`crate::parity`]) and post its parity articles with the data
    /// articles. Only a plan that is stored packed gets one. The switch
    /// says nothing about an addendum that is stored: that one is always
    /// posted and read. A Worker from before the switch ignores an
    /// addendum, so a rollback past it posts and releases extents
    /// without their parity.
    pub parity: bool,
    /// The layout of new recovery records (`RECORD_LAYOUT`,
    /// [`crate::recovery::Layout`]): `flat`, or `tenant` for the
    /// directory of the tenant. It names what is written only. Every
    /// Worker from the one that knows this switch reads both layouts,
    /// whatever its value; one from before reads the flat one alone. So
    /// `tenant` goes on only once no older version can come back, and a
    /// rollback after that is to a version that knows the switch.
    pub records: crate::recovery::Layout,
    /// Enable bounded store read-ahead and larger catalogue replay steps
    /// (`REPLAY_READ_AHEAD`). Off preserves sequential replay.
    pub replay_read_ahead: bool,
    pub required_backbones: u32,
    pub safety_min_age_secs: u32,
    /// Let the verify job release the extent itself
    /// (`RELEASE_AT_VERIFY`), where the checks it has just made are the
    /// presence a release needs: made under its own claim, and not
    /// before the minimum age was over. The release rule and the guard
    /// of the catalogue are the same as for a release job; a backbone
    /// this job did not ask is asked with `STAT` first. Off, or before
    /// the minimum age is over: the release is a job of its own, which
    /// asks every backbone again ([`crate::verify`]).
    pub release_at_verify: bool,
    pub verify_delay_secs: u32,
    /// How the verify stage checks an extent (`VERIFY_MODE` and its
    /// companions).
    pub verify: VerifyConfig,
    /// The background read-back of released extents (`SCRUB` and its
    /// companions, [`crate::scrub`]).
    pub scrub: ScrubConfig,
    /// `EVICTION=paused`: no eviction starts, and a queued step does
    /// nothing. For changes of which backbones count and of `SCRUB` (the
    /// procedure in ops/README.md): no eviction decided under one
    /// configuration deletes under another.
    pub eviction_paused: bool,
    /// When a cold Usenet read of a released extent is written to the
    /// cache (`COLD_FILL`). Unset or `reread`: only when the extent was
    /// read within [`COLD_FILL_REREAD_MS`], so a one-time read costs no
    /// R2 write and readback. `always`: every cold read fills.
    pub cold_fill: ColdFill,
    /// NNTP sockets one post job opens at most, over all its providers.
    pub post_sockets: u32,
    /// Extents from one publication carried by each post notification.
    pub post_batch_size: usize,
    /// Connections one invocation reads cold extents over
    /// (`COLD_SOCKETS`, 1 to [`MAX_COLD_SOCKETS`]).
    pub cold_sockets: u32,
    /// How long a posted article may take to reach another backbone on
    /// its own. Past it, verification posts an article a backbone still
    /// lacks straight to a provider of that backbone.
    pub propagation_grace_secs: u32,
    /// Posting allow-list; the poster picks from it.
    pub newsgroups: Vec<String>,
    pub kek_active: u32,
    pub inflight_budget_bytes: u64,
    /// What the isolate's background jobs and requests may charge to the
    /// byte budget together (`JOB_BUDGET_BYTES`); a job charges under
    /// this limit, a request under `inflight_budget_bytes`. Unset = the
    /// same as `inflight_budget_bytes`.
    pub job_budget_bytes: u64,
    pub gc_mode: GcMode,
    /// Cap on evictable bytes in R2 (released safety copies and cache
    /// fills). Pinned bytes are outside it: uploads are never throttled.
    pub hot_cap_bytes: u64,
    pub hot_ctl: HotCtlConfig,
    pub maintenance: Maintenance,
    /// Names this catalogue in the keys of its rollback stamp
    /// (`rs/<catalogue id>/<counter>`). Two catalogues over one safety
    /// bucket need two ids. Never change it for a catalogue in use: its
    /// stamp objects would no longer be found.
    pub catalogue_id: String,
    /// Serve CopyObject (`SERVER_SIDE_COPY`); off, it answers 501.
    /// UploadPartCopy does not read it. With it on, never roll back to a
    /// version that predates extent references (migration 0005): such a
    /// Worker cannot read a copy and does not know that the source's
    /// extents are shared. Cloudflare still offers such versions, so the
    /// rule is "Rollback floor" in `workers/s3-bridge/ops/README.md`.
    pub server_side_copy: bool,
    /// A GET body above this many plaintext bytes is served in
    /// sub-ranges of this size, each by an invocation of its own
    /// (`GET_FANOUT_BYTES`, see [`crate::fanout`]). `None` (unset, empty
    /// or `0`) = every GET is served by the invocation that received it.
    /// Needs the Worker's service binding to itself.
    pub get_fanout_bytes: Option<u64>,
    /// Record bounded child grant refusal diagnostics (`GRANT_REFUSAL_REASONS=on`).
    /// Does not affect admission.
    pub grant_refusal_reasons: bool,
    /// Accept `http://` as if it were HTTPS (`wrangler dev` only).
    pub dev_trust_http: bool,
    pub providers: Vec<ProviderConfig>,
    pub admin_token: Secret,
    /// A second admin token that may only read (`ADMIN_READ_TOKEN`):
    /// `GET` on the routes of [`crate::ingress::ADMIN_READ_ROUTES`]. What
    /// a dashboard holds. `None` = only `ADMIN_TOKEN` is accepted.
    pub admin_read_token: Option<Secret>,
    /// The only host `/_admin` answers on (`ADMIN_HOST`). Meant to be a
    /// name no public route of the Worker has, so that the admin routes
    /// are reached through a service binding alone. `None` = on every
    /// host the Worker serves.
    pub admin_host: Option<String>,
    /// One request in this many is written to the metrics dataset
    /// (`METRICS_SAMPLE`, default 10); every one that ended in a 5xx is.
    pub metrics_sample: u32,
}

/// `METRICS_SAMPLE` when unset: one request in ten.
pub const DEFAULT_METRICS_SAMPLE: u32 = 10;

fn required(get: &impl Fn(&str) -> Option<String>, name: &str) -> Result<String, ConfigError> {
    match get(name) {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(ConfigError::Missing(name.to_string())),
    }
}

/// How the verify stage checks an extent (`VERIFY_MODE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VerifyMode {
    /// Every extent is read in full (`BODY`) on one backbone.
    #[default]
    Body,
    /// Presence and stored size of every article on every backbone, and
    /// a full read of a sample of the extents ([`crate::verify`]).
    Light,
}

/// Default of `VERIFY_SAMPLE_PERCENT`, in parts per million: 2 %.
pub const DEFAULT_VERIFY_SAMPLE_PPM: u32 = 20_000;
/// The smallest sample outside development: 1 %.
pub const MIN_VERIFY_SAMPLE_PPM: u32 = 10_000;
/// Default of `VERIFY_ESCALATE_SECS`: a day.
pub const DEFAULT_VERIFY_ESCALATE_SECS: u32 = 86_400;

/// The switches of the verify stage.
///
/// Rollout: every value is read by the job that runs, so Workers with
/// different values may run side by side. An extent verified under
/// `light` and released by a Worker under `body` is not released: it goes
/// back to verify and is read in full. One verified under `body` is
/// released by either.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyConfig {
    pub mode: VerifyMode,
    /// Extents read in full under `light`, in parts per million
    /// (`VERIFY_SAMPLE_PERCENT`, a decimal number of percent).
    pub sample_ppm: u32,
    /// How long a backbone is read in full after a full read of it
    /// failed under `light` (`VERIFY_ESCALATE_SECS`): for every extent
    /// stored before the period ends, whenever its job runs.
    pub escalate_secs: u32,
    /// The size command of each provider that has one
    /// (`VERIFY_SIZE_COMMANDS`, a JSON object of provider id to `hdr`,
    /// `over` or `head`). A provider without an entry is only
    /// asked with `STAT`.
    pub size_commands: Vec<(String, SizeCommand)>,
    /// Whether a `light` round whose backbones are all asked for presence
    /// or size asks them at the same time instead of one after the other
    /// (`VERIFY_OVERLAP`, `off` or `on`, default `off`). Each backbone is
    /// another provider with its own slot, so a provider holds a slot for
    /// as long as before; the job ends one connect and one backbone's
    /// questions sooner. A round with a full read, or one that resumes
    /// past its first backbone, runs one backbone after the other.
    pub overlap: bool,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        VerifyConfig {
            mode: VerifyMode::Body,
            sample_ppm: DEFAULT_VERIFY_SAMPLE_PPM,
            escalate_secs: DEFAULT_VERIFY_ESCALATE_SECS,
            size_commands: Vec::new(),
            overlap: false,
        }
    }
}

/// Extents one scrub run checks at most when `SCRUB_EXTENTS_PER_RUN` is
/// unset. Need: 6 TB at 105,800 extents per TB, every 30 days, one run
/// every 5 minutes = 73 per run; 96 leaves room to about 7.8 TB. One run
/// of 96 extents of 8 MiB over 2 drill connections (about 10.5 MiB/s,
/// measured by the X2 read-back) takes about 73 s of the 300 s between
/// runs, and about 29 s of CPU at the measured 38 ms per MiB.
pub const DEFAULT_SCRUB_EXTENTS_PER_RUN: u32 = 96;
/// Drill connections one scrub run reads over when `SCRUB_SOCKETS` is
/// unset: 2 of the 14 production drill connections.
pub const DEFAULT_SCRUB_SOCKETS: u32 = 2;
/// Days between STAT passes of each copy (`SCRUB_INTERVAL_DAYS`).
pub const DEFAULT_SCRUB_INTERVAL_DAYS: u32 = 30;
/// Days between full read-backs of each copy (`SCRUB_FULL_INTERVAL_DAYS`;
/// `off`: none on a schedule).
pub const DEFAULT_SCRUB_FULL_INTERVAL_DAYS: u32 = 90;
/// Extents of each counting backbone the weekly age sample reads in full
/// (`SCRUB_AGE_SAMPLE_PER_WEEK`; 0: no sample): the oldest live ones,
/// so the scrub learns what retention the backbones keep for this data.
/// 16 extents of 8 MiB on two backbones is about 270 MB of reads a week.
pub const DEFAULT_SCRUB_AGE_SAMPLE_PER_WEEK: u32 = 16;
/// The most `SCRUB_AGE_SAMPLE_PER_WEEK` accepts: a sample, not a pass.
pub const MAX_SCRUB_AGE_SAMPLE_PER_WEEK: u32 = 1000;
/// Seconds before a loss the scrub found is checked again, and repaired
/// only if it is still there (`SCRUB_CONFIRM_SECS`): the repair-data
/// design's rule of a second look at least an hour later, which is also
/// far past the measured propagation between backbones (minutes).
pub const DEFAULT_SCRUB_CONFIRM_SECS: u32 = 3600;
/// Wall time one scrub run takes new extents for (`SCRUB_RUN_SECS`):
/// under the 300 s between cron runs, so runs never overlap.
pub const DEFAULT_SCRUB_RUN_SECS: u32 = 240;
/// Extents one scrub run re-pins at most (`SCRUB_REPAIRS_PER_RUN`): 8
/// extents of 8.4 MB pinned and re-verified per 5 minutes, under 1 % of
/// the measured posting rate of the post-only account.
pub const DEFAULT_SCRUB_REPAIRS_PER_RUN: u32 = 8;

/// The scrub ([`crate::scrub`]): a read-back of released extents from
/// Usenet alone, and the repair of what it finds lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubConfig {
    /// `SCRUB=on`. Off (the default), the dispatcher sends no scrub job
    /// and a scrub job that arrives does nothing.
    pub on: bool,
    pub extents_per_run: u32,
    pub sockets: u32,
    pub interval_days: u32,
    /// `None` (`SCRUB_FULL_INTERVAL_DAYS=off`): no full read-back on a
    /// schedule. A loss still gets its confirming read, and the age
    /// sample still reads its extents in full.
    pub full_interval_days: Option<u32>,
    /// `SCRUB_AGE_SAMPLE_PER_WEEK`: see [`crate::scrub`], the age sample.
    pub age_sample_per_week: u32,
    pub confirm_secs: u32,
    pub run_secs: u32,
    pub repairs_per_run: u32,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        ScrubConfig {
            on: false,
            extents_per_run: DEFAULT_SCRUB_EXTENTS_PER_RUN,
            sockets: DEFAULT_SCRUB_SOCKETS,
            interval_days: DEFAULT_SCRUB_INTERVAL_DAYS,
            full_interval_days: Some(DEFAULT_SCRUB_FULL_INTERVAL_DAYS),
            age_sample_per_week: DEFAULT_SCRUB_AGE_SAMPLE_PER_WEEK,
            confirm_secs: DEFAULT_SCRUB_CONFIRM_SECS,
            run_secs: DEFAULT_SCRUB_RUN_SECS,
            repairs_per_run: DEFAULT_SCRUB_REPAIRS_PER_RUN,
        }
    }
}

impl ScrubConfig {
    /// `dev`: a development deployment, where the confirm interval may
    /// be short (tests, drills). Elsewhere it is at least
    /// [`DEFAULT_SCRUB_CONFIRM_SECS`]: the second look of a loss comes an
    /// hour after the first at the soonest.
    fn from_vars(get: &impl Fn(&str) -> Option<String>, dev: bool) -> Result<Self, ConfigError> {
        let on = match get("SCRUB").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("SCRUB".into())),
        };
        let d = ScrubConfig::default();
        Ok(ScrubConfig {
            on,
            // At least as many as the breaker needs to trip, or to clear.
            extents_per_run: number_or(
                get,
                "SCRUB_EXTENTS_PER_RUN",
                d.extents_per_run,
                (crate::scrub::INCIDENT_MIN_EXTENTS, 10_000),
            )?,
            sockets: number_or(get, "SCRUB_SOCKETS", d.sockets, (1, MAX_COLD_SOCKETS))?,
            interval_days: number_or(get, "SCRUB_INTERVAL_DAYS", d.interval_days, (1, 3650))?,
            // `off` is the explicit "never": no number of days stands in
            // for it.
            full_interval_days: match get("SCRUB_FULL_INTERVAL_DAYS").as_deref().map(str::trim) {
                Some("off") => None,
                _ => Some(number_or(
                    get,
                    "SCRUB_FULL_INTERVAL_DAYS",
                    DEFAULT_SCRUB_FULL_INTERVAL_DAYS,
                    (1, 3650),
                )?),
            },
            age_sample_per_week: number_or(
                get,
                "SCRUB_AGE_SAMPLE_PER_WEEK",
                d.age_sample_per_week,
                (0, MAX_SCRUB_AGE_SAMPLE_PER_WEEK),
            )?,
            confirm_secs: number_or(
                get,
                "SCRUB_CONFIRM_SECS",
                d.confirm_secs,
                (
                    if dev { 1 } else { DEFAULT_SCRUB_CONFIRM_SECS },
                    30 * 86_400,
                ),
            )?,
            // Under the cron interval of 300 s: runs must not overlap. At
            // least 30 s: 8 extents at the measured 3.3 s each, so a run
            // can check what the breaker needs to trip or to clear.
            run_secs: number_or(get, "SCRUB_RUN_SECS", d.run_secs, (30, 290))?,
            repairs_per_run: number_or(
                get,
                "SCRUB_REPAIRS_PER_RUN",
                d.repairs_per_run,
                (0, 10_000),
            )?,
        })
    }
}

impl VerifyConfig {
    /// The size command of provider `id`, if it has one.
    pub fn size_command(&self, id: &str) -> Option<SizeCommand> {
        self.size_commands
            .iter()
            .find(|(p, _)| p == id)
            .map(|(_, c)| *c)
    }

    fn from_env(
        get: &impl Fn(&str) -> Option<String>,
        providers: &[ProviderConfig],
        dev: bool,
    ) -> Result<Self, ConfigError> {
        let mode = match get("VERIFY_MODE").as_deref().map(str::trim) {
            None | Some("") | Some("body") => VerifyMode::Body,
            Some("light") => VerifyMode::Light,
            Some(_) => return Err(ConfigError::Invalid("VERIFY_MODE".into())),
        };
        let sample_ppm = match get("VERIFY_SAMPLE_PERCENT").as_deref().map(str::trim) {
            None | Some("") => DEFAULT_VERIFY_SAMPLE_PPM,
            Some(v) => percent_ppm(v)
                .ok_or_else(|| ConfigError::Invalid("VERIFY_SAMPLE_PERCENT".into()))?,
        };
        if sample_ppm < MIN_VERIFY_SAMPLE_PPM && !dev {
            return Err(ConfigError::Refused(
                "VERIFY_SAMPLE_PERCENT below 1 outside dev",
            ));
        }
        let escalate_secs = number_or(
            get,
            "VERIFY_ESCALATE_SECS",
            DEFAULT_VERIFY_ESCALATE_SECS,
            (60, 30 * 86_400),
        )?;
        let invalid = || ConfigError::Invalid("VERIFY_SIZE_COMMANDS".into());
        let size_commands = match get("VERIFY_SIZE_COMMANDS").as_deref().map(str::trim) {
            None | Some("") => Vec::new(),
            Some(json) => {
                let map: BTreeMap<String, String> =
                    serde_json::from_str(json).map_err(|_| invalid())?;
                let mut out = Vec::with_capacity(map.len());
                for (id, command) in map {
                    // A name that is no provider is a typo: the provider
                    // meant would silently stay on `STAT`.
                    if !providers.iter().any(|p| p.id == id) {
                        return Err(invalid());
                    }
                    out.push((id, SizeCommand::parse(&command).ok_or_else(invalid)?));
                }
                out
            }
        };
        let overlap = match get("VERIFY_OVERLAP").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("VERIFY_OVERLAP".into())),
        };
        Ok(VerifyConfig {
            mode,
            sample_ppm,
            escalate_secs,
            size_commands,
            overlap,
        })
    }
}

/// A decimal number of percent, `0` to `100` with up to four decimals,
/// in parts per million.
fn percent_ppm(v: &str) -> Option<u32> {
    let (whole, frac) = v.split_once('.').unwrap_or((v, ""));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || whole.len() > 3 || frac.len() > 4 || (!frac.is_empty() && !digits(frac)) {
        return None;
    }
    if v.contains('.') && frac.is_empty() {
        return None;
    }
    let whole: u32 = whole.parse().ok()?;
    let frac: u32 = format!("{frac:0<4}").parse().ok()?;
    let ppm = whole.checked_mul(10_000)?.checked_add(frac)?;
    (ppm <= 1_000_000).then_some(ppm)
}

/// An optional number in `min..=max`; unset or empty = `default`.
fn number_or(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: u32,
    (min, max): (u32, u32),
) -> Result<u32, ConfigError> {
    match get(name) {
        Some(v) if !v.trim().is_empty() => match v.trim().parse::<u32>() {
            Ok(n) if (min..=max).contains(&n) => Ok(n),
            _ => Err(ConfigError::Invalid(name.to_string())),
        },
        _ => Ok(default),
    }
}

/// An optional `u64`; unset or empty = `None`.
fn optional_u64(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Result<Option<u64>, ConfigError> {
    match get(name) {
        Some(v) if !v.trim().is_empty() => v
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| ConfigError::Invalid(name.to_string())),
        _ => Ok(None),
    }
}

fn number<N: core::str::FromStr>(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Result<N, ConfigError> {
    required(get, name)?
        .trim()
        .parse::<N>()
        .map_err(|_| ConfigError::Invalid(name.to_string()))
}

/// `[A-Za-z0-9.-]+` with an optional `:port` (1..=65535).
fn valid_s3_host(h: &str) -> bool {
    let (name, port) = match h.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    let name_ok = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n))
    });
    name_ok && port_ok
}

/// The catalogue id when `CATALOGUE_ID` is not set.
pub const DEFAULT_CATALOGUE_ID: &str = "main";

/// `[a-z0-9_-]{1,32}`: one path segment of a blob key.
fn valid_catalogue_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A DNS name: at most 253 bytes of two or more dot-separated labels,
/// each 1 to 63 of `[A-Za-z0-9-]` and not starting or ending with `-`,
/// the last one not all digits (so no IPv4 address and no single-label
/// name). An entry of a provider's `hosts`.
fn valid_host_name(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    h.len() <= 253
        && labels.len() >= 2
        && labels
            .last()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// A provider's `hosts`: at most [`MAX_HOSTS`] valid names, none twice
/// and none the same as `host` (case does not make two hosts), and only
/// on TLS: a plaintext provider is the local fake server, one host.
fn hosts_ok(p: &ProviderConfig) -> bool {
    if p.hosts.is_empty() {
        return true;
    }
    if !p.tls || p.hosts.len() > MAX_HOSTS || !p.hosts.iter().all(|h| valid_host_name(h)) {
        return false;
    }
    let mut seen = BTreeSet::new();
    p.endpoints()
        .into_iter()
        .all(|h| seen.insert(h.to_ascii_lowercase()))
}

/// An address a proxy may have: not loopback, private, shared
/// (100.64.0.0/10, as overlay networks hand out), link-local,
/// unspecified, multicast or broadcast. The runtime does not connect to
/// those either; here they are a configuration mistake.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64)
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some()
                // Unique local fc00::/7, link-local fe80::/10.
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80)
        }
    }
}

/// A provider's `proxies`: at most [`MAX_PROXIES`], each a DNS name or a
/// public IP address with a port and a login SOCKS5 can carry, none
/// twice. Only on a TLS provider, whose every host name fits a SOCKS5
/// request: through a proxy there is no plaintext.
///
/// The provider sees one address per proxy in use, and all of them may
/// be in use together (each isolate keeps its own order). So the
/// provider's address limit, `max_ips`, must be stated with `proxies`,
/// and the list is no longer than it: without the limit nothing here
/// could tell a list that is too long.
fn proxies_ok(p: &ProviderConfig) -> bool {
    if p.proxies.is_empty() {
        return true;
    }
    let field = |s: &str| (1..=SOCKS_FIELD_MAX).contains(&s.len());
    let mut seen = BTreeSet::new();
    p.tls
        && p.proxies.len() <= MAX_PROXIES
        && p.max_ips
            .is_some_and(|ips| p.proxies.len() as u64 <= u64::from(ips))
        && p.endpoints().into_iter().all(valid_host_name)
        && p.proxies.iter().all(|x| {
            (valid_host_name(&x.host) || x.host.parse::<IpAddr>().is_ok_and(public_ip))
                && x.port != 0
                && field(&x.user)
                && field(&x.pass)
                && seen.insert((x.host.to_ascii_lowercase(), x.port))
        })
}

fn valid_newsgroup(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= 128
        && !g.starts_with('.')
        && !g.ends_with('.')
        && g.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+-".contains(&b))
}

/// `S3_HOSTS`: absent or empty is no extra host. Otherwise a comma
/// separated list of `<host>=<class>`, class `legacy` or `customer`,
/// at most [`MAX_EXTRA_S3_HOSTS`] entries. Each host is a valid
/// `S3_HOST` value in lowercase, without a trailing dot or an empty
/// label, and no host is listed twice or equals
/// `S3_HOST` (compared without case), and no host is a subdomain of
/// another (ports aside). Anything else refuses the whole
/// configuration: a host typed wrong must not leave a second endpoint
/// half-configured.
fn parse_s3_hosts(raw: Option<&str>, primary: &str) -> Result<Vec<S3Host>, ConfigError> {
    let invalid = || ConfigError::Invalid("S3_HOSTS".into());
    let raw = match raw.map(str::trim) {
        None | Some("") => return Ok(Vec::new()),
        Some(raw) => raw,
    };
    let mut out: Vec<S3Host> = Vec::new();
    for entry in raw.split(',') {
        let (name, class) = entry.trim().split_once('=').ok_or_else(invalid)?;
        let (name, class) = (name.trim(), class.trim());
        let class = match class {
            "legacy" => HostClass::Legacy,
            "customer" => HostClass::Customer,
            _ => return Err(invalid()),
        };
        // Requests are put on a host by its normalised name
        // (`ingress::host_name`); a name it would change (a trailing
        // dot, an empty label) would never be matched, and the class it
        // names would not apply.
        let bare = name.split(':').next().unwrap_or(name);
        if !valid_s3_host(name)
            || crate::ingress::host_name(bare).as_deref() != Some(bare)
            || name.bytes().any(|b| b.is_ascii_uppercase())
            || name.eq_ignore_ascii_case(primary)
            || out.iter().any(|h| h.name == name)
        {
            return Err(invalid());
        }
        out.push(S3Host {
            name: name.to_owned(),
            class,
        });
    }
    if out.len() > MAX_EXTRA_S3_HOSTS {
        return Err(invalid());
    }
    // No host may be a subdomain of another: `<bucket>.<host>` is how a
    // virtual-hosted request names its bucket, and it must stay refused
    // as such, not be taken as a path-style request on a second host.
    let names: Vec<String> = core::iter::once(primary.to_ascii_lowercase())
        .chain(out.iter().map(|h| h.name.clone()))
        .collect();
    let bare = |n: &str| n.split(':').next().unwrap_or(n).to_owned();
    for a in &names {
        for b in &names {
            if a != b && bare(a).ends_with(&format!(".{}", bare(b))) {
                return Err(invalid());
            }
        }
    }
    Ok(out)
}

/// `VELMORA_KEK_<v>`: base64 (standard, padded) of exactly 32 bytes.
fn parse_kek(get: &impl Fn(&str) -> Option<String>, v: u32) -> Result<KekBytes, ConfigError> {
    let name = format!("VELMORA_KEK_{v}");
    let raw = required(get, &name)?;
    let mut bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|_| ConfigError::Invalid(name.clone()))?;
    let out = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| ConfigError::Invalid(name));
    zeroize::Zeroize::zeroize(&mut bytes);
    out.map(KekBytes::new)
}

impl BridgeConfig {
    /// The configured host a request's `Host` names, as configured, and
    /// its class; `None` when it names none of them. Compared without
    /// case, port included: `s3.example` does not match `s3.example:443`.
    pub fn s3_host_for(&self, host: &str) -> Option<(&str, HostClass)> {
        if host.eq_ignore_ascii_case(&self.s3_host) {
            return Some((self.s3_host.as_str(), HostClass::Legacy));
        }
        self.s3_hosts
            .iter()
            .find(|h| host.eq_ignore_ascii_case(&h.name))
            .map(|h| (h.name.as_str(), h.class))
    }

    /// Every host the S3 surface answers on: `S3_HOST` first.
    pub fn all_s3_hosts(&self) -> impl Iterator<Item = &str> {
        core::iter::once(self.s3_host.as_str()).chain(self.s3_hosts.iter().map(|h| h.name.as_str()))
    }

    /// Builds and validates the configuration from vars and secrets.
    /// `get` returns a var or secret by name (`None` = absent).
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<BridgeConfig, ConfigError> {
        let environment = match required(&get, "ENVIRONMENT")?.as_str() {
            "dev" => Environment::Dev,
            "prod" => Environment::Prod,
            _ => return Err(ConfigError::Invalid("ENVIRONMENT".into())),
        };
        let dev = environment == Environment::Dev;

        let s3_host = required(&get, "S3_HOST")?;
        if !valid_s3_host(&s3_host) {
            return Err(ConfigError::Invalid("S3_HOST".into()));
        }
        let s3_hosts = parse_s3_hosts(get("S3_HOSTS").as_deref(), &s3_host)?;
        let region = required(&get, "S3_REGION")?;

        let max_extent_bytes: u64 = number(&get, "MAX_EXTENT_BYTES")?;
        if max_extent_bytes == 0 || max_extent_bytes > MAX_EXTENT_BYTES_LIMIT {
            return Err(ConfigError::Invalid("MAX_EXTENT_BYTES".into()));
        }

        // Optional: absent or empty keeps every PUT at one extent.
        let max_put_bytes = optional_u64(&get, "MAX_PUT_BYTES")?.unwrap_or(max_extent_bytes);
        if max_put_bytes < max_extent_bytes || max_put_bytes > MAX_PUT_BYTES_LIMIT {
            return Err(ConfigError::Invalid("MAX_PUT_BYTES".into()));
        }
        let set_slice_bytes = optional_u64(&get, "SLICE_BYTES")?;
        let slice_bytes = set_slice_bytes.unwrap_or(DEFAULT_SLICE_BYTES.min(max_extent_bytes));
        let multipart_slice_bytes = set_slice_bytes.unwrap_or(max_extent_bytes);
        // A slice is an extent, and a maximal body stays within the
        // slice count one write may have.
        if slice_bytes == 0 || slice_bytes > max_extent_bytes {
            return Err(ConfigError::Invalid("SLICE_BYTES".into()));
        }
        let write_slices = if max_put_bytes <= STANDARD_EDGE_PUT_BYTES {
            16
        } else {
            MAX_WRITE_SLICES
        };
        if max_put_bytes.div_ceil(slice_bytes) > write_slices {
            // With `SLICE_BYTES` unset the slice follows from
            // `MAX_EXTENT_BYTES`, and the limit that asks too much of it
            // is the one that was set.
            let cause = match set_slice_bytes {
                Some(_) => "SLICE_BYTES",
                None => "MAX_PUT_BYTES",
            };
            return Err(ConfigError::Invalid(cause.into()));
        }
        let max_object_bytes =
            optional_u64(&get, "MAX_OBJECT_BYTES")?.unwrap_or(MAX_OBJECT_BYTES_LIMIT);
        if !(max_put_bytes..=MAX_OBJECT_BYTES_LIMIT).contains(&max_object_bytes) {
            return Err(ConfigError::Invalid("MAX_OBJECT_BYTES".into()));
        }
        let max_object_extents = match optional_u64(&get, "MAX_OBJECT_EXTENTS")? {
            None => SINGLE_RECORD_EXTENTS,
            Some(n) => u32::try_from(n)
                .ok()
                .filter(|n| (1..=MAX_OBJECT_EXTENTS_LIMIT).contains(n))
                .ok_or_else(|| ConfigError::Invalid("MAX_OBJECT_EXTENTS".into()))?,
        };
        let intent_sweep = match get("INTENT_SWEEP").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("INTENT_SWEEP".into())),
        };
        let gc_orphans = match get("GC_ORPHANS").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("GC_ORPHANS".into())),
        };
        let defer_part_stamps = match get("DEFER_PART_STAMPS").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("DEFER_PART_STAMPS".into())),
        };
        let packed_plans = match get("PACKED_PLANS").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("PACKED_PLANS".into())),
        };
        let parity = match get("PARITY").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("PARITY".into())),
        };
        // The addendum is stored beside a packed plan only: with plans
        // of rows the switch would be on and no extent would get parity.
        if parity && !packed_plans {
            return Err(ConfigError::Refused("PARITY without PACKED_PLANS"));
        }
        let records = match get("RECORD_LAYOUT").as_deref().map(str::trim) {
            None | Some("") | Some("flat") => crate::recovery::Layout::flat(),
            Some("tenant") => crate::recovery::Layout::default_tenant(),
            Some(_) => return Err(ConfigError::Invalid("RECORD_LAYOUT".into())),
        };
        if max_object_extents > SINGLE_RECORD_EXTENTS && records.is_flat() {
            return Err(ConfigError::Refused(
                "MAX_OBJECT_EXTENTS above 10000 requires tenant RECORD_LAYOUT",
            ));
        }

        let replay_read_ahead = match get("REPLAY_READ_AHEAD").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("REPLAY_READ_AHEAD".into())),
        };

        let required_backbones: u32 = number(&get, "REQUIRED_BACKBONES")?;
        if required_backbones == 0 {
            return Err(ConfigError::Invalid("REQUIRED_BACKBONES".into()));
        }
        if required_backbones < 2 && !dev {
            return Err(ConfigError::Refused("REQUIRED_BACKBONES < 2 outside dev"));
        }

        let safety_min_age_secs: u32 = number(&get, "SAFETY_MIN_AGE_SECS")?;
        let release_at_verify = match get("RELEASE_AT_VERIFY").as_deref().map(str::trim) {
            None | Some("") | Some("off") => false,
            Some("on") => true,
            Some(_) => return Err(ConfigError::Invalid("RELEASE_AT_VERIFY".into())),
        };
        let verify_delay_secs: u32 = number(&get, "VERIFY_DELAY_SECS")?;

        let post_sockets = number_or(&get, "POST_SOCKETS", DEFAULT_POST_SOCKETS, (1, 8))?;
        let post_batch_size = number_or(
            &get,
            "POST_BATCH_SIZE",
            1,
            (1, MAX_POSTS_PER_MESSAGE as u32),
        )? as usize;
        let scrub = ScrubConfig::from_vars(&get, environment == Environment::Dev)?;
        let eviction_paused = match get("EVICTION").as_deref().map(str::trim) {
            None | Some("") | Some("on") => false,
            Some("paused") => true,
            Some(_) => return Err(ConfigError::Invalid("EVICTION".into())),
        };
        let cold_fill = match get("COLD_FILL").as_deref().map(str::trim) {
            None | Some("" | "reread") => ColdFill::Reread,
            Some("always") => ColdFill::Always,
            Some(_) => return Err(ConfigError::Invalid("COLD_FILL".into())),
        };
        let cold_sockets = number_or(
            &get,
            "COLD_SOCKETS",
            DEFAULT_COLD_SOCKETS,
            (1, MAX_COLD_SOCKETS),
        )?;
        let propagation_grace_secs = number_or(
            &get,
            "PROPAGATION_GRACE_SECS",
            DEFAULT_PROPAGATION_GRACE_SECS,
            (0, u32::MAX),
        )?;

        let newsgroups: Vec<String> = required(&get, "NEWSGROUPS")?
            .split(',')
            .map(|g| g.trim().to_string())
            .collect();
        if !newsgroups.iter().all(|g| valid_newsgroup(g)) {
            return Err(ConfigError::Invalid("NEWSGROUPS".into()));
        }
        // A packed plan holds the newsgroup count in one byte. Past that a
        // new plan is stored as rows, which carry no parity addendum, so
        // with parity on such a list would post extents without parity.
        if parity && newsgroups.len() > usize::from(u8::MAX) {
            return Err(ConfigError::Refused("PARITY with more than 255 NEWSGROUPS"));
        }

        let kek_active: u32 = number(&get, "VELMORA_KEK_ACTIVE")?;
        if kek_active == 0 || kek_active > MAX_KEK_VERSION {
            return Err(ConfigError::Invalid("VELMORA_KEK_ACTIVE".into()));
        }
        // Presence and shape only; the key itself is held by `KekRing`.
        drop(parse_kek(&get, kek_active)?);

        let inflight_budget_bytes: u64 = number(&get, "INFLIGHT_BUDGET_BYTES")?;
        // Plaintext and ciphertext of one maximal body must fit.
        if inflight_budget_bytes < max_extent_bytes.saturating_mul(2) {
            return Err(ConfigError::Invalid("INFLIGHT_BUDGET_BYTES".into()));
        }
        // Only as many sockets as the budget has room for: what a cold
        // read of the largest extent charges is counted from the
        // ciphertext, which is a little larger than the plaintext. A
        // read that could never be charged would fail every time.
        let cipher = velmora::media::ciphertext_size(max_extent_bytes)
            .ok_or_else(|| ConfigError::Invalid("MAX_EXTENT_BYTES".into()))?;
        // A read that lost articles holds the rebuild beside the
        // extent. Count it even with PARITY=off: that rolls back parity
        // for new plans, but reads still rebuild from stored parity.
        let rebuild = crate::fetch::cold_rebuild_most(cipher);
        let fits = |sockets: &u32| {
            let step = crate::fetch::cold_step_bytes(cipher, *sockets);
            crate::fetch::cold_read_bytes(cipher, *sockets) <= inflight_budget_bytes
                && step.saturating_add(rebuild) <= inflight_budget_bytes
        };
        // Not even one socket: the budget is under twice the ciphertext,
        // or has no room for a rebuild beside the read.
        let cold_sockets = (1..=cold_sockets)
            .rev()
            .find(fits)
            .ok_or_else(|| ConfigError::Invalid("INFLIGHT_BUDGET_BYTES".into()))?;
        // Never under the request limit, and never more than half as much
        // again (see `MAX_JOB_BUDGET_NUM`) or `MAX_JOB_BUDGET_BYTES`,
        // whichever is more.
        let job_budget_bytes: u64 = match get("JOB_BUDGET_BYTES") {
            Some(v) if !v.trim().is_empty() => v
                .trim()
                .parse()
                .map_err(|_| ConfigError::Invalid("JOB_BUDGET_BYTES".into()))?,
            _ => inflight_budget_bytes,
        };
        let job_budget_max = (inflight_budget_bytes / MAX_JOB_BUDGET_DEN * MAX_JOB_BUDGET_NUM)
            .max(MAX_JOB_BUDGET_BYTES);
        if job_budget_bytes < inflight_budget_bytes || job_budget_bytes > job_budget_max {
            return Err(ConfigError::Invalid("JOB_BUDGET_BYTES".into()));
        }

        let gc_mode = match required(&get, "GC_MODE")?.as_str() {
            "off" => GcMode::Off,
            "disposable" => GcMode::Disposable,
            "full" if !REAL_DATA_READY => {
                return Err(ConfigError::Refused(
                    "GC_MODE=full while REAL_DATA_READY=false",
                ))
            }
            "full" => GcMode::Full,
            _ => return Err(ConfigError::Invalid("GC_MODE".into())),
        };
        // A replaced part goes to `GC_MODE` collection at once. Deleted
        // before any raise, a rollback to before its replacement would
        // be invisible and name blobs that are gone, so a deferred
        // part's stamp needs collection off.
        // The intent sweep deletes the slices of a write whose rows a
        // restore took back to before their commit. A completion that
        // read the part before that restore may already have recorded
        // them, and only the part's own raise would have refused it.
        // Turning the sweep on later, after deferral was on, is an
        // operations step (ops/README.md, "Deferred part stamps").
        if defer_part_stamps && (gc_mode != GcMode::Off || intent_sweep) {
            return Err(ConfigError::Invalid("DEFER_PART_STAMPS".into()));
        }

        // Optional: absent or empty is the default. 0 keeps nothing hot.
        let hot_cap_bytes = match get("HOT_CAP_BYTES") {
            Some(v) if !v.trim().is_empty() => v
                .trim()
                .parse::<u64>()
                .map_err(|_| ConfigError::Invalid("HOT_CAP_BYTES".into()))?,
            _ => DEFAULT_HOT_CAP_BYTES,
        };
        // SQLite sums are signed 64-bit.
        if i64::try_from(hot_cap_bytes).is_err() {
            return Err(ConfigError::Invalid("HOT_CAP_BYTES".into()));
        }

        let maintenance = match required(&get, "MAINTENANCE")?.as_str() {
            "off" => Maintenance::Off,
            "restore" => Maintenance::Restore,
            _ => return Err(ConfigError::Invalid("MAINTENANCE".into())),
        };

        // Optional: absent or empty is the default.
        let catalogue_id = match get("CATALOGUE_ID") {
            Some(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => DEFAULT_CATALOGUE_ID.to_string(),
        };
        if !valid_catalogue_id(&catalogue_id) {
            return Err(ConfigError::Invalid("CATALOGUE_ID".into()));
        }

        let get_fanout_bytes = match optional_u64(&get, "GET_FANOUT_BYTES")? {
            None | Some(0) => None,
            Some(n)
                if (crate::fanout::MIN_FANOUT_BYTES..=crate::fanout::MAX_FANOUT_BYTES)
                    .contains(&n) =>
            {
                Some(n)
            }
            Some(_) => return Err(ConfigError::Invalid("GET_FANOUT_BYTES".into())),
        };
        let server_side_copy = match required(&get, "SERVER_SIDE_COPY")?.as_str() {
            "off" => false,
            "on" => true,
            _ => return Err(ConfigError::Invalid("SERVER_SIDE_COPY".into())),
        };

        let dev_trust_http = match get("DEV_TRUST_HTTP").as_deref() {
            None | Some("") | Some("0") => false,
            Some("1") => true,
            Some(_) => return Err(ConfigError::Invalid("DEV_TRUST_HTTP".into())),
        };
        if dev_trust_http && !dev {
            return Err(ConfigError::Refused("DEV_TRUST_HTTP outside dev"));
        }

        let mut providers: Vec<ProviderConfig> =
            serde_json::from_str(&required(&get, "NNTP_PROVIDERS")?)
                .map_err(|_| ConfigError::Invalid("NNTP_PROVIDERS".into()))?;
        // Two spellings of one pool name must never be two pools, each
        // with the full shared limit: trimmed, lower case, like backbones.
        for pool in providers.iter_mut().filter_map(|p| p.pool.as_mut()) {
            *pool = pool.trim().to_lowercase();
        }
        validate_providers(&providers, dev, required_backbones)?;
        let verify = VerifyConfig::from_env(&get, &providers, dev)?;

        let admin_token = required(&get, "ADMIN_TOKEN")?;
        if admin_token.len() < MIN_ADMIN_TOKEN_LEN {
            return Err(ConfigError::Invalid("ADMIN_TOKEN".into()));
        }

        // Optional, and held to the same length as the main token. The
        // same value twice would make the read token a write token.
        let admin_read_token = match get("ADMIN_READ_TOKEN") {
            None => None,
            Some(t) if t.is_empty() => None,
            Some(t) if t.len() < MIN_ADMIN_TOKEN_LEN || t == admin_token => {
                return Err(ConfigError::Invalid("ADMIN_READ_TOKEN".into()));
            }
            Some(t) => Some(Secret::new(t)),
        };
        let admin_host = match get("ADMIN_HOST").as_deref().map(str::trim) {
            None | Some("") => None,
            // Kept as `ingress::host_name` makes it (one root dot
            // removed), the name a request is compared by. An empty label
            // is refused: no request could name it.
            Some(h)
                if h.len() <= 253
                    && h.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
                    }) =>
            {
                match crate::ingress::host_name(h) {
                    Some(name) => Some(name),
                    None => return Err(ConfigError::Invalid("ADMIN_HOST".into())),
                }
            }
            Some(_) => return Err(ConfigError::Invalid("ADMIN_HOST".into())),
        };
        let metrics_sample = match get("METRICS_SAMPLE").as_deref().map(str::trim) {
            None | Some("") => DEFAULT_METRICS_SAMPLE,
            Some(v) => match v.parse::<u32>() {
                Ok(n @ 1..=10_000) => n,
                _ => return Err(ConfigError::Invalid("METRICS_SAMPLE".into())),
            },
        };

        Ok(BridgeConfig {
            environment,
            s3_host,
            s3_hosts,
            region,
            max_object_bytes,
            max_extent_bytes,
            max_put_bytes,
            slice_bytes,
            multipart_slice_bytes,
            max_object_extents,
            intent_sweep,
            gc_orphans,
            defer_part_stamps,
            packed_plans,
            parity,
            records,
            replay_read_ahead,
            required_backbones,
            safety_min_age_secs,
            release_at_verify,
            verify_delay_secs,
            verify,
            scrub,
            eviction_paused,
            cold_fill,
            post_sockets,
            post_batch_size,
            cold_sockets,
            propagation_grace_secs,
            newsgroups,
            kek_active,
            inflight_budget_bytes,
            job_budget_bytes,
            gc_mode,
            hot_cap_bytes,
            hot_ctl: HotCtlConfig::from_vars(&get)?,
            maintenance,
            catalogue_id,
            server_side_copy,
            get_fanout_bytes,
            grant_refusal_reasons: get("GRANT_REFUSAL_REASONS").as_deref() == Some("on"),
            dev_trust_http,
            providers,
            admin_token: Secret::new(admin_token),
            admin_read_token,
            admin_host,
            metrics_sample,
        })
    }

    pub fn is_dev(&self) -> bool {
        self.environment == Environment::Dev
    }

    /// `Some(warning)` while the provider list has fewer backbones that
    /// count toward a release than `REQUIRED_BACKBONES`. Reads and writes
    /// go on; no pinned copy is released or given up, so everything
    /// uploaded stays held until the list is put right. The text names
    /// counts only, never a provider.
    pub fn release_paused(&self) -> Option<String> {
        let counting = crate::verify::release_labels(&self.providers).len();
        (counting < self.required_backbones as usize).then(|| {
            format!(
                "release paused: {counting} backbone(s) count toward release, \
                 REQUIRED_BACKBONES is {}; pinned copies stay held",
                self.required_backbones
            )
        })
    }
}

fn validate_providers(
    providers: &[ProviderConfig],
    dev: bool,
    required_backbones: u32,
) -> Result<(), ConfigError> {
    let bad = || ConfigError::Invalid("NNTP_PROVIDERS".into());
    if providers.is_empty() {
        return Err(bad());
    }
    if providers.len() > MAX_PROVIDERS {
        return Err(bad());
    }
    let mut ids = BTreeSet::new();
    let mut pools: BTreeMap<&str, u32> = BTreeMap::new();
    for p in providers {
        // A pool limit is stated by every member, with one value, and
        // never without a pool: a shared cap is not left to guesswork.
        let pool_ok = match (p.pool.as_deref(), p.pool_max_conns) {
            (None, None) => true,
            (Some(name), Some(max)) => {
                !name.is_empty()
                    && name.len() <= MAX_POOL_NAME_LEN
                    && (1..=MAX_CONNS_LIMIT).contains(&max)
                    && *pools.entry(name).or_insert(max) == max
            }
            _ => false,
        };
        // Stated, the address limit is a real one: `0` would shut the
        // provider out without saying so (`enabled` does that).
        let ips_ok = p.max_ips.is_none_or(|n| (1..=MAX_CONNS_LIMIT).contains(&n));
        if !pool_ok || !ips_ok || !hosts_ok(p) || !proxies_ok(p) || p.retention_days == Some(0) {
            return Err(bad());
        }
        // Drill connections come from a provider that reads, and from an
        // account with an address limit only through its proxies: a
        // drill run directly would be one more address on the account,
        // and could shut a read out of it. Their slots are kept under a
        // name that no provider may have as its id.
        let drill_ok = p.drill_conns == 0
            || (p.read
                && p.drill_conns <= MAX_CONNS_LIMIT
                && (p.max_ips.is_none() || !p.proxies.is_empty()));
        if !drill_ok || p.id.ends_with(crate::types::DRILL_KEY_SUFFIX) {
            return Err(bad());
        }
        if p.id.is_empty()
            || p.host.is_empty()
            || p.backbone.is_empty()
            || p.port == 0
            || p.max_conns == 0
            || p.max_conns > MAX_CONNS_LIMIT
            || !ids.insert(p.id.as_str())
        {
            return Err(bad());
        }
        if !p.tls && !dev {
            return Err(ConfigError::Refused("plaintext NNTP provider outside dev"));
        }
        // The engine's pinned-TLS policy connects to these ports only; refuse
        // anything else here rather than failing on every connect.
        if p.tls && !TLS_PORTS.contains(&p.port) {
            return Err(bad());
        }
    }
    let usable = |role: fn(&ProviderConfig) -> bool| providers.iter().any(|p| p.enabled && role(p));
    if !usable(|p| p.post) || !usable(|p| p.read) {
        return Err(bad());
    }
    // Fewer backbones that count toward a release than
    // `REQUIRED_BACKBONES` is not refused here: the Worker has to keep
    // serving. See [`Config::release_paused`].
    let _ = required_backbones;
    Ok(())
}

/// The Worker's KEKs (`VELMORA_KEK_<v>` secrets). Only the active version
/// is loaded until a rotation adds more.
#[derive(Clone, Debug)]
pub struct KekRing {
    active: u32,
    keys: BTreeMap<u32, KekBytes>,
}

impl KekRing {
    /// Decode a standard padded base64 KEK without allocating a decoded
    /// vector. The caller owns and must protect the input text.
    pub fn decode_key(encoded: &str) -> Option<KekBytes> {
        let mut decoded = zeroize::Zeroizing::new([0u8; 32]);
        let count = base64::engine::general_purpose::STANDARD
            .decode_slice(encoded, decoded.as_mut())
            .ok()?;
        (count == decoded.len()).then(|| KekBytes::new(*decoded))
    }

    /// Construct a key ring from owned, already decoded keys. Both this
    /// constructor and `from_vars` require the active key to be present.
    pub fn from_keys(active: u32, keys: BTreeMap<u32, KekBytes>) -> Result<Self, ConfigError> {
        if active == 0 || active > MAX_KEK_VERSION || keys.keys().any(|&v| v == 0 || v > active) {
            return Err(ConfigError::Invalid("VELMORA_KEK_ACTIVE".into()));
        }
        if !keys.contains_key(&active) {
            return Err(ConfigError::Missing(format!("VELMORA_KEK_{active}")));
        }
        Ok(Self { active, keys })
    }

    /// Loads every `VELMORA_KEK_<v>` for `v` in `1..=active`, so data
    /// wrapped under an older version stays readable after a rotation.
    /// Fails closed when the active version is absent, or when any present
    /// version is not 32 bytes of base64. Absent older versions are skipped.
    pub fn from_vars(
        active: u32,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<KekRing, ConfigError> {
        if active == 0 || active > MAX_KEK_VERSION {
            return Err(ConfigError::Invalid("VELMORA_KEK_ACTIVE".into()));
        }
        let mut keys = BTreeMap::new();
        keys.insert(active, parse_kek(&get, active)?);
        for v in 1..active {
            match parse_kek(&get, v) {
                Ok(key) => {
                    keys.insert(v, key);
                }
                Err(ConfigError::Missing(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self { active, keys })
    }
}

impl Kek for KekRing {
    fn active(&self) -> (u32, &KekBytes) {
        // The constructors require the active version.
        let key = &self.keys[&self.active];
        (self.active, key)
    }

    fn version(&self, v: u32) -> Option<&KekBytes> {
        self.keys.get(&v)
    }
}
