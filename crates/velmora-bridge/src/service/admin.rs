use std::rc::Rc;

use futures_util::future::{select, Either};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use velmora::rng::{fill_alphabet, FillRandom, SystemRng};
use zeroize::Zeroizing;

use crate::config::{Maintenance, REAL_DATA_READY};
use crate::crypto::{open_range, unwrap_bdk, wrap_bdk, wrap_secret, DataKey};
use crate::entry::KeyKind;
use crate::fetch::{cold_poll_ms, cold_step_bytes, ColdFetch, ColdReader, COLD_WAIT_MS};
use crate::hashstate::Running;
use crate::ingress::{self, check_admin_bearer, IngressError};
use crate::ports::{
    BlobStore, Bridge, Catalog, Clock, GrantPut, Guard, JobSink, Kek, NntpConnector,
};
use crate::recovery::{
    delete_blob, revoked_key_id, valid_key_id, write_key_revocation, REVOKED_KEY_PREFIX,
};
use crate::replay::{ReplayCursor, ReplayPhase, ReplayReport};
use crate::service::INTERRUPTED_RETRIES;
use crate::types::{
    AccessKeyRow, ArticleState, Body, BridgeError, Bucket, BucketId, ExtentRow, KeyStatus, Method,
    OutboxStage, Perm, ProviderLoad, RespBody, S3Request, S3Response, SafetyState,
};

const MAX_BODY_BYTES: u64 = 64 * 1024;
const MAX_GRANTS: usize = 32;
const MAX_CACHE_PROBES: usize = 200;
const KEY_PAGE: u32 = 500;
const REVOCATION_PAGE: u32 = 500;
const ADMIN_PRINCIPAL: &str = "admin";

const KEY_ID_RANDOM_LEN: usize = 16;
const KEY_ID_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const SECRET_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

type Admin<V> = core::result::Result<V, S3Response>;

fn json_response(status: u16, value: &Value) -> S3Response {
    S3Response {
        status,
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: RespBody::Bytes(value.to_string().into_bytes()),
    }
}

fn ok(value: &Value) -> S3Response {
    json_response(200, value)
}

fn fail(status: u16, code: &'static str, message: &'static str) -> S3Response {
    json_response(status, &json!({ "error": code, "message": message }))
}

fn not_found() -> S3Response {
    fail(404, "NotFound", "No such admin route.")
}

fn no_bucket() -> S3Response {
    fail(404, "NoSuchBucket", "The bucket does not exist.")
}

fn no_key() -> S3Response {
    fail(404, "NoSuchKey", "The object does not exist.")
}

fn no_access_key() -> S3Response {
    fail(404, "NoSuchAccessKey", "The access key does not exist.")
}

fn cross_owner() -> S3Response {
    fail(
        409,
        "CrossOwnerGrantRefused",
        "A key is granted only buckets of its own owner.",
    )
}

fn busy() -> S3Response {
    fail(503, "SlowDown", "Busy; retry shortly.")
}

fn internal(e: &BridgeError) -> S3Response {
    let class = match e {
        BridgeError::Sql(_) | BridgeError::GuardFailed => "catalog",
        BridgeError::Blob(_) => "blob",
        BridgeError::Nntp(_) => "nntp",
        BridgeError::Queue(_) => "queue",
        BridgeError::Crypto(_) => "crypto",
        _ => "internal",
    };
    json_response(
        500,
        &json!({ "error": "InternalError", "message": "The request failed.", "class": class }),
    )
}

fn ingress(e: IngressError) -> S3Response {
    json_response(
        e.status(),
        &json!({ "error": e.code(), "message": "The request was refused." }),
    )
}

trait OrInternal<V> {
    fn or_internal(self) -> Admin<V>;
}

impl<V> OrInternal<V> for crate::types::Result<V> {
    fn or_internal(self) -> Admin<V> {
        self.map_err(|e| internal(&e))
    }
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

async fn read_json<C, B, N, J, K, T, D>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
) -> Admin<D>
where
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
    D: DeserializeOwned,
{
    let declared = match ingress::declared_length(&req.headers).map_err(ingress)? {
        Some(n) => n,
        None => match &req.body {
            Body::Empty => 0,
            Body::Stream {
                declared_len: Some(n),
                ..
            } => *n,
            Body::Stream { .. } => return Err(ingress(IngressError::MissingContentLength)),
        },
    };
    if declared > MAX_BODY_BYTES {
        return Err(ingress(IngressError::EntityTooLarge));
    }
    let charge = bridge.budget.charge(declared).await.map_err(ingress)?;
    let bytes = ingress::read_capped(req.body, declared, &charge)
        .await
        .map_err(ingress)?;
    serde_json::from_slice(&bytes)
        .map_err(|_| fail(400, "MalformedJSON", "The body is not the expected JSON."))
}

fn object_target(rest: &str) -> Admin<(&str, String)> {
    let bad = || fail(400, "InvalidArgument", "Expected <bucket>/<key>.");
    let (bucket, raw_key) = rest.split_once('/').ok_or_else(bad)?;
    let key = super::decode_name(raw_key)
        .and_then(|k| String::from_utf8(k).ok())
        .ok_or_else(bad)?;
    if bucket.is_empty() || key.is_empty() {
        return Err(bad());
    }
    Ok((bucket, key))
}

fn flag(raw_target: &str, name: &str) -> bool {
    let query = raw_target.split_once('?').map_or("", |(_, q)| q);
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .any(|(n, v)| n == name && matches!(v, "1" | "true"))
}

fn query_param<'a>(raw_target: &'a str, name: &str) -> Option<&'a str> {
    let query = raw_target.split_once('?').map_or("", |(_, q)| q);
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find_map(|(n, v)| (n == name).then_some(v))
}

const MAX_PACK_LIMIT: u32 = 500;

/// S3 bucket naming, without dots: 3–63 of `a-z0-9-`, starting and ending
/// with a letter or digit. This also keeps `_admin` out of the namespace.
fn valid_bucket_name(name: &str) -> bool {
    let b = name.as_bytes();
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (3..=63).contains(&b.len())
        && b.iter().all(|c| edge(c) || *c == b'-')
        && b.first().is_some_and(edge)
        && b.last().is_some_and(edge)
}

pub(super) async fn handle<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    rest: &str,
) -> S3Response {
    let mut resp = match ingress::check_admin(&req, &bridge.cfg) {
        Err(e) => e.response(),
        Ok(_) => match route(bridge, req, rest).await {
            Ok(r) | Err(r) => r,
        },
    };
    ingress::no_store(&mut resp);
    resp
}

async fn route<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
    rest: &str,
) -> Admin<S3Response> {
    let method = req.method.clone();
    let get = method == Method::Get;
    let post = method == Method::Post;
    let wrong_method = || fail(405, "MethodNotAllowed", "Wrong method for this route.");

    if let Some(dev) = rest.strip_prefix("/dev/") {
        if !bridge.cfg.is_dev() {
            return Err(not_found());
        }
        return match dev {
            "guard-selftest" if !post => Err(wrong_method()),
            "guard-selftest" => {
                let rolled_back = bridge.catalog.guard_selftest().await.or_internal()?;
                Ok(ok(&json!({ "rolled_back": rolled_back })))
            }
            _ => Err(not_found()),
        };
    }

    if let Some(target) = rest.strip_prefix("/objects/") {
        if !get {
            return Err(wrong_method());
        }
        let (bucket, key) = object_target(target)?;
        return object_status(bridge, bucket, &key).await;
    }
    if let Some(target) = rest.strip_prefix("/evict/") {
        if !post {
            return Err(wrong_method());
        }
        mutable(bridge).await?;
        let (bucket, key) = object_target(target)?;
        let include_safety = flag(&req.raw_target, "include_safety");
        return evict(bridge, bucket, &key, include_safety).await;
    }
    if let Some(akid) = rest.strip_prefix("/keys/") {
        if let Some(akid) = akid.strip_suffix("/grants") {
            if !post {
                return Err(wrong_method());
            }
            mutable(bridge).await?;
            if !valid_key_id(akid) {
                return Err(no_access_key());
            }
            let body: GrantBody = read_json(bridge, req).await?;
            return put_grant(bridge, akid, &body).await;
        }
        if method != Method::Delete {
            return Err(wrong_method());
        }
        return revoke_key(bridge, akid).await;
    }
    #[cfg(feature = "tenancy-catalogue")]
    if let Some(tenant) = rest
        .strip_prefix("/tenants/")
        .and_then(|t| t.strip_suffix("/assign"))
    {
        if !post {
            return Err(wrong_method());
        }
        mutable(bridge).await?;
        return assign(bridge, tenant, req).await;
    }
    if let Some(target) = rest.strip_prefix("/drill/") {
        if !post {
            return Err(wrong_method());
        }
        mutable_or(bridge, drill_failed).await?;
        let (bucket, key) = object_target(target)?;
        return drill(bridge, bucket, &key, &req.raw_target).await;
    }

    match rest {
        "/status" if get => status(bridge).await,
        "/gc-dry-run" if get => {
            let after = match query_param(&req.raw_target, "after") {
                None => crate::gc_full::START,
                Some(value) => match crate::gc_full::Scan::decode(value) {
                    Some(crate::gc_full::Scan::After(after)) => after,
                    _ => return Err(fail(400, "InvalidArgument", "Invalid GC cursor.")),
                },
            };
            let report = bridge.gc_full_report(after).await.or_internal()?;
            Ok(json_response(
                if report.blocked() { 409 } else { 200 },
                &json!(report),
            ))
        }
        #[cfg(feature = "tenancy-catalogue")]
        "/ops-tenant" if post => ops_tenant(bridge, req).await,
        #[cfg(feature = "tenancy-catalogue")]
        "/ops-tenant" => Err(wrong_method()),
        "/buckets" if post => {
            mutable(bridge).await?;
            let body: CreateBucketBody = read_json(bridge, req).await?;
            let bucket = create_bucket(bridge, &body.name, body.disposable).await?;
            Ok(ok(&json!({
                "name": bucket.name,
                "disposable": bucket.disposable,
                "created_at": bucket.created_at,
            })))
        }
        "/keys" if post => {
            mutable(bridge).await?;
            let body: CreateKeyBody = read_json(bridge, req).await?;
            create_key(bridge, &body).await
        }
        "/keys" if get => list_keys(bridge, &req.raw_target).await,
        "/pack-plans" if post => {
            mutable(bridge).await?;
            if !bridge.cfg.packed_plans {
                return Err(fail(
                    409,
                    "PackedPlansOff",
                    "Article plans are packed only while PACKED_PLANS is on.",
                ));
            }
            let limit = query_param(&req.raw_target, "limit")
                .map(|v| v.parse::<u32>())
                .transpose()
                .map_err(|_| fail(400, "InvalidArgument", "limit must be a number."))?
                .unwrap_or(crate::jobs::PACK_LIMIT)
                .clamp(1, MAX_PACK_LIMIT);
            let report = bridge.catalog.pack_plans(limit).await.or_internal()?;
            Ok(ok(&json!(report)))
        }
        "/restore" if post => {
            if bridge.cfg.maintenance != Maintenance::Restore {
                return Err(fail(
                    409,
                    "NotInMaintenance",
                    "A restore runs only while MAINTENANCE=restore.",
                ));
            }
            let body: RestoreBody = read_json(bridge, req).await?;
            if bridge
                .catalog
                .restore_import_incomplete()
                .await
                .or_internal()?
            {
                return Err(fail(
                    409,
                    "CatalogueImportIncomplete",
                    "The catalogue has an incomplete batched import. Do not replay into this database.",
                ));
            }
            restore(bridge, body).await
        }
        "/ops-snapshot" if get => ops_snapshot(bridge, &req.raw_target).await,
        "/usage/buckets" if get => usage_buckets(bridge, &req.raw_target).await,
        "/cost" if get => cost(bridge).await,
        "/usage/recount" if post => {
            mutable(bridge).await?;
            usage_recount(bridge, &req.raw_target).await
        }
        "/usage/off" if post => {
            mutable(bridge).await?;
            bridge.catalog.usage_off().await.or_internal()?;
            Ok(ok(&json!({ "counters": "off" })))
        }
        "/status" | "/gc-dry-run" | "/buckets" | "/keys" | "/restore" | "/pack-plans"
        | "/ops-snapshot" | "/usage/buckets" | "/cost" | "/usage/recount" | "/usage/off" => {
            Err(wrong_method())
        }
        _ => Err(not_found()),
    }
}

const SNAPSHOT_HOURS: u32 = 48;
const MAX_SNAPSHOT_HOURS: u32 = 168;
const USAGE_BUCKETS_PAGE: u32 = 200;
const RECOUNT_STEPS: u32 = 4;
const MAX_RECOUNT_STEPS: u32 = 16;
pub const COST_REPORT_KEY: &str = "ops/cost/latest.json";
const MAX_COST_REPORT: u64 = 256 * 1024;

fn number_param(raw_target: &str, name: &str, default: u32) -> Admin<u32> {
    match query_param(raw_target, name) {
        None => Ok(default),
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| fail(400, "InvalidArgument", "Not a number.")),
    }
}

async fn ops_snapshot<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    raw_target: &str,
) -> Admin<S3Response> {
    let hours = number_param(raw_target, "hours", SNAPSHOT_HOURS)?.min(MAX_SNAPSHOT_HOURS);
    let now = bridge.clock.now();
    let snap = bridge.catalog.usage_snapshot(hours).await.or_internal()?;
    let due_for = |at: Option<crate::types::UnixMs>| at.map(|t| (now.0 - t.0).max(0));
    Ok(ok(&json!({
        "now": now.0,
        "seeded": snap.counters.seeded,
        "counters": snap.counters,
        "live_objects": snap.live_objects,
        "live_bytes": snap.live_bytes,
        "buckets_counted": snap.buckets_counted,
        "oldest_due_ms": {
            "post": due_for(snap.oldest_post),
            "verify": due_for(snap.oldest_verify),
            "release": due_for(snap.oldest_release),
        },
        "hours": snap.hours,
        "recount": snap.recount,
        "last_recount": snap.last_recount,
    })))
}

async fn usage_buckets<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    raw_target: &str,
) -> Admin<S3Response> {
    let limit = number_param(raw_target, "limit", USAGE_BUCKETS_PAGE)?.clamp(1, USAGE_BUCKETS_PAGE);
    let after = query_param(raw_target, "after").unwrap_or("");
    if after.len() > 128
        || !after
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(fail(400, "InvalidArgument", "after is not a bucket id."));
    }
    let (seeded, page) = bridge
        .catalog
        .usage_buckets(after, limit)
        .await
        .or_internal()?;
    let next = (page.len() as u64 == u64::from(limit))
        .then(|| page.last().map(|b| b.bucket_id.clone()))
        .flatten();
    Ok(ok(
        &json!({ "seeded": seeded, "buckets": page, "next_after": next }),
    ))
}

async fn cost<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
) -> Admin<S3Response> {
    let none = || fail(404, "NoCostReport", "No cost report has been written.");
    let mut tries = 0;
    let bytes = loop {
        tries += 1;
        let size = bridge
            .cache
            .head(COST_REPORT_KEY)
            .await
            .or_internal()?
            .ok_or_else(none)?;
        if size > MAX_COST_REPORT {
            return Err(fail(502, "BadCostReport", "The cost report is too large."));
        }
        let span = crate::types::ByteSpan {
            start: 0,
            len: size,
        };
        match bridge.cache.get(COST_REPORT_KEY, Some(span)).await {
            Ok(bytes) => break bytes.ok_or_else(none)?,
            Err(_) if tries < 2 => {}
            Err(e) => return Err(e).or_internal(),
        }
    };
    let report: Value = serde_json::from_slice(&bytes)
        .map_err(|_| fail(502, "BadCostReport", "The cost report is not JSON."))?;
    Ok(ok(&report))
}

async fn usage_recount<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    raw_target: &str,
) -> Admin<S3Response> {
    let steps = number_param(raw_target, "steps", RECOUNT_STEPS)?.min(MAX_RECOUNT_STEPS);
    let chunk = number_param(raw_target, "chunk", crate::sql::usage::RECOUNT_CHUNK)?;
    let now = bridge.clock.now();
    let started = bridge
        .catalog
        .usage_recount_start(
            now,
            flag(raw_target, "adopt"),
            flag(raw_target, "restart"),
            false,
        )
        .await
        .or_internal()?;
    let mut rows = 0u64;
    let mut finished = None;
    for _ in 0..steps {
        let step = bridge
            .catalog
            .usage_recount_step(chunk, bridge.clock.now())
            .await
            .or_internal()?;
        rows += step.rows;
        if step.finished.is_some() {
            finished = step.finished;
        }
        if step.idle || finished.is_some() {
            break;
        }
    }
    let (recount, last) = bridge.catalog.usage_recounts().await.or_internal()?;
    Ok(ok(&json!({
        "started": started,
        "rows": rows,
        "finished": finished,
        "recount": recount,
        "last_recount": last,
    })))
}

async fn mutable<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
) -> Admin<()> {
    mutable_or(bridge, internal).await
}

async fn mutable_or<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    failed: fn(&BridgeError) -> S3Response,
) -> Admin<()> {
    if bridge.cfg.maintenance == Maintenance::Restore {
        return Err(fail(
            503,
            "ServiceUnavailable",
            "Maintenance: no changes are accepted.",
        ));
    }
    if bridge
        .catalog
        .restore_pending()
        .await
        .map_err(|e| failed(&e))?
    {
        return Err(fail(
            503,
            "ServiceUnavailable",
            "A replay of the recovery records is not finished: no changes are accepted.",
        ));
    }
    Ok(())
}

/// Records minted this long before the restore point are replayed too: a
/// request mints its generation id before it commits, so a record older
/// than a catalogue export can belong to a commit newer than it.
const RESTORE_MARGIN_MS: i64 = 60 * 60 * 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreBody {
    since_ms: Option<i64>,
    margin_ms: Option<i64>,
    cursor: Option<ReplayCursor>,
}

async fn restore<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    body: RestoreBody,
) -> Admin<S3Response> {
    let bad = || fail(400, "InvalidArgument", "Send since_ms or cursor.");
    let earlier = || {
        fail(
            409,
            "OperationAborted",
            "This cursor is of an earlier replay. The replay that was started last is not finished.",
        )
    };
    let (cursor, ended) = match (body.cursor, body.since_ms) {
        (Some(cursor), None) if body.margin_ms.is_none() => {
            let progress = bridge
                .catalog
                .restore_progress(crate::types::UnixMs(cursor.run_ms))
                .await
                .or_internal()?
                .ok_or_else(earlier)?;
            if !cursor.follows(&progress) {
                return Err(fail(
                    400,
                    "InvalidArgument",
                    "This cursor is ahead of the replay. Send `next` of the last response.",
                ));
            }
            (cursor, progress.ended)
        }
        (None, Some(since)) if since >= 0 => {
            let margin = body.margin_ms.unwrap_or(RESTORE_MARGIN_MS);
            if margin < 0 {
                return Err(bad());
            }
            let from = crate::types::UnixMs(since.saturating_sub(margin).max(0));
            forget_revoked_keys(bridge).await.or_internal()?;
            let run = bridge
                .catalog
                .restore_begin(from, bridge.clock.now())
                .await
                .or_internal()?
                .map_err(|unfinished| {
                    json_response(
                        409,
                        &json!({
                            "error": "OperationAborted",
                            "message": "A replay from an earlier restore point is not finished. Start no later than it: send the since_ms of unfinished_since_ms with margin_ms 0, or an earlier since_ms.",
                            "unfinished_since_ms": unfinished.0,
                        }),
                    )
                })?;
            (
                ReplayCursor {
                    run_ms: run.0,
                    ..ReplayCursor::start(from)
                },
                false,
            )
        }
        _ => return Err(bad()),
    };
    let run = crate::types::UnixMs(cursor.run_ms);
    let rolled_back = || {
        fail(
            409,
            "OperationAborted",
            "The catalogue was rolled back after this replay started. Start a new replay with since_ms.",
        )
    };
    if ended {
        bridge
            .stamp_level(run)
            .await
            .or_internal()?
            .ok_or_else(rolled_back)?;
        if bridge.stamp_row().await.or_internal()?.rolled_back {
            return Err(rolled_back());
        }
        let report = if cursor.phase == ReplayPhase::Held {
            bridge.replay_step(cursor).await.or_internal()?
        } else {
            ReplayReport::default()
        };
        let value = serde_json::to_value(&report)
            .map_err(|_| fail(500, "InternalError", "The report could not be encoded."))?;
        return Ok(ok(&value));
    }
    let report = match bridge.replay_step(cursor).await {
        Ok(report) => report,
        Err(BridgeError::Invalid(why)) if matches!(crate::replay::ERR_NO_TENANT_STATE, BridgeError::Invalid(w) if w == why) =>
        {
            return Err(fail(
                409,
                "OperationAborted",
                "This build does not replay tenant state. Send this cursor to a build with the tenancy catalogue.",
            ));
        }
        Err(e) => return Err(internal(&e)),
    };
    if !report.tenant_conflicts.is_empty() {
        return Err(json_response(
            409,
            &json!({
                "error": "OperationAborted",
                "message": "A tenant record names an id the catalogue holds under another reference, or a reference it holds under another id. Those tenants were not written and the replay did not move on; other rows of the page may be in. The replay stays unfinished.",
                "tenant_conflicts": report.tenant_conflicts,
            }),
        ));
    }
    match &report.next {
        Some(next) => bridge
            .catalog
            .restore_advance(run, &next.mark())
            .await
            .or_internal()?,
        None => {
            let (stamp, seen) = bridge
                .stamp_level(run)
                .await
                .or_internal()?
                .ok_or_else(rolled_back)?;
            if !bridge
                .catalog
                .restore_finish(
                    run,
                    bridge.clock.now(),
                    stamp,
                    seen,
                    &bridge.cfg.catalogue_id,
                )
                .await
                .or_internal()?
            {
                return Err(earlier());
            }
            if bridge.stamp_row().await.or_internal()?.rolled_back {
                return Err(rolled_back());
            }
        }
    }
    let value = serde_json::to_value(&report)
        .map_err(|_| fail(500, "InternalError", "The report could not be encoded."))?;
    Ok(ok(&value))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBucketBody {
    name: String,
    disposable: bool,
}

async fn create_bucket<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    name: &str,
    disposable: bool,
) -> Admin<Bucket> {
    if !valid_bucket_name(name) {
        return Err(fail(
            400,
            "InvalidBucketName",
            "Use 3-63 lower-case letters, digits and hyphens.",
        ));
    }
    if !disposable && !REAL_DATA_READY {
        return Err(fail(
            403,
            "RealDataNotReady",
            "Only disposable buckets can be created yet.",
        ));
    }
    let mut rng = SystemRng;
    let mut rand = [0u8; 8];
    rng.fill_bytes(&mut rand)
        .map_err(|_| internal(&BridgeError::Crypto("rng")))?;
    let id = BucketId::mint(rand);
    let bdk = DataKey::generate(&mut rng).or_internal()?;
    let (kek_version, wrapped) = wrap_bdk(&bridge.kek, &id, &bdk, &mut rng).or_internal()?;
    let bucket = Bucket {
        id,
        name: name.to_string(),
        owner: ADMIN_PRINCIPAL.to_string(),
        bdk_wrapped: wrapped.to_vec(),
        kek_version,
        disposable,
        created_at: bridge.clock.now(),
    };
    match bridge.catalog.create_bucket(&bucket).await.or_internal()? {
        Guard::Applied(()) => Ok(bucket),
        Guard::Lost => Err(fail(
            409,
            "BucketAlreadyExists",
            "The bucket name is taken.",
        )),
    }
}

pub(super) async fn create_bucket_s3<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    bucket: &str,
) -> S3Response {
    if ingress::on_customer_host(&req, &bridge.cfg)
        || check_admin_bearer(&req, bridge.cfg.admin_token.expose()).is_err()
    {
        return IngressError::AccessDenied.response();
    }
    if mutable(bridge).await.is_err() {
        return S3Response::error(503, "ServiceUnavailable", "Maintenance.");
    }
    match create_bucket(bridge, bucket, false).await {
        Ok(_) => S3Response {
            status: 200,
            headers: vec![("location".to_string(), format!("/{bucket}"))],
            body: RespBody::Empty,
        },
        Err(r) => match r.status {
            400 => S3Response::error(400, "InvalidBucketName", "The bucket name is not valid."),
            403 => IngressError::AccessDenied.response(),
            409 => S3Response::error(409, "BucketAlreadyExists", "The bucket name is taken."),
            _ => S3Response::error(500, "InternalError", "The request failed."),
        },
    }
}

pub(super) async fn delete_bucket_s3<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Rc<Bridge<C, B, N, J, K, T>>,
    req: S3Request,
    bucket: &str,
) -> S3Response {
    if ingress::on_customer_host(&req, &bridge.cfg)
        || check_admin_bearer(&req, bridge.cfg.admin_token.expose()).is_err()
    {
        return IngressError::AccessDenied.response();
    }
    let failed = || S3Response::error(500, "InternalError", "The request failed.");
    match bridge.catalog.restore_pending().await {
        Ok(false) => {}
        Ok(true) => {
            return S3Response::error(
                503,
                "ServiceUnavailable",
                "A replay of the recovery records is not finished.",
            )
        }
        Err(_) => return failed(),
    }
    let found = match bridge.catalog.bucket_by_name(bucket).await {
        Ok(Some(found)) => found,
        Ok(None) => {
            return S3Response::error(404, "NoSuchBucket", "The specified bucket does not exist.")
        }
        Err(_) => return failed(),
    };
    match bridge.catalog.delete_bucket(&found).await {
        Ok(Guard::Applied(())) => S3Response {
            status: 204,
            headers: Vec::new(),
            body: RespBody::Empty,
        },
        Ok(Guard::Lost) => super::bucket::bucket_not_empty(),
        Err(_) => failed(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKeyBody {
    buckets: Vec<String>,
    perm: String,
    #[serde(default, deserialize_with = "present")]
    kind: Option<serde_json::Value>,
}

/// `Some` for a field that is present, `null` included (`Option`'s own
/// deserializer reads `null` as absent).
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde::Deserialize::deserialize(deserializer).map(Some)
}

pub(crate) const SECRET_LEN: usize = 40;

pub(crate) struct MintedKey {
    pub(crate) row: AccessKeyRow,
    pub(crate) secret: Zeroizing<[u8; SECRET_LEN]>,
}

pub(crate) fn mint_key<K: Kek>(
    kek: &K,
    prefix: &str,
    principal: &str,
    now: crate::types::UnixMs,
) -> crate::types::Result<MintedKey> {
    let rng_failed = |_| BridgeError::Crypto("rng");
    let mut rng = SystemRng;
    let mut id_tail = [0u8; KEY_ID_RANDOM_LEN];
    fill_alphabet(&mut rng, &mut id_tail, KEY_ID_ALPHABET).map_err(rng_failed)?;
    let mut access_key_id = String::from(prefix);
    access_key_id.extend(id_tail.iter().map(|b| char::from(*b)));

    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    fill_alphabet(&mut rng, &mut secret[..], SECRET_ALPHABET).map_err(rng_failed)?;
    let (kek_version, secret_wrapped) = wrap_secret(kek, &access_key_id, &secret[..], &mut rng)?;

    Ok(MintedKey {
        row: AccessKeyRow {
            access_key_id,
            principal: principal.to_string(),
            secret_wrapped,
            kek_version,
            status: KeyStatus::Active,
            created_at: now,
        },
        secret,
    })
}

async fn create_key<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    body: &CreateKeyBody,
) -> Admin<S3Response> {
    let perm =
        Perm::parse(&body.perm).ok_or_else(|| fail(400, "InvalidArgument", "perm is rw or ro."))?;
    let kind = match &body.kind {
        None => KeyKind::S3,
        Some(kind) => kind
            .as_str()
            .and_then(KeyKind::parse)
            .ok_or_else(|| fail(400, "InvalidArgument", "kind is s3 or app_password."))?,
    };
    if body.buckets.is_empty() || body.buckets.len() > MAX_GRANTS {
        return Err(fail(400, "InvalidArgument", "Name 1 to 32 buckets."));
    }
    let mut grants: Vec<BucketId> = Vec::with_capacity(body.buckets.len());
    for name in &body.buckets {
        let bucket = bridge
            .catalog
            .bucket_by_name(name)
            .await
            .or_internal()?
            .ok_or_else(no_bucket)?;
        if !super::common::owned_by(&bucket, ADMIN_PRINCIPAL) {
            return Err(cross_owner());
        }
        if !grants.contains(&bucket.id) {
            grants.push(bucket.id);
        }
    }

    let MintedKey { row, secret } = mint_key(
        &bridge.kek,
        kind.prefix(),
        ADMIN_PRINCIPAL,
        bridge.clock.now(),
    )
    .or_internal()?;
    let access_key_id = row.access_key_id.clone();
    bridge.catalog.create_access_key(&row).await.or_internal()?;
    for bucket in &grants {
        match bridge
            .catalog
            .put_grant_if_present(&access_key_id, bucket, perm)
            .await
            .or_internal()?
        {
            GrantPut::Applied => {}
            GrantPut::CrossOwner => return Err(cross_owner()),
            GrantPut::Lost => return Err(no_bucket()),
            GrantPut::Narrowing => {
                return Err(internal(&BridgeError::Invalid("grant of a new key")))
            }
        }
    }

    let mut out = Vec::with_capacity(64 + access_key_id.len() + SECRET_LEN);
    out.extend_from_slice(b"{\"access_key_id\":\"");
    out.extend_from_slice(access_key_id.as_bytes());
    out.extend_from_slice(b"\",\"secret\":\"");
    out.extend_from_slice(&secret[..]);
    out.extend_from_slice(b"\",\"perm\":\"");
    out.extend_from_slice(perm.as_str().as_bytes());
    out.extend_from_slice(b"\",\"kind\":\"");
    out.extend_from_slice(kind.as_str().as_bytes());
    out.extend_from_slice(b"\"}");
    Ok(S3Response {
        status: 200,
        headers: vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("cache-control".to_string(), "no-store".to_string()),
        ],
        body: RespBody::Bytes(out),
    })
}

async fn list_keys<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    raw_target: &str,
) -> Admin<S3Response> {
    let bad = || fail(400, "InvalidArgument", "after is an access key id.");
    let query = raw_target.split_once('?').map_or("", |(_, q)| q);
    let mut after = String::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("after", v)) if valid_key_id(v) => v.clone_into(&mut after),
            _ => return Err(bad()),
        }
    }
    let keys = bridge
        .catalog
        .list_access_keys(&after, KEY_PAGE)
        .await
        .or_internal()?;
    let next = (keys.len() >= KEY_PAGE as usize)
        .then(|| keys.last().map(|k| k.access_key_id.clone()))
        .flatten();
    let keys: Vec<Value> = keys
        .iter()
        .map(|k| {
            json!({
                "access_key_id": k.access_key_id,
                "kind": if crate::entry::is_internal_key(&k.access_key_id) {
                    "internal"
                } else {
                    KeyKind::of(&k.access_key_id).as_str()
                },
                "status": k.status.as_str(),
                "created_at": k.created_at.0,
                "grants": k.grants.iter().map(|(bucket, perm)| json!({
                    "bucket": bucket,
                    "perm": perm.as_str(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut resp = ok(&json!({ "keys": keys, "next": next }));
    resp.headers
        .push(("cache-control".to_string(), "no-store".to_string()));
    Ok(resp)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    bucket: String,
    perm: String,
}

async fn put_grant<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    akid: &str,
    body: &GrantBody,
) -> Admin<S3Response> {
    let perm =
        Perm::parse(&body.perm).ok_or_else(|| fail(400, "InvalidArgument", "perm is rw or ro."))?;
    let bucket = bridge
        .catalog
        .bucket_by_name(&body.bucket)
        .await
        .or_internal()?
        .ok_or_else(no_bucket)?;
    if crate::entry::is_internal_key(akid) {
        return if bridge.catalog.access_key_exists(akid).await.or_internal()? {
            Err(fail(
                400,
                "InvalidArgument",
                "Internal key grants cannot be changed.",
            ))
        } else {
            Err(no_access_key())
        };
    }
    match bridge
        .catalog
        .put_grant_if_present(akid, &bucket.id, perm)
        .await
        .or_internal()?
    {
        GrantPut::Applied => {}
        GrantPut::Narrowing => {
            return Err(fail(
                409,
                "GrantNarrowingRefused",
                "A grant is never narrowed: revoke the key and mint a new one.",
            ));
        }
        GrantPut::CrossOwner => return Err(cross_owner()),
        GrantPut::Lost => {
            return Err(
                if bridge.catalog.access_key_exists(akid).await.or_internal()? {
                    no_bucket()
                } else {
                    no_access_key()
                },
            );
        }
    }
    let mut resp = ok(&json!({
        "access_key_id": akid,
        "bucket": bucket.name,
        "perm": perm.as_str(),
    }));
    resp.headers
        .push(("cache-control".to_string(), "no-store".to_string()));
    Ok(resp)
}

pub(crate) async fn record_revocation<C: Catalog, B: BlobStore, K: Kek>(
    catalog: &C,
    safety: &B,
    kek: &K,
    akid: &str,
    now: crate::types::UnixMs,
) -> crate::types::Result<bool> {
    if catalog.is_frozen() {
        return Ok(false);
    }
    write_key_revocation(safety, kek, akid, now).await?;
    Ok(true)
}

async fn revoke_key<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    akid: &str,
) -> Admin<S3Response> {
    if !valid_key_id(akid) {
        return Err(no_access_key());
    }
    if !bridge.catalog.access_key_exists(akid).await.or_internal()? {
        return Err(no_access_key());
    }
    let now = bridge.clock.now();
    match record_revocation(&bridge.catalog, &bridge.safety, &bridge.kek, akid, now).await {
        Ok(true) => {}
        Ok(false) => return Err(busy()),
        Err(e) => return Err(internal(&e)),
    }
    bridge
        .catalog
        .delete_access_keys(&[akid.to_string()], now)
        .await
        .or_internal()?;
    Ok(S3Response {
        status: 204,
        headers: vec![("cache-control".to_string(), "no-store".to_string())],
        body: RespBody::Bytes(Vec::new()),
    })
}

#[cfg(feature = "tenancy-catalogue")]
async fn ops_tenant<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    req: S3Request,
) -> Admin<S3Response> {
    let bad = || fail(400, "InvalidArgument", "Expected an empty request.");
    if req.raw_target.contains('?') {
        return Err(bad());
    }
    // Workerd can present an empty HTTP POST as a zero-length stream.
    let charge = bridge.budget.charge(0).await.map_err(ingress)?;
    if ingress::read_capped(req.body, 0, &charge).await.is_err() {
        return Err(bad());
    }
    mutable(bridge).await?;
    if bridge.stamp_checked().await.or_internal()?.is_none() {
        return Err(fail(
            503,
            "ServiceUnavailable",
            "The catalogue is behind its rollback stamp: replay the recovery records first.",
        ));
    }
    let result = crate::tenancy::create_tenant(
        &bridge.catalog,
        &bridge.safety,
        &bridge.kek,
        crate::tenancy::OPS_TENANT_REF,
        Some("Kofra ops"),
        bridge.clock.now(),
    )
    .await
    .or_internal()?;
    let tenant = result.tenant();
    if tenant.state != crate::types::TenantState::Active {
        return Err(fail(
            409,
            "TenantNotActive",
            "The monitoring tenant is inactive.",
        ));
    }
    let status = if result.created() { 201 } else { 200 };
    Ok(json_response(status, &json!({"tenant": tenant.id})))
}

#[cfg(feature = "tenancy-catalogue")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignBody {
    #[serde(default)]
    buckets: Vec<String>,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    drop_other_grants: bool,
}

#[cfg(feature = "tenancy-catalogue")]
async fn assign<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    tenant: &str,
    req: S3Request,
) -> Admin<S3Response> {
    use crate::reassign::{self, Assigned, Plan, ADMIN_OWNER, MAX_ASSIGN_BUCKETS, MAX_ASSIGN_KEYS};

    let no_tenant = || fail(404, "NoSuchTenant", "The tenant does not exist.");
    if !reassign::valid_owner(tenant) {
        return Err(no_tenant());
    }
    let body: AssignBody = read_json(bridge, req).await?;
    if body.buckets.len() > MAX_ASSIGN_BUCKETS
        || body.keys.len() > MAX_ASSIGN_KEYS
        || (body.buckets.is_empty() && body.keys.is_empty())
    {
        return Err(fail(
            400,
            "InvalidArgument",
            "Name 1 to 32 buckets, 1 to 32 keys, or both.",
        ));
    }
    if body.keys.iter().any(|k| !valid_key_id(k)) {
        return Err(no_access_key());
    }
    if body.buckets.iter().any(|b| !valid_bucket_name(b)) {
        return Err(fail(400, "InvalidArgument", "A bucket name is not valid."));
    }
    if tenant != ADMIN_OWNER {
        let row = bridge
            .catalog
            .tenant_get(tenant)
            .await
            .or_internal()?
            .ok_or_else(no_tenant)?;
        if row.state != crate::types::TenantState::Active {
            return Err(fail(
                409,
                "TenantNotActive",
                "Objects are moved only to an active tenant.",
            ));
        }
    }
    let mut buckets = Vec::with_capacity(body.buckets.len());
    for name in &body.buckets {
        let bucket = bucket_named(bridge, name).await?;
        buckets.push((bucket.id, bucket.name));
    }
    let plan =
        Plan::new(tenant, buckets, body.keys, body.drop_other_grants).map_err(|e| internal(&e))?;
    let stamp =
        match bridge.stamp_checked().await.or_internal()? {
            Some(counter) => counter,
            None => return Err(fail(
                503,
                "ServiceUnavailable",
                "The catalogue is behind its rollback stamp: replay the recovery records first.",
            )),
        };
    if let Some(id) = plan
        .keys()
        .iter()
        .find(|id| crate::entry::is_internal_key(id))
    {
        return if bridge.catalog.access_key_exists(id).await.or_internal()? {
            Err(fail(
                400,
                "InvalidArgument",
                "Internal keys cannot be assigned.",
            ))
        } else {
            Err(no_access_key())
        };
    }
    let outcome = reassign::assign(
        &bridge.catalog,
        &bridge.safety,
        &bridge.kek,
        &plan,
        bridge.clock.now(),
        stamp,
    )
    .await
    .or_internal()?;
    match outcome {
        Assigned::Done { .. } => {
            if bridge.raise_stamp().await.is_err() {
                return Err(busy());
            }
        }
        Assigned::NoSuchBucket => return Err(no_bucket()),
        Assigned::NoSuchAccessKey => return Err(no_access_key()),
        Assigned::CrossGrants(grants) => {
            let grants: Vec<Value> = grants
                .iter()
                .map(|g| json!({ "access_key_id": g.access_key_id, "bucket": g.bucket }))
                .collect();
            return Err(json_response(
                409,
                &json!({
                    "error": "CrossOwnerGrantRefused",
                    "message": "A key that moves keeps grants on buckets of another owner. Name those buckets too, or set drop_other_grants.",
                    "grants": grants,
                }),
            ));
        }
        Assigned::Busy => return Err(busy()),
    }
    let mut names: Vec<&str> = plan.buckets().iter().map(|(_, n)| n.as_str()).collect();
    names.sort_unstable();
    let mut resp = ok(&json!({
        "tenant": tenant,
        "buckets": names,
        "keys": plan.keys(),
        "drop_other_grants": plan.drop_other_grants(),
    }));
    resp.headers
        .push(("cache-control".to_string(), "no-store".to_string()));
    Ok(resp)
}

async fn forget_revoked_keys<
    C: Catalog,
    B: BlobStore,
    N: NntpConnector,
    J: JobSink,
    K: Kek,
    T: Clock,
>(
    bridge: &Bridge<C, B, N, J, K, T>,
) -> crate::types::Result<u64> {
    let mut after = REVOKED_KEY_PREFIX.to_string();
    let mut forgotten = 0;
    loop {
        let names = bridge
            .safety
            .list(REVOKED_KEY_PREFIX, &after, REVOCATION_PAGE)
            .await?;
        let ids: Vec<String> = names
            .iter()
            .filter_map(|n| revoked_key_id(n))
            .map(str::to_string)
            .collect();
        forgotten += bridge
            .catalog
            .delete_access_keys(&ids, bridge.clock.now())
            .await?;
        match names.last() {
            Some(last) if names.len() >= REVOCATION_PAGE as usize => last.clone_into(&mut after),
            _ => return Ok(forgotten),
        }
    }
}

async fn bucket_named<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    name: &str,
) -> Admin<Bucket> {
    bridge
        .catalog
        .bucket_by_name(name)
        .await
        .or_internal()?
        .ok_or_else(no_bucket)
}

async fn object_status<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &str,
    key: &str,
) -> Admin<S3Response> {
    let bucket = bucket_named(bridge, bucket).await?;
    let status = bridge
        .catalog
        .object_status(&bucket.id, key)
        .await
        .or_internal()?
        .ok_or_else(no_key)?;
    let mut extents = Vec::with_capacity(status.extents.len());
    for (i, x) in status.extents.iter().enumerate() {
        let cache = if i >= MAX_CACHE_PROBES {
            "unchecked"
        } else if bridge
            .cache
            .head(&x.extent_id.cache_key())
            .await
            .or_internal()?
            .is_some()
        {
            "present"
        } else {
            "absent"
        };
        let backbones: Vec<Value> = x
            .backbones
            .iter()
            .map(|b| {
                json!({
                    "backbone": b.backbone,
                    "provider": b.provider_id,
                    "counts": b.counts,
                    "kind": b.kind,
                    "ok": b.articles_ok,
                    "total": b.articles_total,
                    "at": b.verified_at,
                    "result": b.result,
                    "plan_rev": b.plan_rev,
                })
            })
            .collect();
        extents.push(json!({
            "extent_id": x.extent_id.as_str(),
            "seq": x.seq,
            "stage": x.stage,
            "attempts": x.attempts,
            "safety_state": x.safety_state,
            "last_error": x.last_error,
            "cache": cache,
            "backbones": backbones,
        }));
    }
    let g = &status.generation;
    Ok(ok(&json!({
        "generation": g.id.as_str(),
        "state": g.state,
        "size": g.size,
        "etag": g.etag,
        "created_at": g.created_at,
        "extents": extents,
    })))
}

async fn evict<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &str,
    key: &str,
    include_safety: bool,
) -> Admin<S3Response> {
    if bridge.cfg.eviction_paused {
        return Err(fail(
            503,
            "EvictionPaused",
            "Eviction is paused (EVICTION=paused); no R2 copy is deleted.",
        ));
    }
    let bucket = bucket_named(bridge, bucket).await?;
    if include_safety && !bucket.disposable {
        return Err(fail(
            403,
            "SafetyEvictRefused",
            "Only a disposable bucket can give up its pinned copies.",
        ));
    }
    let status = bridge
        .catalog
        .object_status(&bucket.id, key)
        .await
        .or_internal()?
        .ok_or_else(no_key)?;

    let label = |b: &str| b.trim().to_lowercase();
    let configured = crate::verify::release_labels(&bridge.cfg.providers);
    let paused = bridge.cfg.release_paused().is_some();
    let on_usenet = |x: &crate::types::ExtentStatus| {
        !paused
            && x.backbones
                .iter()
                .any(|b| b.counts && b.kind.is_full() && configured.contains(&label(&b.backbone)))
    };

    let (rule, _) = bridge.evict_rule();
    let (mut evicted, mut safety_deleted, mut safety_kept, mut cache_kept) =
        (0u32, 0u32, 0u32, 0u32);
    for x in &status.extents {
        let Some((seq, releasable, cipher)) = bridge
            .catalog
            .evict_point(&x.extent_id, &rule)
            .await
            .or_internal()?
        else {
            cache_kept += 1;
            continue;
        };
        let posted = !matches!(x.stage, None | Some(OutboxStage::Post));
        let held_on_usenet =
            include_safety && x.safety_state == SafetyState::Held && posted && on_usenet(x);
        let in_place = !releasable
            && !held_on_usenet
            && bridge
                .safety_holds(&x.extent_id, &cipher)
                .await
                .or_internal()?;
        if !releasable && !held_on_usenet && !in_place {
            cache_kept += 1;
            continue;
        }
        delete_blob(&bridge.cache, &x.extent_id.cache_key())
            .await
            .or_internal()?;
        evicted += 1;
        let forget = |seq: u64, safety: bool| async move {
            let done = bridge.catalog.hot_forget(&x.extent_id, seq, safety, true);
            done.await.or_internal().map(|_| ())
        };
        if !include_safety {
            forget(seq, false).await?;
            continue;
        }
        let gone = match x.safety_state {
            SafetyState::Held => {
                held_on_usenet
                    && bridge
                        .catalog
                        .set_safety_state(&x.extent_id, SafetyState::Held, SafetyState::Deleted)
                        .await
                        .or_internal()?
            }
            SafetyState::Releasing => false,
            SafetyState::Released => releasable,
            SafetyState::Deleted => true,
        };
        if gone {
            delete_blob(&bridge.safety, &x.extent_id.safety_key())
                .await
                .or_internal()?;
            safety_deleted += 1;
        } else {
            safety_kept += 1;
        }
        let own_bump = u64::from(gone && x.safety_state == SafetyState::Held);
        forget(seq + own_bump, gone).await?;
    }
    Ok(ok(&json!({
        "evicted": evicted,
        "safety_deleted": safety_deleted,
        "safety_kept": safety_kept,
        "cache_kept": cache_kept,
    })))
}

fn catalogue_unanswered(e: &BridgeError) -> bool {
    matches!(e, BridgeError::Sql(what)
        if what.ends_with(": statement failed")
            || what.ends_with(": overloaded")
            || what == crate::fetch::CATALOGUE_FAILED)
}

fn drill_failed(e: &BridgeError) -> S3Response {
    match e {
        e if catalogue_unanswered(e) => json_response(
            503,
            &json!({
                "error": "SlowDown",
                "message": "The catalogue did not answer; retry shortly.",
                "class": "catalog",
            }),
        ),
        _ => internal(e),
    }
}

fn drill_range(raw_target: &str, size: u64) -> Admin<(u64, u64)> {
    let Some(range) = query_param(raw_target, "range") else {
        return Ok((0, size));
    };
    let bad = || fail(400, "InvalidArgument", "Expected range=<first>-<last>.");
    let number = |s: &str| match s.bytes().all(|b| b.is_ascii_digit()) {
        true => s.parse::<u64>().ok(),
        false => None,
    };
    let (first, last) = range.split_once('-').ok_or_else(bad)?;
    let first = number(first).ok_or_else(bad)?;
    let last = match last {
        "" => None,
        last => Some(number(last).ok_or_else(bad)?),
    };
    if last.is_some_and(|last| last < first) {
        return Err(bad());
    }
    if first >= size {
        return Err(fail(
            416,
            "InvalidRange",
            "The range begins past the end of the object.",
        ));
    }
    let end = last.map_or(size, |last| last.saturating_add(1).min(size));
    Ok((first, end))
}

struct DrillAsk {
    start: u64,
    end: u64,
    running: Running,
}

struct DrillRead {
    matched: bool,
    extents: usize,
    articles: u64,
    retries: u32,
    range: Running,
    running: Running,
}

async fn drill_extent<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    reader: &mut ColdReader<'_, C, N, T>,
    extent: &ExtentRow,
    (charge, bytes): (&mut Option<ingress::Charge>, u64),
    (articles, retries): (&mut u64, &mut u32),
) -> Admin<Option<Vec<u8>>> {
    let first_eligible_at = bridge.clock.now();
    let deadline = first_eligible_at.plus_ms(i64::from(COLD_WAIT_MS));
    let mut slept = 0u32;
    let mut interrupted = 0u32;
    let mut last: Option<BridgeError>;
    let mut rebuild = 0u64;
    loop {
        if charge.is_none() {
            let left = deadline.0 - bridge.clock.now().0;
            let Ok(left @ 1..) = u32::try_from(left) else {
                return Err(busy());
            };
            let sleep = bridge.budget.sleeper().ok_or_else(busy)?;
            let both = bytes.saturating_add(rebuild);
            let taken = core::pin::pin!(bridge.budget.charge_in_turn(both));
            let mut taken = match select(taken, sleep(left)).await {
                Either::Left((taken, _)) => taken.map_err(|_| busy())?,
                Either::Right(_) => return Err(busy()),
            };
            if bridge.clock.now() >= deadline {
                return Err(busy());
            }
            if rebuild > 0 {
                drop(taken);
                taken = bridge.budget.try_charge(bytes).ok_or_else(busy)?;
                if let Some(spare) = bridge.budget.try_charge(rebuild) {
                    reader.fund(spare);
                }
            }
            *charge = Some(taken);
        }
        let read = match bridge.catalog.stored_plan(&extent.id).await {
            Ok(plan) if plan.rows.iter().any(|a| a.state != ArticleState::Posted) => {
                reader.settle();
                return Ok(None);
            }
            Ok(plan) => {
                let count = plan.rows.len() as u64;
                reader
                    .fetch_planned(extent, plan, first_eligible_at)
                    .await
                    .map(|read| (read, count))
            }
            Err(e) => Err(e),
        };
        rebuild = rebuild.max(reader.settle());
        match read {
            Ok((ColdFetch::Filled(cipher), count)) => {
                *articles += count;
                return Ok(Some(cipher));
            }
            Ok((ColdFetch::Unavailable | ColdFetch::Unrecoverable, _)) => return Ok(None),
            Ok((ColdFetch::Busy, _)) => last = None,
            Ok((ColdFetch::Interrupted, _)) if interrupted < INTERRUPTED_RETRIES => {
                interrupted += 1;
                last = None;
            }
            Ok((ColdFetch::Interrupted, _)) => return Err(busy()),
            Err(e) if catalogue_unanswered(&e) && interrupted < INTERRUPTED_RETRIES => {
                interrupted += 1;
                last = Some(e);
            }
            Err(e) => return Err(drill_failed(&e)),
        }
        reader.hang_up().await;
        *charge = None;
        let gave_up = || last.as_ref().map_or_else(busy, drill_failed);
        let sleep = bridge.budget.sleeper().ok_or_else(gave_up)?;
        if bridge.clock.now() >= deadline || slept >= COLD_WAIT_MS {
            return Err(gave_up());
        }
        let seed = (bridge.clock.now().0 as u64) ^ u64::from(*retries).rotate_left(32);
        let ms = cold_poll_ms(seed);
        sleep(ms).await;
        slept = slept.saturating_add(ms);
        *retries += 1;
    }
}

async fn drill_extents<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    reader: &mut ColdReader<'_, C, N, T>,
    bucket: &Bucket,
    extents: &[ExtentRow],
    ask: DrillAsk,
) -> Admin<DrillRead> {
    let bdk = unwrap_bdk(
        &bridge.kek,
        bucket.kek_version,
        &bucket.id,
        &bucket.bdk_wrapped,
    )
    .or_internal()?;
    let mut done = DrillRead {
        matched: true,
        extents: extents.len(),
        articles: 0,
        retries: 0,
        range: Running::default(),
        running: ask.running,
    };
    let bytes = extents
        .iter()
        .map(|e| cold_step_bytes(e.cipher_size, reader.sockets()).max(e.cipher_size + e.plain_size))
        .max()
        .unwrap_or(0);
    let mut charge = Some(bridge.budget.charge(bytes).await.map_err(|_| busy())?);
    let mut expect = extents.first().and_then(|e| e.plain_offset);
    if !expect.is_some_and(|at| at <= ask.start) && ask.start < ask.end {
        done.matched = false;
        return Ok(done);
    }
    done.matched &= !extents.is_empty();
    let mut covered = 0u64;
    for (nth, extent) in extents.iter().enumerate() {
        if nth > 0 {
            drop(charge.take());
            charge = bridge.budget.try_charge_in_turn(bytes);
            if charge.is_none() {
                reader.hang_up().await;
            }
        }
        let (Some(base), Ok(plain_len)) = (expect, usize::try_from(extent.plain_size)) else {
            done.matched = false;
            break;
        };
        if extent.plain_offset != Some(base) {
            done.matched = false;
            break;
        }
        let read = drill_extent(
            bridge,
            reader,
            extent,
            (&mut charge, bytes),
            (&mut done.articles, &mut done.retries),
        )
        .await?;
        let Some(cipher) = read else {
            done.matched = false;
            break;
        };
        let mut plain = Zeroizing::new(vec![0u8; plain_len]);
        let opened = open_range(&bdk, &bucket.id, extent, 0, &cipher, 0, &mut plain);
        drop(cipher);
        let digest: [u8; 32] = Sha256::digest(&plain[..]).into();
        if !matches!(opened, Ok(n) if n == plain_len) || digest != extent.plain_sha256 {
            done.matched = false;
            break;
        }
        let ext_end = base.saturating_add(extent.plain_size);
        let from = ask.start.max(base);
        let to = ask.end.min(ext_end);
        if from < to {
            let piece = &plain[(from - base) as usize..(to - base) as usize];
            done.range.update(piece);
            done.running.update(piece);
            covered += to - from;
        }
        expect = Some(ext_end);
    }
    done.matched &= covered == ask.end - ask.start;
    Ok(done)
}

async fn drill<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
    bucket: &str,
    key: &str,
    raw_target: &str,
) -> Admin<S3Response> {
    let bad = |what: &'static str| fail(400, "InvalidArgument", what);
    let sockets = match query_param(raw_target, "sockets") {
        None => bridge.cfg.cold_sockets,
        Some(n) => n
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=bridge.cfg.cold_sockets.max(1)).contains(n))
            .ok_or_else(|| bad("sockets is 1 to COLD_SOCKETS."))?,
    };
    let state = match query_param(raw_target, "state") {
        None => None,
        Some(token) => Some(
            Running::from_token(token).ok_or_else(|| bad("state is not the state of a drill."))?,
        ),
    };
    let had_state = state.is_some();
    let catalogue = |e: BridgeError| drill_failed(&e);
    let bucket = match bridge.catalog.bucket_by_name(bucket).await {
        Ok(found) => found.ok_or_else(no_bucket)?,
        Err(e) => return Err(catalogue(e)),
    };
    let generation = bridge
        .catalog
        .live_generation(&bucket.id, key)
        .await
        .map_err(catalogue)?
        .ok_or_else(no_key)?;
    let (start, end) = match generation.size {
        0 if query_param(raw_target, "range").is_none() => (0, 0),
        size => drill_range(raw_target, size)?,
    };
    let extents = match start < end {
        true => bridge
            .catalog
            .extents_in(&generation.id, start, end)
            .await
            .map_err(catalogue)?,
        false => {
            let live = bridge
                .catalog
                .live_object(&bucket.id, key)
                .await
                .map_err(catalogue)?;
            match live {
                Some((now, extents)) if now.id == generation.id => extents,
                _ => return Err(busy()),
            }
        }
    };

    if state.as_ref().is_some_and(|s| s.bytes() != start) {
        return Err(bad("state is not of the bytes before the range."));
    }
    let running = state.unwrap_or_default();

    let mut reader = bridge.drill_reader(sockets).or_internal()?;
    let ask = DrillAsk {
        start,
        end,
        running,
    };
    let read = drill_extents(bridge, &mut reader, &bucket, &extents, ask).await;
    let stats = reader.stats();
    let sockets = reader.sockets();
    reader.close().await;
    let done = read?;
    if !done.matched {
        let live = bridge
            .catalog
            .live_generation(&bucket.id, key)
            .await
            .map_err(catalogue)?;
        if live.map(|g| g.id) != Some(generation.id.clone()) {
            return Err(busy());
        }
    }

    let digests = |run: &Running| {
        let (sha256, md5) = run.digests();
        json!({ "bytes": run.bytes(), "sha256": hex(&sha256), "md5": hex(&md5) })
    };
    let (sha256, md5) = done.range.digests();
    let chained = done.matched && (start == 0 || had_state);
    let provider = stats
        .share
        .iter()
        .max_by_key(|(_, _, bytes)| *bytes)
        .map_or("", |(id, _, _)| id.as_str());
    // One insert each: collecting into the map sorts the pairs first,
    // with a sort of its own in the Worker's wasm.
    let mut providers = serde_json::Map::new();
    for (id, articles, bytes) in &stats.share {
        providers.insert(id.clone(), json!({ "articles": articles, "bytes": bytes }));
    }
    Ok(ok(&json!({
        "source": "nntp",
        "provider": provider,
        "providers": providers,
        "articles": done.articles,
        "extents": done.extents,
        "size": generation.size,
        "generation": generation.id.as_str(),
        "range": (start < end).then(|| json!({ "first": start, "last": end - 1 })),
        "plaintext_sha256": done.matched.then(|| hex(&sha256)),
        "plaintext_md5": done.matched.then(|| hex(&md5)),
        "running": chained.then(|| digests(&done.running)),
        "state": chained.then(|| done.running.token()),
        "match": done.matched,
        "retries": done.retries,
        "sockets": sockets,
        "sessions": stats.opened,
        "rebuilt": stats.rebuilt,
    })))
}

async fn status<C: Catalog, B: BlobStore, N: NntpConnector, J: JobSink, K: Kek, T: Clock>(
    bridge: &Bridge<C, B, N, J, K, T>,
) -> Admin<S3Response> {
    let stats = bridge.catalog.outbox_stats().await.or_internal()?;
    let usage = bridge.catalog.usage_counters().await.or_internal()?;
    let replaying = bridge.catalog.restore_pending().await.or_internal()?;
    let (rolled_back, id_mismatch) = match bridge.stamp_row().await {
        Ok(row) => (Some(row.rolled_back), false),
        Err(e) if crate::stamp::is_catalogue_id_error(&e) => (None, true),
        Err(e) => return Err(internal(&e)),
    };
    let now = bridge.clock.now();
    let load = bridge.catalog.provider_status(now).await.or_internal()?;
    let providers: Vec<Value> = bridge
        .cfg
        .providers
        .iter()
        .map(|p| {
            let l = load.iter().find(|l| l.provider_id == p.id);
            json!({
                "id": p.id,
                "backbone": p.backbone,
                "priority": p.priority,
                "enabled": p.enabled,
                "release": p.release,
                "max_conns": p.max_conns,
                "max_ips": p.max_ips,
                "route": if p.proxies.is_empty() { "direct" } else { "proxy" },
                "held": l.map_or(0, |l| l.held),
                "holders": l.map_or(0, |l| l.holders),
                "failures": l.map_or(0, |l| l.failures),
                "cooling": l.is_some_and(|l| l.cooldown_until > now),
                "cooldown_until": l.map_or(0, |l| l.cooldown_until.0),
                "healthy": l.is_none_or(ProviderLoad::healthy),
                "reason": l.and_then(|l| l.fault),
            })
        })
        .collect();
    let mut outbox = serde_json::Map::new();
    for (stage, n) in &stats.by_stage {
        outbox.insert(stage.as_str().to_string(), json!(n));
    }
    let hot = bridge.catalog.hot_stats().await.or_internal()?;
    let hot_ctl = bridge
        .hot_ctl_status(hot.evictable_bytes)
        .await
        .or_internal()?;
    let cap = hot_ctl.cap_after;
    let intents = bridge
        .catalog
        .intent_stats(crate::intents::open_before(now))
        .await
        .or_internal()?;
    let cfg = &bridge.cfg;
    Ok(ok(&json!({
        "write_intents": {
            "sweep": if cfg.intent_sweep { "on" } else { "off" },
            "open_writes": intents.open_writes,
            "waiting_writes": intents.waiting_writes,
            "oldest_waiting_at": intents.oldest_waiting_at.map(|t| t.0),
            "kept_writes": intents.kept_writes,
            "kept_slices": intents.kept_slices,
            "oldest_kept_at": intents.oldest_kept_at.map(|t| t.0),
            "anomalies": intents.anomalies,
        },
        "hot": {
            "pinned_bytes": hot.pinned_bytes,
            "pinned_extents": hot.pinned_extents,
            "evictable_bytes": hot.evictable_bytes,
            "evictable_extents": hot.evictable_extents,
            "cap_bytes": cap,
            "low_watermark_bytes": crate::jobs::low_watermark(cap),
            "ctl": hot_ctl,
        },
        "environment": if cfg.is_dev() { "dev" } else { "prod" },
        "maintenance": match cfg.maintenance {
            Maintenance::Off => "off",
            Maintenance::Restore => "restore",
        },
        "replay_unfinished": replaying,
        "catalogue_rolled_back": rolled_back,
        "catalogue_id_mismatch": id_mismatch,
        "gc_mode": cfg.gc_mode.as_str(),
        "real_data_ready": REAL_DATA_READY,
        "required_backbones": cfg.required_backbones,
        "config_warnings": cfg.release_paused().into_iter().collect::<Vec<_>>(),
        "inflight_peak_bytes": bridge.budget.peak(),
        "inflight_bytes": bridge.budget.in_use(),
        "inflight_budget_bytes": bridge.budget.capacity(),
        "job_budget_bytes": bridge.budget.job_capacity(),
        "usage_counters": if usage.seeded { "on" } else { "off" },
        "outbox": outbox,
        "dead": stats.dead,
        "last_dispatch_at": stats.last_dispatch_at,
        "providers": providers,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn absent_provider_load_ranks_and_reports_like_a_zero_row() {
        use crate::config::{BridgeConfig, Environment, GcMode};
        use crate::ingress::ByteBudget;
        use crate::pool::Pool;
        use crate::ports::{Permit, PermitClass};
        use crate::sql::SqlCatalog;
        use crate::testkit::{FakeJobs, FixedClock, MemBlobStore, TestKek, TestSql};
        use crate::types::{ProviderConfig, Result, Secret, UnixMs};

        struct NoDial;
        impl NntpConnector for NoDial {
            type Session = velmora::nntp::NntpClient<velmora::transports::NativeTlsTransport>;

            async fn connect(&self, _: &ProviderConfig, _: &Permit) -> Result<Self::Session> {
                panic!("status does not dial providers");
            }
        }

        let providers = ["busy", "idle"]
            .into_iter()
            .map(|id| {
                serde_json::from_value::<ProviderConfig>(json!({
                    "id": id, "backbone": "fixture", "host": "fixture.invalid",
                    "port": 563, "tls": true, "user": "fixture", "pass": "fixture",
                    "post": true, "read": true, "max_conns": 2,
                }))
                .unwrap()
            })
            .collect::<Vec<_>>();
        let now = UnixMs(1_800_000_000_000);
        let bridge = Bridge {
            catalog: SqlCatalog::new(TestSql::with_schema().unwrap()),
            safety: MemBlobStore::new(),
            cache: MemBlobStore::new(),
            nntp: NoDial,
            jobs: FakeJobs::new(),
            kek: TestKek::new(),
            clock: FixedClock::new(now),
            budget: ByteBudget::new(64 << 20),
            cfg: BridgeConfig {
                environment: Environment::Dev,
                s3_host: "s3.test".into(),
                s3_hosts: Vec::new(),
                region: "auto".into(),
                max_extent_bytes: 16 << 20,
                max_put_bytes: 16 << 20,
                max_object_bytes: crate::config::MAX_OBJECT_BYTES_LIMIT,
                slice_bytes: 8 << 20,
                multipart_slice_bytes: 8 << 20,
                max_object_extents: 10_000,
                intent_sweep: false,
                gc_orphans: false,
                defer_part_stamps: false,
                records: crate::recovery::Layout::flat(),
                replay_read_ahead: false,
                packed_plans: false,
                parity: false,
                required_backbones: 1,
                safety_min_age_secs: 0,
                release_at_verify: false,
                verify_delay_secs: 1,
                post_sockets: 1,
                post_batch_size: 1,
                cold_sockets: 1,
                propagation_grace_secs: 21_600,
                newsgroups: vec!["alt.binaries.test".into()],
                kek_active: 1,
                inflight_budget_bytes: 64 << 20,
                job_budget_bytes: 64 << 20,
                gc_mode: GcMode::Off,
                hot_cap_bytes: crate::config::DEFAULT_HOT_CAP_BYTES,
                hot_ctl: Default::default(),
                maintenance: Maintenance::Off,
                server_side_copy: false,
                get_fanout_bytes: None,
                grant_refusal_reasons: false,
                catalogue_id: "main".into(),
                dev_trust_http: false,
                verify: Default::default(),
                providers,
                admin_token: Secret::new("unused fixture token".into()),
                admin_read_token: None,
                admin_host: None,
                metrics_sample: 0,
                scrub: Default::default(),
                eviction_paused: false,
                cold_fill: crate::config::ColdFill::Always,
            },
        };
        let providers = &bridge.cfg.providers;
        let c = &bridge.catalog;
        c.seed_permits(providers).await.unwrap();
        c.acquire_permit(&providers[0], PermitClass::Read, "reader", now)
            .await
            .unwrap()
            .unwrap();

        let zero = ProviderLoad {
            provider_id: "idle".into(),
            held: 0,
            holders: 0,
            background_holders: 0,
            uses: 0,
            failures: 0,
            cooldowns: 0,
            cooldown_until: UnixMs(0),
            fault: None,
        };
        let mut reports = Vec::new();
        for idle in [Some(&zero), None] {
            if idle.is_none() {
                c.sql
                    .fixture_script("DELETE FROM provider_permits WHERE provider_id = 'idle';")
                    .unwrap();
            }
            let load = c.provider_load(now).await.unwrap();
            assert_eq!(load.iter().find(|l| l.provider_id == "idle"), idle);
            assert_eq!(c.provider_status(now).await.unwrap(), load);
            let pool = Pool::new(providers, load, now);
            for class in [PermitClass::Read, PermitClass::Background] {
                let order = pool.order(providers.iter().collect(), class);
                let ids: Vec<_> = order.iter().map(|p| p.id.as_str()).collect();
                assert_eq!(ids, ["idle", "busy"]);
            }

            let response = status(&bridge).await.unwrap();
            assert_eq!(response.status, 200);
            let RespBody::Bytes(body) = response.body else {
                panic!("expected a JSON body");
            };
            let report: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(report["providers"][0]["held"], 1);
            let idle_report = &report["providers"][1];
            assert_eq!(idle_report["id"], "idle");
            assert_eq!(idle_report["held"], 0);
            assert_eq!(idle_report["healthy"], true);
            reports.push(report);
        }
        assert_eq!(reports[0], reports[1]);
    }

    #[test]
    fn only_an_unanswered_statement_is_asked_again() {
        let sql = |what: &str| BridgeError::Sql(what.to_string());
        for what in [
            "d1: statement failed",
            "d1: overloaded",
            crate::fetch::CATALOGUE_FAILED,
        ] {
            assert!(catalogue_unanswered(&sql(what)), "{what}");
        }
        for what in [
            "d1: non-integer or unsafe number",
            "d1: integer outside JS safe range",
            "d1: unexpected result shape",
            "d1: constraint violation",
            "d1: bind failed",
            "row decode: cipher_len",
        ] {
            assert!(!catalogue_unanswered(&sql(what)), "{what}");
        }
        assert!(!catalogue_unanswered(&BridgeError::NotImplemented(
            "statement failed"
        )));
    }
}
