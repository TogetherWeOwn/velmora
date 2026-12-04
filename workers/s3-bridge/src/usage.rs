//! Per-isolate traffic accumulation and the durable per-tenant rollup.
//!
//! Tenant ledgers use separate object names in the existing SQLite
//! namespace. A short waitUntil batch carries only UTC day and counts.
//! The same batch id is retried after an ambiguous result.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::time::Duration;

use futures_util::future::LocalBoxFuture;
use serde::{Deserialize, Serialize};
use velmora::rng::{FillRandom, SystemRng};
use velmora_bridge::metrics::MeterTenant;
use velmora_bridge::mgmt::contract::{
    ids::{valid_tenant_id, MAX_SAFE_INTEGER},
    Code,
};
use velmora_bridge::mgmt::usage::{closed_before, utc_day, Meter, TrafficDay, TrafficRead, DAY_MS};
use velmora_bridge::{Catalog, Clock, RespBody, S3Response, UnixMs};
use worker::wasm_bindgen::JsValue;
use worker::{Context, Env, Method, Request, RequestInit, Response, Result, State};

use crate::env::WorkerClock;
use crate::gate::GATE_BINDING;

pub const PATH: &str = "/tenant-usage";
pub const COVERAGE_PATH: &str = "/tenant-usage-coverage";
pub const DOWNLOADS_PATH: &str = "/tenant-usage-downloads";
pub const COVERAGE_READ_PATH: &str = "/tenant-usage-coverage-read";
pub const ADMIN_DOWNLOADS_PATH: &str = "/_admin/usage/tenant-downloads";
const URL: &str = "https://tenant-usage.invalid/tenant-usage";
const FLUSH_MS: i64 = 1_000;
/// Allow another request to replace a timer if its invocation stopped
/// before draining the isolate buffer.
const REPLACE_TIMER_MS: i64 = 5_000;
const STORAGE_LIMIT: &str = "TENANT_STORAGE_LIMIT_BYTES";
const COVERAGE_URL: &str = "https://tenant-usage.invalid/tenant-usage-coverage";
const COVERAGE_OWNER: &str = "coverage";
const DOWNLOAD_MAX_DAYS: i64 = 90;

#[derive(Clone, Copy)]
struct DayWindow {
    first: i64,
    last: i64,
}

fn download_query(query: &str, now: UnixMs) -> Option<(Option<String>, DayWindow)> {
    if query.len() > 128 {
        return None;
    }
    let (mut tenant, mut first, mut last) = (None, None, None);
    for (name, value) in worker::url::form_urlencoded::parse(query.as_bytes()) {
        match name.as_ref() {
            "tenant" if tenant.is_none() && valid_tenant_id(&value) => {
                tenant = Some(value.into_owned());
            }
            "first" if first.is_none() => first = Some(value.parse::<i64>().ok()?),
            "last" if last.is_none() => last = Some(value.parse::<i64>().ok()?),
            _ => return None,
        }
    }
    let (first, last) = (first?, last?);
    (first >= 0 && last >= first && last < closed_before(now) && last - first < DOWNLOAD_MAX_DAYS)
        .then_some((tenant, DayWindow { first, last }))
}

#[derive(Deserialize, Serialize)]
struct DownloadDay {
    day: i64,
    downloaded_bytes: String,
    late_downloaded_bytes: String,
}

#[derive(Serialize)]
struct DownloadReport {
    first_full_day: Option<i64>,
    days: Vec<DownloadDay>,
}

/// Called only after the normal admin ingress check. The dashboard's
/// read token does not have access to individual tenant totals.
pub async fn admin_downloads(
    env: &Env,
    catalog: &impl Catalog,
    method: &velmora_bridge::Method,
    query: &str,
) -> S3Response {
    use S3Response as S3;
    let unavailable = || S3::error(503, "ServiceUnavailable", "Usage readback unavailable.");
    if *method != velmora_bridge::Method::Get {
        return S3::error(405, "MethodNotAllowed", "Wrong method for this route.");
    }
    let Some((Some(tenant), window)) = download_query(query, WorkerClock.now()) else {
        return S3::error(
            400,
            "InvalidArgument",
            "Supply a tenant and a closed UTC day range.",
        );
    };
    let tenant = match catalog.tenant_get(&tenant).await {
        Ok(Some(tenant)) => tenant,
        Ok(None) => return S3::error(404, "NotFound", "Tenant not found."),
        Err(_) => return unavailable(),
    };
    let response = async {
        let url = format!("https://tenant-usage.invalid{COVERAGE_READ_PATH}");
        let coverage: Option<i64> = readback_json(env, COVERAGE_OWNER, &url).await?;
        let created = utc_day(tenant.created_at);
        let first_full_day = coverage
            .map(|day| day.max(created + i64::from(tenant.created_at.0.rem_euclid(DAY_MS) != 0)));
        let mut days = Vec::new();
        if let Some(first) = first_full_day
            .map(|day| day.max(window.first))
            .filter(|&day| day <= window.last)
        {
            let url = format!(
                "https://tenant-usage.invalid{DOWNLOADS_PATH}?first={first}&last={}",
                window.last
            );
            days = readback_json(env, &tenant.id, &url).await?;
        }
        let body = serde_json::to_vec(&DownloadReport {
            first_full_day,
            days,
        })?;
        Ok::<_, worker::Error>(S3 {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: RespBody::Bytes(body),
        })
    };
    response.await.unwrap_or_else(|_| unavailable())
}

async fn readback_json<T: serde::de::DeserializeOwned>(
    env: &Env,
    owner: &str,
    url: &str,
) -> Result<T> {
    let mut response = stub(env, owner)?.fetch_with_str(url).await?;
    if response.status_code() != 200 {
        return Err("usage readback".into());
    }
    response.json().await
}

#[derive(Default)]
struct Traffic {
    downloaded_bytes: u64,
    requests: u64,
}

struct Pending {
    flush_at: UnixMs,
    days: BTreeMap<i64, Traffic>,
}

thread_local! {
    static COVERAGE_START: Cell<Option<i64>> = const { Cell::new(None) };
    static PENDING: RefCell<HashMap<MeterTenant, Pending>> = RefCell::default();
}

pub struct Recorder {
    tenant: MeterTenant,
    ctx: Rc<Context>,
    env: Env,
}

impl Recorder {
    pub fn new(tenant: MeterTenant, ctx: Rc<Context>, env: &Env) -> Self {
        Self {
            tenant,
            ctx,
            env: env.clone(),
        }
    }

    pub fn request(&self) {
        self.record(WorkerClock.now(), 0, 1);
    }

    pub fn bytes(&self, bytes: u64) {
        if bytes != 0 {
            self.record(WorkerClock.now(), bytes, 0);
        }
    }

    fn record(&self, now: UnixMs, bytes: u64, requests: u64) {
        let flush_at = now.plus_ms(FLUSH_MS);
        let schedule = PENDING.with_borrow_mut(|pending| {
            use std::collections::hash_map::Entry;
            let (entry, schedule) = match pending.entry(self.tenant) {
                Entry::Vacant(vacant) => (
                    vacant.insert(Pending {
                        flush_at,
                        days: BTreeMap::new(),
                    }),
                    true,
                ),
                Entry::Occupied(occupied) => {
                    let entry = occupied.into_mut();
                    let stale = now >= entry.flush_at.plus_ms(REPLACE_TIMER_MS);
                    if stale {
                        entry.flush_at = flush_at;
                    }
                    (entry, stale)
                }
            };
            let traffic = entry.days.entry(utc_day(now)).or_default();
            traffic.downloaded_bytes += bytes;
            traffic.requests += requests;
            schedule
        });
        if schedule {
            let env = self.env.clone();
            let tenant = self.tenant;
            self.ctx.wait_until(async move {
                worker::Delay::from(Duration::from_millis(FLUSH_MS as u64)).await;
                let entry = PENDING.with_borrow_mut(|pending| {
                    if pending
                        .get(&tenant)
                        .is_some_and(|entry| entry.flush_at == flush_at)
                    {
                        pending.remove(&tenant)
                    } else {
                        None
                    }
                });
                if let Some(entry) = entry {
                    if flush(&env, tenant, entry.days).await.is_err() {
                        worker::console_error!("tenant_usage_flush_failed");
                    }
                }
            });
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Batch {
    id: String,
    days: Vec<BatchDay>,
}

#[derive(Serialize, Deserialize)]
struct BatchDay {
    day: i64,
    downloaded_bytes: u64,
    requests: u64,
}

async fn flush(env: &Env, tenant: MeterTenant, days: BTreeMap<i64, Traffic>) -> Result<()> {
    let mut nonce = [0_u8; 16];
    SystemRng
        .fill_bytes(&mut nonce)
        .map_err(|_| "usage batch id")?;
    let batch = Batch {
        id: nonce.iter().map(|byte| format!("{byte:02x}")).collect(),
        days: days
            .into_iter()
            .map(|(day, counts)| BatchDay {
                day,
                downloaded_bytes: counts.downloaded_bytes,
                requests: counts.requests,
            })
            .collect(),
    };
    let raw = serde_json::to_string(&batch)?;
    for delay in [0, 200, 800] {
        if delay != 0 {
            worker::Delay::from(Duration::from_millis(delay)).await;
        }
        // A stub becomes unusable after a transport exception. Recreate it
        // on each attempt and keep the serialized batch id identical.
        if post(env, tenant.as_str(), &raw)
            .await
            .is_ok_and(|out| out.status_code() == 204)
        {
            return Ok(());
        }
    }
    Err("usage write".into())
}

fn stub(env: &Env, tenant: &str) -> Result<worker::Stub> {
    env.durable_object(GATE_BINDING)?
        .id_from_name(&format!("tenant-usage:{tenant}"))?
        .get_stub()
}

async fn post(env: &Env, tenant: &str, raw: &str) -> Result<Response> {
    let req = Request::new_with_init(
        URL,
        RequestInit::new()
            .with_method(Method::Post)
            .with_body(Some(JsValue::from_str(raw))),
    )?;
    stub(env, tenant)?.fetch_with_request(req).await
}

pub struct UsageMeter<'a> {
    env: &'a Env,
    limit: Option<u64>,
    dev: bool,
}

pub(crate) fn configured_storage_limit(
    env: &Env,
) -> std::result::Result<Option<u64>, &'static str> {
    env.var(STORAGE_LIMIT)
        .ok()
        .map(|var| {
            var.to_string()
                .parse::<u64>()
                .ok()
                .filter(|limit| (1..=MAX_SAFE_INTEGER).contains(limit))
                .ok_or(STORAGE_LIMIT)
        })
        .transpose()
}

impl<'a> UsageMeter<'a> {
    pub fn from_env(env: &'a Env, dev: bool) -> std::result::Result<Self, &'static str> {
        let limit = configured_storage_limit(env)?;
        Ok(Self { env, limit, dev })
    }
}

impl Meter for UsageMeter<'_> {
    fn storage_limit_bytes(&self) -> Option<u64> {
        self.limit
    }

    fn coverage_start(&self) -> LocalBoxFuture<'_, std::result::Result<i64, Code>> {
        Box::pin(async move {
            if self.dev {
                return Ok(0);
            }
            coverage_start(self.env)
                .await
                .map_err(|_| Code::ServiceUnavailable)
        })
    }

    fn read(
        &self,
        tenant: &str,
        first: i64,
        last: i64,
    ) -> LocalBoxFuture<'_, std::result::Result<TrafficRead, Code>> {
        let stub = stub(self.env, tenant);
        Box::pin(async move {
            let url = format!("{URL}?first={first}&last={last}");
            let mut response = stub
                .map_err(|_| Code::ServiceUnavailable)?
                .fetch_with_str(&url)
                .await
                .map_err(|_| Code::ServiceUnavailable)?;
            if response.status_code() != 200 {
                return Err(Code::ServiceUnavailable);
            }
            response.json().await.map_err(|_| Code::ServiceUnavailable)
        })
    }
}

/// Read or establish the first full production day. Cron does this at
/// startup even when there is no tenant traffic or management reader.
pub async fn coverage_start(env: &Env) -> Result<i64> {
    if let Some(start) = COVERAGE_START.get() {
        return Ok(start);
    }
    let mut response = stub(env, COVERAGE_OWNER)?
        .fetch_with_str(COVERAGE_URL)
        .await?;
    if response.status_code() != 200 {
        return Err("usage coverage".into());
    }
    let start: i64 = response.json().await?;
    COVERAGE_START.set(Some(start));
    Ok(start)
}

const COVERAGE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS traffic_coverage (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    first_day INTEGER NOT NULL
)";
const SAVE_COVERAGE: &str =
    "INSERT INTO traffic_coverage (id, first_day) VALUES (1, ?1) ON CONFLICT(id) DO NOTHING";
const READ_COVERAGE: &str = "SELECT first_day FROM traffic_coverage WHERE id = 1";

const HAS_COVERAGE: &str =
    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'traffic_coverage' AND type = 'table') AS present";
const HAS_TRAFFIC: &str =
    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'traffic_day' AND type = 'table') AS present";
// SQLite integers can exceed the exact integer range of a JavaScript
// number. Preserve the two byte counts as decimal strings.
const READ_DOWNLOADS: &str = "SELECT day, CAST(downloaded_bytes AS TEXT) AS downloaded_bytes,
    CAST(late_downloaded_bytes AS TEXT) AS late_downloaded_bytes
    FROM traffic_day WHERE day BETWEEN ?1 AND ?2 ORDER BY day";

#[derive(Deserialize)]
struct TablePresent {
    present: u32,
}

pub fn serve_coverage_read(state: &State, req: &Request) -> Result<Response> {
    if req.method() != Method::Get {
        return Response::error("usage method", 405);
    }
    let storage = state.storage().sql();
    let present: TablePresent = storage.exec(HAS_COVERAGE, None)?.one()?;
    let coverage = if present.present == 0 {
        None
    } else {
        storage
            .exec(READ_COVERAGE, None)?
            .to_array::<Coverage>()?
            .first()
            .map(|row| row.first_day)
    };
    Response::from_json(&coverage)
}

pub fn serve_downloads(state: &State, req: &Request) -> Result<Response> {
    if req.method() != Method::Get {
        return Response::error("usage method", 405);
    }
    let url = worker::Url::parse(&req.inner().url())?;
    let Some((None, window)) = download_query(url.query().unwrap_or(""), WorkerClock.now()) else {
        return Response::error("usage bounds", 400);
    };
    let storage = state.storage().sql();
    let present: TablePresent = storage.exec(HAS_TRAFFIC, None)?.one()?;
    let days = if present.present == 0 {
        Vec::new()
    } else {
        storage
            .exec(
                READ_DOWNLOADS,
                vec![window.first.into(), window.last.into()],
            )?
            .to_array::<DownloadDay>()?
    };
    Response::from_json(&days)
}

#[derive(Deserialize)]
struct Coverage {
    first_day: i64,
}

pub fn serve_coverage(state: &State, req: &Request) -> Result<Response> {
    if req.method() != Method::Get {
        return Response::error("usage method", 405);
    }
    // This keyspace is reserved and cannot be named by a tenant id.
    // Persist the cutoff once, independent of the date of later deploys.
    let storage = state.storage().sql();
    storage.exec(COVERAGE_SCHEMA, None)?;
    storage.exec(SAVE_COVERAGE, vec![(utc_day(WorkerClock.now()) + 1).into()])?;
    let row: Coverage = storage.exec(READ_COVERAGE, None)?.one()?;
    Response::from_json(&row.first_day)
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS traffic_close (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    closed_before INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_day (
    day INTEGER PRIMARY KEY,
    downloaded_bytes INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    under_review INTEGER NOT NULL DEFAULT 0,
    late_downloaded_bytes INTEGER NOT NULL DEFAULT 0,
    late_requests INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS traffic_batch (
    day INTEGER NOT NULL,
    id TEXT NOT NULL,
    downloaded_bytes INTEGER NOT NULL,
    requests INTEGER NOT NULL,
    under_review INTEGER NOT NULL,
    PRIMARY KEY (day, id)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS traffic_batch_insert AFTER INSERT ON traffic_batch
BEGIN
    INSERT INTO traffic_day (
        day, downloaded_bytes, requests, under_review, late_downloaded_bytes, late_requests
    )
    VALUES (
        new.day,
        CASE WHEN new.under_review = 0 THEN new.downloaded_bytes ELSE 0 END,
        CASE WHEN new.under_review = 0 THEN new.requests ELSE 0 END,
        new.under_review,
        CASE WHEN new.under_review = 1 THEN new.downloaded_bytes ELSE 0 END,
        CASE WHEN new.under_review = 1 THEN new.requests ELSE 0 END
    )
    ON CONFLICT(day) DO UPDATE SET
        downloaded_bytes = downloaded_bytes + excluded.downloaded_bytes,
        requests = requests + excluded.requests,
        under_review = max(under_review, excluded.under_review),
        late_downloaded_bytes = late_downloaded_bytes + excluded.late_downloaded_bytes,
        late_requests = late_requests + excluded.late_requests;
END;
";

const SAVE_CLOSE: &str = "INSERT INTO traffic_close (id, closed_before) VALUES (1, ?1)
    ON CONFLICT(id) DO UPDATE SET closed_before = excluded.closed_before
    WHERE closed_before < excluded.closed_before";
const READ_CLOSE: &str =
    "SELECT coalesce(max(closed_before), 0) AS closed_before FROM traffic_close";

#[derive(Deserialize)]
struct Closed {
    closed_before: i64,
}

const INSERT_BATCH: &str =
    "INSERT INTO traffic_batch (day, id, downloaded_bytes, requests, under_review)
    VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(day, id) DO NOTHING";

#[derive(Deserialize)]
struct StoredDay {
    day: i64,
    downloaded_bytes: i64,
    late_downloaded_bytes: i64,
    requests: i64,
    under_review: i64,
}

pub async fn serve(state: &State, mut req: Request) -> Result<Response> {
    let storage = state.storage().sql();
    match req.method() {
        Method::Get => {
            let url = worker::Url::parse(&req.inner().url())?;
            let get = |name| {
                url.query_pairs()
                    .find(|(key, _)| key == name)
                    .and_then(|(_, value)| value.parse::<i64>().ok())
            };
            let bounds = get("first")
                .zip(get("last"))
                .filter(|&(first, last)| first >= 0 && last >= first && last - first < 1000);
            let Some((first, last)) = bounds else {
                return Response::error("usage bounds", 400);
            };
            storage.exec(SCHEMA, None)?;
            // Persist each newly published cutoff before answering. A POST
            // that started earlier may still be awaiting its request body.
            storage.exec(SAVE_CLOSE, vec![closed_before(WorkerClock.now()).into()])?;
            let closed: Closed = storage.exec(READ_CLOSE, None)?.one()?;
            let rows = storage
                .exec(
                    "SELECT day, downloaded_bytes, late_downloaded_bytes, requests, under_review
                 FROM traffic_day WHERE day BETWEEN ?1 AND ?2 ORDER BY day",
                    vec![first.into(), last.into()],
                )?
                .to_array::<StoredDay>()?;
            let rows = rows
                .into_iter()
                .map(|row| {
                    Ok(TrafficDay {
                        day: row.day,
                        downloaded_bytes: u64::try_from(row.downloaded_bytes)
                            .map_err(|_| "usage bytes")?,
                        late_downloaded_bytes: u64::try_from(row.late_downloaded_bytes)
                            .map_err(|_| "usage late bytes")?,
                        requests: u64::try_from(row.requests).map_err(|_| "usage requests")?,
                        under_review: row.under_review != 0,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Response::from_json(&TrafficRead {
                closed_before: closed.closed_before,
                rows,
            })
        }
        Method::Post => {
            let Ok(batch) = req.json::<Batch>().await else {
                return Response::error("usage batch", 400);
            };
            let now = WorkerClock.now();
            let today = utc_day(now);
            if batch.id.len() != 32
                || !batch.id.bytes().all(|b| b.is_ascii_hexdigit())
                || !(1..=3).contains(&batch.days.len())
                || batch.days.iter().any(|row| {
                    row.day < today - 2
                        || row.day > today
                        || row.requests > MAX_SAFE_INTEGER
                        || row.downloaded_bytes > MAX_SAFE_INTEGER
                })
            {
                return Response::error("usage batch", 400);
            }
            storage.exec(SCHEMA, None)?;
            let closed: Closed = storage.exec(READ_CLOSE, None)?.one()?;
            let closed_before = closed_before(now).max(closed.closed_before);
            for row in batch.days {
                // Retain late usage separately for reconciliation without
                // changing the amount previously reported as final.
                let late = row.day < closed_before;
                storage.exec(
                    INSERT_BATCH,
                    vec![
                        row.day.into(),
                        batch.id.clone().into(),
                        (row.downloaded_bytes as i64).into(),
                        (row.requests as i64).into(),
                        i64::from(late).into(),
                    ],
                )?;
            }
            // Deduplication rows older than the accepted retry window can
            // go. The daily rollup remains and the prune is always bounded.
            storage.exec(
                "DELETE FROM traffic_batch WHERE (day, id) IN
                 (SELECT day, id FROM traffic_batch WHERE day < ?1 ORDER BY day, id LIMIT 256)",
                vec![(today - 2).into()],
            )?;
            Ok(Response::empty()?.with_status(204))
        }
        _ => Response::error("usage method", 405),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{params, Connection};

    #[test]
    fn download_readback_queries_work_with_writes_disabled() {
        let store = Connection::open_in_memory().unwrap();
        let present = |sql| {
            store
                .query_row(sql, [], |row| row.get::<_, bool>(0))
                .unwrap()
        };
        assert!(!present(HAS_COVERAGE));
        assert!(!present(HAS_TRAFFIC));
        store.execute_batch(COVERAGE_SCHEMA).unwrap();
        store.execute(SAVE_COVERAGE, [7]).unwrap();
        store.execute_batch(SCHEMA).unwrap();
        store.execute(SAVE_CLOSE, [8]).unwrap();
        store
            .execute(INSERT_BATCH, params![7, "on time", 23, 1, 0])
            .unwrap();
        store
            .execute(INSERT_BATCH, params![7, "late", 13, 1, 1])
            .unwrap();
        store
            .execute(
                INSERT_BATCH,
                params![8, "wide", 9_007_199_254_740_993_i64, 1, 0],
            )
            .unwrap();
        store.execute_batch("PRAGMA query_only = ON").unwrap();
        assert!(present(HAS_COVERAGE));
        assert!(present(HAS_TRAFFIC));
        assert_eq!(
            store
                .query_row(READ_COVERAGE, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            7
        );
        let mut query = store.prepare(READ_DOWNLOADS).unwrap();
        let counts = query
            .query_map([7, 8], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            counts,
            [
                (7, "23".into(), "13".into()),
                (8, "9007199254740993".into(), "0".into())
            ]
        );
        assert_eq!(
            store
                .query_row(READ_CLOSE, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            8
        );
    }

    #[test]
    fn download_readback_bounds_closed_days_and_rejects_duplicate_parameters() {
        let now = UnixMs(200 * DAY_MS + 60_000);
        assert!(download_query("first=110&last=199", now).is_some());
        assert!(download_query("first=109&last=199", now).is_none());
        assert!(download_query("first=199&last=200", now).is_none());
        assert!(download_query("first=190&first=191&last=199", now).is_none());
    }

    #[test]
    fn later_deploys_keep_the_first_full_covered_day() {
        let store = Connection::open_in_memory().unwrap();
        for day in [35, 36, 87] {
            store.execute_batch(COVERAGE_SCHEMA).unwrap();
            store.execute(SAVE_COVERAGE, [day]).unwrap();
            let start: i64 = store
                .query_row(READ_COVERAGE, [], |row| row.get(0))
                .unwrap();
            assert_eq!(start, 35);
        }
    }

    #[test]
    fn published_cutoff_never_moves_back() {
        let store = Connection::open_in_memory().unwrap();
        store.execute_batch(SCHEMA).unwrap();
        for (clock, cutoff) in [(7, 7), (9, 9), (8, 9)] {
            store.execute(SAVE_CLOSE, [clock]).unwrap();
            let closed: i64 = store.query_row(READ_CLOSE, [], |row| row.get(0)).unwrap();
            assert_eq!(closed, cutoff);
        }
    }

    #[test]
    fn duplicate_batches_and_late_attempts_cannot_change_a_closed_total() {
        let store = Connection::open_in_memory().unwrap();
        store.execute_batch(SCHEMA).unwrap();
        let insert = |day, id, bytes, requests, late| {
            store
                .execute(INSERT_BATCH, params![day, id, bytes, requests, late])
                .unwrap()
        };
        assert_eq!(insert(7, "first", 23, 2, false), 1);
        assert_eq!(insert(7, "first", 23, 2, false), 0);
        assert_eq!(insert(7, "second", 9, 1, false), 1);
        assert_eq!(insert(8, "second", 9, 0, false), 1);
        assert_eq!(insert(7, "first", 23, 2, true), 0);
        let read = |day| {
            store.query_row(
                "SELECT downloaded_bytes, requests, under_review, late_downloaded_bytes, late_requests
                 FROM traffic_day WHERE day = ?1",
                [day],
                |row| Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                )),
            ).unwrap()
        };
        assert_eq!(read(7), (32, 3, false, 0, 0));
        assert_eq!(insert(7, "late", 13, 4, true), 1);
        assert_eq!(insert(7, "late", 13, 4, true), 0);
        assert_eq!(read(7), (32, 3, true, 13, 4));
        assert_eq!(read(8), (9, 0, false, 0, 0));
    }
}
