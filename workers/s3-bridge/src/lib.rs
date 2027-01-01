//! Worker entry: `fetch` -> headers-only precheck -> `Bridge::handle` (S3
//! and `/_admin`), or the management plane for a request that came in by
//! `MgmtEntry` (`mgmt.rs`), `queue` -> `Bridge::run_job`, `scheduled` ->
//! the start of a pass of the recovery copy when one is due, then
//! `Bridge::dispatch` (the bounded dispatcher), then, once every 15
//! minutes, `Bridge::probe_providers` (a provider whose strikes no session
//! clears). A recovery-copy job is run here, with the recovery store, not
//! by `Bridge::run_job`.
//!
//! The `Bridge` is built once per isolate from validated configuration.
//! A refused configuration is a `500` with a class-only log line (fail
//! closed). Logs carry method, bucket, key hash, status and request ID;
//! never credentials, presigned queries, bodies or provider text.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_lossless,
    )
)]

mod catalog_sql;
mod d1;
mod e2;
mod env;
mod fanout;
mod gate;
mod http;
mod jobs;
mod metrics;
mod mgmt;
mod nntp;
mod pgsql;
mod queue_attempt;
mod queues;
mod r2;
mod recovery_audit;
mod recovery_log;
mod request_log;
mod telemetry;
mod usage;

use std::cell::RefCell;
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Poll, Waker};

use velmora_bridge::copy::Copier;
use velmora_bridge::entry::Dispatch;
use velmora_bridge::ingress;
use velmora_bridge::keepalive;
use velmora_bridge::metrics::{FailureStage as Stage, Fault, RequestObservation};
use velmora_bridge::{
    BridgeError, Catalog, Job, JobOutcome, OutboxStage, RespBody, S3Response, UnixMs, JOB_VERSION,
};
use worker::{
    console_error, console_log, event, Context, Env, MessageBatch, MessageExt,
    QueueRetryOptionsBuilder, Request, Response, Result, ScheduleContext, ScheduledEvent,
};

/// Error class for logs: the variant only, never its text.
fn error_class(e: &BridgeError) -> &'static str {
    match e {
        BridgeError::GuardFailed => "guard",
        BridgeError::NotImplemented(_) => "not-implemented",
        BridgeError::Sql(_) => "sql",
        BridgeError::Blob(_) => "blob",
        BridgeError::Nntp(_) => "nntp",
        BridgeError::Queue(_) => "queue",
        BridgeError::Crypto(_) => "crypto",
        BridgeError::Config(_) => "config",
        BridgeError::Invalid(_) => "invalid",
        _ => "other",
    }
}

#[derive(Default)]
struct Slot {
    resp: Option<(S3Response, RequestObservation)>,
    waker: Option<Waker>,
}

/// Runs `Bridge::handle` under `waitUntil`, so a client disconnect does not
/// strand it mid-await: the runtime keeps driving it, a withheld body then
/// fails its read, and every budget `Charge` it holds is dropped. The work
/// of a deferred body (DeleteObjects) runs there too, after the response
/// is handed over, so dropping the body does not stop it. Once the client
/// is gone the runtime gives `waitUntil` at most 30 s more: keys not done
/// by then stay as they are, and a re-send of the request finishes them.
async fn handle_detached(
    ctx: Rc<Context>,
    bridge: Rc<env::WorkerBridge>,
    req: velmora_bridge::S3Request,
) -> (S3Response, RequestObservation) {
    let slot = Rc::new(RefCell::new(Slot::default()));
    let tx = Rc::clone(&slot);
    let spawn: ingress::Spawner = Rc::new(move |work| ctx.wait_until(work));
    let background = Rc::clone(&spawn);
    spawn(Box::pin(async move {
        let mut get = RequestObservation::default();
        let mut resp = bridge
            .handle_observed_with_background(req, &mut get, Some(background))
            .await;
        let work = match &mut resp.body {
            RespBody::Deferred(d) => d.take_work(),
            _ => None,
        };
        {
            let mut s = tx.borrow_mut();
            s.resp = Some((resp, get));
            if let Some(w) = s.waker.take() {
                w.wake();
            }
        }
        if let Some(work) = work {
            work.await;
        }
    }));
    poll_fn(|cx| {
        let mut s = slot.borrow_mut();
        match s.resp.take() {
            Some(resp) => Poll::Ready(resp),
            None => {
                s.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    })
    .await
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    velmora_bridge::trace::log_cold_reads(|line| {
        console_log!("cold read: {line}");
        metrics::write(&velmora_bridge::metrics::cold_read_point());
    });
    let download_analytics = metrics::bind(&env);
    velmora_bridge::metrics::download::set_sink(download_analytics.then_some(metrics::write));
    if let Ok(bridge) = env::bridge(&env) {
        log_budget(&bridge);
    }
    let started = worker::Date::now().as_millis();
    let method = req.inner().method();
    let colo = req.cf().map(|cf| cf.colo()).unwrap_or_default();
    let length = |headers: &worker::Headers| {
        headers
            .get("content-length")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let sent = |out: &Response| request_log::bytes_out(&method, out.body(), length(out.headers()));
    let bytes_in = length(req.headers());
    let copy = req.headers().has("x-amz-copy-source").unwrap_or(false);
    // A sub-request of a large GET is this Worker calling itself: the
    // GET it belongs to is the request that is counted. Set below, and
    // only for a request whose token verifies: the header alone, which
    // any client can send, changes nothing.
    let internal = std::cell::Cell::new(false);
    // Every answer for an admin route carries `no-store`, the early
    // refusals below too.
    let url = req.inner().url();
    let admin = ingress::is_admin_url(&url);
    let initial = || {
        if method == "POST" && !admin {
            velmora_bridge::service::initial_observation(
                &method,
                ingress::origin_form(&url).unwrap_or(""),
            )
        } else {
            RequestObservation::default()
        }
    };
    // A request that did not come through the edge (a service binding)
    // has no ray ID and is given an ID of its own.
    let request_id = req
        .headers()
        .get("cf-ray")
        .ok()
        .flatten()
        .and_then(|ray| velmora_bridge::ray_id(&ray).map(str::to_owned))
        .unwrap_or_else(|| {
            use worker::js_sys::{Date, Math};
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "JS Date::now and Math::random*2^32 are non-negative in-range values"
            )]
            let (now_ms, salt) = (
                Date::now() as u64,
                (Math::random() * 4_294_967_296.0) as u32,
            );
            velmora_bridge::local_request_id(now_ms, salt)
        });
    let early = |resp: S3Response| {
        let mut resp = resp;
        if admin {
            ingress::no_store(&mut resp);
        }
        http::to_response(resp.with_request_id(&request_id))
    };
    let dispatch = mgmt::dispatch(&req);
    if dispatch == Dispatch::Mgmt {
        return mgmt::fetch(req, &env, &ctx, &request_id).await;
    }
    let count = |status: u16, sample: u32, bytes_out: u64, get: RequestObservation| {
        if internal.get() && status < 500 {
            return;
        }
        let drawn = if request_id.is_empty() {
            format!("{started}n{}", metrics::next())
        } else {
            request_id.clone()
        };
        if let Some(weight) = velmora_bridge::metrics::weight(status, sample, &drawn) {
            let seen = velmora_bridge::metrics::Request {
                method: &method,
                admin,
                sub: internal.get(),
                status,
                latency_ms: worker::Date::now().as_millis().saturating_sub(started),
                bytes_in,
                bytes_out,
                colo: &colo,
                get,
            };
            metrics::write(&velmora_bridge::metrics::request_point(&seen, weight));
        }
    };
    let bridge = match env::bridge(&env) {
        Ok(bridge) => bridge,
        Err(class) => {
            console_error!("config refused: {class}");
            let resp = ingress::IngressError::Internal.response();
            let intended = resp.status;
            let s3_code = resp.error_code().map(str::to_owned);
            let out = early(resp);
            let mut observed = initial();
            observed.mark_fault(Stage::Other, Fault::named("Config"));
            let answered = request_log::Answered {
                method: &method,
                target: "-",
                request_id: &request_id,
                admin,
                sub: false,
                answer: ingress::Answer {
                    colo: &colo,
                    elapsed_ms: worker::Date::now().as_millis().saturating_sub(started),
                    bytes_in,
                    bytes_out: sent(&out),
                    s3_code: s3_code.as_deref(),
                    copy,
                },
            };
            let status = answered.finish(intended, out.status_code(), &mut observed);
            telemetry::emit(&env, &ctx, &answered, out.status_code());
            count(status, 1, 0, observed);
            return Ok(out);
        }
    };
    let cors_enabled = bridge.catalog.bucket_cors_enabled();
    let client_signal = req.inner().signal();
    let converted = match dispatch {
        Dispatch::Refused | Dispatch::Mgmt => Err(ingress::IngressError::EntryRefused),
        Dispatch::S3 => http::to_s3_request(req),
    };
    let incoming = match converted {
        Ok(incoming) => incoming,
        Err(e) => {
            let mut response = e.response();
            if cors_enabled && matches!(method.as_str(), "GET" | "HEAD") {
                response.vary_on_origin();
            }
            let s3_code = response.error_code().map(str::to_owned);
            let out = early(response);
            let mut observed = initial();
            let fault = match e {
                ingress::IngressError::EntryRefused => "EntryRefused",
                _ => "RequestConversion",
            };
            observed.mark_fault(Stage::Other, Fault::named(fault));
            let answered = request_log::Answered {
                method: &method,
                target: "-",
                request_id: &request_id,
                admin,
                sub: false,
                answer: ingress::Answer {
                    colo: &colo,
                    elapsed_ms: worker::Date::now().as_millis().saturating_sub(started),
                    bytes_in,
                    bytes_out: sent(&out),
                    s3_code: s3_code.as_deref(),
                    copy,
                },
            };
            let status = answered.finish(e.status(), out.status_code(), &mut observed);
            telemetry::emit(&env, &ctx, &answered, out.status_code());
            count(status, bridge.cfg.metrics_sample, 0, observed);
            return Ok(out);
        }
    };
    let target = incoming.req.raw_target.clone();
    internal.set(
        velmora_bridge::fanout::admit(
            &bridge.kek,
            &incoming.req,
            velmora_bridge::ports::Clock::now(&bridge.clock),
        )
        .is_ok(),
    );
    let got = std::cell::Cell::new(None);
    let ctx = Rc::new(ctx);
    let resp =
        ingress::front_with_bucket_cors(incoming.req, &bridge, incoming.https, |req| async {
            let (path, query) = req
                .raw_target
                .split_once('?')
                .unwrap_or((&req.raw_target, ""));
            if path == usage::ADMIN_DOWNLOADS_PATH {
                return usage::admin_downloads(&env, &bridge.catalog, &req.method, query).await;
            }
            let (resp, get) = handle_detached(Rc::clone(&ctx), Rc::clone(&bridge), req).await;
            got.set(Some(get));
            keepalive::settle_response(resp, env::sleeper()).await
        })
        .await
        .with_request_id(&request_id);
    let mut get = got.into_inner().unwrap_or_else(initial);
    let recorder = get
        .meter_tenant()
        .map(|tenant| usage::Recorder::new(tenant, Rc::clone(&ctx), &env));
    if let Some(recorder) = &recorder {
        recorder.request();
    }
    let download = if get.is_object_download() {
        metrics::Download::new(
            recorder,
            download_analytics,
            resp.status == 206,
            http::content_length(&resp.headers).unwrap_or_default(),
        )
    } else {
        None
    };
    let (status, out, s3_code) = fanout::respond(
        &env,
        &ctx,
        resp,
        &request_id,
        &mut get,
        cors_enabled,
        &client_signal,
        download,
    )
    .await;
    let answered = request_log::Answered {
        method: &method,
        target: &target,
        request_id: &request_id,
        admin,
        sub: internal.get(),
        answer: ingress::Answer {
            colo: &colo,
            elapsed_ms: worker::Date::now().as_millis().saturating_sub(started),
            bytes_in,
            bytes_out: sent(&out),
            s3_code: s3_code.as_deref().filter(|_| out.status_code() == status),
            copy,
        },
    };
    let metrics_status = answered.finish(status, out.status_code(), &mut get);
    telemetry::emit(&env, &ctx, &answered, out.status_code());
    if let Some(line) = env::memory_line(&bridge) {
        console_log!("{line}");
    }
    count(
        metrics_status,
        bridge.cfg.metrics_sample,
        length(out.headers()),
        get,
    );
    Ok(out)
}

// Match the SDK queue export, but keep the raw batch long enough to read
// optional telemetry metadata without the typed SDK getter's unwrap.
mod queue_export {
    use worker::wasm_bindgen::{prelude::wasm_bindgen, JsValue};
    use worker::{worker_sys, Env};

    #[wasm_bindgen(wasm_bindgen = ::worker::wasm_bindgen, wasm_bindgen_futures = ::worker::wasm_bindgen_futures, js_sys = ::worker::js_sys)]
    pub async fn queue(
        event: worker_sys::MessageBatch,
        env: Env,
        ctx: worker_sys::Context,
    ) -> std::result::Result<JsValue, JsValue> {
        std::panic::AssertUnwindSafe(async move {
            if super::handle_queue(event, env, worker::Context::new(ctx))
                .await
                .is_err()
            {
                // Failing the invocation still retries the batch. The runtime
                // can retain the panic text, so keep binding errors out of it.
                panic!("queue handler failed");
            }
            Ok(JsValue::UNDEFINED)
        })
        .await
    }
}

// Keep malformed deliveries individually acknowledgeable in a mixed batch.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Delivery {
    Valid(Job),
    Malformed(serde::de::IgnoredAny),
}

#[test]
fn a_malformed_message_does_not_discard_its_batch() {
    let batch: Vec<Delivery> = serde_json::from_str(
        r#"[{"t":"recovery_copy","v":1,"pass":1},
            {"t":"recovery_copy","v":1,"pass":1,"cursor":7},
            {"t":"recovery_copy","v":1,"pass":1,"cursor":""}]"#,
    )
    .unwrap();
    assert!(matches!(batch.as_slice(), [
        Delivery::Malformed(_),
        Delivery::Malformed(_),
        Delivery::Valid(Job::RecoveryCopy { pass: UnixMs(1), cursor, .. }),
    ] if cursor.is_empty()));
}

async fn handle_queue(
    event: worker::worker_sys::MessageBatch,
    env: Env,
    ctx: Context,
) -> Result<()> {
    let started = velmora_bridge::ports::Clock::now(&env::WorkerClock);
    velmora_bridge::trace::log_alerts(|line| console_error!("alert: {line}"));
    velmora_bridge::trace::log_scrub_runs(|line| console_log!("scrub: {line}"));
    let bridge = match env::bridge(&env) {
        Ok(bridge) => bridge,
        Err(class) => {
            console_error!("config refused: {class}");
            // Every message is retried by the platform.
            return Err(worker::Error::RustError("config refused".into()));
        }
    };
    let sample = if metrics::bind(&env) {
        metrics::sample_binding(&env)
    } else {
        0
    };
    let queue = if sample > 0 {
        metrics::queue_name(|| event.queue().map(|name| name.as_string()))
    } else {
        String::new()
    };
    let batch = MessageBatch::<Delivery>::from(event);
    log_budget(&bridge);
    for msg in batch.messages()? {
        let Delivery::Valid(job) = msg.body() else {
            // A job only names an outbox row; the dispatcher re-drives it.
            console_error!("malformed job message dropped");
            msg.ack();
            continue;
        };
        let outcome = bridge
            .deliver_job(job, started, |job, wakes| {
                run_queue_job(&env, &ctx, &bridge, &queue, sample, job, wakes)
            })
            .await;
        match outcome {
            JobOutcome::Ack => msg.ack(),
            JobOutcome::Retry { delay_secs } => msg.retry_with_options(
                &QueueRetryOptionsBuilder::new()
                    .with_delay_seconds(delay_secs)
                    .build(),
            ),
        }
    }
    log_budget(&bridge);
    if let Some(line) = env::memory_line(&bridge) {
        console_log!("{line}");
    }
    Ok(())
}

async fn run_queue_job(
    env: &Env,
    ctx: &Context,
    bridge: &Rc<env::WorkerBridge>,
    queue: &str,
    sample: u32,
    job: Job,
    wakes: Option<Rc<velmora_bridge::jobs::VerifyWakes>>,
) -> JobOutcome {
    let grouped_post = wakes.is_some();
    let outcome = match &job {
        // Never through the catalogue. The next recovery copy pass
        // replaces a job dropped because it uses another version.
        Job::RecoveryCopy { v, pass, cursor } => {
            if *v == JOB_VERSION {
                recovery_copy(env, ctx, bridge, *pass, cursor).await
            } else {
                console_error!("recovery copy: a job of another version was dropped");
                JobOutcome::Ack
            }
        }
        _ => {
            let observation = job
                .extent()
                .and_then(|_| velmora_bridge::metrics::job_weight(sample))
                .map(|weight| (queue.to_owned(), weight));
            let post = matches!(
                job,
                Job::Extent {
                    stage: OutboxStage::Post,
                    ..
                } | Job::Wake {
                    stage: OutboxStage::Post,
                    ..
                }
            );
            let (b, j) = (Rc::clone(bridge), job.clone());
            queue_attempt::run_in_table(env::WorkerClock, post, observation, async move {
                b.run_attempt(&j, wakes.as_deref()).await
            })
            .await
        }
    };
    log_post_trace(&job, &outcome);
    let hint = plan_hint(env, bridge, &job, &outcome);
    if grouped_post {
        let limit = worker::Delay::from(std::time::Duration::from_secs(10));
        let _ = futures_util::future::select(Box::pin(hint), Box::pin(limit)).await;
    } else {
        hint.await;
    }
    outcome
}

fn log_budget(bridge: &env::WorkerBridge) {
    let now = velmora_bridge::ports::Clock::now(&bridge.clock);
    if let Some(line) = jobs::reap(&bridge.budget, env::isolate(), now) {
        console_error!("{line}");
    }
    if let Some(line) = jobs::watch_line(&bridge.budget, env::isolate(), now) {
        console_error!("{line}");
    }
    if let Some(line) = jobs::pressure_line(&bridge.budget, env::isolate(), now) {
        console_log!("{line}");
    }
}

fn copier<'a>(
    bridge: &'a env::WorkerBridge,
    remote: &'a velmora_bridge::remote::S3Remote<e2::FetchHttp>,
) -> Copier<
    'a,
    velmora_bridge::read_only::Guarded<r2::R2Blobs>,
    velmora_bridge::KekRing,
    env::WorkerClock,
    e2::FetchHttp,
> {
    Copier {
        safety: &bridge.safety,
        kek: &bridge.kek,
        clock: &bridge.clock,
        remote,
        maintenance: bridge.cfg.maintenance,
    }
}

async fn plan_hint(env: &Env, bridge: &env::WorkerBridge, job: &Job, outcome: &JobOutcome) {
    use velmora_bridge::copy::{posted, send_hint};
    if posted(job, outcome).is_none()
        || bridge.cfg.maintenance == velmora_bridge::config::Maintenance::Restore
        || !env::recovery_copy_on(env)
    {
        return;
    }
    let now = velmora_bridge::ports::Clock::now(&bridge.clock);
    if !send_hint(&bridge.safety, &bridge.jobs, job, outcome, now).await {
        console_error!("recovery copy: a hint was not sent");
    }
}

async fn recovery_copy(
    env: &Env,
    ctx: &Context,
    bridge: &env::WorkerBridge,
    pass: UnixMs,
    cursor: &str,
) -> JobOutcome {
    let remote = match env::recovery_store(env) {
        Ok(Some(remote)) => remote,
        Ok(None) => return JobOutcome::Ack,
        Err(_) if pass.0 == 0 => return JobOutcome::Ack,
        Err(class) => {
            console_error!("recovery copy: config refused: {class}");
            let log = recovery_log::Log::config_refused(
                pass,
                velmora_bridge::ports::Clock::now(&bridge.clock),
            );
            return record_copy_job(ctx, env, log, Default::default(), 1, JobOutcome::Ack);
        }
    };
    let (outcome, report) = copier(bridge, &remote)
        .run_job_report(&bridge.jobs, pass, cursor)
        .await;
    let at = velmora_bridge::ports::Clock::now(&bridge.clock);
    let (counts, why) = (report.counts.as_ref(), report.error);
    let retry = matches!(outcome, JobOutcome::Retry { .. });
    let held = pass.0 == 0 && retry && counts.is_none();
    if let Some(why) = why.filter(|_| !held) {
        console_error!(
            "recovery copy: pass={} retry={retry} stopped: {why:?}",
            pass.0
        );
    }
    match counts {
        Some(c) if c.clean() && c.source_unreadable == 0 && !retry => console_log!(
            "recovery copy: pass={} records={} bytes={} same={} copied={} young={} pending={} extra={} foreign={}",
            pass.0,
            c.records,
            c.bytes,
            c.same,
            c.copied,
            c.young,
            c.pending,
            c.extra,
            c.foreign
        ),
        Some(c) => console_error!(
            "recovery copy: pass={} retry={retry} records={} copied={} failed={} refused={} source_unreadable={} pending={} extra={} foreign={}",
            pass.0,
            c.records,
            c.copied,
            c.failed,
            c.refused,
            c.source_unreadable,
            c.pending,
            c.extra,
            c.foreign
        ),
        None => {}
    }
    if pass.0 == 0 {
        return outcome;
    }
    let log = recovery_log::Log {
        at,
        pass,
        destination: Some(remote.place()),
        first: remote
            .transport()
            .first_problem
            .get()
            .or_else(|| recovery_log::source_problem(&report)),
    };
    let problems = report.problems();
    record_copy_job(ctx, env, log, report, problems, outcome)
}

fn record_copy_job(
    ctx: &Context,
    env: &Env,
    log: recovery_log::Log,
    report: velmora_bridge::copy::JobReport,
    problems: u64,
    outcome: JobOutcome,
) -> JobOutcome {
    recovery_log::complete_job(outcome, || {
        ctx.wait_until(persist_copy_job(env.clone(), log, report, problems));
    })
}

async fn persist_copy_job(
    env: Env,
    log: recovery_log::Log,
    report: velmora_bridge::copy::JobReport,
    problems: u64,
) {
    let wrote = match catalog_sql::CatalogSql::from_env(&env) {
        Ok(db) => log.job(&db, &report, problems).await.is_ok(),
        Err(_) => false,
    };
    if !wrote {
        console_error!("recovery copy: job telemetry write failed");
    }
}

fn log_post_trace(job: &Job, outcome: &JobOutcome) {
    let Job::Extent {
        extent,
        stage: OutboxStage::Post,
        ..
    } = job
    else {
        return;
    };
    if let Some(trace) = velmora_bridge::trace::take(extent) {
        let outcome = match outcome {
            JobOutcome::Ack => "ack".to_string(),
            JobOutcome::Retry { delay_secs } => format!("retry {delay_secs}s"),
        };
        console_log!("post job: outcome={outcome} {trace}");
    }
}

pub(crate) fn unix_ms_from_u64(ms: u64) -> UnixMs {
    UnixMs(i64::try_from(ms).unwrap_or(i64::MAX))
}

pub(crate) fn unix_ms_from_f64(ms: f64) -> UnixMs {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "JS millisecond timestamps lie inside f64 exact integer range"
    )]
    let raw = ms as i64;
    UnixMs(raw)
}

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, ctx: ScheduleContext) {
    let scheduled = unix_ms_from_f64(event.schedule());
    if velmora_bridge::copy::pass_due(scheduled) {
        let env = env.clone();
        ctx.wait_until(async move {
            let ok = match catalog_sql::CatalogSql::from_env(&env) {
                Ok(db) => recovery_log::prune_tick(
                    &db,
                    scheduled,
                    velmora_bridge::ports::Clock::now(&env::WorkerClock),
                )
                .await
                .is_ok(),
                Err(_) => false,
            };
            if !ok {
                console_error!("recovery copy: telemetry prune failed");
            }
        });
    }
    let bridge = match env::bridge(&env) {
        Ok(bridge) => bridge,
        Err(class) => {
            console_error!("config refused: {class}");
            return;
        }
    };
    if !bridge.cfg.is_dev() {
        let env = env.clone();
        ctx.wait_until(async move {
            if usage::coverage_start(&env).await.is_err() {
                console_error!("tenant_usage_coverage_failed");
            }
        });
    }
    // Before the dispatcher and apart from it: the copy reads no
    // catalogue, so a dispatcher that fails or does not return cannot
    // keep a pass from starting.
    let copy_allowed = bridge.cfg.maintenance != velmora_bridge::config::Maintenance::Restore;
    match env::recovery_store(&env) {
        Ok(None) => {}
        Ok(Some(remote)) => {
            if copier(&bridge, &remote)
                .start_pass(&bridge.jobs, scheduled)
                .await
                .is_err()
            {
                console_error!("recovery copy: the pass was not started");
            }
            if copy_allowed {
                if let Some(pass) = recovery_audit::pass_at(scheduled) {
                    ctx.wait_until(recovery_audit::run(env.clone(), pass, remote));
                }
            }
        }
        Err(class) => {
            console_error!("recovery copy: config refused: {class}");
            if copy_allowed && velmora_bridge::copy::pass_due(scheduled) {
                let log = recovery_log::Log::config_refused(
                    scheduled,
                    velmora_bridge::ports::Clock::now(&bridge.clock),
                );
                ctx.wait_until(persist_copy_job(env.clone(), log, Default::default(), 1));
            }
        }
    }
    match bridge.dispatch().await {
        Ok(report) => {
            if let Some(line) = report.hot_ctl.as_ref().and_then(|ctl| ctl.log_line().ok()) {
                console_log!("{line}");
            }
            if report.rolled_back {
                console_error!(
                    "dispatch: the catalogue is behind its rollback stamp; writes are refused until a replay has ended"
                );
            }
            if report.write_fence {
                console_error!(
                    "dispatch: the write fence stands; writes are refused until it is lifted"
                );
            }
            if report.stamp_failed {
                console_error!("dispatch: the rollback stamp was not raised");
            }
            if report.redrive_failed {
                console_error!("dispatch: re-drive failed");
            }
            if report.mark_failed {
                console_error!(
                    "dispatch: the sent mark was not written; due rows are sent again next run"
                );
            }
            if report.evict_failed {
                console_error!("dispatch: hot-tier check failed");
            }
            if report.release_paused {
                if let Some(warning) = bridge.cfg.release_paused() {
                    console_error!("dispatch: {warning}");
                }
            }
            if !report.verify_escalated.is_empty() {
                console_error!(
                    "dispatch: a full read of a sampled extent failed; every extent is read in \
                     full on: {}",
                    report.verify_escalated.join(", ")
                );
            }
            if report.sweep_failed {
                console_error!("dispatch: the sweep of unpublished writes was not sent");
            }
            if report.pack_failed {
                console_error!("dispatch: packing article plans failed");
            }
            if report.recount_failed {
                console_error!("dispatch: the usage recount step failed");
            }
            match report.recount_drift {
                Some(0) => console_log!("dispatch: usage recount ended, no drift"),
                Some(n) => console_error!(
                    "alert: usage counters differ from the tables in {n} figures; see /_admin/ops-snapshot"
                ),
                None => {}
            }
            let resend_secs = velmora_bridge::jobs::RESEND_SECS;
            if report.resend_post_secs > resend_secs || report.resend_verify_secs > resend_secs {
                console_log!(
                    "dispatch: queues behind; a sent row is left alone for {} s (post), {} s (verify)",
                    report.resend_post_secs,
                    report.resend_verify_secs
                );
            }
        }
        Err(e) => console_error!("dispatch failed: {}", error_class(&e)),
    }
    if velmora_bridge::probe::probe_tick(scheduled) {
        match bridge.probe_providers().await {
            Ok(probed) => {
                for (id, outcome) in probed {
                    console_log!("provider probe: {id} {outcome}");
                }
            }
            Err(e) => console_error!("provider probe failed: {}", error_class(&e)),
        }
    }
}

#[cfg(test)]
mod request_log_wiring {
    const SOURCE: &str = include_str!("lib.rs");

    #[test]
    fn every_answer_is_finished_by_the_request_log() {
        let code = SOURCE
            .split("#[cfg(test)]\nmod request_log_wiring")
            .next()
            .unwrap();
        for direct in [
            "ingress::log_line",
            "settled_log_line(",
            "ingress::record(",
            "settled_record(",
        ] {
            assert!(!code.contains(direct), "{direct} bypasses request_log");
        }
        let calls: Vec<&str> = code
            .split("request_log::Answered {")
            .skip(1)
            .map(|call| {
                let (_, rest) = call.split_once("};").unwrap();
                rest.lines().find(|line| !line.trim().is_empty()).unwrap()
            })
            .collect();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(calls
            .iter()
            .all(|call| call.contains(".finish(") && call.contains("out.status_code()")));
        assert_eq!(
            calls
                .iter()
                .filter(|call| call.contains("&mut get"))
                .count(),
            1,
            "the handled request logs its own observation"
        );
        assert!(code.contains("let mut get = got.into_inner().unwrap_or_else(initial);"));
    }
}
