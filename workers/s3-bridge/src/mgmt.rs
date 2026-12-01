//! The management plane's side of `fetch`: a request that came in by the
//! named entrypoint `MgmtEntry` (`entry.mjs`) is answered here and never
//! reaches the S3 handler (`velmora_bridge::mgmt`).

use std::rc::Rc;

use velmora_bridge::entry::{Dispatch, ENTRY_HEADER};
use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig, Served, PRESIGN_SWITCH, SWITCH};
use velmora_bridge::{Catalog, Clock};
use worker::{console_error, console_log, Context, Env, Headers, Request, Response, Result};

/// What to do with the request, by its entry point
/// ([`Dispatch::of`]), read before anything else of the request; header
/// names arrive in lower case. A request without the marker (every S3
/// request) costs one lookup.
pub fn dispatch(req: &Request) -> Dispatch {
    if !req.headers().has(ENTRY_HEADER).unwrap_or(false) {
        return Dispatch::S3;
    }
    let headers: Vec<(String, String)> = req.headers().entries().collect();
    Dispatch::of(&headers)
}

/// Serves a request of the management entry point, from the switch to
/// the answer, with one log line that names the route template, the
/// status, the code and the request id: never a header, a path id, a
/// token or a digest.
pub async fn fetch(req: Request, env: &Env, ctx: &Context, request_id: &str) -> Result<Response> {
    let served = serve(req, env, ctx).await;
    console_log!("{}", served.log_line(request_id));
    response(&served.answer, request_id)
}

async fn serve(req: Request, env: &Env, ctx: &Context) -> Served {
    let unrouted = |answer: Answer| Served {
        answer,
        route: "-".to_string(),
    };
    // No I/O. The switch is a var. The token digests are a deployment
    // constraint: set as Worker secrets (`wrangler secret put`), never in
    // `[vars]`, which no `wrangler.toml` table does (a test checks).
    // `env.secret` cannot enforce it: a var of the same name is the same
    // string binding. A refused value names its variable only.
    let switch = crate::env::lookup(env, SWITCH);
    let secret = |name: &str| env.secret(name).ok().map(|s| s.to_string());
    let config = match MgmtConfig::from_parts(switch, secret) {
        Ok(config) => config,
        Err(var) => {
            console_error!("mgmt config refused: {var}");
            return unrouted(gate::misconfigured());
        }
    };
    if matches!(config, MgmtConfig::Off) {
        return unrouted(gate::off());
    }
    let bridge = match crate::env::bridge(env) {
        Ok(bridge) => bridge,
        Err(class) => {
            console_error!("config refused: {class}");
            return unrouted(gate::misconfigured());
        }
    };
    let incoming = match crate::http::to_s3_request(req) {
        Ok(incoming) => incoming,
        Err(e) if e.status() < 500 => {
            return unrouted(Answer::refused(
                velmora_bridge::mgmt::contract::Code::BadRequest,
            ))
        }
        Err(_) => return unrouted(gate::misconfigured()),
    };
    let meter = match crate::usage::UsageMeter::from_env(env, bridge.cfg.is_dev()) {
        Ok(meter) => meter,
        Err(var) => {
            console_error!("invalid management configuration: {var}");
            return unrouted(gate::misconfigured());
        }
    };
    let plane = gate::Plane {
        meter: Some(&meter),
        catalog: &bridge.catalog,
        safety: &bridge.safety,
        maintenance: bridge.cfg.maintenance,
        presign: gate::presign_enabled(
            env.var(PRESIGN_SWITCH)
                .ok()
                .map(|v| v.to_string())
                .as_deref(),
        )
        .then_some(&bridge.cfg),
    };
    gate::serve(
        &plane,
        &config,
        incoming.req,
        bridge.clock.now(),
        &bridge.kek,
        |event| console_error!("{event}"),
        |limit| {
            let bridge = Rc::clone(&bridge);
            ctx.wait_until(async move {
                if bridge.catalog.idem_sweep(limit).await.is_err() {
                    console_error!("mgmt_idem_sweep_failed");
                }
            });
        },
    )
    .await
}

/// The answer as a response: JSON, never stored by a cache.
fn response(answer: &Answer, request_id: &str) -> Result<Response> {
    let headers = Headers::new();
    headers.set(
        "content-type",
        velmora_bridge::mgmt::contract::headers::JSON,
    )?;
    headers.set("cache-control", "no-store")?;
    headers.set("x-request-id", request_id)?;
    if let Some(secs) = answer.retry_after {
        headers.set("retry-after", &secs.to_string())?;
    }
    if let Some(allow) = &answer.allow {
        headers.set("allow", allow)?;
    }
    if answer.status == 401 {
        headers.set("www-authenticate", "Bearer")?;
    }
    let response = if answer.status == 204 {
        Response::empty()?
    } else {
        Response::from_bytes(answer.body.clone())?
    };
    Ok(response.with_status(answer.status).with_headers(headers))
}
