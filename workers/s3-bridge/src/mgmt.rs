//! The management plane's side of `fetch`: a request that came in by the
//! named entrypoint `MgmtEntry` (`entry.mjs`) is answered here and never
//! reaches the S3 handler (`velmora_bridge::mgmt`).

use velmora_bridge::mgmt::gate::{self, Answer, MgmtConfig, Served};
use worker::{console_error, console_log, Env, Headers, Request, Response, Result};

/// Whether the request came in by the management entry point: exactly
/// one marker that names it, and no header the edge adds. Read before
/// anything else of the request; header names arrive in lower case. A
/// request without the marker (every S3 request) costs one lookup.
pub fn marked(req: &Request) -> bool {
    if !req
        .headers()
        .has(velmora_bridge::entry::ENTRY_HEADER)
        .unwrap_or(false)
    {
        return false;
    }
    let headers: Vec<(String, String)> = req.headers().entries().collect();
    velmora_bridge::entry::Entry::of(&headers) == velmora_bridge::entry::Entry::Mgmt
}

/// Serves a request of the management entry point, from the switch to
/// the answer, with one log line that names the route template, the
/// status, the code and the request id: never a header, a path id, a
/// token or a digest.
pub async fn fetch(req: Request, env: &Env, request_id: &str) -> Result<Response> {
    let served = serve(req, env).await;
    console_log!("{}", served.log_line(request_id));
    response(&served.answer, request_id)
}

async fn serve(req: Request, env: &Env) -> Served {
    let unrouted = |answer: Answer| Served {
        answer,
        route: "-".to_string(),
    };
    // Vars and secrets: no I/O. A refused value names its variable only.
    let config = match MgmtConfig::from_vars(|name| crate::env::lookup(env, name)) {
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
    gate::serve(&bridge.catalog, &config, incoming.req).await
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
    if answer.status == 401 {
        headers.set("www-authenticate", "Bearer")?;
    }
    Ok(Response::from_bytes(answer.body.clone())?
        .with_status(answer.status)
        .with_headers(headers))
}
