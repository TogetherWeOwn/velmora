//! A large GET served in sub-ranges (`velmora_bridge::fanout`), over the
//! Worker's service binding to itself (`SELF`).
//!
//! The front invocation holds the client's response: a
//! `FixedLengthStream` of the whole body's length. Each sub-range is a
//! request through `SELF`, handled by another invocation of this Worker
//! with its own CPU limit, and its body is moved into the client's stream
//! as runtime-owned chunks, with backpressure and without copying into Wasm. The
//! declared length makes a download that stops early fail at the client:
//! a stream that is aborted, or closed short, is not a complete response.
//!
//! A sub-request carries the token and nothing else. A request through
//! the binding has no edge headers; `fanout::admit` refuses one that has.

use std::time::Duration;

use velmora_bridge::fanout::{
    FanoutError, SubPipe, SubRequest, SubResponse, INTERNAL_TARGET, TOKEN_HEADER,
};
use velmora_bridge::ingress::IngressError;
use velmora_bridge::metrics::{Fault, GetFailureStage as Stage, GetObservation};
use velmora_bridge::{RespBody, S3Response};
use worker::js_sys::{BigInt, Function, Object, Promise, Reflect, Uint8Array};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::{console_error, Context, EncodeBody, Env, Headers, Response, ResponseBody};

/// The binding of this Worker to itself.
const BINDING: &str = "SELF";
/// The host of a sub-request's URL. Never resolved: the binding delivers
/// the request to this Worker whatever it says.
const ORIGIN: &str = "https://fanout.invalid";

fn key(name: &str) -> JsValue {
    JsValue::from_str(name)
}

/// `target.name(args...)`, awaited if it returns a promise.
async fn call(target: &JsValue, name: &str, args: &[&JsValue]) -> Result<JsValue, JsValue> {
    let f: Function = Reflect::get(target, &key(name))?.dyn_into()?;
    let out = match args {
        [] => f.call0(target)?,
        [a] => f.call1(target, a)?,
        [a, b] => f.call2(target, a, b)?,
        _ => return Err(JsValue::NULL),
    };
    match out.dyn_into::<Promise>() {
        Ok(promise) => JsFuture::from(promise).await,
        Err(value) => Ok(value),
    }
}

/// The service binding and the client's stream.
pub struct SelfPipe {
    binding: JsValue,
    writable: JsValue,
    download: Option<crate::metrics::Download>,
    last_part: std::cell::Cell<Option<u64>>,
}

impl SelfPipe {
    /// The pipe and the readable end the client's response is made of.
    /// Without the binding (`NoBinding`) or the stream (`PipeSetup`) there
    /// is none (fail closed); the name is for the request log.
    fn new(
        env: &Env,
        len: u64,
        download: Option<crate::metrics::Download>,
    ) -> Result<(SelfPipe, worker::web_sys::ReadableStream), &'static str> {
        let binding = Reflect::get(env.as_ref(), &key(BINDING)).map_err(|_| "NoBinding")?;
        let fetch = Reflect::get(&binding, &key("fetch")).map_err(|_| "NoBinding")?;
        if !fetch.is_function() {
            return Err("NoBinding");
        }
        let fixed = worker::worker_sys::FixedLengthStream::new_big_int(BigInt::from(len))
            .map_err(|_| "PipeSetup")?;
        let writable = fixed.writable().into();
        Ok((
            SelfPipe {
                binding,
                writable,
                download,
                last_part: std::cell::Cell::new(None),
            },
            fixed.readable(),
        ))
    }
}

#[worker::wasm_bindgen::prelude::wasm_bindgen(
    wasm_bindgen = worker::wasm_bindgen,
    inline_js = "export async function pipeMetered(body, writable, record, perChunk) {
  const reader = body.getReader({mode: 'byob'});
  let writer;
  let total = 0;
  try {
    writer = writable.getWriter();
    const cap = 64 * 1024;
    let view = new Uint8Array(cap);
    for (;;) {
      const {value, done} = await reader.readAtLeast(cap, view);
      if (value?.byteLength) {
        const bytes = value.byteLength;
        await writer.write(value);
        if (perChunk) record(bytes);
        else total += bytes;
      }
      if (done) return;
      view = new Uint8Array(value.buffer);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
    writer?.releaseLock();
    if (!perChunk && total) record(total);
  }
}"
)]
extern "C" {
    /// Forward bounded runtime-owned buffers and count only accepted writes.
    /// Tenant usage retains its per-chunk accounting clock. Analytics-only
    /// bytes are reported once per child, including accepted partial bytes.
    #[wasm_bindgen(catch, js_name = pipeMetered)]
    fn pipe_metered(
        body: &JsValue,
        writable: &JsValue,
        record: &Function,
        per_chunk: bool,
    ) -> Result<Promise, JsValue>;
}

impl SubPipe for SelfPipe {
    /// The sub-response's `ReadableStream`, or `null`.
    type Body = JsValue;

    async fn open(&self, sub: &SubRequest) -> Result<SubResponse<JsValue>, FanoutError> {
        let transport = |_| FanoutError::Transport;
        let headers = Object::new();
        Reflect::set(&headers, &key(TOKEN_HEADER), &key(&sub.token)).map_err(transport)?;
        let init = Object::new();
        Reflect::set(&init, &key("method"), &key("GET")).map_err(transport)?;
        Reflect::set(&init, &key("headers"), &headers).map_err(transport)?;
        let url = key(&format!("{ORIGIN}{INTERNAL_TARGET}"));
        if let Some(download) = &self.download {
            if self.last_part.replace(Some(sub.index)) == Some(sub.index) {
                download.retry_part();
            }
        }
        let resp = call(&self.binding, "fetch", &[&url, &init])
            .await
            .map_err(transport)?;
        let status = Reflect::get(&resp, &key("status"))
            .ok()
            .and_then(|s| s.as_f64())
            .filter(|s| (100.0..1000.0).contains(s))
            .ok_or(FanoutError::Transport)? as u16;
        let headers = Reflect::get(&resp, &key("headers")).map_err(transport)?;
        let length = call(&headers, "get", &[&key("content-length")])
            .await
            .ok()
            .and_then(|v| v.as_string())
            .and_then(|v| v.parse::<u64>().ok());
        let body = Reflect::get(&resp, &key("body")).map_err(transport)?;
        let no_retry = status == 503
            && call(
                &headers,
                "get",
                &[&key(velmora_bridge::fanout::NO_RETRY_HEADER)],
            )
            .await
            .ok()
            .and_then(|v| v.as_string())
            .as_deref()
                == Some("1");
        Ok(SubResponse {
            status,
            length,
            no_retry,
            body,
        })
    }

    /// The runtime moves the bytes. The sub-response has a declared
    /// length, so a body that ends early is an error here, and an error
    /// aborts the client's stream.
    async fn pipe(&self, body: JsValue) -> Result<(), FanoutError> {
        if let Some(download) = &self.download {
            let count = |bytes: u32| download.bytes(u64::from(bytes));
            let record = worker::wasm_bindgen::closure::ScopedClosure::borrow(&count);
            let done = pipe_metered(
                &body,
                &self.writable,
                record.as_ref().unchecked_ref(),
                download.meters_tenant(),
            )
            .map_err(|_| FanoutError::Pipe)?;
            return JsFuture::from(done)
                .await
                .map(|_| ())
                .map_err(|_| FanoutError::Pipe);
        }
        let options = Object::new();
        Reflect::set(&options, &key("preventClose"), &JsValue::TRUE)
            .map_err(|_| FanoutError::Pipe)?;
        call(&body, "pipeTo", &[&self.writable, &options])
            .await
            .map(|_| ())
            .map_err(|_| FanoutError::Pipe)
    }

    async fn refusal(&self, body: JsValue, cap: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let Ok(reader) = call(&body, "getReader", &[]).await else {
            return out;
        };
        while out.len() < cap {
            let Ok(step) = call(&reader, "read", &[]).await else {
                break;
            };
            let done = Reflect::get(&step, &key("done"))
                .map(|d| d.is_truthy())
                .unwrap_or(true);
            let Ok(chunk) =
                Reflect::get(&step, &key("value")).and_then(|v| v.dyn_into::<Uint8Array>())
            else {
                break;
            };
            let take = (cap - out.len()).min(chunk.length() as usize);
            out.extend_from_slice(&chunk.subarray(0, take as u32).to_vec());
            if done {
                break;
            }
        }
        let _ = call(&reader, "cancel", &[]).await;
        out
    }

    async fn discard(&self, body: JsValue) {
        if !body.is_null() && !body.is_undefined() {
            let _ = call(&body, "cancel", &[]).await;
        }
    }

    async fn sleep(&self, ms: u32) {
        worker::Delay::from(Duration::from_millis(u64::from(ms))).await;
    }

    /// Fails if fewer bytes were written than the response declared.
    async fn close(&self) -> Result<(), FanoutError> {
        call(&self.writable, "close", &[])
            .await
            .map(|_| ())
            .map_err(|_| FanoutError::Pipe)
    }

    async fn abort(&self) {
        let _ = call(&self.writable, "abort", &[&key("sub-range failed")]).await;
    }
}

fn error_class(e: FanoutError) -> &'static str {
    match e {
        FanoutError::Mint => "mint",
        FanoutError::Transport => "transport",
        FanoutError::Status(_) => "status",
        FanoutError::Length => "length",
        FanoutError::Pipe => "pipe",
    }
}

fn carry_cors_on_error(
    mut error: S3Response,
    original: &[(String, String)],
    enabled: bool,
) -> S3Response {
    if enabled {
        // Only copy decorations from the original CORS GET. The error
        // supplies its own entity headers and retry instructions.
        let names = [
            "vary",
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "access-control-expose-headers",
        ];
        error.headers.extend(
            original
                .iter()
                .filter(|(name, _)| {
                    names
                        .iter()
                        .any(|allowed| name.eq_ignore_ascii_case(allowed))
                })
                .cloned(),
        );
    }
    error
}

/// The client's response, its status and, for an error document, its S3
/// error code (the request record's `errorClass`). Any body but one in sub-ranges
/// is converted as it is. For a body in sub-ranges the
/// first sub-range is opened before the status line is sent: an object
/// that cannot be read is an error response, not a `200` that breaks.
/// The rest is piped under `waitUntil`, in order; a failure aborts the
/// stream.
pub async fn respond(
    env: &Env,
    ctx: &Context,
    resp: S3Response,
    request_id: &str,
    observed: &mut GetObservation,
    bucket_cors_enabled: bool,
    download: Option<crate::metrics::Download>,
) -> (u16, Response, Option<String>) {
    let (status, headers) = (resp.status, resp.headers);
    let fan = match resp.body {
        RespBody::Fanout(fan) => fan,
        body => {
            let resp = S3Response {
                status,
                headers,
                body,
            };
            let code = resp.error_code().map(str::to_owned);
            return (
                status,
                crate::http::to_metered_response(resp, download),
                code,
            );
        }
    };
    // `resp` came with its request ID; a refusal made here gets it too.
    let refuse = |resp: S3Response| {
        let resp = carry_cors_on_error(resp, &headers, bucket_cors_enabled);
        let code = resp.error_code().map(str::to_owned);
        (
            resp.status,
            crate::http::to_response(resp.with_request_id(request_id)),
            code,
        )
    };
    let (pipe, readable) = match SelfPipe::new(env, fan.len(), download) {
        Ok(made) => made,
        Err(cause) => {
            observed.mark_fault(Stage::SubrangeTransport, Fault::named(cause));
            console_error!("fanout: no service binding or stream");
            return refuse(IngressError::Internal.response());
        }
    };
    let first = match fan
        .open_first_observed(&pipe, || IngressError::Internal.response(), observed)
        .await
    {
        Ok(first) => first,
        Err(resp) => {
            console_error!("fanout: first sub-range refused, status {}", resp.status);
            return refuse(resp);
        }
    };
    let built = (|| -> worker::Result<Response> {
        let out = Headers::new();
        for (name, value) in &headers {
            out.append(name, value)?;
        }
        // `manual`, as for every other body (`crate::http`): the bytes
        // are final, and an object's stored `content-encoding` must not
        // make the runtime encode them again.
        Ok(Response::from_body(ResponseBody::Stream(readable))?
            .with_status(status)
            .with_headers(out)
            .with_encode_body(EncodeBody::Manual))
    })();
    let Ok(resp) = built else {
        observed.mark_fault(Stage::Other, Fault::named("ResponseBuild"));
        pipe.discard(first).await;
        pipe.abort().await;
        return refuse(IngressError::Internal.response());
    };
    ctx.wait_until(async move {
        if let Err(e) = fan.pump(&pipe, first).await {
            match e {
                FanoutError::Status(s) => {
                    console_error!("fanout: download aborted (status {s})")
                }
                e => console_error!("fanout: download aborted ({})", error_class(e)),
            }
        }
    });
    (status, resp, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_errors_preserve_cors_and_vary_but_not_object_headers() {
        let decoration = [
            ("Access-Control-Allow-Origin", "https://app.example.test"),
            ("access-control-allow-credentials", "true"),
            ("access-control-expose-headers", "ETag"),
            ("Vary", "Accept-Encoding, Origin"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()));
        let mut original = decoration.to_vec();
        original.extend(
            [
                ("content-type", "video/mp4"),
                ("content-length", "4194304"),
                ("content-encoding", "gzip"),
                ("etag", "\"object-etag\""),
                ("cache-control", "public"),
                ("access-control-not-a-response-header", "ignore"),
            ]
            .map(|(n, v)| (n.to_owned(), v.to_owned())),
        );
        for status in [500, 503] {
            let error = || S3Response::error(status, "Error", "Could not read the object.");
            let baseline = error().headers;
            let enabled = carry_cors_on_error(error(), &original, true);
            assert_eq!(enabled.status, status);
            assert_eq!(
                enabled.headers,
                [baseline.as_slice(), decoration.as_slice()].concat()
            );
            assert_eq!(
                carry_cors_on_error(error(), &original, false).headers,
                baseline
            );
        }
    }
}
