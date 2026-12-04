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
use worker::js_sys::{BigInt, Object, Promise, Reflect, Uint8Array};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::web_sys::AbortSignal;
use worker::{console_error, Context, EncodeBody, Env, Headers, Response, ResponseBody};

/// The binding of this Worker to itself.
const BINDING: &str = "SELF";
/// The host of a sub-request's URL. Never resolved: the binding delivers
/// the request to this Worker whatever it says.
const ORIGIN: &str = "https://fanout.invalid";

fn key(name: &str) -> JsValue {
    JsValue::from_str(name)
}

/// The service binding and the client's stream.
pub struct SelfPipe {
    binding: JsValue,
    output: FanoutOutput,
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
        client_signal: &AbortSignal,
        download: Option<crate::metrics::Download>,
    ) -> Result<(SelfPipe, worker::web_sys::ReadableStream), &'static str> {
        let binding = Reflect::get(env.as_ref(), &key(BINDING)).map_err(|_| "NoBinding")?;
        let fetch = Reflect::get(&binding, &key("fetch")).map_err(|_| "NoBinding")?;
        if !fetch.is_function() {
            return Err("NoBinding");
        }
        let fixed = worker::worker_sys::FixedLengthStream::new_big_int(BigInt::from(len))
            .map_err(|_| "PipeSetup")?;
        let output =
            FanoutOutput::new(fixed.writable().as_ref(), client_signal).map_err(|_| "PipeSetup")?;
        Ok((
            SelfPipe {
                binding,
                output,
                download,
                last_part: std::cell::Cell::new(None),
            },
            fixed.readable(),
        ))
    }
}

#[worker::wasm_bindgen::prelude::wasm_bindgen(
    wasm_bindgen = worker::wasm_bindgen,
    inline_js = r#"
async function cancelBody(body) {
  await body?.cancel().catch(() => {});
}

export class FanoutOutput {
  constructor(writable, clientSignal) {
    this.writer = writable.getWriter();
    this.controller = new AbortController();
    this.unread = new Set();
    // Workerd can leave writer.closed pending on disconnect while the
    // writer is idle, for example when a child is waiting on R2.
    const disconnect = () => { void this.abort(); };
    const detach = () => clientSignal.removeEventListener('abort', disconnect);
    this.writer.closed.then(detach, () => {
      detach();
      this.cancelInputs();
    });
    clientSignal.addEventListener('abort', disconnect, {once: true});
    if (clientSignal.aborted) disconnect();
  }

  cancelInputs() {
    this.controller.abort();
    for (const body of this.unread) void cancelBody(body);
    this.unread.clear();
  }

  async fetch(binding, url, init) {
    const {signal} = this.controller;
    signal.throwIfAborted();
    let stop;
    const stopped = new Promise((_, reject) => {
      stop = () => reject(signal.reason);
      signal.addEventListener('abort', stop, {once: true});
    });
    const request = async () => {
      const response = await binding.fetch(url, {...init, signal});
      // Fetch may resolve after cancellation even when the signal was passed.
      const body = response.body;
      if (signal.aborted) {
        void cancelBody(body);
        signal.throwIfAborted();
      }
      if (body) this.unread.add(body);
      return response;
    };
    try {
      return await Promise.race([request(), stopped]);
    } finally {
      signal.removeEventListener('abort', stop);
    }
  }

  take(body) {
    this.unread.delete(body);
  }

  async pipe(body, length, record, perChunk) {
    const {signal} = this.controller;
    signal.throwIfAborted();
    const reader = body.getReader({mode: 'byob'});
    this.take(body);
    const stop = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener('abort', stop, {once: true});
    let total = 0;
    try {
      const cap = 64 * 1024;
      let view = new Uint8Array(cap);
      for (;;) {
        const {value, done} = await reader.readAtLeast(cap, view);
        signal.throwIfAborted();
        if (value?.byteLength) {
          const bytes = value.byteLength;
          if (bytes > length - total) throw new Error('long sub-range');
          await this.writer.write(value);
          total += bytes;
          if (perChunk) record(bytes);
        }
        if (done) {
          if (total !== length) throw new Error('short sub-range');
          return;
        }
        view = new Uint8Array(value.buffer);
      }
    } catch (error) {
      stop();
      throw error;
    } finally {
      signal.removeEventListener('abort', stop);
      reader.releaseLock();
      if (!perChunk && total) record?.(total);
    }
  }

  async discard(body) {
    this.take(body);
    await cancelBody(body);
  }

  async refusal(body, cap) {
    const {signal} = this.controller;
    signal.throwIfAborted();
    const reader = body.getReader();
    this.take(body);
    const stop = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener('abort', stop, {once: true});
    const bytes = new Uint8Array(cap);
    let total = 0;
    try {
      while (total < cap) {
        const {value, done} = await reader.read();
        if (done) break;
        const chunk = value.subarray(0, cap - total);
        bytes.set(chunk, total);
        total += chunk.byteLength;
      }
    } catch {
      // Keep any of the error document already read.
    } finally {
      signal.removeEventListener('abort', stop);
      stop();
      reader.releaseLock();
    }
    return bytes.subarray(0, total);
  }

  async close() {
    await this.writer.close();
  }

  async abort() {
    this.cancelInputs();
    await this.writer.abort('sub-range failed').catch(() => {});
  }
}
"#
)]
extern "C" {
    type FanoutOutput;

    #[wasm_bindgen(constructor, catch)]
    fn new(writable: &JsValue, client_signal: &AbortSignal) -> Result<FanoutOutput, JsValue>;

    #[wasm_bindgen(method)]
    fn fetch(this: &FanoutOutput, binding: &JsValue, url: &JsValue, init: &Object) -> Promise;

    #[wasm_bindgen(method, js_name = pipe)]
    fn pipe_body(
        this: &FanoutOutput,
        body: &JsValue,
        length: u32,
        record: &JsValue,
        per_chunk: bool,
    ) -> Promise;

    #[wasm_bindgen(method)]
    fn discard(this: &FanoutOutput, body: &JsValue) -> Promise;

    #[wasm_bindgen(method)]
    fn refusal(this: &FanoutOutput, body: &JsValue, cap: usize) -> Promise;

    #[wasm_bindgen(method)]
    fn close(this: &FanoutOutput) -> Promise;

    #[wasm_bindgen(method)]
    fn abort(this: &FanoutOutput) -> Promise;
}

impl SubPipe for SelfPipe {
    /// The sub-response's stream and its declared length.
    type Body = (JsValue, Option<u64>);

    async fn open(&self, sub: &SubRequest) -> Result<SubResponse<Self::Body>, FanoutError> {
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
        let resp = JsFuture::from(self.output.fetch(&self.binding, &url, &init))
            .await
            .and_then(|value| value.dyn_into::<worker::web_sys::Response>())
            .map_err(transport)?;
        let status = resp.status();
        let headers = resp.headers();
        let length = headers
            .get("content-length")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok());
        let no_retry = status == 503
            && headers
                .get(velmora_bridge::fanout::NO_RETRY_HEADER)
                .ok()
                .flatten()
                .as_deref()
                == Some("1");
        Ok(SubResponse {
            status,
            length,
            no_retry,
            body: (resp.body().map_or(JsValue::NULL, Into::into), length),
        })
    }

    /// Forward bounded runtime-owned buffers. Count only accepted
    /// writes, with per-chunk accounting for tenant usage.
    async fn pipe(&self, (body, length): Self::Body) -> Result<(), FanoutError> {
        let length = length
            .and_then(|length| u32::try_from(length).ok())
            .ok_or(FanoutError::Length)?;
        let count = |bytes: u32| {
            if let Some(download) = &self.download {
                download.bytes(u64::from(bytes));
            }
        };
        let record = worker::wasm_bindgen::closure::ScopedClosure::borrow(&count);
        let done = self.output.pipe_body(
            &body,
            length,
            record.as_ref(),
            self.download.as_ref().is_some_and(|d| d.meters_tenant()),
        );
        JsFuture::from(done)
            .await
            .map(|_| ())
            .map_err(|_| FanoutError::Pipe)
    }

    async fn refusal(&self, (body, _): Self::Body, cap: usize) -> Vec<u8> {
        JsFuture::from(self.output.refusal(&body, cap))
            .await
            .map(|bytes| Uint8Array::from(bytes).to_vec())
            .unwrap_or_default()
    }

    async fn discard(&self, (body, _): Self::Body) {
        let _ = JsFuture::from(self.output.discard(&body)).await;
    }

    async fn sleep(&self, ms: u32) {
        worker::Delay::from(Duration::from_millis(u64::from(ms))).await;
    }

    /// Fails if fewer bytes were written than the response declared.
    async fn close(&self) -> Result<(), FanoutError> {
        JsFuture::from(self.output.close())
            .await
            .map(|_| ())
            .map_err(|_| FanoutError::Pipe)
    }

    async fn abort(&self) {
        let _ = JsFuture::from(self.output.abort()).await;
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
#[allow(clippy::too_many_arguments)]
pub async fn respond(
    env: &Env,
    ctx: &Context,
    resp: S3Response,
    request_id: &str,
    observed: &mut GetObservation,
    bucket_cors_enabled: bool,
    client_signal: &AbortSignal,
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
    let (pipe, readable) = match SelfPipe::new(env, fan.len(), client_signal, download) {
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
            pipe.abort().await;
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
