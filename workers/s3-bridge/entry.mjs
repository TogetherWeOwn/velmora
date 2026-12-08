// Entry module of the velmora-s3 Worker (wrangler.toml `main`).
//
// The Rust Worker that worker-build generates (build/index.js) is used as
// it is. This module adds what Rust cannot declare: a second, named
// entrypoint for the WebDAV gateway.
//
// - `default`: every request from the Internet, and the Worker's binding
//   to itself (SELF), comes in here. It deletes the entry marker header,
//   so no client can claim another entry point, and hands the request to
//   the Rust Worker unchanged otherwise. A request without the header
//   (every honest one) is passed on as the very same object, so nothing
//   the runtime attached to it (`request.cf`) is lost.
// - `DavEntry`: has no route, no custom domain and no workers.dev URL; it
//   is reached only through a service binding that names it
//   (`entrypoint = "DavEntry"`), which only the WebDAV gateway has. It
//   sets the marker to `webdav`.
// - `MgmtEntry`: the management plane (`/v1`), the same way: no route, no
//   custom domain, no workers.dev URL, reached only through a service
//   binding that names it (`entrypoint = "MgmtEntry"`). It sets the marker
//   to `mgmt`; the Rust Worker then answers the request with the
//   management plane and never with the S3 handler. The plane is off
//   until `MGMT_ENTRY = "on"`.
//
// The Rust side (crates/velmora-bridge/src/entry.rs) admits app passwords
// only with the WebDAV marker, S3 keys only without a marker and no key
// with the management marker, and counts a marker only on a request that
// carries no header the edge adds.
//
// This module exports entrypoints and the Rust Worker's classes only: the
// runtime takes every export of the main module for an entrypoint (a
// constant here stops the Worker from starting).

import { WorkerEntrypoint } from "cloudflare:workers";
import Bridge from "./build/index.js";
import { marked, MGMT, WEBDAV } from "./entry-marker.mjs";

// Durable Object classes and the other named exports of the Rust Worker.
export * from "./build/index.js";

// A throw from the Rust Worker (a trap, or an error its fetch handler
// returned) would reach the client as the runtime's error page, with no
// request ID to quote. It is answered as S3 answers, with the ray ID as
// `x-amz-request-id` and `<RequestId>`, and logged under that ID as the
// Rust request record is (src/request_log.rs). Nothing is read from the
// thrown value, the target or a header other than `cf-ray`.
async function answered(request, env, fetch) {
  const started = Date.now();
  try {
    return await fetch();
  } catch {
    const ray = request.headers.get("cf-ray") ?? "";
    const id = /^[0-9a-f]{16}$/.test(ray)
      ? ray
      : `${Date.now().toString(16).padStart(11, "0")}${crypto.getRandomValues(new Uint32Array(1))[0].toString(16).padStart(8, "0")}-local`;
    const colo = request.cf?.colo;
    const body =
      request.method === "HEAD"
        ? null
        : `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>InternalError</Code><Message>We encountered an internal error. Please try again.</Message><RequestId>${id}</RequestId><HostId>${id}</HostId></Error>`;
    // An object, so Workers Logs indexes its fields.
    console.log({
      msg: "req",
      requestId: id,
      cfRay:
        id === ray
          ? /^[A-Z]{3}$/.test(colo ?? "")
            ? `${id}-${colo}`
            : id
          : null,
      op: "unrouted",
      method: /^[A-Z]{1,16}$/.test(request.method) ? request.method : "-",
      bucketHash: null,
      status: 500,
      durationMs: Math.max(0, Date.now() - started),
      bytesIn: Number(/^\d{1,15}$/.exec(request.headers.get("content-length") ?? "")?.[0] ?? 0),
      bytesOut: body === null ? 0 : new TextEncoder().encode(body).length,
      errorClass: "thrown",
      stage: "other",
      err: "Thrown",
      code: "-",
    });
    // Same req.error.v1 schema as the Rust response path. No request
    // target, identifiers or thrown values go into Analytics Engine.
    try {
      const method = ["GET", "HEAD", "PUT", "POST", "DELETE", "OPTIONS"].includes(request.method)
        ? request.method
        : "other";
      env.METRICS?.writeDataPoint({
        indexes: ["req.error.v1"],
        blobs: [
          "req.error.v1", method, "unrouted", "unrouted",
          /^[a-z0-9]{3,4}$/i.test(colo ?? "") ? colo.toUpperCase() : "-",
          "other", "InternalError", "Thrown", "-", "unattributed",
        ],
        doubles: [500],
      });
    } catch {
      // Analytics is best effort, including when a binding is unavailable.
    }
    return new Response(body, {
      status: 500,
      headers: {
        "content-type": "application/xml",
        "cache-control": "no-store",
        "x-amz-request-id": id,
        "x-amz-id-2": id,
      },
    });
  }
}

// workerd's clock reads 0 outside a request, so the isolate's age counts from
// its first default-entry request, not from module load.
let isolateStarted;
let served = 0;

// A read's answer says how long this Worker held it and whether this isolate
// had just started, so a caller can tell storage time from time before it.
// `entry` runs from this entrypoint to the response headers, the Rust
// handler's own clock included.
function timed(response, started, first) {
  if (!(response instanceof Response) || !response.ok) return response;
  const now = Date.now();
  const value = `entry;dur=${Math.max(0, now - started)}, isolate;desc="${first ? "new" : "warm"}", age;dur=${Math.max(0, now - isolateStarted)}`;
  try {
    response.headers.append("server-timing", value);
    return response;
  } catch {
    // Headers of a response that came from a fetch are immutable.
    const copy = new Response(response.body, response);
    copy.headers.append("server-timing", value);
    return copy;
  }
}

export default class extends WorkerEntrypoint {
  fetch(request) {
    const first = served++ === 0;
    const started = Date.now();
    isolateStarted ??= started;
    return answered(request, this.env, () =>
      new Bridge(this.ctx, this.env).fetch(marked(request, null)),
    ).then((response) => timed(response, started, first));
  }

  queue(batch) {
    return new Bridge(this.ctx, this.env).queue(batch);
  }

  scheduled(controller) {
    return new Bridge(this.ctx, this.env).scheduled(controller);
  }
}

export class DavEntry extends WorkerEntrypoint {
  fetch(request) {
    return new Bridge(this.ctx, this.env).fetch(marked(request, WEBDAV));
  }
}

export class MgmtEntry extends WorkerEntrypoint {
  fetch(request) {
    return new Bridge(this.ctx, this.env).fetch(marked(request, MGMT));
  }
}
