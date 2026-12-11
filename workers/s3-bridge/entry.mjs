// - `DavEntry`: has no route, no custom domain and no workers.dev URL; it
//   is reached only through a service binding that names it
//   (`entrypoint = "DavEntry"`), which only the WebDAV gateway has. It
//   sets the marker to `webdav`.
//
// This module exports entrypoints and the Rust Worker's classes only: the
// runtime takes every export of the main module for an entrypoint (a
// constant here stops the Worker from starting).

import { WorkerEntrypoint } from "cloudflare:workers";
import Bridge from "./build/index.js";
import { marked, MGMT, WEBDAV } from "./entry-marker.mjs";

export * from "./build/index.js";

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
    } catch {}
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
