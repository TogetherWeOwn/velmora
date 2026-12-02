// Local slice entrypoint only. Observe the same reader and allocation that
// the generated Worker uses; the shipped entrypoint never imports this file.
import Bridge from "../entry.mjs";
export * from "../entry.mjs";

// Headers the edge adds to a request from the Internet.
const EDGE = /^(cf-|x-forwarded-)|^(cdn-loop|x-real-ip|true-client-ip)$/;

// `x-e2e-via: default | mgmt`: the request again, through the Worker's
// binding to its default entrypoint (SELF, as any binding that names no
// entrypoint) or to `MgmtEntry` (as a caller of the management plane).
// A binding's request carries no edge header, so they are dropped, unless
// `x-e2e-keep-edge: 1` asks for a request that keeps one.
async function viaBinding(env, request, via) {
  const binding = { default: env.SELF, mgmt: env.MGMT_PROBE }[via];
  if (!binding) throw new Error("x-e2e-via");
  const keepEdge = request.headers.get("x-e2e-keep-edge") === "1";
  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (name.startsWith("x-e2e-") || (!keepEdge && EDGE.test(name))) continue;
    headers.set(name, value);
  }
  if (keepEdge) headers.set("cf-connecting-ip", "203.0.113.7");
  const body = ["GET", "HEAD"].includes(request.method) ? undefined : await request.arrayBuffer();
  return binding.fetch(new Request(request.url, { method: request.method, headers, body }));
}

export default class extends Bridge {
  async fetch(request) {
    const via = request.headers.get("x-e2e-via");
    if (via) return viaBinding(this.env, request, via);
    const mode = request.headers.get("x-e2e-byob");
    if (!mode) return super.fetch(request);

    if (mode === "disconnect") {
      const kind = new URL(request.url).searchParams.has("uploadId") ? "part" : "object";
      tapReader(request.body, {
        read(view, minimum) {
          // The client sends 4096 bytes and keeps the connection open.
          if (view.byteOffset > 0 || minimum > 4096) {
            console.log(`BYOB probe: ${kind} fill pending`);
          }
        },
        cancel() {
          console.log(`BYOB probe: ${kind} reader cancelled`);
        },
      });
      const result = super.fetch(request);
      // Keep observing the upload after the HTTP client closes its socket.
      this.ctx.waitUntil(result.then(
        (response) => console.log(`BYOB probe: ${kind} finished HTTP ${response.status}`),
        () => console.log(`BYOB probe: ${kind} rejected`),
      ));
      return result;
    }

    // HTTP framing cannot carry more bytes than its Content-Length in the
    // same request. Construct a workerd byte stream to exercise that case
    // independently of HTTP framing, and the no-Content-Length Copy probe.
    const size = Number(request.headers.get("x-e2e-byob-size"));
    if (!Number.isInteger(size) || size < 0 || size > 65537) throw new Error("body probe size");
    const crc = request.headers.get("x-e2e-byob-crc32");
    const bytes = crc === null
      ? new Uint8Array(size)
      : new TextEncoder().encode(`${size.toString(16)}\r\n${"x".repeat(size)}\r\n0\r\nx-amz-checksum-crc32:${crc}\r\n\r\n`);
    const body = new ReadableStream({
      type: "bytes",
      start(controller) {
        if (bytes.length) controller.enqueue(bytes);
        controller.close();
      },
    });
    const headers = new Headers(request.headers);
    const declared = request.headers.get("x-e2e-byob-length");
    if (declared === null) headers.delete("content-length");
    else headers.set("content-length", declared);
    const probe = new Request(request.url, { method: request.method, headers, body });

    const NativeBuffer = globalThis.ArrayBuffer;
    const allocations = [];
    let firstRead;
    tapReader(probe.body, {
      read(view, minimum) {
        firstRead ??= { allocations: allocations.slice(), cap: view.byteLength, minimum };
      },
    });
    globalThis.ArrayBuffer = new Proxy(NativeBuffer, {
      construct(target, args) {
        const buffer = Reflect.construct(target, args);
        allocations.push(buffer.byteLength);
        return buffer;
      },
    });
    try {
      const response = await super.fetch(probe);
      const report = { allocations, firstRead: firstRead ?? null };
      const output = new Response(response.body, response);
      output.headers.set("x-e2e-byob-observed", JSON.stringify(report));
      return output;
    } finally {
      globalThis.ArrayBuffer = NativeBuffer;
    }
  }
}

function tapReader(stream, hooks) {
  const getReader = stream.getReader;
  stream.getReader = function (options) {
    const reader = getReader.call(this, options);
    if (options?.mode !== "byob") return reader;
    const read = reader.read;
    const readAtLeast = reader.readAtLeast;
    const cancel = reader.cancel;
    reader.read = function (view) {
      hooks.read?.(view, 1);
      return read.call(this, view);
    };
    reader.readAtLeast = function (minimum, view) {
      hooks.read?.(view, minimum);
      return readAtLeast.call(this, minimum, view);
    };
    reader.cancel = function () {
      const result = cancel.call(this);
      hooks.cancel?.();
      return result;
    };
    return reader;
  };
}
