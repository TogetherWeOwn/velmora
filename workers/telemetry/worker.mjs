import { WorkerEntrypoint } from "cloudflare:workers";
import { consoleObservation, maxConsoleBytes, relayUrl, s3Observation } from "./schema.mjs";

function record(ctx, event, fields = {}) {
  ctx.tracing.enterSpan(event, (span) => {
    for (const [field, value] of Object.entries(fields)) {
      span.setAttribute("velmora." + field, value);
    }
    console.info({ event, ...fields });
  });
}

export class S3Observation extends WorkerEntrypoint {
  record(...args) {
    const observation = args.length === 1 ? s3Observation(args[0]) : null;
    if (!observation) {
      record(this.ctx, "s3_observation_rejected");
      return false;
    }
    record(this.ctx, "s3_observation_accepted", observation);
    return true;
  }
}

async function readConsole(request) {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxConsoleBytes);
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (length + value.byteLength > bytes.length) {
        void reader.cancel().catch(() => {});
        return null;
      }
      bytes.set(value, length);
      length += value.byteLength;
    }
    return consoleObservation(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, length))));
  } catch {
    return null;
  }
}

export default {
  async fetch(request, _env, ctx) {
    if (request.method !== "POST" || request.url !== relayUrl) return new Response(null, { status: 404 });
    const data = await readConsole(request);
    if (!data) {
      record(ctx, "console_observation_rejected");
      return new Response(null, { status: 400 });
    }
    const { inbound, calls, correlationId } = data;
    record(ctx, "console_request", { ...inbound, correlationId, callCount: calls.length });
    for (const [index, call] of calls.entries()) {
      record(ctx, "console_s3_call", { ...call, correlationId, sequence: index + 1 });
    }
    return new Response(null, { status: 204 });
  },
};
