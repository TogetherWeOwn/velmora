import {
  consoleObservation, maxConsoleBytes, maxConsoleCalls, maxLatencyMs, outcomeFor, relayUrl,
} from "../../../workers/telemetry/schema.mjs";

function timing(operation, status, started) {
  const statusClass = Math.floor(status / 100);
  const outcome = outcomeFor(statusClass);
  const latencyMs = Math.max(0, Math.min(maxLatencyMs, Math.round((performance.now() - started) / 10) * 10));
  return { operation, statusClass, outcome, latencyMs };
}

export function observeConsole(binding, ctx) {
  const started = performance.now();
  const calls = [];
  let operation = "denied";
  return {
    route(value) { operation = value; },

    async upstream(label, fetch) {
      const start = performance.now();
      let status = 0;
      try {
        const response = await fetch();
        status = response.status;
        return response;
      } finally {
        if (calls.length < maxConsoleCalls) calls.push(timing(label, status, start));
      }
    },

    finish(status) {
      try {
        const data = consoleObservation({
          correlationId: crypto.randomUUID(),
          inbound: timing(operation, status, started),
          calls,
        });
        if (!data) return;
        const body = JSON.stringify(data);
        // All schema strings are ASCII.
        if (body.length > maxConsoleBytes) return;
        ctx.waitUntil(Promise.resolve().then(async () => {
          await binding.fetch(new Request(relayUrl, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body,
          }));
        }).catch(() => {}));
      } catch {
        // Telemetry must not change the response, even if scheduling fails.
      }
    },
  };
}
