import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { fetchConsole } from "../src/worker.js";
import {
  consoleObservation, maxConsoleCalls, relayUrl, s3Observation,
} from "../../../workers/telemetry/schema.mjs";
import { env, fakeUpstream, makeIssuer, NOW } from "./helpers.js";

const correlationId = "f678eaec-8403-4cb3-b347-fd9bbcf1a3a7";
const timing = { operation: "move", statusClass: 2, outcome: "response", latencyMs: 20 };

test("the receiver accepts only the versioned shapes and closed field values", () => {
  const consoleRecord = { correlationId, inbound: timing, calls: [] };
  assert.deepEqual(consoleObservation(consoleRecord), consoleRecord);
  for (const bad of [
    { ...consoleRecord, url: "/private" },
    { ...consoleRecord, correlationId: "private" },
    { ...consoleRecord, calls: { length: 0 } },
    { ...consoleRecord, calls: Array(maxConsoleCalls + 1).fill(timing) },
    { ...consoleRecord, calls: [null] },
    { ...consoleRecord, calls: [timing] }, // A console route is not an S3 operation.
    { ...consoleRecord, inbound: { ...timing, key: "private" } },
    { ...consoleRecord, inbound: { ...timing, operation: "/move/private" } },
    { ...consoleRecord, inbound: { ...timing, statusClass: "2" } },
    { ...consoleRecord, inbound: { ...timing, latencyMs: 21 } },
    { ...consoleRecord, inbound: { ...timing, latencyMs: 300_010 } },
    { ...consoleRecord, inbound: { ...timing, outcome: "exception" } },
  ]) assert.equal(consoleObservation(bad), null);

  const s3Record = { correlationId, operation: "GetObject", status: 200, latencyMs: 17 };
  assert.deepEqual(s3Observation(s3Record), s3Record);
  for (const bad of [
    { ...s3Record, bucket: "private" },
    { ...s3Record, operation: "GetObject/private" },
    { ...s3Record, status: 600 },
    { ...s3Record, latencyMs: 300_001 },
    { ...s3Record, latencyMs: Infinity },
  ]) assert.equal(s3Observation(bad), null);
});

test("the S3 receiver allows every fixed label emitted by the Rust router", () => {
  const bridge = new URL("../../../crates/velmora-bridge/src/", import.meta.url);
  const routes = readFileSync(new URL("service/mod.rs", bridge), "utf8")
    .split("pub fn name(&self) -> &'static str {")[1].split("\n    }")[0];
  const ingress = readFileSync(new URL("ingress.rs", bridge), "utf8")
    .split("pub fn request_operation(")[1].split("\n}")[0];
  const labels = [...(routes + ingress).matchAll(/(?:=>\s+|return )"([A-Za-z0-9]+)"/g)]
    .map(([, label]) => label);
  assert.ok(labels.includes("GetObject") && labels.includes("unrouted"));
  for (const operation of labels) {
    assert.ok(s3Observation({ correlationId, operation, status: 200, latencyMs: 0 }), operation);
  }
});

test("one console completion correlates three actual S3 binding calls", async () => {
  const issuer = await makeIssuer();
  const upstream = fakeUpstream(({ method }) => method === "HEAD"
    ? new Response(null, { headers: { etag: '"original"' } })
    : new Response(null, { status: 204 }));
  const posted = [];
  const background = [];
  const context = { waitUntil: (work) => background.push(work) };
  const bindings = env(upstream, {
    TELEMETRY: {
      async fetch(request) {
        assert.equal(request.url, relayUrl);
        assert.equal(request.method, "POST");
        assert.deepEqual([...request.headers], [["content-type", "application/json"]]);
        posted.push(await request.json());
        throw new Error("collector unavailable");
      },
    },
  });
  const body = JSON.stringify({ bucket: "private-bucket", from: "private-source", to: "private-target" });
  const result = await fetchConsole(new Request("https://console.example.test/api/move?private-query", {
    method: "POST",
    headers: {
      origin: "https://console.example.test",
      referer: "https://console.example.test/private-referrer",
      authorization: "Bearer private-browser-token",
      "cf-access-jwt-assertion": await issuer.token(),
      "content-type": "application/json",
      "content-length": String(body.length),
    },
    body,
  }), bindings, context, { fetchCerts: issuer.fetchCerts, now: () => NOW });
  assert.equal(result.status, 200);
  assert.deepEqual(await result.json(), { from: "private-source", to: "private-target" });
  assert.deepEqual(upstream.calls.map(({ method }) => method), ["HEAD", "PUT", "DELETE"]);
  assert.equal(background.length, 1);
  await Promise.all(background);
  assert.equal(posted.length, 1);
  assert.deepEqual(consoleObservation(posted[0]), posted[0]);
  assert.equal(posted[0].inbound.operation, "move");
  assert.deepEqual(posted[0].calls.map(({ operation }) => operation), ["head", "copy", "delete-object"]);
  assert.ok(posted[0].calls.every(({ statusClass, latencyMs }) => statusClass === 2 && latencyMs % 10 === 0));
  assert.doesNotMatch(JSON.stringify(posted), /private-|original|AKVLTEST/);
});

test("a denied request emits a fixed label and its response survives scheduler failure", async () => {
  const result = await fetchConsole(new Request("https://console.example.test/private-path"), {
    TELEMETRY: { fetch: () => Promise.reject(new Error("unavailable")) },
  }, { waitUntil: () => { throw new Error("invalid context"); } });
  assert.equal(result.status, 403);
  assert.equal(await result.text(), "Forbidden");
});
