import { readFileSync } from "node:fs";
import { register } from "node:module";
import test from "node:test";
import assert from "node:assert/strict";

register("./entry-hooks.mjs", import.meta.url);
const entry = await import("../entry.mjs");
const marker = await import("../entry-marker.mjs");
const calls = globalThis.__entryCalls;

const ctx = { waitUntil() {} };
const env = { name: "env" };

function last() {
  return calls[calls.length - 1];
}

test("the default entrypoint passes an unmarked request on as the same object", async () => {
  const req = new Request("https://s3.test/b/k", {
    headers: { "x-amz-date": "1" },
  });
  const out = await new entry.default(ctx, env).fetch(req);
  assert.equal(out, "fetched");
  assert.equal(last().request, req);
  assert.equal(last().ctx, ctx);
  assert.equal(last().env, env);
});

test("the default entrypoint deletes a marker a client sent", async () => {
  for (const value of ["webdav", "WebDAV", "s3", ""]) {
    const req = new Request("https://s3.test/b/k", {
      method: "PUT",
      body: "abc",
      headers: { "x-velmora-entry": value, "x-amz-date": "1" },
    });
    new entry.default(ctx, env).fetch(req);
    const seen = last().request;
    assert.equal(seen.headers.has("x-velmora-entry"), false, value);
    assert.equal(seen.headers.get("x-amz-date"), "1");
    assert.equal(seen.method, "PUT");
    assert.equal(await seen.text(), "abc");
  }
});

test("the WebDAV entrypoint sets the marker, replacing any sent", async () => {
  const req = new Request("https://s3.test/b/k", {
    headers: { "x-velmora-entry": "s3", authorization: "AWS4-HMAC-SHA256 x" },
  });
  new entry.DavEntry(ctx, env).fetch(req);
  const seen = last().request;
  assert.equal(seen.headers.get("x-velmora-entry"), "webdav");
  assert.equal(seen.headers.get("authorization"), "AWS4-HMAC-SHA256 x");
});

test("the management entrypoint sets its marker, replacing any sent", async () => {
  for (const value of ["webdav", "s3", "mgmt", "", null]) {
    const headers = { authorization: "Bearer x" };
    if (value !== null) {
      headers["x-velmora-entry"] = value;
    }
    const req = new Request("https://mgmt.internal/v1/tenants", {
      method: "POST",
      body: "{}",
      headers,
    });
    new entry.MgmtEntry(ctx, env).fetch(req);
    const seen = last().request;
    assert.equal(seen.headers.get("x-velmora-entry"), "mgmt", String(value));
    assert.equal(seen.headers.get("authorization"), "Bearer x");
    assert.equal(seen.method, "POST");
    assert.equal(await seen.text(), "{}");
  }
});

test("the default entrypoint deletes a management marker a client sent", () => {
  for (const url of [
    "https://s3.test/v1/tenants",
    "https://s3.customer.test/v1/tenants/t_1a2b3c4d5e6f7a8b/keys",
    "https://bucket.s3.test/v1/tenants",
    "https://velmora-s3.example.workers.dev/v1/tenants",
    "http://binding.internal/v1/tenants",
  ]) {
    for (const value of ["mgmt", "MGMT", "mgmt, mgmt"]) {
      const req = new Request(url, {
        method: "POST",
        body: "{}",
        headers: { "x-velmora-entry": value, authorization: "Bearer x" },
      });
      new entry.default(ctx, env).fetch(req);
      assert.equal(
        last().request.headers.has("x-velmora-entry"),
        false,
        `${url} ${value}`,
      );
    }
  }
});

test("a throw is answered as S3 does, with the ray ID it is logged under", async () => {
  const lines = [];
  const original = console.log;
  console.log = (line) => lines.push(line);
  try {
    for (const method of ["PUT", "HEAD"]) {
      const req = new Request(
        "https://s3.test/secret-bucket/secret-key?X-Amz-Signature=abc",
        {
          method,
          headers: {
            "cf-ray": "a634c543b84792ce",
            "x-stub-throw": "1",
            authorization: "AWS4-HMAC-SHA256 x",
          },
        },
      );
      const out = await new entry.default(ctx, env).fetch(req);
      assert.equal(out.status, 500);
      assert.equal(out.headers.get("x-amz-request-id"), "a634c543b84792ce");
      assert.equal(out.headers.get("x-amz-id-2"), "a634c543b84792ce");
      assert.equal(out.headers.get("cache-control"), "no-store");
      const body = await out.text();
      if (method === "HEAD") assert.equal(body, "");
      else {
        assert.match(body, /<Code>InternalError<\/Code>/);
        assert.match(
          body,
          /<RequestId>a634c543b84792ce<\/RequestId><HostId>a634c543b84792ce<\/HostId>/,
        );
      }
    }
    // Without a ray ID (a service binding) the answer has an ID of its own.
    const local = await new entry.default(ctx, env).fetch(
      new Request("https://s3.test/b/k", { headers: { "x-stub-throw": "1" } }),
    );
    assert.match(local.headers.get("x-amz-request-id"), /^[0-9a-f]{19}-local$/);
  } finally {
    console.log = original;
  }
  assert.equal(lines.length, 3);
  const record = { ...lines[0] };
  assert.ok(Number.isFinite(record.durationMs) && record.durationMs >= 0, String(record.durationMs));
  record.durationMs = 0;
  assert.deepEqual(record, {
    msg: "req",
    requestId: "a634c543b84792ce",
    cfRay: "a634c543b84792ce",
    op: "unrouted",
    method: "PUT",
    bucketHash: null,
    status: 500,
    durationMs: 0,
    bytesIn: 0,
    bytesOut: 222,
    errorClass: "thrown",
    stage: "other",
    err: "Thrown",
    code: "-",
  });
  for (const line of lines)
    for (const fragment of ["secret", "Signature", "AWS4", "trap"])
      assert.ok(!JSON.stringify(line).includes(fragment), "a request fragment is in the record");
  assert.equal(lines[2].cfRay, null);
  assert.equal(lines[1].bytesOut, 0);
});

// The Rust side runs the same vectors (crates/velmora-bridge/tests/ingress.rs).
test("a thrown request reads its ray ID as the Rust Worker does", async () => {
  const vectors = JSON.parse(readFileSync(new URL("./ray-ids.json", import.meta.url), "utf8"));
  const lines = [];
  const original = console.log;
  console.log = (line) => lines.push(line);
  try {
    for (const { cfRay, id } of vectors) {
      const req = new Request("https://s3.test/b/k", {
        headers: { "cf-ray": cfRay, "x-stub-throw": "1" },
      });
      Object.defineProperty(req, "cf", { value: { colo: "CDG" } });
      const out = await new entry.default(ctx, env).fetch(req);
      const given = out.headers.get("x-amz-request-id");
      if (id === null) assert.match(given, /^[0-9a-f]{19}-local$/, cfRay);
      else assert.equal(given, id, cfRay);
      const record = lines.at(-1);
      assert.equal(record.requestId, given, cfRay);
      assert.equal(record.cfRay, id === null ? null : `${id}-CDG`, cfRay);
    }
  } finally {
    console.log = original;
  }
  assert.equal(lines.length, vectors.length);
});

test("queue and scheduled reach the Rust Worker unchanged", () => {
  const worker = new entry.default(ctx, env);
  const batch = { messages: [] };
  assert.equal(worker.queue(batch), "queued");
  assert.equal(last().batch, batch);
  const controller = { cron: "* * * * *" };
  assert.equal(worker.scheduled(controller), "scheduled");
  assert.equal(last().controller, controller);
  assert.equal(last().env, env);
});

test("the main module exports entrypoints and classes only", () => {
  assert.equal(typeof entry.PermitGate, "function");
  for (const [name, value] of Object.entries(entry)) {
    assert.equal(typeof value, "function", name);
  }
  assert.equal(marker.ENTRY_HEADER, "x-velmora-entry");
  assert.equal(marker.WEBDAV, "webdav");
  assert.equal(marker.MGMT, "mgmt");
  for (const named of [entry.DavEntry, entry.MgmtEntry]) {
    assert.equal(named.prototype.queue, undefined);
    assert.equal(named.prototype.scheduled, undefined);
  }
});

test("a successful answer carries the time this Worker held it and the isolate's age", async () => {
  const get = (status) =>
    new entry.default(ctx, env).fetch(
      new Request("https://s3.test/b/k", { headers: { "x-stub-status": String(status) } }),
    );
  await get(200);
  const ok = await get(206);
  assert.equal(await ok.text(), "body");
  assert.match(
    ok.headers.get("server-timing"),
    /^entry;dur=\d+, isolate;desc="warm", age;dur=\d+$/,
  );
  for (const status of [404, 500]) {
    assert.equal((await get(status)).headers.has("server-timing"), false, String(status));
  }
});
