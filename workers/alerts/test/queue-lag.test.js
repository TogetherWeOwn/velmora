import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import worker from "../src/index.js";
import { FakeD1, FakeEmail } from "./d1.js";

const MIN = 60_000;
const now = Date.UTC(2026, 0, 1, 12);
const migration = fileURLToPath(new URL("../migrations", import.meta.url));
const empty = { metrics: async () => ({ backlogCount: 0 }) };

function fixture() {
  return {
    STATE: new FakeD1().applyDir(migration),
    ALERT_EMAIL: new FakeEmail(),
    ALERT_EMAIL_TO: "operator@example.invalid",
    ALERT_FROM: "alerts@example.invalid",
    QUEUE_LAG_BINDINGS: "POST_Q,POST_Q2,VERIFY_Q",
    QUEUE_LAG_POST_SECONDS: "120",
    QUEUE_LAG_VERIFY_SECONDS: "600",
    POST_Q: empty,
    POST_Q2: empty,
    VERIFY_Q: empty,
  };
}

async function minute(env, scheduledTime) {
  await worker.scheduled({ cron: "* * * * *", scheduledTime }, env, {});
}

test("minute tick pages on the oldest shard, dedupes, and clears on a healthy reading", async () => {
  const env = fixture();
  const breached = { metrics: async () => ({
    backlogCount: 4,
    oldestMessageTimestamp: new Date(now - 3 * MIN),
  }) };
  env.POST_Q2 = breached;
  env.VERIFY_Q = breached;
  await minute(env, now);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
  assert.match(env.ALERT_EMAIL.sent[0].text, /Oldest known message: 180 seconds. Threshold: 120 seconds./);

  env.POST_Q2 = { metrics: async () => { throw Error("unavailable"); } };
  await minute(env, now + MIN);
  const active = () => env.STATE.db.prepare("SELECT active FROM alerts WHERE key='queue-lag:post'").get().active;
  assert.equal(active(), 1);

  env.POST_Q2 = breached;
  await minute(env, now + 2 * MIN);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
  env.POST_Q2 = empty;
  await minute(env, now + 3 * MIN);
  assert.equal(active(), 0);
});

test("minute tick is dormant without queue configuration", async () => {
  await minute({}, now);
});

test("an invalid timestamp in one shard does not hide another shard over threshold", async () => {
  const env = fixture();
  env.POST_Q = { metrics: async () => ({ backlogCount: 1, oldestMessageTimestamp: NaN }) };
  env.POST_Q2 = { metrics: async () => ({ backlogCount: 1, oldestMessageTimestamp: now - 180_000 }) };
  await minute(env, now);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
});

test("a persistent queue breach backs off after the second page", async () => {
  const env = fixture();
  env.POST_Q = { metrics: async () => ({ backlogCount: 1, oldestMessageTimestamp: now - 3 * MIN }) };
  await minute(env, now);
  await minute(env, now + 60 * MIN);
  assert.equal(env.ALERT_EMAIL.sent.length, 2);
  await minute(env, now + 120 * MIN);
  assert.equal(env.ALERT_EMAIL.sent.length, 2);
  await minute(env, now + 180 * MIN);
  assert.equal(env.ALERT_EMAIL.sent.length, 3);
});

test("verify supports eight consecutive shards and rejects a gap", async () => {
  const env = fixture();
  const names = ["VERIFY_Q", ...Array.from({ length: 7 }, (_, i) => `VERIFY_Q${i + 2}`)];
  env.QUEUE_LAG_BINDINGS = names.join(",");
  for (const name of names) env[name] = empty;
  env.VERIFY_Q8 = { metrics: async () => ({ backlogCount: 1, oldestMessageTimestamp: now - 660_000 }) };
  await minute(env, now);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
  env.QUEUE_LAG_BINDINGS = "VERIFY_Q,VERIFY_Q3";
  await assert.rejects(minute(env, now), /Non-contiguous queue lag bindings/);
});

test("queue monitor reports failures independently of catalogue health", async (t) => {
  const env = fixture();
  env.HEARTBEAT_URL = "https://hb.example.invalid/catalogue";
  env.QUEUE_LAG_HEARTBEAT_URL = "https://hb.example.invalid/queue";
  env.POST_Q2 = { metrics: async () => ({ backlogCount: 1, oldestMessageTimestamp: now - 180_000 }) };
  env.ALERT_EMAIL.fail = "E_RECIPIENT_NOT_ALLOWED";
  const pings = [];
  const pending = [];
  const ctx = { waitUntil: (promise) => pending.push(promise) };
  t.mock.method(globalThis, "fetch", async (url) => {
    pings.push(url);
    return new Response("");
  });
  await worker.scheduled({ cron: "* * * * *", scheduledTime: now }, env, ctx);
  await worker.scheduled({ cron: "*/5 * * * *", scheduledTime: now }, env, ctx);

  env.QUEUE_LAG_BINDINGS = "POST_Q,POST_Q3";
  await assert.rejects(worker.scheduled({ cron: "* * * * *", scheduledTime: now + MIN }, env, ctx));
  env.QUEUE_LAG_BINDINGS = "POST_Q";
  env.POST_Q = { metrics: async () => { throw Error("unavailable"); } };
  await worker.scheduled({ cron: "* * * * *", scheduledTime: now + 2 * MIN }, env, ctx);
  env.POST_Q = empty;
  await worker.scheduled({ cron: "* * * * *", scheduledTime: now + 3 * MIN }, env, ctx);
  await Promise.all(pending);

  assert.deepEqual(pings, [
    "https://hb.example.invalid/queue/fail",
    "https://hb.example.invalid/catalogue",
    "https://hb.example.invalid/queue/fail",
    "https://hb.example.invalid/queue/fail",
    "https://hb.example.invalid/queue",
  ]);
});

test("a shared heartbeat URL does not suppress queue alert email", async (t) => {
  const env = fixture();
  env.HEARTBEAT_URL = "https://hb.example.invalid/catalogue";
  env.QUEUE_LAG_HEARTBEAT_URL = env.HEARTBEAT_URL;
  env.POST_Q2 = { metrics: async () => ({ backlogCount: 1, oldestMessageTimestamp: now - 180_000 }) };
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(""));
  await minute(env, now);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
  assert.equal(fetch.mock.callCount(), 0);
});
