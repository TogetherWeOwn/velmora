import assert from "node:assert/strict";
import { register } from "node:module";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { FakeD1, FakeEmail } from "./d1.js";
import * as store from "../src/store.js";
const { DAY, HOUR, unsentEvents } = store;

// Only the runtime-supplied base class is a stub. Invoke the named export from
// the actual Wrangler main module, with SQLite and the existing email fixture.
register(new URL("./worker-module-loader.js", import.meta.url));
const main = /^main = "([^"]+)"$/m.exec(readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8"))[1];
const { default: worker, MailAlerts } = await import(new URL(`../${main}`, import.meta.url).href);

function fixture(enabled = "on") {
  return {
    STATE: new FakeD1().applyDir(fileURLToPath(new URL("../migrations", import.meta.url))),
    ALERT_EMAIL: new FakeEmail(),
    ALERT_EMAIL_TO: "operator@example.invalid",
    ALERT_FROM: "alerts@example.invalid",
    INGEST_TOKEN: "fixture-token",
    DAILY_EMAIL_CAP: "1",
    MAIL_DAILY_EMAIL_CAP: "1",
    MAIL_ALERTS_ENABLED: enabled,
  };
}

const event = { source: "mail:send_dlq", key: "first", title: "Outbound mail queue message dead-lettered" };
function request(body = event, headers = {}, method = "POST", path = "/v1/alert", signal) {
  return new Request(`https://alerts.internal${path}`, {
    method,
    headers: { "content-type": "application/json", ...headers },
    body: method === "POST" ? JSON.stringify(body) : undefined,
    signal,
  });
}

const rows = (env) => env.STATE.db.prepare("SELECT key, source, seen_unsent, sent_in_run FROM alerts ORDER BY key").all()
  .map((row) => ({ ...row }));

function entrypoint(env, ctx = { waitUntil() {} }) {
  assert.equal(typeof MailAlerts, "function", "the configured Worker must export MailAlerts");
  return new MailAlerts(ctx, env);
}

test("MailAlerts stores and emails a mail event within its own cap", async () => {
  const env = fixture();
  const service = entrypoint(env);
  const first = await service.fetch(request(event, { "idempotency-key": event.key }));
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { key: "mail:send_dlq", emailed: true });
  const second = await service.fetch(request({ ...event, source: "mail:delivery_dlq", key: "second" }));
  assert.equal(second.status, 200);
  assert.deepEqual(await second.json(), { key: "mail:delivery_dlq", emailed: false });
  assert.deepEqual(rows(env), [
    { key: "mail:delivery_dlq", source: "mail:delivery_dlq", seen_unsent: 1, sent_in_run: 0 },
    { key: "mail:send_dlq", source: "mail:send_dlq", seen_unsent: 0, sent_in_run: 1 },
  ]);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
});

for (const body of [
  {
    source: "mail:restore_refused",
    key: "a".repeat(64),
    title: "Mailbox restore could not reindex messages within the parser memory bounds",
  },
  {
    source: "mail:view_refused",
    key: "qp_unsplittable:Message_123",
    title: "A stored message cannot be shown within the parser memory bounds",
  },
  {
    source: "mail:link_confirm_stale",
    key: "11111111-1111-4111-8111-111111111111",
    title: "A file link upload is still unconfirmed",
  },
  {
    source: "mail:delete_failed",
    key: "22222222-2222-4222-8222-222222222222",
    title: "A file link object could not be deleted for 24 hours",
  },
]) {
  test(`MailAlerts accepts ${body.source} from the mail sender`, async () => {
    const response = await entrypoint(fixture()).fetch(request(body));
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { key: body.source, emailed: true });
  });
}

test("MailAlerts accepts the outbound suppression digest with a fixed title", async () => {
  const env = fixture();
  const source = "mail:send_suppressed";
  const key = "b".repeat(64);
  const response = await entrypoint(env).fetch(request({
    source,
    key,
    title: "Caller title",
    environment: "test",
    count: 2,
    time: Date.UTC(2026, 10, 29),
  }, { "idempotency-key": key }));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { key: source, emailed: true });
  assert.equal(env.ALERT_EMAIL.sent[0].subject, "[velmora] Outbound mail recipients suppressed");
});

test("100 distinct DLQ events coalesce and leave room for a host page", async () => {
  const env = { ...fixture(), DAILY_EMAIL_CAP: "30" };
  const service = entrypoint(env);
  for (let i = 0; i < 100; i++) {
    const key = `dlq-${i}`;
    assert.equal((await service.fetch(request({ ...event, key }, { "idempotency-key": key }))).status, 200);
  }
  assert.equal(env.ALERT_EMAIL.sent.length, 1, "one mail page for the event code");
  assert.deepEqual(rows(env), [{ key: "mail:send_dlq", source: "mail:send_dlq", seen_unsent: 99, sent_in_run: 1 }]);
  const host = await worker.fetch(request({ ...event, source: "host", key: "host-page" }, { authorization: `Bearer ${env.INGEST_TOKEN}` }), env);
  assert.equal(host.status, 200);
  assert.equal((await host.json()).emailed, true, "the mail burst must not consume the host page's daily budget");
  assert.equal(env.ALERT_EMAIL.sent.length, 2);
});

test("mail codes recurring hourly for a day cannot mute a host page", async (t) => {
  const start = 11 * DAY;
  let now = start;
  t.mock.method(Date, "now", () => now);
  const env = { ...fixture(), DAILY_EMAIL_CAP: "30", MAIL_DAILY_EMAIL_CAP: undefined };
  const service = entrypoint(env);
  for (let hour = 0; hour < 24; hour++) {
    now = start + hour * HOUR;
    for (const code of ["send_outage", "send_stalled", "send_unknown_error", "send_dlq"]) {
      const key = `hour-${hour}`;
      assert.equal((await service.fetch(request({ ...event, source: `mail:${code}`, key }, { "idempotency-key": key }))).status, 200);
    }
  }
  const host = await worker.fetch(request({ ...event, source: "host", key: "after-mail" }, { authorization: `Bearer ${env.INGEST_TOKEN}` }), env);
  assert.equal((await host.json()).emailed, true, "mail reports cannot spend the host's email budget");
  assert.equal(await store.sentSince(env.STATE, start, "mail"), 10);
  assert.equal(await store.sentSince(env.STATE, start, "alert"), 1);
  assert.equal((await store.digestData(env.STATE, now)).emailsSent, 11);
});

test("recurring mail reports back off at one, two, four and eight hours", async (t) => {
  const start = 11 * DAY;
  let now = start;
  t.mock.method(Date, "now", () => now);
  const env = { ...fixture(), DAILY_EMAIL_CAP: "30", MAIL_DAILY_EMAIL_CAP: "100" };
  const service = entrypoint(env);
  const emailedAt = [];
  for (let hour = 0; hour < 24; hour++) {
    now = start + hour * HOUR;
    const response = await service.fetch(request({ ...event, key: `hour-${hour}` }));
    if ((await response.json()).emailed) emailedAt.push(hour);
  }
  assert.deepEqual(emailedAt, [0, 1, 3, 7, 15]);
});

test("failed mail sends give back the mail budget without charging a host page", async (t) => {
  const now = 11 * DAY;
  t.mock.method(Date, "now", () => now);
  const env = { ...fixture(), MAIL_DAILY_EMAIL_CAP: "1" };
  const service = entrypoint(env);
  env.ALERT_EMAIL.fail = "FIXTURE_SEND_FAILURE";
  assert.equal((await (await service.fetch(request())).json()).emailed, false);
  assert.deepEqual(env.STATE.db.prepare("SELECT kind FROM sends").all(), []);
  assert.equal((await unsentEvents(env.STATE)).length, 1);
  env.ALERT_EMAIL.fail = null;
  assert.equal((await (await service.fetch(request())).json()).emailed, true);
  assert.equal(env.STATE.db.prepare("SELECT kind FROM sends").get().kind, "mail");
  assert.equal(await store.sentSince(env.STATE, now, "alert"), 0);
});

test("concurrent mail occurrences are either covered by the page or remain pending", async () => {
  const env = { ...fixture(), DAILY_EMAIL_CAP: "30" };
  const service = entrypoint(env);
  await Promise.all(Array.from({ length: 12 }, (_, i) => {
    const key = `parallel-${i}`;
    return service.fetch(request({ ...event, key }, { "idempotency-key": key }));
  }));
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
  const covered = Number(/reports since the last email: (\d+)/.exec(env.ALERT_EMAIL.sent[0].text)[1]);
  assert.equal(covered + rows(env)[0].seen_unsent, 12);
});

test("mail alert text comes from a fixed event code, never from the request", async () => {
  const env = fixture();
  const response = await entrypoint(env).fetch(request({ ...event, title: "Caller text", detail: "Caller detail" }));
  assert.equal(response.status, 200);
  const row = env.STATE.db.prepare("SELECT title, detail FROM alerts").get();
  assert.equal(row.title, "Outbound mail queue message dead-lettered");
  assert.equal(row.detail, "");
  assert.equal(env.ALERT_EMAIL.sent[0].subject, "[velmora] Outbound mail queue message dead-lettered");
  assert.doesNotMatch(env.ALERT_EMAIL.sent[0].text, /Caller detail/);
});

test("a failed alert write rolls the occurrence key back so a retry can count it", async () => {
  const env = fixture();
  env.STATE.exec("CREATE TRIGGER fail_fixture BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END;");
  const service = entrypoint(env);
  const send = () => service.fetch(request(event, { "idempotency-key": event.key }));
  await assert.rejects(send, /fixture write failure/);
  assert.equal(env.STATE.db.prepare("SELECT count(*) AS n FROM mail_idem").get().n, 0);
  env.STATE.exec("DROP TRIGGER fail_fixture");
  assert.equal((await (await send()).json()).emailed, true);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
});

test("pruning drops mail occurrence keys older than eight days only", async (t) => {
  const now = 20 * DAY;
  t.mock.method(Date, "now", () => now - 8 * DAY - 1);
  const env = fixture();
  const service = entrypoint(env);
  await service.fetch(request(event, { "idempotency-key": event.key }));
  t.mock.method(Date, "now", () => now - 8 * DAY);
  await service.fetch(request({ ...event, key: "recent" }, { "idempotency-key": "recent" }));
  await store.pruneMailIdem(env.STATE, now);
  assert.equal(env.STATE.db.prepare("SELECT key FROM mail_idem").get().key, "mail:send_dlq:recent");
});

test("replaying the same idempotency key after the cooldown does not requeue an email", async (t) => {
  t.mock.method(Date, "now", () => 24 * HOUR);
  const env = { ...fixture(), DAILY_EMAIL_CAP: "30" };
  const service = entrypoint(env);
  const send = () => service.fetch(request(event, { "idempotency-key": event.key }));
  const responses = await Promise.all([send(), send()]);
  assert.ok(responses.every((response) => response.status === 200));
  t.mock.method(Date, "now", () => 26 * HOUR);
  const replay = await send();
  assert.equal(replay.status, 200);
  assert.equal((await replay.json()).emailed, false);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
  assert.equal((await unsentEvents(env.STATE)).length, 0);
});

test("an started email claim stays in the Worker context after the caller aborts", async () => {
  const env = fixture();
  const started = Promise.withResolvers();
  const finish = Promise.withResolvers();
  const originalSend = env.ALERT_EMAIL.send.bind(env.ALERT_EMAIL);
  env.ALERT_EMAIL.send = async (message) => {
    started.resolve();
    await finish.promise;
    return originalSend(message);
  };
  const protectedTasks = [];
  const service = entrypoint(env, { waitUntil(promise) { protectedTasks.push(promise); } });
  const abort = new AbortController();
  const response = service.fetch(request(event, { "idempotency-key": event.key }, "POST", "/v1/alert", abort.signal));
  await started.promise;
  abort.abort();
  finish.resolve();
  await response;
  assert.equal(protectedTasks.length, 1, "the email claim and send must be registered with waitUntil");
  await Promise.all(protectedTasks);
  assert.equal(env.ALERT_EMAIL.sent.length, 1);
});

test("public alert ingress refuses a mail source even with a valid bearer and idempotency key", async () => {
  const env = fixture();
  const response = await worker.fetch(request(event, { authorization: `Bearer ${env.INGEST_TOKEN}`, "idempotency-key": event.key }), env);
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: "source must be host or ci" });
  assert.deepEqual(rows(env), []);
  assert.equal(env.ALERT_EMAIL.sent.length, 0);
});

test("MailAlerts fails closed when off, unset, or misspelled", async () => {
  for (const value of ["off", undefined, "On"]) {
    const env = { ...fixture(), MAIL_ALERTS_ENABLED: value };
    const response = await entrypoint(env).fetch(request());
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: "mail alerts disabled" });
    assert.deepEqual(rows(env), []);
    assert.equal(env.ALERT_EMAIL.sent.length, 0);
  }
});

test("MailAlerts refuses the wrong route, source, or idempotency key before writing", async () => {
  const env = fixture();
  const service = entrypoint(env);
  const cases = [
    [request(event, {}, "POST", "/internal"), 404, null],
    [request(event, {}, "GET"), 404, null],
    [request({ ...event, source: "host" }), 400, "source must be mail:<event>"],
    [request({ ...event, source: "mail:" }), 400, "source must be mail:<event>"],
    [request({ ...event, source: "mail:not_a_known_event" }), 400, "source must be mail:<event>"],
    [request(event, { "idempotency-key": "different" }), 400, "idempotency key must match key"],
  ];
  for (const [input, status, error] of cases) {
    const response = await service.fetch(input);
    assert.equal(response.status, status);
    if (error) assert.deepEqual(await response.json(), { error });
  }
  assert.deepEqual(rows(env), []);
  assert.equal(env.ALERT_EMAIL.sent.length, 0);
});
