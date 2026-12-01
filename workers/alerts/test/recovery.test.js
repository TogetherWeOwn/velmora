import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";

import { tick } from "../src/index.js";
import { SQL } from "../src/recovery.js";
import { setMeta } from "../src/store.js";
import { FakeD1, FakeEmail } from "./d1.js";
import { pgCatalog } from "./pg.js";

const MIN = 60_000;
const HOUR = 60 * MIN;
const T0 = Date.UTC(2026, 0, 1);
const FAILING = "recovery-copy-failing";
const STALE = "recovery-copy-stale";
const AUDIT = "recovery-copy-audit";

const dir = (url) => fileURLToPath(new URL(url, import.meta.url));

async function fixture() {
  const { db, binding } = await pgCatalog();
  const env = {
    STATE: new FakeD1().applyDir(dir("../migrations/")),
    CATALOG_PG_R: binding,
    ALERT_EMAIL: new FakeEmail(),
    ALERT_EMAIL_TO: "operator@example.invalid",
    ALERT_FROM: "alerts@example.invalid",
  };
  const row = (kind, at, { pass = at, swept = 0, problems = 0, checked = 0, detail = null } = {}) =>
    db.query(
      "INSERT INTO recovery_copy_log(at, kind, pass, swept, problems, checked, detail) VALUES ($1, $2, $3, $4, $5, $6, $7)",
      [at, kind, pass, swept, problems, checked, detail],
    );
  async function healthy(at) {
    await row("job", at, { swept: 1 });
    await row("walk", at);
    await row("audit", at, { checked: 1 });
  }
  return { env, db, row, healthy, check: (at) => tick(env, at) };
}

function has(result, key) {
  return result.conditions.includes(key);
}

test("one problem pass including retries does not page; two distinct passes do, until the 6 h window expires", async () => {
  const f = await fixture();
  await f.healthy(T0);
  await f.row("job", T0, { problems: 1 });
  await f.row("job", T0 + MIN, { pass: T0, problems: 50 });
  assert.equal(has(await f.check(T0 + MIN), FAILING), false);
  await f.row("job", T0 + 15 * MIN, { problems: 1 });
  assert.equal(has(await f.check(T0 + 15 * MIN), FAILING), true);
  assert.equal(f.env.ALERT_EMAIL.sent.length, 1);
  await f.healthy(T0 + 6 * HOUR + 2 * MIN);
  assert.equal(has(await f.check(T0 + 6 * HOUR + 2 * MIN), FAILING), false);
  assert.equal(f.env.ALERT_EMAIL.sent.length, 1, "no recovered email");
});

test("four passes copying other keys cannot hide one persistent 403", async () => {
  const f = await fixture();
  for (const at of [T0, T0 + 3 * HOUR]) await f.row("job", at, { problems: 1 });
  for (let i = 1; i <= 4; i++) {
    const at = T0 + 3 * HOUR + i * 15 * MIN;
    await f.healthy(at);
    await f.row("job", at, { checked: 10, detail: '{"copied":10}' });
  }
  const now = T0 + 4 * HOUR;
  assert.equal(has(await f.check(now), FAILING), true);
});

test("idle jobs and per-record retryable failures do not trigger the refusal alarm", async () => {
  const f = await fixture();
  await f.healthy(T0);
  for (let i = 0; i < 4; i++) await f.row("job", T0 + i * MIN, { detail: '{"failed":10}' });
  assert.equal(has(await f.check(T0 + 4 * MIN), FAILING), false);
});

test("a new walk cannot refresh the 2 h sweep window, and a sweep cannot refresh the 48 h walk window", async () => {
  const f = await fixture();
  await f.healthy(T0);
  assert.deepEqual((await f.check(T0)).conditions, []);
  assert.equal(has(await f.check(T0 + 2 * HOUR - 1), STALE), false);
  await f.row("walk", T0 + 2 * HOUR);
  assert.equal(has(await f.check(T0 + 2 * HOUR), STALE), true);
  await f.row("job", T0 + 50 * HOUR - 1, { swept: 1 });
  assert.equal(has(await f.check(T0 + 50 * HOUR - 1), STALE), false);
  assert.equal(has(await f.check(T0 + 50 * HOUR), STALE), true);
});

test("an audit mismatch remains active for 24 h; 2 h with no checks pages; unavailable alone does not", async () => {
  const f = await fixture();
  await f.healthy(T0);
  await f.row("audit", T0, { checked: 1, problems: 1 });
  assert.equal(has(await f.check(T0), AUDIT), true);
  const before = T0 + 24 * HOUR - 1;
  await f.healthy(before);
  await f.row("audit", before + 1, { checked: 1, detail: '{"unavailable":1}' });
  assert.equal(has(await f.check(before), AUDIT), true);
  assert.equal(has(await f.check(before + 1), AUDIT), false);
  assert.equal(has(await f.check(before + 1 + 2 * HOUR), AUDIT), true);
});

const unavailable = { checked: 5, detail: '{"counts":{"unavailable":5}}' };

test("a persistent GET-only 503 pages within 60 min while copier jobs are healthy", async () => {
  const f = await fixture();
  await f.healthy(T0);
  assert.equal(has(await f.check(T0), AUDIT), false);
  for (const minutes of [15, 30, 45, 60]) {
    const at = T0 + minutes * MIN;
    await f.row("job", at, { swept: 1 });
    // The sampler's fallback can turn a missed tenant probe into one
    // checked-but-unavailable flat record (the Rust sampler test).
    await f.row("audit", at, minutes > 30 ? { checked: 1, detail: '{"counts":{"unavailable":1}}' } : unavailable);
    const checked = await f.check(at);
    assert.equal(has(checked, FAILING), false);
    assert.equal(has(checked, AUDIT), minutes === 60);
  }
});

test("a single 503 does not page, even if no further audit runs by the hour", async () => {
  const f = await fixture();
  await f.healthy(T0);
  await f.row("audit", T0 + 15 * MIN, unavailable);
  assert.equal(has(await f.check(T0 + 15 * MIN), AUDIT), false);
  assert.equal(has(await f.check(T0 + HOUR), AUDIT), false);
});

test("an empty log waits from first seen before missing history can page", async () => {
  const f = await fixture();
  assert.deepEqual((await f.check(T0)).conditions, []);
  assert.equal(f.env.ALERT_EMAIL.sent.length, 0);
  assert.deepEqual((await f.check(T0 + 2 * HOUR - 1)).conditions, []);
  const expired = await f.check(T0 + 2 * HOUR);
  assert.ok(has(expired, STALE) && has(expired, AUDIT));
  for (const at of [T0 + 48 * HOUR - 1, T0 + 48 * HOUR]) {
    await f.row("job", at, { swept: 1 });
    await f.row("audit", at, { checked: 1 });
    assert.equal(has(await f.check(at), STALE), at === T0 + 48 * HOUR);
  }
});

test("copied rows and the D1 observation clock do not consume the PostgreSQL observation window", async () => {
  const f = await fixture();
  const beforeCutover = T0 - 72 * HOUR;
  await f.healthy(beforeCutover);
  await setMeta(f.env.STATE, "recovery_copy_first_seen", beforeCutover);

  assert.deepEqual((await f.check(T0)).conditions, []);
  assert.equal(f.env.ALERT_EMAIL.sent.length, 0);
  assert.deepEqual((await f.check(T0 + 2 * HOUR - 1)).conditions, []);

  const expired = await f.check(T0 + 2 * HOUR);
  assert.ok(has(expired, STALE) && has(expired, AUDIT));
  assert.equal(f.env.ALERT_EMAIL.sent.length, 2);
});

test("successful empty audits during the quiet-upload sampling gap do not page", async () => {
  const f = await fixture();
  await f.healthy(T0); // Final recent sample, four hours after the upload.
  const empty = { detail: '{"counts":{"checked":0,"source_errors":0}}' };
  for (let hour = 1; hour <= 44; hour++) {
    const at = T0 + hour * HOUR;
    await f.row("job", at, { swept: 1 });
    await f.row("audit", at, empty);
    assert.equal(has(await f.check(at), AUDIT), false, `hour ${hour}`);
  }
  const deadline = T0 + 46 * HOUR;
  await f.row("job", deadline, { swept: 1 });
  for (const detail of [null, "invalid JSON", '{"counts":{"checked":0,"source_errors":1}}']) {
    await f.row("audit", deadline, { detail });
    assert.equal(has(await f.check(deadline), AUDIT), true, "failed or unknown runs do not count as clean");
  }
});

test("regular empty audits page after 50 hours without a checked record", async () => {
  const f = await fixture();
  await f.healthy(T0);
  assert.deepEqual((await f.check(T0)).conditions, []);
  const deadline = T0 + 50 * HOUR;
  for (let hour = 1; hour <= 50; hour++) {
    const at = T0 + hour * HOUR;
    await f.row("job", at, { swept: 1 });
    await f.row("walk", at);
    await f.row("audit", at, { detail: '{"counts":{"checked":0,"source_errors":0}}' });
  }
  assert.equal(has(await f.check(deadline - 1), AUDIT), false);
  assert.equal(has(await f.check(deadline), AUDIT), true, "a clean run is not a sample");
  // Evidence of a sample outside the 24 h problem query still counts.
  await f.row("audit", T0 + 20 * HOUR, { checked: 1 });
  assert.equal(has(await f.check(deadline), AUDIT), false);
});

test("a mismatch during startup can page before the missing-history thresholds", async () => {
  const f = await fixture();
  await f.row("audit", T0, { checked: 1, problems: 1 });
  assert.deepEqual((await f.check(T0)).conditions, [AUDIT]);
});

test("a new failure seven hours after the last page sends its own first email", async () => {
  const f = await fixture();
  for (const at of [T0, T0 + 7 * HOUR]) {
    if (at !== T0) {
      await f.healthy(T0 + 6 * HOUR);
      assert.equal(has(await f.check(T0 + 6 * HOUR), FAILING), false);
    }
    await f.healthy(at);
    await f.row("job", at - 15 * MIN, { problems: 1 });
    await f.row("job", at, { problems: 1 });
    assert.equal(has(await f.check(at), FAILING), true);
    assert.equal(f.env.ALERT_EMAIL.sent.length, at === T0 ? 1 : 2);
  }
});

test("a usable comparison clears and suppresses the GET-only condition after startup", async () => {
  const f = await fixture();
  await f.healthy(T0 - 49 * HOUR);
  await f.healthy(T0);
  assert.deepEqual((await f.check(T0)).conditions, []);
  for (const minutes of [15, 30, 45, 60]) await f.row("audit", T0 + minutes * MIN, unavailable);
  assert.equal(has(await f.check(T0 + HOUR), AUDIT), true);
  await f.row("audit", T0 + 65 * MIN, { checked: 1, detail: '{"counts":{"equal":1,"unavailable":0}}' });
  assert.equal(has(await f.check(T0 + 65 * MIN), AUDIT), false);
  await f.row("audit", T0 + 75 * MIN, unavailable);
  assert.equal(has(await f.check(T0 + 75 * MIN), AUDIT), false);
});

test("62 h of 403 for writes and reads pages within 35 min and reminds at most once per day", async () => {
  const f = await fixture();
  await f.healthy(T0);
  const onset = T0 + 1;
  const first = new Map();
  const pages = new Map();
  for (let delta = 5 * MIN; delta <= 62 * HOUR; delta += 5 * MIN) {
    const at = T0 + delta;
    if (delta % (15 * MIN) === 0) await f.row("job", at, { problems: 52, swept: 1 });
    if (delta % (15 * MIN) === 5 * MIN) await f.row("audit", at, { checked: 15, problems: 15 });
    const result = await f.check(at);
    for (const key of result.conditions) if (!first.has(key)) first.set(key, at);
    if (result.sent) {
      for (const { key, last_sent_at } of f.env.STATE.db.prepare("SELECT key, last_sent_at FROM alerts WHERE last_sent_at = ?").all(at)) {
        const times = pages.get(key) ?? [];
        times.push(last_sent_at);
        pages.set(key, times);
      }
    }
  }
  for (const [key, max] of [[FAILING, 35], [AUDIT, 20]]) {
    assert.ok(first.get(key) - onset <= max * MIN, key);
    assert.equal(pages.get(key).length, 3, key);
    assert.equal(pages.get(key)[1] - pages.get(key)[0], 24 * HOUR, key);
    assert.equal(pages.get(key)[2] - pages.get(key)[1], 24 * HOUR, key);
  }
});

for (const op of ["put", "verify", "plan", "list"]) {
  for (const status of [403, 503]) {
    test(`${op} ${status} for three days pages when the job reports a store problem`, async () => {
      const f = await fixture();
      for (const day of [0, 1, 2]) {
        const at = T0 + day * 24 * HOUR;
        await f.healthy(at);
        await f.row("job", at - 15 * MIN, { problems: 1, detail: JSON.stringify({ first: { op, status } }) });
        await f.row("job", at, { problems: 1, detail: JSON.stringify({ first: { op, status } }) });
        assert.equal(has(await f.check(at), FAILING), true);
      }
      assert.equal(f.env.ALERT_EMAIL.sent.length, 3);
    });
  }
}

test("pruning catches up after a seven-day gap in batches of at most 1000", (t) => {
  const db = new FakeD1().applyDir(dir("../../s3-bridge/migrations/")).db;
  const insert = db.prepare("INSERT INTO recovery_copy_log(at, kind, pass) VALUES (?, ?, ?)");
  const row = (kind, at) => insert.run(at, kind, at);
  const prune = readFileSync(new URL("../../s3-bridge/src/recovery_log_prune.sql", import.meta.url), "utf8");
  const cutoff = T0 - 7 * 24 * HOUR;
  db.exec("BEGIN");
  for (let n = 1; n <= 30_240; n++) row("job", cutoff - n * 20_000);
  row("walk", cutoff - 1);
  row("audit", cutoff - 1);
  for (const kind of ["job", "walk", "audit"]) row(kind, cutoff);
  db.exec("COMMIT");
  const plan = db.prepare(`EXPLAIN QUERY PLAN ${prune}`).all(cutoff).map((r) => r.detail);
  assert.ok(plan.some((s) => s.includes("USING COVERING INDEX recovery_copy_log_kind_at (kind=? AND at<?)")), plan.join("; "));
  assert.ok(!plan.some((s) => s.includes("TEMP B-TREE")), plan.join("; "));
  const counts = Array.from({length: 32}, () => db.prepare(prune).run(cutoff).changes);
  assert.deepEqual(counts, [...Array(30).fill(1000), 242, 0]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM recovery_copy_log WHERE at >= ?").get(cutoff).n, 3);
  assert.equal(db.prepare("SELECT count(*) AS n FROM recovery_copy_log WHERE at < ?").get(cutoff).n, 0);
  t.diagnostic(`prune: ${plan.join("; ")}; removed 30,242 expired rows in 31 capped batches`);
});

test("PostgreSQL prunes duplicate telemetry in bounded batches", async () => {
  const { db, healthy, row } = await fixture();
  const prune = readFileSync(new URL("../../s3-bridge/src/recovery_log_prune_pg.sql", import.meta.url), "utf8")
    .replace("?1", "$1");
  const cutoff = T0 - 7 * 24 * HOUR;
  await db.query(
    "INSERT INTO recovery_copy_log(at, kind, pass) SELECT $1::bigint - n, 'job', $1 FROM generate_series(1, 2000) n",
    [cutoff],
  );
  for (const kind of ["job", "walk", "audit"]) {
    await row(kind, cutoff - 1);
    await row(kind, cutoff - 1);
  }
  await healthy(cutoff);
  await db.query("ANALYZE recovery_copy_log");
  for (const count of [1000, 1000, 6, 0]) {
    assert.equal((await db.query(prune, [cutoff])).rowCount, count);
  }
  const { rows } = await db.query("SELECT at, kind FROM recovery_copy_log ORDER BY kind");
  assert.deepEqual(rows, ["audit", "job", "walk"].map((kind) => ({ kind, at: String(cutoff) })));
});

test("indexed PostgreSQL readings at one job per two seconds, healthy and saturated", async (t) => {
  const { db, row, check } = await fixture();
  await db.query(
    `INSERT INTO recovery_copy_log(at, kind, pass)
      SELECT $1::bigint - n * 2000, 'job', $1 - (n / 450) * 900000
      FROM generate_series(1, 10800) n`,
    [T0],
  );
  await db.query(
    `INSERT INTO recovery_copy_log(at, kind, pass, checked)
      SELECT $1::bigint - n * 900000, 'audit', $1 - n * 900000, CASE WHEN n = 1 THEN 1 ELSE 0 END
      FROM generate_series(1, 672) n`,
    [T0],
  );
  await row("walk", T0 - MIN);
  await db.query("ANALYZE recovery_copy_log");
  const failing = [T0, T0 - 6 * HOUR];
  const stale = [T0, T0 - 2 * HOUR, T0 - 48 * HOUR];
  for (const [name, params, indexes] of [
    ["failing", failing, /recovery_copy_log_problem_at/],
    ["stale", stale, /recovery_copy_log_swept_at/],
    ["audit", [T0, T0 - 2 * HOUR, T0 - 24 * HOUR, T0 - HOUR, T0 - 50 * HOUR], /recovery_copy_log_kind_at/],
  ]) {
    const { rows } = await db.query(`EXPLAIN ${SQL[name]}`, params);
    const plan = rows.map((r) => r["QUERY PLAN"]).join("\n");
    assert.match(plan, indexes);
    assert.doesNotMatch(plan, /Seq Scan on recovery_copy_log/);
    t.diagnostic(plan);
  }
  assert.equal((await db.query(SQL.failing, failing)).rows.length, 0);
  assert.equal((await db.query(SQL.stale, stale)).rows[0].sweep_at, null);
  await row("job", T0, { swept: 1 });
  assert.equal((await db.query(SQL.stale, stale)).rows[0].sweep_at, String(T0));
  assert.equal(has(await check(T0), FAILING), false);
  await db.query("UPDATE recovery_copy_log SET problems = 1 WHERE kind = 'job' AND pass = $1", [T0 - 15 * MIN]);
  const { rows } = await db.query(SQL.failing, failing);
  assert.equal(rows.length, 200);
  assert.equal(new Set(rows.map((r) => r.pass)).size, 1, "the 200 row cap fails safe even for one pass");
  assert.equal(has(await check(T0), FAILING), true);
});
