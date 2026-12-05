// Readings of the S3 Worker's PostgreSQL catalogue and export bucket (R2).
//
// Read-only: every statement here is a SELECT. The outbox reads use
// the stage and next_at index:
//   - the oldest due row of a stage: outbox_due (stage, next_at), 1 row;
//   - dead rows: outbox_due, at most DEAD_CAP rows (normally none);
//   - the attempts of the 20 soonest rows of a stage: outbox_due, 20 rows.
// The provider_health table has one row per known provider.

import { Client } from "pg";
import { recoveryConditions } from "./recovery.js";

export const DEAD_CAP = 1000;

export const SQL = Object.freeze({
  head:
    "SELECT extent_id, next_at FROM outbox WHERE stage = $1 AND next_at <= $2 " +
    "ORDER BY next_at, seq LIMIT 1",
  dead: `SELECT count(*) AS n FROM (SELECT 1 FROM outbox WHERE stage = 'dead' LIMIT ${DEAD_CAP})`,
  providers: "SELECT provider_id, cooldown_until, last_failure_reason FROM provider_health",
  // The attempts of the 20 soonest rows of a stage, due or not: a row that
  // fails is put back with a later next_at, so when every attempt fails
  // the soonest rows carry high counts too. Healthy production: 0 or 1.
  // Ordered along outbox_due; reads the 20 table rows (attempts and
  // last_error are not in the index).
  attempts: "SELECT attempts, last_error FROM outbox WHERE stage = $1 ORDER BY next_at, seq LIMIT 20",
});

// Complete exports: d1/<database>/<restore point ms>.sql (one object, as
// workers/s3-bridge/ops/catalog-export.sh writes it) or
// d1/<database>/<restore point ms>.manifest.json (a split export, whose
// manifest is written last; its parts alone are an incomplete export).
export const EXPORT_PREFIX = "d1/velmora-catalog/";

async function head(query, stage, now) {
  const [r] = await query(SQL.head, [stage, now]);
  return r ? { id: String(r.extent_id), nextAt: Number(r.next_at) } : null;
}

/** Newest complete export time (ms) among the recent ones; null when none. */
export async function newestExport(bucket, now, prefix = EXPORT_PREFIX) {
  // Keys sort by their 13-digit ms, so listing from three days back reads
  // a few keys, however many exports have piled up before that.
  const startAfter = `${prefix}${String(now - 3 * 86_400_000).padStart(13, "0")}`;
  let newest = null;
  let cursor;
  do {
    const page = await bucket.list({ prefix, startAfter, cursor, limit: 1000 });
    for (const o of page.objects) {
      const m = /^(\d{13})\.(?:manifest\.json|sql)$/.exec(o.key.slice(prefix.length));
      if (m) newest = Math.max(newest ?? 0, Number(m[1]));
    }
    // "More to come" with no cursor is an error, never the end: a
    // listing that stopped there could miss the newest export.
    if (page.truncated && !page.cursor) throw new Error("list: more to come and no cursor");
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return newest;
}

/**
 * Takes the readings. A reading that fails is left out and named in
 * `errors`; the others still count.
 * opts.checkExport: list the export bucket this tick (hourly is enough).
 */
export async function readSnapshot(env, now, opts = {}) {
  const snap = {
    now,
    postHead: null,
    verifyHead: null,
    releaseHead: null,
    deadRows: 0,
    providers: [],
    attempts: { post: [], verify: [] },
    errors: [],
  };
  if (env.CATALOG_PG_R) {
    let client;
    const query = async (sql, params) => (await client.query(sql, params)).rows;
    const tries = [
      ["recovery copy", async () => (snap.recovery = await recoveryConditions(query, now, opts.recoveryFirstSeen))],
      ["post head", async () => (snap.postHead = await head(query, "post", now))],
      ["verify head", async () => (snap.verifyHead = await head(query, "verify", now))],
      ["release head", async () => (snap.releaseHead = await head(query, "release", now))],
      ...["post", "verify"].map((stage) => [
        `${stage} attempts`,
        async () => {
          const rows = await query(SQL.attempts, [stage]);
          // A verify that finds articles not yet propagated is put back as
          // a failure (missing-pending) and counts an attempt: that is a
          // scheduled wait, not a failing job.
          snap.attempts[stage] = rows.map((x) =>
            x.last_error === "missing-pending" ? 0 : Number(x.attempts),
          );
        },
      ]),
      ["dead rows", async () => {
        const [row] = await query(SQL.dead);
        snap.deadRows = Number(row.n);
      }],
      [
        "provider health",
        async () => {
          const rows = await query(SQL.providers);
          snap.providers = rows.map((p) => ({
            id: String(p.provider_id),
            coolingUntil: Number(p.cooldown_until ?? 0),
            reason: p.last_failure_reason ? String(p.last_failure_reason).slice(0, 120) : null,
          }));
        },
      ],
    ];
    try {
      client = new Client({
        connectionString: env.CATALOG_PG_R.connectionString,
        connectionTimeoutMillis: 5_000,
        query_timeout: 5_000,
      });
      // Socket failures between statements can be emitted outside query().
      // Read failures below are named without exposing the connection or SQL.
      client.on("error", () => {});
      await client.connect();
      for (const [name, read] of tries) {
        try {
          await read();
        } catch {
          snap.errors.push(`${name}: PostgreSQL read failed`);
        }
      }
    } catch {
      for (const [name] of tries) snap.errors.push(`${name}: PostgreSQL connection failed`);
    } finally {
      await client?.end();
    }
  }
  if (env.EXPORTS && opts.checkExport) {
    try {
      snap.exportNewestAt = await newestExport(env.EXPORTS, now);
    } catch (e) {
      snap.errors.push(`export list: ${String(e?.message ?? e).slice(0, 160)}`);
    }
  }
  return snap;
}
