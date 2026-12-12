const MIN = 60_000;
const HOUR = 60 * MIN;

export const DEFAULTS = Object.freeze({
  POST_STALL_SECS: 1800,
  VERIFY_BACKLOG_ALERT_SECS: 43200,
  PROVIDER_COOLDOWN_ALERT_SECS: 900,
  DLQ_ALERT_MIN: 1,
  EXPORT_MAX_AGE_SECS: 26 * 3600,
  FAILING_ATTEMPTS: 3,
});

export function readingOf(key) {
  if (key === "posting-stalled") return "post head";
  if (key === "verify-backlog") return "verify head";
  if (key === "post-failing") return "post attempts";
  if (key === "verify-failing") return "verify attempts";
  if (key === "outbox-dead") return "dead rows";
  if (key.startsWith("provider-cooldown:")) return "provider health";
  if (key === "catalog-export-stale") return "export list";
  if (key.startsWith("recovery-copy-")) return "recovery copy";
  return null;
}

export function setting(env, name) {
  const raw = env?.[name];
  if (raw !== undefined && raw !== null && raw !== "") {
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return DEFAULTS[name];
}

function ageText(ms) {
  if (ms < HOUR) return `${Math.round(ms / MIN)} min`;
  return `${(ms / HOUR).toFixed(1)} h`;
}

export function evaluate(snap, env = {}) {
  const now = snap.now;
  const out = [...(snap.recovery ?? [])];

  const stallMs = setting(env, "POST_STALL_SECS") * 1000;
  const head = snap.postHead;
  if (
    head &&
    now - head.nextAt >= stallMs &&
    snap.prevPostHead &&
    snap.prevPostHead.id === head.id &&
    snap.prevPostHead.nextAt === head.nextAt
  ) {
    out.push({
      key: "posting-stalled",
      title: "Posting stalled",
      detail:
        `Posts are due, and the oldest due post row has not moved: due for ${ageText(now - head.nextAt)}. ` +
        "No post job is finishing. Check provider health and the post queues in /_admin/status.",
      forMs: stallMs,
    });
  }

  const failAt = setting(env, "FAILING_ATTEMPTS");
  for (const stage of ["post", "verify"]) {
    const a = snap.attempts?.[stage] ?? [];
    const bad = a.filter((n) => n >= failAt).length;
    if (a.length >= 3 && bad * 2 >= a.length) {
      out.push({
        key: `${stage}-failing`,
        title: stage === "post" ? "Posting keeps failing" : "Verifying keeps failing",
        detail:
          `${bad} of the ${a.length} soonest ${stage} rows have ${failAt} or more attempts: ` +
          `${stage} jobs run but do not succeed. Check provider health in /_admin/status, and the ` +
          "rows' last_error in the outbox.",
        forMs: stallMs,
      });
    }
  }

  const verifyMax = setting(env, "VERIFY_BACKLOG_ALERT_SECS") * 1000;
  if (snap.verifyHead && now - snap.verifyHead.nextAt >= verifyMax) {
    out.push({
      key: "verify-backlog",
      title: "Verify backlog is old",
      detail:
        `The oldest due verify row has waited ${ageText(now - snap.verifyHead.nextAt)} ` +
        `(threshold ${ageText(verifyMax)}). Unverified copies stay pinned in R2 until it clears.`,
      forMs: 0,
    });
  }

  const dlqMin = setting(env, "DLQ_ALERT_MIN");
  if (dlqMin > 0 && snap.dlqLastHour >= dlqMin) {
    out.push({
      key: "dlq",
      title: "Dead-letter queue has messages",
      detail:
        `${snap.dlqLastHour} job message(s) reached the dead-letter queue in the last hour ` +
        "(their retries ran out). The dispatcher sends a due row again, so this is a symptom: find the cause.",
      forMs: 0,
    });
  }

  if (snap.deadRows > 0) {
    out.push({
      key: "outbox-dead",
      title: "Outbox rows are dead",
      detail:
        `${snap.deadRows >= 1000 ? "1000 or more" : snap.deadRows} outbox row(s) are in stage 'dead': ` +
        "their attempts ran out and nothing retries them.",
      forMs: 0,
    });
  }

  const coolMs = setting(env, "PROVIDER_COOLDOWN_ALERT_SECS") * 1000;
  for (const p of snap.providers ?? []) {
    if (p.coolingUntil > now) {
      out.push({
        key: `provider-cooldown:${p.id}`,
        title: `Provider ${p.id} cooling down`,
        detail:
          `Provider ${p.id} is skipped (cooling) until ${new Date(p.coolingUntil).toISOString()}` +
          (p.reason ? `; last failure: ${p.reason}` : "") +
          ".",
        forMs: p.coolingUntil - now >= coolMs ? 0 : coolMs,
      });
    }
  }

  if (snap.exportNewestAt !== undefined) {
    const maxAge = setting(env, "EXPORT_MAX_AGE_SECS") * 1000;
    if (snap.exportNewestAt === null || now - snap.exportNewestAt > maxAge) {
      out.push({
        key: "catalog-export-stale",
        title: "Catalogue export missing",
        detail:
          snap.exportNewestAt === null
            ? "No complete catalogue export (manifest) was found."
            : `The newest complete catalogue export is ${ageText(now - snap.exportNewestAt)} old ` +
              `(limit ${ageText(maxAge)}). The daily export failed or did not run.`,
        forMs: 0,
      });
    }
  }

  if ((snap.errors ?? []).length > 0) {
    out.push({
      key: "check-error",
      title: "Alert checks could not read",
      detail: `Some readings failed, so their checks did not run: ${snap.errors.join("; ")}`,
      forMs: 15 * MIN,
    });
  }

  return out;
}

export function figures(snap) {
  const now = snap.now;
  const failed = new Set((snap.errors ?? []).map((e) => e.split(":")[0]));
  const na = (reading, text) => (failed.has(reading) ? "could not read" : text);
  const age = (h) => (h ? ageText(now - h.nextAt) : "none due");
  const lines = [
    `oldest due post row: ${na("post head", age(snap.postHead))}`,
    `oldest due verify row: ${na("verify head", age(snap.verifyHead))}`,
    `oldest due release row: ${na("release head", age(snap.releaseHead))}`,
    `dead outbox rows: ${na("dead rows", snap.deadRows)}`,
    `providers cooling: ${na("provider health", (snap.providers ?? []).filter((p) => p.coolingUntil > now).map((p) => p.id).join(", ") || "none")}`,
  ];
  if (snap.exportNewestAt !== undefined) {
    lines.push(
      `newest catalogue export: ${snap.exportNewestAt === null ? "none" : ageText(now - snap.exportNewestAt) + " old"}`,
    );
  }
  return lines;
}
