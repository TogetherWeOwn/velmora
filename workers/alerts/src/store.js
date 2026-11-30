// Alert state on the Worker's own D1 (binding STATE): dedupe, the
// per-key rate limit, the daily cap, and what the digest reports.

export const HOUR = 3_600_000;
export const DAY = 24 * HOUR;
// Event alerts (host, ci) have no "still holds" signal: one that has not
// been reported again for this long counts as resolved.
export const EVENT_TTL = 2 * HOUR;

export async function getMeta(db, k) {
  const r = await db.prepare("SELECT v FROM meta WHERE k = ?1").bind(k).first();
  return r ? JSON.parse(r.v) : null;
}

export async function setMeta(db, k, v) {
  await db
    .prepare("INSERT INTO meta(k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v")
    .bind(k, JSON.stringify(v))
    .run();
}

export async function setMetaIfAbsent(db, k, v) {
  await db.prepare("INSERT INTO meta(k, v) VALUES (?1, ?2) ON CONFLICT(k) DO NOTHING")
    .bind(k, JSON.stringify(v)).run();
}

/**
 * Records that `a` holds now. A key that was not active starts a new
 * active run (active_since = now). Returns the row after the update,
 * or null if this mail occurrence was already counted.
 */
export async function observe(db, a, now, { mailOccurrence } = {}) {
  const insert = mailOccurrence === undefined ? "VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6, 1) " :
    "SELECT ?1, ?2, ?3, ?4, ?5, 1, ?6, ?6, 1 WHERE changes() = 1 ";
  const observation = db.prepare(
    "INSERT INTO alerts(key, source, severity, title, detail, active, active_since, last_seen_at, seen_unsent) " + insert +
      "ON CONFLICT(key) DO UPDATE SET source = excluded.source, severity = excluded.severity, " +
      "  title = excluded.title, detail = excluded.detail, " +
      "  active_since = CASE WHEN alerts.active = 1 THEN alerts.active_since ELSE ?6 END, " +
      "  sent_in_run = CASE WHEN alerts.active = 1 THEN alerts.sent_in_run ELSE 0 END, " +
      "  active = 1, last_seen_at = ?6, seen_unsent = alerts.seen_unsent + 1 " +
      "RETURNING key, source, severity, title, detail, active_since, last_seen_at, last_sent_at, seen_unsent, sent_in_run",
  ).bind(a.key, a.source, a.severity ?? "page", a.title, a.detail, now);
  if (mailOccurrence === undefined) return observation.first();
  // D1 executes a batch in a single transaction, in order. Count only
  // when the immediately preceding insert reserved a new occurrence.
  const [, result] = await db.batch([
    db.prepare("INSERT OR IGNORE INTO mail_idem(key, at) VALUES (?1, ?2)").bind(mailOccurrence, now),
    observation,
  ]);
  return result.results?.[0] ?? null;
}

/**
 * Marks cron keys that did not hold in this tick as resolved, except those
 * for which `keep(key)` is true (their reading failed this tick).
 */
export async function resolveCron(db, activeKeys, now, keep = () => false) {
  const rows = (
    await db.prepare("SELECT key FROM alerts WHERE source = 'cron' AND active = 1").all()
  ).results;
  const held = new Set(activeKeys);
  const gone = rows.map((r) => r.key).filter((k) => !held.has(k) && !keep(k));
  for (const k of gone) {
    await db
      .prepare("UPDATE alerts SET active = 0, resolved_at = ?2, seen_unsent = 0 WHERE key = ?1")
      .bind(k, now)
      .run();
  }
  return gone;
}

/** A complete, fresh queue reading may close its own alert. */
export async function resolveQueueLag(db, key, now) {
  await db.prepare(
    "UPDATE alerts SET active = 0, resolved_at = ?2, seen_unsent = 0 " +
      "WHERE key = ?1 AND source = 'queue' AND active = 1 AND last_seen_at < ?2",
  ).bind(key, now).run();
}

/** Event alerts (host, ci) reported again after their last email: retried by the tick. */
export async function unsentEvents(db) {
  return (
    await db
      .prepare(
        "SELECT key, source, severity, title, detail, active_since, last_seen_at, last_sent_at, seen_unsent, sent_in_run " +
          "FROM alerts WHERE source NOT IN ('cron', 'queue') AND active = 1 AND severity = 'page' AND seen_unsent > 0",
      )
      .all()
  ).results ?? [];
}

/** Resolves event alerts not reported for EVENT_TTL. */
export async function expireEvents(db, now) {
  await db
    .prepare(
      "UPDATE alerts SET active = 0, resolved_at = ?1, seen_unsent = 0 " +
        "WHERE source NOT IN ('cron', 'queue') AND active = 1 AND last_seen_at < ?2 " +
        "  AND (seen_unsent = 0 OR severity <> 'page')",  // never drop a report not yet emailed
    )
    .bind(now, now - EVENT_TTL)
    .run();
}

export async function sentSince(db, since, kind = "alert") {
  const r = await db
    .prepare("SELECT count(*) AS n FROM sends WHERE at >= ?1 AND kind = ?2")
    .bind(since, kind)
    .first();
  return Number(r?.n ?? 0);
}

/**
 * The wait before the next email of an active run that has sent `sentInRun`
 * emails: none before the first, then 1 h, 2 h, 4 h ... up to 24 h. A new
 * active run (the condition cleared and came back) starts at the first again,
 * but never sooner than an hour after the last email for the key.
 */
export function reminderGap(sentInRun) {
  if (sentInRun <= 0) return HOUR;
  return Math.min(DAY, HOUR * 2 ** (sentInRun - 1));
}

/**
 * The wait after the `sentInRun`-th email of a row: reminder backoff for
 * cron, queue and mail conditions; one hour for reports (host, ci), each a new event.
 */
export function gapFor(row, sentInRun) {
  if (row.source === "cron" && row.key.startsWith("recovery-copy-")) return sentInRun <= 0 ? HOUR : DAY;
  return row.source === "cron" || row.source === "queue" || row.source.startsWith("mail:") ? reminderGap(sentInRun) : HOUR;
}

/**
 * Claims the right to email for this key now: at most one email per key
 * per hour (less often while it keeps holding), and none past the daily cap. The claim is one conditional
 * UPDATE, so a cron tick and a report racing for the same key send once.
 * Returns the claimed row (with the number of reports it covers), or null.
 */
export async function claimSend(db, row, now, { forMs = 0, dailyCap = 30, mailDailyCap = 10 } = {}) {
  if (row.severity !== "page") return null;
  if (now - Number(row.active_since) < forMs) return null;
  const gap = gapFor(row, Number(row.sent_in_run ?? 0));
  // Not due for this key: nothing is held back, whatever the cap.
  if (row.last_sent_at != null && Number(row.last_sent_at) > now - gap) return null;
  const isMail = row.source.startsWith("mail:");
  const kind = isMail ? "mail" : "alert";
  if ((await sentSince(db, now - DAY, kind)) >= (isMail ? mailDailyCap : dailyCap)) {
    if (!isMail) await setMeta(db, "cap_hit_at", now);
    return null;
  }
  const claimed = await db
    .prepare(
      "UPDATE alerts SET last_sent_at = ?2, seen_unsent = 0 " +
        "  , sent_in_run = sent_in_run + 1 " +
        "WHERE key = ?1 AND active = 1 AND (last_sent_at IS NULL OR last_sent_at <= ?3) " +
        "  AND (?4 IS NULL OR seen_unsent = ?4) " +
        "RETURNING key, source, title, detail, active_since",
    )
    // An aggregated mail row can gain occurrences between observation and
    // claim. Leave those pending rather than clearing an uncounted report.
    .bind(row.key, now, now - gap, isMail ? Number(row.seen_unsent) : null)
    .first();
  if (!claimed) return null;
  await db.prepare("INSERT INTO sends(at, key, kind) VALUES (?1, ?2, ?3)").bind(now, row.key, kind).run();
  // The email carries what the row says now (a report may have replaced
  // the detail after `row` was read), not the older copy.
  return { ...row, ...claimed, covered: Number(row.seen_unsent), prevSentAt: row.last_sent_at ?? null };
}

/** Gives a claim back after the email could not be sent. */
export async function unclaimSend(db, claim, now) {
  await db
    .prepare("UPDATE alerts SET last_sent_at = ?2, seen_unsent = seen_unsent + ?3, sent_in_run = max(sent_in_run - 1, 0) " +
        "WHERE key = ?1 AND last_sent_at = ?4")
    .bind(claim.key, claim.prevSentAt, claim.covered, now)
    .run();
  await db.prepare("DELETE FROM sends WHERE key = ?1 AND at = ?2 AND kind IN ('alert', 'mail')").bind(claim.key, now).run();
}

export async function recordDlq(db, queue, count, sample, now, msgId = null) {
  await db
    .prepare("INSERT INTO dlq(at, queue, count, sample, msg_id) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(msg_id) DO NOTHING")
    .bind(now, queue, count, sample, msgId)
    .run();
}

export async function dlqSince(db, since) {
  const r = await db.prepare("SELECT coalesce(sum(count), 0) AS n FROM dlq WHERE at >= ?1").bind(since).first();
  return Number(r?.n ?? 0);
}

export async function prune(db, now) {
  await db.prepare("DELETE FROM sends WHERE at < ?1").bind(now - 8 * DAY).run();
  await db.prepare("DELETE FROM dlq WHERE at < ?1").bind(now - 30 * DAY).run();
}

export async function pruneMailIdem(db, now) {
  await db.prepare("DELETE FROM mail_idem WHERE key IN (SELECT key FROM mail_idem WHERE at < ?1 ORDER BY at LIMIT 1000)")
    .bind(now - 8 * DAY).run();
}

/** What the daily digest lists. */
export async function digestData(db, now) {
  const since = now - DAY;
  const all = async (sql, ...p) => (await db.prepare(sql).bind(...p).all()).results ?? [];
  return {
    active: await all(
      "SELECT key, severity, title, detail, active_since, last_sent_at FROM alerts WHERE active = 1 ORDER BY active_since",
    ),
    resolved: await all(
      "SELECT key, title, resolved_at FROM alerts WHERE active = 0 AND resolved_at >= ?1 ORDER BY resolved_at",
      since,
    ),
    info: await all(
      "SELECT key, title, detail, last_seen_at FROM alerts WHERE severity = 'info' AND last_seen_at >= ?1 ORDER BY last_seen_at",
      since,
    ),
    emailsSent: (await sentSince(db, since, "alert")) + (await sentSince(db, since, "mail")),
    dlq24h: await dlqSince(db, since),
    dlqSample: (await db.prepare("SELECT sample FROM dlq WHERE at >= ?1 ORDER BY at DESC LIMIT 1").bind(since).first())
      ?.sample,
  };
}
