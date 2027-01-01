# velmora-alerts

A small Worker that emails the operator when velmora needs attention. It
runs apart from the S3 Worker, so it can still run when S3 is unavailable.

## What it watches

Every 5 minutes it reads the S3 Worker's PostgreSQL catalogue over the
uncached, read-only Hyperdrive binding. The outbox and recovery-copy
readings use indexed lookups with row or time bounds. Each condition
below emails when it holds:

| Key | Holds when | Emails after |
|---|---|---|
| `posting-stalled` | the oldest due post row has been due 30 min and has not changed since the last tick (a post job's every outcome moves it, and the dispatcher sends the oldest first) | 30 min more |
| `post-failing`, `verify-failing` | at least half of the 20 soonest rows of the stage (3 rows or more) have `FAILING_ATTEMPTS` (3) or more attempts: jobs run and fail, which moves the head and hides it from the two checks around this one | 30 min |
| `queue-lag:post`, `queue-lag:verify` | the oldest message in an enabled queue type exceeds its staging threshold | on the next minute tick |
| `verify-backlog` | the oldest due verify row has waited over `VERIFY_BACKLOG_ALERT_SECS` (12 h) | at once |
| `dlq` | at least `DLQ_ALERT_MIN` (1) messages reached the dead-letter queue in the last hour | at once |
| `outbox-dead` | outbox rows are in stage `dead` | at once |
| `provider-cooldown:<id>` | a provider is cooling (skipped) | 15 min |
| `recovery-copy-*` | offsite copy passes fail, a sweep or walk goes stale, or an audit needs attention | at once |
| `catalog-export-stale` | the newest export manifest in the export bucket is over 26 h old (listed hourly) | at once |
| `check-error` | a reading failed (its check did not run) | 15 min |

It also takes reports on `POST /v1/alert` (bearer `INGEST_TOKEN`) from:

- the operator host: migration and health-check alert files, a cost
  meter jump, a failed export run, and a rollback seen in the Worker's
  deployments;
- CI: the `deploy-alert` job when the production deploy fails.

A reporter is any script that can POST JSON with the token. The
operator host's own feeder is private to that host, as are its paths.

```json
{ "source": "host", "key": "run48", "title": "...", "detail": "...", "severity": "page" }
```

`severity: "info"` goes to the digest only.

Mail Workers use a service binding to `velmora-alerts` with `entrypoint =
"MailAlerts"`. The named entrypoint accepts `POST /v1/alert` for `mail:<event>`
sources; the public URL rejects them even with a valid bearer token. Apply
`migrations/0003_mail_idem.sql` to the alerts state database, then set
`MAIL_ALERTS_ENABLED=on` in the alerts deploy config before callers bind to
`MailAlerts`. The receiver stores a fixed title and no caller detail. Reports
are grouped by event code, use the reminder backoff, and page under a separate
`MAIL_DAILY_EMAIL_CAP` (10 per 24 h) so they cannot spend the host and CI budget. An optional
`Idempotency-Key` must match the JSON `key`; repeats of the same source and
key do not add another occurrence within the eight-day retention window.

## Email rules

- **Per key:** one email, then reminders while it keeps holding, after
  1 h, 2 h, 4 h, and so on, up to once a day. A key never emails twice
  within an hour.
- **Cap:** at most `DAILY_EMAIL_CAP` (30) alert emails in 24 h, a soft
  limit (sends racing at the limit can pass it by one or two). When it
  holds an email back, one notice says so; held alerts still show in the
  digest.
- **Reports inside the hour:** a key reported again inside its hour is
  emailed by the first tick after the hour.
- **Daily digest** at 07:30 UTC: what holds, what cleared, the notices,
  dead-letter counts and the current figures. It arrives every day, so
  if it stops, alerting itself is down.
- **Dead-letter queue:** the Worker is the queue's only consumer. It keeps
  a count and one sample per batch for 30 days, then acknowledges. Each
  dead-lettered job's outbox row is still due, and the S3 Worker's
  dispatcher sends it again, so acknowledging loses no work.
- **Failed send:** the claim is given back and the next tick retries.
- **Outside monitor (optional):** set `HEARTBEAT_URL` for catalogue checks and digests. Their runs
  ping it (`<url>/fail` if the run threw or an email could not be sent). If the pings stop, the outside
  monitor emails you.

## Cost

Email goes through the `send_email` binding to a verified Email Routing
destination address. That is free on every plan, and needs no sending
domain. The rest:

- 8,640 cron runs a month;
- ten PostgreSQL statements per catalogue snapshot;
- a few thousand writes to the Worker's own D1;
- about 720 R2 list calls a month.

These figures apply to the default schedule. The opt-in queue-lag check adds up to
43,200 minute ticks per 30-day month, with one metrics call per configured shard each tick.

## Setup

1. **Email Routing.** Enable it on a zone of the account, add the
   operator's address under Email Routing, then Destination addresses,
   and click the link in the verification email. The sender (`ALERT_FROM`)
   is any address on that zone.
2. **State database.** `wrangler d1 create velmora-alerts`, then
   `wrangler d1 migrations apply velmora-alerts --remote`. After this first setup the
   production deploy applies each new migration. Don't do that by hand: `main` can be
   ahead of the version that serves.
3. **Production config.** The protected `deploy alerts (production)` job in
   `.github/workflows/deploy-production.yml` compares the checked-out alerts revision to
   the active version. It retains the active Worker's sender and state
   database and takes these variables from the production environment:
   - `VELMORA_HYPERDRIVE_READ_ID`, shared with the S3 Worker;
   - `ALERTS_INGEST_URL`, the alerts Worker URL used by the smoke check.
4. **Secrets.** For initial setup, use the rendered alerts config and pass
   values on stdin:

   ```sh
   wrangler secret put ALERT_EMAIL_TO -c <copy>
   wrangler secret put INGEST_TOKEN -c <copy>
   wrangler secret put HEARTBEAT_URL -c <copy>   # optional
   ```

   Use URLs that are safe to retain in traces for `HEARTBEAT_URL` and
   `QUEUE_LAG_HEARTBEAT_URL`. Workers Traces records outbound URL paths,
   which can include a monitor credential.
5. **CI reports.** In the `production` environment, set the secret
   `ALERTS_INGEST_TOKEN` (the same token).

The thresholds are vars; their defaults are in `src/checks.js`.

## Tests

```sh
npm ci --ignore-scripts
ALERTS_TEST_PG_URL=postgresql://localhost/velmora_test npm test
```

Use Node 22.13 or later and a disposable PostgreSQL 18 database whose
test role can create schemas. The tests run this Worker's state SQL on
SQLite and the S3 Worker's catalogue SQL on PostgreSQL, using the schema
and indexes in `workers/s3-bridge/pg`.

Use an isolated hosted Alerts deployment to test Cloudflare's query
redaction. Set `CLOUDFLARE_ACCOUNT_ID` and an observability read token
in `CLOUDFLARE_API_TOKEN`, then run:

```sh
python3 -I test/observability-redaction.py STAGING_WORKER STAGING_URL
```

The test uses synthetic token and SigV4 query parameters and checks
the retained invocation logs and root spans for both requests.

## Queue lag in staging

Queue lag uses queue producer metrics. It is off until the alerts deployment has both
`QUEUE_LAG_BINDINGS` and a `* * * * *` cron trigger. Use a comma-separated list of the
producer binding names for all post and verify shards, matching the S3 Worker names.
Attach only the staging queues when deploying to staging. Set `QUEUE_LAG_POST_SECONDS`
and `QUEUE_LAG_VERIFY_SECONDS` for the queue types listed. Pick thresholds that account
for intentional message delays. The alert state and email destination should also be
specific to staging. To monitor the minute checks externally, set
`QUEUE_LAG_HEARTBEAT_URL` to a separate dead-man monitor URL. Failed reads, configuration
errors, and failed email sends ping its `/fail` endpoint. Queue and catalogue health
have separate monitors so one runner's success cannot clear the other's failure.
If both settings use the same URL, queue checks still run and email as usual.
The Worker logs the configuration error and suppresses the queue heartbeat.

The first minute tick that sees an oldest timestamp beyond its threshold records a page.
A partial metrics failure preserves an existing alert. A complete below-threshold
reading resolves it, including if the email failed or was capped before recovery. Existing
per-key reminders and daily email limits apply.

For an acceptance test, hold consumption on one isolated queue, enqueue a synthetic
message, and record the threshold crossing and email arrival times. Verify that the
first page arrives within five minutes, then resume consumption and verify recovery.
Repeat with a working shard and an unavailable metrics binding to exercise partial
reads. Keep the thresholds, elapsed time and redacted results in the drill receipt.
