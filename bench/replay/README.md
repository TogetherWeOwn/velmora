# Replay: the production request mix on a staging stack

Proof harness for cost floors. It replays the measured S3 request mix
against an isolated staging deployment for a long window (72 hours or more),
then reads the providers' own meters back and judges each floor target.

1. `mix.py --days 3 --out mix.json` reads the S3 Worker's request points in
   Analytics Engine and writes hourly rates and size bands. It keeps
   aggregate counts only.
2. `replay.py run --mix mix.json --endpoint https://<staging> --bucket B
   --state DIR --hours 72 --scale 4` issues the mix on a seeded Poisson
   schedule: single and multipart uploads of seeded pseudo-random bytes,
   object GETs checked by length and SHA-256, HEADs, listings, deletes and
   requests for missing keys. It first seeds two objects per GET size band,
   so reads keep the measured sizes. A restart continues the schedule. It
   stops at `--max-upload-gb`.
3. `replay.py verify` reads every live object back and checks its digest.
   That is the data-loss check.
4. `readback.py report` reads Cloudflare GraphQL analytics (R2 operations
   and storage by bucket, queue operations, Worker requests and CPU) and the
   PostgreSQL transaction count (`readback.py pg-snapshot` before and
   after). It prices them with `bench/prices.json` and judges every target.
   With an idle window from the same stack (and its own PostgreSQL
   snapshots), it also projects the floors to a planning load. A final
   report passes only for a finished run with no requests lost to an
   interruption and a full `verify` after the window; `--interim` judges the
   targets without a verdict. Final verdicts also require a run ID on the
   summary and every receipt row, and pinned request counts. Use `--interim`
   to read metrics from older receipts without that evidence. Missing meters
   stop the report instead of pricing as zero. `replay.py cleanup` deletes the
   run's prefix (every version, in a versioned bucket).

The endpoint must be an HTTPS origin whose first host label names
`staging`, `drill` or `fp`. Every request is checked against it before it is
sent. Give the replay a staging-only key for one bucket.

Limits of the model: a GET with no Content-Length counts as a listing. Parts
are the 8–16 MiB uploads of clients that sent CreateMultipartUpload: the
request points carry no S3 operation name, and the Worker's structured
request log is not retained where it can be queried. The floors are judged on
the traffic actually replayed, so this shapes the workload; it does not change
how a window is priced. Ranged
GETs and conditional requests are replayed as whole-object requests. Requests
that `mix.py` cannot classify are counted under `not_replayed_per_hour` in
the summary. Attribution is bucket-wide, as in the production readbacks.
Writes, queue operations and catalogue transactions count as ingest, and
reads count as downloads.
