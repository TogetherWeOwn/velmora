# Benchmark: work, cost and speed per operation

One command per layer, repeatable, so a change can be measured before and
after.

## Large-object staging transfers

Use Python 3.11+ with boto3 and an isolated S3 staging bucket. Set
`AWS_PROFILE` to a staging-only key with access to that bucket. Run the
same fixture size, seed and part size for each arm. Give each upload a
fresh key.

```sh
bench/large-object.py --endpoint "$STAGING_S3" --bucket "$FIXTURE_BUCKET" \
  --key speed-2 --size-mib 8192 upload --concurrency 2
bench/large-object.py --endpoint "$STAGING_S3" --bucket "$FIXTURE_BUCKET" \
  --key speed-16 --size-mib 8192 upload --concurrency 16
bench/large-object.py --endpoint "$STAGING_S3" --bucket "$FIXTURE_BUCKET" \
  --key speed-16 --size-mib 8192 read --concurrency 1 16
```

Upload reports the fixture generator's throughput at the chosen
concurrency, then times part acknowledgments, retries, completion, and
HEAD. Compare upload rates with the generator rate before attributing a
ceiling to the service. Read compares a full GET with bounded parallel ranged GETs,
using the HEAD ETag as a precondition and assembling bytes in order. Each
arm checks exact length and SHA-256 against the regenerated fixture. JSON
measurements use decimal MB/s. The fixture exists only in memory. Tear
down the isolated bucket contents and list open multipart uploads after
collecting the measurements.

## Layer 1: local and deterministic

```sh
bench/run-local.sh [--ref <git ref>] [--name <name>] [--out <dir>] [--tiny <n>] [--late-queue] [--cpu <cpu.json>] [--backend pg|d1]
```

### Backend: the one production runs on

The run measures the catalogue production selects: `CATALOG_BACKEND` in the
top-level `[vars]` of this checkout's `workers/s3-bridge/wrangler.toml`
(`pg` or `pg-frozen` is PostgreSQL through Hyperdrive; anything else is D1).
A measured commit (`--ref`) that selects another backend is refused, and so
is `--backend` naming one production does not use, unless
`BENCH_ALLOW_NONPROD=1` (a comparison, never a cost figure).
`results.json` records both backends and marks comparison-only costs invalid.

PostgreSQL (production since 2026-11-27): the rig runs on a disposable
schema of the database in `VELMORA_TEST_PG_URL` (environment, or the 0600
file named by `BENCH_PG_ENV` holding one line of the form
`VELMORA_TEST_PG_URL=<URL>`). The
database is the bench's alone: `bench/pg_stats.py` refuses to start when
another session uses it, reads the server's transaction counts
and cumulative session counts (`pg_stat_database`) before and after, and
`report.py` compares them with the native meter. An unexpected session
invalidates the run even if it disconnected before the final sample.
Every read is one autocommit transaction, every write
call one explicit transaction (BEGIN, four `SET LOCAL`s, the W1 advisory
lock, its statements, COMMIT). Writes use one Sync by default and one Sync
per statement in `VELMORA_TEST_PG_WRITE_TX=pipeline` or on oversize fallback.
The transaction counts include the rig's own transactions: rig
queries, the test pool's session resets and logins (both test-only:
Hyperdrive owns production sessions), schema setup and teardown, and the
probes' own. Measured on PostgreSQL 18.6: 6 transactions apart at every
scale (source not identified); the run fails when they are more than
`PG_CHECK_TOLERANCE` (10) apart. No D1 replay runs. To keep background
transactions out of the cross-check, use a dedicated bench database with
autovacuum disabled for its fixture tables. The runner leaves database
configuration to its operator.

The PostgreSQL plan is flat-priced (`prices.json` `pg`: PlanetScale PS-40,
$28 a month): there is no per-query bill. The model prices its load share,
`pg_load`: every transaction (read or write) costs
`usd_per_month / ((capacity_write_txns_per_min + capacity_reads_per_min) *
minutes_per_month)`, the plan's measured capacity. It is what a TB of
ingest uses of the plan, not money that moves until the plan has to grow.

The capacity input comes from a 39-minute PS-40 cutover drill on
2026-11-27 in AWS us-east-1. Seven writers sustained 10,800 transactions/min
(slowest minute 10,796) alongside three readers issuing 1,500 reads/min.
Postgres CPU reached 100%, write-lock p99 was 13 ms, loaded read p95 was
16–17 ms, and the drill recorded zero failed operations or full queues.
See [the load tool](../workers/pg-load/README.md) for the workload.

- Runs `crates/velmora-bridge/tests/bench_counts.rs`: the real `Bridge` over
  PostgreSQL (SQLite for D1 runs), in-memory blob stores and a real NNTP client against
  the in-process fake server, with the top-level `[vars]` of
  `workers/s3-bridge/wrangler.toml` (the overrides are listed in the test:
  dev environment for plaintext loopback providers, `VERIFY_MODE=light`,
  `GC_MODE=disposable`, fake providers shaped like production: one post-only
  provider on a backbone that does not count, two read providers on two that
  do).
- Every port is metered and every figure is charged to the operation or
  stage that ran: PostgreSQL transactions, statements and Syncs (or D1 calls,
  statements and rows written),
  R2 operations by price class and bytes, queue messages and redeliveries,
  NNTP connects, posts, STAT/size asks and bodies, invocations.
- The D1 trace of the run is replayed in order through the local D1 runtime
  (`d1-replay.mjs`, wrangler's `getPlatformProxy`), which gives D1's own
  `rows_read` and `rows_written` for every statement. The replay must agree
  with the native run on every call (0 disagreements): a disagreement is a
  call that succeeded in one runtime and failed in the other. Returned rows
  and write effects are not compared call by call. The rows read and
  written that are reported and priced are D1's. The native rows-written
  meter is compared with them label by label: `results.md` and
  `results.json` (`rows_written_check`) say whether it agrees, and where
  not. The two run the same statements from the same state, so they agree
  exactly when both are right (measured: 0 rows apart). The run fails
  (after writing the report) when they are more than `ROWS_WRITTEN_NOISE`
  rows apart in all, or when the replay has nothing to compare. The
  tolerance is 1 row, set to the run-to-run noise of Repeatability below
  (one sampled extent); it is not noise between the two.
- The migrations leave the usage counters off (production switches them on
  with its first recount). The rig starts from the migrations and switches
  them on with the first call of the trace (`ARM_USAGE`, the recount's end
  state over an empty catalogue), so the replay counts them as the native
  run does. Before this, the replay ran with them off: its rows written
  left out every counter-trigger row. `--ref` therefore needs a commit
  with the usage counters (migration 0020 and
  `RusqliteSql::with_schema_unarmed`).
- `report.py` writes `results.json` and `results.md`: per S3 operation, per
  pipeline stage and extent (classes `big` = 16 MiB extents, `mix`, `tiny`),
  the statements that read the most rows, and the cost model.
- `BENCH_VARS=KEY=VALUE,...` (environment) changes Worker variables for one
  run, for example `BENCH_VARS=PARITY=on,POST_SOCKETS=6`. The variables that
  run the rig itself are refused; `results.json` lists the change under
  `bench_vars`, and `report.py --compare` shows it beside the counts.
- `--ref` measures another commit with this checkout's harness (temporary
  worktree and cargo target of its own, removed at the end, so runs may
  overlap). `--tiny <n>` changes the number of small
  objects, to see which figures grow with the size of the catalogue; without
  `--name` or `--out` such a run is named `<sha>-tiny<n>`, apart from the
  full run. `--out` and `--cpu` may be relative to the caller's directory.
- `--late-queue` delivers every queue message of the ingest loop 360 s
  after it is due (one dispatcher period and a minute), with the
  dispatcher on its 5-minute clock whatever is queued: a queue with a
  backlog, where the dispatcher sees a row a handler left due before the
  handler's own job arrives. In the release and delete phases a queued
  message is delivered right after the next dispatcher run, which gives
  the same order (dispatcher first) without the fixed 360 s. The
  counts to read are the dispatcher's messages and rows written
  (`stage:cron`) and `outbox_empty_claims` (claims that found nothing to
  do). Such a run is named `<sha>-late`; compare it only with another
  late-queue run.
- The D1 storage line of the cost model uses the fixture's average
  catalogue bytes per extent over every class, so it moves with `--tiny`
  (more small objects, more rows per byte stored); it is not the footprint
  of a 16 MiB extent alone.
- The dispatcher's runs in the release phase are charged to ingest
  (`stage:cron`); those of the delete phase to `stage:cron_gc`, shown in
  the stage table and not in the ingest price. `GC_MODE=off` skips the wait
  for garbage collection; `SERVER_SIDE_COPY=off` expects 501 from CopyObject.
- `report.py --compare <run A> <run B>` prints the change between two runs.

Repeatability: every figure is a count, and two runs of one commit give
the same counts but for two things. The light check reads a sample of the
extents in full, and the sample is drawn from the extent ids, which are
random: how many extents are read in full, and in which class they fall,
changes from run to run (each one is 1 D1 call, 1 row written and the
bodies of one extent, charged to that class's verify stage). Bytes posted
and read over NNTP change by less than 0.01% with the random keys. Measured
on two runs of one commit with `--tiny 20`: one sampled extent fell in
`mix` in one run and in `tiny` in the other, and nothing else differed.

What it does not measure: Worker CPU (the native run is not the Worker; pass
`--cpu` with figures measured on a deployed Worker to price it), the
recovery copy pass (run by the Worker adapter), GET fan-out sub-requests
(only above `GET_FANOUT_BYTES`), and anything a real provider or network adds.
Jobs run one at a time against providers that never refuse, so no job is
put off for a connection slot or the byte budget (queue redeliveries are 0
here; a deployed Worker under load has several per extent), and the clock
jumps past the minimum age, so a release's delayed wake-up is delivered
once, not once per 12 hours of the wait.

Scratch goes to `$BENCH_WORK` (default `/var/tmp/velmora-bench`). A full run
takes about 6 minutes, most of it the D1 replay.

## Layer 2: a deployed Worker

```sh
bench/drill.py <mpu|many|get|list|evict|status> --base <url> --bucket <name> ...
```

The client side of a drill against a throwaway deployment: ingest MiB/s (one
multipart upload, many small PutObjects), GET time to first byte and MiB/s
(hot from R2, cold from Usenet after an admin evict), ListObjectsV2 latency.
Concurrency defaults to 4, rclone's default. Standard library only;
credentials are read from `AWS_SHARED_CREDENTIALS_FILE` and the admin bearer
from the header file named by `VELMORA_ADMIN_HEADER_FILE`, never printed.
The deployment itself, the timings of the pipeline (from the catalogue) and
the platform analytics of the run window are the operator's runbook.

## Prices

`prices.json`: Workers Paid list prices with the date they were read and
their sources. The model prices usage with no included allowance (the unit
cost once the allowance is used up).
