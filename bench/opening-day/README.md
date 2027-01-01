# Opening-day S3 load drill

Run this on a dedicated staging S3 deployment. Before loading fixtures, verify the deployed
storage Worker points to synthetic-only PostgreSQL through its own read and write Hyperdrive
bindings, along with isolated queues, cache, and storage provider credentials. Give every
synthetic account a distinct tenant, restricted S3 key and disposable unversioned bucket. Use
a separate alerts deployment and a test destination. Keep staging fixtures and receipts private.

The runner uses Python 3.11+ and boto3. It reads a mode-0600 JSON fixture file of this shape.
Supply 50 `founding` and 300 `payg` entries, each with its own bucket and credentials.
Verify the sandbox billing records show an active paid entitlement for each account
before issuing its fixture credentials. Pay-as-you-go usage is billed monthly in arrears.

```json
{
  "origin": "https://s3-staging.example.invalid",
  "accounts": [
    { "plan": "founding", "bucket": "fixture-founding-1", "key_id": "test-key", "secret": "test-secret" }
  ]
}
```

Choose a fresh run ID and an upload byte ceiling for the staging stack. The example ceiling is
illustrative. The run exits unsuccessfully if it reaches the ceiling before the workload ends.

```sh
umask 077
origin=https://s3-staging.example.invalid
run_id=fixture-20260104
runner=bench/opening-day/run.py

python3 "$runner" validate --fixtures ./fixtures.json --staging-origin "$origin"
python3 "$runner" run --fixtures ./fixtures.json --staging-origin "$origin" \
  --run-id "$run_id" --receipt "./$run_id.jsonl" --max-upload-gb 1000
python3 "$runner" summarize --receipt "./$run_id.jsonl"
python3 "$runner" cleanup --fixtures ./fixtures.json --staging-origin "$origin" --run-id "$run_id"
```

The runner fails closed on an origin mismatch. It also checks the destination of every SDK
request before sending it. Cleanup lists and deletes only the exact run prefix and verifies
that both object and multipart upload listings for that prefix are empty. Run cleanup even
after a failed or interrupted test. Then remove the synthetic credentials and other resources
using the staging deployment's teardown procedure.

## Paid-account readiness checks

Run these on dedicated sandbox accounts outside the load cohort and record each verdict.

- Attempt uploads from a signed-in account with neither an active paid plan nor a
  successful first payment, and from a Founding account whose initial checkout failed.
  Verify PutObject and multipart initiation are refused when valid staging keys can be
  issued. If provisioning blocks key issuance, verify no upload credential is issued.
  Confirm no object or multipart upload was created. Complete a valid sandbox checkout
  or paid-plan activation and verify the same operations work.
- Activate a paid PAYG account, upload synthetic usage, and confirm it is invoiced at the
  monthly billing boundary. Check that usage accumulating before then creates no charge.
- Use the payment provider's sandbox fraud fixtures for stolen-card and test-card signals.
  Verify the signal reaches the review flow and the flagged checkout grants no upload
  entitlement. Use harmless synthetic markers to exercise malware reporting and containment
  on an active paid account.

## Workload and results

- Seed and verify a 1 KB object in each fixture bucket. Activate 350 account workers at equal
  intervals over ten minutes, mixing both plans, then hold for twenty minutes. Ten Founding
  accounts rotate through 1–5 GB multipart uploads using 16 MiB parts and four parallel part
  requests. The other 340 accounts rotate through 1 KB, 4 KB, 64 KB, 256 KB and 1 MB PUTs.
- Every active account concurrently downloads its seed key. Read every acknowledged object
  back to EOF and compare its byte length and SHA-256. The runner exits unsuccessfully unless
  at least one small object and one multipart object pass verification.
- Record request start and finish, status, safe error class, response time and transferred
  bytes. SDK retries are disabled for measurement. A committed object's verification GET may
  be attempted three times, with every attempt recorded. Unreadable committed objects and
  incorrect bytes stop the run. Setup and drain remain outside throughput calculations.
- Report p95 and p99 for all attempts and for successful attempts by operation. Include
  successful GET latency to first response byte, requests per second, and decimal MB/s
  for uploads and downloads. Upload throughput counts bytes accepted by successful requests.
  Download throughput counts bytes the client actually receives, including bytes from an
  interrupted stream. Use the separate integrity totals to assess verified delivery.
  Divide non-503 5xx by all attempts in the same measurement window. Count transport errors, unexpected
  4xx, and 503 responses without both `SlowDown` and a positive `Retry-After` separately.
- This run reports the largest account's accepted upload-byte share in every hold minute.
  Use the multi-key drill below to measure tenant admissions under overload.

For saturation, align UTC load-generator timestamps with one-minute staging telemetry for:

| Component | Signals to retain |
| --- | --- |
| PostgreSQL/Hyperdrive | Read and write pool waits, connections in use, writes per second, commit latency, and classified overloads |
| Queues | Oldest unprocessed message and depth for every shard, enqueue and acknowledgement rates, and dead letters |
| Worker | CPU percentiles, wall time, outcome/resource-limit counts, and subrequests |
| Storage ingest | Accepted and posted MB/s, active provider sessions, permit waits, and send errors |
| Hot cache | Hits, misses, request errors and latency, and read/write MB/s |

Look for the first component where queueing or failures rise while completed throughput
flattens. If the runner hits a CPU, bandwidth, thread, or local file limit first, the staging
capacity result is inconclusive. Capture a clean rerun after any fix. For the restore exercise,
restore a staging-only synthetic snapshot into a fresh isolated target and read back and
hash the same small and multipart fixtures, including a download after discarding the isolated
hot-cache copy.

## Multi-key tenant fairness

Use a separate synthetic-only S3 stack and a mode-0600 manifest with an `origin` and a
`tenants` array. Each entry has a `bucket` and a `keys` array of `{ "key_id": "...",
"secret": "..." }` objects. Provision one tenant with two to four keys and two to four
other tenants with one key each. Verify in the staging catalogue that each bucket and
its keys belong to the same tenant, with distinct owners across buckets. Use disposable
buckets that have never been versioned, and restrict each key to its fixture bucket.
For an isolated Workers.dev deployment, use an HTTPS origin such as
`https://ts-velmora-fixture1-s3.example.workers.dev`.
For a rehearsal, the fairness actions also accept an explicit `127.0.0.1` origin with
a port and an isolated local Worker stack.

```sh
umask 077
origin=https://s3-staging.example.invalid
run_id=fairness-20260104
python3 bench/opening-day/run.py fairness --fixtures ./fairness.json \
  --staging-origin "$origin" --run-id "$run_id" --receipt "./$run_id.jsonl"
```

Set a bounded bottleneck on the synthetic stack and collect server-side wait telemetry
for it. The runner seeds and verifies each key, then offers twelve bursts with one
simultaneous PUT per key and SDK retries disabled. The default payload is 1 MiB.
`--put-mib` accepts 1 through 4, for a maximum of 96 measured PUTs and 384 MiB offered.
The runner reads back every acknowledged PUT after the bursts and checks byte length
and SHA-256.

A measured burst counts as contended when all keys have overlapping PUTs and at least
one receives `503 SlowDown` with a positive integer `Retry-After`. The receipt includes
request IDs when available to correlate those refusals with server-side waits. The
summary compares each tenant's offers, admissions, accepted bytes, admission rate and
share of admissions across those bursts. The command succeeds when it observes
contention, every tenant makes progress under contention, every measured PUT is either
acknowledged or correctly throttled, all acknowledged bytes verify, and teardown passes.
Use the admission shares to assess imbalance before drawing a fairness conclusion.

The receipt records the empty object and multipart listings for the run prefix in
each bucket. If the run is killed or teardown fails, repeat with `fairness-cleanup`
and the original fixtures, origin and run ID. Remove the fixture keys and isolated
resources after recording the results.

## Capacity runs

See [the capacity assessment](CAPACITY.md) for current evidence and the headroom criteria.
At 2×, 5× or 10×, start two, five or ten copies on independent generators. Each copy
uses its own disjoint 350-account staging roster and unique run ID, shares the same
explicitly verified staging origin, and receives its own portion of the aggregate offered
byte budget. Cross-check the rosters for duplicate tenants and buckets before running.
Synchronize generator clocks and pass the same future `--ramp-start` UTC timestamp to
each shard. Allow enough lead time for all shards to seed and verify. Reconcile the
`ramp_started` and `finished` markers to verify overlapping hold windows, plus local
CPU, memory, network and client errors to verify offered load.

Compare per-minute offered requests and bytes with accepted bytes and completions
from the receipts. Offered bytes are assigned to the request start. Completed
wire bytes are assigned to completion. Retain both when comparing staging
service rates. Cleanup every run ID with its original fixture roster.

## Paired GET cost

Keep receipts and invocation evidence in a private directory. Use unsampled
data for the dedicated staging Worker and any Worker service bindings invoked by
GETs. Filter to the exact staging deployment and run window. Correlate the
client's validated `cf_ray` with the edge request's trace and its attributable
child calls, then write one JSONL object per edge GET. Use Cloudflare invocation
CPU in milliseconds and the actual billable Worker request count for the
invocation tree. Workers Standard charges one edge request plus CPU across same-account
service bindings. Verify that the trace export captures and joins them in a smoke
run before trusting the cost estimate. Keep the safe numeric fields and Ray ID only.
If the exporter cannot attribute downstream CPU, leave the full estimate unavailable.
[Workers billing](https://developers.cloudflare.com/workers/platform/pricing/#service-bindings) ·
[Invocation CPU evidence](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/account/workers_trace_events/)

```json
{"cf_ray":"0000000000000001","cpu_ms":2.7,"billed_requests":1}
```

```sh
python3 bench/opening-day/get_cost.py --receipts shard-a.jsonl shard-b.jsonl --traces get-traces.jsonl
```

The estimator includes every invocation started in the hold period. It reports paired
coverage and withholds the rate and interval if an attempt cannot be matched or there
are fewer than 30 attempts or 10 observed minutes. Transient failures still cost
CPU/requests when billed. The rate divides those costs by verified bytes. The interval
uses a percentile bootstrap over minutes across all aligned shards. Treat it as a
within-run interval and use independent, fully drained runs for between-run variation.
Use a distinct staged cache state when collecting cold-read costs. The
`workers_usd_per_gb` and `workers_approx_95_percent_range` fields cover Workers only.

## Headroom observations

Run `python3 bench/opening-day/headroom.py observations.json` with a single
document containing the production read-only telemetry. Specify the last
closed observation window in UTC minutes, expected scopes by registered metric,
and one latest reading for each. Give `peak` for the short window and `sustained`
for the rolling 24 hours ending at the same timestamp. Use a time-weighted
mean for rates and occupancy, and use the persistent value for fixed requirements.
Use non-identifying scope aliases and maintain the expected
inventory independently of the telemetry, so losing a queue or pool reading is visible.
`history` maps each of the last seven completed UTC days to that day's observed peak
and matching capacity.

```json
{
  "as_of": "2026-11-30T04:15:00Z",
  "inventory": {"hyperdrive-connections": ["write", "read"]},
  "readings": {
    "hyperdrive-connections:write": {
      "window_end": "2026-11-30T04:15:00Z",
      "peak": 4,
      "sustained": 1.2,
      "capacity": 5,
      "history": {}
    }
  }
}
```

Every expected scope produces `critical` at 70% or higher, `forecast` if a
positive 7-day trend projects 70% or higher within 21 days, or `warning` at 50%
peak utilization or above one-third sustained utilization. `headroom_met`
records the sizing rule independently of alert severity. It is false when
either margin fails, true when both pass, and null when it cannot be determined.
If neither signal warrants an alert, complete data yields `healthy` and
missing capacity, scope, or window data yields `missing`. Read the per-resource
JSON states after a successful command. The process exit status reports whether
the evaluator could read and evaluate the input. Incomplete history or changed
capacity leaves prediction unavailable
and the current peak can still alert. Dynamic budgets use the approved ceiling for the
resource. Use the most constrained shard or per-invocation shape, and keep per-shard
results visible. For near-unbounded allocations, record the operational
or spend envelope as the denominator. For binary retention, use the required product
age as demand and the second-longest verified independent backbone horizon as capacity.
