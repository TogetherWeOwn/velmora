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
  For a fairness verdict, repeat an overload segment with one tenant using several distinct
  keys and the other tenants continuing to submit uploads. Compare shares of accepted bytes
  and admissions in minutes when other tenants are waiting, using server-side wait evidence.
  An uncongested byte share alone gives no fairness verdict.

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
