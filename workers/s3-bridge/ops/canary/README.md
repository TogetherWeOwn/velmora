# Tenant-scoped release canary

The release probes use a dedicated monitoring tenant and a fresh bucket. The S3 round trip and copy probe use a bucket-only `rw` key. The released-object sample uses a separate `ro` key for the same bucket. It checks each fixture's recorded SHA-256 against a Usenet-only drill and a signed S3 GET.

## Wiring

Install `canary_client.py` and `sample_check.py` together from the reviewed revision. Keep both credential files private and populate `endpoint`, `bucket`, `access_key_id`, and `secret_access_key`. The optional `region` defaults to `auto`. For the round-trip and copy probes, import `open_probe` from `canary_client.py` and call it with the write credential file. Use both returned values, the client and the bucket, in every operation, including the bucket preflight.

In the reader file, add the following fields.

- `operator_endpoint` is the HTTPS origin that already serves the operator drill.
- `operator_header_file` points to the existing private file with one `Authorization: Bearer …` header. Give it the same permissions as the credential files. The sampler uses it only on the operator HTTPS origin. S3 GET uses the scoped reader credentials.
- `samples` is a list of exactly three supported fixture records. Each has a distinct `key` below `samples/`, `bytes` from 1 to 4 MiB inclusive, and a lowercase hex `sha256` of the original bytes.

Use the write credential to upload three synthetic fixtures to the new bucket. Wait until each has released, and store the sizes and SHA-256 digests from the original bytes in the reader file. Keep the fixtures outside the prefix used for write-and-delete probes.

```sh
python3 -I sample_check.py --config "$CANARY_READ_CONFIG" "$RELEASE_SAMPLE_LOG"
```

A run succeeds when all three fixtures have released and every hash matches. The release gate reads the current invocation's final stdout line and checks `sampled`, `mismatch`, and `unavailable`. Partial availability and configuration failures return `sampled: 0` to hold the gate. If using the appended log for verification, also require a successful exit and a fresh `at` from the current invocation. The existing migration integrity check continues to sample migrated data on its existing schedule.

Run the sampler regression tests on the probe host or in the rehearsal environment, which already has `boto3`. The Worker CI exercises the bootstrap route. Run this Python check manually on the candidate revision.

```sh
python3 -m unittest discover -s workers/s3-bridge/ops/canary -v
```

## Cutover and rollback

1. Rehearse on isolated staging with independent credentials. Send an empty operator-authenticated `POST /_admin/ops-tenant` to the operator origin. The first call creates the fixed tenant and returns its ID. Repeating the request returns the same active tenant. Use the existing operator bucket and key routes to create a fresh bucket with one `rw` and one `ro` key, each granted only that bucket. Assign the bucket and both keys together to the returned tenant ID. Verify the writer and reader see exactly one bucket. Verify write rejection with the reader and cross-tenant access rejection with both keys. Confirm the current release and migration check entry points work with the candidate host configuration.
2. Before changing production, record the old bucket's grants, live objects, incomplete uploads, and active callers. Rehearse the catalogue change and its inverse from a fresh restore, and record the preserved grants and restored service access. Use the serialized release window for changes to the host configuration and catalogue.
3. Provision the new tenant resources. Run the existing S3 round-trip and copy checks with the scoped writer and the released-object sample with the scoped reader. Switch the existing release entry points to the reviewed bundle and private credential files and run each entry point again.
4. If the legacy bucket has retained generations, assign it to the operator catalogue with zero grants and keep its recovery objects there. This uses the recorded owner-change operation, which drops grants to keys that stay in the former tenant. Revoke dedicated legacy canary keys. Preserve all unrelated grants and keys, including shared keys used by customer workloads. Verify scope with catalogue reads and signed requests after the change.
5. Before retiring legacy access, rolling back the host configuration restores the previous probes. After retirement, prefer repairing the scoped configuration against the new bucket. If an inverse legacy assignment and grant restoration are required, use the rehearsed, reviewed operator rollback. Verify release probe health and unchanged owner-data access, then record the watch and readback.
