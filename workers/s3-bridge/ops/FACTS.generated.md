# Velmora S3 bridge operational facts (generated)

Generated from code by `python3 -I workers/s3-bridge/ops/generate_facts.py --write`.
Do not hand-edit. CI checks freshness (`test_generate_facts.py`) and runtime contracts (`ops_hotctl_facts.rs`).

## Shipped `wrangler.toml` settings

- Observability: `enabled=False`, `logs=False`, `traces=False`.
- Analytics Engine `METRICS` datasets: `velmora_requests`.
- Durable Object export `PermitGate`: `True`.

| Variable | Production (`[vars]`) | Dev (`[env.dev.vars]`) |
|---|---|---|
| `CATALOG_BACKEND` | `pg` | unset |
| `COLD_SOCKETS` | `8` | unset |
| `DEV_TRUST_HTTP` | unset | `1` |
| `ENVIRONMENT` | `prod` | `dev` |
| `GC_MODE` | `off` | `disposable` |
| `GC_ORPHANS` | `on` | unset |
| `GET_FANOUT_BYTES` | `1073741824` | `8388608` |
| `GRANT_REFUSAL_REASONS` | `on` | unset |
| `HOT_CAP_BYTES` | `107374182400` | unset |
| `HOT_CAP_MAX_BYTES` | `107374182400` | unset |
| `HOT_CAP_MIN_BYTES` | `10737418240` | unset |
| `HOT_CAP_MODE` | `shadow` | unset |
| `INFLIGHT_BUDGET_BYTES` | `50331648` | `50331648` |
| `INTENT_SWEEP` | `off` | `on` |
| `JOB_BUDGET_BYTES` | `94371840` | unset |
| `MAINTENANCE` | `off` | `off` |
| `MAX_EXTENT_BYTES` | `16777216` | `16777216` |
| `MAX_PUT_BYTES` | `103809024` | `103809024` |
| `NEWSGROUPS` | `alt.binaries.boneless,alt.binaries.misc,alt.binaries.multimedia,alt.binaries.test` | `alt.binaries.test` |
| `PACKED_PLANS` | `on` | `on` |
| `PERMITS` | `do` | `d1` |
| `PG_WRITE_TX` | `single-sync` | unset |
| `POST_BATCH_SIZE` | `5` | unset |
| `POST_SOCKETS` | `6` | unset |
| `RECOVERY_COPY` | `off` | unset |
| `RELEASE_AT_VERIFY` | `off` | `on` |
| `REQUIRED_BACKBONES` | `2` | `1` |
| `S3_HOST` | `velmora-s3.<account>.workers.dev` | `127.0.0.1:8787` |
| `S3_REGION` | `auto` | `auto` |
| `SAFETY_MIN_AGE_SECS` | `2592000` | `0` |
| `SERVER_SIDE_COPY` | `on` | `on` |
| `TELEMETRY_SAMPLE_PERCENT` | `5` | unset |
| `TENANT_STORAGE_LIMIT_BYTES` | `1099511627776` | `1099511627776` |
| `VELMORA_KEK_ACTIVE` | `1` | `1` |
| `VERIFY_DELAY_SECS` | `120` | `1` |
| `VERIFY_MODE` | `body` | unset |

## Production variables managed exclusively by `.github/workflows/deploy-production.yml`

`D1_ROLLBACK_RETIRED`, `EVICTION`, `MGMT_ENTRY`, `MGMT_OBJECTS_PRESIGN`, `RECORD_LAYOUT`, `S3_HOSTS`, `SCRUB`, `SCRUB_AGE_SAMPLE_PER_WEEK`, `SCRUB_FULL_INTERVAL_DAYS`, `SCRUB_INTERVAL_DAYS`, `SCRUB_REPAIRS_PER_RUN`, `SCRUB_REPLAN`, `SCRUB_REPLAN_RECOVERY`, `TENANT_QUOTAS`

## Core bridge constants (`crates/velmora-bridge/src/config.rs`)

| Constant | Expression |
|---|---|
| `REAL_DATA_READY` | `true` |
| `MAX_EXTENT_BYTES_LIMIT` | `16 * 1024 * 1024` |
| `MAX_PUT_BYTES_LIMIT` | `5 * 1024 * 1024 * 1024` |
| `MAX_OBJECT_BYTES_LIMIT` | `5 * 1024 * 1024 * 1024 * 1024` |
| `DEFAULT_SLICE_BYTES` | `8 * 1024 * 1024` |
| `SINGLE_RECORD_EXTENTS` | `10_000` |
| `ORPHAN_GRACE_MS` | `31 * 24 * 60 * 60 * 1000` |
| `FULL_GC_GRACE_MS` | `ORPHAN_GRACE_MS` |
| `DEFAULT_HOT_CAP_BYTES` | `100 * 1024 * 1024 * 1024` |
| `COLD_FILL_REREAD_MS` | `24 * 3_600_000` |
| `DEFAULT_POST_SOCKETS` | `4` |
| `DEFAULT_COLD_SOCKETS` | `4` |
| `MAX_COLD_SOCKETS` | `8` |
| `MAX_JOB_BUDGET_BYTES` | `90 * 1024 * 1024` |
| `DEFAULT_PROPAGATION_GRACE_SECS` | `21_600` |
| `DEFAULT_METRICS_SAMPLE` | `10` |
| `MAX_EXTRA_S3_HOSTS` | `8` |

## Admin routes (`/_admin/*`)

- Read-only token (`ADMIN_READ_TOKEN`) routes: `/_admin/status`, `/_admin/ops-snapshot`, `/_admin/usage/buckets`, `/_admin/cost`
- All `/_admin/*` routes: `/_admin/buckets`, `/_admin/cost`, `/_admin/dev/guard-selftest`, `/_admin/drill/{bucket}/{key}`, `/_admin/evict/{bucket}/{key}`, `/_admin/gc-dry-run`, `/_admin/keys`, `/_admin/keys/{id}`, `/_admin/keys/{id}/grants`, `/_admin/objects/{bucket}/{key}`, `/_admin/ops-snapshot`, `/_admin/ops-tenant`, `/_admin/pack-plans`, `/_admin/replan`, `/_admin/restore`, `/_admin/restore/check`, `/_admin/status`, `/_admin/tenants/{id}/assign`, `/_admin/usage/buckets`, `/_admin/usage/off`, `/_admin/usage/recount`, `/_admin/usage/tenant-downloads`, `/_admin/write-fence`

## Management plane routes (`/v1/*`)

- Served: `DELETE /v1/tenants/{t}/buckets/{b}`, `DELETE /v1/tenants/{t}/keys/{k}`, `GET /v1/readiness`, `GET /v1/tenants/{t}`, `GET /v1/tenants/{t}/buckets`, `GET /v1/tenants/{t}/buckets/{b}`, `GET /v1/tenants/{t}/keys`, `GET /v1/tenants/{t}/keys/{k}`, `GET /v1/tenants/{t}/usage`, `GET /v1/tenants/{t}/usage/buckets`, `GET /v1/tenants/{t}/usage/days`, `PATCH /v1/tenants/{t}/keys/{k}`, `POST /v1/smoke-tenants/erase`, `POST /v1/tenants`, `POST /v1/tenants/{t}/buckets`, `POST /v1/tenants/{t}/keys`, `POST /v1/tenants/{t}/objects/list`, `POST /v1/tenants/{t}/objects/presign`
- `NOT_SERVED` (`404`): `POST /v1/tenants/{t}/principals`, `GET /v1/tenants/{t}/reach`, `DELETE /v1/tenants/{t}`, `POST /v1/tenants/{t}/restore`, `GET /v1/tenants/{t}/events`

## Analytics Engine `METRICS` schemas

- `index1` values: `cold`, `get.body.v1`, `get.body_error.v1`, `get.r2.v1`, `job`, `metadata.r2.v1`, `req`, `req.error.v1`
- `FailureStage`: `Auth`, `Lookup`, `Plan`, `Grant`, `SubrangeTransport`, `SubrangeLength`, `SubrangeStatus`, `R2`, `Nntp`, `SlotWait`, `Budget`, `Decrypt`, `Commit`, `Stamp`, `Other`
- `ServeTier`: `Cache`, `Safety`, `Cold`, `List`
- `JOB_METRICS_SAMPLE` default: `8` (`0` disables, `1` records every job).

## Scrub alerts (`crates/velmora-bridge/src/scrub.rs`)

`scrub-bad-plan`, `scrub-bad-safety-copy`, `scrub-deferred`, `scrub-incident`, `scrub-no-progress`, `scrub-protect`, `scrub-repair`, `scrub-repair-copy-missing`, `scrub-reverify`, `scrub-sample-miss`, `scrub-sample-unkeyed`, `scrub-stalled`, `scrub-unpostable`, `scrub-unrecoverable`

## Hot-cache controller (`crates/velmora-bridge/src/hotctl.rs`)

- `MEASURABLE_MAX_BYTES`: `1 << 40`, `EXTENT_BYTES`: `16 << 20`, `REUSE_HOURS`: `[1, 3, 6, 12, 24, 48, 72, 168, 336, 720]`.
- `Reason` values: `fixed`, `hold_err`, `idle`, `first_read`, `grow_cx`, `grow_cost`, `shrink`, `hold`, `capped_at_max`, `max_lowered`, `unlimited_needs_counters`, `needs_counters`, `hold_unsure`
- `Step` values: `hold`, `grow`, `shrink`

Executable runtime contract checked by `crates/velmora-bridge/tests/ops_hotctl_facts.rs`:

```json hotctl-contract
{
  "failed_flush_next_reason": "hold_unsure",
  "first_ever_shadow": {
    "cap_after": 107374182400,
    "reason": "hold_err",
    "step": "hold"
  },
  "fixed_preserves_meta_sample": true,
  "held_safety_copies_counted_as_hits": true,
  "held_safety_copies_in_evictable_bytes": false,
  "observability_logs_enabled": false,
  "prod_hot_cap_bytes": 107374182400,
  "prod_safety_min_age_secs": 2592000,
  "return_from_fixed_after_72h_300_rpd": {
    "cap_after": 107374182400,
    "reason": "idle",
    "step": "shrink",
    "target": 96636764160
  }
}
```

## PostgreSQL schema stages (`workers/s3-bridge/pg/`)

Total stages: `20` (`0001_baseline_pre.sql` through `0020_scrub_loss_due_index.sql`).

`0001_baseline_pre.sql`, `0002_baseline_post.sql`, `0003_usage_statement_triggers.sql`, `0004_bucket_cors.sql`, `0005_scrub.sql`, `0006_scrub_indexes.sql`, `0007_tenants.sql`, `0008_tenant_indexes.sql`, `0009_bucket_ref_indexes.sql`, `0010_scrub_age_index.sql`, `0011_mgmt_idempotency.sql`, `0012_mgmt_keys.sql`, `0013_smoke_tenants.sql`, `0014_multipart_sha256.sql`, `0015_bucket_versioning.sql`, `0016_generations_versions_index.sql`, `0017_gc_tombstone_proof.sql`, `0018_gc_indexes.sql`, `0019_customer_quotas.sql`, `0020_scrub_loss_due_index.sql`
