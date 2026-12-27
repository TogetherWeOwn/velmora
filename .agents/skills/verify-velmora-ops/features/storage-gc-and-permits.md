# Storage, GC, and permits

Storage and permit commands preflight full R2 garbage collection, pack remaining article plans, and inspect `provider_permits` gate holders before any mode or sharding change.

## Sub-features

- `gc-preflight` paginates `GET /_admin/gc-dry-run` and checks versioning and 31-day restore gates.
- `pack-plans` runs `POST /_admin/pack-plans` until `end: true`.
- `permit-status` reads `provider_permits` gate holders and `/_admin/status`.

## How to get to it (user POV)

- Run `python3 -I workers/s3-bridge/ops/ops_storage.py gc-preflight ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_storage.py pack-plans ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_permits.py status ...`.

## Driving it with verify_ops.py

Preconditions:

- Isolated stand-in is running and `verify_ops.py doctor --run-dir "$RUN_DIR"` returned exit `0`.
- `$RUN_DIR/env.sh` is sourced and `$EVIDENCE_DIR/storage-gc-and-permits` exists.

- **GC preflight.** Run `python3 -I workers/s3-bridge/ops/ops_storage.py gc-preflight --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --pg-env "$PG_ENV" --psql-bin "$PSQL_BIN" --bucket-versioning off --now-ms 1700000000000 > "$EVIDENCE_DIR/storage-gc-and-permits/gc-preflight.json"`. Exit code is `0` and `pre_checks` confirms `gc_dry_run_unblocked: true`.
- **Pack plans.** Run `python3 -I workers/s3-bridge/ops/ops_storage.py pack-plans --base-url "$BASE_URL" --token-file "$TOKEN_FILE" --pg-env "$PG_ENV" --psql-bin "$PSQL_BIN" > "$EVIDENCE_DIR/storage-gc-and-permits/pack-plans.json"`. Exit code is `0` and `post_checks` confirms `reached_end: true`.
- **Permit gate status.** Run `python3 -I workers/s3-bridge/ops/ops_permits.py status --pg-env "$PG_ENV" --psql-bin "$PSQL_BIN" --base-url "$BASE_URL" --token-file "$TOKEN_FILE" > "$EVIDENCE_DIR/storage-gc-and-permits/permits-status.json"`. Exit code is `0` and `actions[0].data.gate_holders` lists the `do-gate:` holder.

## Gotchas

- `ops_permits.py clear-stranded` fails closed unless `--confirm-zero-do-workers` and `--elapsed-secs >= 125` are both supplied.
- Do not enable `GC_MODE=full` until all 31-day restore and zero-`bucket_versioning` checks pass.
