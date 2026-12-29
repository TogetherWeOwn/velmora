# Scrub, replan, and observability

Scrub and observability commands guard the active `#570` safety-copy hold, toggle usage counters with read-back verification, and normalize request IDs with accurate `wrangler.toml` observability reporting.

## Sub-features

- `hold-570-guard` refuses ending a post-replacement safety hold when `#570` write-drain proof is absent.
- `usage-toggle` disables usage counters with `usage-off` and re-seeds them with `usage-recount`.
- `request-lookup` strips colo suffixes and reports `wrangler.toml` `[observability.logs].enabled`.

## How to get to it (user POV)

- Run `python3 -I workers/s3-bridge/ops/ops_scrub.py hold-status ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_observe.py usage-off ...` and `usage-recount ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_observe.py request-lookup ...`.

## Driving it with verify_ops.py

Preconditions:

- Isolated stand-in is running and `verify_ops.py doctor --run-dir "$RUN_DIR"` returned exit `0`.
- `$RUN_DIR/env.sh` is sourced and `$EVIDENCE_DIR/scrub-replan-and-observability` exists.

- **Confirm `#570` hold-end refusal.** Write `{"vars":{"SAFETY_MIN_AGE_SECS":"2592000","EVICTION":"paused"}}` to `$RUN_DIR/version.json` and run `python3 -I workers/s3-bridge/ops/ops_scrub.py hold-status --serving-versions-json "$RUN_DIR/version.json" --elapsed-since-deploy-secs 1000 --check-end-hold > "$EVIDENCE_DIR/scrub-replan-and-observability/hold-570.json"`. Exit code is `2` and `error` cites `#570`.
- **Disable and re-seed usage counters.** Run `python3 -I workers/s3-bridge/ops/ops_observe.py usage-off --base-url "$BASE_URL" --token-file "$TOKEN_FILE" > "$EVIDENCE_DIR/scrub-replan-and-observability/usage-off.json"` (exit `0`, `counters_disabled: true`), then `python3 -I workers/s3-bridge/ops/ops_observe.py usage-recount --base-url "$BASE_URL" --token-file "$TOKEN_FILE" > "$EVIDENCE_DIR/scrub-replan-and-observability/usage-recount.json"` (exit `0`, `counters_seeded: true`).
- **Normalize request ID.** Run `python3 -I workers/s3-bridge/ops/ops_observe.py request-lookup --request-id 8f1234abcd-IAD --bucket bkt-seed > "$EVIDENCE_DIR/scrub-replan-and-observability/request-lookup.json"`. Exit code is `0`, `requestId` is `8f1234abcd`, and `wrangler_observability_logs_enabled` is `false`.

## Gotchas

- Never pass `--write-drain-proof-570` unless an approved `#570` write-drain proof exists.
- The local stand-in verifies CLI contracts, not real PlanetScale or Cloudflare Analytics Engine endpoints.
