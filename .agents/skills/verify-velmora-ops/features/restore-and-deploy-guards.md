# Restore and deploy guards

Restore and deploy guards verify that code-generated facts match the repository, catch stale behavioral claims like `#505`, block unintended variable drift before switch-only deploys, and probe S3 and management endpoints.

## Sub-features

- `facts-fresh` confirms `workers/s3-bridge/ops/FACTS.generated.md` matches the codebase.
- `facts-505-mutation` proves re-injecting `#505`'s `"hold_err"` claim fails `generate_facts.py --check`.
- `switch-drift-refusal` refuses a switch-only deploy when an unrelated variable such as `EVICTION=paused` drifts.
- `mgmt-readiness` probes unauthenticated `401` and authenticated `200` on `/v1/readiness`.

## How to get to it (user POV)

- Run `python3 -I workers/s3-bridge/ops/generate_facts.py --check`.
- Run `python3 -I workers/s3-bridge/ops/ops_deploy.py switch-check ...`.
- Run `python3 -I workers/s3-bridge/ops/ops_deploy.py probe-mgmt ...`.

## Driving it with verify_ops.py

Preconditions:

- Isolated stand-in is running and `verify_ops.py doctor --run-dir "$RUN_DIR"` returned exit `0`.
- `$RUN_DIR/env.sh` is sourced and `$EVIDENCE_DIR/restore-and-deploy-guards` exists.

- **Check generated facts.** Run `python3 -I workers/s3-bridge/ops/generate_facts.py --check > "$EVIDENCE_DIR/restore-and-deploy-guards/facts-ok.txt"`. Exit code is `0` and stdout reports `OK`.
- **Prove `#505` drift fails.** Copy `workers/s3-bridge/ops/FACTS.generated.md` to `$RUN_DIR/bad-facts.md`, replace `"reason": "idle"` with `"reason": "hold_err"`, and run `python3 -I workers/s3-bridge/ops/generate_facts.py --check --output "$RUN_DIR/bad-facts.md" 2> "$EVIDENCE_DIR/restore-and-deploy-guards/facts-505-fail.txt"`. Exit code is `1` and stderr shows the diff against `"idle"`.
- **Probe management readiness.** Run `python3 -I workers/s3-bridge/ops/ops_deploy.py probe-mgmt --mgmt-base-url "$BASE_URL" --standard-token-file "$TOKEN_FILE" > "$EVIDENCE_DIR/restore-and-deploy-guards/mgmt-probe.json"`. Exit code is `0` and `pre_checks` confirms both `readiness_unauthenticated_401` and `readiness_standard_200`.

## Gotchas

- Always mutate a copy inside `$RUN_DIR`, never the committed `workers/s3-bridge/ops/FACTS.generated.md`.
- Rust runtime verification of the `#505` contract runs via `cargo test --locked -p velmora-bridge --test ops_hotctl_facts`.
