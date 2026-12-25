# Velmora ops verification map

This directory is the maintained source for verifying Velmora's self-checking operations commands and code-generated facts. Read this index before driving the CLI, then follow the matching feature file.

## Baseline preconditions

- Launch an isolated stand-in with `python3 -I .agents/skills/verify-velmora-ops/verify_ops.py launch --run-dir "$RUN_DIR"`.
- Keep `$EVIDENCE_DIR` outside `$RUN_DIR` so cleanup preserves all captured artifacts.
- Source `$RUN_DIR/env.sh` to load `BASE_URL`, `TOKEN_FILE`, `PG_ENV`, and `PSQL_BIN`.
- Run `python3 -I .agents/skills/verify-velmora-ops/verify_ops.py doctor --run-dir "$RUN_DIR"` and require `status_200: true` and `facts_fresh: true`.
- Never point any verification command at production or staging credentials.

## Driving conventions

- Run every CLI command with `python3 -I workers/s3-bridge/ops/<script>.py`.
- Capture `--dry-run` before mutating runs and confirm zero mutations occurred.
- Record stdout JSON, stderr, and exit code for every step into `$EVIDENCE_DIR/<feature-id>/`.
- Verify every mutating command with a read-only second view.
- Run `verify_ops.py cleanup --run-dir "$RUN_DIR"` after every run, pass or fail.

## Proof and skip reporting

- Proof requires both the command invocation and a read-only check of resulting state.
- Negative proof requires triggering a precondition refusal (exit `2`) or injected fact drift (exit non-zero).
- Report any unreachable path with the attempted command and missing precondition; never claim a skipped path passed.

## Feature entry contract

Each feature file starts with an H1 title and one summary paragraph, followed by four H2 sections in order:

1. `Sub-features`
2. `How to get to it (user POV)`
3. `Driving it with verify_ops.py`
4. `Gotchas`

## Features

- [Access and tenancy](./access-and-tenancy.md) covers key minting, widening grants, narrowing refusals, and permanent revocation.
- [Restore and deploy guards](./restore-and-deploy-guards.md) covers code-generated facts freshness, `#505` drift failure, switch-only deploy drift guards, and rollback-floor checks.
- [Storage, GC, and permits](./storage-gc-and-permits.md) covers GC preflight, packed plans, and permit gate holder status.
- [Scrub, replan, and observability](./scrub-replan-and-observability.md) covers `#570` hold-end refusal, usage counter toggling, and request lookup.
