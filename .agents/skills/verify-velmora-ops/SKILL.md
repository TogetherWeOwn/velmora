---
name: verify-velmora-ops
description: Launch an isolated local Velmora S3 bridge ops stand-in, check readiness with doctor, drive the self-checking ops CLI commands end to end, capture durable proof artifacts, and tear down cleanly. Use when verifying Velmora ops commands or code-generated facts.
---

# Verify Velmora operations commands

This skill drives Velmora's self-checking operations commands (`workers/s3-bridge/ops/ops_*.py` and `ops/generate_facts.py`) against an isolated local stand-in server and disposable fixture store. Never point these verification steps at production or staging credentials.

## Launch

Start a disposable local stand-in instance in its own run directory so concurrent runs never share ports, tokens, or fixture state:

```bash
RUN_DIR="$(mktemp -d /tmp/velmora-ops-run.XXXXXX)"
EVIDENCE_DIR="$(mktemp -d /tmp/velmora-ops-evidence.XXXXXX)"
python3 -I .agents/skills/verify-velmora-ops/verify_ops.py launch --run-dir "$RUN_DIR"
```

Ready means `launch` exits `0`, writes `$RUN_DIR/state.json` containing the bound `http://127.0.0.1:<port>` URL, `pid`, mode-0600 `admin.tok`, mode-0600 `pg.env`, and `fake_psql.py`, and confirms `GET /_admin/status` returns HTTP `200`.

## Doctor

Run one read-only check before driving any feature or whenever a step looks off:

```bash
python3 -I .agents/skills/verify-velmora-ops/verify_ops.py doctor --run-dir "$RUN_DIR"
```

`doctor` verifies that the recorded PID is alive and owned by this run, `GET /_admin/status` answers `200`, the 0600 token file is accepted, `ops/generate_facts.py --check` exits `0`, and no foreign port is being driven.

## Drive

Read [features/README.md](./features/README.md) and follow the matching feature file for the surface under test. Always source `$RUN_DIR/env.sh` (or read `$RUN_DIR/state.json`) so every CLI command hits the isolated `BASE_URL`, `TOKEN_FILE`, `PG_ENV`, and `PSQL_BIN` owned by this run.

## Evidence

Save every proof under `$EVIDENCE_DIR/<feature-id>/`, outside `$RUN_DIR` so cleanup never removes evidence:

- Capture the exact command, exit code, stdout JSON report, and stderr.
- For mutating commands, capture `--dry-run` output (proving zero state change), pre-check refusal output (exit `2`), applied mutation output (exit `0`), and a read-only second view (for example `GET /_admin/keys` or `ops_permits.py status`) confirming the stored side effect.
- For generated facts, capture both a clean `generate_facts.py --check` run (exit `0`) and a negative mutation test (exit non-zero) on a temporary copy.

## Cleanup

Tear down only the PID and scratch state created by this run, leaving `$EVIDENCE_DIR` intact:

```bash
python3 -I .agents/skills/verify-velmora-ops/verify_ops.py cleanup --run-dir "$RUN_DIR"
```

Never kill by process name (`pkill`/`killall`). After cleanup, confirm `$RUN_DIR` is gone and `$EVIDENCE_DIR` still holds the captured proof files.

## Helpers

- [verify_ops.py](./verify_ops.py): executable Python 3 stdlib helper providing `launch`, `doctor`, `serve`, and `cleanup` subcommands.
