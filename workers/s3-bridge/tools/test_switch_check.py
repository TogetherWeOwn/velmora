"""Exercise the switch-check CLI in the bridge tools CI job."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
from typing import cast
import unittest

BRIDGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BRIDGE / "ops"))
from ops_lib import SUPPORTED_SWITCHES  # noqa: E402


class SwitchCheckTest(unittest.TestCase):
    def test_config_coverage(self) -> None:
        # Every new config key needs either a switch rule or an explicit
        # decision to refuse switching it (e.g. secrets and provider data).
        config = BRIDGE.parents[1] / "crates/velmora-bridge/src/config.rs"
        keys = set(re.findall(r'"([A-Z][A-Z_0-9]+)"', config.read_text()))
        unsupported = {
            "ADMIN_HOST", "ADMIN_READ_TOKEN", "ADMIN_TOKEN", "GET_FANOUT_BYTES",
            "GRANT_REFUSAL_REASONS", "HOT_CAP_MAX_BYTES", "HOT_CAP_MIN_BYTES",
            "HOT_CX_HORIZON_H", "HOT_HIT_FLOOR", "HOT_HIT_MARGIN", "INFLIGHT_BUDGET_BYTES",
            "JOB_BUDGET_BYTES", "MAX_EXTENT_BYTES", "MAX_OBJECT_BYTES", "MAX_PUT_BYTES",
            "MIN_READS", "NEWSGROUPS", "NNTP_PROVIDERS", "S3_HOST", "S3_REGION",
            "SLICE_BYTES", "VELMORA_KEK_ACTIVE", "VERIFY_SAMPLE_PERCENT", "VERIFY_SIZE_COMMANDS",
        }
        self.assertEqual(keys - SUPPORTED_SWITCHES, unsupported)

    def test_switches(self) -> None:
        raw_toml = cast(dict[str, object], tomllib.loads((BRIDGE / "wrangler.toml").read_text()))
        prod: dict[str, str | None] = dict(cast(dict[str, str], raw_toml["vars"]))
        prod["S3_HOST"] = "velmora-s3.example.workers.dev"
        dev: dict[str, str | None] = {"ENVIRONMENT": "dev"}
        mgmt: dict[str, str | None] = {"MGMT_ENTRY": "on"}
        port: dict[str, str | None] = {**dev, **mgmt, "S3_HOSTS": "files.example.org:8443=customer"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binding_names = [{"name": f"MGMT_TOKEN_SHA256_{tier}"} for tier in ("STANDARD", "CONFIRMED")]
            (root / "bindings.json").write_text(json.dumps(binding_names))
            cases: list[tuple[int, str, str, dict[str, str | None]]] = [
                (2, "NEW_UNVALIDATED_SWITCH", "on", {}),
                (2, "MGMT_ENTRY", "off", {**mgmt, "TENANT_QUOTAS": "on"}),
                (2, "TENANT_QUOTAS", "on", {}),
                (2, "TENANT_QUOTAS", "on", {**mgmt, "TENANT_STORAGE_LIMIT_BYTES": None}),
                (2, "TENANT_QUOTAS", "from:1764892800000", {}),
                (2, "TENANT_STORAGE_LIMIT_BYTES", "0", {**mgmt, "TENANT_QUOTAS": "on"}),
                (2, "TENANT_STORAGE_LIMIT_BYTES", "9007199254740992", {**dev, "TENANT_QUOTAS": "on"}),
                (2, "TENANT_QUOTAS", "on", {**dev, "CATALOG_BACKEND": "d1"}),
                (2, "HOT_CAP_MODE", "bogus", {}),
                (2, "REQUIRED_BACKBONES", "1", {}),
                (2, "POST_SOCKETS", "99", {}),
                (2, "POST_SOCKETS", "4\x1c", {}),
                (2, "S3_HOSTS", "intranet=legacy", {}),
                (2, "POST_BATCH_SIZE", "6", {}),
                (2, "COLD_SOCKETS", "9", {}),
                (2, "SCRUB_INTERVAL_DAYS", "0", {}),
                (2, "SCRUB_INTERVAL_DAYS", "01", {}),
                (2, "SCRUB_FULL_INTERVAL_DAYS", "3651", {}),
                (2, "SCRUB_AGE_SAMPLE_PER_WEEK", "1001", {}),
                (2, "SAFETY_MIN_AGE_SECS", "", {}),
                (2, "SAFETY_MIN_AGE_SECS", "4294967296", {}),
                (2, "MAINTENANCE", "off ", {}),
                (2, "GC_MODE", "off ", {}),
                (2, "SERVER_SIDE_COPY", "on ", {}),
                (2, "RECOVERY_PREFIX", "-dev/", {}),
                (2, "RECOVERY_COPY", "on", {}),
                (2, "RECOVERY_PREFIX", "bad//", {**dev, "RECOVERY_COPY": "on"}),
                (2, "MGMT_OBJECTS_PRESIGN", "true", port),
                (2, "VERIFY_DELAY_SECS", "", {}),
                (2, "METRICS_SAMPLE", "0", {}),
                (2, "ENVIRONMENT", "prod ", {}),
                (2, "CATALOG_BACKEND", "pg ", {}),
                (2, "DEV_TRUST_HTTP", "1 ", dev),
                (2, "MGMT_ENTRY", "on ", {}),
                (2, "D1_ROLLBACK_RETIRED", "0", {}),
                (2, "SCRUB_REPAIRS_PER_RUN", "+1", {}),
                (2, "RECOVERY_PREFIX", "a" * 33 + "/", {}),
                (2, "RECOVERY_PREFIX", "ab/" * 22, {}),
                (0, "SCRUB_INTERVAL_DAYS", "01", dev),
                (0, "S3_HOSTS", str(port["S3_HOSTS"]), dev),
                (0, "S3_HOSTS", "-local=legacy", dev),
                (0, "MGMT_OBJECTS_PRESIGN", "true", {**mgmt, "S3_HOSTS": "files.example.org=customer"}),
                (0, "RECOVERY_PREFIX", "ignored", dev),
                (0, "RECOVERY_PREFIX", "-dev/", {**dev, "RECOVERY_COPY": "on"}),
                (0, "RECOVERY_PREFIX", "backup/part-1/", {}),
                (0, "TENANT_QUOTAS", "on", dev),
                (0, "TENANT_QUOTAS", "on", mgmt),
                (0, "TENANT_QUOTAS", "from:1764892800000", mgmt),
                (0, "REQUIRED_BACKBONES", "1", dev),
                (0, "VERIFY_MODE", "light", {}),
                (0, "RECORD_LAYOUT", "tenant", {}),
                (0, "MAINTENANCE", "restore", {}),
                (0, "GC_MODE", "disposable", {}),
                (0, "SERVER_SIDE_COPY", "off", {}),
                (0, "EVICTION", "paused", {}),
                (0, "SCRUB", "on", {"D1_ROLLBACK_RETIRED": "1"}),
                (0, "HOT_CAP_MODE", "adaptive", {}),
                (0, "POST_SOCKETS", "8", {}),
                (0, "SCRUB_INTERVAL_DAYS", "3650", {}),
                (0, "SCRUB_FULL_INTERVAL_DAYS", "off", {}),
                (0, "SAFETY_MIN_AGE_SECS", "0", {}),
            ]
            for expected, key, value, overrides in cases:
                with self.subTest(key=key, value=value, overrides=overrides):
                    before: dict[str, str] = {k: v for k, v in (prod | overrides).items() if v is not None}
                    (root / "serving").write_text(json.dumps({"message": "ci 100.1 abc12345", "vars": before}))
                    (root / "desired").write_text(json.dumps(before | {key: value}))
                    result = subprocess.run([
                        sys.executable, "-I", str(BRIDGE / "ops/ops_deploy.py"), "switch-check",
                        "--switch-var", key, f"--target-value={value}", "--desired-vars-json", "desired",
                        "--serving-version-json", "serving", "--secrets-json", "bindings.json",
                        "--main-sha", "abc12345", "--push-run-created-at", "2026-12-23T00:00:00Z",
                        "--now-iso", "2026-12-24T00:00:00Z",
                    ], cwd=root, capture_output=True, text=True)
                    self.assertEqual(result.returncode, expected, result.stderr or result.stdout)
                    parsed = cast(object, json.loads(result.stdout))
                    self.assertIsInstance(parsed, dict)
