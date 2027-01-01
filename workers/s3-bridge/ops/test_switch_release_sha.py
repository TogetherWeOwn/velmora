#!/usr/bin/env python3
"""Regression tests for switch-check RELEASE_SHA handling (#729)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import cast

OPS_DIR = Path(__file__).resolve().parent


def _run_switch_check(args: list[str]) -> tuple[int, dict[str, object]]:
    proc = subprocess.run(
        [sys.executable, "-I", str(OPS_DIR / "ops_deploy.py"), "switch-check", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    raw = cast(object, json.loads(proc.stdout))
    assert isinstance(raw, dict)
    return proc.returncode, cast(dict[str, object], raw)


class SwitchCheckReleaseShaTest(unittest.TestCase):
    def test_switch_check_ignores_release_sha_drift_and_verifies_main_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            main_sha = "abc12345deadbeef"
            serving = tmp / "serving.json"
            serving.write_text(
                json.dumps(
                    {
                        "annotations": {"workers/message": f"ci 100.1 {main_sha}"},
                        "vars": {
                            "RECORD_LAYOUT": "flat",
                            "EVICTION": "paused",
                            "CATALOG_BACKEND": "pg",
                            "RELEASE_SHA": main_sha,
                        },
                    }
                ),
                encoding="utf-8",
            )
            desired = tmp / "desired.json"
            desired.write_text(
                json.dumps({"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"}),
                encoding="utf-8",
            )
            secrets = tmp / "secrets.json"
            secrets.write_text(json.dumps([{"name": "ADMIN_TOKEN"}]), encoding="utf-8")
            after = tmp / "after.json"
            after.write_text(
                json.dumps(
                    {
                        "annotations": {"workers/message": f"ci 100.2 {main_sha}"},
                        "vars": {
                            "RECORD_LAYOUT": "tenant",
                            "EVICTION": "paused",
                            "CATALOG_BACKEND": "pg",
                            "RELEASE_SHA": main_sha,
                        },
                    }
                ),
                encoding="utf-8",
            )
            base = [
                "--switch-var", "RECORD_LAYOUT",
                "--target-value", "tenant",
                "--desired-vars-json", str(desired),
                "--secrets-json", str(secrets),
                "--main-sha", main_sha,
                "--push-run-created-at", "2027-01-01T00:00:00Z",
                "--now-iso", "2027-01-01T12:00:00Z",
            ]
            rc, rep = _run_switch_check([*base, "--serving-version-json", str(serving), "--after-version-json", str(after)])
            self.assertEqual(rc, 0, rep)

            # Mismatched RELEASE_SHA on post-deploy version MUST fail post-check (rc=1).
            bad_after = tmp / "bad_after.json"
            bad_after.write_text(
                json.dumps(
                    {
                        "annotations": {"workers/message": f"ci 100.2 {main_sha}"},
                        "vars": {
                            "RECORD_LAYOUT": "tenant",
                            "EVICTION": "paused",
                            "CATALOG_BACKEND": "pg",
                            "RELEASE_SHA": "deadbeef00000000",
                        },
                    }
                ),
                encoding="utf-8",
            )
            rc_bad, rep_bad = _run_switch_check([*base, "--serving-version-json", str(serving), "--after-version-json", str(bad_after)])
            self.assertEqual(rc_bad, 1, rep_bad)
            self.assertIn("after_release_sha_matches_main", str(rep_bad.get("error", "")))

            # Mismatched RELEASE_SHA on serving version MUST fail pre-check (rc=2).
            bad_serving = tmp / "bad_serving.json"
            bad_serving.write_text(
                json.dumps(
                    {
                        "annotations": {"workers/message": f"ci 100.1 {main_sha}"},
                        "vars": {
                            "RECORD_LAYOUT": "flat",
                            "EVICTION": "paused",
                            "CATALOG_BACKEND": "pg",
                            "RELEASE_SHA": "deadbeef00000000",
                        },
                    }
                ),
                encoding="utf-8",
            )
            rc_sbad, rep_sbad = _run_switch_check([*base, "--serving-version-json", str(bad_serving)])
            self.assertEqual(rc_sbad, 2, rep_sbad)
            self.assertIn("release_sha_matches_main", str(rep_sbad.get("error", "")))

            # Dropping RELEASE_SHA in post-deploy version when serving version had it MUST fail post-check (rc=1).
            dropped_after = tmp / "dropped_after.json"
            dropped_after.write_text(
                json.dumps(
                    {
                        "annotations": {"workers/message": f"ci 100.2 {main_sha}"},
                        "vars": {"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"},
                    }
                ),
                encoding="utf-8",
            )
            rc_drop, rep_drop = _run_switch_check([*base, "--serving-version-json", str(serving), "--after-version-json", str(dropped_after)])
            self.assertEqual(rc_drop, 1, rep_drop)
            self.assertIn("after_release_sha_matches_main", str(rep_drop.get("error", "")))


if __name__ == "__main__":
    unittest.main()
