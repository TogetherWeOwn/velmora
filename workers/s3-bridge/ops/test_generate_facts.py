#!/usr/bin/env python3
"""Tests for ops/generate_facts.py and ops/PROCEDURE_MAP.json coverage."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

OPS_DIR = Path(__file__).resolve().parent
WORKER_DIR = OPS_DIR.parent
sys.path.insert(0, str(OPS_DIR))
import generate_facts  # noqa: E402


def _readme_headings(path: Path) -> list[str]:
    headings: list[str] = []
    in_code = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_code = not in_code
            continue
        if not in_code and line.startswith("#"):
            headings.append(line.strip())
    return headings


class GenerateFactsTest(unittest.TestCase):
    def test_generated_facts_are_fresh(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", str(OPS_DIR / "generate_facts.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        facts_text = (OPS_DIR / "FACTS.generated.md").read_text(encoding="utf-8")
        self.assertIn("COLD_FILL_REREAD_MS", facts_text)
        self.assertIn("JOB_METRICS_SAMPLE", facts_text)
        self.assertIn("/_admin/objects/{bucket}/{key}", facts_text)
        self.assertIn("/_admin/dev/guard-selftest", facts_text)
        self.assertIn("/_admin/keys/{id}/grants", facts_text)
        self.assertIn("/_admin/tenants/{id}/assign", facts_text)
        self.assertIn("GET /v1/tenants/{t}", facts_text)

    def test_putting_505_mistake_back_fails_check(self) -> None:
        rendered = generate_facts.render_facts()
        # Re-inject PR #505's false claim that return-from-fixed emits hold_err.
        mutated = re.sub(
            r'("return_from_fixed_after_72h_300_rpd"\s*:\s*\{[^}]*"reason"\s*:\s*)"idle"',
            r'\1"hold_err"',
            rendered,
            count=1,
        )
        self.assertNotEqual(mutated, rendered)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "FACTS.generated.md"
            bad.write_text(mutated, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-I", str(OPS_DIR / "generate_facts.py"), "--check", "--output", str(bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("hold_err", proc.stderr)

    def test_putting_565_safety_age_mistake_back_fails_check(self) -> None:
        rendered = generate_facts.render_facts()
        mutated = rendered.replace('"prod_safety_min_age_secs": 2592000', '"prod_safety_min_age_secs": 0', 1)
        self.assertNotEqual(mutated, rendered)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "FACTS.generated.md"
            bad.write_text(mutated, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-I", str(OPS_DIR / "generate_facts.py"), "--check", "--output", str(bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("prod_safety_min_age_secs", proc.stderr)

    def test_procedure_map_covers_every_heading_in_readme(self) -> None:
        proc_map = json.loads((OPS_DIR / "PROCEDURE_MAP.json").read_text(encoding="utf-8"))
        mapped = [s["heading"] for s in proc_map["sections"]]
        readme = OPS_DIR / "README.md"
        self.assertTrue(readme.exists(), "workers/s3-bridge/ops/README.md must exist")
        actual = _readme_headings(readme)
        self.assertEqual(mapped, actual)

        valid_classes = {"procedure", "fact", "decision", "history"}
        for entry in proc_map["sections"]:
            self.assertTrue(entry["classes"], f"no class on {entry['heading']}")
            self.assertTrue(set(entry["classes"]).issubset(valid_classes))
            self.assertTrue(entry["reason"], f"missing reason on {entry['heading']}")
            if "procedure" in entry["classes"]:
                self.assertTrue(
                    entry["command"] or entry["group"] == "retired",
                    f"unmapped procedure: {entry['heading']}",
                )
            if entry["command"] and entry["group"] in ("group1", "group2", "existing"):
                for part in entry["command"].split(";"):
                    token = part.strip().split()[0]
                    target = WORKER_DIR / token
                    self.assertTrue(target.exists(), f"missing command {target} for {entry['heading']}")


if __name__ == "__main__":
    unittest.main()
