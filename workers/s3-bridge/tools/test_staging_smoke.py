#!/usr/bin/env python3
"""Offline checks of tools/staging_smoke.py with fake child processes. No network."""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import staging_smoke  # noqa: E402

ACCOUNT = "0123456789abcdef0123456789abcdef"
TOKEN = "fake-cloudflare-token"
VERSION = "11111111-2222-3333-4444-555555555555"
NAME = "ts-velmora-s3-1234-2"
COLLECTOR = "ts-velmora-s31234r2-telemetry"
UNRELATED = {
    name: f"sentinel-{name}"
    for name in ("GITHUB_TOKEN", "ADMIN_TOKEN", "VELMORA_KEK_1", "PYTHONPATH", "NODE_OPTIONS",
                 "CLOUDFLARE_API_BASE_URL", "BASH_ENV", "SOME_FUTURE_SECRET")
}
# Each fake appends what it received, then fails if the test asked it to.
FAKE = """#!{python}
import json, os, sys
from pathlib import Path
root = Path({root!r})
call = " ".join([{label!r}, *sys.argv[1:2]])
with (root / "calls.jsonl").open("a") as log:
    log.write(json.dumps([call, dict(os.environ)]) + "\\n")
if (root / "fail").read_text() == call:
    print("sentinel-output [code: 10021]")
    sys.exit(7)
if "WRANGLER_OUTPUT_FILE_PATH" in os.environ:
    row = {{"type": "deploy", "version_id": {version!r}}}
    Path(os.environ["WRANGLER_OUTPUT_FILE_PATH"]).write_text(json.dumps(row))
"""


class Cloudflare:
    """Stands in for HTTPSConnection, for both the provider API and the staged Worker."""

    def __init__(self, requests):
        self.requests = requests

    def __call__(self, host, timeout):
        return self

    def request(self, method, path, headers):
        self.requests.append((method, path.rpartition(f"/accounts/{ACCOUNT}/")[2]))
        self.status, result = 200, None
        if path.endswith("/settings"):
            self.status = 404
        elif path.endswith("/workers/subdomain"):
            result = {"subdomain": "example"}
        elif "/d1/database" in path:
            result = [{"name": staging_smoke.FIXTURE, "uuid": VERSION}]
        self.body = {"success": True, "result": result}
        if path.startswith("/_admin/"):
            self.status, self.body = 400, {"message": "Invalid GC cursor."}

    def getresponse(self):
        return self

    def getheader(self, name):
        return "no-store"

    def read(self):
        return json.dumps(self.body).encode()

    def close(self):
        pass


class StagingSmokeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        bridge = self.root / "s3-bridge"
        self.write("telemetry/deploy.py", "collector")
        self.write("s3-bridge/node_modules/.bin/wrangler", "wrangler")
        self.write("s3-bridge/fake_smoke.py", "smoke")
        (bridge / "smoke").mkdir()
        (bridge / "smoke/unsigned-get.sh").write_text(f'exec "{bridge}/fake_smoke.py"\n')
        shutil.copy(Path(staging_smoke.__file__).parents[1] / "wrangler.toml", bridge)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(bridge)
        for signum in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, signum, signal.getsignal(signum))

    def write(self, path, label):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(FAKE.format(python=sys.executable, root=str(self.root), label=label, version=VERSION))
        target.chmod(0o755)

    def run_main(self, fail="", **settings):
        (self.root / "fail").write_text(fail)
        log = self.root / "calls.jsonl"
        log.unlink(missing_ok=True)
        environment = {
            **UNRELATED, "PATH": os.environ["PATH"], "HOME": str(self.root), "TMPDIR": str(self.root),
            "CLOUDFLARE_ACCOUNT_ID": ACCOUNT, "CLOUDFLARE_API_TOKEN": TOKEN,
            "GITHUB_RUN_ID": "1234", "GITHUB_RUN_ATTEMPT": "2", **settings,
        }
        self.requests, error = [], None
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(staging_smoke.http.client, "HTTPSConnection", Cloudflare(self.requests)), \
                mock.patch.object(tempfile, "tempdir", None), \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                staging_smoke.main()
            except SystemExit as stopped:
                error = str(stopped)
        self.calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return error

    def test_each_command_gets_only_its_settings_when_commands_pass_or_fail(self):
        deploy, delete, wrangler, smoke = "collector deploy", "collector delete", "wrangler deploy", "smoke"
        for fail, expected_error, expected_calls in (
            ("", None, [deploy, wrangler, smoke, delete]),
            (deploy, "Staging HTTP smoke failed", [deploy, delete]),
            (wrangler, "Staging deploy failed (Cloudflare codes: 10021)", [deploy, wrangler, delete]),
            (smoke, "Staging HTTP smoke failed", [deploy, wrangler, smoke, delete]),
        ):
            with self.subTest(fail=fail):
                self.assertEqual(self.run_main(fail), expected_error)
                self.assertEqual([call for call, _ in self.calls], expected_calls)
                self.assertIn(("DELETE", f"workers/scripts/{NAME}"), self.requests)
                for call, received in self.calls:
                    self.assertFalse(set(UNRELATED) & set(received), call)
                    self.assertFalse({"GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"} & set(received), call)
                    self.assertEqual(received["PATH"], os.environ["PATH"], call)
                    self.assertEqual(received["TMPDIR"], str(self.root), call)
                    credentials = (received.get("CLOUDFLARE_ACCOUNT_ID"), received.get("CLOUDFLARE_API_TOKEN"))
                    self.assertEqual(credentials, (None, None) if call == smoke else (ACCOUNT, TOKEN), call)
                    self.assertEqual("HOME" in received, call != smoke, call)

    def test_malformed_settings_stop_before_any_request_or_command(self):
        for name, value in (
            ("CLOUDFLARE_ACCOUNT_ID", ""), ("CLOUDFLARE_ACCOUNT_ID", f"{ACCOUNT}/../other"),
            ("CLOUDFLARE_ACCOUNT_ID", f"{ACCOUNT}\n"),
            ("CLOUDFLARE_API_TOKEN", ""), ("CLOUDFLARE_API_TOKEN", f"{TOKEN}\n"),
            ("CLOUDFLARE_API_TOKEN", f"{TOKEN} extra"), ("CLOUDFLARE_API_TOKEN", f"{TOKEN}\u00e9"),
            ("GITHUB_RUN_ID", "0"), ("GITHUB_RUN_ATTEMPT", "2\n"),
        ):
            with self.subTest(name=name, value=value):
                error = self.run_main(**{name: value})
                self.assertRegex(error or "", "^Invalid ")
                self.assertNotIn(TOKEN, error)
                self.assertEqual((self.requests, self.calls), ([], []))


    def test_missing_or_malformed_json_boundaries_report_clear_errors(self):
        with self.assertRaisesRegex(SystemExit, "missing required field 'subdomain'"):
            staging_smoke.parse_subdomain({})
        with self.assertRaisesRegex(SystemExit, "missing required field 'uuid'"):
            staging_smoke.parse_d1_databases([{"name": staging_smoke.FIXTURE}])
        with self.assertRaisesRegex(SystemExit, "missing required field 'type'"):
            staging_smoke.parse_wrangler_events(json.dumps({"version_id": VERSION}))
        with self.assertRaisesRegex(SystemExit, "missing required field 'version_id'"):
            staging_smoke.parse_wrangler_events(json.dumps({"type": "deploy"}))
        with self.assertRaisesRegex(SystemExit, "must be a JSON object"):
            staging_smoke.parse_gc_dry_run(["unexpected"])


if __name__ == "__main__":
    unittest.main()
