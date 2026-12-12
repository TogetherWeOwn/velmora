"""Regression coverage for the protected console staging configuration."""

import ast
from email.message import Message
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import deploy
from deploy import ANALYTICS_BINDING, APP, access_cookie, staging_config

SMOKE_JWT = "CONSOLE_SMOKE_ACCESS_JWT"
SECRETS = {
    ANALYTICS_BINDING: "0123456789abcdef0123456789abcdef",
    "CONSOLE_SMOKE_ACCESS_CLIENT_ID": "0123456789abcdef.access",
    "CONSOLE_SMOKE_ACCESS_CLIENT_SECRET": "fake-smoke-client-secret",
    SMOKE_JWT: "header.payload.signature",
}
# Stand-in for workers/telemetry/deploy.py: records the environment it received.
DUMP_ENV = "import json, os, sys; open(sys.argv[2], 'w').write(json.dumps(dict(os.environ)))"


class Stop(Exception):
    pass


class StagingConfigTests(unittest.TestCase):
    def test_isolated_worker_and_collector_match_the_cleanup_names(self):
        console = "ts-velmora-console1234r2-console"
        collector = "ts-velmora-console1234r2-telemetry"
        config = staging_config(console, collector)
        self.assertEqual(config["name"], console)
        self.assertEqual(config["services"], [{"binding": "TELEMETRY", "service": collector}])
        self.assertEqual(config["assets"]["directory"], str(APP / "public"))
        self.assertEqual(config["routes"], [])
        self.assertTrue(config["workers_dev"])
        self.assertFalse(config["preview_urls"])
        self.assertFalse(config["logpush"])
        for section in ("logs", "traces"):
            self.assertFalse(config["observability"][section]["enabled"])


class CollectorEnvironmentTests(unittest.TestCase):
    """The private collector tool must never receive the smoke or analytics secrets."""

    def environment(self):
        return {
            **SECRETS,
            "CLOUDFLARE_ACCOUNT_ID": "account",
            "CLOUDFLARE_API_TOKEN": "cloudflare-token",
            "PATH": os.environ.get("PATH", "/usr/bin"),
            "HOME": "/home/runner",
            "GITHUB_TOKEN": "github-token",
            "ADMIN_TOKEN": "admin-token",
            "PYTHONPATH": "/tmp/planted",
        }

    def test_child_gets_only_the_allowlist_and_no_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "dump_env.py"
            stub.write_text(DUMP_ENV)
            dump = Path(directory) / "env.json"
            with mock.patch.dict(os.environ, self.environment(), clear=True), \
                    mock.patch.object(deploy, "COLLECTOR_COMMAND", [sys.executable, "-I", str(stub)]):
                deploy.run_collector("verify", str(dump), timeout=30)
            received = json.loads(dump.read_text())
        for name, value in SECRETS.items():
            self.assertNotIn(name, received)
            self.assertNotIn(value, json.dumps(received))
        self.assertEqual(received["CLOUDFLARE_ACCOUNT_ID"], "account")
        self.assertEqual(received["CLOUDFLARE_API_TOKEN"], "cloudflare-token")
        self.assertEqual(received["PATH"], self.environment()["PATH"])
        extra = {name for name in received if name not in deploy.COLLECTOR_ENVIRONMENT}
        # The interpreter may add locale variables of its own; nothing else may appear.
        self.assertLessEqual(extra, {"LC_CTYPE"})

    def test_allowlist_never_names_secrets(self):
        self.assertFalse(set(SECRETS) & set(deploy.COLLECTOR_ENVIRONMENT))

    def test_production_verify_call_scrubs_the_environment(self):
        calls = []

        def record(command, **kwargs):
            calls.append((command, kwargs))
            raise Stop

        settings = {"observability": {}, "bindings": []}
        with mock.patch.dict(os.environ, self.environment(), clear=True), \
                mock.patch.object(deploy, "cloudflare", return_value=settings), \
                mock.patch.object(deploy, "active_version", return_value="version"), \
                mock.patch.object(deploy, "verify_observability"), \
                mock.patch.object(deploy.subprocess, "run", side_effect=record):
            with self.assertRaises(Stop):
                deploy.production()
        self.assertEqual(len(calls), 1)
        command, kwargs = calls[0]
        self.assertEqual(command[-2:], ["verify", deploy.COLLECTOR])
        for name in SECRETS:
            self.assertNotIn(name, kwargs["env"])
        self.assertIn("CLOUDFLARE_API_TOKEN", kwargs["env"])

    def test_every_process_launch_names_its_environment(self):
        # A launcher without env= inherits every secret in the job's environment.
        tree = ast.parse(Path(deploy.__file__).read_text())
        launchers = ("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn", "os.posix_spawn")
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        launches = [node for node in calls if ast.unparse(node.func).startswith(launchers)]
        self.assertGreaterEqual(len(launches), 2)
        for node in launches:
            self.assertEqual(ast.unparse(node.func), "subprocess.run", ast.unparse(node)[:80])
            self.assertIn("env", {keyword.arg for keyword in node.keywords}, ast.unparse(node)[:80])
        imported = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module in ("subprocess", "os")]
        self.assertEqual(imported, [], "Import modules whole so launches stay checkable.")


JWT = "aaaa.bbbb.cccc"


def response(status, *cookies):
    headers = Message()
    for value in cookies:
        headers["Set-Cookie"] = value
    return status, headers, b""


class SmokeCookieTests(unittest.TestCase):
    def exchange(self, result):
        with mock.patch("deploy.probe", return_value=result) as probe:
            cookie = access_cookie("console.example.test", "0123456789abcdef.access", "s" * 32)
        return cookie, probe

    def test_the_service_token_is_sent_only_as_access_headers_to_the_session_probe(self):
        cookie, probe = self.exchange(response(200, f"CF_Authorization={JWT}; Path=/; Secure; HttpOnly"))
        self.assertEqual(cookie, {"Cookie": f"CF_Authorization={JWT}"})
        host, path, headers = probe.call_args.args
        self.assertEqual((host, path), ("console.example.test", "/api/session"))
        self.assertEqual(
            headers, {"CF-Access-Client-Id": "0123456789abcdef.access", "CF-Access-Client-Secret": "s" * 32}
        )

    def test_a_refusal_or_missing_cookie_yields_no_session(self):
        for result in (response(403), response(302), response(200), response(200, "other=1; Path=/"),
                       response(200, "CF_Authorization=not-a-jwt; Path=/")):
            self.assertIsNone(self.exchange(result)[0])


class WranglerEnvironmentTests(unittest.TestCase):
    def test_wrangler_environment_excludes_smoke_and_analytics_secrets(self):
        with mock.patch.dict(os.environ, SECRETS, clear=True), \
                mock.patch.object(deploy.subprocess, "run", side_effect=Stop) as run:
            with self.assertRaises(Stop):
                deploy.wrangler("versions", "upload")
        self.assertFalse(set(SECRETS) & set(run.call_args.kwargs["env"]))
