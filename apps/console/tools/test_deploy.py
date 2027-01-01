"""Regression coverage for the protected console staging configuration."""

import ast
import contextlib
from email.message import Message
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

import deploy
from deploy import ANALYTICS_BINDING, APP, DeployError, staging_config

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
        assets = config["assets"]
        assert isinstance(assets, dict)
        self.assertEqual(assets["directory"], str(APP / "public"))
        self.assertEqual(config["routes"], [])
        self.assertTrue(config["workers_dev"])
        self.assertFalse(config["preview_urls"])
        self.assertFalse(config["logpush"])
        observability = config["observability"]
        assert isinstance(observability, dict)
        for section in ("logs", "traces"):
            stream = observability[section]
            assert isinstance(stream, dict)
            self.assertFalse(stream["enabled"])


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
        extra = {name for name in received if name not in deploy.CHILD_ENVIRONMENT}
        # The interpreter may add locale variables of its own; nothing else may appear.
        self.assertLessEqual(extra, {"LC_CTYPE"})

    def test_allowlist_never_names_secrets(self):
        self.assertFalse(set(SECRETS) & set(deploy.CHILD_ENVIRONMENT))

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


HOST = "console.example.test"
TEAM = "example-team.cloudflareaccess.com"
SCRIPT = f"workers/scripts/{deploy.PRODUCTION}"
PREVIOUS = "11111111-1111-4111-8111-111111111111"
CANDIDATE = "22222222-2222-4222-8222-222222222222"
NEWER = "33333333-3333-4333-8333-333333333333"
VERSION_BINDING = tomllib.loads((APP / "wrangler.toml").read_text()).get("version_metadata", {}).get("binding")
SERVICE_TOKEN = {
    "CF-Access-Client-Id": SECRETS["CONSOLE_SMOKE_ACCESS_CLIENT_ID"],
    "CF-Access-Client-Secret": SECRETS["CONSOLE_SMOKE_ACCESS_CLIENT_SECRET"],
}
BEACON_DATA = json.dumps({"token": SECRETS[ANALYTICS_BINDING], "spa": False}, separators=(",", ":"))
BEACON = f"""<script src="{deploy.BEACON_SCRIPT}" data-cf-beacon='{BEACON_DATA}'>"""
PAGES = {
    "/": ({"Content-Type": "text/html", "Referrer-Policy": "no-referrer", "Content-Security-Policy":
           f"script-src 'self' {deploy.BEACON_SCRIPT}; connect-src 'self' {deploy.BEACON_COLLECTOR}"}, BEACON.encode()),
    "/api/session": ({"Content-Type": "application/json"}, b"{}"),
    "/app.js": ({"Content-Type": "text/javascript"}, b"//"),
    "/api/buckets": ({"Content-Type": "application/json"}, b"{}"),
}


class Release:
    """Runs deploy.production() against a stand-in for Cloudflare, Wrangler and the console.

    Like the real Access application, it accepts the service token on any request and
    answers its own session cookie with a redirect to the sign-in page. Once promoted,
    `route` picks the version that answers each signed-in request, counted from 0.
    """

    def __init__(self, broken=None, previous_takes_token=True, previous_names_itself=True, route=None):
        self.broken = broken or {}
        self.previous_takes_token = previous_takes_token
        self.previous_names_itself = previous_names_itself
        self.route = route or (lambda _: self.active)
        self.routed = []
        self.active = PREVIOUS
        self.commit = None
        self.now = 0
        self.upload_seconds = 5
        self.requests = []
        self.launches = []
        self.log = io.StringIO()

    def answer(self, path, headers):
        if headers != SERVICE_TOKEN:
            return 302, {"Location": f"https://{TEAM}/cdn-cgi/access/login/{HOST}"}, b""
        version = self.active
        if self.active != PREVIOUS:
            version = self.route(len(self.routed))
            self.routed.append((path, version))
        if version == PREVIOUS and not self.previous_takes_token:
            return 403, {}, b"Forbidden"
        fields, body = PAGES[path]
        answer = 200, {**fields, "Set-Cookie": "CF_Authorization=aaaa.bbbb.cccc; Path=/"}, body
        if version == CANDIDATE:
            answer = self.broken.get(path, answer)
        if version != PREVIOUS or self.previous_names_itself:
            answer[1]["x-console-version"] = version
        return answer

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def connect(self, hostname, timeout):
        connection = mock.Mock()

        def request(method, path, headers):
            self.requests.append((self.active, method, hostname, path, headers))
            status, fields, body = self.answer(path, headers)
            message = Message()
            for name, value in fields.items():
                message[name] = value
            connection.getresponse.return_value = mock.Mock(
                status=status, headers=message, read=lambda limit: body[:limit])

        connection.request.side_effect = request
        return connection

    def cloudflare(self, path):
        kinds = {"ACCESS_AUD": "plain_text", "ALLOWED_EMAILS": "plain_text", "S3_HOST": "plain_text",
                 "S3_ACCESS_KEY_ID": "secret_text", "S3_SECRET_ACCESS_KEY": "secret_text",
                 "ADMIN_TOKEN": "secret_text", "ASSETS": "assets", "S3": "service", ANALYTICS_BINDING: "secret_text"}
        if VERSION_BINDING and (self.active != PREVIOUS or self.previous_names_itself):
            kinds[VERSION_BINDING] = "version_metadata"
        return {
            f"{SCRIPT}/deployments": {"deployments": [{"versions": [{"version_id": self.active, "percentage": 100}]}]},
            f"{SCRIPT}/settings": {"bindings": [
                *({"name": name, "type": kind} for name, kind in kinds.items()),
                {"name": "ACCESS_TEAM_DOMAIN", "type": "plain_text", "text": TEAM},
                {"name": "TELEMETRY", "type": "service", "service": deploy.COLLECTOR},
                *([] if self.commit is None else [{"name": "RELEASE_SHA", "type": "plain_text", "text": self.commit}]),
            ]},
            f"{SCRIPT}/subdomain": {"enabled": False, "previews_enabled": False},
            "workers/domains": [{"hostname": HOST, "service": deploy.PRODUCTION}],
        }[path]

    def run(self, command, *, env, **_):
        files = {}
        if command[0] == str(deploy.WRANGLER):
            output = Path(env["WRANGLER_OUTPUT_FILE_PATH"])
            files = {file.name: file.read_text() for file in output.parent.iterdir()}
            if command[1:3] == ["versions", "upload"]:
                self.now += self.upload_seconds
                self.uploaded = next((word.removeprefix("RELEASE_SHA:") for word in command if word.startswith("RELEASE_SHA:")), None)
                output.write_text(json.dumps({"type": "version-upload", "version_id": CANDIDATE}))
            elif command[1:3] == ["versions", "deploy"]:
                self.active = CANDIDATE
                self.commit = self.uploaded
            elif command[1] == "rollback":
                self.active = command[2]
        self.launches.append((command, env, files))
        return mock.Mock(returncode=0)

    def start(self, **environment):
        environment = {**SECRETS, "GITHUB_SHA": "commit", **environment}
        with mock.patch.dict(os.environ, environment, clear=True), \
                mock.patch.object(deploy, "cloudflare", self.cloudflare), \
                mock.patch.object(deploy.subprocess, "run", self.run), \
                mock.patch.object(deploy.http.client, "HTTPSConnection", self.connect), \
                mock.patch.object(deploy, "time", self), contextlib.redirect_stdout(self.log):
            deploy.production()

    def probes(self, version):
        return [(path, headers) for active, _, _, path, headers in self.requests if active == version]

    def wrangler_actions(self):
        return [command[1:3] for command, _, _ in self.launches if command[0] == str(deploy.WRANGLER)]


class ProductionSmokeTests(unittest.TestCase):
    ANONYMOUS = [("/", {})]
    AUTHENTICATED = [(path, SERVICE_TOKEN) for path in ("/api/session", "/app.js", "/api/buckets")]

    def test_every_authenticated_check_sends_the_service_token_and_no_cookie(self):
        release = Release()
        release.start()
        self.assertEqual(release.active, CANDIDATE)
        self.assertEqual(release.probes(PREVIOUS), self.ANONYMOUS + self.AUTHENTICATED)
        self.assertEqual(release.probes(CANDIDATE), self.ANONYMOUS + self.AUTHENTICATED + [("/", SERVICE_TOKEN)])
        seen_outside_the_probes = release.log.getvalue() + repr(release.launches)
        for value in SERVICE_TOKEN.values():
            self.assertNotIn(value, seen_outside_the_probes)

    def test_a_refusal_redirect_or_wrong_answer_rolls_back_and_is_never_followed(self):
        answers = {
            "refused": (403, {}, b"Forbidden"),
            "redirected": (302, {"Location": "https://elsewhere.example.test/"}, b""),
            "wrong content": (200, {"Content-Type": "text/plain"}, b"ok"),
        }
        for path in PAGES:
            for name, answer in answers.items():
                with self.subTest(path=path, answer=name):
                    release = Release(broken={path: answer})
                    label = rf"failed: signed-in {path} \(HTTP {answer[0]} from the new version\)\.$"
                    with self.assertRaisesRegex(DeployError, label):
                        release.start()
                    self.assertEqual(release.active, PREVIOUS)
                    self.assertEqual(release.wrangler_actions()[-1], ["rollback", PREVIOUS])
                    self.assertEqual({(method, host) for _, method, host, _, _ in release.requests}, {("GET", HOST)})

    def test_an_active_version_that_refuses_the_token_blocks_the_upload(self):
        release = Release(previous_takes_token=False)
        with self.assertRaisesRegex(DeployError, r"^Console HTTP smoke failed: signed-in /api/session \(HTTP 403\)\.$"):
            release.start()
        self.assertEqual(release.wrangler_actions(), [])

    def test_the_first_release_switch_relaxes_only_the_previous_version(self):
        release = Release(previous_takes_token=False, previous_names_itself=False)
        release.start(CONSOLE_SMOKE_BOOTSTRAP="1")
        self.assertEqual(release.active, CANDIDATE)
        self.assertEqual(release.probes(PREVIOUS), self.ANONYMOUS)
        self.assertEqual(release.probes(CANDIDATE), self.ANONYMOUS + self.AUTHENTICATED + [("/", SERVICE_TOKEN)])

        refused = Release(broken={"/api/session": (403, {}, b"Forbidden")}, previous_takes_token=False)
        with self.assertRaisesRegex(DeployError, "Console HTTP smoke failed"):
            refused.start(CONSOLE_SMOKE_BOOTSTRAP="1")
        self.assertEqual(refused.active, PREVIOUS)
        self.assertEqual(refused.probes(PREVIOUS), self.ANONYMOUS * 2)

    def test_a_first_release_waits_out_requests_that_still_reach_the_previous_version(self):
        # The signed-in requests of the release that failed on 22 December 2026, in order.
        o, n = PREVIOUS, CANDIDATE
        recorded = [o, n, n, o, o, o, n, o, o]
        release = Release(previous_takes_token=False, previous_names_itself=False,
                          route=lambda count: recorded[count] if count < len(recorded) else CANDIDATE)
        release.start(CONSOLE_SMOKE_BOOTSTRAP="1")
        self.assertEqual(release.active, CANDIDATE)
        self.assertEqual(release.routed[len(recorded):], [
            (path, CANDIDATE) for path in ("/api/session", "/app.js", "/api/buckets", "/")])

    def test_a_pass_needs_the_new_version_on_every_check_of_one_attempt(self):
        routes = {
            "never the new version": (lambda _: PREVIOUS, True, "/api/session", "another version"),
            "never named": (lambda _: PREVIOUS, False, "/api/session", "an unknown version"),
            # Every check would pass in turn if an attempt could build on the one before it.
            "every second request": (lambda count: (CANDIDATE, PREVIOUS)[count % 2], True, "/app.js", "another version"),
            "all but the page": (lambda count: PREVIOUS if count % 4 == 3 else CANDIDATE, True, "/", "another version"),
        }
        for name, (route, names_itself, path, origin) in routes.items():
            with self.subTest(route=name):
                release = Release(route=route, previous_names_itself=names_itself)
                label = rf"failed: signed-in {path} \(HTTP 200 from {origin}\)\.$"
                with self.assertRaisesRegex(DeployError, label):
                    release.start()
                self.assertEqual(release.active, PREVIOUS)
                self.assertEqual(release.wrangler_actions()[-1], ["rollback", PREVIOUS])
                self.assertLess(release.now, 5 + deploy.VERIFY_SECONDS + 60)

    def test_lost_connections_roll_back_in_time(self):
        release = Release()
        connect = release.connect

        def lost(hostname, timeout):
            if release.active == CANDIDATE:
                release.now += timeout
                raise TimeoutError("synthetic private detail")
            return connect(hostname, timeout)

        release.connect = lost
        with self.assertRaisesRegex(DeployError, r"^Console HTTP smoke failed: connection\.$"):
            release.start()
        self.assertEqual(release.active, PREVIOUS)
        self.assertLessEqual(release.now, 5 + deploy.VERIFY_SECONDS + 1)

    def test_each_release_is_marked_with_its_commit(self):
        release = Release()
        for commit in ("first", "second"):
            release.active = PREVIOUS
            release.start(GITHUB_SHA=commit)
            self.assertEqual(release.commit, commit)
            upload = [command for command, _, _ in release.launches if command[1:3] == ["versions", "upload"]][-1]
            self.assertEqual(upload[upload.index("--tag") + 1], commit)
            self.assertEqual(upload[upload.index("--var") + 1], f"RELEASE_SHA:{commit}")

    def test_a_newer_release_is_left_alone(self):
        for when in (0, 3):
            with self.subTest(taken_over_at_request=when):
                def route(count):
                    if count == when:
                        release.active = NEWER
                    return CANDIDATE if count <= when else NEWER

                release = Release(route=route)
                with self.assertRaisesRegex(DeployError, "A different production version is active"):
                    release.start()
                self.assertEqual(release.active, NEWER)
                self.assertEqual(release.wrangler_actions()[-1], ["versions", "deploy"])

    def test_a_release_promotes_only_with_time_left_to_roll_back(self):
        release = Release()
        release.upload_seconds = 121
        with self.assertRaisesRegex(DeployError, "Too little time is left"):
            release.start()
        self.assertEqual(release.wrangler_actions(), [["versions", "upload"]])

        workflow = (APP.parents[1] / ".github/workflows/deploy-production.yml").read_text()
        job = workflow.split("\n  deploy-console:\n")[1]
        minutes = int(job.split("timeout-minutes: ")[1].split("\n")[0])
        self.assertGreaterEqual(minutes * 60 - deploy.RELEASE_SECONDS, 120)
        wrangler, reads, smoke = 300, 2 * 30, 60
        self.assertGreaterEqual(deploy.ROLLBACK_SECONDS, wrangler + reads + smoke)


class WranglerEnvironmentTests(unittest.TestCase):
    def test_wrangler_gets_its_settings_and_no_other_variable_of_the_job(self):
        settings = {"CLOUDFLARE_ACCOUNT_ID": "account", "CLOUDFLARE_API_TOKEN": "cloudflare-token", "PATH": "/usr/bin"}
        with mock.patch.dict(os.environ, {**SECRETS, **settings, "SOME_FUTURE_SECRET": "marker"}, clear=True), \
                mock.patch.object(deploy.subprocess, "run", side_effect=Stop) as run:
            with self.assertRaises(Stop):
                deploy.wrangler("versions", "upload", analytics_token=SECRETS[ANALYTICS_BINDING])
        received = run.call_args.kwargs["env"]
        self.assertTrue(received.pop("WRANGLER_OUTPUT_FILE_PATH"))
        self.assertEqual(received, {**settings, "WRANGLER_SEND_METRICS": "false", "CI": "true"})


class BoundaryParsingTests(unittest.TestCase):
    def test_missing_provider_or_wrangler_fields_raise_deploy_error(self):
        with self.assertRaisesRegex(DeployError, "missing required field 'deployments'"):
            deploy.parse_active_deployment({})
        with self.assertRaisesRegex(DeployError, "at least one Worker deployment"):
            deploy.parse_active_deployment({"deployments": []})
        with self.assertRaisesRegex(DeployError, "missing required field 'percentage'"):
            deploy.parse_active_deployment({"deployments": [{"versions": [{"version_id": PREVIOUS}]}]})
        prev_id = str(PREVIOUS)
        bad_bool_ver: dict[str, object] = {"version_id": prev_id, "percentage": True}
        bad_nan_ver: dict[str, object] = {"version_id": prev_id, "percentage": float("nan")}
        bad_huge_ver: dict[str, object] = {"version_id": prev_id, "percentage": 10**309}
        ok_int_ver: dict[str, object] = {"version_id": prev_id, "percentage": 100}
        ok_float_ver: dict[str, object] = {"version_id": prev_id, "percentage": 100.0}
        with self.assertRaisesRegex(DeployError, "must be a finite number"):
            deploy.parse_active_deployment({"deployments": [{"versions": [bad_bool_ver]}]})
        with self.assertRaisesRegex(DeployError, "must be a finite number"):
            deploy.parse_active_deployment({"deployments": [{"versions": [bad_nan_ver]}]})
        with self.assertRaisesRegex(DeployError, r"Worker deployments\[0\]\.versions\[0\]\.percentage must be a finite number"):
            deploy.parse_active_deployment({"deployments": [{"versions": [bad_huge_ver]}]})
        huge_decoded = deploy.decode_json(
            '{"deployments": [{"versions": [{"version_id": "' + prev_id + '", "percentage": 1' + "0" * 309 + "}]}]}",
            error=DeployError,
        )
        with self.assertRaisesRegex(DeployError, r"Worker deployments\[0\]\.versions\[0\]\.percentage must be a finite number"):
            deploy.parse_active_deployment(huge_decoded)
        parsed_int = deploy.parse_active_deployment({"deployments": [{"versions": [ok_int_ver]}]})
        self.assertEqual(parsed_int[0].percentage, 100)
        parsed_float = deploy.parse_active_deployment({"deployments": [{"versions": [ok_float_ver]}]})
        self.assertEqual(parsed_float[0].percentage, 100)
        for ok_pct in (100, 100.0):
            with mock.patch.object(
                deploy,
                "cloudflare",
                return_value={"deployments": [{"versions": [{"version_id": prev_id, "percentage": ok_pct}]}]},
            ):
                self.assertEqual(deploy.active_version(deploy.PRODUCTION), prev_id)
        with mock.patch.object(
            deploy,
            "cloudflare",
            return_value={"deployments": [{"versions": [{"version_id": prev_id, "percentage": 99.5}]}]},
        ), self.assertRaisesRegex(DeployError, "100%"):
            deploy.active_version(deploy.PRODUCTION)
        with self.assertRaisesRegex(DeployError, "missing required field 'bindings'"):
            deploy.parse_worker_settings({})
        with self.assertRaisesRegex(DeployError, "missing required field 'previews_enabled'"):
            deploy.parse_subdomain_status({"enabled": False})
        with self.assertRaisesRegex(DeployError, "missing required field 'hostname'"):
            deploy.parse_custom_domains([{"service": deploy.PRODUCTION}])
        with self.assertRaisesRegex(DeployError, "missing required field 'version_id'"):
            deploy.parse_wrangler_records(json.dumps({"type": "deploy"}), "deploy")
