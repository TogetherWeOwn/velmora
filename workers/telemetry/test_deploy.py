import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch
from urllib.parse import parse_qsl, urlsplit

import deploy

CREDENTIALS = {
    "CLOUDFLARE_ACCOUNT_ID": "0123456789abcdef0123456789abcdef",
    "CLOUDFLARE_API_TOKEN": "fake-cloudflare-token",
}
UNRELATED = {
    name: f"sentinel-{name}"
    for name in ("GITHUB_TOKEN", "ADMIN_TOKEN", "NODE_OPTIONS", "CLOUDFLARE_API_BASE_URL", "SOME_FUTURE_SECRET")
}
# Stands in for Wrangler: records the environment it received.
FAKE_WRANGLER = """#!{python}
import io
import json, os, sys
open({dump!r}, "w").write(json.dumps(dict(os.environ)))
sys.exit({status})
"""


class CollectorRollbackTests(unittest.TestCase):
    def test_verification_failure_restores_previous_version(self):
        name = deploy.PRODUCTION
        invalid = deploy.DeployError("Collector verification failed.")
        with (
            patch.object(deploy, "active_version", side_effect=["previous", "candidate", "candidate"]),
            patch.object(deploy, "has_release_message", side_effect=[False, True]),
            patch.object(deploy, "release_message", return_value="release"),
            patch.object(deploy, "verify", side_effect=[None, invalid, None]) as verify,
            patch.object(deploy, "wrangler") as wrangler,
        ):
            with self.assertRaisesRegex(deploy.DeployError, "verification failed"):
                deploy.deploy(name, stage=False)
        self.assertEqual(wrangler.call_args_list, [
            call(name, "deploy", "--message", "release"),
            call(name, "rollback", "previous", "--yes", "--message", "Collector verification failed"),
        ])
        self.assertEqual(verify.call_args_list, [
            call(name, "previous"), call(name, "candidate"), call(name, "previous"),
        ])

    def test_rollback_stops_when_a_different_version_is_active(self):
        name = deploy.PRODUCTION
        invalid = deploy.DeployError("Collector verification failed.")
        with (
            patch.object(deploy, "active_version", side_effect=["previous", "candidate", "other"]),
            patch.object(deploy, "has_release_message", side_effect=[False, True]),
            patch.object(deploy, "release_message", return_value="release"),
            patch.object(deploy, "verify", side_effect=[None, invalid]),
            patch.object(deploy, "wrangler") as wrangler,
        ):
            with self.assertRaisesRegex(deploy.DeployError, "different collector release"):
                deploy.deploy(name, stage=False)
        wrangler.assert_called_once_with(name, "deploy", "--message", "release")


class PrivateCollectorTests(unittest.TestCase):
    def test_a_domain_of_the_collector_is_found_when_the_account_has_more_than_one_answer_shows(self):
        name = deploy.PRODUCTION
        stream = {"enabled": True, "persist": True, "head_sampling_rate": 1, "invocation_logs": False}
        script = f"workers/scripts/{name}"
        answers = {
            f"{script}/settings": {"bindings": [], "observability": {
                "enabled": True, "redact_query_string": True, "logs": stream, "traces": stream}},
            f"{script}/subdomain": {"enabled": False, "previews_enabled": False},
            f"{script}/deployments": {"deployments": [{"versions": [{"version_id": "0" * 32, "percentage": 100}]}]},
        }
        for domains, private in ((["other"] * 20, True), (["other"] * 20 + [name], False)):
            def api(path, **_):
                if not path.startswith("workers/domains"):
                    return answers[path]
                service = dict(parse_qsl(urlsplit(path).query)).get("service")
                return [{"service": each} for each in domains if service in (None, each)][:20]
            with self.subTest(private=private), patch.object(deploy, "api", api):
                if private:
                    deploy.verify(name)
                else:
                    with self.assertRaisesRegex(deploy.DeployError, "did not match the private"):
                        deploy.verify(name)


class SettingsTests(unittest.TestCase):
    def test_wrangler_gets_only_its_settings_when_it_passes_or_fails(self):
        for action, status in (("deploy", 0), ("deploy", 7), ("rollback", 0), ("rollback", 7)):
            with self.subTest(action=action, status=status), tempfile.TemporaryDirectory() as directory:
                dump = Path(directory) / "env.json"
                fake = Path(directory) / "wrangler"
                fake.write_text(FAKE_WRANGLER.format(python=sys.executable, dump=str(dump), status=status))
                fake.chmod(0o755)
                environment = {**UNRELATED, **CREDENTIALS, "PATH": os.environ["PATH"], "HOME": directory}
                with patch.dict(os.environ, environment, clear=True), patch.object(deploy, "WRANGLER", fake):
                    if status:
                        with self.assertRaisesRegex(deploy.DeployError, f"{action} failed .*exit 7"):
                            deploy.wrangler(deploy.PRODUCTION, action)
                    else:
                        deploy.wrangler(deploy.PRODUCTION, action)
                received = json.loads(dump.read_text())
                self.assertFalse(set(UNRELATED) & set(received))
                expected = {**CREDENTIALS, "PATH": os.environ["PATH"], "HOME": directory,
                            "WRANGLER_SEND_METRICS": "false"}
                self.assertEqual({name: received.get(name) for name in expected}, expected)

    def test_malformed_credentials_stop_before_any_request(self):
        account, token = CREDENTIALS
        for name, value in (
            (account, ""), (account, CREDENTIALS[account] + "/../other"), (account, CREDENTIALS[account] + "\n"),
            (token, ""), (token, CREDENTIALS[token] + "\n"), (token, CREDENTIALS[token] + " extra"),
        ):
            with self.subTest(name=name, value=value), \
                    patch.dict(os.environ, {**CREDENTIALS, name: value}, clear=True), \
                    patch.object(deploy, "urlopen") as urlopen:
                with self.assertRaises(deploy.DeployError):
                    deploy.api("workers/domains")
                urlopen.assert_not_called()

    def test_active_deployment_accepts_float_100_and_rejects_partial_or_invalid_percentage(self):
        version_id = "00000000-0000-0000-0000-000000000000"
        for ok_pct in (100, 100.0):
            with patch.object(
                deploy,
                "api",
                return_value={"deployments": [{"versions": [{"version_id": version_id, "percentage": ok_pct}]}]},
            ):
                self.assertEqual(deploy.active_version(deploy.PRODUCTION), version_id)
        with patch.object(
            deploy,
            "api",
            return_value={"deployments": [{"versions": [{"version_id": version_id, "percentage": 99.5}]}]},
        ), self.assertRaisesRegex(deploy.DeployError, "100%"):
            deploy.active_version(deploy.PRODUCTION)
        for bad in (True, float("nan"), "100", 10**309, -(10**309)):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                deploy.DeployError, r"collector deployments\[0\]\.versions\[0\]\.percentage must be a finite number"
            ):
                deploy.parse_active_deployment({"deployments": [{"versions": [{"version_id": version_id, "percentage": bad}]}]})
        huge_decoded = deploy.load_json_stream(
            io.StringIO(
                '{"deployments": [{"versions": [{"version_id": "'
                + version_id
                + '", "percentage": 1'
                + "0" * 309
                + "}]}]}"
            ),
            error=deploy.DeployError,
        )
        with self.assertRaisesRegex(
            deploy.DeployError, r"collector deployments\[0\]\.versions\[0\]\.percentage must be a finite number"
        ):
            deploy.parse_active_deployment(huge_decoded)
        huge_api_body = (
            '{"success": true, "result": {"deployments": [{"versions": [{"version_id": "'
            + version_id
            + '", "percentage": 1'
            + "0" * 309
            + "}]}]}}"
        ).encode("utf-8")
        class _FakeResponse:
            def __enter__(self) -> "_FakeResponse":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def read(self) -> bytes:
                return huge_api_body

        def _fake_urlopen(*_args: object, **_kwargs: object) -> _FakeResponse:
            return _FakeResponse()

        with patch.dict(os.environ, CREDENTIALS, clear=True), patch.object(deploy, "urlopen", side_effect=_fake_urlopen):
            with self.assertRaisesRegex(
                deploy.DeployError, r"collector deployments\[0\]\.versions\[0\]\.percentage must be a finite number"
            ):
                deploy.active_version(deploy.PRODUCTION)
        with self.assertRaisesRegex(deploy.DeployError, "missing required field 'percentage'"):
            deploy.parse_active_deployment({"deployments": [{"versions": [{"version_id": version_id}]}]})

    def test_valid_credentials_reach_the_provider(self):
        with patch.dict(os.environ, CREDENTIALS, clear=True), patch.object(deploy, "urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = b'{"success": true, "result": []}'
            self.assertEqual(deploy.api("workers/domains"), [])
        request = urlopen.call_args.args[0]
        self.assertIn(CREDENTIALS["CLOUDFLARE_ACCOUNT_ID"], request.full_url)
        self.assertEqual(request.get_header("Authorization"), "Bearer fake-cloudflare-token")

    def test_missing_json_fields_raise_clear_deploy_errors(self):
        with self.assertRaisesRegex(deploy.DeployError, "missing required field 'deployments'"):
            deploy.parse_active_deployment({})
        with self.assertRaisesRegex(deploy.DeployError, "missing required field 'percentage'"):
            deploy.parse_active_deployment({"deployments": [{"versions": [{"version_id": "0" * 32}]}]})
        with self.assertRaisesRegex(deploy.DeployError, "missing required field 'bindings'"):
            deploy.parse_collector_settings({})
        with self.assertRaisesRegex(deploy.DeployError, "missing required field 'previews_enabled'"):
            deploy.parse_subdomain_status({"enabled": False})
        with self.assertRaisesRegex(deploy.DeployError, "missing required field 'service'"):
            deploy.parse_custom_domains([{}])
        self.assertIsNone(deploy.parse_version_details({"annotations": None}).message)
