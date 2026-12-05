"""Regression coverage for the protected console staging configuration."""

from email.message import Message
import unittest
from unittest import mock

from deploy import APP, SMOKE_SECRETS, access_cookie, child_environment, staging_config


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


class ChildEnvironmentTests(unittest.TestCase):
    def test_the_smoke_service_token_never_reaches_a_child_process(self):
        env = {name: "x" * 24 for name in SMOKE_SECRETS} | {"PATH": "/usr/bin", "CLOUDFLARE_API_TOKEN": "t"}
        with mock.patch.dict("os.environ", env, clear=True):
            child = child_environment()
        self.assertEqual(sorted(child), ["CLOUDFLARE_API_TOKEN", "PATH"])
