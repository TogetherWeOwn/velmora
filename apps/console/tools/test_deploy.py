"""Regression coverage for the protected console staging configuration."""

import unittest

from deploy import APP, staging_config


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
