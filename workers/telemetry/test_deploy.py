import unittest
from unittest.mock import call, patch

import deploy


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
