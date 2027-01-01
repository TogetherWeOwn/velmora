#!/usr/bin/env python3
"""Offline checks of tools/cx_probe.py. No credential, no network."""

import datetime
import http.client
from pathlib import Path
import sys
import unittest
import unittest.mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cx_probe as probe  # noqa: E402


class SignTest(unittest.TestCase):
    def test_aws_documented_get_object_example(self):
        # GET with a Range header, from the AWS Signature Version 4 documentation.
        now = datetime.datetime(2013, 5, 24, tzinfo=datetime.timezone.utc)
        out = probe.sign("GET", "examplebucket.s3.amazonaws.com", "/test.txt",
                         "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", now,
                         region="us-east-1", extra=(("range", "bytes=0-9"),))
        self.assertTrue(out["authorization"].endswith(
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"))
        self.assertEqual(out["x-amz-date"], "20130524T000000Z")


class RunTest(unittest.TestCase):
    def test_counts_answers_and_colos(self):
        seen, pauses = [], []

        def request(method, host, key_id, secret):
            seen.append(method)
            return 200, "IAD", True

        out = probe.run("h.example", "KEYID123", "s" * 20, 3, 1, 0.5, request, pauses.append)
        self.assertEqual(seen, ["GET", "HEAD", "GET", "GET"])
        self.assertEqual(len(pauses), 3)
        self.assertEqual((out["requests"], out["failed"]), (4, 0))
        self.assertEqual(out["answers"], {"GET 200": 3, "HEAD 200": 1})
        self.assertEqual(out["colos"], {"IAD": 4})

    def test_network_errors_and_wrong_answers_are_failures_without_detail(self):
        request = unittest.mock.Mock(side_effect=[
            http.client.BadStatusLine("secret detail"),
            ConnectionResetError("secret detail"),
            (403, "-", False),
        ])
        out = probe.run("h.example", "KEYID123", "s" * 20, 2, 1, 0, request, lambda s: None)
        self.assertEqual(out["failed"], 3)
        self.assertEqual(out["answers"], {
            "GET BadStatusLine": 1, "HEAD ConnectionResetError": 1, "GET 403": 1,
        })
        self.assertNotIn("secret", repr(out))

    def test_refuses_missing_or_odd_credentials_without_echoing_them(self):
        for env in ({}, {"VELMORA_S3_HOST": "bad host", "CX_PROBE_KEY_ID": "ABCDEFGH12",
                         "CX_PROBE_SECRET": "x" * 40}):
            with unittest.mock.patch.dict("os.environ", env, clear=True):
                with self.assertRaises(SystemExit) as raised:
                    probe.main([])
            self.assertNotIn("x" * 40, str(raised.exception))


if __name__ == "__main__":
    unittest.main()
