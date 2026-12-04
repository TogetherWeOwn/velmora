from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError, EndpointConnectionError

import sample_check as sample


class SampleTest(unittest.TestCase):
    def setUp(self):
        self.payload = b"synthetic object"
        self.entry = {
            "key": "samples/one",
            "bytes": len(self.payload),
            "sha256": hashlib.sha256(self.payload).hexdigest(),
        }
        self.released = {
            "size": len(self.payload),
            "generation": "fixture-generation",
            "extents": [{"safety_state": "released"}],
        }
        self.drill = {
            "source": "nntp",
            "match": True,
            "generation": "fixture-generation",
            "size": len(self.payload),
            "plaintext_sha256": self.entry["sha256"],
        }
        self.reader = Mock()
        self.reader.get_object.return_value = {"Body": io.BytesIO(self.payload)}

    def test_require_released_generation_and_hashes(self):
        request = Mock(side_effect=[(200, self.released), (200, self.drill)])
        self.assertEqual(sample.check_fixture(self.reader, "probe-bucket", self.entry, request), "ok")
        self.assertEqual(request.call_args_list[1].args,
                         ("POST", f"/_admin/drill/probe-bucket/samples%2Fone?range=0-{len(self.payload) - 1}"))
        self.reader.get_object.assert_called_once_with(Bucket="probe-bucket", Key="samples/one")

    def test_reject_stale_generation(self):
        request = Mock(side_effect=[(200, self.released), (200, {**self.drill, "generation": "other"})])
        self.assertEqual(sample.check_fixture(self.reader, "probe-bucket", self.entry, request), "mismatch")

    def test_check_s3_bytes_during_drill_outage(self):
        request = Mock(side_effect=[(200, self.released), (503, {}), (0, {}), (503, {})])
        self.reader.get_object.return_value = {"Body": io.BytesIO(self.payload + b"extra")}
        self.assertEqual(sample.check_fixture(self.reader, "probe-bucket", self.entry, request, Mock()), "mismatch")
        self.assertEqual(request.call_count, 4)

    def test_pending_release_does_not_count_as_a_sample(self):
        pending = {**self.released, "extents": [{"safety_state": "pinned"}]}
        request = Mock(return_value=(200, pending))
        self.assertEqual(sample.check_fixture(self.reader, "probe-bucket", self.entry, request), "unavailable")
        request.assert_called_once()
        self.reader.get_object.assert_not_called()

    def test_incomplete_sample_leaves_merge_gate_on_hold(self):
        config = {"bucket": "probe-bucket", "samples": [
            {**self.entry, "key": f"samples/{number}"} for number in range(3)
        ]}
        with patch.object(sample, "s3_client"), patch.object(sample, "operator_call"), \
                patch.object(sample, "check_fixture", side_effect=["ok", "unavailable", "ok"]):
            result = sample.run(config)
        self.assertFalse(result["ok"])
        self.assertEqual((result["sampled"], result["mismatch"], result["unavailable"]), (0, 0, 1))

    def test_operator_proxy_and_access_errors_have_different_results(self):
        for code, expected in ((429, "unavailable"), (502, "unavailable"), (403, "mismatch")):
            with self.subTest(code=code):
                result = sample.check_fixture(self.reader, "probe-bucket", self.entry, Mock(return_value=(code, {})))
                self.assertEqual(result, expected)

    def test_s3_connection_and_service_errors_hold_without_mismatch(self):
        for error, expected in (
            (EndpointConnectionError(endpoint_url="https://s3.example.test"), "unavailable"),
            (ClientError({"ResponseMetadata": {"HTTPStatusCode": 503}}, "GetObject"), "unavailable"),
            (ClientError({"ResponseMetadata": {"HTTPStatusCode": 404}}, "GetObject"), "mismatch"),
        ):
            with self.subTest(error=type(error).__name__, expected=expected):
                self.reader.get_object.side_effect = error
                request = Mock(side_effect=[(200, self.released), (200, self.drill)])
                result = sample.check_fixture(self.reader, "probe-bucket", self.entry, request)
                self.assertEqual(result, expected)

    def test_failed_configuration_appends_a_fresh_hold(self):
        with tempfile.TemporaryDirectory() as workdir:
            output = Path(workdir) / "checks.jsonl"
            output.write_text('{"ok": true, "sampled": 3}\n', encoding="utf-8")
            argv = ["sample_check.py", "--config", str(output.with_suffix(".missing")), str(output)]
            stdout = io.StringIO()
            with patch.object(sample.sys, "argv", argv), redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                self.assertEqual(sample.main(), 1)
            result = json.loads(output.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(result, json.loads(stdout.getvalue()))
        self.assertFalse(result["ok"])
        self.assertEqual((result["sampled"], result["mismatch"], result["unavailable"]), (0, 0, 3))


if __name__ == "__main__":
    unittest.main()
