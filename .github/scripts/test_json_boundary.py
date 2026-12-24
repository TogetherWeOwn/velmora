"""Unit tests for .github/scripts/json_boundary.py."""

import io
from pathlib import Path
import sys
import unittest

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from json_boundary import (
    decode_json,
    expect_list,
    expect_object,
    load_json_stream,
    optional_bool,
    optional_int,
    optional_list,
    optional_object,
    optional_str,
    require_bool,
    require_int,
    require_list,
    require_nullable_int,
    require_nullable_str,
    require_object,
    require_str,
)


class CustomBoundaryError(Exception):
    pass


class JsonBoundaryTests(unittest.TestCase):
    def test_decode_rejects_duplicate_keys_and_non_finite_numbers(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            decode_json('{"a": 1, "a": 2}')
        for bad in ("NaN", "Infinity", "-Infinity", "1e999", "{not json"):
            with self.subTest(bad=bad), self.assertRaisesRegex(CustomBoundaryError, "not valid JSON"):
                decode_json(bad, label="provider reply", error=CustomBoundaryError)
        loaded = load_json_stream(io.StringIO('{"ok": true}'))
        self.assertEqual(expect_object(loaded), {"ok": True})

    def test_missing_nullable_field_is_refused_while_explicit_null_is_accepted(self):
        self.assertIsNone(require_nullable_int({"last_value": None}, "last_value", label="row"))
        self.assertEqual(require_nullable_int({"last_value": 42}, "last_value", label="row"), 42)
        with self.assertRaisesRegex(ValueError, "row missing required field 'last_value'"):
            require_nullable_int({}, "last_value", label="row")
        with self.assertRaisesRegex(ValueError, "must be an integer or null"):
            require_nullable_int({"last_value": True}, "last_value", label="row")

        self.assertIsNone(require_nullable_str({"source": None}, "source", label="pkg"))
        self.assertEqual(require_nullable_str({"source": "registry+x"}, "source", label="pkg"), "registry+x")
        with self.assertRaisesRegex(ValueError, "pkg missing required field 'source'"):
            require_nullable_str({}, "source", label="pkg")

    def test_required_helpers_reject_missing_and_wrong_types(self):
        with self.assertRaisesRegex(CustomBoundaryError, "missing required field 'name'"):
            require_str({}, "name", error=CustomBoundaryError)
        with self.assertRaisesRegex(ValueError, "non-empty string"):
            require_str({"name": ""}, "name", non_empty=True)
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            require_bool({"flag": 1}, "flag")
        with self.assertRaisesRegex(ValueError, "must be an integer"):
            require_int({"n": True}, "n")
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            require_int({"n": -1}, "n", low=0)
        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            require_object({"child": None}, "child")
        with self.assertRaisesRegex(ValueError, "must be a JSON array"):
            require_list({"items": {}}, "items")
        with self.assertRaisesRegex(ValueError, "must be a JSON array"):
            expect_list({})

    def test_optional_helpers_accept_missing_or_null_and_reject_wrong_types(self):
        self.assertIsNone(optional_str({}, "k"))
        self.assertIsNone(optional_str({"k": None}, "k"))
        self.assertEqual(optional_bool({}, "flag", default=True), True)
        self.assertEqual(optional_bool({"flag": None}, "flag", default=False), False)
        self.assertIsNone(optional_int({"n": None}, "n"))
        self.assertEqual(optional_object({"res": None}, "res"), {})
        self.assertEqual(optional_list({"items": None}, "items"), [])
        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            optional_object({"res": []}, "res")
        with self.assertRaisesRegex(ValueError, "must be a JSON array"):
            optional_list({"items": "bad"}, "items")
        with self.assertRaisesRegex(ValueError, "must be a string or null"):
            optional_str({"k": 123}, "k")


if __name__ == "__main__":
    unittest.main()
