"""Unit tests for .github/scripts/json_boundary.py."""

import io
from pathlib import Path
import sys
import unittest

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from json_boundary import (
    JsonObject,
    canonical_json,
    decode_json,
    expect_list,
    expect_object,
    has_field,
    load_json_stream,
    optional_bool,
    optional_int,
    optional_list,
    optional_object,
    optional_str,
    optional_value,
    require_bool,
    require_int,
    require_list,
    require_nullable_int,
    require_nullable_str,
    require_number,
    require_object,
    require_str,
)


class CustomBoundaryError(Exception):
    pass


class JsonBoundaryTests(unittest.TestCase):
    def test_decode_rejects_duplicate_keys_and_non_finite_numbers(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicate JSON object key"):
            decode_json('{"a": 1, "a": 2}')
        for bad in ("NaN", "Infinity", "-Infinity", "1e999", "{not json"):
            with self.subTest(bad=bad), self.assertRaisesRegex(CustomBoundaryError, "not valid JSON"):
                decode_json(bad, label="provider reply", error=CustomBoundaryError)
        loaded = load_json_stream(io.StringIO('{"ok": true, "nested": {"n": 1}}'))
        self.assertIsInstance(loaded, JsonObject)
        self.assertNotIsInstance(loaded, dict)
        obj = expect_object(loaded)
        self.assertIsInstance(obj, JsonObject)
        self.assertIs(expect_object(obj), obj)
        self.assertEqual(canonical_json(obj), '{"nested": {"n": 1}, "ok": true}')
        self.assertTrue(has_field(obj, "ok"))
        self.assertFalse(has_field(obj, "missing"))
        self.assertIs(optional_value(obj, "ok"), True)
        self.assertIsNone(optional_value(obj, "missing"))

    def test_json_object_is_opaque_without_getitem_or_get(self) -> None:
        obj = expect_object({"last_value": 7})
        self.assertFalse(hasattr(obj, "__getitem__"))
        self.assertFalse(hasattr(obj, "get"))
        self.assertEqual(obj, expect_object({"last_value": 7}))
        self.assertNotEqual(obj, {"last_value": 7})

    def test_missing_nullable_field_is_refused_while_explicit_null_is_accepted(self) -> None:
        self.assertIsNone(require_nullable_int(expect_object({"last_value": None}), "last_value", label="row"))
        self.assertEqual(require_nullable_int(expect_object({"last_value": 42}), "last_value", label="row"), 42)
        with self.assertRaisesRegex(ValueError, "row missing required field 'last_value'"):
            require_nullable_int(expect_object({}), "last_value", label="row")
        with self.assertRaisesRegex(ValueError, "must be an integer or null"):
            require_nullable_int(expect_object({"last_value": True}), "last_value", label="row")

        self.assertIsNone(require_nullable_str(expect_object({"source": None}), "source", label="pkg"))
        self.assertEqual(require_nullable_str(expect_object({"source": "registry+x"}), "source", label="pkg"), "registry+x")
        with self.assertRaisesRegex(ValueError, "pkg missing required field 'source'"):
            require_nullable_str(expect_object({}), "source", label="pkg")

    def test_required_helpers_reject_missing_and_wrong_types(self) -> None:
        with self.assertRaisesRegex(CustomBoundaryError, "missing required field 'name'"):
            require_str(expect_object({}), "name", error=CustomBoundaryError)
        with self.assertRaisesRegex(ValueError, "non-empty string"):
            require_str(expect_object({"name": ""}), "name", non_empty=True)
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            require_bool(expect_object({"flag": 1}), "flag")
        with self.assertRaisesRegex(ValueError, "must be an integer"):
            require_int(expect_object({"n": True}), "n")
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            require_int(expect_object({"n": -1}), "n", low=0)
        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            require_object(expect_object({"child": None}), "child")
        with self.assertRaisesRegex(ValueError, "must be a JSON array"):
            require_list(expect_object({"items": {}}), "items")
        with self.assertRaisesRegex(ValueError, "must be a JSON array"):
            expect_list({})
        wrapped_list = expect_list([{"k": 1}])
        self.assertIsInstance(wrapped_list[0], JsonObject)
        self.assertEqual(require_number(expect_object({"p": 100}), "p"), 100.0)
        self.assertEqual(require_number(expect_object({"p": 100.0}), "p"), 100.0)
        self.assertEqual(require_number(expect_object({"p": 100}), "p"), 100)
        self.assertEqual(require_number(expect_object({"p": 100.0}), "p"), 100)
        with self.assertRaisesRegex(ValueError, "missing required field 'p'"):
            require_number(expect_object({}), "p")
        with self.assertRaisesRegex(ValueError, "must be a finite number"):
            require_number(expect_object({"p": True}), "p")
        with self.assertRaisesRegex(ValueError, "must be a finite number"):
            require_number(expect_object({"p": float("nan")}), "p")
        with self.assertRaisesRegex(ValueError, "must be a finite number"):
            require_number(expect_object({"p": float("inf")}), "p")
        for huge_raw in ('{"p": 1' + "0" * 309 + "}", '{"p": -1' + "0" * 309 + "}"):
            huge_obj = expect_object(decode_json(huge_raw, error=CustomBoundaryError), error=CustomBoundaryError)
            with self.assertRaisesRegex(CustomBoundaryError, r"deployment\.versions\[0\]\.p must be a finite number"):
                require_number(huge_obj, "p", label="deployment.versions[0]", error=CustomBoundaryError)
        with self.assertRaisesRegex(ValueError, "out of bounds"):
            require_number(expect_object({"p": -0.5}), "p", low=0)

    def test_optional_helpers_accept_missing_or_null_and_reject_wrong_types(self) -> None:
        self.assertIsNone(optional_str(expect_object({}), "k"))
        self.assertIsNone(optional_str(expect_object({"k": None}), "k"))
        self.assertEqual(optional_bool(expect_object({}), "flag", default=True), True)
        self.assertEqual(optional_bool(expect_object({"flag": None}), "flag", default=False), False)
        self.assertIsNone(optional_int(expect_object({"n": None}), "n"))
        self.assertEqual(optional_object(expect_object({"res": None}), "res"), expect_object({}))
        self.assertEqual(optional_list(expect_object({"items": None}), "items"), [])
        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            optional_object(expect_object({"res": []}), "res")
        with self.assertRaisesRegex(ValueError, "must be a JSON array"):
            optional_list(expect_object({"items": "bad"}), "items")
        with self.assertRaisesRegex(ValueError, "must be a string or null"):
            optional_str(expect_object({"k": 123}), "k")


if __name__ == "__main__":
    unittest.main()
