"""Stdlib-only typed JSON boundary decoders for CI, release, and ops scripts."""

from collections.abc import Callable, Mapping
import json
import math
from typing import Any

JsonObject = dict[str, object]


def _unique_object(
    pairs: list[tuple[str, object]],
    *,
    error: type[BaseException] = ValueError,
    label: str = "JSON payload",
) -> JsonObject:
    result: JsonObject = {}
    for key, value in pairs:
        if key in result:
            raise error(f"{label} contains duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> float:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def decode_json(
    raw: str | bytes | bytearray,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> object:
    hook: Callable[[list[tuple[str, object]]], JsonObject] = (
        lambda pairs: _unique_object(pairs, error=error, label=label)
    )
    try:
        return json.loads(
            raw,
            object_pairs_hook=hook,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except error:
        raise
    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        raise error(f"{label} is not valid JSON") from exc


def load_json_stream(
    stream: Any,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> object:
    return decode_json(stream.read(), label=label, error=error)


def expect_object(
    value: object,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> JsonObject:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise error(f"{label} must be a JSON object")
    return value


def expect_list(
    value: object,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> list[object]:
    if not isinstance(value, list):
        raise error(f"{label} must be a JSON array")
    return value


def require_field(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> object:
    if key not in obj:
        raise error(f"{label} missing required field {key!r}")
    return obj[key]


def require_str(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    non_empty: bool = False,
    error: type[BaseException] = ValueError,
) -> str:
    value = require_field(obj, key, label=label, error=error)
    if not isinstance(value, str) or (non_empty and not value):
        kind = "non-empty string" if non_empty else "string"
        raise error(f"{label}.{key} must be a {kind}")
    return value


def require_nullable_str(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    non_empty: bool = False,
    error: type[BaseException] = ValueError,
) -> str | None:
    value = require_field(obj, key, label=label, error=error)
    if value is None:
        return None
    if not isinstance(value, str) or (non_empty and not value):
        kind = "non-empty string" if non_empty else "string"
        raise error(f"{label}.{key} must be a {kind} or null")
    return value


def require_bool(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> bool:
    value = require_field(obj, key, label=label, error=error)
    if not isinstance(value, bool):
        raise error(f"{label}.{key} must be a boolean")
    return value


def require_int(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    low: int | None = None,
    high: int | None = None,
    error: type[BaseException] = ValueError,
) -> int:
    value = require_field(obj, key, label=label, error=error)
    if isinstance(value, bool) or not isinstance(value, int):
        raise error(f"{label}.{key} must be an integer")
    if (low is not None and value < low) or (high is not None and value > high):
        raise error(f"{label}.{key} is out of bounds")
    return value


def require_nullable_int(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    low: int | None = None,
    high: int | None = None,
    error: type[BaseException] = ValueError,
) -> int | None:
    value = require_field(obj, key, label=label, error=error)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise error(f"{label}.{key} must be an integer or null")
    if (low is not None and value < low) or (high is not None and value > high):
        raise error(f"{label}.{key} is out of bounds")
    return value


def require_object(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> JsonObject:
    return expect_object(
        require_field(obj, key, label=label, error=error),
        label=f"{label}.{key}",
        error=error,
    )


def require_list(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> list[object]:
    return expect_list(
        require_field(obj, key, label=label, error=error),
        label=f"{label}.{key}",
        error=error,
    )


def optional_str(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> str | None:
    if key not in obj or obj[key] is None:
        return None
    value = obj[key]
    if not isinstance(value, str):
        raise error(f"{label}.{key} must be a string or null")
    return value


def optional_bool(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    default: bool = False,
    error: type[BaseException] = ValueError,
) -> bool:
    if key not in obj or obj[key] is None:
        return default
    value = obj[key]
    if not isinstance(value, bool):
        raise error(f"{label}.{key} must be a boolean")
    return value


def optional_int(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    low: int | None = None,
    high: int | None = None,
    error: type[BaseException] = ValueError,
) -> int | None:
    if key not in obj or obj[key] is None:
        return None
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise error(f"{label}.{key} must be an integer or null")
    if (low is not None and value < low) or (high is not None and value > high):
        raise error(f"{label}.{key} is out of bounds")
    return value


def optional_object(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> JsonObject:
    if key not in obj or obj[key] is None:
        return {}
    return expect_object(obj[key], label=f"{label}.{key}", error=error)


def optional_list(
    obj: Mapping[str, object],
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> list[object]:
    if key not in obj or obj[key] is None:
        return []
    return expect_list(obj[key], label=f"{label}.{key}", error=error)
