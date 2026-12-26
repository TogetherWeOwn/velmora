"""Stdlib-only typed JSON boundary decoders for CI, release, and ops scripts."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import math
from typing import Any, Protocol, TypeAlias, final


class ReadableStream(Protocol):
    def read(self) -> str | bytes | bytearray: ...


def _wrap_json_value(value: Any) -> JsonValue:
    if isinstance(value, JsonObject):
        return value
    if isinstance(value, dict):
        return JsonObject(value)
    if isinstance(value, list):
        return [_wrap_json_value(item) for item in value]
    return value


@final
class JsonObject:
    """Opaque validated JSON object; fields must be read through typed accessors."""

    __slots__ = ("_data",)

    def __init__(self, data: Mapping[str, Any]) -> None:
        self._data: dict[str, JsonValue] = {
            str(key): _wrap_json_value(value) for key, value in data.items()
        }

    def __eq__(self, other: object) -> bool:
        if isinstance(other, JsonObject):
            return self._data == other._data
        return NotImplemented

    def __repr__(self) -> str:
        return f"JsonObject({self._data!r})"


JsonValue: TypeAlias = None | bool | int | float | str | JsonObject | list["JsonValue"]


def _unique_object(
    pairs: list[tuple[str, object]],
    *,
    error: type[BaseException] = ValueError,
    label: str = "JSON payload",
) -> JsonObject:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise error(f"{label} contains duplicate JSON object key {key!r}")
        result[key] = value
    return JsonObject(result)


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
) -> JsonValue:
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
    stream: ReadableStream,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> JsonValue:
    return decode_json(stream.read(), label=label, error=error)


def _json_default(value: object) -> object:
    if isinstance(value, JsonObject):
        return value._data
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json(obj: JsonObject) -> str:
    return json.dumps(obj._data, sort_keys=True, default=_json_default)


def expect_object(
    value: object,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> JsonObject:
    if isinstance(value, JsonObject):
        return value
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise error(f"{label} must be a JSON object")
    return JsonObject(value)


def expect_list(
    value: object,
    *,
    label: str = "JSON payload",
    error: type[BaseException] = ValueError,
) -> list[JsonValue]:
    if not isinstance(value, list):
        raise error(f"{label} must be a JSON array")
    return [_wrap_json_value(item) for item in value]


def has_field(obj: JsonObject, key: str) -> bool:
    return key in obj._data


def optional_value(obj: JsonObject, key: str) -> JsonValue:
    return obj._data.get(key)


def require_field(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> JsonValue:
    if key not in obj._data:
        raise error(f"{label} missing required field {key!r}")
    return obj._data[key]


def require_str(
    obj: JsonObject,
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
    obj: JsonObject,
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
    obj: JsonObject,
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
    obj: JsonObject,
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


def require_number(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    low: float | None = None,
    high: float | None = None,
    error: type[BaseException] = ValueError,
) -> float:
    value = require_field(obj, key, label=label, error=error)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error(f"{label}.{key} must be a finite number")
    try:
        number = float(value)
    except OverflowError as exc:
        raise error(f"{label}.{key} must be a finite number") from exc
    if not math.isfinite(number):
        raise error(f"{label}.{key} must be a finite number")
    if (low is not None and number < low) or (high is not None and number > high):
        raise error(f"{label}.{key} is out of bounds")
    return number


def require_nullable_int(
    obj: JsonObject,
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
    obj: JsonObject,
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
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> list[JsonValue]:
    return expect_list(
        require_field(obj, key, label=label, error=error),
        label=f"{label}.{key}",
        error=error,
    )


def optional_str(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    non_empty: bool = False,
    error: type[BaseException] = ValueError,
) -> str | None:
    if key not in obj._data or obj._data[key] is None:
        return None
    value = obj._data[key]
    if not isinstance(value, str) or (non_empty and not value):
        kind = "non-empty string" if non_empty else "string"
        raise error(f"{label}.{key} must be a {kind} or null")
    return value


def optional_bool(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    default: bool = False,
    error: type[BaseException] = ValueError,
) -> bool:
    if key not in obj._data or obj._data[key] is None:
        return default
    value = obj._data[key]
    if not isinstance(value, bool):
        raise error(f"{label}.{key} must be a boolean")
    return value


def optional_int(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    low: int | None = None,
    high: int | None = None,
    error: type[BaseException] = ValueError,
) -> int | None:
    if key not in obj._data or obj._data[key] is None:
        return None
    value = obj._data[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise error(f"{label}.{key} must be an integer or null")
    if (low is not None and value < low) or (high is not None and value > high):
        raise error(f"{label}.{key} is out of bounds")
    return value


def optional_object(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> JsonObject:
    if key not in obj._data or obj._data[key] is None:
        return JsonObject({})
    return expect_object(obj._data[key], label=f"{label}.{key}", error=error)


def optional_list(
    obj: JsonObject,
    key: str,
    *,
    label: str = "JSON object",
    error: type[BaseException] = ValueError,
) -> list[JsonValue]:
    if key not in obj._data or obj._data[key] is None:
        return []
    return expect_list(obj._data[key], label=f"{label}.{key}", error=error)
