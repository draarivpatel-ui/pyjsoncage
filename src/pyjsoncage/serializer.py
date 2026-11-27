"""Iterative safe JSON serialization and deterministic canonicalization."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ._data import (
    create_resource_context,
    is_json_container,
    validate_container_type,
    validate_json_key_entries,
    validate_json_primitive,
)
from ._unicode import (
    combine_surrogate_pair,
    is_high_surrogate,
    is_low_surrogate,
    pointer_escape,
    utf16_length,
    utf16_sort_key,
    utf8_byte_length,
)
from .errors import JsonCageError, JSONCAGE_ERROR_CODES
from .options import options_from_arguments


_ERROR = JSONCAGE_ERROR_CODES


def escape_json_string(value: str, path: str) -> str:
    """Escape a string as JSON, normalizing paired UTF-16 surrogate input."""

    chunks = ['"']
    index = 0
    length = len(value)
    while index < length:
        unit = ord(value[index])
        if unit == 0x22:
            chunks.append('\\"')
        elif unit == 0x5C:
            chunks.append('\\\\')
        elif unit == 0x08:
            chunks.append('\\b')
        elif unit == 0x0C:
            chunks.append('\\f')
        elif unit == 0x0A:
            chunks.append('\\n')
        elif unit == 0x0D:
            chunks.append('\\r')
        elif unit == 0x09:
            chunks.append('\\t')
        elif unit < 0x20:
            chunks.append('\\u' + format(unit, '04x'))
        elif is_high_surrogate(unit):
            if index + 1 < length and is_low_surrogate(ord(value[index + 1])):
                chunks.append(combine_surrogate_pair(unit, ord(value[index + 1])))
                index += 1
            else:
                raise JsonCageError(_ERROR["LONE_SURROGATE"], "lone UTF-16 surrogate in string", {"path": path})
        elif is_low_surrogate(unit):
            raise JsonCageError(_ERROR["LONE_SURROGATE"], "lone UTF-16 surrogate in string", {"path": path})
        else:
            chunks.append(value[index])
        index += 1
    chunks.append('"')
    return "".join(chunks)


def _decimal_parts(value: float) -> tuple:
    """Return sign-free shortest digits and decimal point position for a float."""

    rendered = repr(abs(value))
    if "e" in rendered or "E" in rendered:
        mantissa, exponent_text = rendered.lower().split("e", 1)
        scientific_exponent = int(exponent_text)
        digits = mantissa.replace(".", "").lstrip("0")
        point_position = scientific_exponent + 1
    elif "." in rendered:
        integer_part, fraction_part = rendered.split(".", 1)
        if integer_part != "0":
            digits = (integer_part + fraction_part).lstrip("0")
            point_position = len(integer_part)
        else:
            leading_zeroes = 0
            for character in fraction_part:
                if character != "0":
                    break
                leading_zeroes += 1
            digits = fraction_part[leading_zeroes:]
            point_position = -leading_zeroes
    else:
        digits = rendered.lstrip("0")
        point_position = len(rendered)

    digits = digits.rstrip("0")
    if not digits:
        digits = "0"
        point_position = 1
    return digits, point_position


def format_float_json(value: float) -> str:
    """Format a finite float with ECMAScript compatible shortest formatting."""

    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    digits, point_position = _decimal_parts(value)
    digit_count = len(digits)

    if digit_count <= point_position <= 21:
        return sign + digits + ("0" * (point_position - digit_count))
    if 0 < point_position <= 21 and point_position < digit_count:
        return sign + digits[:point_position] + "." + digits[point_position:]
    if -6 < point_position <= 0:
        return sign + "0." + ("0" * (-point_position)) + digits

    exponent = point_position - 1
    if digit_count == 1:
        mantissa = digits
    else:
        mantissa = digits[0] + "." + digits[1:]
    exponent_sign = "+" if exponent >= 0 else "-"
    return sign + mantissa + "e" + exponent_sign + str(abs(exponent))


def serialize_primitive(value: Any, options: Dict[str, Any], path: str) -> str:
    validate_json_primitive(value, options, path)
    if type(value) is str:
        return escape_json_string(value, path)
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is float:
        return format_float_json(value)
    return "null"


def serialize_json(value: Any, options: Dict[str, Any], canonical: bool) -> str:
    parts = []
    output_bytes = 0
    context = create_resource_context(options)
    active = set()

    def append(piece: str) -> None:
        nonlocal output_bytes
        output_bytes += utf8_byte_length(piece)
        if output_bytes > options["max_output_bytes"]:
            raise JsonCageError(_ERROR["MAX_BYTES"], "maximum serialized output byte length exceeded", {
                "limit": options["max_output_bytes"],
                "actual": output_bytes,
            })
        parts.append(piece)

    def push_container(container: Any, depth: int, path: str) -> Dict[str, Any]:
        validate_container_type(container, path)
        container_id = id(container)
        if container_id in active:
            raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic object graph detected", {"path": path})
        context.count_node(depth, path, True)
        active.add(container_id)
        if type(container) is list:
            if len(container) > options["max_array_length"]:
                raise JsonCageError(_ERROR["MAX_ARRAY_LENGTH"], "maximum array length exceeded", {
                    "limit": options["max_array_length"],
                    "actual": len(container),
                    "path": path,
                })
            append("[")
            return {
                "type": "array",
                "value": container,
                "count": len(container),
                "index": 0,
                "depth": depth,
                "path": path,
                "keys": None,
            }

        all_keys = list(container.keys())
        if len(all_keys) > options["max_keys"]:
            raise JsonCageError(_ERROR["MAX_KEYS"], "maximum object key count exceeded", {
                "limit": options["max_keys"],
                "actual": len(all_keys),
                "path": path,
            })
        key_entries = [
            (source_key, output_key)
            for source_key, output_key, keep in validate_json_key_entries(all_keys, options, path)
            if keep
        ]
        if canonical:
            key_entries.sort(key=lambda entry: utf16_sort_key(entry[1]))
        append("{")
        return {
            "type": "object",
            "value": container,
            "count": len(key_entries),
            "index": 0,
            "depth": depth,
            "path": path,
            "keys": key_entries,
        }

    if not is_json_container(value):
        context.count_node(0, "", False)
        append(serialize_primitive(value, options, ""))
        return "".join(parts)

    stack = [push_container(value, 1, "")]
    while stack:
        frame = stack[-1]
        if frame["index"] >= frame["count"]:
            append("]" if frame["type"] == "array" else "}")
            active.discard(id(frame["value"]))
            stack.pop()
            continue

        if frame["index"] > 0:
            append(",")

        if frame["type"] == "array":
            key = frame["index"]
            child_path = frame["path"] + "/" + str(frame["index"])
            child = frame["value"][frame["index"]]
        else:
            key, output_key = frame["keys"][frame["index"]]
            child_path = frame["path"] + "/" + pointer_escape(output_key)
            append(escape_json_string(output_key, child_path) + ":")
            child = frame["value"][key]
        frame["index"] += 1

        if is_json_container(child):
            stack.append(push_container(child, frame["depth"] + 1, child_path))
        else:
            context.count_node(frame["depth"], child_path, False)
            append(serialize_primitive(child, options, child_path))

    return "".join(parts)


def canonicalize_json(value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> str:
    """Serialize strict JSON with keys sorted by UTF-16 code unit order."""

    normalized = options_from_arguments(options, overrides)
    return serialize_json(value, normalized, True)


def stringify_safe_json(value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> str:
    """Serialize strict JSON while preserving object insertion order."""

    normalized = options_from_arguments(options, overrides)
    return serialize_json(value, normalized, False)
