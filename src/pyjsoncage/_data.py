"""Strict JSON data-model validation and iterative deep-copy helpers."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Set, Tuple

from ._unicode import has_lone_surrogate, normalize_surrogate_pairs, pointer_escape, utf16_length
from .errors import JsonCageError, JSONCAGE_ERROR_CODES
from .parser import DANGEROUS_KEYS, MAX_SAFE_INTEGER


_ERROR = JSONCAGE_ERROR_CODES


def unsupported_value(message: str, path: str) -> None:
    raise JsonCageError(_ERROR["UNSUPPORTED_VALUE"], message, {"path": path})


def is_json_container(value: Any) -> bool:
    return type(value) is dict or type(value) is list


def validate_container_type(value: Any, path: str) -> None:
    if not is_json_container(value):
        unsupported_value("only plain dicts, lists, and JSON primitives are supported", path)


class ResourceContext:
    """Mutable output resource counter shared by one iterative operation."""

    def __init__(self, options: Dict[str, Any]) -> None:
        self.options = options
        self.nodes = 0
        self.max_depth_observed = 0

    def count_node(self, depth: int, path: str, is_container: bool) -> None:
        if is_container and depth > self.options["max_depth"]:
            raise JsonCageError(_ERROR["MAX_DEPTH"], "maximum JSON nesting depth exceeded", {
                "limit": self.options["max_depth"],
                "actual": depth,
                "depth": depth,
                "path": path,
            })
        if depth > self.max_depth_observed:
            self.max_depth_observed = depth
        self.nodes += 1
        if self.nodes > self.options["max_nodes"]:
            raise JsonCageError(_ERROR["MAX_NODES"], "maximum JSON node count exceeded", {
                "limit": self.options["max_nodes"],
                "actual": self.nodes,
                "depth": depth,
                "path": path,
            })


def create_resource_context(options: Dict[str, Any]) -> ResourceContext:
    return ResourceContext(options)


def validate_json_key(key: Any, options: Dict[str, Any], path: str) -> bool:
    """Validate one object key. Return false only when proto_policy strips it."""

    if type(key) is not str:
        unsupported_value("object keys must be strings to be representable as strict JSON", path)
    key_length = utf16_length(key)
    if key_length > options["max_key_length"]:
        raise JsonCageError(_ERROR["MAX_KEY_LENGTH"], "maximum object key length exceeded", {
            "limit": options["max_key_length"],
            "actual": key_length,
            "key": key,
            "path": path,
        })
    if has_lone_surrogate(key):
        raise JsonCageError(_ERROR["LONE_SURROGATE"], "lone UTF-16 surrogate in object key", {
            "key": key,
            "path": path,
        })
    if options["reject_nul_keys"] and "\x00" in key:
        raise JsonCageError(_ERROR["NUL_REJECTED"], "NUL character rejected in object key", {
            "path": path,
        })
    if key in DANGEROUS_KEYS:
        if options["proto_policy"] == "strip":
            return False
        if options["proto_policy"] == "allow":
            return True
        raise JsonCageError(_ERROR["PROTOTYPE_KEY"], "prototype pollution key rejected", {
            "key": key,
            "path": path,
        })
    return True


def validate_json_key_entries(keys: List[Any], options: Dict[str, Any], path: str) -> List[Tuple[str, str, bool]]:
    """Validate keys and detect duplicates after UTF-16 pair normalization."""

    entries = []
    seen_normalized = set()
    for key in keys:
        keep = validate_json_key(key, options, path)
        normalized_key = normalize_surrogate_pairs(key)
        if normalized_key in seen_normalized:
            raise JsonCageError(_ERROR["DUPLICATE_KEY"], "duplicate object key after UTF-16 pair normalization", {
                "key": normalized_key,
                "path": path,
            })
        seen_normalized.add(normalized_key)
        entries.append((key, normalized_key, keep))
    return entries


def _integer_digit_count(value: int, maximum: int) -> int:
    magnitude = abs(value)
    bit_length = magnitude.bit_length()
    if bit_length > maximum * 4 + 64:
        return maximum + 1
    try:
        return len(str(magnitude))
    except ValueError:
        return maximum + 1


def validate_json_primitive(value: Any, options: Dict[str, Any], path: str) -> None:
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        digit_count = _integer_digit_count(value, options["max_number_digits"])
        if digit_count > options["max_number_digits"]:
            raise JsonCageError(_ERROR["MAX_NUMBER_DIGITS"], "maximum number digit count exceeded", {
                "limit": options["max_number_digits"],
                "actual": digit_count,
                "path": path,
            })
        if options["reject_unsafe_integers"] and abs(value) > MAX_SAFE_INTEGER:
            raise JsonCageError(_ERROR["UNSAFE_INTEGER"], "integer is outside the exact IEEE-754 safe integer range", {
                "path": path,
            })
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise JsonCageError(_ERROR["NUMBER_OVERFLOW"], "non-finite numbers are not valid JSON", {"path": path})
        if options["reject_unsafe_integers"] and value.is_integer() and abs(value) > MAX_SAFE_INTEGER:
            raise JsonCageError(_ERROR["UNSAFE_INTEGER"], "integer is outside the exact IEEE-754 safe integer range", {
                "path": path,
            })
        return
    if type(value) is str:
        value_length = utf16_length(value)
        if value_length > options["max_string_length"]:
            raise JsonCageError(_ERROR["MAX_STRING_LENGTH"], "maximum string length exceeded", {
                "limit": options["max_string_length"],
                "actual": value_length,
                "path": path,
            })
        if has_lone_surrogate(value):
            raise JsonCageError(_ERROR["LONE_SURROGATE"], "lone UTF-16 surrogate in string", {"path": path})
        if options["reject_nul_strings"] and "\x00" in value:
            raise JsonCageError(_ERROR["NUL_REJECTED"], "NUL character rejected in string", {"path": path})
        return
    unsupported_value("value is not representable as strict JSON", path)


def _frame_key_entries(source: Dict[str, Any], options: Dict[str, Any], path: str) -> List[Tuple[str, str, bool]]:
    keys = list(source.keys())
    if len(keys) > options["max_keys"]:
        raise JsonCageError(_ERROR["MAX_KEYS"], "maximum object key count exceeded", {
            "limit": options["max_keys"],
            "actual": len(keys),
            "path": path,
        })
    return validate_json_key_entries(keys, options, path)


def clone_json_value(
    value: Any,
    options: Dict[str, Any],
    context: ResourceContext,
    parent_depth: int,
    path: str,
    active: Optional[Set[int]] = None,
) -> Any:
    """Deep-copy a strict JSON value with an explicit heap work stack."""

    if not is_json_container(value):
        validate_json_primitive(value, options, path)
        context.count_node(parent_depth, path, False)
        return value

    validate_container_type(value, path)
    if active is None:
        active = set()
    value_id = id(value)
    if value_id in active:
        raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic object graph detected", {"path": path})

    container_depth = parent_depth + 1
    root_clone = [] if type(value) is list else {}
    active.add(value_id)
    context.count_node(container_depth, path, True)
    stack = [{
        "source": value,
        "target": root_clone,
        "depth": container_depth,
        "path": path,
        "initialized": False,
        "index": 0,
    }]

    while stack:
        frame = stack[-1]
        source = frame["source"]
        if not frame["initialized"]:
            frame["initialized"] = True
            if type(source) is list:
                if len(source) > options["max_array_length"]:
                    raise JsonCageError(_ERROR["MAX_ARRAY_LENGTH"], "maximum array length exceeded", {
                        "limit": options["max_array_length"],
                        "actual": len(source),
                        "path": frame["path"],
                    })
                frame["count"] = len(source)
                frame["keys"] = None
            else:
                key_entries = _frame_key_entries(source, options, frame["path"])
                frame["count"] = len(key_entries)
                frame["keys"] = key_entries

        if frame["index"] >= frame["count"]:
            active.discard(id(source))
            stack.pop()
            continue

        if type(source) is list:
            key = frame["index"]
            child_path = frame["path"] + "/" + str(frame["index"])
            child = source[frame["index"]]
            frame["index"] += 1
            keep = True
        else:
            key, output_key, keep = frame["keys"][frame["index"]]
            child_path = frame["path"] + "/" + pointer_escape(output_key)
            frame["index"] += 1
            if not keep:
                continue
            child = source[key]

        if is_json_container(child):
            validate_container_type(child, child_path)
            child_id = id(child)
            if child_id in active:
                raise JsonCageError(_ERROR["CYCLE_DETECTED"], "cyclic object graph detected", {"path": child_path})
            child_clone = [] if type(child) is list else {}
            context.count_node(frame["depth"] + 1, child_path, True)
            if type(frame["target"]) is list:
                frame["target"].append(child_clone)
            else:
                frame["target"][output_key] = child_clone
            active.add(child_id)
            stack.append({
                "source": child,
                "target": child_clone,
                "depth": frame["depth"] + 1,
                "path": child_path,
                "initialized": False,
                "index": 0,
            })
        else:
            validate_json_primitive(child, options, child_path)
            context.count_node(frame["depth"], child_path, False)
            if type(frame["target"]) is list:
                frame["target"].append(child)
            else:
                frame["target"][output_key] = child

    return root_clone
