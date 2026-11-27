"""Validated option handling for pyjsoncage."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Dict, Optional

from .errors import JsonCageError, JSONCAGE_ERROR_CODES


_ERROR = JSONCAGE_ERROR_CODES

DEFAULT_OPTIONS = MappingProxyType({
    "max_bytes": 1048576,
    "max_output_bytes": 1048576,
    "max_depth": 32,
    "max_keys": 1000,
    "max_array_length": 10000,
    "max_nodes": 50000,
    "max_string_length": 65536,
    "max_key_length": 256,
    "max_number_digits": 1024,
    "duplicate_keys": "reject",
    "proto_policy": "reject",
    "reject_bom": True,
    "reject_nul_keys": True,
    "reject_nul_strings": False,
    "reject_unsafe_integers": False,
    "reject_number_overflow": True,
    "max_pointer_bytes": 4096,
    "max_pointer_segments": 128,
})

_INTEGER_OPTIONS = (
    "max_bytes",
    "max_output_bytes",
    "max_depth",
    "max_keys",
    "max_array_length",
    "max_nodes",
    "max_string_length",
    "max_key_length",
    "max_number_digits",
    "max_pointer_bytes",
    "max_pointer_segments",
)

_BOOLEAN_OPTIONS = (
    "reject_bom",
    "reject_nul_keys",
    "reject_nul_strings",
    "reject_unsafe_integers",
    "reject_number_overflow",
)

_ZERO_ALLOWED = frozenset(("max_string_length", "max_key_length", "max_pointer_segments"))


def _invalid_options(message: str, key: Optional[str] = None) -> JsonCageError:
    return JsonCageError(_ERROR["INVALID_OPTIONS"], message, {"key": key})


def normalize_options(options: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Return a validated mutable copy of the complete option set."""

    if options is None:
        supplied = {}
    elif isinstance(options, Mapping):
        supplied = dict(options)
    else:
        raise _invalid_options("options must be a mapping")

    output = dict(DEFAULT_OPTIONS)
    for key, value in supplied.items():
        if key not in DEFAULT_OPTIONS:
            raise _invalid_options("unknown option", str(key))
        output[key] = value

    for key in _INTEGER_OPTIONS:
        value = output[key]
        minimum = 0 if key in _ZERO_ALLOWED else 1
        if type(value) is not int or value < minimum or value > 4294967295:
            raise _invalid_options(key + " must be an integer within the supported range", key)

    for key in _BOOLEAN_OPTIONS:
        if type(output[key]) is not bool:
            raise _invalid_options(key + " must be a boolean", key)

    if output["duplicate_keys"] not in ("reject", "first", "last"):
        raise _invalid_options("duplicate_keys must be 'reject', 'first', or 'last'", "duplicate_keys")
    if output["proto_policy"] not in ("reject", "strip", "allow"):
        raise _invalid_options("proto_policy must be 'reject', 'strip', or 'allow'", "proto_policy")
    return output


def options_from_arguments(options: Optional[Mapping[str, Any]] = None, overrides: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Merge an optional mapping with per-call keyword overrides and validate."""

    merged = {}
    if options is not None:
        if not isinstance(options, Mapping):
            raise _invalid_options("options must be a mapping")
        merged.update(dict(options))
    if overrides:
        merged.update(dict(overrides))
    return normalize_options(merged)


def merge_options(base: Mapping[str, Any], overrides: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Merge instance defaults with per-call overrides."""

    merged = dict(base)
    if overrides is not None:
        if not isinstance(overrides, Mapping):
            raise _invalid_options("options must be a mapping")
        merged.update(dict(overrides))
    return normalize_options(merged)
