"""pyjsoncage public API."""

from __future__ import annotations

from .cage import JsonCage, create_json_cage
from .errors import CODE, JSONCAGE_ERROR_CODES, Finding, InspectionResult, JsonCageError, JsonStats
from .merge import apply_safe_merge_patch
from .parser import inspect_json_payload, parse_safe_json, parse_safe_json_bytes
from .pointer import resolve_json_pointer
from .serializer import canonicalize_json, stringify_safe_json


__version__ = "1.0.0"

__all__ = [
    "CODE",
    "JSONCAGE_ERROR_CODES",
    "Finding",
    "InspectionResult",
    "JsonCage",
    "JsonCageError",
    "JsonStats",
    "apply_safe_merge_patch",
    "canonicalize_json",
    "create_json_cage",
    "inspect_json_payload",
    "parse_safe_json",
    "parse_safe_json_bytes",
    "resolve_json_pointer",
    "stringify_safe_json",
]

# Compatibility aliases for users porting code from the JavaScript twin.
parseSafeJson = parse_safe_json
parseSafeJsonBytes = parse_safe_json_bytes
inspectJsonPayload = inspect_json_payload
resolveJsonPointer = resolve_json_pointer
applySafeMergePatch = apply_safe_merge_patch
canonicalizeJson = canonicalize_json
stringifySafeJson = stringify_safe_json
createJsonCage = create_json_cage
