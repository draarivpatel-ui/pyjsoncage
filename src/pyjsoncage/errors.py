"""Structured error and diagnostic types for pyjsoncage."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Optional, Tuple


JSONCAGE_ERROR_CODES = MappingProxyType({
    "DUPLICATE_KEY": "JSONCAGE_DUPLICATE_KEY",
    "PROTOTYPE_KEY": "JSONCAGE_PROTOTYPE_KEY",
    "MAX_DEPTH": "JSONCAGE_MAX_DEPTH",
    "MAX_BYTES": "JSONCAGE_MAX_BYTES",
    "MAX_NODES": "JSONCAGE_MAX_NODES",
    "MAX_KEYS": "JSONCAGE_MAX_KEYS",
    "MAX_ARRAY_LENGTH": "JSONCAGE_MAX_ARRAY_LENGTH",
    "MAX_STRING_LENGTH": "JSONCAGE_MAX_STRING_LENGTH",
    "MAX_KEY_LENGTH": "JSONCAGE_MAX_KEY_LENGTH",
    "MAX_NUMBER_DIGITS": "JSONCAGE_MAX_NUMBER_DIGITS",
    "LONE_SURROGATE": "JSONCAGE_LONE_SURROGATE",
    "NUMBER_OVERFLOW": "JSONCAGE_NUMBER_OVERFLOW",
    "UNSAFE_INTEGER": "JSONCAGE_UNSAFE_INTEGER",
    "INVALID_UTF8": "JSONCAGE_INVALID_UTF8",
    "SYNTAX_ERROR": "JSONCAGE_SYNTAX_ERROR",
    "BOM_REJECTED": "JSONCAGE_BOM_REJECTED",
    "NUL_REJECTED": "JSONCAGE_NUL_REJECTED",
    "INVALID_INPUT": "JSONCAGE_INVALID_INPUT",
    "INVALID_OPTIONS": "JSONCAGE_INVALID_OPTIONS",
    "POINTER_SYNTAX": "JSONCAGE_POINTER_SYNTAX",
    "POINTER_NOT_FOUND": "JSONCAGE_POINTER_NOT_FOUND",
    "UNSUPPORTED_VALUE": "JSONCAGE_UNSUPPORTED_VALUE",
    "CYCLE_DETECTED": "JSONCAGE_CYCLE_DETECTED",
})

CODE = JSONCAGE_ERROR_CODES
_ERROR = JSONCAGE_ERROR_CODES
_CONTEXT_KEYS = ("position", "path", "key", "limit", "actual", "depth")


class JsonCageError(ValueError):
    """Fail-closed exception carrying a stable machine-readable code."""

    def __init__(self, code: str, message: str, details: Optional[Dict[str, Any]] = None, **extra: Any) -> None:
        self.name = "JsonCageError"
        self.code = code
        self.reason = message
        self.position = None  # type: Optional[int]
        self.path = None  # type: Optional[str]
        self.key = None  # type: Optional[str]
        self.limit = None  # type: Optional[int]
        self.actual = None  # type: Optional[int]
        self.depth = None  # type: Optional[int]
        self.stats = None
        combined = {}
        if details:
            combined.update(details)
        combined.update(extra)
        for key, value in combined.items():
            if value is not None and key in _CONTEXT_KEYS:
                setattr(self, key, value)
        super().__init__(code + ": " + message)

    def to_dict(self) -> Dict[str, Any]:
        output = {
            "name": self.name,
            "code": self.code,
            "reason": self.reason,
        }
        for key in _CONTEXT_KEYS:
            value = getattr(self, key)
            if value is not None:
                output[key] = value
        return output


@dataclass(frozen=True)
class Finding:
    """One structured inspection finding."""

    code: str
    message: str
    position: Optional[int] = None
    path: Optional[str] = None
    key: Optional[str] = None
    limit: Optional[int] = None
    actual: Optional[int] = None
    depth: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        output = {"code": self.code, "message": self.message}
        for key in _CONTEXT_KEYS:
            value = getattr(self, key)
            if value is not None:
                output[key] = value
        return output


@dataclass(frozen=True)
class JsonStats:
    """Resource and policy counters observed while inspecting a payload."""

    bytes: int = 0
    max_depth_observed: int = 0
    total_nodes: int = 0
    duplicate_keys_found: int = 0
    dangerous_keys_found: int = 0
    unsafe_integers_found: int = 0
    lone_surrogates_found: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "bytes": self.bytes,
            "maxDepthObserved": self.max_depth_observed,
            "totalNodes": self.total_nodes,
            "duplicateKeysFound": self.duplicate_keys_found,
            "dangerousKeysFound": self.dangerous_keys_found,
            "unsafeIntegersFound": self.unsafe_integers_found,
            "loneSurrogatesFound": self.lone_surrogates_found,
        }


@dataclass(frozen=True)
class InspectionResult:
    """Frozen structured result returned by inspect_json_payload."""

    ok: bool
    findings: Tuple[Finding, ...]
    stats: JsonStats

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }


def make_finding(code: str, message: str, details: Optional[Dict[str, Any]] = None) -> Finding:
    values = {}
    if details:
        for key in _CONTEXT_KEYS:
            if details.get(key) is not None:
                values[key] = details[key]
    return Finding(code=code, message=message, **values)
