"""Reusable configured pyjsoncage instance."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

from .merge import apply_safe_merge_patch
from .options import merge_options, normalize_options
from .parser import inspect_json_payload, parse_safe_json, parse_safe_json_bytes
from .pointer import resolve_json_pointer
from .serializer import canonicalize_json, stringify_safe_json


class JsonCage:
    """A reusable strict JSON security boundary with validated defaults."""

    def __init__(self, default_options: Optional[Mapping[str, Any]] = None) -> None:
        self._options = normalize_options(default_options)
        self.options = MappingProxyType(dict(self._options))

    def _merged(self, overrides: Optional[Mapping[str, Any]], kwargs: Dict[str, Any]) -> Dict[str, Any]:
        merged = {}
        if overrides is not None:
            if not isinstance(overrides, Mapping):
                return merge_options(self._options, overrides)
            merged.update(dict(overrides))
        merged.update(kwargs)
        return merge_options(self._options, merged)

    def parse(self, input_value: str, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
        return parse_safe_json(input_value, self._merged(overrides, kwargs))

    def parse_bytes(self, input_value: Any, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
        return parse_safe_json_bytes(input_value, self._merged(overrides, kwargs))

    def inspect(self, input_value: Any, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
        return inspect_json_payload(input_value, self._merged(overrides, kwargs))

    def resolve_pointer(self, document: Any, pointer: str, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
        return resolve_json_pointer(document, pointer, self._merged(overrides, kwargs))

    def apply_merge_patch(self, target: Any, patch: Any, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
        return apply_safe_merge_patch(target, patch, self._merged(overrides, kwargs))

    def canonicalize(self, value: Any, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> str:
        return canonicalize_json(value, self._merged(overrides, kwargs))

    def stringify(self, value: Any, overrides: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> str:
        return stringify_safe_json(value, self._merged(overrides, kwargs))

    def __repr__(self) -> str:
        return "JsonCage(options=<validated defaults>)"


def create_json_cage(default_options: Optional[Mapping[str, Any]] = None) -> JsonCage:
    return JsonCage(default_options)
