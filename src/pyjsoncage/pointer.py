"""Safe iterative RFC 6901 JSON Pointer resolution."""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from ._unicode import has_lone_surrogate, normalize_surrogate_pairs, utf16_length, utf8_byte_length
from .errors import JsonCageError, JSONCAGE_ERROR_CODES
from .options import options_from_arguments
from .parser import DANGEROUS_KEYS


_ERROR = JSONCAGE_ERROR_CODES
_ARRAY_INDEX_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def decode_pointer_segment(segment: str, position: int) -> str:
    """Decode RFC 6901 tilde escapes in one left-to-right pass."""

    output = []
    index = 0
    while index < len(segment):
        character = segment[index]
        if character != "~":
            output.append(character)
            index += 1
            continue
        next_character = segment[index + 1] if index + 1 < len(segment) else ""
        if next_character == "0":
            output.append("~")
        elif next_character == "1":
            output.append("/")
        else:
            raise JsonCageError(_ERROR["POINTER_SYNTAX"], "invalid JSON Pointer tilde escape", {
                "position": position + index,
            })
        index += 2
    return "".join(output)


def resolve_json_pointer(document: Any, pointer: str, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> Any:
    """Resolve an RFC 6901 JSON Pointer without attribute or prototype access."""

    normalized = options_from_arguments(options, overrides)
    if type(pointer) is not str:
        raise JsonCageError(_ERROR["INVALID_INPUT"], "JSON Pointer must be a string")
    pointer_bytes = utf8_byte_length(pointer)
    if pointer_bytes > normalized["max_pointer_bytes"]:
        raise JsonCageError(_ERROR["MAX_BYTES"], "maximum JSON Pointer byte length exceeded", {
            "limit": normalized["max_pointer_bytes"],
            "actual": pointer_bytes,
        })
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise JsonCageError(_ERROR["POINTER_SYNTAX"], "JSON Pointer must be empty or start with a slash", {"position": 0})

    raw_segments = pointer[1:].split("/")
    if len(raw_segments) > normalized["max_pointer_segments"]:
        raise JsonCageError(_ERROR["POINTER_SYNTAX"], "maximum JSON Pointer segment count exceeded", {
            "limit": normalized["max_pointer_segments"],
            "actual": len(raw_segments),
        })

    current = document
    path_parts = []
    segment_offset = 1
    for raw_segment in raw_segments:
        segment = decode_pointer_segment(raw_segment, segment_offset)
        segment_offset += len(raw_segment) + 1
        joined_path = "".join(path_parts)
        if has_lone_surrogate(segment):
            raise JsonCageError(_ERROR["LONE_SURROGATE"], "lone UTF-16 surrogate in JSON Pointer segment", {
                "key": segment,
                "path": joined_path,
            })
        segment_length = utf16_length(segment)
        if segment_length > normalized["max_key_length"]:
            raise JsonCageError(_ERROR["MAX_KEY_LENGTH"], "maximum JSON Pointer segment length exceeded", {
                "limit": normalized["max_key_length"],
                "actual": segment_length,
                "path": joined_path,
            })
        if segment in DANGEROUS_KEYS:
            raise JsonCageError(_ERROR["PROTOTYPE_KEY"], "prototype pollution key rejected in JSON Pointer", {
                "key": segment,
                "path": joined_path,
            })
        if normalized["reject_nul_keys"] and "\x00" in segment:
            raise JsonCageError(_ERROR["NUL_REJECTED"], "NUL character rejected in JSON Pointer segment", {
                "path": joined_path,
            })

        if type(current) is list:
            if _ARRAY_INDEX_RE.match(segment) is None:
                raise JsonCageError(_ERROR["POINTER_NOT_FOUND"], "array index must be a canonical non-negative integer", {
                    "key": segment,
                    "path": joined_path,
                })
            if len(segment) > 15:
                raise JsonCageError(_ERROR["POINTER_NOT_FOUND"], "array index is outside the array bounds", {
                    "key": segment,
                    "path": joined_path,
                })
            array_index = int(segment)
            if array_index >= len(current):
                raise JsonCageError(_ERROR["POINTER_NOT_FOUND"], "array index is outside the array bounds", {
                    "key": segment,
                    "path": joined_path,
                })
            current = current[array_index]
        elif type(current) is dict:
            normalized_segment = normalize_surrogate_pairs(segment)
            matched_key = None
            match_count = 0
            for candidate_key in current.keys():
                if type(candidate_key) is str and normalize_surrogate_pairs(candidate_key) == normalized_segment:
                    matched_key = candidate_key
                    match_count += 1
            if match_count > 1:
                raise JsonCageError(_ERROR["DUPLICATE_KEY"], "duplicate object key after UTF-16 pair normalization", {
                    "key": normalized_segment,
                    "path": joined_path,
                })
            if match_count == 0:
                raise JsonCageError(_ERROR["POINTER_NOT_FOUND"], "object key does not exist as an own property", {
                    "key": segment,
                    "path": joined_path,
                })
            current = current[matched_key]
        else:
            raise JsonCageError(_ERROR["POINTER_NOT_FOUND"], "cannot resolve through a primitive JSON value", {
                "key": segment,
                "path": joined_path,
            })
        path_parts.append("/" + raw_segment)
    return current
