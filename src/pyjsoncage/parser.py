"""Iterative strict RFC 8259 and I-JSON oriented parser."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ._unicode import (
    combine_surrogate_pair,
    has_lone_surrogate,
    is_high_surrogate,
    is_low_surrogate,
    utf8_byte_length,
)
from .errors import (
    InspectionResult,
    JsonCageError,
    JsonStats,
    JSONCAGE_ERROR_CODES,
    make_finding,
)
from .options import normalize_options, options_from_arguments


_ERROR = JSONCAGE_ERROR_CODES
DANGEROUS_KEYS = frozenset(("__proto__", "constructor", "prototype"))
MAX_SAFE_INTEGER = (1 << 53) - 1
_MISSING = object()


def _empty_stats() -> Dict[str, int]:
    return {
        "bytes": 0,
        "max_depth_observed": 0,
        "total_nodes": 0,
        "duplicate_keys_found": 0,
        "dangerous_keys_found": 0,
        "unsafe_integers_found": 0,
        "lone_surrogates_found": 0,
    }


def _stats_snapshot(stats: Dict[str, int]) -> JsonStats:
    return JsonStats(
        bytes=stats["bytes"],
        max_depth_observed=stats["max_depth_observed"],
        total_nodes=stats["total_nodes"],
        duplicate_keys_found=stats["duplicate_keys_found"],
        dangerous_keys_found=stats["dangerous_keys_found"],
        unsafe_integers_found=stats["unsafe_integers_found"],
        lone_surrogates_found=stats["lone_surrogates_found"],
    )


def _hex_digit(unit: int) -> int:
    if 0x30 <= unit <= 0x39:
        return unit - 0x30
    if 0x41 <= unit <= 0x46:
        return unit - 0x41 + 10
    if 0x61 <= unit <= 0x66:
        return unit - 0x61 + 10
    return -1


def _read_hex4(text: str, position: int) -> int:
    if position + 4 > len(text):
        return -1
    value = 0
    for index in range(4):
        digit = _hex_digit(ord(text[position + index]))
        if digit < 0:
            return -1
        value = value * 16 + digit
    return value


def _is_digit(unit: int) -> bool:
    return 0x30 <= unit <= 0x39


def _is_whitespace(unit: int) -> bool:
    return unit in (0x20, 0x09, 0x0A, 0x0D)


def _number_mantissa_has_nonzero_digit(raw: str) -> bool:
    for character in raw:
        if character in ("e", "E"):
            break
        if "1" <= character <= "9":
            return True
    return False


def _number_digit_count(raw: str) -> int:
    return sum(1 for character in raw if "0" <= character <= "9")


class _StrictParser:
    def __init__(self, text: str, options: Dict[str, Any], inspection: Optional[Dict[str, List[Any]]]) -> None:
        self.text = text
        self.options = options
        self.inspection = inspection
        self.findings = inspection["findings"] if inspection is not None else None
        self.stats = _empty_stats()
        self.stats["bytes"] = utf8_byte_length(text)
        self.position = 0
        self.state = "value"
        self.root = _MISSING
        self.stack = []  # type: List[Dict[str, Any]]

    def raise_error(self, code: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        error = JsonCageError(code, message, details)
        error.stats = _stats_snapshot(self.stats)
        raise error

    def syntax(self, message: str, at_position: Optional[int] = None) -> None:
        self.raise_error(_ERROR["SYNTAX_ERROR"], message, {
            "position": self.position if at_position is None else at_position,
        })

    def recoverable(self, code: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        if self.inspection is not None:
            self.findings.append(make_finding(code, message, details))
            return
        self.raise_error(code, message, details)

    def observe_depth(self, depth: int) -> None:
        if depth > self.stats["max_depth_observed"]:
            self.stats["max_depth_observed"] = depth

    def count_node(self) -> None:
        self.stats["total_nodes"] += 1
        if self.stats["total_nodes"] > self.options["max_nodes"]:
            self.raise_error(_ERROR["MAX_NODES"], "maximum JSON node count exceeded", {
                "position": self.position,
                "limit": self.options["max_nodes"],
                "actual": self.stats["total_nodes"],
            })

    def skip_whitespace(self) -> None:
        text = self.text
        position = self.position
        while position < len(text) and _is_whitespace(ord(text[position])):
            position += 1
        self.position = position

    def add_string_units(self, current_units: int, additional_units: int, is_key: bool) -> int:
        next_units = current_units + additional_units
        if next_units > self.options["max_string_length"]:
            self.raise_error(_ERROR["MAX_STRING_LENGTH"], "maximum string length exceeded", {
                "position": self.position,
                "limit": self.options["max_string_length"],
                "actual": next_units,
            })
        if is_key and next_units > self.options["max_key_length"]:
            self.raise_error(_ERROR["MAX_KEY_LENGTH"], "maximum object key length exceeded", {
                "position": self.position,
                "limit": self.options["max_key_length"],
                "actual": next_units,
            })
        return next_units

    def lone_surrogate(self, at_position: int, is_key: bool) -> str:
        self.stats["lone_surrogates_found"] += 1
        self.recoverable(_ERROR["LONE_SURROGATE"], "lone UTF-16 surrogate in " + ("object key" if is_key else "string"), {
            "position": at_position,
        })
        return "\ufffd"

    def parse_string_at(self, is_key: bool) -> str:
        text = self.text
        quote_position = self.position
        self.position += 1
        chunks = []
        units = 0

        while self.position < len(text):
            unit = ord(text[self.position])

            if unit == 0x22:
                self.position += 1
                return "".join(chunks)

            if unit < 0x20:
                self.syntax("unescaped control character in string", self.position)

            if unit == 0x5C:
                escape_position = self.position
                self.position += 1
                if self.position >= len(text):
                    self.syntax("unterminated escape sequence", escape_position)
                escape_unit = ord(text[self.position])
                self.position += 1
                decoded = ""
                decoded_units = 1

                if escape_unit == 0x22:
                    decoded = '"'
                elif escape_unit == 0x5C:
                    decoded = "\\"
                elif escape_unit == 0x2F:
                    decoded = "/"
                elif escape_unit == 0x62:
                    decoded = "\b"
                elif escape_unit == 0x66:
                    decoded = "\f"
                elif escape_unit == 0x6E:
                    decoded = "\n"
                elif escape_unit == 0x72:
                    decoded = "\r"
                elif escape_unit == 0x74:
                    decoded = "\t"
                elif escape_unit == 0x75:
                    code_unit = _read_hex4(text, self.position)
                    if code_unit < 0:
                        self.syntax("invalid Unicode escape sequence", escape_position)
                    self.position += 4
                    if is_high_surrogate(code_unit):
                        if (
                            self.position + 6 <= len(text)
                            and ord(text[self.position]) == 0x5C
                            and ord(text[self.position + 1]) == 0x75
                        ):
                            low_unit = _read_hex4(text, self.position + 2)
                            if is_low_surrogate(low_unit):
                                decoded = combine_surrogate_pair(code_unit, low_unit)
                                decoded_units = 2
                                self.position += 6
                            else:
                                decoded = self.lone_surrogate(escape_position, is_key)
                        else:
                            decoded = self.lone_surrogate(escape_position, is_key)
                    elif is_low_surrogate(code_unit):
                        decoded = self.lone_surrogate(escape_position, is_key)
                    else:
                        decoded = chr(code_unit)
                else:
                    self.syntax("invalid escape sequence", escape_position)

                units = self.add_string_units(units, decoded_units, is_key)
                chunks.append(decoded)
                continue

            if is_high_surrogate(unit):
                next_unit = ord(text[self.position + 1]) if self.position + 1 < len(text) else 0
                if is_low_surrogate(next_unit):
                    units = self.add_string_units(units, 2, is_key)
                    chunks.append(combine_surrogate_pair(unit, next_unit))
                    self.position += 2
                else:
                    replacement = self.lone_surrogate(self.position, is_key)
                    units = self.add_string_units(units, 1, is_key)
                    chunks.append(replacement)
                    self.position += 1
                continue

            if is_low_surrogate(unit):
                replacement = self.lone_surrogate(self.position, is_key)
                units = self.add_string_units(units, 1, is_key)
                chunks.append(replacement)
                self.position += 1
                continue

            units = self.add_string_units(units, 2 if unit > 0xFFFF else 1, is_key)
            chunks.append(text[self.position])
            self.position += 1

        self.syntax("unterminated string", quote_position)
        return ""

    def start_container(self, container_type: str) -> None:
        depth = len(self.stack) + 1
        if depth > self.options["max_depth"]:
            self.raise_error(_ERROR["MAX_DEPTH"], "maximum JSON nesting depth exceeded", {
                "position": self.position,
                "limit": self.options["max_depth"],
                "actual": depth,
                "depth": depth,
            })
        self.observe_depth(depth)
        self.count_node()
        self.position += 1
        if container_type == "object":
            self.stack.append({
                "type": "object",
                "value": {},
                "keys": set(),
                "key_count": 0,
                "pending_key": None,
                "discard_pending": False,
            })
            self.state = "object-start"
        else:
            self.stack.append({
                "type": "array",
                "value": [],
                "element_count": 0,
            })
            self.state = "array-start"

    def complete_value(self, value: Any, already_counted: bool) -> None:
        if not already_counted:
            self.count_node()
            self.observe_depth(len(self.stack))

        if not self.stack:
            self.root = value
            self.state = "end"
            return

        frame = self.stack[-1]
        if frame["type"] == "array":
            if frame["element_count"] >= self.options["max_array_length"]:
                self.raise_error(_ERROR["MAX_ARRAY_LENGTH"], "maximum array length exceeded", {
                    "position": self.position,
                    "limit": self.options["max_array_length"],
                    "actual": frame["element_count"] + 1,
                })
            frame["value"].append(value)
            frame["element_count"] += 1
            self.state = "array-comma-or-end"
            return

        key = frame["pending_key"]
        frame["pending_key"] = None
        if not frame["discard_pending"]:
            frame["value"][key] = value
        frame["discard_pending"] = False
        self.state = "object-comma-or-end"

    def close_container(self) -> None:
        frame = self.stack.pop()
        self.complete_value(frame["value"], True)

    def parse_object_key(self) -> None:
        frame = self.stack[-1]
        key_position = self.position
        key = self.parse_string_at(True)
        frame["key_count"] += 1
        if frame["key_count"] > self.options["max_keys"]:
            self.raise_error(_ERROR["MAX_KEYS"], "maximum object key count exceeded", {
                "position": key_position,
                "limit": self.options["max_keys"],
                "actual": frame["key_count"],
            })

        discard = False
        duplicate = key in frame["keys"]
        frame["keys"].add(key)
        if duplicate:
            self.stats["duplicate_keys_found"] += 1
            if self.options["duplicate_keys"] == "reject":
                self.recoverable(_ERROR["DUPLICATE_KEY"], "duplicate object key after Unicode escape decoding", {
                    "position": key_position,
                    "key": key,
                })
                discard = True
            elif self.options["duplicate_keys"] == "first":
                discard = True

        if key in DANGEROUS_KEYS:
            self.stats["dangerous_keys_found"] += 1
            if self.options["proto_policy"] == "reject":
                self.recoverable(_ERROR["PROTOTYPE_KEY"], "prototype pollution key rejected", {
                    "position": key_position,
                    "key": key,
                })
                discard = True
            elif self.options["proto_policy"] == "strip":
                discard = True

        if self.options["reject_nul_keys"] and "\x00" in key:
            self.recoverable(_ERROR["NUL_REJECTED"], "NUL character rejected in object key", {
                "position": key_position,
                "key": "<redacted>",
            })
            discard = True

        frame["pending_key"] = key
        frame["discard_pending"] = discard
        self.state = "object-colon"

    def parse_number(self) -> None:
        text = self.text
        start = self.position
        if ord(text[self.position]) == 0x2D:
            self.position += 1
        if self.position >= len(text):
            self.syntax("incomplete number", start)

        first = ord(text[self.position])
        if first == 0x30:
            self.position += 1
            if self.position < len(text) and _is_digit(ord(text[self.position])):
                self.syntax("leading zero in number", start)
        elif 0x31 <= first <= 0x39:
            while self.position < len(text) and _is_digit(ord(text[self.position])):
                self.position += 1
        else:
            self.syntax("invalid number", start)

        if self.position < len(text) and ord(text[self.position]) == 0x2E:
            self.position += 1
            if self.position >= len(text) or not _is_digit(ord(text[self.position])):
                self.syntax("fraction requires at least one digit", start)
            while self.position < len(text) and _is_digit(ord(text[self.position])):
                self.position += 1

        if self.position < len(text) and ord(text[self.position]) in (0x65, 0x45):
            self.position += 1
            if self.position < len(text) and ord(text[self.position]) in (0x2B, 0x2D):
                self.position += 1
            if self.position >= len(text) or not _is_digit(ord(text[self.position])):
                self.syntax("exponent requires at least one digit", start)
            while self.position < len(text) and _is_digit(ord(text[self.position])):
                self.position += 1

        raw = text[start:self.position]
        if _number_digit_count(raw) > self.options["max_number_digits"]:
            self.raise_error(_ERROR["MAX_NUMBER_DIGITS"], "maximum number digit count exceeded", {
                "position": start,
                "limit": self.options["max_number_digits"],
                "actual": _number_digit_count(raw),
            })

        is_integer_literal = "." not in raw and "e" not in raw and "E" not in raw
        if is_integer_literal:
            try:
                value = int(raw)
            except ValueError:
                self.raise_error(_ERROR["MAX_NUMBER_DIGITS"], "maximum number digit count exceeded", {
                    "position": start,
                    "limit": self.options["max_number_digits"],
                    "actual": _number_digit_count(raw),
                })
            if abs(value) > MAX_SAFE_INTEGER:
                self.stats["unsafe_integers_found"] += 1
                if self.options["reject_unsafe_integers"]:
                    self.recoverable(_ERROR["UNSAFE_INTEGER"], "integer is outside the exact IEEE-754 safe integer range", {
                        "position": start,
                    })
        else:
            try:
                value = float(raw)
            except OverflowError:
                value = float("-inf") if raw.startswith("-") else float("inf")
            if value in (float("inf"), float("-inf")):
                if self.options["reject_number_overflow"]:
                    self.recoverable(_ERROR["NUMBER_OVERFLOW"], "number overflows the finite IEEE-754 range", {
                        "position": start,
                    })
            elif value == 0.0 and _number_mantissa_has_nonzero_digit(raw):
                if self.options["reject_number_overflow"]:
                    self.recoverable(_ERROR["NUMBER_OVERFLOW"], "nonzero number underflows to zero in the finite IEEE-754 range", {
                        "position": start,
                    })
            elif value.is_integer() and abs(value) > MAX_SAFE_INTEGER:
                self.stats["unsafe_integers_found"] += 1
                if self.options["reject_unsafe_integers"]:
                    self.recoverable(_ERROR["UNSAFE_INTEGER"], "integer is outside the exact IEEE-754 safe integer range", {
                        "position": start,
                    })
        self.complete_value(value, False)

    def consume_literal(self, literal: str, value: Any) -> None:
        if not self.text.startswith(literal, self.position):
            self.syntax("invalid literal", self.position)
        self.position += len(literal)
        self.complete_value(value, False)

    def parse(self) -> Tuple[Any, JsonStats, Tuple[Any, ...]]:
        if self.stats["bytes"] > self.options["max_bytes"]:
            self.raise_error(_ERROR["MAX_BYTES"], "maximum UTF-8 byte length exceeded", {
                "position": 0,
                "limit": self.options["max_bytes"],
                "actual": self.stats["bytes"],
            })

        if self.text.startswith("\ufeff"):
            if self.options["reject_bom"]:
                if self.inspection is not None:
                    self.findings.append(make_finding(_ERROR["BOM_REJECTED"], "UTF-8 byte order mark is not valid JSON", {
                        "position": 0,
                    }))
                    self.position = 1
                else:
                    self.raise_error(_ERROR["BOM_REJECTED"], "UTF-8 byte order mark is not valid JSON", {"position": 0})
            else:
                self.position = 1

        while True:
            self.skip_whitespace()

            if self.state == "end":
                if self.position != len(self.text):
                    self.syntax("unexpected trailing input", self.position)
                break

            if self.position >= len(self.text):
                self.syntax("unexpected end of JSON input", self.position)

            unit = ord(self.text[self.position])

            if self.state == "value":
                if unit == 0x7B:
                    self.start_container("object")
                elif unit == 0x5B:
                    self.start_container("array")
                elif unit == 0x22:
                    value = self.parse_string_at(False)
                    if self.options["reject_nul_strings"] and "\x00" in value:
                        self.recoverable(_ERROR["NUL_REJECTED"], "NUL character rejected in string", {"position": self.position})
                    self.complete_value(value, False)
                elif unit == 0x74:
                    self.consume_literal("true", True)
                elif unit == 0x66:
                    self.consume_literal("false", False)
                elif unit == 0x6E:
                    self.consume_literal("null", None)
                elif unit == 0x2D or _is_digit(unit):
                    self.parse_number()
                else:
                    self.syntax("invalid JSON value", self.position)
                continue

            if self.state == "object-start":
                if unit == 0x7D:
                    self.position += 1
                    self.close_container()
                elif unit == 0x22:
                    self.parse_object_key()
                else:
                    self.syntax("expected object key or closing brace", self.position)
                continue

            if self.state == "object-key":
                if unit != 0x22:
                    self.syntax("expected object key after comma", self.position)
                self.parse_object_key()
                continue

            if self.state == "object-colon":
                if unit != 0x3A:
                    self.syntax("expected colon after object key", self.position)
                self.position += 1
                self.state = "value"
                continue

            if self.state == "object-comma-or-end":
                if unit == 0x2C:
                    self.position += 1
                    self.state = "object-key"
                elif unit == 0x7D:
                    self.position += 1
                    self.close_container()
                else:
                    self.syntax("expected comma or closing brace in object", self.position)
                continue

            if self.state == "array-start":
                if unit == 0x5D:
                    self.position += 1
                    self.close_container()
                else:
                    self.state = "value"
                continue

            if self.state == "array-comma-or-end":
                if unit == 0x2C:
                    self.position += 1
                    self.state = "value"
                elif unit == 0x5D:
                    self.position += 1
                    self.close_container()
                else:
                    self.syntax("expected comma or closing bracket in array", self.position)
                continue

            self.syntax("internal parser state error", self.position)

        findings = tuple(self.findings) if self.findings is not None else tuple()
        return self.root, _stats_snapshot(self.stats), findings


def _parse_text(text: str, options: Dict[str, Any], inspection: Optional[Dict[str, List[Any]]] = None) -> Tuple[Any, JsonStats, Tuple[Any, ...]]:
    parser = _StrictParser(text, options, inspection)
    return parser.parse()


def parse_safe_json(text: str, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> Any:
    """Parse one strict RFC 8259 JSON value from a Python string."""

    normalized = options_from_arguments(options, overrides)
    if type(text) is not str:
        raise JsonCageError(_ERROR["INVALID_INPUT"], "expected a JSON string input")
    return _parse_text(text, normalized, None)[0]


def _decode_utf8_bytes(data: Any, options: Dict[str, Any]) -> str:
    if type(data) is str:
        raise JsonCageError(_ERROR["INVALID_INPUT"], "parse_safe_json_bytes expects bytes, not a string")
    if type(data) is bytes:
        input_length = len(data)
    elif type(data) is bytearray:
        input_length = len(data)
    elif type(data) is memoryview:
        if not data.c_contiguous:
            raise JsonCageError(_ERROR["INVALID_INPUT"], "memoryview input must be contiguous bytes")
        input_length = data.nbytes
    else:
        raise JsonCageError(_ERROR["INVALID_INPUT"], "expected bytes, bytearray, or memoryview input")

    if input_length > options["max_bytes"]:
        error = JsonCageError(_ERROR["MAX_BYTES"], "maximum UTF-8 byte length exceeded", {
            "limit": options["max_bytes"],
            "actual": input_length,
        })
        error.stats = JsonStats(bytes=input_length)
        raise error

    if type(data) is bytes:
        raw = data
    elif type(data) is bytearray:
        raw = bytes(data)
    else:
        try:
            raw = data.tobytes()
        except (TypeError, ValueError):
            raise JsonCageError(_ERROR["INVALID_INPUT"], "memoryview input must be contiguous bytes")

    if len(raw) > options["max_bytes"]:
        error = JsonCageError(_ERROR["MAX_BYTES"], "maximum UTF-8 byte length exceeded", {
            "limit": options["max_bytes"],
            "actual": len(raw),
        })
        error.stats = JsonStats(bytes=len(raw))
        raise error

    try:
        return raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        error = JsonCageError(_ERROR["INVALID_UTF8"], "input is not well-formed UTF-8")
        error.stats = JsonStats(bytes=len(raw))
        raise error


def parse_safe_json_bytes(data: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> Any:
    """Decode strict UTF-8 bytes and parse one strict RFC 8259 JSON value."""

    normalized = options_from_arguments(options, overrides)
    text = _decode_utf8_bytes(data, normalized)
    return _parse_text(text, normalized, None)[0]


def _fallback_stats_for_input(input_value: Any) -> JsonStats:
    if type(input_value) is str:
        return JsonStats(bytes=utf8_byte_length(input_value))
    if type(input_value) in (bytes, bytearray):
        return JsonStats(bytes=len(input_value))
    if type(input_value) is memoryview:
        return JsonStats(bytes=input_value.nbytes)
    return JsonStats()


def inspect_json_payload(input_value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> InspectionResult:
    """Inspect a string or byte payload and return frozen structured diagnostics."""

    normalized = options_from_arguments(options, overrides)
    inspection = {"findings": []}
    try:
        text = input_value if type(input_value) is str else _decode_utf8_bytes(input_value, normalized)
        if type(text) is not str:
            raise JsonCageError(_ERROR["INVALID_INPUT"], "expected a JSON string or UTF-8 bytes")
        _value, stats, findings = _parse_text(text, normalized, inspection)
        return InspectionResult(ok=len(findings) == 0, findings=findings, stats=stats)
    except JsonCageError as error:
        inspection["findings"].append(make_finding(error.code, error.reason, {
            "position": error.position,
            "path": error.path,
            "key": error.key,
            "limit": error.limit,
            "actual": error.actual,
            "depth": error.depth,
        }))
        stats = error.stats if error.stats is not None else _fallback_stats_for_input(input_value)
        return InspectionResult(ok=False, findings=tuple(inspection["findings"]), stats=stats)


def has_lone_surrogate_text(text: str) -> bool:
    return has_lone_surrogate(text)
