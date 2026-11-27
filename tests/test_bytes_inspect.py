"""Strict UTF-8 byte input and structured inspection tests."""

from __future__ import annotations

import unittest

from helpers import add_generated_test, assert_jsoncage_error, codes_from
from pyjsoncage import inspect_json_payload, parse_safe_json_bytes


INVALID_UTF8_CASES = [
    ("lone continuation 80", [0x80]),
    ("lone continuation bf", [0xBF]),
    ("overlong NUL", [0xC0, 0x80]),
    ("overlong slash", [0xC0, 0xAF]),
    ("truncated two byte sequence", [0xC2]),
    ("two byte sequence followed by ASCII", [0xC2, 0x41]),
    ("truncated three byte sequence one byte", [0xE1]),
    ("truncated three byte sequence two bytes", [0xE1, 0x80]),
    ("three byte sequence bad continuation", [0xE1, 0x41, 0x80]),
    ("overlong three byte sequence", [0xE0, 0x80, 0x80]),
    ("encoded high surrogate", [0xED, 0xA0, 0x80]),
    ("encoded low surrogate", [0xED, 0xB0, 0x80]),
    ("truncated four byte sequence one byte", [0xF0]),
    ("truncated four byte sequence two bytes", [0xF0, 0x90]),
    ("truncated four byte sequence three bytes", [0xF0, 0x90, 0x80]),
    ("four byte sequence bad continuation", [0xF0, 0x90, 0x41, 0x80]),
    ("overlong four byte sequence", [0xF0, 0x80, 0x80, 0x80]),
    ("out of range five byte prefix", [0xF5, 0x80, 0x80, 0x80]),
    ("byte fe is invalid", [0xFE]),
    ("byte ff is invalid", [0xFF]),
    ("valid prefix then invalid tail", [0x22, 0x61, 0x22, 0x20, 0xFF]),
    ("bom prefix then invalid continuation", [0xEF, 0xBB, 0xBF, 0x80]),
]


class TestStrictUtf8Bytes(unittest.TestCase):
    def test_ascii_bytes_parse_correctly(self):
        self.assertEqual(parse_safe_json_bytes(b'{"a":1}'), {"a": 1})

    def test_two_byte_utf8_sequence_parses_correctly(self):
        self.assertEqual(parse_safe_json_bytes(bytes([0x22, 0xC3, 0xA9, 0x22])), "é")

    def test_three_byte_utf8_sequence_parses_correctly(self):
        self.assertEqual(parse_safe_json_bytes(bytes([0x22, 0xE2, 0x98, 0x83, 0x22])), "☃")

    def test_four_byte_utf8_sequence_parses_correctly(self):
        self.assertEqual(parse_safe_json_bytes(bytes([0x22, 0xF0, 0x9F, 0x98, 0x80, 0x22])), "😀")

    def test_mixed_unicode_document_parses_correctly(self):
        source = '{"ascii":"a","e":"é","snowman":"☃","emoji":"😀"}'
        self.assertEqual(
            parse_safe_json_bytes(source.encode("utf-8")),
            {"ascii": "a", "e": "é", "snowman": "☃", "emoji": "😀"},
        )

    def test_utf8_bom_bytes_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes(b"\xef\xbb\xbf{}"), "JSONCAGE_BOM_REJECTED")

    def test_utf8_bom_bytes_can_be_explicitly_allowed(self):
        self.assertEqual(parse_safe_json_bytes(b"\xef\xbb\xbf{}", reject_bom=False), {})

    def test_byte_input_limit_accepts_exact_size(self):
        self.assertIsNone(parse_safe_json_bytes(b"null", max_bytes=4))

    def test_byte_input_limit_rejects_one_byte_over_before_decoding(self):
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes(b"null", max_bytes=3), "JSONCAGE_MAX_BYTES")

    def test_invalid_bytes_over_byte_limit_report_max_bytes(self):
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes(b"\xff\xff\xff", max_bytes=2), "JSONCAGE_MAX_BYTES")

    def test_bytearray_input_is_accepted(self):
        self.assertEqual(parse_safe_json_bytes(bytearray(b"[1,2]")), [1, 2])

    def test_memoryview_input_is_accepted(self):
        self.assertEqual(parse_safe_json_bytes(memoryview(b"[true,false]")), [True, False])

    def test_memoryview_slice_input_is_accepted(self):
        backing = memoryview(b"A{}B")
        self.assertEqual(parse_safe_json_bytes(backing[1:3]), {})

    def test_noncontiguous_memoryview_input_is_rejected(self):
        view = memoryview(bytearray(b"012345"))[::2]
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes(view), "JSONCAGE_INVALID_INPUT")

    def test_string_input_to_bytes_parser_is_invalid_input(self):
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes("{}"), "JSONCAGE_INVALID_INPUT")

    def test_number_input_to_bytes_parser_is_invalid_input(self):
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes(1), "JSONCAGE_INVALID_INPUT")

    def test_inspect_reports_invalid_utf8_as_stable_finding(self):
        report = inspect_json_payload(b"\xff")
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_INVALID_UTF8"])
        self.assertEqual(report.stats.bytes, 1)

    def test_inspect_reports_byte_input_size_for_unicode(self):
        report = inspect_json_payload('"é"'.encode("utf-8"))
        self.assertTrue(report.ok)
        self.assertEqual(report.stats.bytes, 4)

    def test_inspect_detects_duplicate_keys_in_byte_input(self):
        report = inspect_json_payload('{"a":1,"\\u0061":2}'.encode("utf-8"))
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_DUPLICATE_KEY"])

    def test_inspect_detects_bom_in_byte_input_and_continues(self):
        report = inspect_json_payload(b"\xef\xbb\xbf{}")
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_BOM_REJECTED"])

    def test_empty_byte_input_is_syntax_finding(self):
        report = inspect_json_payload(b"")
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_SYNTAX_ERROR"])

    def test_memoryview_invalid_slice_does_not_use_backing_bytes(self):
        backing = memoryview(b"{\xff}")
        assert_jsoncage_error(self, lambda: parse_safe_json_bytes(backing[1:2]), "JSONCAGE_INVALID_UTF8")

    def test_findings_and_stats_are_frozen_objects(self):
        report = inspect_json_payload(b"\xff")
        self.assertIs(type(report.findings), tuple)
        with self.assertRaises(Exception):
            report.findings[0].code = "CHANGED"


for _index, (_label, _bytes) in enumerate(INVALID_UTF8_CASES):
    def _make_invalid_utf8_test(byte_values=_bytes):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json_bytes(bytes(byte_values), reject_bom=False), "JSONCAGE_INVALID_UTF8")
        return _test
    add_generated_test(TestStrictUtf8Bytes, "invalid_utf8_%02d" % _index, _make_invalid_utf8_test())


if __name__ == "__main__":
    unittest.main()
