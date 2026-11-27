"""Strict RFC 8259 parser matrix tests."""

from __future__ import annotations

import unittest

from helpers import add_generated_test, assert_jsoncage_error, nested_array, nested_object
from pyjsoncage import parse_safe_json


VALID_DOCUMENTS = [
    ("null", None),
    ("true", True),
    ("false", False),
    ("0", 0),
    ("-0", 0),
    ("1", 1),
    ("-1", -1),
    ("0.5", 0.5),
    ("-0.5", -0.5),
    ("1e2", 100.0),
    ("1E2", 100.0),
    ("1e+2", 100.0),
    ("1e-2", 0.01),
    ('""', ""),
    ('"ascii"', "ascii"),
    ('"snowman ☃"', "snowman ☃"),
    ('"emoji 😀"', "emoji 😀"),
    ('"\\u0041"', "A"),
    ('"\\u0061\\u0062\\u0063"', "abc"),
    ('"\\uD83D\\uDE00"', "😀"),
    ('"\\/\\\\\\"\\b\\f\\n\\r\\t"', "/\\\"\b\f\n\r\t"),
    ("[]", []),
    ("[null]", [None]),
    ("[true,false]", [True, False]),
    ("[1,2,3]", [1, 2, 3]),
    ('["a","b"]', ["a", "b"]),
    ("[[[]]]", [[[]]]),
    ("{}", {}),
    ('{"":""}', {"": ""}),
    ('{"a":1}', {"a": 1}),
    ('{"a":null,"b":false}', {"a": None, "b": False}),
    ('{"nested":{"value":[1,{"x":2}]}}', {"nested": {"value": [1, {"x": 2}]}}),
    ('[{"a":1},{"b":2}]', [{"a": 1}, {"b": 2}]),
    (' { "a" : [ 1 , 2 ] } ', {"a": [1, 2]}),
    ('\t{\r\n"a"\t:\r1\n}\r', {"a": 1}),
    ('"\\u0000"', "\x00"),
    ('"\\u001f"', "\x1f"),
    ('"\\u007f"', "\x7f"),
    ('"\\u2028\\u2029"', "\u2028\u2029"),
    ("9007199254740991", 9007199254740991),
    ("-9007199254740991", -9007199254740991),
    ("9007199254740992", 9007199254740992),
    ("1.7976931348623157e308", 1.7976931348623157e308),
    ("5e-324", 5e-324),
    ('{"unicode":"\\u2603"}', {"unicode": "☃"}),
    ('{"slash":"\\/"}', {"slash": "/"}),
    ('{"emptyArray":[],"emptyObject":{}}', {"emptyArray": [], "emptyObject": {}}),
]

VALID_NUMBERS = [
    "0", "-0", "1", "-1", "10", "-10", "123456789", "0.1", "0.01", "10.25",
    "-3.14159", "1e0", "1e1", "1e9", "1e+9", "1e-9", "1E0", "1E1", "1E+9", "1E-9",
    "0e0", "0e-1", "0.0e0", "-0.0e+1", "123.456e7", "123.456e-7", "-123.456E+7",
    "9007199254740991", "-9007199254740991", "1.7976931348623157e308", "2.2250738585072014e-308",
    "5e-324", "4.9406564584124654e-324", "1e308", "1e-308",
]

INVALID_NUMBERS = [
    "01", "001", "-01", "+1", "+0", ".1", "-.1", "1.", "1.e1", "1e", "1e+", "1e-",
    "1E", "1E+", "1E-", "--1", "-+1", "+-1", "0x1", "0X10", "0b10", "0o17", "1_000",
    "NaN", "nan", "Infinity", "infinity", "-Infinity", "+Infinity", "1..2", "1e1.2",
    "1a", "1 2", "00.1", "01e2", "-00", "0x", "1e++1", "1e--1", "1e+-1", "1e-+1",
]

INVALID_DOCUMENTS = [
    "", " ", "\t\r\n", "{", "[", '"', '{"a"', '{"a":', '{"a":1', "[1", "[[", "{{", "{{{",
    "}", "]", "{]", "[}", '{"a":1,}', "[1,]", "{,}", "[,]", '{"a",1}', '{"a" 1}', '{"a"::1}',
    "{a:1}", "{'a':1}", "'single'", "truee", "falsee", "nulll", "tru", "fals", "nul", "TRUE", "FALSE", "NULL",
    "null null", "{} {}", "[] []", "1 1", '"a" "b"', "// comment\n{}", "/* comment */{}",
    '{"a":/* comment */1}', "[1 // comment\n]", '{"a":1}//x', "\v{}", "\f{}", "\x00{}",
    '{"a":1}\v', '{"a":1}\f', '{"a":1}\x00', "[1;2]", '{"a";1}', '{"a"=1}', '{"a"=>1}',
    "[1 2]", '{"a":1 "b":2}', '{"a":1,,"b":2}', "[1,,2]", '{"a":}', "[:]", "[,1]",
    '{"a":1,,"b":2}', "[null,,null]", '{"a":[]]', '[{"a":1}}', '["unterminated', '{"key":"value"',
    '["a",]', '{"a":true,}', '["a" "b"]', '{"a" "b"}', "<{}>", "undefined", "()", "new",
    "\\u0041", '"ok" trailing', "[1] trailing", '{"a":1} trailing',
]

INVALID_ESCAPES = [
    '"\\"', '"\\x"', '"\\v"', '"\\0"', '"\\a"', '"\\e"', '"\\?"', '"\\u"', '"\\u0"', '"\\u00"',
    '"\\u000"', '"\\u000g"', '"\\u00x0"', '"\\uzzzz"', '"\\u123"', '"abc\\"', '"\\\n"',
    '"\\\r"', '"\\\t"', '"\\U0041"', '"\\u{41}"',
]


class TestValidRfcDocuments(unittest.TestCase):
    def test_escaped_key_decoding_produces_equivalent_keys(self):
        value = parse_safe_json('{"\\u0061bc":1,"x\\u0079z":2}')
        self.assertEqual(value, {"abc": 1, "xyz": 2})

    def test_parsed_objects_are_plain_dicts(self):
        value = parse_safe_json('{"a":{"b":1}}')
        self.assertIs(type(value), dict)
        self.assertIs(type(value["a"]), dict)


class TestInvalidAndBoundarySyntax(unittest.TestCase):
    def test_unexpected_trailing_input_reports_position(self):
        error = assert_jsoncage_error(self, lambda: parse_safe_json("{} x"), "JSONCAGE_SYNTAX_ERROR")
        self.assertEqual(error.position, 3)

    def test_maximum_depth_accepts_exactly_32_nested_arrays(self):
        self.assertEqual(parse_safe_json(nested_array(32), max_depth=32), parse_safe_json(nested_array(32), max_depth=32))

    def test_maximum_depth_rejects_33_nested_arrays_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json(nested_array(33)), "JSONCAGE_MAX_DEPTH")

    def test_maximum_depth_accepts_exactly_32_nested_objects(self):
        value = parse_safe_json(nested_object(32), max_depth=32)
        self.assertIs(type(value), dict)

    def test_maximum_depth_rejects_33_nested_objects_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json(nested_object(33)), "JSONCAGE_MAX_DEPTH")

    def test_scalar_object_members_do_not_add_structural_depth(self):
        self.assertEqual(parse_safe_json('{"a":{"b":1}}', max_depth=2), {"a": {"b": 1}})

    def test_fifty_thousand_opening_brackets_fail_by_depth_not_recursion(self):
        error = assert_jsoncage_error(self, lambda: parse_safe_json("[" * 50000), "JSONCAGE_MAX_DEPTH")
        self.assertNotIsInstance(error, RecursionError)

    def test_twenty_thousand_nested_arrays_survive_when_limit_is_raised(self):
        depth = 20000
        value = parse_safe_json(nested_array(depth), max_depth=depth, max_nodes=depth + 1)
        self.assertIs(type(value), list)

    def test_trailing_comma_in_object_is_syntax_error(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('{"a":1,}'), "JSONCAGE_SYNTAX_ERROR")

    def test_trailing_comma_in_array_is_syntax_error(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("[1,]"), "JSONCAGE_SYNTAX_ERROR")

    def test_comment_like_input_is_syntax_error(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('{"a":1//x\n}'), "JSONCAGE_SYNTAX_ERROR")


for _index, (_source, _expected) in enumerate(VALID_DOCUMENTS):
    def _make_valid_document_test(source=_source, expected=_expected):
        def _test(self):
            self.assertEqual(parse_safe_json(source), expected)
        return _test
    add_generated_test(TestValidRfcDocuments, "valid_document_%02d" % _index, _make_valid_document_test())

for _index, _source in enumerate(VALID_NUMBERS):
    def _make_valid_number_test(source=_source):
        def _test(self):
            if "e" in source.lower() or "." in source:
                expected = float(source)
            else:
                expected = int(source)
            self.assertEqual(parse_safe_json(source), expected)
        return _test
    add_generated_test(TestValidRfcDocuments, "valid_number_%02d" % _index, _make_valid_number_test())

for _index, _source in enumerate(INVALID_NUMBERS):
    def _make_invalid_number_test(source=_source):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_SYNTAX_ERROR")
        return _test
    add_generated_test(TestInvalidAndBoundarySyntax, "invalid_number_%02d" % _index, _make_invalid_number_test())

for _index, _source in enumerate(INVALID_DOCUMENTS):
    def _make_invalid_document_test(source=_source):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_SYNTAX_ERROR")
        return _test
    add_generated_test(TestInvalidAndBoundarySyntax, "invalid_document_%02d" % _index, _make_invalid_document_test())

for _unit in range(0x20):
    def _make_control_test(unit=_unit):
        def _test(self):
            source = '"a' + chr(unit) + 'b"'
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_SYNTAX_ERROR")
        return _test
    add_generated_test(TestInvalidAndBoundarySyntax, "unescaped_control_%02x" % _unit, _make_control_test())

for _index, _source in enumerate(INVALID_ESCAPES):
    def _make_invalid_escape_test(source=_source):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_SYNTAX_ERROR")
        return _test
    add_generated_test(TestInvalidAndBoundarySyntax, "invalid_escape_%02d" % _index, _make_invalid_escape_test())


class TestWhitespaceMatrix(unittest.TestCase):
    pass


_WHITESPACE = [" ", "\t", "\r", "\n"]
for _before_index, _before in enumerate(_WHITESPACE):
    for _after_index, _after in enumerate(_WHITESPACE):
        def _make_whitespace_test(before=_before, after=_after):
            def _test(self):
                self.assertEqual(parse_safe_json(before + '{"a":1}' + after), {"a": 1})
            return _test
        add_generated_test(TestWhitespaceMatrix, "legal_%d_%d" % (_before_index, _after_index), _make_whitespace_test())

_ILLEGAL_WHITESPACE = ["\v", "\f", "\x00", "\u00a0", "\u1680", "\u2000", "\u2028", "\u2029", "\ufeff"]
for _index, _character in enumerate(_ILLEGAL_WHITESPACE):
    def _make_illegal_before_test(character=_character):
        def _test(self):
            expected = "JSONCAGE_BOM_REJECTED" if character == "\ufeff" else "JSONCAGE_SYNTAX_ERROR"
            assert_jsoncage_error(self, lambda: parse_safe_json(character + "{}"), expected)
        return _test
    add_generated_test(TestWhitespaceMatrix, "illegal_before_%02d" % _index, _make_illegal_before_test())
    if _character != "\ufeff":
        def _make_illegal_after_test(character=_character):
            def _test(self):
                assert_jsoncage_error(self, lambda: parse_safe_json("{}" + character), "JSONCAGE_SYNTAX_ERROR")
            return _test
        add_generated_test(TestWhitespaceMatrix, "illegal_after_%02d" % _index, _make_illegal_after_test())


if __name__ == "__main__":
    unittest.main()
