"""Security policy, resource cap, Unicode, numeric, and option tests."""

from __future__ import annotations

import unittest

from helpers import (
    add_generated_test,
    array_with_items,
    assert_jsoncage_error,
    codes_from,
    escaped_key,
    object_with_keys,
)
from pyjsoncage import inspect_json_payload, parse_safe_json


DUPLICATE_PAYLOADS = [
    '{"a":1,"a":2}',
    '{"a":1,"\\u0061":2}',
    '{"\\u0061":1,"a":2}',
    '{"role":"user","ro\\u006ce":"admin"}',
    '{"x":1,"\\u0078":2,"\\u0058":3}',
    '{"outer":{"a":1,"a":2}}',
    '{"outer":{"a":1,"\\u0061":2}}',
    '[{"a":1,"a":2}]',
    '[{"a":1,"\\u0061":2}]',
    '{"outer":[{"inner":{"a":1,"a":2}}]}',
    '{"\\u0061":1,"\\u0061":2}',
    '{"ab":1,"a\\u0062":2}',
    '{"a\\u0062":1,"ab":2}',
    '{"a":1,"\\u0041":2,"a":3}',
    '{"k":"first","\\u006b":"second"}',
    '{"nested":{"\\u0072ole":"user","role":"admin"}}',
    '{"a":{"b":1},"a":{"c":2}}',
    '{"a":[],"a":{}}',
    '{"a":null,"a":false}',
    '{"a":0,"a":-0}',
    '{"\\uD83D\\uDE00":1,"😀":2}',
]

DANGEROUS_KEYS = ["__proto__", "constructor", "prototype"]
DANGEROUS_CONTEXTS = [
    lambda key: '{"' + key + '":1}',
    lambda key: '{"safe":{"' + key + '":1}}',
    lambda key: '[{"' + key + '":1}]',
    lambda key: '{"safe":[{"deep":{"' + key + '":1}}]}',
]


class TestDuplicateKeyDefense(unittest.TestCase):
    def test_same_key_in_sibling_objects_is_not_duplicate(self):
        self.assertEqual(parse_safe_json('[{"a":1},{"a":2}]'), [{"a": 1}, {"a": 2}])

    def test_same_key_in_nested_different_objects_is_not_duplicate(self):
        self.assertEqual(parse_safe_json('{"a":{"a":1}}'), {"a": {"a": 1}})

    def test_same_key_in_array_container_objects_is_frame_local(self):
        self.assertEqual(parse_safe_json('{"x":[{"a":1},{"a":2}]}'), {"x": [{"a": 1}, {"a": 2}]})

    def test_duplicate_policy_first_keeps_first_value_when_explicitly_enabled(self):
        value = parse_safe_json('{"a":1,"\\u0061":2}', duplicate_keys="first")
        self.assertEqual(value["a"], 1)

    def test_duplicate_policy_last_keeps_last_value_when_explicitly_enabled(self):
        value = parse_safe_json('{"a":1,"\\u0061":2}', duplicate_keys="last")
        self.assertEqual(value["a"], 2)

    def test_duplicate_policy_first_applies_recursively(self):
        value = parse_safe_json('{"o":{"a":1,"\\u0061":2}}', duplicate_keys="first")
        self.assertEqual(value["o"]["a"], 1)

    def test_duplicate_policy_last_applies_recursively(self):
        value = parse_safe_json('{"o":{"a":1,"\\u0061":2}}', duplicate_keys="last")
        self.assertEqual(value["o"]["a"], 2)

    def test_inspect_counts_repeated_duplicate_occurrences(self):
        report = inspect_json_payload('{"a":1,"a":2,"a":3}')
        self.assertEqual(report.stats.duplicate_keys_found, 2)
        self.assertEqual(codes_from(report).count("JSONCAGE_DUPLICATE_KEY"), 2)

    def test_first_policy_inspection_counts_duplicate_without_failing(self):
        report = inspect_json_payload('{"a":1,"a":2}', duplicate_keys="first")
        self.assertTrue(report.ok)
        self.assertEqual(report.stats.duplicate_keys_found, 1)

    def test_last_policy_inspection_counts_duplicate_without_failing(self):
        report = inspect_json_payload('{"a":1,"a":2}', duplicate_keys="last")
        self.assertTrue(report.ok)
        self.assertEqual(report.stats.duplicate_keys_found, 1)


for _index, _source in enumerate(DUPLICATE_PAYLOADS):
    def _make_duplicate_test(source=_source):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_DUPLICATE_KEY")
        return _test
    add_generated_test(TestDuplicateKeyDefense, "duplicate_payload_%02d" % _index, _make_duplicate_test())


class TestDangerousKeyDefense(unittest.TestCase):
    def test_unicode_escaped_proto_spelling_is_decoded_before_rejection(self):
        assert_jsoncage_error(
            self,
            lambda: parse_safe_json('{"\\u005f\\u005fproto\\u005f\\u005f":{"polluted":true}}'),
            "JSONCAGE_PROTOTYPE_KEY",
        )

    def test_strip_removes_dangerous_keys_when_explicitly_enabled(self):
        value = parse_safe_json('{"safe":1,"__proto__":{"x":2},"constructor":3,"prototype":4}', proto_policy="strip")
        self.assertEqual(value, {"safe": 1})

    def test_strip_applies_recursively(self):
        value = parse_safe_json('{"outer":{"safe":1,"constructor":2}}', proto_policy="strip")
        self.assertEqual(value, {"outer": {"safe": 1}})

    def test_allow_is_explicit_opt_in(self):
        value = parse_safe_json('{"__proto__":1,"constructor":2,"prototype":3}', proto_policy="allow")
        self.assertEqual(value["__proto__"], 1)
        self.assertEqual(value["constructor"], 2)
        self.assertEqual(value["prototype"], 3)

    def test_inspection_counts_dangerous_keys_even_when_strip_enabled(self):
        report = inspect_json_payload('{"__proto__":1,"constructor":2,"prototype":3}', proto_policy="strip")
        self.assertTrue(report.ok)
        self.assertEqual(report.stats.dangerous_keys_found, 3)

    def test_inspection_collects_multiple_dangerous_key_findings_in_reject_mode(self):
        report = inspect_json_payload('{"__proto__":1,"constructor":2}')
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_PROTOTYPE_KEY", "JSONCAGE_PROTOTYPE_KEY"])


for _key_index, _key in enumerate(DANGEROUS_KEYS):
    for _context_index, _make_context in enumerate(DANGEROUS_CONTEXTS):
        def _make_dangerous_direct_test(key=_key, make_context=_make_context):
            def _test(self):
                assert_jsoncage_error(self, lambda: parse_safe_json(make_context(key)), "JSONCAGE_PROTOTYPE_KEY")
            return _test
        add_generated_test(
            TestDangerousKeyDefense,
            "dangerous_direct_%d_%d" % (_key_index, _context_index),
            _make_dangerous_direct_test(),
        )

        def _make_dangerous_escaped_test(key=_key, make_context=_make_context):
            def _test(self):
                assert_jsoncage_error(self, lambda: parse_safe_json(make_context(escaped_key(key))), "JSONCAGE_PROTOTYPE_KEY")
            return _test
        add_generated_test(
            TestDangerousKeyDefense,
            "dangerous_escaped_%d_%d" % (_key_index, _context_index),
            _make_dangerous_escaped_test(),
        )


class TestResourceCaps(unittest.TestCase):
    def test_byte_limit_accepts_exact_ascii_size(self):
        self.assertIsNone(parse_safe_json("null", max_bytes=4))

    def test_byte_limit_rejects_ascii_payload_one_byte_over(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("null", max_bytes=3), "JSONCAGE_MAX_BYTES")

    def test_byte_limit_measures_utf8_for_bmp_text(self):
        source = '"é"'
        self.assertEqual(parse_safe_json(source, max_bytes=4), "é")
        assert_jsoncage_error(self, lambda: parse_safe_json(source, max_bytes=3), "JSONCAGE_MAX_BYTES")

    def test_byte_limit_measures_astral_text_as_four_utf8_bytes(self):
        source = '"😀"'
        self.assertEqual(parse_safe_json(source, max_bytes=6), "😀")
        assert_jsoncage_error(self, lambda: parse_safe_json(source, max_bytes=5), "JSONCAGE_MAX_BYTES")

    def test_byte_limit_is_checked_before_syntax_parsing(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("not json at all", max_bytes=3), "JSONCAGE_MAX_BYTES")

    def test_object_key_count_accepts_exact_boundary(self):
        value = parse_safe_json(object_with_keys(1000), max_keys=1000, max_nodes=1001)
        self.assertEqual(len(value), 1000)

    def test_object_key_count_rejects_one_over_boundary(self):
        assert_jsoncage_error(self, lambda: parse_safe_json(object_with_keys(1001), max_keys=1000, max_nodes=2000), "JSONCAGE_MAX_KEYS")

    def test_object_key_count_is_per_object_not_global(self):
        source = '[{"a":0,"b":1},{"a":0,"b":1}]'
        self.assertEqual(parse_safe_json(source, max_keys=2), [{"a": 0, "b": 1}, {"a": 0, "b": 1}])

    def test_array_length_accepts_exact_boundary(self):
        value = parse_safe_json(array_with_items(10000), max_array_length=10000, max_nodes=10001)
        self.assertEqual(len(value), 10000)

    def test_array_length_rejects_one_over_boundary(self):
        assert_jsoncage_error(self, lambda: parse_safe_json(array_with_items(10001), max_array_length=10000, max_nodes=20000), "JSONCAGE_MAX_ARRAY_LENGTH")

    def test_array_length_is_per_array_not_global(self):
        self.assertEqual(parse_safe_json("[[0,1],[0,1]]", max_array_length=2), [[0, 1], [0, 1]])

    def test_node_count_accepts_exact_boundary_for_array_and_elements(self):
        self.assertEqual(parse_safe_json("[1,2,3]", max_nodes=4), [1, 2, 3])

    def test_node_count_rejects_one_over_boundary(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("[1,2,3]", max_nodes=3), "JSONCAGE_MAX_NODES")

    def test_node_count_includes_object_container_and_member_values(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('{"a":1,"b":2}', max_nodes=2), "JSONCAGE_MAX_NODES")
        self.assertEqual(parse_safe_json('{"a":1,"b":2}', max_nodes=3), {"a": 1, "b": 2})

    def test_string_length_accepts_exact_decoded_boundary(self):
        self.assertEqual(parse_safe_json('"aaaa"', max_string_length=4), "aaaa")

    def test_string_length_rejects_one_decoded_unit_over_boundary(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('"aaaaa"', max_string_length=4), "JSONCAGE_MAX_STRING_LENGTH")

    def test_string_length_counts_decoded_unicode_escapes(self):
        self.assertEqual(parse_safe_json('"\\u0061\\u0062"', max_string_length=2), "ab")
        assert_jsoncage_error(self, lambda: parse_safe_json('"\\u0061\\u0062\\u0063"', max_string_length=2), "JSONCAGE_MAX_STRING_LENGTH")

    def test_astral_pairs_count_as_two_utf16_units_for_string_length(self):
        self.assertEqual(parse_safe_json('"\\uD83D\\uDE00"', max_string_length=2), "😀")
        assert_jsoncage_error(self, lambda: parse_safe_json('"\\uD83D\\uDE00"', max_string_length=1), "JSONCAGE_MAX_STRING_LENGTH")

    def test_key_length_accepts_exact_boundary(self):
        self.assertEqual(parse_safe_json('{"aaaa":1}', max_key_length=4), {"aaaa": 1})

    def test_key_length_rejects_one_over_boundary(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('{"aaaaa":1}', max_key_length=4), "JSONCAGE_MAX_KEY_LENGTH")

    def test_key_length_counts_decoded_unicode_escapes(self):
        self.assertEqual(parse_safe_json('{"\\u0061\\u0062":1}', max_key_length=2), {"ab": 1})
        assert_jsoncage_error(self, lambda: parse_safe_json('{"\\u0061\\u0062\\u0063":1}', max_key_length=2), "JSONCAGE_MAX_KEY_LENGTH")

    def test_number_digit_cap_accepts_exact_boundary(self):
        value = parse_safe_json("1" + "0" * 1023, max_number_digits=1024)
        self.assertIs(type(value), int)

    def test_number_digit_cap_rejects_one_over_boundary(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("1" + "0" * 1024, max_number_digits=1024), "JSONCAGE_MAX_NUMBER_DIGITS")

    def test_number_digit_cap_counts_fraction_and_exponent_digits(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("0." + "1" * 1025, max_number_digits=1024), "JSONCAGE_MAX_NUMBER_DIGITS")


class TestNumericSecurity(unittest.TestCase):
    def test_positive_overflow_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("1e400"), "JSONCAGE_NUMBER_OVERFLOW")

    def test_negative_overflow_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("-1e400"), "JSONCAGE_NUMBER_OVERFLOW")

    def test_positive_nonzero_underflow_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("1e-400"), "JSONCAGE_NUMBER_OVERFLOW")

    def test_negative_nonzero_underflow_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("-1e-400"), "JSONCAGE_NUMBER_OVERFLOW")

    def test_huge_positive_exponent_rejected_before_loss(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("0.0001e999999999999999999999999"), "JSONCAGE_NUMBER_OVERFLOW")

    def test_huge_negative_exponent_rejected_before_loss(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("0.0001e-999999999999999999999999"), "JSONCAGE_NUMBER_OVERFLOW")

    def test_exact_zero_with_huge_negative_exponent_remains_valid(self):
        self.assertEqual(parse_safe_json("0e-999999999999999999999999"), 0.0)

    def test_negative_zero_exponent_form_is_negative_zero_float(self):
        value = parse_safe_json("-0e-999999999999999999999999")
        self.assertEqual(value, 0.0)
        self.assertTrue(str(value).startswith("-"))

    def test_minimum_positive_subnormal_remains_accepted(self):
        self.assertEqual(parse_safe_json("5e-324"), 5e-324)

    def test_largest_finite_double_is_accepted(self):
        self.assertEqual(parse_safe_json("1.7976931348623157e308"), 1.7976931348623157e308)

    def test_unsafe_positive_integer_is_exact_in_python_and_counted(self):
        self.assertEqual(parse_safe_json("9007199254740993"), 9007199254740993)
        report = inspect_json_payload("9007199254740993")
        self.assertTrue(report.ok)
        self.assertEqual(report.stats.unsafe_integers_found, 1)

    def test_unsafe_negative_integer_is_counted(self):
        report = inspect_json_payload("-9007199254740993")
        self.assertEqual(report.stats.unsafe_integers_found, 1)

    def test_unsafe_integer_rejected_when_explicitly_enabled(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("9007199254740993", reject_unsafe_integers=True), "JSONCAGE_UNSAFE_INTEGER")

    def test_integral_fraction_rejected_in_strict_integer_mode(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("9007199254740992.0", reject_unsafe_integers=True), "JSONCAGE_UNSAFE_INTEGER")

    def test_integral_exponent_rejected_in_strict_integer_mode(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("9.007199254740993e15", reject_unsafe_integers=True), "JSONCAGE_UNSAFE_INTEGER")

    def test_negative_integral_fraction_rejected_in_strict_integer_mode(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("-9007199254740992.0", reject_unsafe_integers=True), "JSONCAGE_UNSAFE_INTEGER")

    def test_maximum_safe_integer_accepted_in_strict_integer_mode(self):
        self.assertEqual(parse_safe_json("9007199254740991", reject_unsafe_integers=True), 9007199254740991)
        self.assertEqual(parse_safe_json("-9007199254740991", reject_unsafe_integers=True), -9007199254740991)

    def test_large_integral_exponent_values_count_as_unsafe_integers(self):
        report = inspect_json_payload("1e20")
        self.assertEqual(report.stats.unsafe_integers_found, 1)


ESCAPED_LONE_SURROGATES = [
    '"\\uD800"', '"\\uDBFF"', '"\\uDC00"', '"\\uDFFF"', '"\\uD800x"',
    '"\\uD800\\u0041"', '"\\uD800\\uD800"', '"\\uDC00\\uD800"',
    '"x\\uD800"', '"x\\uDC00"', '{"\\uD800":1}', '{"\\uDC00":1}',
]

VALID_ASTRAL_PAIRS = [
    ('"\\uD83D\\uDE00"', "😀"),
    ('"\\uD83C\\uDF0D"', "🌍"),
    ('"\\uD834\\uDD1E"', "𝄞"),
    ('"\\uD800\\uDC00"', "𐀀"),
    ('"\\uDBFF\\uDFFF"', "􏿿"),
]


class TestUnicodeSecurity(unittest.TestCase):
    def test_multiple_valid_astral_pairs_are_accepted(self):
        self.assertEqual(parse_safe_json('"\\uD83D\\uDE00\\uD83C\\uDF0D"'), "😀🌍")

    def test_mixed_raw_high_and_escaped_low_surrogate_is_rejected(self):
        source = '"' + chr(0xD83D) + "\\uDE00\""
        assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_LONE_SURROGATE")

    def test_raw_valid_surrogate_pair_is_normalized_to_scalar(self):
        source = '"' + chr(0xD83D) + chr(0xDE00) + '"'
        self.assertEqual(parse_safe_json(source), "😀")

    def test_lone_surrogates_are_counted_during_inspection(self):
        report = inspect_json_payload('["\\uD800","\\uDC00"]')
        self.assertFalse(report.ok)
        self.assertEqual(report.stats.lone_surrogates_found, 2)
        self.assertEqual(codes_from(report), ["JSONCAGE_LONE_SURROGATE", "JSONCAGE_LONE_SURROGATE"])

    def test_string_bom_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json("\ufeff{}"), "JSONCAGE_BOM_REJECTED")

    def test_string_bom_can_be_explicitly_allowed(self):
        self.assertEqual(parse_safe_json("\ufeff{}", reject_bom=False), {})

    def test_bom_after_whitespace_is_not_skippable_bom(self):
        assert_jsoncage_error(self, lambda: parse_safe_json(" \ufeff{}", reject_bom=False), "JSONCAGE_SYNTAX_ERROR")

    def test_nul_in_key_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('{"\\u0000":1}'), "JSONCAGE_NUL_REJECTED")

    def test_nul_in_key_can_be_explicitly_accepted(self):
        value = parse_safe_json('{"\\u0000":1}', reject_nul_keys=False)
        self.assertEqual(value["\x00"], 1)

    def test_nul_inside_key_rejected(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('{"a\\u0000b":1}'), "JSONCAGE_NUL_REJECTED")

    def test_nul_in_string_value_accepted_by_default(self):
        self.assertEqual(parse_safe_json('"a\\u0000b"'), "a\x00b")

    def test_nul_in_string_value_rejected_when_enabled(self):
        assert_jsoncage_error(self, lambda: parse_safe_json('"a\\u0000b"', reject_nul_strings=True), "JSONCAGE_NUL_REJECTED")


for _index, _source in enumerate(ESCAPED_LONE_SURROGATES):
    def _make_lone_escape_test(source=_source):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_LONE_SURROGATE")
        return _test
    add_generated_test(TestUnicodeSecurity, "lone_escaped_surrogate_%02d" % _index, _make_lone_escape_test())

for _index, _unit in enumerate((0xD800, 0xDBFF, 0xDC00, 0xDFFF)):
    def _make_raw_lone_test(unit=_unit):
        def _test(self):
            source = '"' + chr(unit) + '"'
            assert_jsoncage_error(self, lambda: parse_safe_json(source), "JSONCAGE_LONE_SURROGATE")
        return _test
    add_generated_test(TestUnicodeSecurity, "raw_lone_surrogate_%02d" % _index, _make_raw_lone_test())

for _index, (_source, _expected) in enumerate(VALID_ASTRAL_PAIRS):
    def _make_astral_pair_test(source=_source, expected=_expected):
        def _test(self):
            self.assertEqual(parse_safe_json(source), expected)
        return _test
    add_generated_test(TestUnicodeSecurity, "valid_astral_pair_%02d" % _index, _make_astral_pair_test())


class TestInspectionAndOptions(unittest.TestCase):
    def test_inspection_reports_byte_count_and_structural_statistics(self):
        report = inspect_json_payload('{"a":[1,"é"]}')
        self.assertTrue(report.ok)
        self.assertEqual(report.stats.bytes, len('{"a":[1,"é"]}'.encode("utf-8")))
        self.assertEqual(report.stats.max_depth_observed, 2)
        self.assertEqual(report.stats.total_nodes, 4)
        self.assertEqual(report.stats.duplicate_keys_found, 0)
        self.assertEqual(report.stats.dangerous_keys_found, 0)

    def test_inspection_preserves_recoverable_findings_before_later_syntax_error(self):
        report = inspect_json_payload('{"a":1,"\\u0061":2,}')
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_DUPLICATE_KEY", "JSONCAGE_SYNTAX_ERROR"])

    def test_inspection_returns_invalid_input_type_as_finding(self):
        report = inspect_json_payload(42)
        self.assertFalse(report.ok)
        self.assertEqual(codes_from(report), ["JSONCAGE_INVALID_INPUT"])

    def test_error_object_exposes_stable_code_and_dict_representation(self):
        error = assert_jsoncage_error(self, lambda: parse_safe_json('{"a":1,"a":2}'), "JSONCAGE_DUPLICATE_KEY")
        self.assertEqual(error.name, "JsonCageError")
        self.assertEqual(error.key, "a")
        self.assertEqual(error.to_dict()["code"], "JSONCAGE_DUPLICATE_KEY")

    def test_error_object_does_not_embed_full_payload(self):
        secretish = "x" * 200
        error = assert_jsoncage_error(self, lambda: parse_safe_json('{"a":"' + secretish + '","a":2}'), "JSONCAGE_DUPLICATE_KEY")
        self.assertNotIn(secretish, str(error))
        self.assertNotIn(secretish, repr(error.to_dict()))

    def test_inspection_result_is_frozen(self):
        report = inspect_json_payload("null")
        with self.assertRaises(Exception):
            report.ok = False
        with self.assertRaises(Exception):
            report.stats.bytes = 10

    def test_none_options_are_accepted(self):
        self.assertIsNone(parse_safe_json("null", None))

    def test_error_codes_are_stable_strings(self):
        from pyjsoncage import JSONCAGE_ERROR_CODES
        for name, code in JSONCAGE_ERROR_CODES.items():
            self.assertIs(type(code), str)
            self.assertTrue(code.startswith("JSONCAGE_"), name)


INVALID_OPTION_CASES = [
    ({"unknown": True}, "unknown"),
    ({"max_bytes": 0}, "max_bytes"),
    ({"max_output_bytes": 0}, "max_output_bytes"),
    ({"max_depth": 0}, "max_depth"),
    ({"max_keys": 0}, "max_keys"),
    ({"max_array_length": 0}, "max_array_length"),
    ({"max_nodes": 0}, "max_nodes"),
    ({"max_string_length": -1}, "max_string_length"),
    ({"max_key_length": -1}, "max_key_length"),
    ({"max_number_digits": 0}, "max_number_digits"),
    ({"max_bytes": 1.5}, "float_bytes"),
    ({"max_depth": True}, "bool_depth"),
    ({"duplicate_keys": "silent"}, "duplicate_keys"),
    ({"proto_policy": "sometimes"}, "proto_policy"),
    ({"reject_bom": 1}, "reject_bom"),
    ({"reject_nul_keys": "yes"}, "reject_nul_keys"),
    ({"max_bytes": 4294967296}, "too_large"),
    ([], "list_options"),
    ("x", "string_options"),
]

for _index, (_options, _label) in enumerate(INVALID_OPTION_CASES):
    def _make_invalid_option_test(options=_options):
        def _test(self):
            assert_jsoncage_error(self, lambda: parse_safe_json("null", options), "JSONCAGE_INVALID_OPTIONS")
        return _test
    add_generated_test(TestInspectionAndOptions, "invalid_options_%02d" % _index, _make_invalid_option_test())


if __name__ == "__main__":
    unittest.main()
