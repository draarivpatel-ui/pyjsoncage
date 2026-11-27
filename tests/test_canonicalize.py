"""Canonicalization and safe stringification tests."""

from __future__ import annotations

import math
import unittest

from helpers import add_generated_test, assert_jsoncage_error
from pyjsoncage import canonicalize_json, parse_safe_json, stringify_safe_json


PRIMITIVE_CASES = [
    (None, "null"),
    (True, "true"),
    (False, "false"),
    (0, "0"),
    (-0.0, "0"),
    (1, "1"),
    (-1, "-1"),
    (0.5, "0.5"),
    (1e21, "1e+21"),
    (1e-7, "1e-7"),
    ("", '""'),
    ("ascii", '"ascii"'),
    ("é", '"é"'),
    ("😀", '"😀"'),
]

FLOAT_FORMAT_CASES = [
    (1.0, "1"),
    (-1.0, "-1"),
    (1.5, "1.5"),
    (12.25, "12.25"),
    (1e15, "1000000000000000"),
    (1e20, "100000000000000000000"),
    (1e21, "1e+21"),
    (-1e21, "-1e+21"),
    (1.234e20, "123400000000000000000"),
    (1.234e21, "1.234e+21"),
    (1e-5, "0.00001"),
    (1e-6, "0.000001"),
    (1e-7, "1e-7"),
    (-1e-7, "-1e-7"),
    (0.001, "0.001"),
    (1.23, "1.23"),
    (12.3, "12.3"),
    (5e-324, "5e-324"),
    (1.7976931348623157e308, "1.7976931348623157e+308"),
    (2.2250738585072014e-308, "2.2250738585072014e-308"),
]

UNSUPPORTED_VALUES = [
    ("object", object()),
    ("function", lambda: 1),
    ("bytes", b"x"),
    ("bytearray", bytearray(b"x")),
    ("tuple", (1,)),
    ("set", {1}),
    ("frozenset", frozenset((1,))),
    ("complex", complex(1, 2)),
    ("type", type),
    ("memoryview", memoryview(b"x")),
]


class TestCanonicalOrdering(unittest.TestCase):
    def test_canonicalize_sorts_simple_object_keys(self):
        self.assertEqual(canonicalize_json({"b": 1, "a": 2}), '{"a":2,"b":1}')

    def test_canonicalize_sorts_nested_object_keys(self):
        self.assertEqual(canonicalize_json({"z": {"y": 1, "x": 2}, "a": 3}), '{"a":3,"z":{"x":2,"y":1}}')

    def test_canonicalize_sorts_objects_inside_arrays_without_sorting_elements(self):
        self.assertEqual(canonicalize_json([{"b": 1, "a": 2}, {"d": 3, "c": 4}]), '[{"a":2,"b":1},{"c":4,"d":3}]')

    def test_canonicalize_is_deterministic_across_insertion_order(self):
        first = {"b": 1, "a": {"d": 2, "c": 3}, "e": [4]}
        second = {"e": [4], "a": {"c": 3, "d": 2}, "b": 1}
        self.assertEqual(canonicalize_json(first), canonicalize_json(second))

    def test_canonicalize_uses_ascii_code_unit_order(self):
        self.assertEqual(canonicalize_json({"a": 1, "Z": 2, "A": 3, "z": 4}), '{"A":3,"Z":2,"a":1,"z":4}')

    def test_canonicalize_uses_lexicographic_not_numeric_key_order(self):
        self.assertEqual(canonicalize_json({"2": 1, "10": 2, "1": 3}), '{"1":3,"10":2,"2":1}')

    def test_canonicalize_orders_punctuation_keys_deterministically(self):
        self.assertEqual(canonicalize_json({"b": 1, "-": 2, "_": 3, "0": 4}), '{"-":2,"0":4,"_":3,"b":1}')

    def test_canonicalize_orders_non_ascii_keys_deterministically(self):
        self.assertEqual(canonicalize_json({"é": 1, "e": 2, "😀": 3}), '{"e":2,"é":1,"😀":3}')

    def test_utf16_order_places_astral_before_high_bmp_private_use(self):
        self.assertEqual(canonicalize_json({"\ue000": 1, "😀": 2}), '{"😀":2,"\ue000":1}')

    def test_stringify_preserves_object_insertion_order(self):
        self.assertEqual(stringify_safe_json({"b": 1, "a": 2}), '{"b":1,"a":2}')

    def test_stringify_nested_output_preserves_insertion_order(self):
        self.assertEqual(stringify_safe_json({"z": {"y": 1, "x": 2}, "a": 3}), '{"z":{"y":1,"x":2},"a":3}')

    def test_canonicalize_empty_object_and_array(self):
        self.assertEqual(canonicalize_json({}), "{}")
        self.assertEqual(canonicalize_json([]), "[]")


for _index, (_value, _expected) in enumerate(PRIMITIVE_CASES):
    def _make_primitive_test(value=_value, expected=_expected):
        def _test(self):
            self.assertEqual(canonicalize_json(value), expected)
        return _test
    add_generated_test(TestCanonicalOrdering, "primitive_%02d" % _index, _make_primitive_test())

for _index, (_value, _expected) in enumerate(FLOAT_FORMAT_CASES):
    def _make_float_format_test(value=_value, expected=_expected):
        def _test(self):
            self.assertEqual(canonicalize_json(value), expected)
        return _test
    add_generated_test(TestCanonicalOrdering, "float_format_%02d" % _index, _make_float_format_test())


class TestStringEscapingAndUnicode(unittest.TestCase):
    def test_string_escaping_uses_json_control_escapes(self):
        self.assertEqual(canonicalize_json("\b\f\n\r\t"), '"\\b\\f\\n\\r\\t"')

    def test_string_escaping_escapes_quotes_and_reverse_solidus(self):
        self.assertEqual(canonicalize_json('"\\'), '"\\"\\\\"')

    def test_forward_slash_does_not_require_escape(self):
        self.assertEqual(canonicalize_json("/"), '"/"')

    def test_nul_is_serialized_as_escape_and_roundtrips(self):
        output = canonicalize_json("a\x00b")
        self.assertEqual(output, '"a\\u0000b"')
        self.assertEqual(parse_safe_json(output), "a\x00b")

    def test_nul_in_object_key_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({"a\x00b": 1}), "JSONCAGE_NUL_REJECTED")

    def test_nul_in_object_key_can_be_explicitly_serialized(self):
        self.assertEqual(canonicalize_json({"a\x00b": 1}, reject_nul_keys=False), '{"a\\u0000b":1}')

    def test_valid_astral_characters_roundtrip_through_canonicalization(self):
        output = canonicalize_json({"emoji": "😀", "music": "𝄞"})
        self.assertEqual(parse_safe_json(output), {"emoji": "😀", "music": "𝄞"})

    def test_lone_high_surrogate_in_string_rejected(self):
        assert_jsoncage_error(self, lambda: canonicalize_json(chr(0xD800)), "JSONCAGE_LONE_SURROGATE")

    def test_lone_low_surrogate_in_string_rejected(self):
        assert_jsoncage_error(self, lambda: canonicalize_json(chr(0xDC00)), "JSONCAGE_LONE_SURROGATE")

    def test_lone_surrogate_in_object_key_rejected(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({chr(0xD800): 1}), "JSONCAGE_LONE_SURROGATE")

    def test_valid_pair_surrogate_sequence_is_normalized_to_scalar(self):
        self.assertEqual(canonicalize_json(chr(0xD83D) + chr(0xDE00)), '"😀"')

    def test_valid_pair_surrogate_sequence_in_key_is_normalized(self):
        self.assertEqual(canonicalize_json({chr(0xD83D) + chr(0xDE00): 1}), '{"😀":1}')


for _unit in range(0x20):
    def _make_control_escape_test(unit=_unit):
        def _test(self):
            output = canonicalize_json(chr(unit))
            self.assertNotIn(chr(unit), output)
            self.assertEqual(parse_safe_json(output), chr(unit))
        return _test
    add_generated_test(TestStringEscapingAndUnicode, "control_escape_%02x" % _unit, _make_control_escape_test())


class TestSerializationSecurity(unittest.TestCase):
    def test_unsafe_integer_serializes_by_default(self):
        self.assertEqual(canonicalize_json(9007199254740992), "9007199254740992")

    def test_unsafe_integer_rejected_in_strict_integer_mode(self):
        assert_jsoncage_error(self, lambda: canonicalize_json(9007199254740993, reject_unsafe_integers=True), "JSONCAGE_UNSAFE_INTEGER")

    def test_bool_true_is_not_serialized_as_integer_one(self):
        self.assertEqual(canonicalize_json(True), "true")
        self.assertEqual(canonicalize_json({True and "x": True}, proto_policy="allow"), '{"x":true}')

    def test_non_string_object_key_rejected(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({1: "x"}), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_none_key_object_key_rejected(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({None: "x"}), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_dangerous_key_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({"__proto__": 1}), "JSONCAGE_PROTOTYPE_KEY")

    def test_dangerous_key_stripped_only_when_enabled(self):
        self.assertEqual(canonicalize_json({"safe": 1, "__proto__": 2}, proto_policy="strip"), '{"safe":1}')

    def test_dangerous_key_allowed_only_by_explicit_opt_in(self):
        self.assertEqual(canonicalize_json({"__proto__": 1}, proto_policy="allow"), '{"__proto__":1}')

    def test_dict_subclass_rejected_as_non_json_data(self):
        class CustomDict(dict):
            pass
        assert_jsoncage_error(self, lambda: canonicalize_json(CustomDict({"a": 1})), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_list_subclass_rejected_as_non_json_data(self):
        class CustomList(list):
            pass
        assert_jsoncage_error(self, lambda: canonicalize_json(CustomList([1])), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_shared_noncyclic_object_references_serialize_in_both_positions(self):
        shared = {"x": 1}
        self.assertEqual(canonicalize_json({"a": shared, "b": shared}), '{"a":{"x":1},"b":{"x":1}}')

    def test_shared_object_in_sibling_array_positions_is_not_mistaken_for_cycle(self):
        shared = {"x": 1}
        self.assertEqual(canonicalize_json([shared, shared]), '[{"x":1},{"x":1}]')

    def test_depth_limit_counts_nested_objects_structurally(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({"a": {"b": 1}}, max_depth=1), "JSONCAGE_MAX_DEPTH")
        self.assertEqual(canonicalize_json({"a": {"b": 1}}, max_depth=2), '{"a":{"b":1}}')

    def test_scalar_object_members_do_not_add_structural_depth(self):
        self.assertEqual(canonicalize_json({"a": 1}, max_depth=1), '{"a":1}')

    def test_array_nesting_depth_limit_enforced(self):
        assert_jsoncage_error(self, lambda: canonicalize_json([[[]]], max_depth=2), "JSONCAGE_MAX_DEPTH")
        self.assertEqual(canonicalize_json([[[]]], max_depth=3), "[[[]]]")

    def test_serialization_node_cap_counts_root_array_and_scalar_elements(self):
        assert_jsoncage_error(self, lambda: canonicalize_json([1, 2], max_nodes=2), "JSONCAGE_MAX_NODES")
        self.assertEqual(canonicalize_json([1, 2], max_nodes=3), "[1,2]")

    def test_object_key_cap_enforced(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({"a": 1, "b": 2}, max_keys=1), "JSONCAGE_MAX_KEYS")

    def test_array_length_cap_enforced(self):
        assert_jsoncage_error(self, lambda: canonicalize_json([1, 2], max_array_length=1), "JSONCAGE_MAX_ARRAY_LENGTH")

    def test_string_length_cap_enforced_in_utf16_units(self):
        assert_jsoncage_error(self, lambda: canonicalize_json("😀", max_string_length=1), "JSONCAGE_MAX_STRING_LENGTH")
        self.assertEqual(canonicalize_json("😀", max_string_length=2), '"😀"')

    def test_key_length_cap_enforced_in_utf16_units(self):
        assert_jsoncage_error(self, lambda: canonicalize_json({"😀": 1}, max_key_length=1), "JSONCAGE_MAX_KEY_LENGTH")
        self.assertEqual(canonicalize_json({"😀": 1}, max_key_length=2), '{"😀":1}')

    def test_output_byte_cap_counts_utf8_bytes(self):
        self.assertEqual(canonicalize_json({"é": 1}, max_output_bytes=8), '{"é":1}')
        assert_jsoncage_error(self, lambda: canonicalize_json({"é": 1}, max_output_bytes=7), "JSONCAGE_MAX_BYTES")

    def test_output_byte_cap_accepts_exact_ascii_boundary(self):
        self.assertEqual(canonicalize_json({"a": 1}, max_output_bytes=7), '{"a":1}')
        assert_jsoncage_error(self, lambda: canonicalize_json({"a": 1}, max_output_bytes=6), "JSONCAGE_MAX_BYTES")

    def test_integer_digit_cap_enforced_for_object_integer(self):
        assert_jsoncage_error(self, lambda: canonicalize_json(int("1" + "0" * 1024), max_number_digits=1024), "JSONCAGE_MAX_NUMBER_DIGITS")

    def test_twenty_thousand_deep_objects_serialize_iteratively(self):
        depth = 20000
        root = {}
        cursor = root
        for _ in range(depth - 1):
            child = {}
            cursor["a"] = child
            cursor = child
        cursor["a"] = 0
        output = canonicalize_json(root, max_depth=depth, max_nodes=depth + 1, max_output_bytes=depth * 8)
        self.assertTrue(output.startswith('{"a":'))
        self.assertTrue(output.endswith("0" + "}" * depth))

    def test_stringify_twenty_thousand_deep_arrays_iteratively(self):
        depth = 20000
        value = parse_safe_json("[" * depth + "0" + "]" * depth, max_depth=depth, max_nodes=depth + 1)
        output = stringify_safe_json(value, max_depth=depth, max_nodes=depth + 1, max_output_bytes=depth * 3)
        self.assertEqual(len(output), depth * 2 + 1)

    def test_canonical_output_roundtrips_and_is_stable(self):
        value = {"z": [True, None, {"b": -0.0, "a": "é"}], "😀": {"m": 2}}
        first = canonicalize_json(value)
        second = canonicalize_json(parse_safe_json(first))
        self.assertEqual(first, second)
        self.assertEqual(parse_safe_json(first), value)


for _index, _value in enumerate((math.nan, math.inf, -math.inf)):
    def _make_nonfinite_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: canonicalize_json(value), "JSONCAGE_NUMBER_OVERFLOW")
            assert_jsoncage_error(self, lambda: stringify_safe_json(value), "JSONCAGE_NUMBER_OVERFLOW")
        return _test
    add_generated_test(TestSerializationSecurity, "nonfinite_%02d" % _index, _make_nonfinite_test())

for _index, (_label, _value) in enumerate(UNSUPPORTED_VALUES):
    def _make_root_unsupported_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: canonicalize_json(value), "JSONCAGE_UNSUPPORTED_VALUE")
        return _test
    add_generated_test(TestSerializationSecurity, "unsupported_root_%02d" % _index, _make_root_unsupported_test())

    def _make_property_unsupported_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: canonicalize_json({"x": value}), "JSONCAGE_UNSUPPORTED_VALUE")
        return _test
    add_generated_test(TestSerializationSecurity, "unsupported_property_%02d" % _index, _make_property_unsupported_test())

    def _make_array_unsupported_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: canonicalize_json([value]), "JSONCAGE_UNSUPPORTED_VALUE")
        return _test
    add_generated_test(TestSerializationSecurity, "unsupported_array_%02d" % _index, _make_array_unsupported_test())


class TestSerializationCycles(unittest.TestCase):
    def test_direct_object_cycle_rejected(self):
        value = {}
        value["self"] = value
        assert_jsoncage_error(self, lambda: canonicalize_json(value), "JSONCAGE_CYCLE_DETECTED")

    def test_indirect_object_cycle_rejected(self):
        a = {}
        b = {"a": a}
        a["b"] = b
        assert_jsoncage_error(self, lambda: canonicalize_json(a), "JSONCAGE_CYCLE_DETECTED")

    def test_array_cycle_rejected(self):
        value = []
        value.append(value)
        assert_jsoncage_error(self, lambda: canonicalize_json(value), "JSONCAGE_CYCLE_DETECTED")

    def test_stringify_array_cycle_rejected(self):
        value = []
        value.append(value)
        assert_jsoncage_error(self, lambda: stringify_safe_json(value), "JSONCAGE_CYCLE_DETECTED")


if __name__ == "__main__":
    unittest.main()
