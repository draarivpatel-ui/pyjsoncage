"""RFC 6901 JSON Pointer security tests."""

from __future__ import annotations

import unittest

from helpers import add_generated_test, assert_jsoncage_error
from pyjsoncage import resolve_json_pointer


RFC_DOCUMENT = {
    "foo": ["bar", "baz"],
    "": 0,
    "a/b": 1,
    "c%d": 2,
    "e^f": 3,
    "g|h": 4,
    "i\\j": 5,
    "k\"l": 6,
    " ": 7,
    "m~n": 8,
}

RFC_EXAMPLES = [
    ("/foo", ["bar", "baz"]),
    ("/foo/0", "bar"),
    ("/", 0),
    ("/a~1b", 1),
    ("/c%d", 2),
    ("/e^f", 3),
    ("/g|h", 4),
    ("/i\\j", 5),
    ("/k\"l", 6),
    ("/ ", 7),
    ("/m~0n", 8),
]

INVALID_TILDE_POINTERS = ["/~", "/~2", "/~x", "/a~", "/a~2b", "/~~"]
POINTERS_WITHOUT_SLASH = ["a", "a/b", "0", "foo/bar", "~0"]
DANGEROUS_KEYS = ["__proto__", "constructor", "prototype"]
INHERITED_STYLE_NAMES = ["toString", "valueOf", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "__defineGetter__"]
INVALID_ARRAY_INDEXES = ["00", "01", "000", "-0", "-1", "+0", "+1", "1.0", "1e0", " 1", "1 ", "x", "-", "", "1x"]


class TestJsonPointerRfc(unittest.TestCase):
    def test_empty_pointer_returns_original_document_reference(self):
        document = {"a": [1]}
        self.assertIs(resolve_json_pointer(document, ""), document)

    def test_empty_pointer_returns_primitive_document(self):
        self.assertEqual(resolve_json_pointer(42, ""), 42)

    def test_unicode_object_key_resolves_literally(self):
        self.assertEqual(resolve_json_pointer({"é😀": 5}, "/é😀"), 5)

    def test_nested_empty_keys_resolve_through_adjacent_slashes(self):
        self.assertEqual(resolve_json_pointer({"": {"": 9}}, "//"), 9)

    def test_trailing_slash_is_empty_object_key(self):
        self.assertEqual(resolve_json_pointer({"a": {"": 3}}, "/a/"), 3)

    def test_escaped_slash_and_tilde_compose_in_one_segment(self):
        self.assertEqual(resolve_json_pointer({"~/x": 4}, "/~0~1x"), 4)

    def test_multiple_escape_sequences_decode_in_order(self):
        self.assertEqual(resolve_json_pointer({"~~//": 7}, "/~0~0~1~1"), 7)

    def test_decoded_tilde_escape_does_not_recursively_decode_digits(self):
        self.assertEqual(resolve_json_pointer({"~1x": 2}, "/~01x"), 2)
        self.assertEqual(resolve_json_pointer({"/0x": 3}, "/~10x"), 3)

    def test_array_traversal_continues_into_object_property(self):
        self.assertEqual(resolve_json_pointer({"a": [{"b": 4}]}, "/a/0/b"), 4)

    def test_object_traversal_continues_into_array_index(self):
        self.assertEqual(resolve_json_pointer({"a": {"b": [5]}}, "/a/b/0"), 5)

    def test_missing_object_key_is_not_found(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({"a": 1}, "/b"), "JSONCAGE_POINTER_NOT_FOUND")

    def test_missing_nested_object_key_is_not_found(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({"a": {}}, "/a/b"), "JSONCAGE_POINTER_NOT_FOUND")

    def test_pointer_type_must_be_string(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({}, 0), "JSONCAGE_INVALID_INPUT")
        assert_jsoncage_error(self, lambda: resolve_json_pointer({}, None), "JSONCAGE_INVALID_INPUT")

    def test_pointer_byte_limit_is_enforced_in_utf8_bytes(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/é", max_pointer_bytes=2), "JSONCAGE_MAX_BYTES")
        self.assertEqual(resolve_json_pointer({"é": 1}, "/é", max_pointer_bytes=3), 1)

    def test_pointer_segment_count_limit_is_enforced(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/a/a", max_pointer_segments=1), "JSONCAGE_POINTER_SYNTAX")
        self.assertEqual(resolve_json_pointer({"a": {"a": 1}}, "/a/a", max_pointer_segments=2), 1)

    def test_empty_pointer_does_not_count_as_segment(self):
        document = {"a": 1}
        self.assertIs(resolve_json_pointer(document, "", max_pointer_segments=0), document)

    def test_pointer_segment_key_length_limit_is_enforced_in_utf16_units(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/aaaa", max_key_length=3), "JSONCAGE_MAX_KEY_LENGTH")
        self.assertEqual(resolve_json_pointer({"aaaa": 1}, "/aaaa", max_key_length=4), 1)

    def test_pointer_path_context_identifies_unsuccessful_segment(self):
        error = assert_jsoncage_error(self, lambda: resolve_json_pointer({"a": {}}, "/a/missing"), "JSONCAGE_POINTER_NOT_FOUND")
        self.assertEqual(error.key, "missing")

    def test_deep_valid_pointer_resolves_within_segment_cap(self):
        document = {}
        cursor = document
        segments = []
        for _ in range(32):
            cursor["a"] = {}
            cursor = cursor["a"]
            segments.append("a")
        cursor["value"] = 7
        segments.append("value")
        self.assertEqual(resolve_json_pointer(document, "/" + "/".join(segments), max_pointer_segments=33), 7)

    def test_lone_surrogate_in_pointer_segment_rejected(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/" + chr(0xD800)), "JSONCAGE_LONE_SURROGATE")

    def test_valid_astral_character_in_pointer_segment_accepted(self):
        self.assertEqual(resolve_json_pointer({"😀": 6}, "/😀"), 6)

    def test_invalid_tilde_error_position_is_original_pointer_offset(self):
        error = assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/abc~x"), "JSONCAGE_POINTER_SYNTAX")
        self.assertEqual(error.position, 4)

    def test_nul_pointer_segment_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: resolve_json_pointer({"\x00": 1}, "/\x00"), "JSONCAGE_NUL_REJECTED")

    def test_exact_dict_subclass_is_not_traversed_as_dict(self):
        class CustomDict(dict):
            pass
        assert_jsoncage_error(self, lambda: resolve_json_pointer(CustomDict({"a": 1}), "/a"), "JSONCAGE_POINTER_NOT_FOUND")

    def test_exact_list_subclass_is_not_traversed_as_list(self):
        class CustomList(list):
            pass
        assert_jsoncage_error(self, lambda: resolve_json_pointer(CustomList([1]), "/0"), "JSONCAGE_POINTER_NOT_FOUND")


for _index, (_pointer, _expected) in enumerate(RFC_EXAMPLES):
    def _make_rfc_test(pointer=_pointer, expected=_expected):
        def _test(self):
            self.assertEqual(resolve_json_pointer(RFC_DOCUMENT, pointer), expected)
        return _test
    add_generated_test(TestJsonPointerRfc, "rfc_example_%02d" % _index, _make_rfc_test())

for _index, _pointer in enumerate(INVALID_TILDE_POINTERS):
    def _make_invalid_tilde_test(pointer=_pointer):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer({"a": 1}, pointer), "JSONCAGE_POINTER_SYNTAX")
        return _test
    add_generated_test(TestJsonPointerRfc, "invalid_tilde_%02d" % _index, _make_invalid_tilde_test())

for _index, _pointer in enumerate(POINTERS_WITHOUT_SLASH):
    def _make_no_slash_test(pointer=_pointer):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer({}, pointer), "JSONCAGE_POINTER_SYNTAX")
        return _test
    add_generated_test(TestJsonPointerRfc, "missing_leading_slash_%02d" % _index, _make_no_slash_test())

for _index, _key in enumerate(DANGEROUS_KEYS):
    def _make_root_dangerous_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/" + key), "JSONCAGE_PROTOTYPE_KEY")
        return _test
    add_generated_test(TestJsonPointerRfc, "dangerous_root_%d" % _index, _make_root_dangerous_test())

    def _make_nested_dangerous_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer({"a": {}}, "/a/" + key), "JSONCAGE_PROTOTYPE_KEY")
        return _test
    add_generated_test(TestJsonPointerRfc, "dangerous_nested_%d" % _index, _make_nested_dangerous_test())

    def _make_existing_dangerous_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer({key: 1}, "/" + key), "JSONCAGE_PROTOTYPE_KEY")
        return _test
    add_generated_test(TestJsonPointerRfc, "dangerous_existing_%d" % _index, _make_existing_dangerous_test())

for _index, _key in enumerate(INHERITED_STYLE_NAMES):
    def _make_inherited_style_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer({}, "/" + key), "JSONCAGE_POINTER_NOT_FOUND")
        return _test
    add_generated_test(TestJsonPointerRfc, "inherited_style_%02d" % _index, _make_inherited_style_test())

for _index, _segment in enumerate(("0", "1", "2", "10")):
    def _make_valid_index_test(segment=_segment):
        def _test(self):
            array = ["zero", "one", "two"] + ["pad"] * 7 + ["ten"]
            self.assertEqual(resolve_json_pointer(array, "/" + segment), array[int(segment)])
        return _test
    add_generated_test(TestJsonPointerRfc, "valid_array_index_%02d" % _index, _make_valid_index_test())

for _index, _segment in enumerate(INVALID_ARRAY_INDEXES):
    def _make_invalid_index_test(segment=_segment):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer(["a", "b"], "/" + segment), "JSONCAGE_POINTER_NOT_FOUND")
        return _test
    add_generated_test(TestJsonPointerRfc, "invalid_array_index_%02d" % _index, _make_invalid_index_test())

for _index, _segment in enumerate(("2", "3", "10", "9999999999999999")):
    def _make_out_of_range_test(segment=_segment):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer(["a", "b"], "/" + segment), "JSONCAGE_POINTER_NOT_FOUND")
        return _test
    add_generated_test(TestJsonPointerRfc, "out_of_range_index_%02d" % _index, _make_out_of_range_test())

for _index, _primitive in enumerate((None, True, False, 0, "x")):
    def _make_primitive_test(primitive=_primitive):
        def _test(self):
            assert_jsoncage_error(self, lambda: resolve_json_pointer(primitive, "/a"), "JSONCAGE_POINTER_NOT_FOUND")
        return _test
    add_generated_test(TestJsonPointerRfc, "primitive_traversal_%02d" % _index, _make_primitive_test())


if __name__ == "__main__":
    unittest.main()
