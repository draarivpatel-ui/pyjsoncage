"""Regression tests for adversarial audit findings."""

from __future__ import annotations

import sys
import unittest

from helpers import assert_jsoncage_error
from pyjsoncage import (
    apply_safe_merge_patch,
    canonicalize_json,
    parse_safe_json,
    parse_safe_json_bytes,
    resolve_json_pointer,
    stringify_safe_json,
)


PAIR_KEY = chr(0xD83D) + chr(0xDE00)
ASTRAL_KEY = chr(0x1F600)


class TestSurrogatePairKeyIdentity(unittest.TestCase):
    def test_canonicalize_rejects_pair_spelling_key_collision(self):
        assert_jsoncage_error(
            self,
            lambda: canonicalize_json({PAIR_KEY: 1, ASTRAL_KEY: 2}),
            "JSONCAGE_DUPLICATE_KEY",
        )

    def test_stringify_rejects_pair_spelling_key_collision(self):
        assert_jsoncage_error(
            self,
            lambda: stringify_safe_json({PAIR_KEY: 1, ASTRAL_KEY: 2}),
            "JSONCAGE_DUPLICATE_KEY",
        )

    def test_merge_rejects_pair_spelling_key_collision_in_patch(self):
        assert_jsoncage_error(
            self,
            lambda: apply_safe_merge_patch({}, {PAIR_KEY: 1, ASTRAL_KEY: 2}),
            "JSONCAGE_DUPLICATE_KEY",
        )

    def test_merge_rejects_pair_spelling_key_collision_in_target(self):
        assert_jsoncage_error(
            self,
            lambda: apply_safe_merge_patch({PAIR_KEY: 1, ASTRAL_KEY: 2}, {}),
            "JSONCAGE_DUPLICATE_KEY",
        )

    def test_merge_normalizes_unpaired_valid_surrogate_pair_key(self):
        self.assertEqual(apply_safe_merge_patch({PAIR_KEY: 1}, {}), {ASTRAL_KEY: 1})

    def test_merge_matches_target_and_patch_keys_across_utf16_spellings(self):
        result = apply_safe_merge_patch(
            {PAIR_KEY: {"x": 1}},
            {ASTRAL_KEY: {"y": 2}},
        )
        self.assertEqual(result, {ASTRAL_KEY: {"x": 1, "y": 2}})

    def test_merge_delete_matches_target_key_across_utf16_spellings(self):
        result = apply_safe_merge_patch({PAIR_KEY: 1, "b": 2}, {ASTRAL_KEY: None})
        self.assertEqual(result, {"b": 2})

    def test_pointer_resolves_astral_pointer_to_pair_spelling_key(self):
        self.assertEqual(resolve_json_pointer({PAIR_KEY: 3}, "/" + ASTRAL_KEY), 3)

    def test_pointer_resolves_pair_spelling_pointer_to_astral_key(self):
        self.assertEqual(resolve_json_pointer({ASTRAL_KEY: 4}, "/" + PAIR_KEY), 4)

    def test_pointer_rejects_ambiguous_utf16_spelling_collision(self):
        assert_jsoncage_error(
            self,
            lambda: resolve_json_pointer({PAIR_KEY: 1, ASTRAL_KEY: 2}, "/" + ASTRAL_KEY),
            "JSONCAGE_DUPLICATE_KEY",
        )


class TestIntegerConversionFailureContract(unittest.TestCase):
    def test_parser_integer_digit_limit_error_is_stable_jsoncage_error(self):
        get_limit = getattr(sys, "get_int_max_str_digits", None)
        if get_limit is None:
            self.skipTest("interpreter has no integer conversion digit limit")
        limit = get_limit()
        if limit == 0:
            self.skipTest("interpreter integer conversion digit limit is disabled")
        error = assert_jsoncage_error(
            self,
            lambda: parse_safe_json("9" * (limit + 1), max_number_digits=limit + 2),
            "JSONCAGE_MAX_NUMBER_DIGITS",
        )
        self.assertEqual(error.limit, limit + 2)

    def test_huge_integer_object_value_fails_closed_while_serializing(self):
        get_limit = getattr(sys, "get_int_max_str_digits", None)
        if get_limit is None:
            self.skipTest("interpreter has no integer conversion digit limit")
        limit = get_limit()
        if limit == 0:
            self.skipTest("interpreter integer conversion digit limit is disabled")
        value = 10 ** limit
        assert_jsoncage_error(
            self,
            lambda: canonicalize_json(value, max_number_digits=limit + 10),
            "JSONCAGE_MAX_NUMBER_DIGITS",
        )

    def test_bytes_input_size_is_rejected_before_copying(self):
        backing = bytearray(b"x" * 32)
        error = assert_jsoncage_error(
            self,
            lambda: parse_safe_json_bytes(memoryview(backing), max_bytes=1),
            "JSONCAGE_MAX_BYTES",
        )
        self.assertEqual(error.actual, 32)


if __name__ == "__main__":
    unittest.main()
