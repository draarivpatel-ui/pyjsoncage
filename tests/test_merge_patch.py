"""RFC 7396 JSON Merge Patch semantics, immutability, and security tests."""

from __future__ import annotations

import copy
import math
import unittest

from helpers import add_generated_test, assert_jsoncage_error
from pyjsoncage import apply_safe_merge_patch


RFC_EXAMPLES = [
    ({"a": "b"}, {"a": "c"}, {"a": "c"}),
    ({"a": "b"}, {"b": "c"}, {"a": "b", "b": "c"}),
    ({"a": "b"}, {"a": None}, {}),
    ({"a": "b", "b": "c"}, {"a": None}, {"b": "c"}),
    ({"a": ["b"]}, {"a": "c"}, {"a": "c"}),
    ({"a": "c"}, {"a": ["b"]}, {"a": ["b"]}),
    ({"a": {"b": "c"}}, {"a": {"b": "d", "c": None}}, {"a": {"b": "d"}}),
    ({"a": [{"b": "c"}]}, {"a": [1]}, {"a": [1]}),
    (["a", "b"], ["c", "d"], ["c", "d"]),
    ({"a": "b"}, ["c"], ["c"]),
    ({"a": "foo"}, None, None),
    ({"a": "foo"}, "bar", "bar"),
    ({"e": None}, {"a": 1}, {"e": None, "a": 1}),
    ([1, 2], {"a": "b", "c": None}, {"a": "b"}),
    ({}, {"a": {"bb": {"ccc": None}}}, {"a": {"bb": {}}}),
]

DANGEROUS_KEYS = ["__proto__", "constructor", "prototype"]
UNSUPPORTED_VALUES = [
    ("object", object()),
    ("function", lambda: 1),
    ("bytes", b"x"),
    ("bytearray", bytearray(b"x")),
    ("tuple", (1,)),
    ("set", {1}),
    ("complex", complex(1, 2)),
    ("type", type),
]


class TestMergePatchRfc(unittest.TestCase):
    def test_patch_null_deletes_target_key(self):
        self.assertEqual(apply_safe_merge_patch({"a": 1, "b": 2}, {"a": None}), {"b": 2})

    def test_patch_null_for_absent_key_is_noop(self):
        self.assertEqual(apply_safe_merge_patch({"b": 2}, {"a": None}), {"b": 2})

    def test_nested_null_deletes_only_nested_key(self):
        self.assertEqual(apply_safe_merge_patch({"a": {"x": 1, "y": 2}}, {"a": {"x": None}}), {"a": {"y": 2}})

    def test_object_patch_replaces_scalar_target_branch_with_object(self):
        self.assertEqual(apply_safe_merge_patch({"a": 1}, {"a": {"b": 2}}), {"a": {"b": 2}})

    def test_scalar_patch_replaces_object_target_branch(self):
        self.assertEqual(apply_safe_merge_patch({"a": {"b": 2}}, {"a": 1}), {"a": 1})

    def test_array_patch_replaces_object_target_branch(self):
        self.assertEqual(apply_safe_merge_patch({"a": {"b": 2}}, {"a": [1]}), {"a": [1]})

    def test_object_patch_against_array_target_treats_branch_as_empty_object(self):
        self.assertEqual(apply_safe_merge_patch({"a": [1, 2]}, {"a": {"b": 3}}), {"a": {"b": 3}})

    def test_root_array_target_with_object_patch_is_treated_as_empty_object(self):
        self.assertEqual(apply_safe_merge_patch([1, 2], {"a": 1}), {"a": 1})

    def test_root_scalar_target_with_object_patch_is_treated_as_empty_object(self):
        self.assertEqual(apply_safe_merge_patch("x", {"a": 1}), {"a": 1})

    def test_root_empty_array_patch_replaces_target(self):
        self.assertEqual(apply_safe_merge_patch({"a": 1}, []), [])

    def test_root_empty_object_patch_preserves_target_in_fresh_object(self):
        target = {"a": {"b": 1}}
        result = apply_safe_merge_patch(target, {})
        self.assertEqual(result, target)
        self.assertIsNot(result, target)


for _index, (_target, _patch, _expected) in enumerate(RFC_EXAMPLES):
    def _make_rfc_merge_test(target=_target, patch=_patch, expected=_expected):
        def _test(self):
            self.assertEqual(apply_safe_merge_patch(copy.deepcopy(target), copy.deepcopy(patch)), expected)
        return _test
    add_generated_test(TestMergePatchRfc, "rfc_example_%02d" % _index, _make_rfc_merge_test())

for _index, _primitive in enumerate((None, True, False, 0, "x")):
    def _make_root_primitive_patch_test(primitive=_primitive):
        def _test(self):
            self.assertEqual(apply_safe_merge_patch({"a": 1}, primitive), primitive)
        return _test
    add_generated_test(TestMergePatchRfc, "root_primitive_patch_%02d" % _index, _make_root_primitive_patch_test())


class TestMergePatchImmutability(unittest.TestCase):
    def test_target_object_identity_and_nested_identity_are_not_reused(self):
        target = {"nested": {"value": 1}, "list": [1]}
        result = apply_safe_merge_patch(target, {})
        self.assertIsNot(result, target)
        self.assertIsNot(result["nested"], target["nested"])
        self.assertIsNot(result["list"], target["list"])
        self.assertEqual(result, target)

    def test_patch_object_identity_and_nested_array_identity_are_not_reused(self):
        patch = {"replacement": {"value": 1}, "list": [1]}
        result = apply_safe_merge_patch({}, patch)
        self.assertIsNot(result["replacement"], patch["replacement"])
        self.assertIsNot(result["list"], patch["list"])

    def test_target_remains_deeply_unchanged_after_merge(self):
        target = {"a": {"keep": 1, "remove": 2}, "b": [1]}
        before = copy.deepcopy(target)
        apply_safe_merge_patch(target, {"a": {"remove": None, "added": 3}, "b": [2]})
        self.assertEqual(target, before)

    def test_patch_remains_deeply_unchanged_after_merge(self):
        patch = {"a": {"remove": None, "added": 3}, "b": [2]}
        before = copy.deepcopy(patch)
        apply_safe_merge_patch({"a": {"remove": 1}}, patch)
        self.assertEqual(patch, before)

    def test_target_remains_unchanged_when_merge_fails_halfway(self):
        target = {"keep": {"value": 1}, "other": 2}
        before = copy.deepcopy(target)
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch(target, {"later": {"__proto__": 1}}), "JSONCAGE_PROTOTYPE_KEY")
        self.assertEqual(target, before)

    def test_shared_noncyclic_patch_references_are_copied_into_both_positions(self):
        shared = {"x": 1}
        result = apply_safe_merge_patch({}, {"a": shared, "b": {"c": shared}})
        self.assertEqual(result, {"a": {"x": 1}, "b": {"c": {"x": 1}}})
        self.assertIsNot(result["a"], shared)
        self.assertIsNot(result["b"]["c"], shared)


class TestMergePatchKeysAndTypes(unittest.TestCase):
    def test_target_dangerous_key_rejected_even_when_patch_deletes_it(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"__proto__": 1}, {"__proto__": None}), "JSONCAGE_PROTOTYPE_KEY")

    def test_merge_allow_policy_is_explicit_opt_in(self):
        result = apply_safe_merge_patch({"__proto__": 1}, {"constructor": 2}, proto_policy="allow")
        self.assertEqual(result["__proto__"], 1)
        self.assertEqual(result["constructor"], 2)

    def test_non_string_patch_key_rejected(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {1: "x"}), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_non_string_target_key_rejected_when_present(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({1: "x"}, {}), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_unsupported_root_target_rejected(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch(object(), {"a": 1}), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_bool_is_boolean_not_integer_ambiguity(self):
        result = apply_safe_merge_patch({}, {"yes": True, "no": False})
        self.assertIs(result["yes"], True)
        self.assertIs(result["no"], False)

    def test_unsafe_integer_in_merge_patch_rejected_in_strict_integer_mode(self):
        assert_jsoncage_error(
            self,
            lambda: apply_safe_merge_patch({}, {"x": 9007199254740993}, reject_unsafe_integers=True),
            "JSONCAGE_UNSAFE_INTEGER",
        )

    def test_lone_surrogate_in_patch_string_rejected(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"x": chr(0xD800)}), "JSONCAGE_LONE_SURROGATE")

    def test_lone_surrogate_in_target_key_rejected(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({chr(0xD800): 1}, {}), "JSONCAGE_LONE_SURROGATE")

    def test_nul_target_key_rejected_by_default(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"a\x00b": 1}, {}), "JSONCAGE_NUL_REJECTED")


for _key_index, _key in enumerate(DANGEROUS_KEYS):
    def _make_patch_dangerous_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {key: 1}), "JSONCAGE_PROTOTYPE_KEY")
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "patch_dangerous_%d" % _key_index, _make_patch_dangerous_test())

    def _make_target_dangerous_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: apply_safe_merge_patch({key: 1}, {}), "JSONCAGE_PROTOTYPE_KEY")
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "target_dangerous_%d" % _key_index, _make_target_dangerous_test())

    def _make_nested_dangerous_test(key=_key):
        def _test(self):
            assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"nested": {key: 1}}), "JSONCAGE_PROTOTYPE_KEY")
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "nested_dangerous_%d" % _key_index, _make_nested_dangerous_test())

    def _make_strip_dangerous_test(key=_key):
        def _test(self):
            result = apply_safe_merge_patch({key: 1}, {key: 2}, proto_policy="strip")
            self.assertNotIn(key, result)
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "strip_dangerous_%d" % _key_index, _make_strip_dangerous_test())

for _index, (_label, _value) in enumerate(UNSUPPORTED_VALUES):
    def _make_patch_unsupported_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"x": value}), "JSONCAGE_UNSUPPORTED_VALUE")
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "unsupported_patch_%02d" % _index, _make_patch_unsupported_test())

    def _make_target_unsupported_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"x": value}, {}), "JSONCAGE_UNSUPPORTED_VALUE")
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "unsupported_target_%02d" % _index, _make_target_unsupported_test())

for _index, _value in enumerate((math.nan, math.inf, -math.inf)):
    def _make_nonfinite_test(value=_value):
        def _test(self):
            assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"x": value}), "JSONCAGE_NUMBER_OVERFLOW")
        return _test
    add_generated_test(TestMergePatchKeysAndTypes, "nonfinite_patch_%02d" % _index, _make_nonfinite_test())


class TestMergePatchCyclesAndCaps(unittest.TestCase):
    def test_target_cyclic_object_graph_rejected(self):
        target = {}
        target["self"] = target
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch(target, {}), "JSONCAGE_CYCLE_DETECTED")

    def test_patch_cyclic_object_graph_rejected(self):
        patch = {}
        patch["self"] = patch
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, patch), "JSONCAGE_CYCLE_DETECTED")

    def test_array_cycle_inside_replacement_rejected(self):
        array = []
        array.append(array)
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"x": array}), "JSONCAGE_CYCLE_DETECTED")

    def test_cycle_in_removed_target_branch_is_still_rejected(self):
        target = {"remove": {}}
        target["remove"]["self"] = target["remove"]
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch(target, {"remove": None}), "JSONCAGE_CYCLE_DETECTED")

    def test_merge_depth_limit_enforced_for_nested_patch_objects(self):
        patch = {"a": {"b": {"c": 1}}}
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, patch, max_depth=2), "JSONCAGE_MAX_DEPTH")
        self.assertEqual(apply_safe_merge_patch({}, patch, max_depth=3), patch)

    def test_merge_key_cap_enforced_for_patch_object(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"a": 1, "b": 2}, max_keys=1), "JSONCAGE_MAX_KEYS")

    def test_merge_key_cap_enforced_for_target_object(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"a": 1, "b": 2}, {}, max_keys=1), "JSONCAGE_MAX_KEYS")

    def test_merge_key_cap_enforced_for_key_union(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"a": 1, "b": 2}, {"b": 3, "c": 4}, max_keys=2), "JSONCAGE_MAX_KEYS")

    def test_merge_array_length_cap_enforced(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"x": [1, 2]}, max_array_length=1), "JSONCAGE_MAX_ARRAY_LENGTH")

    def test_merge_string_length_cap_enforced(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({}, {"x": "abcd"}, max_string_length=3), "JSONCAGE_MAX_STRING_LENGTH")

    def test_merge_node_cap_enforced(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"a": 1, "b": 2}, {}, max_nodes=2), "JSONCAGE_MAX_NODES")

    def test_input_node_cap_applies_even_when_patch_removes_branch(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"a": 1, "b": 2}, {"a": None, "b": None}, max_nodes=2), "JSONCAGE_MAX_NODES")

    def test_unsupported_value_in_removed_target_branch_rejected(self):
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch({"remove": object()}, {"remove": None}), "JSONCAGE_UNSUPPORTED_VALUE")

    def test_deep_removed_target_branch_rejected_by_input_depth_cap(self):
        target = {"remove": {"nested": {"value": 1}}}
        assert_jsoncage_error(self, lambda: apply_safe_merge_patch(target, {"remove": None}, max_depth=2), "JSONCAGE_MAX_DEPTH")

    def test_merge_output_nodes_accept_exact_boundary(self):
        self.assertEqual(apply_safe_merge_patch({"a": 1, "b": 2}, {}, max_nodes=3), {"a": 1, "b": 2})

    def test_twenty_thousand_deep_merge_patch_uses_iterative_stack(self):
        depth = 20000
        patch = 1
        for _ in range(depth):
            patch = {"a": patch}
        result = apply_safe_merge_patch({}, patch, max_depth=depth, max_nodes=depth + 2)
        self.assertIs(type(result), dict)

    def test_divergent_twenty_thousand_deep_target_and_patch_do_not_recurse(self):
        depth = 20000
        target = 1
        patch = {"b": 2}
        for _ in range(depth):
            target = {"a": target}
            patch = {"a": patch}
        result = apply_safe_merge_patch(target, patch, max_depth=depth + 1, max_nodes=(depth + 1) * 2)
        self.assertIs(type(result), dict)


if __name__ == "__main__":
    unittest.main()
