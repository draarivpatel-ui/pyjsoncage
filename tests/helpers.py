"""Shared standard-library unittest helpers."""

from __future__ import annotations

import json
import unittest

from pyjsoncage import JsonCageError


def assert_jsoncage_error(case: unittest.TestCase, func, code: str) -> JsonCageError:
    with case.assertRaises(JsonCageError) as raised:
        func()
    case.assertEqual(raised.exception.code, code)
    return raised.exception


def codes_from(report):
    return [finding.code for finding in report.findings]


def nested_array(depth: int, leaf: str = "0") -> str:
    return "[" * depth + leaf + "]" * depth


def nested_object(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


def object_with_keys(count: int) -> str:
    return "{" + ",".join(json.dumps("k" + str(index)) + ":" + str(index) for index in range(count)) + "}"


def array_with_items(count: int) -> str:
    return "[" + ",".join("0" for _ in range(count)) + "]"


def escaped_key(key: str) -> str:
    return "".join("\\u" + format(ord(character), "04x") for character in key)


def add_generated_test(cls, name: str, test_func) -> None:
    setattr(cls, "test_" + name, test_func)
