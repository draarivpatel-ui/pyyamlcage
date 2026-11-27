"""Shared standard-library unittest helpers."""

from __future__ import annotations

import unittest

from pyyamlcage import YamlCageError


def assert_yamlcage_error(case: unittest.TestCase, func, code: str) -> YamlCageError:
    with case.assertRaises(YamlCageError) as raised:
        func()
    case.assertEqual(raised.exception.code, code)
    return raised.exception


def codes_from(report):
    return [finding.code for finding in report.findings]


def nested_flow(depth: int, leaf: str = "1") -> str:
    return "[" * depth + leaf + "]" * depth


def add_generated_test(cls, name: str, test_func) -> None:
    setattr(cls, "test_" + name, test_func)
