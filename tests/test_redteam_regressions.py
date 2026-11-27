"""Regression tests for the independent pre-launch red-team audit."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

from pyyamlcage import audit_yaml, create_yaml_cage, parse_safe_yaml, parse_safe_yaml_bytes, stringify_safe_yaml
from pyyamlcage.parser import _bytes_length

from helpers import assert_yamlcage_error


ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def run_cli(args, input_bytes=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC)
    return subprocess.run(
        [sys.executable, "-m", "pyyamlcage"] + list(args),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(ROOT),
        env=env,
        timeout=10,
    )


class LyingBytearray(bytearray):
    def __len__(self):
        return 1


class TestByteInputRedTeam(unittest.TestCase):
    def test_bytearray_length_uses_buffer_nbytes_not_overridden_len(self):
        data = LyingBytearray(b"a" * 32)
        self.assertEqual(_bytes_length(data), 32)
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(data, {"max_bytes": 4}), "YAMLCAGE_MAX_BYTES")


class TestNonfiniteAndUnicodeRedTeam(unittest.TestCase):
    def test_bare_nonfinite_spellings_rejected_by_default(self):
        for raw in ("NaN", "nAn", "nan", "Infinity", "infinity", "Inf", "inf", "+Inf", "-Inf", "+Infinity", "-Infinity"):
            assert_yamlcage_error(self, lambda raw=raw: parse_safe_yaml("value: " + raw + "\n"), "YAMLCAGE_NON_FINITE_NUMBER")

    def test_bare_nonfinite_spellings_are_explicit_numbers_only_when_opted_in(self):
        self.assertTrue(math.isnan(parse_safe_yaml("value: nAn\n", {"allow_non_finite": True})["value"]))
        self.assertEqual(parse_safe_yaml("value: Infinity\n", {"allow_non_finite": True})["value"], float("inf"))
        self.assertEqual(parse_safe_yaml("value: -Inf\n", {"allow_non_finite": True})["value"], float("-inf"))

    def test_escaped_dangerous_control_characters_rejected(self):
        for escape in ("\\0", "\\a", "\\b", "\\f", "\\v", "\\e", "\\x01", "\\x1b", "\\u007f", "\\u0085"):
            err = assert_yamlcage_error(self, lambda escape=escape: parse_safe_yaml('value: "' + escape + '"\n'), "YAMLCAGE_CONTROL_CHARACTER")
            self.assertIsInstance(err.line, int)

    def test_whitespace_escapes_remain_supported(self):
        value = parse_safe_yaml('value: "a\\nb\\tc\\rd"\n')["value"]
        self.assertEqual(value, "a\nb\tc\rd")

    def test_raw_bidirectional_controls_rejected(self):
        for codepoint in (0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
            character = chr(codepoint)
            assert_yamlcage_error(self, lambda character=character: parse_safe_yaml("value: x" + character + "y\n"), "YAMLCAGE_CONTROL_CHARACTER")

    def test_escaped_bidirectional_controls_rejected(self):
        for escape in ("\\u061c", "\\u200e", "\\u200f", "\\u202a", "\\u202e", "\\u2066", "\\u2069"):
            assert_yamlcage_error(self, lambda escape=escape: parse_safe_yaml('value: "x' + escape + 'y"\n'), "YAMLCAGE_CONTROL_CHARACTER")

    def test_escaped_unicode_noncharacters_rejected(self):
        for escape in ("\\ufdd0", "\\ufffe", "\\uffff", "\\U0001fffe", "\\U0002ffff"):
            assert_yamlcage_error(self, lambda escape=escape: parse_safe_yaml('value: "' + escape + '"\n'), "YAMLCAGE_INVALID_INPUT")

    def test_serializer_rejects_dangerous_unicode_instead_of_emitting_unreadable_output(self):
        for character in ("\x00", "\x1b", "\x7f", "\x85", "\u061c", "\u202e", "\u2066", chr(0xFDD0), chr(0x1FFFE)):
            with self.assertRaises(Exception) as raised:
                stringify_safe_yaml({"value": "x" + character + "y"})
            self.assertIn(getattr(raised.exception, "code", ""), ("YAMLCAGE_CONTROL_CHARACTER", "YAMLCAGE_INVALID_INPUT"))


class TestSerializerRedTeam(unittest.TestCase):
    def roundtrip(self, value):
        return parse_safe_yaml(stringify_safe_yaml(value))

    def test_structural_strings_roundtrip(self):
        for value in ("x:", "key:", "...", "....", "...x", "<<", "="):
            self.assertEqual(self.roundtrip(value), value)
            self.assertEqual(self.roundtrip({"key": value}), {"key": value})

    def test_merge_key_and_value_key_strings_roundtrip(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"<<": 1}), "YAMLCAGE_MERGE_KEY_FORBIDDEN")
        self.assertEqual(self.roundtrip({"=": 1}), {"=": 1})
        self.assertEqual(self.roundtrip({"x:": 1}), {"x:": 1})
        self.assertEqual(self.roundtrip({"...": 1}), {"...": 1})

    def test_yaml11_differential_strings_are_quoted(self):
        values = (
            "0X10", "0O10", "0B101", "1_", "1__", "1_0_", "+1_", "1:2.5", "1:2:3.4",
            "2024-01-01", "2024-01-01 00:00:00", "2024-01-01T00:00:00Z",
            "Inf", "inf", "+inf", "-inf", "Infinity", "+Infinity", "-Infinity",
        )
        for value in values:
            output = stringify_safe_yaml({"value": value})
            self.assertIn('value: "', output, value)
            self.assertEqual(parse_safe_yaml(output), {"value": value})

    def test_line_separator_and_paragraph_separator_are_always_escaped(self):
        for character, escape in (("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
            value = "x" + character + "y"
            output = stringify_safe_yaml({"value": value})
            self.assertIn(escape, output)
            self.assertNotIn(character, output)
            self.assertEqual(parse_safe_yaml(output), {"value": value})

    def test_serializer_enforces_string_and_key_limits(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"value": "x" * 5}, {"max_string_length": 4}), "YAMLCAGE_MAX_STRING_LENGTH")
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"abcde": 1}, {"max_key_length": 4}), "YAMLCAGE_MAX_KEY_LENGTH")

    def test_serializer_enforces_collection_and_node_limits(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"a": 1, "b": 2}, {"max_keys": 1}), "YAMLCAGE_MAX_KEYS")
        assert_yamlcage_error(self, lambda: stringify_safe_yaml([1, 2], {"max_sequence_length": 1}), "YAMLCAGE_MAX_SEQUENCE_LENGTH")
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"a": 1}, {"max_nodes": 1}), "YAMLCAGE_MAX_NODES")
        assert_yamlcage_error(self, lambda: stringify_safe_yaml([[[1]]], {"max_depth": 2}), "YAMLCAGE_MAX_DEPTH")

    def test_serializer_enforces_number_digit_and_safe_integer_limits(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(12345, {"max_number_digits": 4}), "YAMLCAGE_MAX_NUMBER_DIGITS")
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(9007199254740992, {"reject_unsafe_integers": True}), "YAMLCAGE_UNSAFE_INTEGER")
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(1e20, {"reject_unsafe_integers": True}), "YAMLCAGE_UNSAFE_INTEGER")


class TestImmutabilityRedTeam(unittest.TestCase):
    def test_cage_object_setattr_cannot_unlock_or_replace_options(self):
        cage = create_yaml_cage({"max_depth": 4})
        with self.assertRaises(AttributeError):
            object.__setattr__(cage, "_frozen", False)
        with self.assertRaises(AttributeError):
            object.__setattr__(cage, "options", {"max_depth": 999})
        self.assertEqual(cage.options["max_depth"], 4)

    def test_audit_result_objects_resist_object_setattr(self):
        report = audit_yaml("a: 1\na: 2\n")
        with self.assertRaises(AttributeError):
            object.__setattr__(report, "safe", True)
        with self.assertRaises(AttributeError):
            object.__setattr__(report.stats, "bytes", 0)
        with self.assertRaises(AttributeError):
            object.__setattr__(report.findings[0], "code", "BENIGN")
        self.assertFalse(report.safe)
        self.assertNotEqual(report.stats.bytes, 0)
        self.assertEqual(report.findings[0].code, "YAMLCAGE_DUPLICATE_KEY")


class TestCliAndPerformanceRedTeam(unittest.TestCase):
    def test_huge_numeric_flag_is_a_clean_usage_error(self):
        result = run_cli(["check", "-", "--max-bytes", "9" * 5000], b"")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertIn(b"--max-bytes", result.stderr)

    def test_stdin_read_is_capped_within_one_byte_of_limit(self):
        result = run_cli(["check", "-", "--json", "--max-bytes", "5"], b"a: 1\n" + b"x" * 1000)
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        finding = payload["findings"][0]
        self.assertEqual(finding["code"], "YAMLCAGE_MAX_BYTES")
        self.assertLessEqual(finding["actual"], 6)

    def test_folded_block_scalar_processing_is_not_quadratic(self):
        count = 200000
        source = "value: >\n" + ("  a\n" * count)
        started = time.monotonic()
        value = parse_safe_yaml(source, {"max_string_length": count * 2 + 100})["value"]
        elapsed = time.monotonic() - started
        self.assertEqual(value.count("a"), count)
        self.assertLess(elapsed, 2.0)


if __name__ == "__main__":
    unittest.main()
