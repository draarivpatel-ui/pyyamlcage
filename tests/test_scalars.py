"""YAML 1.2 Core Schema scalar, string, escape, and block scalar tests."""

from __future__ import annotations

import math
import unittest

from pyyamlcage import audit_yaml, parse_safe_yaml

from helpers import assert_yamlcage_error


class TestScalars(unittest.TestCase):
    def test_empty_mapping_value_is_null(self):
        self.assertIsNone(parse_safe_yaml("value:\n")["value"])

    def test_strict_norway_audit_mode_escalates(self):
        report = audit_yaml("value: NO\n", {"strict_norway_scalars": True})
        self.assertFalse(report.safe)
        self.assertTrue(any(f.code == "YAMLCAGE_NORWAY_AMBIGUITY_WARN" and f.severity == "error" for f in report.findings))

    def test_double_quoted_unicode_escape_astral(self):
        self.assertEqual(parse_safe_yaml('value: "\\U0001F600"\n')["value"], "😀")

    def test_double_quoted_surrogate_pair_escapes_combine(self):
        self.assertEqual(parse_safe_yaml('value: "\\uD83D\\uDE00"\n')["value"], "😀")

    def test_lone_high_surrogate_escape_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('value: "\\uD800"\n'), "YAMLCAGE_LONE_SURROGATE")

    def test_lone_low_surrogate_escape_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('value: "\\uDC00"\n'), "YAMLCAGE_LONE_SURROGATE")

    def test_literal_preserves_every_line_break(self):
        self.assertEqual(parse_safe_yaml("value: |\n  a\n  b\n  c\n")["value"], "a\nb\nc\n")

    def test_literal_strip_removes_final_break(self):
        self.assertEqual(parse_safe_yaml("value: |-\n  a\n\n")["value"], "a")

    def test_literal_keep_preserves_trailing_blank(self):
        self.assertEqual(parse_safe_yaml("value: |+\n  a\n\n")["value"], "a\n\n")

    def test_folded_scalar_folds_adjacent_lines(self):
        self.assertEqual(parse_safe_yaml("value: >\n  a\n  b\n")["value"], "a b\n")

    def test_folded_scalar_blank_line_creates_break(self):
        self.assertEqual(parse_safe_yaml("value: >\n  a\n\n  b\n")["value"], "a\n\nb\n")

    def test_folded_scalar_more_indented_line_preserved(self):
        self.assertEqual(parse_safe_yaml("value: >\n  a\n    code\n  b\n")["value"], "a\n  code\nb\n")

    def test_block_scalar_in_sequence(self):
        self.assertEqual(parse_safe_yaml("- |\n  text\n- next\n"), ["text\n", "next"])

    def test_block_scalar_does_not_swallow_dedented_key(self):
        self.assertEqual(parse_safe_yaml("a: |\n  text\nb: 2\n"), {"a": "text\n", "b": 2})


def _value_test(source, expected):
    def test(self):
        self.assertEqual(parse_safe_yaml("value: " + source + "\n")["value"], expected)
    return test


def _error_value_test(source, code, options=None):
    def test(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("value: " + source + "\n", options), code)
    return test


for word in ("true", "True", "TRUE"):
    setattr(TestScalars, "test_bool_true_" + word, _value_test(word, True))
for word in ("false", "False", "FALSE"):
    setattr(TestScalars, "test_bool_false_" + word, _value_test(word, False))
for word in ("null", "Null", "NULL", "~"):
    setattr(TestScalars, "test_null_" + word.replace("~", "tilde"), _value_test(word, None))

norway_words = ["y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF"]
for index, word in enumerate(norway_words):
    setattr(TestScalars, "test_norway_string_%02d" % index, _value_test(word, word))
    def audit_case(word_value):
        def test(self):
            report = audit_yaml("value: " + word_value + "\n")
            self.assertTrue(report.safe)
            warnings = [f for f in report.findings if f.code == "YAMLCAGE_NORWAY_AMBIGUITY_WARN"]
            self.assertEqual(len(warnings), 1)
            self.assertEqual(warnings[0].severity, "warning")
        return test
    setattr(TestScalars, "test_norway_audit_%02d" % index, audit_case(word))
for index, word in enumerate(norway_words[:10]):
    def quoted_case(word_value):
        def test(self):
            report = audit_yaml('value: "' + word_value + '"\n')
            self.assertFalse(any(f.code == "YAMLCAGE_NORWAY_AMBIGUITY_WARN" for f in report.findings))
        return test
    setattr(TestScalars, "test_quoted_norway_no_warning_%02d" % index, quoted_case(word))

integer_cases = [
    ("0", 0), ("1", 1), ("-1", -1), ("+1", 1), ("42", 42),
    ("010", 10), ("000", 0), ("-010", -10), ("+010", 10),
    ("9007199254740991", 9007199254740991), ("-9007199254740991", -9007199254740991),
    ("0x0", 0), ("0x10", 16), ("0xff", 255), ("0XFF", "0XFF"),
    ("-0x10", -16), ("+0x10", 16),
    ("0o0", 0), ("0o10", 8), ("0o755", 493), ("-0o10", -8), ("+0o10", 8),
]
for index, (source, expected) in enumerate(integer_cases):
    setattr(TestScalars, "test_integer_case_%02d" % index, _value_test(source, expected))

float_cases = [
    ("0.0", 0.0), ("1.0", 1.0), ("1.", 1.0), (".5", 0.5), ("-.5", -0.5),
    ("+2.5", 2.5), ("-2.5", -2.5), ("1e3", 1000.0), ("1E3", 1000.0),
    ("1e+3", 1000.0), ("1e-3", 0.001), ("1.25e2", 125.0), (".5e2", 50.0),
    ("1.e2", 100.0), ("-1e2", -100.0), ("+1e2", 100.0), ("0e-400", 0.0), ("0.0e-400", 0.0),
]
for index, (source, expected) in enumerate(float_cases):
    setattr(TestScalars, "test_float_case_%02d" % index, _value_test(source, expected))

numeric_strings = ["1_000", "1:20", ".5x", "0o8", "0x", "+", "-", "01a", "1e", "1e+", "..5", ".", "0b101", "1,000"]
for index, source in enumerate(numeric_strings):
    setattr(TestScalars, "test_numeric_looking_string_%02d" % index, _value_test(source, source))

for index, source in enumerate([".nan", ".NaN", ".NAN", ".inf", ".Inf", ".INF", "-.inf", "-.Inf", "-.INF", "+.inf"]):
    setattr(TestScalars, "test_nonfinite_rejected_%02d" % index, _error_value_test(source, "YAMLCAGE_NON_FINITE_NUMBER"))

for name, source, predicate in [
    ("positive_infinity", ".inf", lambda x: x == float("inf")),
    ("negative_infinity", "-.inf", lambda x: x == float("-inf")),
    ("nan", ".nan", math.isnan),
]:
    def nonfinite_allowed(source_value, predicate_value):
        def test(self):
            self.assertTrue(predicate_value(parse_safe_yaml("value: " + source_value + "\n", {"allow_non_finite": True})["value"]))
        return test
    setattr(TestScalars, "test_nonfinite_allowed_" + name, nonfinite_allowed(source, predicate))

for index, source in enumerate(["1e400", "-1e400", "9e999"]):
    setattr(TestScalars, "test_overflow_rejected_%02d" % index, _error_value_test(source, "YAMLCAGE_NON_FINITE_NUMBER"))
for index, source in enumerate(["1e-400", "-1e-400", "9e-999"]):
    setattr(TestScalars, "test_underflow_rejected_%02d" % index, _error_value_test(source, "YAMLCAGE_NON_FINITE_NUMBER"))
for index, source in enumerate(["9007199254740992", "-9007199254740992", "0x20000000000000"]):
    setattr(TestScalars, "test_unsafe_integer_rejected_%02d" % index, _error_value_test(source, "YAMLCAGE_UNSAFE_INTEGER", {"reject_unsafe_integers": True}))

single_cases = [
    ("''", ""), ("'plain'", "plain"), ("'it''s'", "it's"), ("'two words'", "two words"),
    ("'123'", "123"), ("'true'", "true"), ("'NO'", "NO"), ("'#hash'", "#hash"),
    ("'a: b'", "a: b"), ("'back\\slash'", "back\\slash"),
]
for index, (source, expected) in enumerate(single_cases):
    setattr(TestScalars, "test_single_quote_%02d" % index, _value_test(source, expected))

double_cases = [
    ("\\n", "\n"), ("\\t", "\t"), ("\\r", "\r"), ("\\\\", "\\"), ("\\\"", "\""),
    ("\\0", "\0"), ("\\a", "\x07"), ("\\b", "\b"), ("\\f", "\f"), ("\\v", "\v"),
    ("\\e", "\x1b"), ("\\s", " "), ("\\x41", "A"), ("\\u0041", "A"), ("\\U00000041", "A"),
]
for index, (escape, expected) in enumerate(double_cases):
    setattr(TestScalars, "test_double_escape_%02d" % index, _value_test('"' + escape + '"', expected))

for index, escape in enumerate(["\\q", "\\x1", "\\xzz", "\\u123", "\\U00110000"]):
    setattr(TestScalars, "test_invalid_escape_%02d" % index, _error_value_test('"' + escape + '"', "YAMLCAGE_SYNTAX_ERROR"))

for index, (indicator, body, expected) in enumerate([
    ("|", "x\ny\n", "x\ny\n"), ("|-", "x\ny\n", "x\ny"), ("|+", "x\ny\n", "x\ny\n"),
    (">", "x\ny\n", "x y\n"), (">-", "x\ny\n", "x y"), (">+", "x\ny\n", "x y\n"),
]):
    def block_case(ind, body_text, expected_text):
        def test(self):
            source = "value: " + ind + "\n" + "\n".join("  " + line for line in body_text.split("\n") if line) + "\n"
            self.assertEqual(parse_safe_yaml(source)["value"], expected_text)
        return test
    setattr(TestScalars, "test_block_scalar_basic_%02d" % index, block_case(indicator, body, expected))

for index, indicator in enumerate(["|", "|-", "|+", ">", ">-", ">+"]):
    def empty_block(ind):
        def test(self):
            self.assertEqual(parse_safe_yaml("value: " + ind + "\nnext: 1\n")["value"], "")
        return test
    setattr(TestScalars, "test_block_scalar_empty_%02d" % index, empty_block(indicator))

test_index = 0
for chomping in ("-", "+"):
    for digit in ("1", "2", "3"):
        for style in ("|", ">"):
            def explicit_case(style_value, chomping_value, digit_value):
                def test(self):
                    source = "value: " + style_value + chomping_value + digit_value + "\n" + " " * int(digit_value) + "x\nnext: 1\n"
                    self.assertIsInstance(parse_safe_yaml(source)["value"], str)
                return test
            setattr(TestScalars, "test_block_scalar_explicit_indent_%02d" % test_index, explicit_case(style, chomping, digit))
            test_index += 1

for index, indicator in enumerate(["|", ">"]):
    def hash_case(ind):
        def test(self):
            expected = "# not a comment\ntext\n" if ind == "|" else "# not a comment text\n"
            self.assertEqual(parse_safe_yaml("value: " + ind + "\n  # not a comment\n  text\n")["value"], expected)
        return test
    def indent_case(ind):
        def test(self):
            self.assertIn("  more", parse_safe_yaml("value: " + ind + "\n  base\n    more\n  base\n")["value"])
        return test
    setattr(TestScalars, "test_block_scalar_hash_%02d" % index, hash_case(indicator))
    setattr(TestScalars, "test_block_scalar_indent_%02d" % index, indent_case(indicator))


if __name__ == "__main__":
    unittest.main()
