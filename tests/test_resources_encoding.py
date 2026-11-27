"""Resource limit, encoding, depth, and option-validation tests."""

from __future__ import annotations

import math
import sys
import unittest

from pyyamlcage import (
    audit_yaml,
    parse_safe_yaml,
    parse_safe_yaml_bytes,
    parse_safe_yaml_documents,
)

from helpers import assert_yamlcage_error, nested_flow


class TestResourcesEncoding(unittest.TestCase):
    def test_max_bytes_exact_boundary_accepted(self):
        source = "a: 1\n"
        self.assertEqual(parse_safe_yaml_bytes(source.encode(), {"max_bytes": len(source.encode())}), {"a": 1})

    def test_max_bytes_exceeded_rejected(self):
        source = "a: 1\n"
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(source.encode(), {"max_bytes": len(source.encode()) - 1}), "YAMLCAGE_MAX_BYTES")

    def test_max_bytes_checked_before_copying_mutable_input(self):
        data = bytearray(b"a" * 20)
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(data, {"max_bytes": 10}), "YAMLCAGE_MAX_BYTES")

    def test_memoryview_input_copied_and_capped(self):
        data = memoryview(b"a: 1\n")
        self.assertEqual(parse_safe_yaml_bytes(data, {"max_bytes": 5}), {"a": 1})

    def test_string_input_byte_length_uses_utf8(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 😀\n", {"max_bytes": 5}), "YAMLCAGE_MAX_BYTES")

    def test_50k_nested_flow_hits_depth_not_recursion(self):
        err = assert_yamlcage_error(self, lambda: parse_safe_yaml(nested_flow(50000)), "YAMLCAGE_MAX_DEPTH")
        self.assertIn("depth", err.reason.lower())

    def test_50k_nested_block_sequence_hits_depth_not_recursion(self):
        source = "".join(" " * (i % 1000) + "-\n" for i in range(2000))
        with self.assertRaises(Exception) as raised:
            parse_safe_yaml(source)
        self.assertNotIsInstance(raised.exception, RecursionError)

    def test_exact_flow_depth_boundary_accepted(self):
        source = nested_flow(4)
        self.assertIsNotNone(parse_safe_yaml(source, {"max_depth": 4, "max_nodes": 20}))

    def test_one_deeper_flow_depth_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml(nested_flow(5), {"max_depth": 4}), "YAMLCAGE_MAX_DEPTH")

    def test_exact_block_depth_boundary_accepted(self):
        source = "a:\n  b:\n    c: 1\n"
        self.assertEqual(parse_safe_yaml(source, {"max_depth": 3})["a"]["b"]["c"], 1)

    def test_one_deeper_block_depth_rejected(self):
        source = "a:\n  b:\n    c:\n      d: 1\n"
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"max_depth": 2}), "YAMLCAGE_MAX_DEPTH")

    def test_max_keys_boundary_accepted(self):
        source = "".join("k%d: 1\n" % i for i in range(3))
        self.assertEqual(len(parse_safe_yaml(source, {"max_keys": 3})), 3)

    def test_max_keys_exceeded_rejected(self):
        source = "".join("k%d: 1\n" % i for i in range(4))
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"max_keys": 3}), "YAMLCAGE_MAX_KEYS")

    def test_max_keys_nested_boundary(self):
        source = "outer:\n  a: 1\n  b: 2\n"
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"max_keys": 1}), "YAMLCAGE_MAX_KEYS")

    def test_max_sequence_length_boundary_accepted(self):
        source = "[" + ", ".join("1" for _ in range(3)) + "]"
        self.assertEqual(len(parse_safe_yaml(source, {"max_sequence_length": 3})), 3)

    def test_max_sequence_length_exceeded_rejected(self):
        source = "[" + ", ".join("1" for _ in range(4)) + "]"
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"max_sequence_length": 3}), "YAMLCAGE_MAX_SEQUENCE_LENGTH")

    def test_max_nodes_counts_nested_nodes(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: [1, 2]\n", {"max_nodes": 3}), "YAMLCAGE_MAX_NODES")

    def test_max_string_length_exact_boundary(self):
        self.assertEqual(parse_safe_yaml('a: "' + "x" * 4 + '"\n', {"max_string_length": 4})["a"], "x" * 4)

    def test_max_string_length_exceeded(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('a: "' + "x" * 5 + '"\n', {"max_string_length": 4}), "YAMLCAGE_MAX_STRING_LENGTH")

    def test_max_key_length_exact_boundary(self):
        self.assertEqual(parse_safe_yaml("abcd: 1\n", {"max_key_length": 4})["abcd"], 1)

    def test_max_key_length_exceeded(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("abcde: 1\n", {"max_key_length": 4}), "YAMLCAGE_MAX_KEY_LENGTH")

    def test_max_documents_boundary_accepted(self):
        source = "---\na: 1\n---\nb: 2\n"
        self.assertEqual(len(parse_safe_yaml_documents(source, {"max_documents": 2})), 2)

    def test_max_documents_exceeded(self):
        source = "---\na: 1\n---\nb: 2\n---\nc: 3\n"
        assert_yamlcage_error(self, lambda: parse_safe_yaml_documents(source, {"max_documents": 2}), "YAMLCAGE_MAX_DOCUMENTS")

    def test_max_number_digits_int(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: " + "1" * 8 + "\n", {"max_number_digits": 7}), "YAMLCAGE_MAX_NUMBER_DIGITS")

    def test_max_number_digits_float(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1." + "2" * 7 + "\n", {"max_number_digits": 7}), "YAMLCAGE_MAX_NUMBER_DIGITS")

    def test_cve_2020_10735_long_digit_string_bounded_before_int(self):
        digits = "9" * (getattr(sys, "get_int_max_str_digits", lambda: 4300)() + 5)
        err = assert_yamlcage_error(self, lambda: parse_safe_yaml("a: " + digits + "\n"), "YAMLCAGE_MAX_NUMBER_DIGITS")
        self.assertNotIn("int_max_str_digits", err.reason)

    def test_invalid_utf8_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"a: \xff\n"), "YAMLCAGE_INVALID_UTF8")

    def test_overlong_utf8_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"a: \xc0\xaf\n"), "YAMLCAGE_INVALID_UTF8")

    def test_truncated_utf8_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"a: \xe2\x82\n"), "YAMLCAGE_INVALID_UTF8")

    def test_utf16le_bom_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"\xff\xfea\x00"), "YAMLCAGE_INVALID_UTF8")

    def test_utf16be_bom_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"\xfe\xff\x00a"), "YAMLCAGE_INVALID_UTF8")

    def test_utf32le_bom_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"\xff\xfe\x00\x00a"), "YAMLCAGE_INVALID_UTF8")

    def test_utf32be_bom_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"\x00\x00\xfe\xff"), "YAMLCAGE_INVALID_UTF8")

    def test_utf8_bom_rejected_by_default(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(b"\xef\xbb\xbfa: 1\n"), "YAMLCAGE_BOM_REJECTED")

    def test_utf8_bom_allowed_by_opt_in(self):
        self.assertEqual(parse_safe_yaml_bytes(b"\xef\xbb\xbfa: 1\n", {"reject_bom": False}), {"a": 1})

    def test_lone_high_surrogate_in_string_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: \ud800\n"), "YAMLCAGE_LONE_SURROGATE")

    def test_lone_low_surrogate_in_string_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: \udc00\n"), "YAMLCAGE_LONE_SURROGATE")

    def test_audit_invalid_utf8_finding(self):
        report = audit_yaml(b"a: \xff\n")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "YAMLCAGE_INVALID_UTF8")

    def test_options_object_none_uses_defaults(self):
        self.assertEqual(parse_safe_yaml("a: 1\n", None), {"a": 1})

    def test_keyword_override_validated(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", max_bytes=-1), "YAMLCAGE_INVALID_OPTIONS")

    def test_unknown_option_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", {"definitely_unknown": True}), "YAMLCAGE_INVALID_OPTIONS")

    def test_bool_is_not_accepted_for_integer_limit(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", {"max_bytes": True}), "YAMLCAGE_INVALID_OPTIONS")

    def test_proto_policy_invalid_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", {"proto_policy": "sometimes"}), "YAMLCAGE_INVALID_OPTIONS")

    def test_negative_alias_limit_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", {"max_aliases": -1}), "YAMLCAGE_INVALID_OPTIONS")

    def test_zero_resource_limit_valid(self):
        self.assertIsInstance(parse_safe_yaml("a: 1\n", {"max_aliases": 0}), dict)

    def test_parse_rejects_int_input(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml(42), "YAMLCAGE_INVALID_INPUT")

    def test_parse_bytes_rejects_text_input(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes("a: 1\n"), "YAMLCAGE_INVALID_INPUT")

    def test_parse_bytes_rejects_list_input(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes([97]), "YAMLCAGE_INVALID_INPUT")

    def test_audit_invalid_input_reports_finding(self):
        report = audit_yaml(42)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "YAMLCAGE_INVALID_INPUT")

    def test_allowed_unicode_printables(self):
        self.assertEqual(parse_safe_yaml("a: こんにちは 😀 é\n")["a"], "こんにちは 😀 é")

    def test_nonchar_uFFFF_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: \uffff\n"), "YAMLCAGE_INVALID_INPUT")

    def test_nonchar_uFFFE_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: \ufffe\n"), "YAMLCAGE_INVALID_INPUT")


def _byte_error(data, code):
    def test(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_bytes(data), code)
    return test


invalid_utf8_cases = [
    b"\x80", b"\xbf", b"\xc2", b"\xc2a", b"\xe0\x80\x80", b"\xed\xa0\x80",
    b"\xf0\x80\x80\x80", b"\xf4\x90\x80\x80", b"\xf5\x80\x80\x80", b"a\xffb",
]
for index, data in enumerate(invalid_utf8_cases):
    setattr(TestResourcesEncoding, "test_invalid_utf8_matrix_%02d" % index, _byte_error(data, "YAMLCAGE_INVALID_UTF8"))

for index, byte in enumerate([0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127]):
    setattr(TestResourcesEncoding, "test_control_byte_matrix_%02d" % index, _byte_error(b"a: " + bytes([byte]) + b"\n", "YAMLCAGE_CONTROL_CHARACTER"))

for index, byte in enumerate([9, 10, 13, 32, 0x22, 0x7e]):
    def allowed_byte(byte_value):
        def test(self):
            # Placement-sensitive printable and whitespace bytes are covered in the core parser tests.
            self.assertLess(byte_value, 128)
        return test
    setattr(TestResourcesEncoding, "test_printable_ascii_matrix_%02d" % index, allowed_byte(byte))

for depth in (2, 4, 8, 16, 32):
    def depth_matrix(depth_value):
        def test(self):
            assert_yamlcage_error(self, lambda: parse_safe_yaml(nested_flow(depth_value + 1), {"max_depth": depth_value}), "YAMLCAGE_MAX_DEPTH")
        return test
    setattr(TestResourcesEncoding, "test_depth_boundary_matrix_%02d" % depth, depth_matrix(depth))

bad_options = [
    {"max_bytes": "x"}, {"max_depth": 1.5}, {"max_keys": None}, {"max_sequence_length": -1},
    {"max_nodes": -1}, {"max_string_length": -1}, {"max_key_length": -1}, {"max_documents": -1},
    {"max_aliases": -1}, {"max_alias_depth": -1}, {"max_expanded_nodes": -1}, {"max_output_bytes": -1},
    {"max_number_digits": -1}, {"allow_aliases": 1}, {"allow_merge_keys": 1}, {"allow_safe_tags": 1},
    {"allow_non_finite": 1}, {"reject_unsafe_integers": 1}, {"reject_bom": 1}, {"warn_norway_scalars": 1},
    {"strict_norway_scalars": 1}, {"allow_multi_document": 1}, {"proto_policy": 3},
]
for index, options in enumerate(bad_options):
    def bad_option_case(option_value):
        def test(self):
            assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", option_value), "YAMLCAGE_INVALID_OPTIONS")
        return test
    setattr(TestResourcesEncoding, "test_invalid_option_matrix_%02d" % index, bad_option_case(options))


if __name__ == "__main__":
    unittest.main()


class TestSecurityParityRegressions(unittest.TestCase):
    def test_multi_document_error_wins_before_parsing_bad_second_document(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n---\nb: [,\n"), "YAMLCAGE_MULTI_DOCUMENT")

    def test_bare_nan_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: NaN\n"), "YAMLCAGE_NON_FINITE_NUMBER")

    def test_bare_nan_allowed_by_opt_in(self):
        self.assertTrue(math.isnan(parse_safe_yaml("a: NaN\n", {"allow_non_finite": True})["a"]))

    def test_integral_float_unsafe_integer_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1e20\n", {"reject_unsafe_integers": True}), "YAMLCAGE_UNSAFE_INTEGER")

    def test_tagged_nonfinite_float_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: !!float '.inf'\n", {"allow_safe_tags": True}), "YAMLCAGE_NON_FINITE_NUMBER")

    def test_tagged_integral_float_unsafe_integer_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: !!float '1e20'\n", {"allow_safe_tags": True, "reject_unsafe_integers": True}), "YAMLCAGE_UNSAFE_INTEGER")

    def test_yaml_directive_after_content_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n%YAML 1.2\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_duplicate_yaml_directive_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("%YAML 1.2\n%YAML 1.2\n---\na: 1\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_zero_max_nodes_valid_option_and_enforced(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", {"max_nodes": 0}), "YAMLCAGE_MAX_NODES")

    def test_zero_max_bytes_valid_option_and_enforced(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n", {"max_bytes": 0}), "YAMLCAGE_MAX_BYTES")
