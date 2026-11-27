"""Audit-result and safe canonical serializer tests."""

from __future__ import annotations

import math
import unittest

from pyyamlcage import (
    YamlCage,
    YamlCageError,
    audit_yaml,
    create_yaml_cage,
    parse_safe_yaml,
    stringify_safe_yaml,
)

from helpers import assert_yamlcage_error


class TestAuditAndCage(unittest.TestCase):
    def test_audit_safe_simple_document(self):
        report = audit_yaml("a: 1\n")
        self.assertTrue(report.safe)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.stats.parsed_documents, 1)

    def test_audit_returns_tuple_of_findings(self):
        report = audit_yaml("a: 1\na: 2\n")
        self.assertIsInstance(report.findings, tuple)

    def test_audit_stats_bytes_count_utf8(self):
        self.assertEqual(audit_yaml("a: 😀\n").stats.bytes, len("a: 😀\n".encode("utf-8")))

    def test_audit_warning_still_safe(self):
        report = audit_yaml("country: NO\n")
        self.assertTrue(report.safe)
        self.assertEqual(report.stats.warnings, 1)

    def test_strict_norway_warning_escalates_to_error(self):
        report = audit_yaml("country: NO\n", {"strict_norway_scalars": True})
        self.assertFalse(report.safe)

    def test_audit_multi_document_allowed_in_stream_context(self):
        report = audit_yaml("---\na: 1\n---\nb: 2\n", {"allow_multi_document": True})
        self.assertTrue(report.safe)
        self.assertEqual(report.stats.parsed_documents, 2)

    def test_audit_multi_document_forbidden_by_default(self):
        report = audit_yaml("---\na: 1\n---\nb: 2\n")
        self.assertFalse(report.safe)
        self.assertTrue(any(f.code == "YAMLCAGE_MULTI_DOCUMENT" for f in report.findings))

    def test_audit_scanning_does_not_require_anchor_definitions(self):
        report = audit_yaml("copy: *missing\n", {"allow_aliases": True})
        self.assertFalse(report.safe)
        self.assertTrue(any(f.code == "YAMLCAGE_UNDEFINED_ALIAS" for f in report.findings))

    def test_audit_finding_to_dict(self):
        data = audit_yaml("a: 1\na: 2\n").findings[0].to_dict()
        self.assertEqual(data["code"], "YAMLCAGE_DUPLICATE_KEY")
        self.assertIn("message", data)
        self.assertIn("line", data)

    def test_audit_result_to_dict_stats_keys(self):
        stats = audit_yaml("a: 1\n").to_dict()["stats"]
        for key in ("bytes", "documents", "nodes", "maxDepth", "aliases", "expandedNodes", "warnings", "parsedDocuments"):
            self.assertIn(key, stats)

    def test_cage_parse_method(self):
        cage = create_yaml_cage({"max_depth": 8})
        self.assertIsInstance(cage, YamlCage)
        self.assertEqual(cage.parse("a: 1\n"), {"a": 1})

    def test_cage_parse_bytes_method(self):
        self.assertEqual(create_yaml_cage().parse_bytes(b"a: 1\n"), {"a": 1})

    def test_cage_parse_documents_method(self):
        self.assertEqual(create_yaml_cage().parse_documents("---\na: 1\n"), [{"a": 1}])

    def test_cage_audit_method(self):
        self.assertTrue(create_yaml_cage().audit("a: 1\n").safe)

    def test_cage_stringify_method(self):
        self.assertIn("a: 1\n", create_yaml_cage().stringify({"a": 1}))

    def test_cage_per_call_overrides(self):
        cage = create_yaml_cage()
        assert_yamlcage_error(self, lambda: cage.parse("x: [[[[[1]]]]]", max_depth=4), "YAMLCAGE_MAX_DEPTH")

    def test_cage_invalid_initial_options_rejected(self):
        assert_yamlcage_error(self, lambda: create_yaml_cage({"max_depth": -1}), "YAMLCAGE_INVALID_OPTIONS")

    def test_cage_invalid_per_call_options_rejected(self):
        cage = create_yaml_cage()
        assert_yamlcage_error(self, lambda: cage.parse("a: 1\n", {"unknown": True}), "YAMLCAGE_INVALID_OPTIONS")


    def test_nonfinite_keyword_strings_roundtrip_quoted(self):
        for value in ("NaN", "nan", "NAN", "Infinity", "+Infinity", "-Infinity", ".nAn", ".iNf"):
            output = stringify_safe_yaml({"value": value})
            self.assertIn('value: "', output)
            self.assertEqual(parse_safe_yaml(output), {"value": value})

    def test_yaml11_numeric_strings_roundtrip_quoted(self):
        for value in ("1:20", "12:34:56", "0b1010", "1_000", "-2:30"):
            output = stringify_safe_yaml({"value": value})
            self.assertIn('value: "', output)
            self.assertEqual(parse_safe_yaml(output), {"value": value})

    def test_cage_instance_and_options_are_immutable(self):
        cage = create_yaml_cage({"max_depth": 4})
        with self.assertRaises(AttributeError):
            cage.options = {}
        with self.assertRaises(TypeError):
            cage.options["max_depth"] = 1

class TestSerializer(unittest.TestCase):
    def roundtrip(self, value, options=None):
        return parse_safe_yaml(stringify_safe_yaml(value, options), options)

    def test_mapping_serializes_scalars(self):
        text = stringify_safe_yaml({"none": None, "yes": True, "no": False, "int": 2, "float": 1.5, "text": "abc"})
        self.assertIn("none: null\n", text)
        self.assertIn("\"yes\": true\n", text)
        self.assertIn("\"no\": false\n", text)
        self.assertIn("int: 2\n", text)
        self.assertIn("float: 1.5\n", text)
        self.assertIn("text: abc\n", text)

    def test_mapping_roundtrip(self):
        value = {"a": [1, True, None, "text"], "nested": {"x": 2.5, "y": []}, "empty": {}}
        self.assertEqual(self.roundtrip(value), value)

    def test_sequence_roundtrip(self):
        value = [1, "two", [3], {"four": 4}, [], {}]
        self.assertEqual(self.roundtrip(value), value)

    def test_root_scalar_roundtrips(self):
        for value in (None, True, False, 3, 1.5, "plain", "NO"):
            self.assertEqual(self.roundtrip(value), value)

    def test_empty_containers_have_flow_form(self):
        self.assertEqual(stringify_safe_yaml({"a": [], "b": {}}), "a: []\nb: {}\n")

    def test_shared_noncyclic_container_serializes_by_duplication(self):
        shared = {"x": 1}
        text = stringify_safe_yaml({"first": shared, "second": shared})
        self.assertEqual(parse_safe_yaml(text), {"first": {"x": 1}, "second": {"x": 1}})

    def test_direct_cycle_rejected(self):
        value = {}
        value["self"] = value
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(value), "YAMLCAGE_CYCLE_DETECTED")

    def test_list_cycle_rejected(self):
        value = []
        value.append(value)
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(value), "YAMLCAGE_CYCLE_DETECTED")

    def test_mutual_cycle_rejected(self):
        a = {"b": {}}
        b = {"a": a}
        a["b"] = b
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(a), "YAMLCAGE_CYCLE_DETECTED")

    def test_proto_key_rejected(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"__proto__": 1}), "YAMLCAGE_PROTOTYPE_KEY")

    def test_constructor_key_rejected(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"constructor": 1}), "YAMLCAGE_PROTOTYPE_KEY")

    def test_prototype_key_rejected(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"prototype": 1}), "YAMLCAGE_PROTOTYPE_KEY")

    def test_nonstring_key_rejected(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({1: "x"}), "YAMLCAGE_UNSUPPORTED_VALUE")

    def test_lone_surrogate_string_rejected(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml("x\ud800"), "YAMLCAGE_LONE_SURROGATE")

    def test_lone_surrogate_key_rejected(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"x\ud800": 1}), "YAMLCAGE_LONE_SURROGATE")

    def test_max_output_bytes_enforced(self):
        assert_yamlcage_error(self, lambda: stringify_safe_yaml({"a": "x" * 20}, {"max_output_bytes": 10}), "YAMLCAGE_MAX_OUTPUT_BYTES")

    def test_output_exact_boundary_accepted(self):
        output = stringify_safe_yaml({"a": 1})
        self.assertEqual(stringify_safe_yaml({"a": 1}, {"max_output_bytes": len(output.encode())}), output)

    def test_string_escapes_roundtrip(self):
        value = {"text": "quote \" backslash \\ newline\n tab\t carriage\r"}
        self.assertEqual(self.roundtrip(value), value)

    def test_dangerous_control_characters_rejected(self):
        value = {"text": "\x01\x07\x08\x0b\x0c\x1f\x7f"}
        assert_yamlcage_error(self, lambda: stringify_safe_yaml(value), "YAMLCAGE_CONTROL_CHARACTER")

    def test_unicode_roundtrip(self):
        value = {"text": "こんにちは 😀 é"}
        self.assertEqual(self.roundtrip(value), value)

    def test_key_needing_quotes_roundtrip(self):
        value = {"NO": 1, "010": 2, "two words": 3, "a: b": 4}
        self.assertEqual(self.roundtrip(value), value)


def _serial_roundtrip_case(value):
    def test(self):
        self.assertEqual(parse_safe_yaml(stringify_safe_yaml(value)), value)
    return test


scalar_cases = [None, True, False, 0, 1, -1, 42, 2**53 - 1, -2**53 + 1, 0.0, 1.5, -2.5, 1e100, "", "plain", "two words"]
for index, value in enumerate(scalar_cases):
    setattr(TestSerializer, "test_scalar_roundtrip_matrix_%02d" % index, _serial_roundtrip_case(value))

ambiguous = [
    "y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF",
    "true", "True", "TRUE", "false", "False", "FALSE", "null", "Null", "NULL", "~",
    "0", "010", "-010", "0x10", "0o10", "1e3", ".5", "1.", ".nan", ".inf", "-.inf",
]
for index, value in enumerate(ambiguous):
    setattr(TestSerializer, "test_ambiguous_string_roundtrip_%02d" % index, _serial_roundtrip_case({"value": value}))

quoting_required = [
    "", " leading", "trailing ", "- x", "? x", ": x", "# x", "&x", "*x", "!x", "|x", ">x", "'x", '"x', "%x", "@x", "`x",
    "a: b", "a # b", "a,b", "a[b", "a]b", "a{b", "a}b", "line\nbreak", "tab\tcharacter", "carriage\rreturn",
]
for index, value in enumerate(quoting_required):
    def quote_case(text_value):
        def test(self):
            output = stringify_safe_yaml({"value": text_value})
            value_line = output.splitlines()[0]
            self.assertIn('"', value_line)
            self.assertEqual(parse_safe_yaml(output), {"value": text_value})
        return test
    setattr(TestSerializer, "test_string_forces_quotes_%02d" % index, quote_case(value))

unsupported_values = [
    float("nan"), float("inf"), float("-inf"), b"bytes", bytearray(b"x"), (1, 2), {1, 2}, object(), type("X", (), {})(),
]
for index, value in enumerate(unsupported_values):
    def unsupported_case(item):
        def test(self):
            assert_yamlcage_error(self, lambda: stringify_safe_yaml(item), "YAMLCAGE_UNSUPPORTED_VALUE")
        return test
    setattr(TestSerializer, "test_unsupported_value_matrix_%02d" % index, unsupported_case(value))

unsupported_keys = [1, 1.5, True, False, None, (1,), b"x"]
for index, key in enumerate(unsupported_keys):
    def bad_key_case(key_value):
        def test(self):
            assert_yamlcage_error(self, lambda: stringify_safe_yaml({key_value: 1}), "YAMLCAGE_UNSUPPORTED_VALUE")
        return test
    setattr(TestSerializer, "test_unsupported_key_matrix_%02d" % index, bad_key_case(key))

for depth in (2, 4, 8, 12, 16, 24, 30):
    def deep_roundtrip(depth_value):
        def test(self):
            value = 1
            for _ in range(depth_value):
                value = [value]
            result = parse_safe_yaml(stringify_safe_yaml(value), {"max_depth": depth_value + 2, "max_nodes": depth_value * 3 + 10})
            self.assertEqual(result, value)
        return test
    setattr(TestSerializer, "test_deep_roundtrip_depth_%02d" % depth, deep_roundtrip(depth))

for index, value in enumerate([
    {"b": 1, "a": 2}, {"z": [3, 2, 1], "a": {"x": True}}, [[["x"]]], {"": "empty-key"},
    {"unicode-😀": "value"}, {"nested": {"empty-list": [], "empty-map": {}}},
]):
    setattr(TestSerializer, "test_structure_roundtrip_matrix_%02d" % index, _serial_roundtrip_case(value))


if __name__ == "__main__":
    unittest.main()
