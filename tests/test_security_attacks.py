"""Security regressions for tags, aliases, merge keys, prototypes, duplicates, and audits."""

from __future__ import annotations

import unittest

from pyyamlcage import audit_yaml, parse_safe_yaml

from helpers import assert_yamlcage_error, codes_from


class TestSecurityAttacks(unittest.TestCase):
    def test_python_object_apply_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('x: !!python/object/apply:os.system ["id"]\n'), "YAMLCAGE_UNSAFE_TAG")

    def test_python_object_new_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !!python/object/new:os._wrap_close {}\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_python_name_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !!python/name:os.system\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_python_module_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !!python/module:os\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_js_function_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !!js/function 'evil()'\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_binary_tag_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !!binary R0lG\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_custom_tag_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !custom value\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_verbatim_tag_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("x: !<tag:yaml.org,2002:str> value\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_tag_directive_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("%TAG !e! tag:example.com,2026:\n--- !e!x y\n"), "YAMLCAGE_UNSAFE_TAG")

    def test_python_apply_collection_tag_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('x: !!python/object/apply:os.system\n  - id\n'), "YAMLCAGE_UNSAFE_TAG")

    def test_audit_reports_unsafe_tag_without_throwing(self):
        report = audit_yaml("x: !custom y\n")
        self.assertFalse(report.safe)
        self.assertIn("YAMLCAGE_UNSAFE_TAG", codes_from(report))

    def test_audit_does_not_false_positive_tag_in_quoted_string(self):
        report = audit_yaml('x: "!!python/object/apply is text"\n')
        self.assertNotIn("YAMLCAGE_UNSAFE_TAG", codes_from(report))

    def test_audit_does_not_false_positive_tag_in_block_scalar(self):
        report = audit_yaml("x: |\n  !!python/object/apply text\n")
        self.assertNotIn("YAMLCAGE_UNSAFE_TAG", codes_from(report))

    def test_safe_tags_opt_in_parses_core_tags(self):
        self.assertEqual(parse_safe_yaml("a: !!str 123\nb: !!int '42'\nc: !!float '1.5'\nd: !!bool true\n", {"allow_safe_tags": True}), {
            "a": "123", "b": 42, "c": 1.5, "d": True,
        })

    def test_safe_tag_str_on_number(self):
        self.assertEqual(parse_safe_yaml("a: !!str 42\n", {"allow_safe_tags": True})["a"], "42")

    def test_safe_tag_null(self):
        self.assertIsNone(parse_safe_yaml("a: !!null null\n", {"allow_safe_tags": True})["a"])

    def test_safe_tag_type_mismatch_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: !!str [1]\n", {"allow_safe_tags": True}), "YAMLCAGE_TAG_TYPE_MISMATCH")

    def test_safe_tag_nonfinite_rejected_even_when_tagged(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: !!float .inf\n", {"allow_safe_tags": True}), "YAMLCAGE_NON_FINITE_NUMBER")

    def test_safe_tag_unsafe_integer_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: !!int 9007199254740992\n", {"allow_safe_tags": True, "reject_unsafe_integers": True}), "YAMLCAGE_UNSAFE_INTEGER")

    def test_anchor_and_alias_rejected_by_default(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("base: &x {a: 1}\ncopy: *x\n"), "YAMLCAGE_ANCHOR_FORBIDDEN")

    def test_alias_only_rejected_by_default(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("copy: *x\n"), "YAMLCAGE_ALIAS_FORBIDDEN")

    def test_billion_laughs_rejected_even_when_aliases_enabled(self):
        source = "a: &a ['x']\n" + "".join("n%d: &n%d [*n%d, *n%d]\n" % (i, i, i - 1, i - 1) for i in range(1, 8))
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"allow_aliases": True, "max_aliases": 100}), "YAMLCAGE_UNDEFINED_ALIAS")

    def test_real_nested_alias_expansion_bounded(self):
        source = "a: &a ['x']\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: [*c, *c]\n"
        value = parse_safe_yaml(source, {"allow_aliases": True, "max_aliases": 20, "max_expanded_nodes": 100})
        self.assertEqual(len(value["d"]), 2)

    def test_expanded_node_cap_stops_alias_bomb(self):
        source = "a: &a ['x']\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: [*c, *c, *c]\n"
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"allow_aliases": True, "max_aliases": 50, "max_expanded_nodes": 8}), "YAMLCAGE_MAX_EXPANDED_NODES")

    def test_alias_count_cap(self):
        source = "a: &x 1\nb: [*x, *x]\n"
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, {"allow_aliases": True, "max_aliases": 1}), "YAMLCAGE_MAX_ALIASES")

    def test_undefined_alias_rejected_when_enabled(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: *missing\n", {"allow_aliases": True}), "YAMLCAGE_UNDEFINED_ALIAS")

    def test_cyclic_alias_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: &x [*x]\n", {"allow_aliases": True}), "YAMLCAGE_ALIAS_CYCLE")

    def test_duplicate_anchor_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: &x 1\nb: &x 2\n", {"allow_aliases": True}), "YAMLCAGE_DUPLICATE_ANCHOR")

    def test_alias_simple_copy(self):
        self.assertEqual(parse_safe_yaml("base: &x {a: 1}\ncopy: *x\n", {"allow_aliases": True})["copy"], {"a": 1})

    def test_alias_expansion_does_not_mutate_source(self):
        value = parse_safe_yaml("base: &x {a: 1}\ncopy: *x\n", {"allow_aliases": True})
        value["copy"]["a"] = 99
        self.assertEqual(value["base"]["a"], 1)

    def test_merge_key_rejected_by_default(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("base: &x {a: 1}\nuse:\n  <<: *x\n", {"allow_aliases": True}), "YAMLCAGE_MERGE_KEY_FORBIDDEN")

    def test_merge_key_opt_in_expands_mapping(self):
        source = "base: &x\n  a: 1\n  b: 2\nuse:\n  <<: *x\n  b: 3\n"
        value = parse_safe_yaml(source, {"allow_aliases": True, "allow_merge_keys": True})
        self.assertEqual(value["use"], {"a": 1, "b": 3})

    def test_merge_key_sequence_opt_in(self):
        source = "a: &a {x: 1}\nb: &b {y: 2}\nuse:\n  <<: [*a, *b]\n"
        value = parse_safe_yaml(source, {"allow_aliases": True, "allow_merge_keys": True})
        self.assertEqual(value["use"], {"x": 1, "y": 2})

    def test_merge_key_non_mapping_rejected_when_enabled(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("use:\n  <<: scalar\n", {"allow_merge_keys": True}), "YAMLCAGE_MERGE_KEY_FORBIDDEN")

    def test_duplicate_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\na: 2\n"), "YAMLCAGE_DUPLICATE_KEY")

    def test_nested_duplicate_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("outer:\n  a: 1\n  a: 2\n"), "YAMLCAGE_DUPLICATE_KEY")

    def test_flow_duplicate_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: {x: 1, x: 2}\n"), "YAMLCAGE_DUPLICATE_KEY")

    def test_quoted_duplicate_smuggling_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('role: user\n"role": admin\n'), "YAMLCAGE_DUPLICATE_KEY")

    def test_single_quoted_duplicate_smuggling_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("role: user\n'role': admin\n"), "YAMLCAGE_DUPLICATE_KEY")

    def test_unicode_escape_duplicate_smuggling_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('role: user\n"r\\u006fle": admin\n'), "YAMLCAGE_DUPLICATE_KEY")

    def test_astral_key_duplicate_by_surrogate_pair_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('😀: first\n"\\uD83D\\uDE00": second\n'), "YAMLCAGE_DUPLICATE_KEY")

    def test_duplicate_error_position_is_precise(self):
        err = assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\na: 2\n"), "YAMLCAGE_DUPLICATE_KEY")
        self.assertEqual(err.line, 2)
        self.assertEqual(err.key, "a")

    def test_proto_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("__proto__: polluted\n"), "YAMLCAGE_PROTOTYPE_KEY")

    def test_constructor_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("constructor: polluted\n"), "YAMLCAGE_PROTOTYPE_KEY")

    def test_prototype_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("prototype: polluted\n"), "YAMLCAGE_PROTOTYPE_KEY")

    def test_quoted_proto_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('"__proto__": polluted\n'), "YAMLCAGE_PROTOTYPE_KEY")

    def test_escaped_proto_key_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('"__pro\\u0074o__": polluted\n'), "YAMLCAGE_PROTOTYPE_KEY")

    def test_proto_strip_policy_removes_key(self):
        self.assertEqual(parse_safe_yaml("__proto__: polluted\nsafe: 1\n", {"proto_policy": "strip"}), {"safe": 1})

    def test_proto_allow_policy_keeps_key(self):
        self.assertEqual(parse_safe_yaml("__proto__: polluted\n", {"proto_policy": "allow"}), {"__proto__": "polluted"})

    def test_proto_suffix_allowed(self):
        self.assertEqual(parse_safe_yaml("real_prototype: fine\n"), {"real_prototype": "fine"})

    def test_audit_stable_findings_shape(self):
        report = audit_yaml("a: 1\na: 2\n")
        self.assertFalse(report.safe)
        finding = report.findings[0]
        self.assertEqual(finding.code, "YAMLCAGE_DUPLICATE_KEY")
        self.assertIsInstance(finding.message, str)
        self.assertIsInstance(finding.line, int)
        self.assertTrue(hasattr(finding, "column"))
        self.assertTrue(hasattr(report.stats, "bytes"))

    def test_audit_result_frozen(self):
        report = audit_yaml("a: 1\n")
        with self.assertRaises(Exception):
            report.safe = False

    def test_audit_to_dict_shape(self):
        data = audit_yaml("a: 1\n").to_dict()
        self.assertIn("safe", data)
        self.assertIn("findings", data)
        self.assertIn("stats", data)


def _reject_test(name, source, code, options=None):
    def test(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source, options), code)
    setattr(TestSecurityAttacks, "test_matrix_" + name, test)


tag_payloads = [
    ("tag_binary_collection", "x: !!binary\n  - a\n"),
    ("tag_custom_flow", "x: !custom [1]\n"),
    ("tag_handle", "x: !h!thing value\n"),
    ("tag_verb", "x: !<tag:example.com,2026:x> value\n"),
    ("tag_on_sequence_item", "- !custom x\n"),
    ("tag_in_flow", "x: [!custom y]\n"),
]
for idx, (name, source) in enumerate(tag_payloads):
    _reject_test("%02d_%s" % (idx, name), source, "YAMLCAGE_UNSAFE_TAG")

alias_payloads = [
    ("anchor_scalar", "x: &a 1\n"), ("anchor_sequence", "x: &a [1]\n"), ("anchor_mapping", "x: &a {b: 1}\n"),
    ("anchor_block", "x: &a\n  b: 1\n"), ("alias_root", "*missing\n"),
]
for idx, (name, source) in enumerate(alias_payloads):
    code = "YAMLCAGE_ALIAS_FORBIDDEN" if name == "alias_root" else "YAMLCAGE_ANCHOR_FORBIDDEN"
    _reject_test("alias_default_%02d_%s" % (idx, name), source, code)

merge_payloads = [
    ("plain", "use:\n  <<: {a: 1}\n"),
    ("quoted", "use:\n  '<<': {a: 1}\n"),
    ("double_quoted", 'use:\n  "<<": {a: 1}\n'),
    ("root", "<<: {a: 1}\n"),
]
for idx, (name, source) in enumerate(merge_payloads):
    _reject_test("merge_default_%02d_%s" % (idx, name), source, "YAMLCAGE_MERGE_KEY_FORBIDDEN")

proto_keys = ["__proto__", "constructor", "prototype"]
for idx, key in enumerate(proto_keys):
    for j, spelling in enumerate((key, "'%s'" % key, '"%s"' % key)):
        _reject_test("proto_%d_%d" % (idx, j), spelling + ": x\n", "YAMLCAGE_PROTOTYPE_KEY")

duplicate_payloads = [
    ("nested_deep", "a:\n  b:\n    c: 1\n    c: 2\n"),
    ("sequence_mapping", "- a: 1\n  a: 2\n"),
    ("flow_nested", "a: {b: {c: 1, c: 2}}\n"),
    ("quoted_space", '"a b": 1\n"a b": 2\n'),
    ("empty_key", '"": 1\n\'\': 2\n'),
]
for idx, (name, source) in enumerate(duplicate_payloads):
    _reject_test("duplicate_%02d_%s" % (idx, name), source, "YAMLCAGE_DUPLICATE_KEY")

audit_matrix = [
    ("anchor", "x: &a 1\n", "YAMLCAGE_ANCHOR_FORBIDDEN"),
    ("alias", "x: *a\n", "YAMLCAGE_ALIAS_FORBIDDEN"),
    ("tag", "x: !tag y\n", "YAMLCAGE_UNSAFE_TAG"),
    ("merge", "<<: {a: 1}\n", "YAMLCAGE_MERGE_KEY_FORBIDDEN"),
    ("proto", "__proto__: x\n", "YAMLCAGE_PROTOTYPE_KEY"),
    ("duplicate", "x: 1\nx: 2\n", "YAMLCAGE_DUPLICATE_KEY"),
    ("multidoc", "---\nx: 1\n---\ny: 2\n", "YAMLCAGE_MULTI_DOCUMENT"),
    ("syntax", "x: [1,\n", "YAMLCAGE_SYNTAX_ERROR"),
]
for idx, (name, source, code) in enumerate(audit_matrix):
    def audit_test(source_value, code_value):
        def test(self):
            report = audit_yaml(source_value)
            self.assertFalse(report.safe)
            self.assertIn(code_value, codes_from(report))
        return test
    setattr(TestSecurityAttacks, "test_audit_matrix_%02d_%s" % (idx, name), audit_test(source, code))

for idx, word in enumerate(["str", "int", "float", "bool", "null", "seq", "map"]):
    def safe_tag_test(tag_value):
        def test(self):
            report = audit_yaml("x: !!" + tag_value + " [1]\n", {"allow_safe_tags": True})
            self.assertIn("YAMLCAGE_TAG_TYPE_MISMATCH", codes_from(report)) if tag_value in ("str", "int", "float", "bool", "null", "map") else self.assertTrue(report.safe)
        return test
    setattr(TestSecurityAttacks, "test_safe_tag_audit_%02d_%s" % (idx, word), safe_tag_test(word))


if __name__ == "__main__":
    unittest.main()
