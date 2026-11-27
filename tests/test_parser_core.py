"""Core block and flow YAML subset parser tests."""

from __future__ import annotations

import unittest

from pyyamlcage import parse_safe_yaml, parse_safe_yaml_documents

from helpers import assert_yamlcage_error


class TestParserCoreStatic(unittest.TestCase):
    def test_empty_input_parses_as_null(self):
        self.assertIsNone(parse_safe_yaml(""))

    def test_blank_input_parses_as_null(self):
        self.assertIsNone(parse_safe_yaml("\n\n  \n"))

    def test_comment_only_input_parses_as_null(self):
        self.assertIsNone(parse_safe_yaml("# comment\n  # another\n"))

    def test_simple_block_mapping(self):
        self.assertEqual(parse_safe_yaml("name: worker\ncount: 3\nenabled: true\nmissing:\n"), {
            "name": "worker", "count": 3, "enabled": True, "missing": None,
        })

    def test_nested_block_mapping(self):
        self.assertEqual(parse_safe_yaml("outer:\n  inner:\n    value: 42\n"), {"outer": {"inner": {"value": 42}}})

    def test_nested_mappings_and_sequences_combine(self):
        source = "services:\n  web:\n    ports:\n      - 80\n      - 443\n  worker:\n    replicas: 2\n"
        self.assertEqual(parse_safe_yaml(source), {"services": {"web": {"ports": [80, 443]}, "worker": {"replicas": 2}}})

    def test_root_block_sequence(self):
        self.assertEqual(parse_safe_yaml("- one\n- two\n- 3\n"), ["one", "two", 3])

    def test_nested_sequence_under_mapping(self):
        self.assertEqual(parse_safe_yaml("items:\n  - one\n  - two\n"), {"items": ["one", "two"]})

    def test_indentless_sequence_under_mapping(self):
        self.assertEqual(parse_safe_yaml("items:\n- one\n- two\nnext: yes\n"), {"items": ["one", "two"], "next": "yes"})

    def test_empty_sequence_entries_become_null(self):
        self.assertEqual(parse_safe_yaml("-\n- x\n"), [None, "x"])

    def test_compact_mapping_entries_in_sequences(self):
        source = "- name: first\n  value: 1\n- name: second\n  value: 2\n"
        self.assertEqual(parse_safe_yaml(source), [{"name": "first", "value": 1}, {"name": "second", "value": 2}])

    def test_compact_nested_mapping_in_sequence(self):
        self.assertEqual(parse_safe_yaml("- config:\n    enabled: true\n  name: worker\n"), [{"config": {"enabled": True}, "name": "worker"}])

    def test_compact_nested_sequence_in_sequence(self):
        self.assertEqual(parse_safe_yaml("- - a\n  - b\n- c\n"), [["a", "b"], "c"])

    def test_deep_compact_combinations(self):
        source = "jobs:\n  - name: build\n    steps:\n      - run: compile\n      - run: test\n  - name: deploy\n    steps:\n      - run: ship\n"
        self.assertEqual(parse_safe_yaml(source), {"jobs": [
            {"name": "build", "steps": [{"run": "compile"}, {"run": "test"}]},
            {"name": "deploy", "steps": [{"run": "ship"}]},
        ]})

    def test_flow_sequence_scalars(self):
        self.assertEqual(parse_safe_yaml("a: [1, two, true, null]\n"), {"a": [1, "two", True, None]})

    def test_flow_mapping_scalars(self):
        self.assertEqual(parse_safe_yaml("a: {x: 1, y: two}\n"), {"a": {"x": 1, "y": "two"}})

    def test_nested_flow_collections(self):
        self.assertEqual(parse_safe_yaml("a: [{x: [1, 2]}, {y: {z: false}}]\n"), {"a": [{"x": [1, 2]}, {"y": {"z": False}}]})

    def test_empty_flow_collections(self):
        self.assertEqual(parse_safe_yaml("a: []\nb: {}\n"), {"a": [], "b": {}})

    def test_root_flow_collection(self):
        self.assertEqual(parse_safe_yaml("[1, {a: 2}]"), [1, {"a": 2}])

    def test_multiline_flow_sequence(self):
        self.assertEqual(parse_safe_yaml("a: [\n  one,\n  two,\n  3\n]\n"), {"a": ["one", "two", 3]})

    def test_multiline_flow_mapping(self):
        self.assertEqual(parse_safe_yaml("a: {\n  x: 1,\n  y: [2, 3]\n}\n"), {"a": {"x": 1, "y": [2, 3]}})

    def test_flow_comments_outside_scalars(self):
        self.assertEqual(parse_safe_yaml("a: [1, 2] # comment\nb: two # another\n"), {"a": [1, 2], "b": "two"})

    def test_quoted_comment_characters_are_not_comments(self):
        self.assertEqual(parse_safe_yaml("a: \"x # y\"\nb: '#'\n"), {"a": "x # y", "b": "#"})

    def test_plain_hash_without_whitespace_is_not_comment(self):
        self.assertEqual(parse_safe_yaml("a: x#y\n"), {"a": "x#y"})

    def test_root_plain_scalar(self):
        self.assertEqual(parse_safe_yaml("hello world"), "hello world")

    def test_root_quoted_scalar(self):
        self.assertEqual(parse_safe_yaml('"hello world"'), "hello world")

    def test_explicit_document_marker(self):
        self.assertEqual(parse_safe_yaml("---\na: 1\n"), {"a": 1})

    def test_document_end_marker(self):
        self.assertEqual(parse_safe_yaml("a: 1\n...\n"), {"a": 1})

    def test_yaml_1_2_directive(self):
        self.assertEqual(parse_safe_yaml("%YAML 1.2\n---\na: 1\n"), {"a": 1})

    def test_single_document_api_rejects_second_document(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n---\nb: 2\n"), "YAMLCAGE_MULTI_DOCUMENT")

    def test_document_api_parses_two_explicit_documents(self):
        self.assertEqual(parse_safe_yaml_documents("---\na: 1\n---\nb: 2\n"), [{"a": 1}, {"b": 2}])

    def test_document_api_parses_implicit_first_document(self):
        self.assertEqual(parse_safe_yaml_documents("a: 1\n---\nb: 2\n"), [{"a": 1}, {"b": 2}])

    def test_document_api_parses_end_then_start(self):
        self.assertEqual(parse_safe_yaml_documents("a: 1\n...\n---\nb: 2\n"), [{"a": 1}, {"b": 2}])

    def test_empty_explicit_document_is_null(self):
        self.assertEqual(parse_safe_yaml_documents("---\n"), [None])

    def test_content_after_end_without_start_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml_documents("a: 1\n...\nb: 2\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_inline_content_after_document_start_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("--- value\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_unsupported_directive_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("%YAML 1.1\n---\na: 1\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_tab_indentation_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a:\n\tb: 1\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_unexpected_trailing_indented_content_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: 1\n  stray: 2\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_two_root_scalar_lines_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("one\ntwo\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_mapping_key_without_value_is_null(self):
        self.assertEqual(parse_safe_yaml("a:\nb: 1\n"), {"a": None, "b": 1})

    def test_spaces_after_key_colon_ignored(self):
        self.assertEqual(parse_safe_yaml("a:    value\n"), {"a": "value"})

    def test_unquoted_key_may_contain_spaces(self):
        self.assertEqual(parse_safe_yaml("display name: worker\n"), {"display name": "worker"})

    def test_single_quoted_key_containing_colon(self):
        self.assertEqual(parse_safe_yaml("'a:b': 1\n"), {"a:b": 1})

    def test_double_quoted_key_containing_colon(self):
        self.assertEqual(parse_safe_yaml('"a:b": 1\n'), {"a:b": 1})

    def test_escaped_double_quoted_key_decodes(self):
        self.assertEqual(parse_safe_yaml('"a\\u0041": 1\n'), {"aA": 1})

    def test_single_quoted_key_escape_decodes(self):
        self.assertEqual(parse_safe_yaml("'it''s': 1\n"), {"it's": 1})

    def test_empty_quoted_key_parses(self):
        self.assertEqual(parse_safe_yaml('"": 1\n'), {"": 1})

    def test_colon_in_url_value_remains_text(self):
        self.assertEqual(parse_safe_yaml("url: https://example.invalid/path\n"), {"url": "https://example.invalid/path"})

    def test_colon_space_inside_plain_value_rejected(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: b: c\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_flow_plain_scalar_may_contain_spaces(self):
        self.assertEqual(parse_safe_yaml("a: [hello world, second value]\n"), {"a": ["hello world", "second value"]})

    def test_flow_mapping_scalar_looking_keys_remain_strings(self):
        self.assertEqual(parse_safe_yaml("{123: x, true: y, 010: z}\n"), {"123": "x", "true": "y", "010": "z"})

    def test_flow_mapping_numeric_plain_and_quoted_keys_are_duplicates(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('{123: x, "123": y}\n'), "YAMLCAGE_DUPLICATE_KEY")

    def test_multiline_double_quoted_scalar_in_flow_fails_closed(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml('a: ["one\n two"]\n'), "YAMLCAGE_SYNTAX_ERROR")

    def test_multiline_single_quoted_scalar_in_flow_fails_closed(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml("a: ['one\n two']\n"), "YAMLCAGE_SYNTAX_ERROR")

    def test_crlf_input_normalized(self):
        self.assertEqual(parse_safe_yaml("a: 1\r\nb: 2\r\n"), {"a": 1, "b": 2})

    def test_cr_input_normalized(self):
        self.assertEqual(parse_safe_yaml("a: 1\rb: 2\r"), {"a": 1, "b": 2})


def _parse_case(source, expected):
    def test(self):
        self.assertEqual(parse_safe_yaml(source), expected)
    return test


def _error_case(source, code):
    def test(self):
        assert_yamlcage_error(self, lambda: parse_safe_yaml(source), code)
    return test


for scalar, expected in [
    ("true", True), ("false", False), ("null", None), ("~", None), ("123", 123), ("plain text", "plain text"),
]:
    setattr(TestParserCoreStatic, "test_root_scalar_" + scalar.replace(" ", "_").replace("~", "tilde"), _parse_case(scalar, expected))

for depth in range(1, 21):
    def make_depth(depth_value):
        def test(self):
            yaml = ""
            for level in range(depth_value):
                yaml += " " * (level * 2) + "k" + str(level) + ":\n"
            yaml += " " * (depth_value * 2) + "value: end\n"
            value = parse_safe_yaml(yaml, {"max_depth": depth_value + 1})
            cursor = value
            for level in range(depth_value):
                cursor = cursor["k" + str(level)]
            self.assertEqual(cursor, {"value": "end"})
        return test
    setattr(TestParserCoreStatic, "test_valid_nested_mapping_depth_%02d" % depth, make_depth(depth))

for depth in range(1, 21):
    def make_seq_depth(depth_value):
        def test(self):
            yaml = ""
            for level in range(depth_value):
                yaml += " " * level + "-\n"
            yaml += " " * depth_value + "- end\n"
            value = parse_safe_yaml(yaml, {"max_depth": depth_value + 2, "max_nodes": 1000})
            cursor = value
            for _ in range(depth_value):
                cursor = cursor[0]
            self.assertEqual(cursor, ["end"])
        return test
    setattr(TestParserCoreStatic, "test_valid_nested_sequence_depth_%02d" % depth, make_seq_depth(depth))

for index, (source, expected) in enumerate([
    ("a: [0]\n", {"a": [0]}),
    ("a: [true, false]\n", {"a": [True, False]}),
    ("a: [null, ~]\n", {"a": [None, None]}),
    ("a: [1.5, .5]\n", {"a": [1.5, 0.5]}),
    ("a: ['x', \"y\"]\n", {"a": ["x", "y"]}),
    ("a: {x: 1}\n", {"a": {"x": 1}}),
    ("a: {x: [1, {y: 2}]}\n", {"a": {"x": [1, {"y": 2}]}}),
    ("[[]]", [[]]),
    ("[{}]", [{}]),
    ("{a: {b: {c: 1}}}", {"a": {"b": {"c": 1}}}),
    ("a: [ 1 , 2 ]\n", {"a": [1, 2]}),
    ("a: { x: 1 , y: 2 }\n", {"a": {"x": 1, "y": 2}}),
]):
    setattr(TestParserCoreStatic, "test_flow_matrix_%02d" % index, _parse_case(source, expected))

for index, source in enumerate([
    "a: [1,]\n", "a: [,]\n", "a: [1,,2]\n", "a: {x 1}\n", "a: {x: 1,,y: 2}\n",
    "a: [\n", "a: {\n", "a: [1}}", "a: @reserved\n", "a: `reserved\n",
    "a: ? explicit\n", "a: : explicit\n",
]):
    setattr(TestParserCoreStatic, "test_flow_or_indicator_syntax_error_%02d" % index, _error_case(source, "YAMLCAGE_SYNTAX_ERROR"))

for index, (source, expected) in enumerate([
    ("# top\na: 1 # tail\n", {"a": 1}),
    ("a: '#not-comment'\n", {"a": "#not-comment"}),
    ("a: \"#not-comment\"\n", {"a": "#not-comment"}),
    ("a: x#y\n", {"a": "x#y"}),
    ("a: x # y\n", {"a": "x"}),
    ("a: ['x # y', z] # end\n", {"a": ["x # y", "z"]}),
    ("a: 1\n# end\n", {"a": 1}),
    ("a: 1\n   # indented end\n", {"a": 1}),
]):
    setattr(TestParserCoreStatic, "test_comment_matrix_%02d" % index, _parse_case(source, expected))


if __name__ == "__main__":
    unittest.main()
