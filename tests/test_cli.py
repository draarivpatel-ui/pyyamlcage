"""CLI subprocess, file-safety, output-sanitization, and exit-code tests."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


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


class TestCli(unittest.TestCase):
    def test_help_exits_zero(self):
        result = run_cli(["--help"])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"pyyamlcage check", result.stdout)

    def test_no_arguments_exits_two(self):
        result = run_cli([])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"missing command", result.stderr)

    def test_unknown_command_exits_two(self):
        result = run_cli(["bogus"])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"unknown command", result.stderr)

    def test_missing_file_argument_exits_two(self):
        result = run_cli(["check"])
        self.assertEqual(result.returncode, 2)

    def test_check_stdin_safe_exits_zero(self):
        result = run_cli(["check", "-"], b"a: 1\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"pyyamlcage check: safe", result.stdout)

    def test_check_stdin_json_safe(self):
        result = run_cli(["check", "-", "--json"], b"a: 1\n")
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertTrue(payload["safe"])
        self.assertEqual(payload["stats"]["bytes"], 5)

    def test_check_duplicate_exits_one(self):
        result = run_cli(["check", "-"], b"a: 1\na: 2\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"pyyamlcage check: unsafe", result.stdout)
        self.assertIn(b"YAMLCAGE_DUPLICATE_KEY", result.stdout)

    def test_check_duplicate_json_exits_one(self):
        result = run_cli(["check", "-", "--json"], b"a: 1\na: 2\n")
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertFalse(payload["safe"])
        self.assertEqual(payload["findings"][0]["code"], "YAMLCAGE_DUPLICATE_KEY")

    def test_check_multi_doc_rejected_by_default(self):
        result = run_cli(["check", "-"], b"---\na: 1\n---\nb: 2\n")
        self.assertEqual(result.returncode, 1)

    def test_check_multi_doc_allowed_with_flag(self):
        result = run_cli(["check", "-", "--multi-doc"], b"---\na: 1\n---\nb: 2\n")
        self.assertEqual(result.returncode, 0)

    def test_check_max_bytes_flag(self):
        result = run_cli(["check", "-", "--max-bytes", "3"], b"a: 1\n")
        self.assertEqual(result.returncode, 1)

    def test_check_max_depth_flag(self):
        result = run_cli(["check", "-", "--max-depth", "1"], b"a:\n  b: 1\n")
        self.assertEqual(result.returncode, 1)

    def test_invalid_max_bytes_exits_two(self):
        result = run_cli(["check", "-", "--max-bytes", "x"], b"")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--max-bytes", result.stderr)

    def test_zero_max_depth_exits_two(self):
        result = run_cli(["check", "-", "--max-depth", "0"], b"")
        self.assertEqual(result.returncode, 2)

    def test_json_flag_rejected_for_to_json(self):
        result = run_cli(["to-json", "-", "--json"], b"")
        self.assertEqual(result.returncode, 2)

    def test_to_json_stdin_success(self):
        result = run_cli(["to-json", "-"], b"b: 2\na: true\n")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b'{"a":true,"b":2}')

    def test_to_json_norway_string(self):
        result = run_cli(["to-json", "-"], b"country: NO\n")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["country"], "NO")

    def test_to_json_invalid_yaml_exits_one(self):
        result = run_cli(["to-json", "-"], b"a: [1,\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"YAMLCAGE_", result.stderr)

    def test_to_json_strict_integers_rejects_unsafe_integer(self):
        result = run_cli(["to-json", "-", "--strict-integers"], b"a: 9007199254740992\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"YAMLCAGE_UNSAFE_INTEGER", result.stderr)

    def test_to_json_default_accepts_safe_integer(self):
        result = run_cli(["to-json", "-"], b"a: 9007199254740991\n")
        self.assertEqual(result.returncode, 0)

    def test_missing_regular_file_exits_two(self):
        result = run_cli(["check", "/definitely/not/a/pyyamlcage/file.yaml"])
        self.assertEqual(result.returncode, 2)

    def test_directory_input_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_cli(["check", directory])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    def test_device_input_rejected(self):
        result = run_cli(["check", os.devnull])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support required")
    def test_fifo_input_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo_path = os.path.join(directory, "input.fifo")
            os.mkfifo(fifo_path)
            result = run_cli(["check", fifo_path])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink support required")
    def test_symlink_input_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            real_path = os.path.join(directory, "real.yaml")
            link_path = os.path.join(directory, "link.yaml")
            with open(real_path, "wb") as handle:
                handle.write(b"a: 1\n")
            os.symlink(real_path, link_path)
            result = run_cli(["check", link_path])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    def test_regular_file_input_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.yaml")
            with open(path, "wb") as handle:
                handle.write(b"a: 1\n")
            result = run_cli(["check", path])
        self.assertEqual(result.returncode, 0)

    def test_oversized_regular_file_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.yaml")
            with open(path, "wb") as handle:
                handle.write(b"a: 123456\n")
            result = run_cli(["check", path, "--max-bytes", "4"])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"YAMLCAGE_MAX_BYTES", result.stderr)

    def test_bidi_control_in_error_output_neutralized(self):
        result = run_cli(["bogus\u202e"])
        raw = result.stdout + result.stderr
        self.assertNotIn(b"\xe2\x80\xae", raw)
        self.assertIn(b"\\u202e", raw)

    def test_ansi_escape_in_error_output_neutralized(self):
        result = run_cli(["bogus\x1b[31m"])
        raw = result.stdout + result.stderr
        self.assertNotIn(b"\x1b[31m", raw)
        self.assertIn(b"\\u001b", raw)

    def test_newline_in_unexpected_error_neutralized(self):
        result = run_cli(["bogus\npath"])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"bogus\npath", result.stderr)
        self.assertIn(b"bogus\\u000apath", result.stderr)

    def test_stdin_invalid_utf8_exits_one(self):
        result = run_cli(["check", "-"], b"a: \xff\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"YAMLCAGE_INVALID_UTF8", result.stdout)

    def test_to_json_invalid_utf8_exits_one(self):
        result = run_cli(["to-json", "-"], b"a: \xff\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"YAMLCAGE_INVALID_UTF8", result.stderr)

    def test_unknown_argument_exits_two(self):
        result = run_cli(["check", "-", "--definitely-unknown"], b"")
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()


class TestCliAdditionalContract(unittest.TestCase):
    def test_version_exits_zero(self):
        result = run_cli(["--version"])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"pyyamlcage 1.0.0", result.stdout)

    def test_flags_may_precede_stdin_dash(self):
        result = run_cli(["check", "--json", "-"], b"a: 1\n")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout.decode("utf-8"))["safe"])

    def test_duplicate_json_flag_exits_two(self):
        result = run_cli(["check", "-", "--json", "--json"], b"")
        self.assertEqual(result.returncode, 2)

    def test_duplicate_max_depth_flag_exits_two(self):
        result = run_cli(["check", "-", "--max-depth", "2", "--max-depth=3"], b"")
        self.assertEqual(result.returncode, 2)

    def test_strict_integers_rejected_for_check(self):
        result = run_cli(["check", "-", "--strict-integers"], b"")
        self.assertEqual(result.returncode, 2)

    def test_multiple_input_paths_exit_two(self):
        result = run_cli(["check", "-", "-"], b"")
        self.assertEqual(result.returncode, 2)


class TestCliHumanOutput(unittest.TestCase):
    def test_human_safe_output_includes_stats(self):
        result = run_cli(["check", "-"], b"a:\n  b: 1\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"bytes: 10", result.stdout)
        self.assertIn(b"documents: 1", result.stdout)
        self.assertIn(b"max depth: 2", result.stdout)

    def test_human_safe_output_prints_norway_warning(self):
        result = run_cli(["check", "-"], b"country: NO\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"YAMLCAGE_NORWAY_AMBIGUITY_WARN", result.stdout)

    def test_max_bytes_exact_input_size_accepted(self):
        result = run_cli(["check", "-", "--max-bytes", "5"], b"a: 1\n")
        self.assertEqual(result.returncode, 0)

    def test_unsafe_output_does_not_echo_full_input(self):
        secretish = b"this-line-should-not-appear-in-output"
        result = run_cli(["check", "-"], b"x: &a " + secretish + b"\n")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(secretish, result.stdout)
        self.assertNotIn(secretish, result.stderr)
