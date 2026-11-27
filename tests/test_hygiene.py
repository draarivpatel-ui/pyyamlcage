"""Repository hygiene and public packaging contract tests."""

from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def git_tracked_files():
    if not (ROOT / ".git").exists():
        return None
    result = subprocess.run(["git", "ls-files", "-z"], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    names = [os.fsdecode(part) for part in result.stdout.split(b"\0") if part]
    return names or None


def hygiene_file_list():
    tracked = git_tracked_files()
    if tracked is not None:
        return tracked
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        relative = path.relative_to(ROOT).as_posix()
        if relative.startswith(("dist/", "build/")) or ".egg-info/" in relative:
            continue
        files.append(relative)
    return files


class TestRepositoryHygiene(unittest.TestCase):
    def read(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_required_files_exist(self):
        required = [
            "README.md", "LICENSE", "CONTRIBUTING.md", "SECURITY.md", "pyproject.toml", "MANIFEST.in",
            ".github/workflows/ci.yml", ".github/workflows/publish.yml", ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/ISSUE_TEMPLATE/bug_report.md", ".github/ISSUE_TEMPLATE/feature_request.md",
            "docs/GOOD_FIRST_ISSUES.md", "src/pyyamlcage/py.typed", "scripts/check_dist.py",
        ]
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), relative)

    def test_pyproject_zero_dependencies(self):
        text = self.read("pyproject.toml")
        self.assertIn('dependencies = []', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('pyyamlcage = "pyyamlcage.cli:main"', text)

    def test_publish_workflow_uses_oidc_not_token(self):
        text = self.read(".github/workflows/publish.yml")
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertIn("name: pypi", text)
        self.assertIn("pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086", text)
        self.assertNotIn("PYPI_TOKEN", text)
        self.assertNotIn("password:", text)

    def test_ci_matrix_includes_supported_versions(self):
        text = self.read(".github/workflows/ci.yml")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn(version, text)
        self.assertIn("ubuntu-24.04", text)
        self.assertIn("unittest discover", text)

    def test_readme_honest_about_pypi_pending(self):
        text = self.read("README.md")
        self.assertIn("Until the first PyPI release is published", text)

    def test_readme_documents_threat_model(self):
        text = self.read("README.md")
        for term in ("!!python/object/apply", "Billion Laughs", "merge-key", "duplicate", "Norway", "Multi-document"):
            self.assertIn(term.lower(), text.lower())

    def test_no_em_or_en_dashes_in_tracked_text(self):
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.suffix.lower() in (".pyc", ".png", ".jpg", ".jpeg", ".ico"):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            self.assertNotIn("\u2014", text, str(path))
            self.assertNotIn("\u2013", text, str(path))

    def test_no_local_private_paths_in_project_files(self):
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            self.assertNotIn("/Users/" + "aarivpatel", text, str(path))
            self.assertNotIn("someone@" + "gmail.com", text, str(path))

    def test_no_coauthored_by_marker(self):
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            self.assertNotIn("Co-Authored-" + "By:", text, str(path))

    def test_no_tracked_bytecode_files(self):
        offenders = [name for name in hygiene_file_list() if "__pycache__" in name or name.endswith((".pyc", ".pyo"))]
        self.assertEqual(offenders, [])

    def test_gitignore_excludes_build_outputs(self):
        text = self.read(".gitignore")
        for entry in ("__pycache__/", "build/", "dist/", "*.egg-info/"):
            self.assertIn(entry, text)

    def test_public_package_imports(self):
        import pyyamlcage
        for name in (
            "parse_safe_yaml", "parse_safe_yaml_bytes", "parse_safe_yaml_documents", "audit_yaml",
            "stringify_safe_yaml", "YamlCage", "create_yaml_cage", "YamlCageError", "AuditResult",
            "Finding", "YamlStats", "YAMLCAGE_VERSION", "YAML_CAGE_DEFAULT_OPTIONS",
        ):
            self.assertTrue(hasattr(pyyamlcage, name), name)

    def test_no_runtime_third_party_imports(self):
        source_names = []
        for path in (ROOT / "src" / "pyyamlcage").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("import ") or stripped.startswith("from "):
                    source_names.append(stripped)
        forbidden = [line for line in source_names if line.startswith(("import yaml", "from yaml", "import ruamel", "from ruamel"))]
        self.assertEqual(forbidden, [])

    def test_git_files_hygiene_when_repository_initialized(self):
        git_dir = ROOT / ".git"
        if not git_dir.exists():
            self.skipTest("git repository not initialized yet")
        files = git_tracked_files()
        self.assertTrue(files)
        self.assertFalse(any("__pycache__" in name or name.endswith((".pyc", ".pyo")) for name in files))
        self.assertFalse(any(name.startswith(("dist/", "build/")) or ".egg-info/" in name for name in files))


if __name__ == "__main__":
    unittest.main()
