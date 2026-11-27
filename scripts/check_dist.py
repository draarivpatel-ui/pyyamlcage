"""Validate built wheel and sdist contents using only the standard library."""

from __future__ import annotations

import sys
import tarfile
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"


def fail(message: str) -> None:
    raise SystemExit("distribution check failed: " + message)


def main() -> int:
    wheels = sorted(DIST.glob("*.whl"))
    sdists = sorted(DIST.glob("*.tar.gz"))
    if len(wheels) != 1:
        fail("expected exactly one wheel")
    if len(sdists) != 1:
        fail("expected exactly one sdist")

    with zipfile.ZipFile(str(wheels[0])) as wheel:
        names = wheel.namelist()
    if not any(name.endswith("pyyamlcage/py.typed") for name in names):
        fail("py.typed missing from wheel")
    forbidden = [name for name in names if name.startswith("tests/") or "/tests/" in name or "__pycache__" in name or name.endswith((".pyc", ".pyo"))]
    if forbidden:
        fail("wheel contains test or bytecode files: " + repr(forbidden[:4]))
    modules = [name for name in names if name.endswith(".py") and name.startswith("pyyamlcage/")]
    if len(modules) < 6:
        fail("wheel does not contain the expected package modules")

    with tarfile.open(str(sdists[0]), "r:gz") as sdist:
        sdist_names = sdist.getnames()
    if not any(name.endswith("pyyamlcage/py.typed") for name in sdist_names):
        fail("py.typed missing from sdist")
    if not any(name.endswith("README.md") for name in sdist_names):
        fail("README.md missing from sdist")
    if not any(name.endswith("tests/test_parser_core.py") for name in sdist_names):
        fail("test suite missing from sdist")
    if any("/tests/" in name and "__pycache__" in name for name in sdist_names):
        fail("sdist contains bytecode caches inside tests")
    if any("__pycache__" in name or name.endswith((".pyc", ".pyo")) for name in sdist_names):
        fail("sdist contains bytecode cache files")
    print("distribution check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
