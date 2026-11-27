"""pyyamlcage public API."""

from __future__ import annotations

from .cage import YamlCage, create_yaml_cage
from .errors import CODE, YAMLCAGE_ERROR_CODES, AuditResult, Finding, YamlCageError, YamlStats
from .options import DEFAULT_OPTIONS
from .parser import audit_yaml, parse_safe_yaml, parse_safe_yaml_bytes, parse_safe_yaml_documents
from .serializer import stringify_safe_yaml


__version__ = "1.0.0"
YAMLCAGE_VERSION = __version__
YAML_CAGE_DEFAULT_OPTIONS = DEFAULT_OPTIONS

__all__ = [
    "CODE",
    "YAMLCAGE_ERROR_CODES",
    "AuditResult",
    "Finding",
    "YamlCage",
    "YamlCageError",
    "YamlStats",
    "YAMLCAGE_VERSION",
    "YAML_CAGE_DEFAULT_OPTIONS",
    "audit_yaml",
    "create_yaml_cage",
    "parse_safe_yaml",
    "parse_safe_yaml_bytes",
    "parse_safe_yaml_documents",
    "stringify_safe_yaml",
]

# Compatibility aliases for users porting code from the JavaScript twin.
parseSafeYaml = parse_safe_yaml
parseSafeYamlBytes = parse_safe_yaml_bytes
parseSafeYamlDocuments = parse_safe_yaml_documents
auditYaml = audit_yaml
stringifySafeYaml = stringify_safe_yaml
createYamlCage = create_yaml_cage
