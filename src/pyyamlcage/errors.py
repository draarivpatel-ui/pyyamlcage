"""Structured error and audit types for pyyamlcage."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, Optional, Tuple


YAMLCAGE_ERROR_CODES = MappingProxyType({
    "ALIAS_FORBIDDEN": "YAMLCAGE_ALIAS_FORBIDDEN",
    "ANCHOR_FORBIDDEN": "YAMLCAGE_ANCHOR_FORBIDDEN",
    "UNSAFE_TAG": "YAMLCAGE_UNSAFE_TAG",
    "MERGE_KEY_FORBIDDEN": "YAMLCAGE_MERGE_KEY_FORBIDDEN",
    "DUPLICATE_KEY": "YAMLCAGE_DUPLICATE_KEY",
    "PROTOTYPE_KEY": "YAMLCAGE_PROTOTYPE_KEY",
    "MULTI_DOCUMENT": "YAMLCAGE_MULTI_DOCUMENT",
    "NON_FINITE_NUMBER": "YAMLCAGE_NON_FINITE_NUMBER",
    "MAX_DEPTH": "YAMLCAGE_MAX_DEPTH",
    "MAX_BYTES": "YAMLCAGE_MAX_BYTES",
    "MAX_NODES": "YAMLCAGE_MAX_NODES",
    "MAX_KEYS": "YAMLCAGE_MAX_KEYS",
    "MAX_SEQUENCE_LENGTH": "YAMLCAGE_MAX_SEQUENCE_LENGTH",
    "MAX_STRING_LENGTH": "YAMLCAGE_MAX_STRING_LENGTH",
    "MAX_KEY_LENGTH": "YAMLCAGE_MAX_KEY_LENGTH",
    "MAX_DOCUMENTS": "YAMLCAGE_MAX_DOCUMENTS",
    "MAX_ALIASES": "YAMLCAGE_MAX_ALIASES",
    "MAX_ALIAS_DEPTH": "YAMLCAGE_MAX_ALIAS_DEPTH",
    "MAX_EXPANDED_NODES": "YAMLCAGE_MAX_EXPANDED_NODES",
    "MAX_NUMBER_DIGITS": "YAMLCAGE_MAX_NUMBER_DIGITS",
    "LONE_SURROGATE": "YAMLCAGE_LONE_SURROGATE",
    "INVALID_UTF8": "YAMLCAGE_INVALID_UTF8",
    "SYNTAX_ERROR": "YAMLCAGE_SYNTAX_ERROR",
    "NORWAY_AMBIGUITY_WARN": "YAMLCAGE_NORWAY_AMBIGUITY_WARN",
    "UNSAFE_INTEGER": "YAMLCAGE_UNSAFE_INTEGER",
    "BOM_REJECTED": "YAMLCAGE_BOM_REJECTED",
    "CONTROL_CHARACTER": "YAMLCAGE_CONTROL_CHARACTER",
    "INVALID_INPUT": "YAMLCAGE_INVALID_INPUT",
    "INVALID_OPTIONS": "YAMLCAGE_INVALID_OPTIONS",
    "UNDEFINED_ALIAS": "YAMLCAGE_UNDEFINED_ALIAS",
    "ALIAS_CYCLE": "YAMLCAGE_ALIAS_CYCLE",
    "DUPLICATE_ANCHOR": "YAMLCAGE_DUPLICATE_ANCHOR",
    "TAG_TYPE_MISMATCH": "YAMLCAGE_TAG_TYPE_MISMATCH",
    "UNSUPPORTED_VALUE": "YAMLCAGE_UNSUPPORTED_VALUE",
    "CYCLE_DETECTED": "YAMLCAGE_CYCLE_DETECTED",
    "MAX_OUTPUT_BYTES": "YAMLCAGE_MAX_OUTPUT_BYTES",
})

CODE = YAMLCAGE_ERROR_CODES
_ERROR = YAMLCAGE_ERROR_CODES
_CONTEXT_KEYS = (
    "position",
    "line",
    "column",
    "path",
    "key",
    "anchor",
    "alias",
    "tag",
    "limit",
    "actual",
    "depth",
    "document",
)


class YamlCageError(ValueError):
    """Fail-closed exception carrying a stable machine-readable code."""

    def __init__(self, code: str, message: str, details: Optional[Dict[str, Any]] = None, **extra: Any) -> None:
        self.name = "YamlCageError"
        self.code = code
        self.reason = message
        for key in _CONTEXT_KEYS:
            setattr(self, key, None)
        combined = {}
        if details:
            combined.update(details)
        combined.update(extra)
        for key, value in combined.items():
            if value is not None and key in _CONTEXT_KEYS:
                setattr(self, key, value)
        super().__init__(code + ": " + message)

    def to_dict(self) -> Dict[str, Any]:
        output = {
            "name": self.name,
            "code": self.code,
            "reason": self.reason,
        }
        for key in _CONTEXT_KEYS:
            value = getattr(self, key)
            if value is not None:
                output[key] = value
        return output


@dataclass(frozen=True)
class Finding:
    """One structured audit finding."""

    code: str
    message: str
    severity: str = "error"
    line: Optional[int] = None
    column: Optional[int] = None
    document: Optional[int] = None
    key: Optional[str] = None
    anchor: Optional[str] = None
    alias: Optional[str] = None
    tag: Optional[str] = None
    limit: Optional[int] = None
    actual: Optional[Any] = None
    depth: Optional[int] = None
    position: Optional[int] = None
    path: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        output = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        for key in _CONTEXT_KEYS:
            value = getattr(self, key)
            if value is not None:
                output[key] = value
        return output


@dataclass(frozen=True)
class YamlStats:
    """Resource and policy counters observed while auditing a stream."""

    bytes: int = 0
    documents: int = 0
    nodes: int = 0
    max_depth: int = 0
    aliases: int = 0
    expanded_nodes: int = 0
    warnings: int = 0
    parsed_documents: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "bytes": self.bytes,
            "documents": self.documents,
            "nodes": self.nodes,
            "maxDepth": self.max_depth,
            "aliases": self.aliases,
            "expandedNodes": self.expanded_nodes,
            "warnings": self.warnings,
            "parsedDocuments": self.parsed_documents,
        }


@dataclass(frozen=True)
class AuditResult:
    """Frozen structured result returned by audit_yaml."""

    safe: bool
    findings: Tuple[Finding, ...]
    stats: YamlStats

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }


def make_finding(code: str, message: str, details: Optional[Dict[str, Any]] = None, severity: str = "error") -> Finding:
    values = {}
    if details:
        for key in _CONTEXT_KEYS:
            if details.get(key) is not None:
                values[key] = details[key]
    return Finding(code=code, message=message, severity=severity, **values)


def finding_from_error(error: YamlCageError, document: Optional[int]) -> Finding:
    details = {}
    for key in _CONTEXT_KEYS:
        value = getattr(error, key, None)
        if value is not None:
            details[key] = value
    if document is not None and details.get("document") is None:
        details["document"] = document
    return make_finding(error.code, error.reason, details)
