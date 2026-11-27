"""Validated option handling for pyyamlcage."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Dict, Optional

from .errors import YAMLCAGE_ERROR_CODES, YamlCageError


_ERROR = YAMLCAGE_ERROR_CODES

DEFAULT_OPTIONS = MappingProxyType({
    "max_bytes": 1048576,
    "max_depth": 32,
    "max_keys": 1000,
    "max_sequence_length": 10000,
    "max_nodes": 50000,
    "max_string_length": 65536,
    "max_key_length": 256,
    "max_documents": 16,
    "max_aliases": 25,
    "max_alias_depth": 4,
    "max_expanded_nodes": 5000,
    "max_output_bytes": 1048576,
    "max_number_digits": 1024,
    "allow_aliases": False,
    "allow_merge_keys": False,
    "allow_safe_tags": False,
    "allow_non_finite": False,
    "reject_unsafe_integers": False,
    "reject_bom": True,
    "warn_norway_scalars": True,
    "strict_norway_scalars": False,
    "allow_multi_document": False,
    "proto_policy": "reject",
})

_INTEGER_OPTIONS = (
    "max_bytes",
    "max_depth",
    "max_keys",
    "max_sequence_length",
    "max_nodes",
    "max_string_length",
    "max_key_length",
    "max_documents",
    "max_aliases",
    "max_alias_depth",
    "max_expanded_nodes",
    "max_output_bytes",
    "max_number_digits",
)

_BOOLEAN_OPTIONS = (
    "allow_aliases",
    "allow_merge_keys",
    "allow_safe_tags",
    "allow_non_finite",
    "reject_unsafe_integers",
    "reject_bom",
    "warn_norway_scalars",
    "strict_norway_scalars",
    "allow_multi_document",
)

def _invalid_options(message: str, key: Optional[str] = None) -> YamlCageError:
    return YamlCageError(_ERROR["INVALID_OPTIONS"], message, {"key": key})


def normalize_options(options: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Return a validated mutable copy of the complete option set."""

    if options is None:
        supplied = {}
    elif isinstance(options, Mapping):
        supplied = dict(options)
    else:
        raise _invalid_options("options must be a mapping")

    output = dict(DEFAULT_OPTIONS)
    for key, value in supplied.items():
        if key not in DEFAULT_OPTIONS:
            raise _invalid_options("unknown option", str(key))
        output[key] = value

    for key in _INTEGER_OPTIONS:
        value = output[key]
        if type(value) is not int or value < 0 or value > 4294967295:
            raise _invalid_options(key + " must be an integer within the supported range", key)

    if output["max_depth"] < 1:
        raise _invalid_options("max_depth must be at least 1", "max_depth")
    if output["max_documents"] < 1:
        raise _invalid_options("max_documents must be at least 1", "max_documents")
    if output["max_keys"] < 1:
        raise _invalid_options("max_keys must be at least 1", "max_keys")
    if output["max_sequence_length"] < 1:
        raise _invalid_options("max_sequence_length must be at least 1", "max_sequence_length")

    for key in _BOOLEAN_OPTIONS:
        if type(output[key]) is not bool:
            raise _invalid_options(key + " must be a boolean", key)

    if output["proto_policy"] not in ("reject", "strip", "allow"):
        raise _invalid_options("proto_policy must be 'reject', 'strip', or 'allow'", "proto_policy")
    return output


def options_from_arguments(options: Optional[Mapping[str, Any]] = None, overrides: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Merge an optional mapping with keyword-style overrides without normalizing yet."""

    merged = {}
    if options is not None:
        if not isinstance(options, Mapping):
            raise _invalid_options("options must be a mapping")
        merged.update(dict(options))
    if overrides:
        merged.update(dict(overrides))
    return merged


def merge_options(base: Mapping[str, Any], overrides: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Merge instance defaults with per-call overrides and validate them."""

    merged = dict(base)
    if overrides is not None:
        if not isinstance(overrides, Mapping):
            raise _invalid_options("options must be a mapping")
        merged.update(dict(overrides))
    return normalize_options(merged)
