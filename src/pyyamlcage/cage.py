"""Reusable configured pyyamlcage instance."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Optional

from .options import merge_options, normalize_options, options_from_arguments
from .parser import audit_yaml, parse_safe_yaml, parse_safe_yaml_bytes, parse_safe_yaml_documents
from .serializer import stringify_safe_yaml


class YamlCage:
    """A configured strict YAML parser, auditor, and serializer."""

    __slots__ = ("options", "_frozen")

    def __init__(self, options: Optional[Dict[str, Any]] = None) -> None:
        object.__setattr__(self, "options", MappingProxyType(normalize_options(options)))
        object.__setattr__(self, "_frozen", True)

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_frozen", False):
            raise AttributeError("YamlCage instances are immutable")
        object.__setattr__(self, name, value)

    def _merge(self, overrides: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        return merge_options(self.options, overrides)

    def parse(self, input_value: Any, overrides: Optional[Dict[str, Any]] = None, **kw: Any) -> Any:
        merged = options_from_arguments(overrides, kw)
        return parse_safe_yaml(input_value, self._merge(merged))

    def parse_bytes(self, input_value: Any, overrides: Optional[Dict[str, Any]] = None, **kw: Any) -> Any:
        merged = options_from_arguments(overrides, kw)
        return parse_safe_yaml_bytes(input_value, self._merge(merged))

    def parse_documents(self, input_value: Any, overrides: Optional[Dict[str, Any]] = None, **kw: Any) -> Any:
        merged = options_from_arguments(overrides, kw)
        return parse_safe_yaml_documents(input_value, self._merge(merged))

    def audit(self, input_value: Any, overrides: Optional[Dict[str, Any]] = None, **kw: Any) -> Any:
        merged = options_from_arguments(overrides, kw)
        return audit_yaml(input_value, self._merge(merged))

    def stringify(self, input_value: Any, overrides: Optional[Dict[str, Any]] = None, **kw: Any) -> str:
        merged = options_from_arguments(overrides, kw)
        return stringify_safe_yaml(input_value, self._merge(merged))


def create_yaml_cage(options: Optional[Dict[str, Any]] = None) -> YamlCage:
    return YamlCage(options)
