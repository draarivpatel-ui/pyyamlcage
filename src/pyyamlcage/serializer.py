"""Iterative safe canonical YAML 1.2 serializer."""

from __future__ import annotations

import math
import re
from typing import Any, Dict, Optional

from ._unicode import is_high_surrogate, is_low_surrogate, utf8_byte_length
from .errors import YAMLCAGE_ERROR_CODES, YamlCageError
from .options import normalize_options, options_from_arguments


_ERROR = YAMLCAGE_ERROR_CODES
DANGEROUS_KEYS = frozenset(("__proto__", "constructor", "prototype"))
PLAIN_FORBIDDEN_START = frozenset(("-", "?", ":", ",", "[", "]", "{", "}", "#", "&", "*", "!", "|", ">", "'", '"', "%", "@", "`"))
YAML12_WORDS = frozenset(("true", "True", "TRUE", "false", "False", "FALSE", "null", "Null", "NULL", "~"))
YAML11_AMBIGUOUS_WORDS = frozenset((
    "y", "Y", "yes", "Yes", "YES",
    "n", "N", "no", "No", "NO",
    "on", "On", "ON", "off", "Off", "OFF",
))
NONFINITE_LOOKING = re.compile(r"^(?:nan|[+-]?(?:infinity|\.nan|\.inf))$", re.IGNORECASE)
YAML11_NUMERIC_LOOKING = re.compile(
    r"^[+-]?(?:(?:[0-9]+(?::[0-9]+)+)|(?:0b[01]+)|(?:[0-9][0-9_]*[0-9]))$"
)


NUMERIC_LOOKING = re.compile(
    r"^[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|[0-9]+|(?:[0-9]+\.[0-9]*)|(?:\.[0-9]+)|"
    r"(?:[0-9]+[eE][+-]?[0-9]+)|(?:[0-9]+\.[0-9]*[eE][+-]?[0-9]+)|"
    r"(?:\.[0-9]+[eE][+-]?[0-9]+)|\.nan|\.NaN|\.NAN|\.inf|\.Inf|\.INF)$"
)


def _serializer_error(code: str, message: str, path: str, details: Optional[Dict[str, Any]] = None) -> None:
    merged = dict(details or {})
    merged["path"] = path
    raise YamlCageError(code, message, merged)


def _escape_double_quoted_string(value: str) -> Optional[str]:
    output = ['"']
    for character in value:
        code = ord(character)
        if is_high_surrogate(code) or is_low_surrogate(code):
            return None
        if character == '"':
            output.append('\\"')
        elif character == "\\":
            output.append("\\\\")
        elif character == "\n":
            output.append("\\n")
        elif character == "\t":
            output.append("\\t")
        elif character == "\r":
            output.append("\\r")
        elif code == 0x08:
            output.append("\\b")
        elif code == 0x0C:
            output.append("\\f")
        elif code == 0x0B:
            output.append("\\x0b")
        elif code < 0x20 or 0x7F <= code <= 0x9F or code in (0x2028, 0x2029):
            output.append("\\u" + format(code, "04x"))
        else:
            output.append(character)
    output.append('"')
    return "".join(output)


def _can_use_plain_string(value: str) -> bool:
    if value == "":
        return False
    if value != value.strip():
        return False
    if (
        value in YAML12_WORDS
        or value in YAML11_AMBIGUOUS_WORDS
        or NUMERIC_LOOKING.match(value)
        or NONFINITE_LOOKING.match(value)
        or YAML11_NUMERIC_LOOKING.match(value)
    ):
        return False
    if re.match(r"^[+-]?0[0-9]+$", value):
        return False
    if value[0] in PLAIN_FORBIDDEN_START:
        return False
    if ": " in value or " #" in value or "\n" in value or "\r" in value or "\t" in value:
        return False
    if re.search(r"[\[\]\{\},]", value):
        return False
    for character in value:
        code = ord(character)
        if code < 0x20 or 0x7F <= code <= 0x9F or is_high_surrogate(code) or is_low_surrogate(code):
            return False
    return True


def _quote_yaml_string(value: str) -> Optional[str]:
    if _can_use_plain_string(value):
        return value
    return _escape_double_quoted_string(value)


def _format_scalar(value: Any, path: str) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if type(value) is int:
        return str(value)
    if type(value) is float:
        if not math.isfinite(value):
            _serializer_error(_ERROR["UNSUPPORTED_VALUE"], "non-finite numbers cannot be serialized", path, {"actual": str(value)})
        return repr(value)
    if isinstance(value, str):
        quoted = _quote_yaml_string(value)
        if quoted is None:
            _serializer_error(_ERROR["LONE_SURROGATE"], "strings with lone UTF-16 surrogates cannot be serialized", path)
        return quoted
    _serializer_error(_ERROR["UNSUPPORTED_VALUE"], "only null, booleans, finite numbers, strings, lists, and dicts can be serialized", path, {
        "actual": type(value).__name__,
    })
    raise AssertionError("unreachable")


def _is_supported_mapping(value: Any) -> bool:
    return type(value) is dict


def _is_supported_sequence(value: Any) -> bool:
    return type(value) is list


def stringify_safe_yaml(value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> str:
    """Serialize safe plain Python values to bounded canonical YAML 1.2."""

    merged = options_from_arguments(options, overrides)
    merged["allow_multi_document"] = False
    normalized = normalize_options(merged)
    parts = []
    output_bytes = 0

    def emit_line(indent: int, text: str, path: str) -> None:
        nonlocal output_bytes
        line = " " * indent + text + "\n"
        output_bytes += utf8_byte_length(line)
        if output_bytes > normalized["max_output_bytes"]:
            _serializer_error(_ERROR["MAX_OUTPUT_BYTES"], "YAML output byte limit exceeded", path, {
                "limit": normalized["max_output_bytes"],
                "actual": output_bytes,
            })
        parts.append(line)

    if not isinstance(value, (dict, list)):
        emit_line(0, _format_scalar(value, "$"), "$")
        return "".join(parts)

    ancestors = set()
    actions = [{"type": "node", "node": value, "indent": 0, "path": "$", "root": True}]
    while actions:
        action = actions.pop()
        action_type = action["type"]
        if action_type == "leave":
            ancestors.discard(id(action["node"]))
            continue
        if action_type == "node":
            node = action["node"]
            if not isinstance(node, (dict, list)):
                emit_line(action["indent"], _format_scalar(node, action["path"]), action["path"])
                continue
            if not _is_supported_mapping(node) and not _is_supported_sequence(node):
                _serializer_error(_ERROR["UNSUPPORTED_VALUE"], "only exact dict and list containers can be serialized", action["path"], {"actual": type(node).__name__})
            if id(node) in ancestors:
                _serializer_error(_ERROR["CYCLE_DETECTED"], "cyclic values cannot be serialized", action["path"])
            is_array = isinstance(node, list)
            keys = list(range(len(node))) if is_array else list(node.keys())
            if not keys:
                if action.get("root"):
                    emit_line(action["indent"], "[]" if is_array else "{}", action["path"])
                continue
            ancestors.add(id(node))
            actions.append({"type": "leave", "node": node})
            if is_array:
                for index in range(len(node) - 1, -1, -1):
                    actions.append({"type": "arrayItem", "node": node, "index": index, "indent": action["indent"], "path": action["path"] + "[" + str(index) + "]"})
            else:
                for key in reversed(keys):
                    actions.append({"type": "mapEntry", "node": node, "key": key, "indent": action["indent"], "path": action["path"] + "." + str(key)})
            continue

        if action_type == "arrayItem":
            child = action["node"][action["index"]]
            if isinstance(child, (dict, list)):
                if not _is_supported_mapping(child) and not _is_supported_sequence(child):
                    _serializer_error(_ERROR["UNSUPPORTED_VALUE"], "only exact dict and list containers can be serialized", action["path"], {"actual": type(child).__name__})
                empty = len(child) == 0
                if empty:
                    emit_line(action["indent"], "- " + ("[]" if isinstance(child, list) else "{}"), action["path"])
                else:
                    emit_line(action["indent"], "-", action["path"])
                    actions.append({"type": "node", "node": child, "indent": action["indent"] + 2, "path": action["path"], "root": False})
            else:
                emit_line(action["indent"], "- " + _format_scalar(child, action["path"]), action["path"])
            continue

        if action_type == "mapEntry":
            key = action["key"]
            if not isinstance(key, str):
                _serializer_error(_ERROR["UNSUPPORTED_VALUE"], "only string mapping keys can be serialized", action["path"], {"actual": type(key).__name__})
            if key in DANGEROUS_KEYS:
                _serializer_error(_ERROR["PROTOTYPE_KEY"], "dangerous object keys cannot be serialized", action["path"], {"key": key})
            encoded_key = _quote_yaml_string(key)
            if encoded_key is None:
                _serializer_error(_ERROR["LONE_SURROGATE"], "keys with lone UTF-16 surrogates cannot be serialized", action["path"], {"key": key})
            child = action["node"][key]
            if isinstance(child, (dict, list)):
                if not _is_supported_mapping(child) and not _is_supported_sequence(child):
                    _serializer_error(_ERROR["UNSUPPORTED_VALUE"], "only exact dict and list containers can be serialized", action["path"], {"actual": type(child).__name__})
                empty = len(child) == 0
                if empty:
                    emit_line(action["indent"], encoded_key + ": " + ("[]" if isinstance(child, list) else "{}"), action["path"])
                else:
                    emit_line(action["indent"], encoded_key + ":", action["path"])
                    actions.append({"type": "node", "node": child, "indent": action["indent"] + 2, "path": action["path"], "root": False})
            else:
                emit_line(action["indent"], encoded_key + ": " + _format_scalar(child, action["path"]), action["path"])
    return "".join(parts)
