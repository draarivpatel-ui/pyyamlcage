"""Strict YAML 1.2 Core Schema security parser and pre-parse auditor."""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple

from ._unicode import (
    combine_surrogate_pair,
    is_bidi_control,
    is_high_surrogate,
    is_low_surrogate,
    is_unicode_noncharacter,
    is_yaml_control_character,
    utf8_byte_length,
)
from .errors import (
    AuditResult,
    Finding,
    YamlCageError,
    YamlStats,
    YAMLCAGE_ERROR_CODES,
    finding_from_error,
    make_finding,
)
from .options import merge_options, normalize_options, options_from_arguments


_ERROR = YAMLCAGE_ERROR_CODES
DANGEROUS_KEYS = frozenset(("__proto__", "constructor", "prototype"))
SAFE_CORE_TAGS = frozenset(("!!str", "!!int", "!!float", "!!bool", "!!null", "!!map", "!!seq"))
MAX_SAFE_INTEGER = (1 << 53) - 1

_INT_RE = re.compile(r"^[+-]?[0-9]+$")
_HEX_RE = re.compile(r"^[+-]?0x[0-9a-fA-F]+$")
_OCT_RE = re.compile(r"^[+-]?0o[0-7]+$")
_FLOAT_RE = re.compile(
    r"^[+-]?(?:(?:[0-9]+\.[0-9]*)|(?:\.[0-9]+)|(?:[0-9]+[eE][+-]?[0-9]+)|"
    r"(?:[0-9]+\.[0-9]*[eE][+-]?[0-9]+)|(?:\.[0-9]+[eE][+-]?[0-9]+))$"
)
_TAG_INT_RE = re.compile(r"^[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|[0-9]+)$")
_BLOCK_SCALAR_HEADER_RE = re.compile(r"^[|>](?:[+-]|[1-9]|[+-][1-9]|[1-9][+-])?$")
_ANCHOR_CHAR_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_CHAR_RE = re.compile("[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

YAML11_AMBIGUOUS_WORDS = frozenset((
    "y", "Y", "yes", "Yes", "YES",
    "n", "N", "no", "No", "NO",
    "on", "On", "ON", "off", "Off", "OFF",
))


class _Context:
    __slots__ = (
        "options",
        "nodes",
        "aliases",
        "expanded_nodes",
        "max_depth_seen",
        "warnings",
        "anchors",
        "open_anchors",
        "open_anchor_names",
    )

    def __init__(self, options: Dict[str, Any]) -> None:
        self.options = options
        self.nodes = 0
        self.aliases = 0
        self.expanded_nodes = 0
        self.max_depth_seen = 0
        self.warnings = []  # type: List[Dict[str, Any]]
        self.anchors = {}  # type: Dict[str, Dict[str, Any]]
        self.open_anchors = []  # type: List[Dict[str, Any]]
        self.open_anchor_names = set()  # type: set[str]


class _LineEntry:
    __slots__ = ("text", "line", "virtual", "virtual_indent")

    def __init__(self, text: str, line: int, virtual: bool = False, virtual_indent: int = 0) -> None:
        self.text = text
        self.line = line
        self.virtual = virtual
        self.virtual_indent = virtual_indent


class _Frame:
    __slots__ = (
        "kind",
        "indent",
        "depth",
        "meta",
        "items",
        "object",
        "explicit_keys",
        "merges",
        "merge_seen",
        "pending_key",
        "pending_key_line",
        "pending_key_column",
        "key_count",
    )

    def __init__(self, kind: str, indent: int, depth: int, meta: Optional[Dict[str, Any]]) -> None:
        self.kind = kind
        self.indent = indent
        self.depth = depth
        self.meta = meta if meta is not None else {"tag": None, "anchor": None, "anchor_record": None}
        self.items = []  # type: List[Any]
        self.object = {}  # type: Dict[str, Any]
        self.explicit_keys = set()  # type: set[str]
        self.merges = []  # type: List[Any]
        self.merge_seen = False
        self.pending_key = None  # type: Optional[str]
        self.pending_key_line = None  # type: Optional[int]
        self.pending_key_column = None  # type: Optional[int]
        self.key_count = 0


def _create_context(options: Dict[str, Any]) -> _Context:
    return _Context(options)


def _count_node(ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    ctx.nodes += 1
    if ctx.nodes > ctx.options["max_nodes"]:
        raise YamlCageError(_ERROR["MAX_NODES"], "YAML node count limit exceeded", {
            "line": line,
            "column": column,
            "limit": ctx.options["max_nodes"],
            "actual": ctx.nodes,
        })


def _enter_collection(ctx: _Context, depth: int, line: Optional[int], column: Optional[int]) -> None:
    if depth > ctx.max_depth_seen:
        ctx.max_depth_seen = depth
    effective_limit = ctx.options["max_depth"]
    if depth > effective_limit:
        raise YamlCageError(_ERROR["MAX_DEPTH"], "YAML nesting depth limit exceeded", {
            "line": line,
            "column": column,
            "depth": depth,
            "limit": effective_limit,
            "actual": depth,
        })


def _syntax_error(message: str, line: Optional[int], column: Optional[int], details: Optional[Dict[str, Any]] = None) -> None:
    merged = {"line": line, "column": column}
    if details:
        merged.update(details)
    raise YamlCageError(_ERROR["SYNTAX_ERROR"], message, merged)


def _is_whitespace(ch: str) -> bool:
    return ch in (" ", "\t", "\n", "\r")


def _position_at(text: str, index: int) -> Tuple[int, int]:
    line = 1
    column = 1
    for cursor in range(min(index, len(text))):
        if text[cursor] == "\n":
            line += 1
            column = 1
        else:
            column += 1
    return line, column


def _validate_characters(text: str) -> None:
    surrogate = _SURROGATE_RE.search(text)
    if surrogate is not None:
        line, column = _position_at(text, surrogate.start())
        raise YamlCageError(_ERROR["LONE_SURROGATE"], "input contains a UTF-16 surrogate code unit", {
            "position": surrogate.start(),
            "line": line,
            "column": column,
        })
    control = _CONTROL_CHAR_RE.search(text)
    if control is not None:
        line, column = _position_at(text, control.start())
        raise YamlCageError(_ERROR["CONTROL_CHARACTER"], "input contains a forbidden control character", {
            "position": control.start(),
            "line": line,
            "column": column,
        })
    bidi = _BIDI_CHAR_RE.search(text)
    if bidi is not None:
        line, column = _position_at(text, bidi.start())
        raise YamlCageError(_ERROR["CONTROL_CHARACTER"], "input contains a bidirectional formatting control", {
            "position": bidi.start(),
            "line": line,
            "column": column,
        })
    for index, ch in enumerate(text):
        codepoint = ord(ch)
        if is_unicode_noncharacter(codepoint):
            line, column = _position_at(text, index)
            raise YamlCageError(_ERROR["INVALID_INPUT"], "input contains a Unicode noncharacter", {
                "position": index,
                "line": line,
                "column": column,
            })


def _is_bytes_input(value: Any) -> bool:
    return isinstance(value, (bytes, bytearray, memoryview))


def _bytes_length(value: Any) -> int:
    if isinstance(value, memoryview):
        return value.nbytes
    return memoryview(value).nbytes


def _copy_bytes_input(value: Any) -> bytes:
    if type(value) is bytes:
        return value
    if isinstance(value, memoryview):
        return value.tobytes()
    return memoryview(value).tobytes()


def _decode_yaml_bytes(input_value: Any, options: Dict[str, Any]) -> str:
    if not _is_bytes_input(input_value):
        raise YamlCageError(_ERROR["INVALID_INPUT"], "input must be a string or a bytes-like object", {"key": "input"})
    try:
        initial_length = _bytes_length(input_value)
    except (TypeError, ValueError):
        raise YamlCageError(_ERROR["INVALID_INPUT"], "bytes-like input is released or not readable", {"key": "input"})
    if initial_length > options["max_bytes"]:
        raise YamlCageError(_ERROR["MAX_BYTES"], "YAML byte size limit exceeded", {
            "limit": options["max_bytes"],
            "actual": initial_length,
        })
    try:
        data = _copy_bytes_input(input_value)
    except (TypeError, ValueError):
        raise YamlCageError(_ERROR["INVALID_INPUT"], "bytes-like input is released or not readable", {"key": "input"})
    if len(data) > options["max_bytes"]:
        raise YamlCageError(_ERROR["MAX_BYTES"], "YAML byte size limit exceeded", {
            "limit": options["max_bytes"],
            "actual": len(data),
        })
    if data.startswith(b"\xff\xfe\x00\x00") or data.startswith(b"\x00\x00\xfe\xff") or data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        raise YamlCageError(_ERROR["INVALID_UTF8"], "UTF-16 and UTF-32 byte order marks are rejected", {"position": 0})
    offset = 0
    if data.startswith(b"\xef\xbb\xbf"):
        if options["reject_bom"]:
            raise YamlCageError(_ERROR["BOM_REJECTED"], "UTF-8 byte order mark is rejected", {"position": 0})
        offset = 3
    try:
        return data[offset:].decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise YamlCageError(_ERROR["INVALID_UTF8"], "input is not valid UTF-8", {"position": offset + error.start})


def _normalize_yaml_input(input_value: Any, options: Dict[str, Any]) -> str:
    already_validated = False
    if isinstance(input_value, str):
        _validate_characters(input_value)
        already_validated = True
        size = utf8_byte_length(input_value)
        if size > options["max_bytes"]:
            raise YamlCageError(_ERROR["MAX_BYTES"], "YAML byte size limit exceeded", {
                "limit": options["max_bytes"],
                "actual": size,
            })
        text = input_value
        if text.startswith("\ufeff"):
            if options["reject_bom"]:
                raise YamlCageError(_ERROR["BOM_REJECTED"], "Unicode byte order mark is rejected", {"position": 0})
            text = text[1:]
    elif _is_bytes_input(input_value):
        text = _decode_yaml_bytes(input_value, options)
    else:
        raise YamlCageError(_ERROR["INVALID_INPUT"], "input must be a string or a bytes-like object", {"key": "input"})
    if not already_validated:
        _validate_characters(text)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _trim_end_spaces_and_tabs(text: str) -> str:
    return text.rstrip(" \t")


def _trim_end_flow_whitespace(text: str) -> str:
    return text.rstrip(" \t\n\r")


def _strip_comment(text: str) -> str:
    if "#" not in text:
        return _trim_end_spaces_and_tabs(text)
    in_single = False
    in_double = False
    index = 0
    while index < len(text):
        ch = text[index]
        if in_single:
            if ch == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                in_single = False
            index += 1
            continue
        if in_double:
            if ch == "\\":
                index += 2
                continue
            if ch == '"':
                in_double = False
            index += 1
            continue
        previous = text[index - 1] if index > 0 else ""
        quote_start = index == 0 or previous in (" ", "\t", ":", "-", "[", "{", ",")
        if ch == "'" and quote_start:
            in_single = True
            index += 1
            continue
        if ch == '"' and quote_start:
            in_double = True
            index += 1
            continue
        if ch == "#" and (index == 0 or previous in (" ", "\t")):
            return _trim_end_spaces_and_tabs(text[:index])
        index += 1
    return _trim_end_spaces_and_tabs(text)


def _line_is_significant(raw: str) -> bool:
    return _strip_comment(raw).strip() != ""


def _split_documents(text: str) -> List[Dict[str, Any]]:
    split_lines = text.split("\n")
    if text.endswith("\n"):
        split_lines.pop()
    physical_lines = [_LineEntry(source, index + 1) for index, source in enumerate(split_lines)]
    documents = []  # type: List[Dict[str, Any]]
    current = []  # type: List[_LineEntry]
    current_has_significant = False
    open_document = False
    ended = False
    current_start_line = 1
    saw_yaml_directive = False

    def push_document() -> None:
        nonlocal current, current_has_significant, open_document, saw_yaml_directive
        documents.append({"lines": current, "start_line": current_start_line})
        current = []
        current_has_significant = False
        open_document = False
        saw_yaml_directive = False

    for entry in physical_lines:
        raw = entry.text
        uncommented = _strip_comment(raw)
        trimmed = uncommented.strip()
        starts_at_column_zero = raw.startswith("---") or raw.startswith("...")
        if starts_at_column_zero and raw.startswith("---"):
            if trimmed != "---":
                _syntax_error("inline content after a document start marker is outside the safe subset", entry.line, 1)
            if open_document or current_has_significant:
                push_document()
            current = []
            current_has_significant = False
            open_document = True
            ended = False
            current_start_line = entry.line
            continue
        if starts_at_column_zero and raw.startswith("..."):
            if trimmed != "...":
                _syntax_error("inline content after a document end marker is outside the safe subset", entry.line, 1)
            if not open_document and not current_has_significant:
                _syntax_error("document end marker without a document", entry.line, 1)
            push_document()
            ended = True
            current_start_line = entry.line + 1
            continue
        if raw.startswith("%"):
            if raw.startswith("%TAG") and (len(raw) == 4 or raw[4] in (" ", "\t")):
                raise YamlCageError(_ERROR["UNSAFE_TAG"], "%TAG directives are forbidden", {"line": entry.line, "column": 1})
            if not re.match(r"^%YAML[ 	]+1\.2[ 	]*$", uncommented):
                _syntax_error("unsupported YAML directive", entry.line, 1)
            if open_document or current_has_significant:
                _syntax_error("YAML directives must precede their document", entry.line, 1)
            if saw_yaml_directive:
                _syntax_error("duplicate YAML version directive", entry.line, 1)
            saw_yaml_directive = True
            continue
        if ended:
            if _line_is_significant(raw):
                _syntax_error("content after a document end marker must start with a document marker", entry.line, 1)
            continue
        current.append(entry)
        if _line_is_significant(raw):
            current_has_significant = True
            open_document = True
    if open_document or current_has_significant or not documents:
        if not ended or current_has_significant or open_document:
            push_document()
    return documents


def _indentation_of(raw: str, line_number: int) -> int:
    indent = len(raw) - len(raw.lstrip(" "))
    if indent < len(raw) and raw[indent] == "\t":
        _syntax_error("tab indentation is forbidden", line_number, indent + 1)
    return indent


class _LineCursor:
    def __init__(self, lines: List[_LineEntry]) -> None:
        self.lines = lines
        self.index = 0
        self.pending = []  # type: List[_LineEntry]
        self.cache = {}  # type: Dict[int, Dict[str, Any]]

    def inspect_entry(self, entry: _LineEntry) -> Dict[str, Any]:
        key = None if entry.virtual else entry.line
        if key is not None and key in self.cache:
            return self.cache[key]
        indent = entry.virtual_indent if entry.virtual else _indentation_of(entry.text, entry.line)
        raw_content = entry.text if entry.virtual else entry.text[indent:]
        content = _trim_end_spaces_and_tabs(_strip_comment(raw_content))
        inspected = {
            "entry": entry,
            "indent": indent,
            "content": content,
            "line": entry.line,
            "blank": content.strip() == "",
        }
        if key is not None:
            self.cache[key] = inspected
        return inspected

    def peek(self) -> Optional[Dict[str, Any]]:
        if self.pending:
            return self.inspect_entry(self.pending[0])
        while self.index < len(self.lines):
            inspected = self.inspect_entry(self.lines[self.index])
            if not inspected["blank"]:
                return inspected
            self.index += 1
        return None

    def consume(self) -> Optional[Dict[str, Any]]:
        if self.pending:
            return self.inspect_entry(self.pending.pop(0))
        if self.index < len(self.lines):
            inspected = self.inspect_entry(self.lines[self.index])
            self.index += 1
            return inspected
        return None

    def push_virtual(self, indent: int, content: str, line: int) -> None:
        self.pending.insert(0, _LineEntry(content, line, True, indent))


def _scan_quoted_token(text: str, start: int) -> Optional[Dict[str, int]]:
    quote = text[start]
    if quote not in ("'", '"'):
        return None
    cursor = start + 1
    if quote == "'":
        while cursor < len(text):
            if text[cursor] == "'":
                if cursor + 1 < len(text) and text[cursor + 1] == "'":
                    cursor += 2
                    continue
                return {"end": cursor + 1}
            cursor += 1
        return None
    while cursor < len(text):
        if text[cursor] == "\\":
            cursor += 2
            continue
        if text[cursor] == '"':
            return {"end": cursor + 1}
        cursor += 1
    return None


def _split_mapping_key(content: str) -> Optional[Dict[str, Any]]:
    if not content:
        return None
    if content[0] in ("'", '"'):
        parsed = _scan_quoted_token(content, 0)
        if parsed is None:
            return None
        cursor = parsed["end"]
        while cursor < len(content) and content[cursor] in (" ", "\t"):
            cursor += 1
        if cursor >= len(content) or content[cursor] != ":":
            return None
        if cursor + 1 < len(content) and content[cursor + 1] not in (" ", "\t"):
            return None
        value_start = cursor + 1
        while value_start < len(content) and content[value_start] in (" ", "\t"):
            value_start += 1
        return {
            "key_token": content[:parsed["end"]],
            "key_end": parsed["end"],
            "value_start": value_start,
            "colon": cursor,
            "quoted": True,
        }
    if content[0] in ("-", "?", ":", "[", "{", "#"):
        return None
    for cursor, ch in enumerate(content):
        if ch == ":" and (cursor + 1 == len(content) or content[cursor + 1] in (" ", "\t")):
            key_token = _trim_end_spaces_and_tabs(content[:cursor])
            if not key_token:
                return None
            value_start = cursor + 1
            while value_start < len(content) and content[value_start] in (" ", "\t"):
                value_start += 1
            return {
                "key_token": key_token,
                "key_end": cursor,
                "value_start": value_start,
                "colon": cursor,
                "quoted": False,
            }
        if ch in ("[", "{", "]", "}", ","):
            return None
    return None


def _decode_single_quoted(token: str, line: Optional[int], column: Optional[int]) -> str:
    if len(token) < 2 or not token.startswith("'") or not token.endswith("'"):
        _syntax_error("unterminated single-quoted scalar", line, column)
    return token[1:-1].replace("''", "'")


def _codepoint_from_hex(hex_text: str, expected_length: int, line: Optional[int], column: Optional[int]) -> int:
    if len(hex_text) != expected_length or not re.match(r"^[0-9a-fA-F]+$", hex_text):
        _syntax_error("invalid hexadecimal Unicode escape", line, column)
    return int(hex_text, 16)


def _validate_decoded_codepoint(codepoint: int, line: Optional[int], column: Optional[int]) -> None:
    if is_yaml_control_character(codepoint) or is_bidi_control(codepoint):
        raise YamlCageError(_ERROR["CONTROL_CHARACTER"], "escaped scalar contains a forbidden control or bidirectional formatting character", {
            "line": line,
            "column": column,
        })
    if is_unicode_noncharacter(codepoint):
        raise YamlCageError(_ERROR["INVALID_INPUT"], "escaped scalar contains a Unicode noncharacter", {
            "line": line,
            "column": column,
        })


def _decode_double_quoted(token: str, line: Optional[int], column: Optional[int]) -> str:
    if len(token) < 2 or not token.startswith('"') or not token.endswith('"'):
        _syntax_error("unterminated double-quoted scalar", line, column)
    body = token[1:-1]
    output = []  # type: List[str]
    pending_high = None  # type: Optional[int]

    def append_codepoint(codepoint: int) -> None:
        nonlocal pending_high
        if pending_high is not None:
            if is_low_surrogate(codepoint):
                combined = combine_surrogate_pair(pending_high, codepoint)
                _validate_decoded_codepoint(combined, line, column)
                output.append(chr(combined))
                pending_high = None
                return
            raise YamlCageError(_ERROR["LONE_SURROGATE"], "scalar contains a high surrogate without a following low surrogate", {
                "line": line,
                "column": column,
            })
        if is_high_surrogate(codepoint):
            pending_high = codepoint
            return
        if is_low_surrogate(codepoint):
            raise YamlCageError(_ERROR["LONE_SURROGATE"], "scalar contains a lone low surrogate", {
                "line": line,
                "column": column,
            })
        _validate_decoded_codepoint(codepoint, line, column)
        output.append(chr(codepoint))

    simple_escapes = {
        "n": 0x0A,
        "t": 0x09,
        "r": 0x0D,
        "\\": 0x5C,
        '"': 0x22,
        "0": 0x00,
        "a": 0x07,
        "b": 0x08,
        "f": 0x0C,
        "v": 0x0B,
        "e": 0x1B,
        "s": 0x20,
        "N": 0x85,
        "_": 0xA0,
        "L": 0x2028,
        "P": 0x2029,
    }

    cursor = 0
    while cursor < len(body):
        ch = body[cursor]
        if ch != "\\":
            append_codepoint(ord(ch))
            cursor += 1
            continue
        cursor += 1
        if cursor >= len(body):
            _syntax_error("trailing backslash in double-quoted scalar", line, column)
        esc = body[cursor]
        if esc in simple_escapes:
            append_codepoint(simple_escapes[esc])
        elif esc in ("x", "u", "U"):
            length = 2 if esc == "x" else 4 if esc == "u" else 8
            hex_text = body[cursor + 1:cursor + 1 + length]
            codepoint = _codepoint_from_hex(hex_text, length, line, column)
            if codepoint > 0x10FFFF:
                _syntax_error("Unicode escape is outside the Unicode range", line, column)
            append_codepoint(codepoint)
            cursor += length
        else:
            _syntax_error("unsupported escape in double-quoted scalar", line, column)
        cursor += 1

    if pending_high is not None:
        raise YamlCageError(_ERROR["LONE_SURROGATE"], "scalar contains a high surrogate without a following low surrogate", {
            "line": line,
            "column": column,
        })
    return "".join(output)


def _decode_key_token(key_token: str, quoted: bool, line: Optional[int], column: Optional[int]) -> str:
    if not quoted:
        return key_token
    if key_token.startswith("'"):
        return _decode_single_quoted(key_token, line, column)
    return _decode_double_quoted(key_token, line, column)


def _validate_key(key: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    length = utf8_byte_length(key)
    if length > ctx.options["max_key_length"]:
        raise YamlCageError(_ERROR["MAX_KEY_LENGTH"], "mapping key length limit exceeded", {
            "line": line,
            "column": column,
            "key": key,
            "limit": ctx.options["max_key_length"],
            "actual": length,
        })
    if key in DANGEROUS_KEYS and ctx.options["proto_policy"] == "reject":
        raise YamlCageError(_ERROR["PROTOTYPE_KEY"], "mapping key can mutate object prototypes", {
            "line": line,
            "column": column,
            "key": key,
        })


def _validate_string_length(value: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    length = utf8_byte_length(value)
    if length > ctx.options["max_string_length"]:
        raise YamlCageError(_ERROR["MAX_STRING_LENGTH"], "string scalar length limit exceeded", {
            "line": line,
            "column": column,
            "limit": ctx.options["max_string_length"],
            "actual": length,
        })


def _note_norway_scalar(raw: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    if not ctx.options["warn_norway_scalars"] or raw not in YAML11_AMBIGUOUS_WORDS:
        return
    ctx.warnings.append({
        "code": _ERROR["NORWAY_AMBIGUITY_WARN"],
        "severity": "warning",
        "message": "scalar stays a string in YAML 1.2 but is a boolean in YAML 1.1",
        "line": line,
        "column": column,
        "actual": raw,
    })


def _number_digit_count(raw: str) -> int:
    return sum(1 for character in raw if "0" <= character <= "9")


def _check_digit_count(count: int, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    if count > ctx.options["max_number_digits"]:
        raise YamlCageError(_ERROR["MAX_NUMBER_DIGITS"], "maximum number digit count exceeded", {
            "line": line,
            "column": column,
            "limit": ctx.options["max_number_digits"],
            "actual": count,
        })


def _check_number_digits(raw: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    _check_digit_count(_number_digit_count(raw), ctx, line, column)


def _parse_decimal_integer_digits(digits: str) -> int:
    value = 0
    cursor = 0
    while cursor < len(digits):
        chunk = digits[cursor:cursor + 18]
        value = value * (10 ** len(chunk)) + int(chunk)
        cursor += len(chunk)
    return value


def _validate_integer_result(value: int, raw: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> int:
    if ctx.options["reject_unsafe_integers"] and abs(value) > MAX_SAFE_INTEGER:
        raise YamlCageError(_ERROR["UNSAFE_INTEGER"], "integer literal is outside the exact IEEE-754 safe integer range", {
            "line": line,
            "column": column,
            "actual": raw,
            "limit": MAX_SAFE_INTEGER,
        })
    return value


def _has_nonzero_significant_digit(raw: str) -> bool:
    mantissa = raw.lstrip("+-").split("e")[0].split("E")[0]
    return any("1" <= character <= "9" for character in mantissa)


def _resolve_plain_scalar(raw: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> Any:
    if raw == "" or raw in ("null", "Null", "NULL", "~"):
        return None
    if raw in ("true", "True", "TRUE"):
        return True
    if raw in ("false", "False", "FALSE"):
        return False
    lowered = raw.lower()
    unsigned_nonfinite = lowered.lstrip("+-")
    if unsigned_nonfinite in ("nan", "inf", "infinity", ".nan", ".inf"):
        if not ctx.options["allow_non_finite"]:
            raise YamlCageError(_ERROR["NON_FINITE_NUMBER"], "non-finite YAML numbers are forbidden", {
                "line": line,
                "column": column,
                "actual": raw,
            })
        if unsigned_nonfinite in ("nan", ".nan"):
            return float("nan")
        return float("-inf") if raw.startswith("-") else float("inf")
    if _HEX_RE.match(raw):
        negative = raw.startswith("-")
        digits = raw[3:] if raw[0] in "+-" else raw[2:]
        _check_digit_count(len(digits), ctx, line, column)
        value = int(digits, 16)
        if negative:
            value = -value
        return _validate_integer_result(value, raw, ctx, line, column)
    if _OCT_RE.match(raw):
        negative = raw.startswith("-")
        digits = raw[3:] if raw[0] in "+-" else raw[2:]
        _check_digit_count(len(digits), ctx, line, column)
        value = int(digits, 8)
        if negative:
            value = -value
        return _validate_integer_result(value, raw, ctx, line, column)
    if _INT_RE.match(raw):
        _check_number_digits(raw, ctx, line, column)
        negative = raw.startswith("-")
        digits = raw.lstrip("+-")
        value = _parse_decimal_integer_digits(digits)
        if negative:
            value = -value
        return _validate_integer_result(value, raw, ctx, line, column)
    if _FLOAT_RE.match(raw):
        _check_number_digits(raw, ctx, line, column)
        try:
            value = float(raw)
        except (ValueError, OverflowError):
            value = float("-inf") if raw.startswith("-") else float("inf")
        if not math.isfinite(value):
            if not ctx.options["allow_non_finite"]:
                raise YamlCageError(_ERROR["NON_FINITE_NUMBER"], "numeric literal overflows the finite double range", {
                    "line": line,
                    "column": column,
                    "actual": raw,
                })
            return value
        if value == 0.0 and _has_nonzero_significant_digit(raw):
            raise YamlCageError(_ERROR["NON_FINITE_NUMBER"], "nonzero numeric literal underflows the finite double range", {
                "line": line,
                "column": column,
                "actual": raw,
            })
        if ctx.options["reject_unsafe_integers"] and value.is_integer() and abs(value) > MAX_SAFE_INTEGER:
            raise YamlCageError(_ERROR["UNSAFE_INTEGER"], "integer numeric literal is outside the exact IEEE-754 safe integer range", {
                "line": line,
                "column": column,
                "actual": raw,
                "limit": MAX_SAFE_INTEGER,
            })
        return value
    _note_norway_scalar(raw, ctx, line, column)
    _validate_string_length(raw, ctx, line, column)
    return raw


def _parse_tagged_scalar(tag: str, value: Any, ctx: _Context, line: Optional[int], column: Optional[int]) -> Any:
    if tag == "!!str":
        if isinstance(value, (dict, list)):
            raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!str node is not a scalar", {"line": line, "column": column, "tag": tag})
        if isinstance(value, str):
            return value
        if value is None:
            return "null"
        if value is True:
            return "true"
        if value is False:
            return "false"
        return str(value)
    if tag == "!!null":
        if value is None or value in ("null", "Null", "NULL", "~", ""):
            return None
        raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!null scalar is not null", {"line": line, "column": column, "tag": tag})
    if tag == "!!bool":
        if value is True or value in ("true", "True", "TRUE"):
            return True
        if value is False or value in ("false", "False", "FALSE"):
            return False
        raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!bool scalar is not a YAML 1.2 boolean", {"line": line, "column": column, "tag": tag})
    if tag == "!!int":
        if type(value) is int:
            return value
        if isinstance(value, str) and _TAG_INT_RE.match(value):
            _check_number_digits(value, ctx, line, column)
            negative = value.startswith("-")
            unsigned = value.lstrip("+-")
            if unsigned.startswith(("0x", "0X")):
                parsed = int(unsigned[2:], 16)
            elif unsigned.startswith(("0o", "0O")):
                parsed = int(unsigned[2:], 8)
            else:
                parsed = _parse_decimal_integer_digits(unsigned)
            parsed = -parsed if negative else parsed
            return _validate_integer_result(parsed, value, ctx, line, column)
        raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!int scalar is not an integer", {"line": line, "column": column, "tag": tag})
    if tag == "!!float":
        if type(value) in (int, float):
            numeric_value = float(value)
            if ctx.options["reject_unsafe_integers"] and numeric_value.is_integer() and abs(numeric_value) > MAX_SAFE_INTEGER:
                raise YamlCageError(_ERROR["UNSAFE_INTEGER"], "integer numeric literal is outside the exact IEEE-754 safe integer range", {
                    "line": line,
                    "column": column,
                    "actual": str(value),
                    "limit": MAX_SAFE_INTEGER,
                })
            return numeric_value
        lowered_nonfinite = value.lower() if isinstance(value, str) else ""
        unsigned_nonfinite = lowered_nonfinite.lstrip("+-")
        if isinstance(value, str) and unsigned_nonfinite in ("nan", "inf", "infinity", ".nan", ".inf"):
            if not ctx.options["allow_non_finite"]:
                raise YamlCageError(_ERROR["NON_FINITE_NUMBER"], "non-finite YAML numbers are forbidden", {
                    "line": line,
                    "column": column,
                    "actual": value,
                })
            if unsigned_nonfinite in ("nan", ".nan"):
                return float("nan")
            return float("-inf") if value.startswith("-") else float("inf")
        if isinstance(value, str) and _FLOAT_RE.match(value):
            _check_number_digits(value, ctx, line, column)
            try:
                parsed_float = float(value)
            except (ValueError, OverflowError):
                parsed_float = float("-inf") if value.startswith("-") else float("inf")
            if not math.isfinite(parsed_float):
                if not ctx.options["allow_non_finite"]:
                    raise YamlCageError(_ERROR["NON_FINITE_NUMBER"], "numeric literal overflows the finite double range", {
                        "line": line,
                        "column": column,
                        "actual": value,
                    })
                return parsed_float
            if parsed_float == 0.0 and _has_nonzero_significant_digit(value):
                raise YamlCageError(_ERROR["NON_FINITE_NUMBER"], "nonzero numeric literal underflows the finite double range", {
                    "line": line,
                    "column": column,
                    "actual": value,
                })
            if ctx.options["reject_unsafe_integers"] and parsed_float.is_integer() and abs(parsed_float) > MAX_SAFE_INTEGER:
                raise YamlCageError(_ERROR["UNSAFE_INTEGER"], "integer numeric literal is outside the exact IEEE-754 safe integer range", {
                    "line": line,
                    "column": column,
                    "actual": value,
                    "limit": MAX_SAFE_INTEGER,
                })
            return parsed_float
        raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!float scalar is not a float", {"line": line, "column": column, "tag": tag})
    return value


def _validate_tag(tag: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    if not ctx.options["allow_safe_tags"] or tag not in SAFE_CORE_TAGS:
        raise YamlCageError(_ERROR["UNSAFE_TAG"], "explicit YAML tags are forbidden by policy", {
            "line": line,
            "column": column,
            "tag": tag,
        })


def _begin_anchor(name: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> Dict[str, Any]:
    if not ctx.options["allow_aliases"]:
        raise YamlCageError(_ERROR["ANCHOR_FORBIDDEN"], "YAML anchors are forbidden by default", {
            "line": line,
            "column": column,
            "anchor": name,
        })
    if not _ANCHOR_CHAR_RE.match(name):
        _syntax_error("anchor name is outside the safe subset", line, column)
    if name in ctx.anchors or name in ctx.open_anchor_names:
        raise YamlCageError(_ERROR["DUPLICATE_ANCHOR"], "duplicate YAML anchor name", {
            "line": line,
            "column": column,
            "anchor": name,
        })
    record = {"name": name, "nested_alias_depth": 0, "open": True, "value": None, "depth": 1}
    ctx.open_anchors.append(record)
    ctx.open_anchor_names.add(name)
    return record


def _finish_anchor(record: Dict[str, Any], value: Any, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    if not record.get("open"):
        return
    record["open"] = False
    record["value"] = value
    record["depth"] = 1 + record["nested_alias_depth"]
    try:
        ctx.open_anchors.remove(record)
    except ValueError:
        pass
    ctx.open_anchor_names.discard(record["name"])
    ctx.anchors[record["name"]] = record


def _register_anchor(name: str, value: Any, nested_alias_depth: int, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    record = _begin_anchor(name, ctx, line, column)
    record["nested_alias_depth"] = nested_alias_depth
    _finish_anchor(record, value, ctx, line, column)


def _apply_tag_and_anchor(value: Any, meta: Dict[str, Any], ctx: _Context, line: Optional[int], column: Optional[int]) -> Any:
    output = value
    if meta.get("tag") is not None:
        tag = meta["tag"]
        if tag == "!!map":
            if not isinstance(output, dict):
                raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!map node is not a mapping", {"line": line, "column": column, "tag": tag})
        elif tag == "!!seq":
            if not isinstance(output, list):
                raise YamlCageError(_ERROR["TAG_TYPE_MISMATCH"], "!!seq node is not a sequence", {"line": line, "column": column, "tag": tag})
        else:
            output = _parse_tagged_scalar(tag, output, ctx, line, column)
    if meta.get("anchor_record") is not None:
        _finish_anchor(meta["anchor_record"], output, ctx, line, column)
        meta["anchor_record"] = None
    elif meta.get("anchor"):
        _register_anchor(meta["anchor"], output, 0, ctx, line, column)
    return output


def _clone_value_limited(value: Any, ctx: _Context, line: Optional[int], column: Optional[int], alias_name: str) -> Any:
    def spend() -> None:
        ctx.expanded_nodes += 1
        if ctx.expanded_nodes > ctx.options["max_expanded_nodes"]:
            raise YamlCageError(_ERROR["MAX_EXPANDED_NODES"], "alias-expanded node count limit exceeded", {
                "line": line,
                "column": column,
                "alias": alias_name,
                "limit": ctx.options["max_expanded_nodes"],
                "actual": ctx.expanded_nodes,
            })

    if not isinstance(value, (dict, list)):
        spend()
        return value
    seen = set()
    copy_root = [] if isinstance(value, list) else {}
    spend()
    seen.add(id(value))
    stack = [(value, copy_root)]
    while stack:
        source, target = stack.pop()
        if isinstance(source, list):
            for index, child in enumerate(source):
                if isinstance(child, (dict, list)):
                    if id(child) in seen:
                        raise YamlCageError(_ERROR["ALIAS_CYCLE"], "cyclic alias expansion is forbidden", {
                            "line": line,
                            "column": column,
                            "alias": alias_name,
                        })
                    seen.add(id(child))
                    spend()
                    child_copy = [] if isinstance(child, list) else {}
                    target.append(child_copy)
                    stack.append((child, child_copy))
                else:
                    spend()
                    target.append(child)
        else:
            for key, child in source.items():
                if isinstance(child, (dict, list)):
                    if id(child) in seen:
                        raise YamlCageError(_ERROR["ALIAS_CYCLE"], "cyclic alias expansion is forbidden", {
                            "line": line,
                            "column": column,
                            "alias": alias_name,
                        })
                    seen.add(id(child))
                    spend()
                    child_copy = [] if isinstance(child, list) else {}
                    target[key] = child_copy
                    stack.append((child, child_copy))
                else:
                    spend()
                    target[key] = child
    return copy_root


def _resolve_alias(name: str, ctx: _Context, line: Optional[int], column: Optional[int]) -> Any:
    if not ctx.options["allow_aliases"]:
        raise YamlCageError(_ERROR["ALIAS_FORBIDDEN"], "YAML aliases are forbidden by default", {
            "line": line,
            "column": column,
            "alias": name,
        })
    if not _ANCHOR_CHAR_RE.match(name):
        _syntax_error("alias name is outside the safe subset", line, column)
    ctx.aliases += 1
    if ctx.aliases > ctx.options["max_aliases"]:
        raise YamlCageError(_ERROR["MAX_ALIASES"], "alias count limit exceeded", {
            "line": line,
            "column": column,
            "alias": name,
            "limit": ctx.options["max_aliases"],
            "actual": ctx.aliases,
        })
    if name in ctx.open_anchor_names:
        raise YamlCageError(_ERROR["ALIAS_CYCLE"], "recursive alias reference is forbidden", {
            "line": line,
            "column": column,
            "alias": name,
        })
    record = ctx.anchors.get(name)
    if record is None:
        raise YamlCageError(_ERROR["UNDEFINED_ALIAS"], "alias references an unknown anchor", {
            "line": line,
            "column": column,
            "alias": name,
        })
    if record["depth"] > ctx.options["max_alias_depth"]:
        raise YamlCageError(_ERROR["MAX_ALIAS_DEPTH"], "alias expansion depth limit exceeded", {
            "line": line,
            "column": column,
            "alias": name,
            "depth": record["depth"],
            "limit": ctx.options["max_alias_depth"],
        })
    for open_record in ctx.open_anchors:
        if record["depth"] > open_record["nested_alias_depth"]:
            open_record["nested_alias_depth"] = record["depth"]
    return _clone_value_limited(record["value"], ctx, line, column, name)


def _read_modifiers(text: str, start: int, ctx: _Context, line: Optional[int], column: int) -> Dict[str, Any]:
    cursor = start
    anchor = None  # type: Optional[str]
    tag = None  # type: Optional[str]
    while cursor < len(text):
        while cursor < len(text) and _is_whitespace(text[cursor]):
            cursor += 1
        if cursor >= len(text):
            break
        ch = text[cursor]
        if ch == "&":
            if anchor is not None:
                _syntax_error("a node cannot have two anchors", line, column + cursor)
            end = cursor + 1
            while end < len(text) and re.match(r"[A-Za-z0-9_-]", text[end]):
                end += 1
            if end == cursor + 1:
                _syntax_error("empty anchor name", line, column + cursor)
            anchor = text[cursor + 1:end]
            if not ctx.options["allow_aliases"]:
                raise YamlCageError(_ERROR["ANCHOR_FORBIDDEN"], "YAML anchors are forbidden by default", {
                    "line": line,
                    "column": column + cursor,
                    "anchor": anchor,
                })
            if end < len(text) and not _is_whitespace(text[end]) and text[end] not in ",]}":
                _syntax_error("anchor must be separated from its node by whitespace", line, column + end)
            cursor = end
            continue
        if ch == "!":
            if tag is not None:
                _syntax_error("a node cannot have two tags", line, column + cursor)
            end = cursor + 1
            if text.startswith("!<", cursor):
                close = text.find(">", cursor + 2)
                if close == -1:
                    _syntax_error("unterminated verbatim tag", line, column + cursor)
                end = close + 1
            else:
                while end < len(text) and not _is_whitespace(text[end]) and text[end] not in ",]}":
                    end += 1
            tag = text[cursor:end]
            _validate_tag(tag, ctx, line, column + cursor)
            if end < len(text) and not _is_whitespace(text[end]) and text[end] not in ",]}":
                _syntax_error("tag must be separated from its node by whitespace", line, column + end)
            cursor = end
            continue
        break
    return {"cursor": cursor, "anchor": anchor, "tag": tag, "anchor_record": None}


def _skip_flow_whitespace(text: str, cursor: int) -> int:
    while cursor < len(text) and _is_whitespace(text[cursor]):
        cursor += 1
    return cursor


def _scan_flow_plain(text: str, start: int, stop_chars: str, line: Optional[int], column: int) -> Dict[str, Any]:
    cursor = start
    while cursor < len(text):
        ch = text[cursor]
        if ch in stop_chars:
            break
        if stop_chars != "" and ch in ("[", "{", "]", "}", ","):
            _syntax_error("flow collection punctuation must be inside a nested node or a quoted scalar", line, column + cursor)
        if ch == ":" and cursor + 1 < len(text) and _is_whitespace(text[cursor + 1]):
            _syntax_error("colon followed by whitespace is forbidden inside a plain scalar", line, column + cursor)
        cursor += 1
    return {"raw": _trim_end_flow_whitespace(text[start:cursor]), "end": cursor}


def _scan_scalar_token(text: str, cursor: int, stop_chars: str, line: Optional[int], column: int) -> Dict[str, Any]:
    ch = text[cursor]
    if ch == "'":
        scanned = _scan_quoted_token(text, cursor)
        if scanned is None:
            _syntax_error("unterminated single-quoted scalar", line, column + cursor)
        token = text[cursor:scanned["end"]]
        if "\n" in token or "\r" in token:
            _syntax_error("multiline quoted scalars are outside the safe subset", line, column + cursor)
        return {"value": _decode_single_quoted(token, line, column + cursor), "end": scanned["end"], "plain": False}
    if ch == '"':
        scanned = _scan_quoted_token(text, cursor)
        if scanned is None:
            _syntax_error("unterminated double-quoted scalar", line, column + cursor)
        token = text[cursor:scanned["end"]]
        if "\n" in token or "\r" in token:
            _syntax_error("multiline quoted scalars are outside the safe subset", line, column + cursor)
        return {"value": _decode_double_quoted(token, line, column + cursor), "end": scanned["end"], "plain": False}
    plain = _scan_flow_plain(text, cursor, stop_chars, line, column)
    return {"raw": plain["raw"], "end": plain["end"], "plain": True}


def _parse_scalar_token_value(scanned: Dict[str, Any], ctx: _Context, line: Optional[int], column: int) -> Any:
    _count_node(ctx, line, column)
    if not scanned.get("plain"):
        _validate_string_length(scanned["value"], ctx, line, column)
        return scanned["value"]
    return _resolve_plain_scalar(scanned.get("raw", ""), ctx, line, column)


def _parse_alias_token(text: str, cursor: int, ctx: _Context, line: Optional[int], column: int) -> Dict[str, Any]:
    end = cursor + 1
    while end < len(text) and re.match(r"[A-Za-z0-9_-]", text[end]):
        end += 1
    if end == cursor + 1:
        _syntax_error("empty alias name", line, column + cursor)
    name = text[cursor + 1:end]
    return {"value": _resolve_alias(name, ctx, line, column + cursor), "end": end, "alias": name}


def _finalize_mapping_frame(frame: Any, ctx: _Context, line: Optional[int], column: Optional[int]) -> Dict[str, Any]:
    if not frame.merges:
        return frame.object
    merged = {}
    merged_keys = set()
    for source in reversed(frame.merges):
        sources = source if isinstance(source, list) else [source]
        for entry in sources:
            if not isinstance(entry, dict):
                raise YamlCageError(_ERROR["MERGE_KEY_FORBIDDEN"], "merge key value must be a mapping or a sequence of mappings", {
                    "line": line,
                    "column": column,
                })
            for key, value in entry.items():
                if key not in frame.explicit_keys and key not in merged_keys:
                    prospective_total = len(frame.object) + len(merged_keys) + 1
                    if prospective_total > ctx.options["max_keys"]:
                        raise YamlCageError(_ERROR["MAX_KEYS"], "mapping key count limit exceeded", {
                            "line": line,
                            "column": column,
                            "key": key,
                            "limit": ctx.options["max_keys"],
                            "actual": prospective_total,
                        })
                    merged_keys.add(key)
                    merged[key] = value
    output = {}
    total_keys = 0
    for key, value in merged.items():
        output[key] = value
        total_keys += 1
    for key, value in frame.object.items():
        output[key] = value
        total_keys += 1
    if total_keys > ctx.options["max_keys"]:
        raise YamlCageError(_ERROR["MAX_KEYS"], "mapping key count limit exceeded", {
            "line": line,
            "column": column,
            "limit": ctx.options["max_keys"],
            "actual": total_keys,
        })
    return output


def _assign_mapping_value(frame: Any, key: str, value: Any, ctx: _Context, line: Optional[int], column: Optional[int]) -> None:
    frame.key_count += 1
    if frame.key_count > ctx.options["max_keys"]:
        raise YamlCageError(_ERROR["MAX_KEYS"], "mapping key count limit exceeded", {
            "line": line,
            "column": column,
            "key": key,
            "limit": ctx.options["max_keys"],
            "actual": frame.key_count,
        })
    if key == "<<":
        if not ctx.options["allow_merge_keys"]:
            raise YamlCageError(_ERROR["MERGE_KEY_FORBIDDEN"], "YAML merge keys are forbidden by default", {
                "line": line,
                "column": column,
                "key": key,
            })
        if frame.merge_seen:
            raise YamlCageError(_ERROR["DUPLICATE_KEY"], "duplicate merge key", {"line": line, "column": column, "key": key})
        frame.merge_seen = True
        frame.merges.append(value)
        return
    if key in DANGEROUS_KEYS and ctx.options["proto_policy"] == "strip":
        return
    if key in frame.explicit_keys:
        raise YamlCageError(_ERROR["DUPLICATE_KEY"], "duplicate mapping key", {"line": line, "column": column, "key": key})
    frame.explicit_keys.add(key)
    frame.object[key] = value


def _new_flow_frame(kind: str, meta: Dict[str, Any]) -> Any:
    frame = type("FlowFrame", (), {})()
    frame.type = kind
    frame.meta = meta
    if kind == "seq":
        frame.items = []
        frame.state = "expectFirstOrEnd"
    else:
        frame.object = {}
        frame.explicit_keys = set()
        frame.merges = []
        frame.merge_seen = False
        frame.pending_key = None
        frame.key_count = 0
        frame.state = "expectKeyOrEnd"
    return frame


def _parse_flow(text: str, start: int, ctx: _Context, depth: int, line: Optional[int], column: int) -> Dict[str, Any]:
    stack = []  # type: List[Any]
    result = None
    have_result = False
    cursor = start

    def integrate_value(value: Any) -> None:
        nonlocal result, have_result
        if not stack:
            if have_result:
                _syntax_error("multiple root nodes in flow value", line, column + cursor)
            result = value
            have_result = True
            return
        parent = stack[-1]
        if parent.type == "seq":
            if len(parent.items) >= ctx.options["max_sequence_length"]:
                raise YamlCageError(_ERROR["MAX_SEQUENCE_LENGTH"], "sequence length limit exceeded", {
                    "line": line,
                    "column": column + cursor,
                    "limit": ctx.options["max_sequence_length"],
                    "actual": len(parent.items) + 1,
                })
            parent.items.append(value)
            parent.state = "afterValue"
        else:
            _assign_mapping_value(parent, parent.pending_key, value, ctx, line, column + cursor)
            parent.pending_key = None
            parent.state = "afterValue"

    def close_collection() -> None:
        frame = stack.pop()
        value = frame.items if frame.type == "seq" else _finalize_mapping_frame(frame, ctx, line, column + cursor)
        value = _apply_tag_and_anchor(value, frame.meta, ctx, line, column + cursor)
        integrate_value(value)

    while True:
        cursor = _skip_flow_whitespace(text, cursor)
        if not stack and have_result:
            return {"value": result, "end": cursor}
        if cursor >= len(text):
            if stack:
                _syntax_error("unterminated flow collection", line, column + cursor)
            _syntax_error("missing flow value", line, column + cursor)

        frame = stack[-1] if stack else None
        ch = text[cursor]

        if frame is not None and frame.type == "seq" and frame.state == "afterValue":
            if ch == ",":
                cursor += 1
                frame.state = "expectValue"
                continue
            if ch == "]":
                cursor += 1
                close_collection()
                continue
            _syntax_error("expected comma or closing bracket in flow sequence", line, column + cursor)
        if frame is not None and frame.type == "seq" and frame.state == "expectFirstOrEnd" and ch == "]":
            cursor += 1
            close_collection()
            continue
        if frame is not None and frame.type == "map" and frame.state == "afterValue":
            if ch == ",":
                cursor += 1
                frame.state = "expectKey"
                continue
            if ch == "}":
                cursor += 1
                close_collection()
                continue
            _syntax_error("expected comma or closing brace in flow mapping", line, column + cursor)
        if frame is not None and frame.type == "map" and frame.state == "expectKeyOrEnd" and ch == "}":
            cursor += 1
            close_collection()
            continue

        if frame is not None and frame.type == "map" and frame.state in ("expectKeyOrEnd", "expectKey"):
            if ch in ("[", "{", "*", "&", "!"):
                _syntax_error("flow mapping keys must be plain or quoted scalars", line, column + cursor)
            scanned_key = _scan_scalar_token(text, cursor, ":}", line, column)
            if scanned_key.get("plain"):
                _count_node(ctx, line, column + cursor)
                key = scanned_key.get("raw", "")
            else:
                key = _parse_scalar_token_value(scanned_key, ctx, line, column + cursor)
            if not isinstance(key, str):
                _syntax_error("flow mapping keys must resolve to strings in the safe subset", line, column + cursor)
            _validate_key(key, ctx, line, column + cursor)
            cursor = _skip_flow_whitespace(text, scanned_key["end"])
            if cursor >= len(text) or text[cursor] != ":":
                _syntax_error("expected colon after flow mapping key", line, column + cursor)
            cursor += 1
            frame.pending_key = key
            frame.state = "expectValue"
            continue

        in_map_value = frame is not None and frame.type == "map" and frame.state == "expectValue"
        in_seq_value = frame is not None and frame.type == "seq" and frame.state in ("expectFirstOrEnd", "expectValue")
        if in_map_value and ch in (",", "}"):
            integrate_value(None)
            continue
        if frame is None or in_map_value or in_seq_value:
            meta = _read_modifiers(text, cursor, ctx, line, column)
            cursor = meta["cursor"]
            cursor = _skip_flow_whitespace(text, cursor)
            if cursor >= len(text):
                _syntax_error("missing node after YAML modifiers", line, column + cursor)
            if meta["anchor"] is not None:
                meta["anchor_record"] = _begin_anchor(meta["anchor"], ctx, line, column + cursor)
            node_start = text[cursor]
            if node_start in ("[", "{"):
                nested_depth = depth + len(stack)
                _enter_collection(ctx, nested_depth, line, column + cursor)
                _count_node(ctx, line, column + cursor)
                collection_frame = _new_flow_frame("seq" if node_start == "[" else "map", meta)
                stack.append(collection_frame)
                cursor += 1
                continue
            if node_start in ("|", ">"):
                _syntax_error("block scalar indicators are only valid immediately after a mapping key or sequence dash", line, column + cursor)
            if node_start in (":", "?") and (cursor + 1 == len(text) or _is_whitespace(text[cursor + 1])):
                _syntax_error("explicit key indicator syntax is outside the safe subset", line, column + cursor)
            if node_start in ("@", "`"):
                _syntax_error("reserved YAML indicator characters cannot start a plain scalar", line, column + cursor)
            if node_start == "*":
                alias = _parse_alias_token(text, cursor, ctx, line, column)
                _count_node(ctx, line, column + cursor)
                cursor = alias["end"]
                integrate_value(_apply_tag_and_anchor(alias["value"], meta, ctx, line, column + cursor))
                continue
            stop_chars = ",]" if frame is not None and frame.type == "seq" else ",}" if frame is not None and frame.type == "map" else ""
            scanned = _scan_scalar_token(text, cursor, stop_chars, line, column)
            if scanned.get("plain") and scanned.get("raw", "") == "" and not (in_map_value and scanned["end"] < len(text) and text[scanned["end"]] in (",", "}")):
                _syntax_error("missing scalar value", line, column + cursor)
            scalar = _parse_scalar_token_value(scanned, ctx, line, column + cursor)
            cursor = scanned["end"]
            integrate_value(_apply_tag_and_anchor(scalar, meta, ctx, line, column + cursor))
            continue
        _syntax_error("unexpected flow collection state", line, column + cursor)


def _parse_inline_value(text: str, ctx: _Context, depth: int, line: Optional[int], column: int) -> Any:
    parsed = _parse_flow(text, 0, ctx, depth, line, column)
    end = _skip_flow_whitespace(text, parsed["end"])
    if end != len(text):
        _syntax_error("trailing content after inline YAML value", line, column + end)
    return parsed["value"]


def _modifier_only_parse(text: str, ctx: _Context, line: Optional[int], column: int) -> Dict[str, Any]:
    meta = _read_modifiers(text, 0, ctx, line, column)
    rest = text[meta["cursor"]:].strip()
    return {"meta": meta, "rest": rest}


def _block_scalar_header(text: str) -> Optional[Dict[str, Any]]:
    compact = text.strip()
    if not _BLOCK_SCALAR_HEADER_RE.match(compact):
        return None
    style = compact[0]
    chomping = "clip"
    if "-" in compact:
        chomping = "strip"
    if "+" in compact:
        chomping = "keep"
    digit_match = re.search(r"[1-9]", compact)
    return {
        "style": style,
        "chomping": chomping,
        "explicit_indent": int(digit_match.group(0)) if digit_match else None,
    }


def _parse_block_scalar(cursor: _LineCursor, parent_indent: int, header: Dict[str, Any], ctx: _Context, line: Optional[int], column: Optional[int]) -> str:
    _count_node(ctx, line, column)
    rows = []  # type: List[Dict[str, Any]]
    base_indent = None  # type: Optional[int]
    while cursor.index < len(cursor.lines) and not cursor.pending:
        entry = cursor.lines[cursor.index]
        raw = entry.text
        blank = raw.strip() == ""
        indent = _indentation_of(raw, entry.line)
        if not blank and indent <= parent_indent:
            break
        if not blank and base_indent is None:
            base_indent = indent if header["explicit_indent"] is None else parent_indent + header["explicit_indent"]
            if indent < base_indent:
                _syntax_error("block scalar indentation indicator exceeds the content indentation", entry.line, indent + 1)
        if not blank and base_indent is not None and indent < base_indent:
            _syntax_error("block scalar content is indented less than its first content line", entry.line, indent + 1)
        cursor.index += 1
        if blank:
            rows.append({"blank": True, "text": "", "more_indented": False})
        else:
            remove = min(base_indent if base_indent is not None else 0, len(raw))
            rows.append({"blank": False, "text": raw[remove:], "more_indented": indent > (base_indent or 0)})
    if base_indent is None:
        return ""
    linear = "\n".join(row["text"] for row in rows) + "\n"
    if header["style"] == ">":
        folded_parts = []
        pending_blank = 0
        previous_more_indented = False
        first = True
        for row in rows:
            if row["blank"]:
                pending_blank += 1
                continue
            if first:
                folded_parts.append(row["text"])
                first = False
            elif pending_blank > 0:
                folded_parts.append("\n" * (pending_blank + 1))
                folded_parts.append(row["text"])
            elif previous_more_indented or row["more_indented"]:
                folded_parts.append("\n")
                folded_parts.append(row["text"])
            else:
                folded_parts.append(" ")
                folded_parts.append(row["text"])
            pending_blank = 0
            previous_more_indented = row["more_indented"]
        if pending_blank > 0:
            folded_parts.append("\n" * pending_blank)
        linear = "".join(folded_parts) + "\n"
    output = linear
    if header["chomping"] == "strip":
        output = re.sub(r"\n+$", "", output)
    elif header["chomping"] == "clip":
        output = re.sub(r"\n+$", "", output) + "\n"
    _validate_string_length(output, ctx, line, column)
    return output


def _new_flow_balance_state() -> Dict[str, Any]:
    return {
        "depth": 0,
        "started": False,
        "in_single": False,
        "in_double": False,
        "escape_double": False,
        "invalid": False,
        "complete": False,
    }


def _flow_balance_feed(state: Dict[str, Any], text: str) -> Dict[str, Any]:
    index = 0
    while index < len(text):
        ch = text[index]
        if state["in_single"]:
            if ch == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 1
                else:
                    state["in_single"] = False
            index += 1
            continue
        if state["in_double"]:
            if state["escape_double"]:
                state["escape_double"] = False
            elif ch == "\\":
                state["escape_double"] = True
            elif ch == '"':
                state["in_double"] = False
            index += 1
            continue
        if ch == "'":
            state["in_single"] = True
        elif ch == '"':
            state["in_double"] = True
        elif ch in ("[", "{"):
            state["depth"] += 1
            state["started"] = True
        elif ch in ("]", "}"):
            state["depth"] -= 1
            if state["depth"] < 0:
                state["invalid"] = True
                state["complete"] = True
                return state
        index += 1
    state["complete"] = state["started"] and state["depth"] == 0
    return state


def _flow_balance_complete(text: str) -> Dict[str, Any]:
    state = _flow_balance_feed(_new_flow_balance_state(), text)
    return {"complete": state["complete"], "invalid": state["invalid"], "depth": state["depth"]}


def _collect_inline_text(initial: str, parent_indent: int, cursor: _LineCursor) -> str:
    stripped = initial.lstrip()
    first_nonspace = stripped[0] if stripped else ""
    if first_nonspace not in ("[", "{"):
        return initial
    parts = [initial]
    state = _flow_balance_feed(_new_flow_balance_state(), initial)
    while not state["complete"] and not state["invalid"] and cursor.index < len(cursor.lines):
        entry = cursor.lines[cursor.index]
        cursor.index += 1
        continuation = _strip_comment(entry.text).strip()
        parts.append(continuation)
        _flow_balance_feed(state, "\n" + continuation)
    if not state["complete"]:
        _syntax_error("unterminated flow collection", None, None)
    return "\n".join(parts)


def _is_sequence_line(content: str) -> bool:
    return content == "-" or content.startswith("- ") or content.startswith("-\t")


def _sequence_rest(content: str) -> str:
    if content == "-":
        return ""
    return re.sub(r"^-[ \t]+", "", content, count=1)


def _parse_document(document: Dict[str, Any], ctx: _Context, document_index: int) -> Any:
    cursor = _LineCursor(document["lines"])
    ctx.anchors = {}
    ctx.open_anchors = []
    ctx.open_anchor_names = set()
    if cursor.peek() is None:
        return None

    stack = []  # type: List[_Frame]
    root = None
    have_root = False

    def integrate_value(value: Any, line: Optional[int], column: Optional[int]) -> None:
        nonlocal root, have_root
        if not stack:
            if have_root:
                _syntax_error("multiple root nodes in YAML document", line, column, {"document": document_index})
            root = value
            have_root = True
            return
        parent = stack[-1]
        if parent.kind == "seq":
            if len(parent.items) >= ctx.options["max_sequence_length"]:
                raise YamlCageError(_ERROR["MAX_SEQUENCE_LENGTH"], "sequence length limit exceeded", {
                    "line": line,
                    "column": column,
                    "limit": ctx.options["max_sequence_length"],
                    "actual": len(parent.items) + 1,
                })
            parent.items.append(value)
            return
        if parent.pending_key is None:
            _syntax_error("internal mapping state is missing a pending key", line, column)
        key = parent.pending_key
        key_line = parent.pending_key_line if parent.pending_key_line is not None else line
        key_column = parent.pending_key_column if parent.pending_key_column is not None else column
        parent.pending_key = None
        parent.pending_key_line = None
        parent.pending_key_column = None
        _assign_mapping_value(parent, key, value, ctx, key_line, key_column)

    def finish_frame(line: Optional[int], column: Optional[int]) -> None:
        frame = stack.pop()
        if frame.kind == "seq":
            value = frame.items
        else:
            value = _finalize_mapping_frame(frame, ctx, line, column)
        value = _apply_tag_and_anchor(value, frame.meta, ctx, line, column)
        integrate_value(value, line, column)

    def start_node(depth: int, meta: Optional[Dict[str, Any]]) -> None:
        sig = cursor.peek()
        if sig is None:
            _syntax_error("expected a YAML node", None, None)
        use_meta = meta if meta is not None else {"tag": None, "anchor": None, "anchor_record": None}
        if use_meta.get("anchor") is not None and use_meta.get("anchor_record") is None:
            use_meta["anchor_record"] = _begin_anchor(use_meta["anchor"], ctx, sig["line"], sig["indent"] + 1)
        if _is_sequence_line(sig["content"]):
            _enter_collection(ctx, depth, sig["line"], sig["indent"] + 1)
            _count_node(ctx, sig["line"], sig["indent"] + 1)
            stack.append(_Frame("seq", sig["indent"], depth, use_meta))
            return
        if _split_mapping_key(sig["content"]):
            _enter_collection(ctx, depth, sig["line"], sig["indent"] + 1)
            _count_node(ctx, sig["line"], sig["indent"] + 1)
            stack.append(_Frame("map", sig["indent"], depth, use_meta))
            return
        cursor.consume()
        value = _parse_inline_value(sig["content"], ctx, depth, sig["line"], sig["indent"] + 1)
        value = _apply_tag_and_anchor(value, use_meta, ctx, sig["line"], sig["indent"] + 1)
        integrate_value(value, sig["line"], sig["indent"] + 1)

    def handle_value(rest: str, parent_indent: int, depth: int, line: int, column: int, allow_indentless_sequence: bool) -> None:
        trimmed = rest.strip()
        if trimmed == "":
            next_sig = cursor.peek()
            if next_sig and (
                next_sig["indent"] > parent_indent
                or (allow_indentless_sequence and next_sig["indent"] == parent_indent and _is_sequence_line(next_sig["content"]))
            ):
                start_node(depth + 1, None)
                return
            _count_node(ctx, line, column)
            integrate_value(None, line, column)
            return
        scalar_header = _block_scalar_header(trimmed)
        if scalar_header:
            integrate_value(_parse_block_scalar(cursor, parent_indent, scalar_header, ctx, line, column), line, column)
            return
        modifiers = _modifier_only_parse(trimmed, ctx, line, column)
        if modifiers["rest"] == "" and (modifiers["meta"]["anchor"] is not None or modifiers["meta"]["tag"] is not None):
            next_sig = cursor.peek()
            if next_sig and next_sig["indent"] > parent_indent:
                start_node(depth + 1, modifiers["meta"])
                return
            _count_node(ctx, line, column)
            integrate_value(_apply_tag_and_anchor(None, modifiers["meta"], ctx, line, column), line, column)
            return
        inline = _collect_inline_text(trimmed, parent_indent, cursor)
        integrate_value(_parse_inline_value(inline, ctx, depth + 1, line, column), line, column)

    def process_sequence(frame: _Frame) -> None:
        sig = cursor.peek()
        if sig is None or sig["indent"] != frame.indent or not _is_sequence_line(sig["content"]):
            finish_frame(sig["line"] if sig else None, (sig["indent"] + 1) if sig else None)
            return
        cursor.consume()
        if len(frame.items) >= ctx.options["max_sequence_length"]:
            raise YamlCageError(_ERROR["MAX_SEQUENCE_LENGTH"], "sequence length limit exceeded", {
                "line": sig["line"],
                "column": sig["indent"] + 1,
                "limit": ctx.options["max_sequence_length"],
                "actual": len(frame.items) + 1,
            })
        rest = _sequence_rest(sig["content"])
        if rest.strip() == "":
            next_sig = cursor.peek()
            if next_sig and next_sig["indent"] > frame.indent:
                start_node(frame.depth + 1, None)
                return
            _count_node(ctx, sig["line"], sig["indent"] + 1)
            integrate_value(None, sig["line"], sig["indent"] + 1)
            return
        trimmed = rest.strip()
        scalar_header = _block_scalar_header(trimmed)
        if scalar_header:
            integrate_value(_parse_block_scalar(cursor, frame.indent, scalar_header, ctx, sig["line"], sig["indent"] + 1), sig["line"], sig["indent"] + 1)
            return
        modifiers = _modifier_only_parse(trimmed, ctx, sig["line"], sig["indent"] + 2)
        if modifiers["rest"] == "" and (modifiers["meta"]["anchor"] is not None or modifiers["meta"]["tag"] is not None):
            next_sig = cursor.peek()
            if next_sig and next_sig["indent"] > frame.indent:
                start_node(frame.depth + 1, modifiers["meta"])
                return
            _count_node(ctx, sig["line"], sig["indent"] + 2)
            integrate_value(_apply_tag_and_anchor(None, modifiers["meta"], ctx, sig["line"], sig["indent"] + 2), sig["line"], sig["indent"] + 2)
            return
        if _split_mapping_key(trimmed) or _is_sequence_line(trimmed):
            cursor.push_virtual(frame.indent + 2, trimmed, sig["line"])
            start_node(frame.depth + 1, None)
            return
        inline = _collect_inline_text(trimmed, frame.indent, cursor)
        integrate_value(_parse_inline_value(inline, ctx, frame.depth + 1, sig["line"], sig["indent"] + 2), sig["line"], sig["indent"] + 2)

    def process_mapping(frame: _Frame) -> None:
        sig = cursor.peek()
        split = _split_mapping_key(sig["content"]) if sig and sig["indent"] == frame.indent else None
        if sig is None or sig["indent"] != frame.indent or not split:
            finish_frame(sig["line"] if sig else None, (sig["indent"] + 1) if sig else None)
            return
        cursor.consume()
        key_column = sig["indent"] + 1
        key = _decode_key_token(split["key_token"], split["quoted"], sig["line"], key_column)
        _validate_key(key, ctx, sig["line"], key_column)
        _count_node(ctx, sig["line"], key_column)
        frame.pending_key = key
        frame.pending_key_line = sig["line"]
        frame.pending_key_column = key_column
        rest = sig["content"][split["value_start"]:]
        handle_value(rest, frame.indent, frame.depth, sig["line"], sig["indent"] + split["value_start"] + 1, True)

    start_node(1, None)
    while stack:
        current = stack[-1]
        if current.kind == "seq":
            process_sequence(current)
        else:
            process_mapping(current)

    trailing = cursor.peek()
    if trailing:
        _syntax_error("unexpected trailing YAML content", trailing["line"], trailing["indent"] + 1, {"document": document_index})
    return root


def _parse_all_documents(text: str, options: Dict[str, Any], ctx: _Context, reject_multi_document: bool = False) -> Dict[str, Any]:
    documents = _split_documents(text)
    if len(documents) > options["max_documents"]:
        raise YamlCageError(_ERROR["MAX_DOCUMENTS"], "YAML document count limit exceeded", {
            "limit": options["max_documents"],
            "actual": len(documents),
        })
    values = []
    errors = []
    for index, document in enumerate(documents):
        if reject_multi_document and index > 0:
            errors.append({
                "error": YamlCageError(_ERROR["MULTI_DOCUMENT"], "multi-document YAML streams are forbidden in parse_safe_yaml", {
                    "line": document["start_line"],
                    "column": 1,
                    "document": index + 1,
                    "actual": len(documents),
                }),
                "document": index + 1,
            })
            values.append(None)
            break
        try:
            values.append(_parse_document(document, ctx, index + 1))
        except YamlCageError as error:
            errors.append({"error": error, "document": index + 1})
            values.append(None)
    return {"documents": documents, "values": values, "errors": errors}


def _parse_input_documents(input_value: Any, options_input: Optional[Dict[str, Any]], reject_multi_document: bool = False) -> Dict[str, Any]:
    options = normalize_options(options_input)
    text = _normalize_yaml_input(input_value, options)
    ctx = _create_context(options)
    parsed = _parse_all_documents(text, options, ctx, reject_multi_document)
    output = {"options": options, "text": text, "ctx": ctx}
    output.update(parsed)
    return output


def parse_safe_yaml(input_value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> Any:
    """Parse exactly one YAML document into safe plain Python data."""

    merged = options_from_arguments(options, overrides)
    parsed = _parse_input_documents(input_value, merged, True)
    if parsed["errors"]:
        raise parsed["errors"][0]["error"]
    if len(parsed["values"]) > 1:
        raise YamlCageError(_ERROR["MULTI_DOCUMENT"], "multi-document YAML streams are forbidden in parse_safe_yaml", {
            "line": parsed["documents"][1]["start_line"],
            "column": 1,
            "document": 2,
            "actual": len(parsed["values"]),
        })
    return parsed["values"][0]


def parse_safe_yaml_bytes(input_value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> Any:
    """Decode bytes-like input as strict UTF-8 and parse exactly one document."""

    if not _is_bytes_input(input_value):
        raise YamlCageError(_ERROR["INVALID_INPUT"], "parse_safe_yaml_bytes requires a bytes-like object", {"key": "input"})
    return parse_safe_yaml(input_value, options_from_arguments(options, overrides))


def parse_safe_yaml_documents(input_value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> List[Any]:
    """Parse a multi-document YAML stream into a list of safe Python values."""

    merged = options_from_arguments(options, overrides)
    parsed = _parse_input_documents(input_value, merged)
    if parsed["errors"]:
        raise parsed["errors"][0]["error"]
    return parsed["values"]


def _scan_quoted_end(text: str, start: int) -> int:
    quote = text[start]
    cursor = start + 1
    while cursor < len(text):
        if quote == "'":
            if text[cursor] == "'":
                if cursor + 1 < len(text) and text[cursor + 1] == "'":
                    cursor += 2
                else:
                    return cursor + 1
            else:
                cursor += 1
        else:
            if text[cursor] == "\\":
                cursor += 2
            elif text[cursor] == '"':
                return cursor + 1
            else:
                cursor += 1
    return len(text)


def _push_scan_finding(findings: List[Finding], seen: set, finding: Finding) -> None:
    key = (
        finding.code,
        finding.line,
        finding.column,
        finding.tag,
        finding.anchor,
        finding.alias,
        finding.key,
        finding.document,
    )
    if key in seen:
        return
    seen.add(key)
    findings.append(finding)


def _scan_modifier_token(text: str, cursor: int, findings: List[Finding], seen: set, options: Dict[str, Any], line: int, column_offset: int) -> Optional[Dict[str, Any]]:
    ch = text[cursor]
    if ch in ("&", "*"):
        end = cursor + 1
        while end < len(text) and re.match(r"[A-Za-z0-9_-]", text[end]):
            end += 1
        name = text[cursor + 1:end]
        if name and not options["allow_aliases"]:
            code = _ERROR["ANCHOR_FORBIDDEN"] if ch == "&" else _ERROR["ALIAS_FORBIDDEN"]
            details = {"line": line, "column": column_offset + cursor}
            if ch == "&":
                details["anchor"] = name
            else:
                details["alias"] = name
            _push_scan_finding(findings, seen, make_finding(
                code,
                "YAML anchors are forbidden by default" if ch == "&" else "YAML aliases are forbidden by default",
                details,
            ))
        return {"end": end, "modifier": True, "alias": ch == "*"}
    if ch == "!":
        end = cursor + 1
        if text.startswith("!<", cursor):
            close = text.find(">", cursor + 2)
            end = len(text) if close == -1 else close + 1
        else:
            while end < len(text) and not _is_whitespace(text[end]) and text[end] not in ",]}":
                end += 1
        tag = text[cursor:end]
        if not options["allow_safe_tags"] or tag not in SAFE_CORE_TAGS:
            _push_scan_finding(findings, seen, make_finding(
                _ERROR["UNSAFE_TAG"],
                "explicit YAML tags are forbidden by policy",
                {"line": line, "column": column_offset + cursor, "tag": tag},
            ))
        return {"end": end, "modifier": True, "alias": False}
    return None


def _scan_inline_threats(text: str, flow: Dict[str, Any], findings: List[Finding], seen: set, options: Dict[str, Any], line: int, column_offset: int) -> None:
    cursor = 0
    node_start = flow["depth"] == 0
    while cursor < len(text):
        ch = text[cursor]
        if _is_whitespace(ch):
            cursor += 1
            continue
        if ch in ("'", '"') and (flow["depth"] > 0 or node_start):
            cursor = _scan_quoted_end(text, cursor)
            node_start = False
            flow["after_separator"] = False
            continue
        if flow["depth"] == 0:
            if not node_start:
                break
            modifier = _scan_modifier_token(text, cursor, findings, seen, options, line, column_offset)
            if modifier:
                cursor = modifier["end"]
                node_start = not modifier["alias"]
                continue
            if ch in ("[", "{"):
                flow["depth"] += 1
                flow["after_separator"] = True
                cursor += 1
                node_start = False
                continue
            break

        if ch in ("[", "{"):
            flow["depth"] += 1
            flow["after_separator"] = True
            cursor += 1
            continue
        if ch in ("]", "}"):
            flow["depth"] -= 1
            flow["after_separator"] = False
            cursor += 1
            continue
        if ch in (",", ":"):
            flow["after_separator"] = True
            cursor += 1
            continue
        if ch in ("&", "*", "!") and flow["after_separator"]:
            modifier = _scan_modifier_token(text, cursor, findings, seen, options, line, column_offset)
            if modifier:
                cursor = modifier["end"]
                flow["after_separator"] = not modifier["alias"]
                continue
        flow["after_separator"] = False
        cursor += 1


def _scan_block_key(content: str, findings: List[Finding], seen: set, line: int, indent: int, document: int) -> Optional[Dict[str, Any]]:
    split = _split_mapping_key(content)
    if not split:
        return None
    try:
        key = _decode_key_token(split["key_token"], split["quoted"], line, indent + 1)
    except YamlCageError:
        return split
    if key in DANGEROUS_KEYS:
        _push_scan_finding(findings, seen, make_finding(
            _ERROR["PROTOTYPE_KEY"],
            "mapping key can mutate object prototypes",
            {"line": line, "column": indent + 1, "key": key, "document": document},
        ))
    if key == "<<":
        _push_scan_finding(findings, seen, make_finding(
            _ERROR["MERGE_KEY_FORBIDDEN"],
            "YAML merge keys are forbidden by default",
            {"line": line, "column": indent + 1, "key": key, "document": document},
        ))
    return split


def _scan_document_threats(document: Dict[str, Any], document_index: int, findings: List[Finding], seen: set, options: Dict[str, Any]) -> None:
    flow = {"depth": 0, "after_separator": True}
    block_scalar_parent = None  # type: Optional[int]
    for entry in document["lines"]:
        raw = entry.text
        if raw.startswith("%TAG"):
            _push_scan_finding(findings, seen, make_finding(
                _ERROR["UNSAFE_TAG"],
                "%TAG directives are forbidden",
                {"line": entry.line, "column": 1, "document": document_index},
            ))
            continue
        indent = _indentation_of(raw, entry.line)
        if block_scalar_parent is not None:
            if raw.strip() == "" or indent > block_scalar_parent:
                continue
            block_scalar_parent = None
        content = _trim_end_spaces_and_tabs(_strip_comment(raw[indent:]))
        if content.strip() == "":
            continue
        if flow["depth"] > 0:
            _scan_inline_threats(content, flow, findings, seen, options, entry.line, indent + 1)
            continue

        value_text = None  # type: Optional[str]
        value_column = indent + 1
        if _is_sequence_line(content):
            rest = _sequence_rest(content).strip()
            value_text = rest
            value_column = indent + 2
            compact_split = _split_mapping_key(rest)
            if compact_split:
                _scan_block_key(rest, findings, seen, entry.line, indent + 2, document_index)
                value_text = rest[compact_split["value_start"]:].strip()
                value_column = indent + 2 + compact_split["value_start"]
        else:
            split = _scan_block_key(content, findings, seen, entry.line, indent, document_index)
            if split:
                value_text = content[split["value_start"]:].strip()
                value_column = indent + split["value_start"] + 1
            else:
                value_text = content.strip()
        if value_text:
            header = _block_scalar_header(value_text)
            if header:
                block_scalar_parent = indent
                continue
            _scan_inline_threats(value_text, flow, findings, seen, options, entry.line, value_column)


def _scan_yaml_threats(documents: List[Dict[str, Any]], options: Dict[str, Any]) -> List[Finding]:
    findings = []  # type: List[Finding]
    seen = set()
    for index, document in enumerate(documents):
        _scan_document_threats(document, index + 1, findings, seen, options)
    return findings


def _audit_byte_size(input_value: Any) -> int:
    if isinstance(input_value, str):
        try:
            return utf8_byte_length(input_value)
        except UnicodeEncodeError:
            return len(input_value)
    if _is_bytes_input(input_value):
        try:
            return _bytes_length(input_value)
        except (TypeError, ValueError):
            return 0
    return 0


def _empty_audit_result(byte_size: int, findings: List[Finding]) -> AuditResult:
    return AuditResult(False, tuple(findings), YamlStats(bytes=byte_size, warnings=0))


def audit_yaml(input_value: Any, options: Optional[Dict[str, Any]] = None, **overrides: Any) -> AuditResult:
    """Audit YAML without requiring the caller to catch parser exceptions."""

    normalized = normalize_options(options_from_arguments(options, overrides))
    findings = []  # type: List[Finding]
    byte_size = _audit_byte_size(input_value)
    try:
        text = _normalize_yaml_input(input_value, normalized)
    except YamlCageError as error:
        findings.append(finding_from_error(error, 1))
        return _empty_audit_result(byte_size, findings)

    try:
        documents = _split_documents(text)
    except YamlCageError as error:
        findings.append(finding_from_error(error, 1))
        return _empty_audit_result(byte_size, findings)

    if len(documents) > normalized["max_documents"]:
        findings.append(make_finding(
            _ERROR["MAX_DOCUMENTS"],
            "YAML document count limit exceeded",
            {"document": normalized["max_documents"] + 1, "limit": normalized["max_documents"], "actual": len(documents)},
        ))
    if len(documents) > 1 and not normalized["allow_multi_document"]:
        findings.append(make_finding(
            _ERROR["MULTI_DOCUMENT"],
            "multi-document YAML stream detected",
            {"line": documents[1]["start_line"], "column": 1, "document": 2, "actual": len(documents)},
        ))

    scan_seen = set()
    try:
        scanned = _scan_yaml_threats(documents, normalized)
        for finding in scanned:
            if finding.code == _ERROR["MERGE_KEY_FORBIDDEN"] and normalized["allow_merge_keys"]:
                continue
            if finding.code == _ERROR["PROTOTYPE_KEY"] and normalized["proto_policy"] != "reject":
                continue
            _push_scan_finding(findings, scan_seen, finding)
    except YamlCageError as error:
        scan_finding = finding_from_error(error, 1)
        _push_scan_finding(findings, scan_seen, scan_finding)

    ctx = _create_context(normalized)
    parsed_count = 0
    for index, document in enumerate(documents):
        try:
            _parse_document(document, ctx, index + 1)
            parsed_count += 1
        except YamlCageError as error:
            finding = finding_from_error(error, index + 1)

            def token_identity(item: Finding) -> Tuple[Any, ...]:
                return (item.code, item.key, item.anchor, item.alias, item.tag)

            duplicate = any(token_identity(existing) == token_identity(finding) for existing in findings)
            if not duplicate:
                findings.append(finding)

    for warning in ctx.warnings:
        severity = "error" if normalized["strict_norway_scalars"] else "warning"
        findings.append(make_finding(
            warning["code"],
            warning["message"],
            {"line": warning.get("line"), "column": warning.get("column"), "actual": warning.get("actual")},
            severity=severity,
        ))
    safe = not any(finding.severity == "error" for finding in findings)
    warning_count = sum(1 for finding in findings if finding.severity == "warning")
    stats = YamlStats(
        bytes=byte_size,
        documents=len(documents),
        nodes=ctx.nodes,
        max_depth=ctx.max_depth_seen,
        aliases=ctx.aliases,
        expanded_nodes=ctx.expanded_nodes,
        warnings=warning_count,
        parsed_documents=parsed_count,
    )
    return AuditResult(safe, tuple(findings), stats)
