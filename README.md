# pyyamlcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyyamlcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyyamlcage)

`pyyamlcage` is a production-grade, zero-dependency YAML security library for
Python 3.9 through Python 3.13. It parses a strict YAML 1.2 Core Schema subset,
audits hostile input before trusting it, serializes safe canonical YAML, and
ships a small CLI for pipeline checks.

The package is intentionally strict. It is designed for configuration files,
CI input, workflow definitions, plugin settings, deployment manifests and
other YAML that must never execute constructors, expand exponentially, or
smuggle ambiguous duplicate state into an application.

This repository does not assert that the package is already available on the
public Python Package Index. Build and test it from source until a release is
published by the maintainers.

## Why YAML needs a cage

YAML is human friendly, but general-purpose YAML parsers expose applications
to several independent attack classes:

- **Arbitrary object deserialization, CWE-502.** PyYAML historically allowed
  tags such as `!!python/object/apply`, `!!python/object/new`, `!!python/name`
  and `!!python/module` to construct attacker-controlled objects. Other YAML
  ecosystems have equivalents such as `!!js/function`. `pyyamlcage` rejects
  explicit tags by default, including local tags, verbatim tags and `%TAG`
  directives. A small YAML Core tag set is available only through explicit
  `allow_safe_tags` opt-in.
- **Billion Laughs and alias bombs, CWE-776.** Nested anchors and aliases can
  expand a tiny file into a huge object graph even in parsers labeled safe.
  `pyyamlcage` rejects anchors and aliases by default. If they are explicitly
  enabled, alias count, alias depth and alias-expanded node count are bounded.
- **Merge-key shadowing.** YAML 1.1 `<<` merge keys can hide where a key came
  from and have been abused in parser differentials. `pyyamlcage` rejects them
  by default. Explicit opt-in merge handling is deterministic, bounded and
  never overrides explicit keys.
- **Prototype-key pollution across stacks.** Keys named `__proto__`,
  `constructor` or `prototype` are rejected even when quoted or Unicode
  escaped. The default `proto_policy` is `reject`; explicit `strip` or `allow`
  policies exist only for callers that understand the cross-format risk.
- **Duplicate-key smuggling.** Duplicate mapping keys are rejected recursively,
  including duplicates that differ only in quoting or escape syntax such as
  `role` and `"role"`, and escaped UTF-16 surrogate pairs that decode to the
  same astral character.
- **The YAML 1.1 Norway problem.** YAML 1.1 treats `NO`, `yes`, `on`, `off`
  and similar words as booleans. YAML 1.2 Core Schema does not. `pyyamlcage`
  keeps them as strings and can report a warning so operators notice when a
  downstream YAML 1.1 parser might reinterpret them.
- **Multi-document smuggling.** `parse_safe_yaml` accepts exactly one
  document. A second document is rejected unless the caller intentionally uses
  `parse_safe_yaml_documents` or enables multi-document auditing.
- **Resource exhaustion.** Input bytes, nesting depth, total nodes, keys per
  mapping, sequence length, string length, key length, document count, number
  digits, alias count, alias depth, alias-expanded nodes and serialized output
  bytes all have explicit limits.
- **Encoding confusion.** Byte input is decoded as strict UTF-8. UTF-16 and
  UTF-32 byte order marks are rejected. UTF-8 byte order marks are rejected by
  default. Lone UTF-16 surrogates, bidirectional formatting controls, Unicode noncharacters and dangerous control characters are rejected whether they appear raw or through double-quoted escape sequences. Newline, tab and carriage-return escapes remain supported.

## Install

Until the first PyPI release is published, install from a source checkout:

```sh
python3 -m pip install .
```

After release the intended command is:

```sh
python3 -m pip install pyyamlcage
```

The library has no runtime dependencies. Type information is included through
`py.typed`.

## Quick start

```python
from pyyamlcage import audit_yaml, parse_safe_yaml

config = parse_safe_yaml("""
service: api
country: NO
replicas: 3
features:
  - strict-routing
  - audit-logging
limits:
  memory: 512
  cpu: 1.5
""")

assert config["country"] == "NO"  # not False
assert config["replicas"] == 3

report = audit_yaml("""
base: &base
  admin: true
copy: *base
""")

assert not report.safe
assert report.findings[0].code == "YAMLCAGE_ANCHOR_FORBIDDEN"
```

`parse_safe_yaml` raises `YamlCageError` with a stable `code` property.
`audit_yaml` does not throw for hostile YAML. It returns a frozen
`AuditResult` with `safe`, `findings` and `stats`.

## Supported YAML subset

The parser intentionally supports a clean configuration-oriented subset of
YAML 1.2:

- Block mappings and block sequences
- Nested combinations of mappings and sequences, including compact sequence
  mappings such as `- name: worker`
- Indentless sequences directly below an empty mapping key
- Flow mappings such as `{a: 1, b: two}` and flow sequences such as `[1, 2]`
- Multiline flow collections
- Single-quoted strings with `''` escaping
- Double-quoted strings with `\n`, `\t`, `\r`, `\\`, `\"`, `\xXX`, `\uXXXX`
  and `\UXXXXXXXX`, plus safe YAML single-character escapes. Escape forms cannot smuggle null bytes, terminal controls, bidirectional formatting controls or Unicode noncharacters into decoded strings
- Literal block scalars `|`, `|-`, `|+`
- Folded block scalars `>`, `>-`, `>+`
- Indentation indicators on block scalars
- Comments beginning with `#` where YAML comment rules require them
- Multi-document streams split by `---` and `...` through
  `parse_safe_yaml_documents`
- A `%YAML 1.2` directive

The subset deliberately does not support every YAML production. Unsupported
or ambiguous syntax fails closed with `YAMLCAGE_SYNTAX_ERROR` rather than
being guessed at. Examples include explicit `?` keys, complex keys, multiline
plain scalars, language-specific tags and non-Core schema types.

## YAML 1.2 Core Schema rules

Only these spellings are booleans:

```yaml
true
True
TRUE
false
False
FALSE
```

Only these spellings are null:

```yaml
null
Null
NULL
~
```

An empty value is also null. These YAML 1.1 words remain strings:

```yaml
yes
no
y
n
on
off
NO
```

Numbers are strict:

- Decimal integers such as `10`, `-2` and `+42`
- Hexadecimal integers such as `0xff`
- YAML 1.2 octal integers such as `0o755`
- Decimal floats such as `1.5`, `.5`, `1.` and `1e3`
- `010` is decimal ten, never legacy octal eight
- `.nan`, `.inf` and `-.inf` are rejected unless `allow_non_finite` is enabled
- Bare NaN and infinity spellings such as `NaN`, `Infinity`, `Inf` and `-Inf` are also rejected unless `allow_non_finite` is enabled
- Overflowing nonzero literals such as `1e400` are rejected
- Nonzero literals that underflow to zero, such as `1e-400`, are rejected
- Integers outside the IEEE-754 safe integer range are rejected when
  `reject_unsafe_integers` is enabled
- Digit count is checked before numeric conversion with `max_number_digits`,
  so Python integer conversion limits such as the CVE-2020-10735 guard cannot
  turn hostile input into an unexpected `ValueError`

## API

### `parse_safe_yaml(input_value, options=None, **overrides)`

Parses exactly one YAML document and returns plain Python data containing only
`None`, booleans, integers, floats, strings, lists and dicts. Mapping keys are
strings. Multi-document input raises `YAMLCAGE_MULTI_DOCUMENT`.

```python
parse_safe_yaml("name: worker\n")
```

### `parse_safe_yaml_bytes(input_value, options=None, **overrides)`

Decodes `bytes`, `bytearray` or `memoryview` as strict UTF-8, then applies the
same single-document parser. The byte cap is checked before copying mutable
byte input and again after copying.

```python
parse_safe_yaml_bytes(b"enabled: true\n")
```

### `parse_safe_yaml_documents(input_value, options=None, **overrides)`

Parses a stream and returns a list of documents. `max_documents` still
applies. Every document is independently checked, while byte, node and alias
budgets apply to the stream as a whole.

### `audit_yaml(input_value, options=None, **overrides)`

Audits input without requiring the caller to catch parser exceptions:

```python
report = audit_yaml("copy: *missing\n")
if not report.safe:
    for finding in report.findings:
        print(finding.code, finding.line, finding.message)
```

The result uses immutable tuple-backed objects that resist `object.__setattr__` mutation. A warning does not make the report unsafe.
An error finding does.

### `stringify_safe_yaml(value, options=None, **overrides)`

Serializes `None`, booleans, finite numbers, strings, lists and exact dicts to
safe canonical YAML 1.2. Strings that downstream YAML 1.1 or YAML 1.2 parsers
could reinterpret are always quoted. This includes `"yes"`, `"no"`, `"on"`,
`"off"`, `"true"`, `"null"` and `"010"`. Cycles, non-finite numbers, lone
surrogates, dangerous keys, non-string keys and unsupported objects are
rejected. Literal `<<` mapping keys cannot be represented safely under the merge-key policy and are rejected. Strings and keys are length checked, number digits are capped, and collection depth, sequence length, key count and total node count use the same policy limits as the parser. Output is capped by `max_output_bytes` in UTF-8 bytes.

```python
yaml_text = stringify_safe_yaml({"country": "NO", "enabled": True})
# country: "NO"
# enabled: true
```

### `YamlCage` and `create_yaml_cage`

Creates a configured instance with vetted default options and methods
`parse`, `parse_bytes`, `parse_documents`, `audit` and `stringify`. Every
method accepts per-call overrides, which are validated again.

```python
from pyyamlcage import create_yaml_cage

cage = create_yaml_cage({"max_depth": 8})
value = cage.parse("name: worker\n")
```

## Security defaults

Important defaults are:

```python
{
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
}
```

Unknown option names, wrong types and negative resource limits fail closed
with `YAMLCAGE_INVALID_OPTIONS`.

## Finding codes

| Code | Meaning |
| --- | --- |
| `YAMLCAGE_ALIAS_FORBIDDEN` | Alias used while aliases are disabled |
| `YAMLCAGE_ANCHOR_FORBIDDEN` | Anchor used while aliases are disabled |
| `YAMLCAGE_UNSAFE_TAG` | Explicit tag, verbatim tag or `%TAG` directive rejected |
| `YAMLCAGE_MERGE_KEY_FORBIDDEN` | `<<` merge key rejected or malformed |
| `YAMLCAGE_DUPLICATE_KEY` | Duplicate mapping key after decoding |
| `YAMLCAGE_PROTOTYPE_KEY` | `__proto__`, `constructor` or `prototype` key rejected |
| `YAMLCAGE_MULTI_DOCUMENT` | Multi-document stream in a single-document context |
| `YAMLCAGE_NON_FINITE_NUMBER` | NaN, infinity, overflow or nonzero underflow rejected |
| `YAMLCAGE_MAX_DEPTH` | Nesting depth cap exceeded |
| `YAMLCAGE_MAX_BYTES` | Input byte cap exceeded |
| `YAMLCAGE_MAX_NODES` | Node count cap exceeded |
| `YAMLCAGE_MAX_KEYS` | Mapping key count cap exceeded |
| `YAMLCAGE_MAX_SEQUENCE_LENGTH` | Sequence length cap exceeded |
| `YAMLCAGE_MAX_STRING_LENGTH` | String scalar byte cap exceeded |
| `YAMLCAGE_MAX_KEY_LENGTH` | Mapping key byte cap exceeded |
| `YAMLCAGE_MAX_DOCUMENTS` | Document count cap exceeded |
| `YAMLCAGE_MAX_ALIASES` | Alias count cap exceeded |
| `YAMLCAGE_MAX_ALIAS_DEPTH` | Alias expansion depth cap exceeded |
| `YAMLCAGE_MAX_EXPANDED_NODES` | Alias-expanded node cap exceeded |
| `YAMLCAGE_MAX_NUMBER_DIGITS` | Number digit cap exceeded |
| `YAMLCAGE_LONE_SURROGATE` | Lone UTF-16 surrogate rejected |
| `YAMLCAGE_INVALID_UTF8` | Strict UTF-8 decoding failed |
| `YAMLCAGE_SYNTAX_ERROR` | Input is outside the supported YAML subset |
| `YAMLCAGE_NORWAY_AMBIGUITY_WARN` | YAML 1.1 boolean word remains a string |
| `YAMLCAGE_UNSAFE_INTEGER` | Integer outside the IEEE-754 safe integer range |
| `YAMLCAGE_BOM_REJECTED` | Unicode or UTF-8 byte order mark rejected |
| `YAMLCAGE_CONTROL_CHARACTER` | Dangerous control or bidirectional formatting character rejected |
| `YAMLCAGE_INVALID_INPUT` | API input type is invalid |
| `YAMLCAGE_INVALID_OPTIONS` | Option mapping is invalid |
| `YAMLCAGE_UNDEFINED_ALIAS` | Alias names an unknown anchor |
| `YAMLCAGE_ALIAS_CYCLE` | Recursive alias expansion rejected |
| `YAMLCAGE_DUPLICATE_ANCHOR` | Anchor name reused in one document |
| `YAMLCAGE_TAG_TYPE_MISMATCH` | Safe Core tag does not match its node type |
| `YAMLCAGE_UNSUPPORTED_VALUE` | Serializer input type is unsupported |
| `YAMLCAGE_CYCLE_DETECTED` | Serializer input contains a cycle |
| `YAMLCAGE_MAX_OUTPUT_BYTES` | Serialized output byte cap exceeded |

## CLI

```sh
pyyamlcage check config.yaml
pyyamlcage check config.yaml --json
pyyamlcage check - --max-bytes 65536 --max-depth 16
pyyamlcage check stream.yaml --multi-doc
pyyamlcage to-json config.yaml
pyyamlcage to-json config.yaml --strict-integers
```

`check` exits `0` when the audit is safe and `1` when findings or parse errors
make it unsafe. Usage and file-safety errors exit `2`. File input must be a
regular file. Directories, devices, FIFOs and symbolic links are rejected. The
CLI opens files with `os.lstat`, conditional `O_NOFOLLOW` and `O_NONBLOCK`,
and `os.fstat` verification. Terminal output neutralizes ANSI controls,
bidirectional controls and embedded newlines.

`to-json` emits deterministic compact JSON with sorted keys and exits `1` for
invalid or unsafe YAML.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The test suite uses only the Python standard library. Pull requests should
keep the package free of runtime dependencies and should add regression tests
for every security-relevant behavior change.
