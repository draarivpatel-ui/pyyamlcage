"""Command line interface for strict YAML inspection and JSON conversion."""

from __future__ import annotations

import json
import os
import stat
import sys
from typing import Any, Dict, List, Optional

from .errors import YAMLCAGE_ERROR_CODES, YamlCageError
from .parser import audit_yaml, parse_safe_yaml_bytes


_ERROR = YAMLCAGE_ERROR_CODES


def usage() -> str:
    return "\n".join([
        "Usage:",
        "  pyyamlcage check <file-or-dash> [--max-bytes N] [--max-depth N] [--multi-doc] [--json]",
        "  pyyamlcage to-json <file-or-dash> [--strict-integers]",
        "  pyyamlcage --version",
        "",
        "Exit codes: 0 safe, 1 unsafe YAML or parse error, 2 usage or I/O error.",
    ])


class CliIoError(Exception):
    pass


def printable_console_text(value: Any) -> str:
    text = str(value)
    output = []
    for character in text:
        unit = ord(character)
        if (
            unit < 0x20
            or unit == 0x7F
            or 0x80 <= unit <= 0x9F
            or unit in (0x2028, 0x2029)
            or unit == 0x061C
            or unit in (0x200E, 0x200F)
            or 0x202A <= unit <= 0x202E
            or 0x2066 <= unit <= 0x2069
        ):
            output.append("\\u" + format(unit, "04x"))
        else:
            output.append(character)
    return "".join(output)


def write_stderr_line(message: str) -> None:
    sys.stderr.write(printable_console_text(message) + "\n")


def parse_positive_integer(value: str, flag: str) -> int:
    if not value or any(character < "0" or character > "9" for character in value):
        raise CliIoError(flag + " requires a non-negative integer")
    if len(value) > 10:
        raise CliIoError(flag + " is outside the supported integer range")
    number = int(value)
    if number > 4294967295:
        raise CliIoError(flag + " is outside the supported integer range")
    return number


def parse_arguments(argv: List[str]) -> Dict[str, Any]:
    if "--help" in argv or "-h" in argv:
        return {"help": True}
    if argv == ["--version"]:
        return {"version": True}
    if not argv:
        raise CliIoError("missing command")
    command = argv[0]
    if command not in ("check", "to-json"):
        raise CliIoError("unknown command: " + command)

    input_path = None  # type: Optional[str]
    options = {}  # type: Dict[str, Any]
    json_output = False
    seen_flags = set()

    def mark_flag(flag: str) -> None:
        if flag in seen_flags:
            raise CliIoError("duplicate argument: " + flag)
        seen_flags.add(flag)

    index = 1
    while index < len(argv):
        argument = argv[index]
        if argument == "--json":
            if command != "check":
                raise CliIoError("--json is only valid with check")
            mark_flag(argument)
            json_output = True
        elif argument == "--multi-doc":
            if command != "check":
                raise CliIoError("--multi-doc is only valid with check")
            mark_flag(argument)
            options["allow_multi_document"] = True
        elif argument == "--strict-integers":
            if command != "to-json":
                raise CliIoError("--strict-integers is only valid with to-json")
            mark_flag(argument)
            options["reject_unsafe_integers"] = True
        elif argument in ("--max-bytes", "--max-depth"):
            if command != "check":
                raise CliIoError(argument + " is only valid with check")
            mark_flag(argument)
            if index + 1 >= len(argv):
                raise CliIoError(argument + " requires a value")
            value = parse_positive_integer(argv[index + 1], argument)
            index += 1
            if argument == "--max-bytes":
                options["max_bytes"] = value
            else:
                options["max_depth"] = value
        elif argument.startswith("--max-bytes="):
            if command != "check":
                raise CliIoError("--max-bytes is only valid with check")
            mark_flag("--max-bytes")
            options["max_bytes"] = parse_positive_integer(argument[len("--max-bytes="):], "--max-bytes")
        elif argument.startswith("--max-depth="):
            if command != "check":
                raise CliIoError("--max-depth is only valid with check")
            mark_flag("--max-depth")
            options["max_depth"] = parse_positive_integer(argument[len("--max-depth="):], "--max-depth")
        elif argument.startswith("-") and argument != "-":
            raise CliIoError("unknown argument: " + argument)
        else:
            if input_path is not None:
                raise CliIoError("multiple input paths were supplied")
            input_path = argument
        index += 1

    if input_path is None:
        raise CliIoError(command + " requires a file path or -")
    if options.get("max_bytes") == 0:
        raise CliIoError("--max-bytes must be at least 1")
    if options.get("max_depth") == 0:
        raise CliIoError("--max-depth must be at least 1")
    return {
        "help": False,
        "version": False,
        "command": command,
        "input": input_path,
        "options": options,
        "json": json_output,
    }


def read_stream(fd: int, maximum_bytes: int) -> bytes:
    chunks = []
    total = 0
    read_limit = maximum_bytes + 1
    while total < read_limit:
        try:
            chunk = os.read(fd, min(65536, read_limit - total))
        except OSError as error:
            raise CliIoError("failed to read input: " + str(error.strerror))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def read_regular_file(path: str, maximum_bytes: int) -> bytes:
    try:
        initial_stat = os.lstat(path)
    except OSError as error:
        raise CliIoError("cannot stat input file: " + str(error.strerror))
    if not stat.S_ISREG(initial_stat.st_mode):
        raise CliIoError("input must be a regular file, not a directory, device, FIFO, or symbolic link")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise CliIoError("cannot open input file: " + str(error.strerror))

    try:
        open_stat = os.fstat(fd)
        if not stat.S_ISREG(open_stat.st_mode):
            raise CliIoError("input must be a regular file, not a directory, device, FIFO, or symbolic link")
        if open_stat.st_size > maximum_bytes:
            raise YamlCageError(_ERROR["MAX_BYTES"], "input file exceeds --max-bytes", {
                "limit": maximum_bytes,
                "actual": open_stat.st_size,
            })
        return read_stream(fd, maximum_bytes)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def read_input(input_path: str, options: Dict[str, Any]) -> bytes:
    maximum_bytes = options.get("max_bytes", 1048576)
    if input_path == "-":
        return read_stream(0, maximum_bytes)
    return read_regular_file(input_path, maximum_bytes)


def format_finding(finding: Any) -> str:
    location = ""
    if finding.line is not None:
        location = " line " + str(finding.line)
        if finding.column is not None:
            location += " column " + str(finding.column)
    key = "" if finding.key is None else " key " + json.dumps(finding.key, ensure_ascii=True)
    return printable_console_text(finding.code + location + key + ": " + finding.message)


def run_check(input_path: str, options: Dict[str, Any], json_output: bool) -> int:
    data = read_input(input_path, options)
    report = audit_yaml(data, options)
    if json_output:
        sys.stdout.write(json.dumps(report.to_dict(), ensure_ascii=True, indent=2) + "\n")
    elif report.safe:
        sys.stdout.write("pyyamlcage check: safe\n")
        sys.stdout.write(
            "bytes: " + str(report.stats.bytes)
            + ", documents: " + str(report.stats.documents)
            + ", nodes: " + str(report.stats.nodes)
            + ", max depth: " + str(report.stats.max_depth)
            + "\n"
        )
        for finding in report.findings:
            if finding.severity == "warning":
                sys.stdout.write("warning: " + format_finding(finding) + "\n")
    else:
        sys.stdout.write("pyyamlcage check: unsafe\n")
        for finding in report.findings:
            sys.stdout.write("- " + format_finding(finding) + "\n")
    return 0 if report.safe else 1


def run_to_json(input_path: str, options: Dict[str, Any]) -> int:
    data = read_input(input_path, options)
    try:
        value = parse_safe_yaml_bytes(data, options)
        sys.stdout.write(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")
        return 0
    except YamlCageError as error:
        write_stderr_line(str(error))
        return 1
    except (TypeError, ValueError) as error:
        write_stderr_line("JSON conversion failed: " + str(error))
        return 1


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    try:
        parsed = parse_arguments(list(argv))
    except CliIoError as error:
        write_stderr_line(str(error))
        sys.stderr.write(usage() + "\n")
        return 2
    if parsed.get("help"):
        sys.stdout.write(usage() + "\n")
        return 0
    if parsed.get("version"):
        sys.stdout.write("pyyamlcage 1.0.0\n")
        return 0

    try:
        if parsed["command"] == "check":
            return run_check(parsed["input"], parsed["options"], parsed["json"])
        return run_to_json(parsed["input"], parsed["options"])
    except YamlCageError as error:
        write_stderr_line(str(error))
        return 1
    except CliIoError as error:
        write_stderr_line(str(error))
        return 2
    except Exception as error:
        write_stderr_line("unexpected error: " + str(error))
        return 2
