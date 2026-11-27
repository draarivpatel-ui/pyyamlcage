"""Unicode helpers shared by the parser and serializer."""

from __future__ import annotations


def utf8_byte_length(value: str) -> int:
    return len(value.encode("utf-8"))


def is_high_surrogate(unit: int) -> bool:
    return 0xD800 <= unit <= 0xDBFF


def is_low_surrogate(unit: int) -> bool:
    return 0xDC00 <= unit <= 0xDFFF


def has_lone_surrogate(value: str) -> bool:
    index = 0
    while index < len(value):
        unit = ord(value[index])
        if is_high_surrogate(unit):
            if index + 1 < len(value) and is_low_surrogate(ord(value[index + 1])):
                index += 2
                continue
            return True
        if is_low_surrogate(unit):
            return True
        index += 1
    return False


def combine_surrogate_pair(high: int, low: int) -> int:
    return 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)


def is_yaml_control_character(unit: int) -> bool:
    return (
        (unit < 0x20 and unit not in (0x09, 0x0A, 0x0D))
        or 0x7F <= unit <= 0x9F
    )


def is_bidi_control(unit: int) -> bool:
    return (
        unit == 0x061C
        or unit in (0x200E, 0x200F)
        or 0x202A <= unit <= 0x202E
        or 0x2066 <= unit <= 0x2069
    )


def is_unicode_noncharacter(unit: int) -> bool:
    return 0xFDD0 <= unit <= 0xFDEF or (unit & 0xFFFE) == 0xFFFE
