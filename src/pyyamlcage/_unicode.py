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
