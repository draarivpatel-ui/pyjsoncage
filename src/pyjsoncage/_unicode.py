"""Unicode measurement helpers used by the strict JSON implementation."""

from __future__ import annotations


def is_high_surrogate(unit: int) -> bool:
    return 0xD800 <= unit <= 0xDBFF


def is_low_surrogate(unit: int) -> bool:
    return 0xDC00 <= unit <= 0xDFFF


def utf8_byte_length(text: str) -> int:
    """Measure the UTF-8 length of text, treating UTF-16 pairs as one scalar."""

    total = 0
    index = 0
    length = len(text)
    while index < length:
        unit = ord(text[index])
        if unit <= 0x7F:
            total += 1
        elif unit <= 0x7FF:
            total += 2
        elif is_high_surrogate(unit):
            if index + 1 < length and is_low_surrogate(ord(text[index + 1])):
                total += 4
                index += 1
            else:
                total += 3
        elif is_low_surrogate(unit):
            total += 3
        elif unit <= 0xFFFF:
            total += 3
        else:
            total += 4
        index += 1
    return total


def utf16_length(text: str) -> int:
    """Measure text in UTF-16 code units."""

    total = 0
    for character in text:
        unit = ord(character)
        total += 2 if unit > 0xFFFF else 1
    return total


def has_lone_surrogate(text: str) -> bool:
    """Return true when text contains an unpaired UTF-16 surrogate."""

    index = 0
    length = len(text)
    while index < length:
        unit = ord(text[index])
        if is_high_surrogate(unit):
            if index + 1 < length and is_low_surrogate(ord(text[index + 1])):
                index += 2
                continue
            return True
        if is_low_surrogate(unit):
            return True
        index += 1
    return False


def utf16_units(text: str) -> tuple:
    """Return the UTF-16 code units for text without using lossy codecs."""

    units = []
    index = 0
    length = len(text)
    while index < length:
        unit = ord(text[index])
        if unit > 0xFFFF:
            shifted = unit - 0x10000
            units.append(0xD800 + (shifted >> 10))
            units.append(0xDC00 + (shifted & 0x3FF))
        elif is_high_surrogate(unit) and index + 1 < length and is_low_surrogate(ord(text[index + 1])):
            units.append(unit)
            units.append(ord(text[index + 1]))
            index += 1
        else:
            units.append(unit)
        index += 1
    return tuple(units)


def utf16_sort_key(text: str) -> tuple:
    """Key function tuple implementing RFC 8785 style UTF-16 ordering."""

    return utf16_units(text)


def pointer_escape(text: str) -> str:
    return text.replace("~", "~0").replace("/", "~1")


def combine_surrogate_pair(high: int, low: int) -> str:
    return chr(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))


def normalize_surrogate_pairs(text: str) -> str:
    """Return text with every valid UTF-16 surrogate pair combined."""

    output = []
    index = 0
    length = len(text)
    while index < length:
        unit = ord(text[index])
        if is_high_surrogate(unit) and index + 1 < length and is_low_surrogate(ord(text[index + 1])):
            output.append(combine_surrogate_pair(unit, ord(text[index + 1])))
            index += 2
            continue
        output.append(text[index])
        index += 1
    return "".join(output)
