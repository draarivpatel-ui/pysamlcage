"""Terminal-safe output neutralization helpers."""
from __future__ import annotations

import unicodedata
from typing import Any, Mapping


def neutralize_terminal(value: Any) -> str:
    """Neutralize terminal-control characters in a string.

    ANSI escape, all C0 and C1 controls, every Unicode Cf format character,
    and U+2028 plus U+2029 are rendered as visible escapes. The function is
    intended for values placed into terminal output, not for changing the
    semantic value being audited.
    """
    text = str(value)
    output = []
    for character in text:
        codepoint = ord(character)
        if codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            if codepoint <= 0xFF:
                output.append("\\x%02x" % codepoint)
            else:
                output.append("\\u%04x" % codepoint)
        elif unicodedata.category(character) == "Cf" or codepoint in (0x2028, 0x2029):
            output.append("\\u%04x" % codepoint)
        else:
            output.append(character)
    return "".join(output)


def terminal_safe_data(value: Any) -> Any:
    """Recursively neutralize strings in JSON-oriented output data."""
    if isinstance(value, str):
        return neutralize_terminal(value)
    if isinstance(value, Mapping):
        return dict((neutralize_terminal(key), terminal_safe_data(item)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return [terminal_safe_data(item) for item in value]
    return value


__all__ = ("neutralize_terminal", "terminal_safe_data")
