"""RelayState open-redirect and injection auditing."""
from __future__ import annotations

import re
import unicodedata
import urllib.parse
from typing import Any, List, Optional

from .errors import ERROR_CODES, SamlCageError
from .models import RelayStateResult, SamlFinding
from .policy import resolve_policy

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
_ASCII_PRINTABLE_RE = re.compile(r"^[\x20-\x7e]+$")
_PATH_SAFE_RE = re.compile(r"^[A-Za-z0-9._~!$&()*+,;=:@/?#-]+$")
_PERCENT_RE = re.compile(r"%(?:[0-9A-Fa-f]{2})?")
_MAX_DECODE_PASSES = 8


def _finding(code: str, message: str, **detail: Any) -> SamlFinding:
    return SamlFinding(ERROR_CODES[code], message, "", detail)


def _valid_percent_encoding(value: str) -> bool:
    position = 0
    while True:
        position = value.find("%", position)
        if position < 0:
            return True
        if position + 2 >= len(value) or not all(character in "0123456789abcdefABCDEF" for character in value[position + 1 : position + 3]):
            return False
        position += 3


def _decode_percent_bounded(value: str):
    decoded = value
    for _pass in range(_MAX_DECODE_PASSES):
        try:
            next_value = urllib.parse.unquote(decoded, errors="strict")
        except (UnicodeDecodeError, ValueError):
            return decoded, False
        if next_value == decoded:
            break
        decoded = next_value
    return decoded, True


def _has_control_or_format(value: str) -> bool:
    for character in value:
        codepoint = ord(character)
        if codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            return True
        if unicodedata.category(character) == "Cf":
            return True
        if codepoint in (0x2028, 0x2029):
            return True
    return False


def audit_relay_state(value: Any, policy: Any = None, max_length: Optional[int] = None) -> RelayStateResult:
    """Audit a SAML RelayState value as an opaque token or same-origin path.

    Absolute URLs, protocol-relative URLs, javascript and data schemes,
    backslash browser-confusion forms, encoded control characters, CRLF, and
    oversized values are rejected. Safe values are either URL-safe opaque
    tokens or relative same-origin path forms.
    """
    resolved = resolve_policy(policy) if policy is not None else None
    limit = resolved.max_relay_state_length if resolved is not None else 512
    if max_length is not None:
        if type(max_length) is not int or max_length < 1 or max_length > 8192:
            raise SamlCageError(
                ERROR_CODES["INVALID_OPTIONS"],
                {"field": "max_length"},
                "",
                "RelayState maximum length must be an integer from 1 through 8192",
            )
        limit = max_length

    findings: List[SamlFinding] = []
    if not isinstance(value, str):
        findings.append(
            _finding(
                "RELAY_STATE_INVALID_TYPE",
                "RelayState must be a string",
                input_type=type(value).__name__,
            )
        )
        return RelayStateResult(False, findings, "rejected")
    if value == "":
        return RelayStateResult(True, (), "empty")
    if len(value) > limit:
        findings.append(
            _finding(
                "RELAY_STATE_TOO_LONG",
                "RelayState exceeds the configured length bound",
                limit=limit,
                actual=len(value),
            )
        )

    percent_valid = _valid_percent_encoding(value)
    decoded, decode_valid = _decode_percent_bounded(value)
    if not percent_valid or not decode_valid or not _ASCII_PRINTABLE_RE.match(decoded):
        findings.append(_finding("RELAY_STATE_UNSAFE", "RelayState contains malformed encoding or non-ASCII characters"))
    if "\r" in value or "\n" in value or "\r" in decoded or "\n" in decoded:
        findings.append(_finding("RELAY_STATE_CRLF", "RelayState contains CR or LF injection"))
    if _has_control_or_format(value) or _has_control_or_format(decoded):
        findings.append(_finding("RELAY_STATE_CONTROL", "RelayState contains control or invisible format characters"))

    compact = decoded.strip().lower()
    scheme_probe = "".join(character for character in compact if ord(character) >= 0x21 and character not in "%")
    if compact.startswith("//") or compact.startswith("\\\\") or compact.startswith("/\\") or compact.startswith("\\/"):
        findings.append(
            _finding(
                "RELAY_STATE_PROTOCOL_RELATIVE",
                "RelayState uses a protocol-relative or backslash network-path form",
            )
        )
    if "\\" in compact:
        findings.append(
            _finding(
                "RELAY_STATE_PROTOCOL_RELATIVE",
                "RelayState contains a backslash browser-confusion character",
            )
        )
    if _SCHEME_RE.match(compact) or _SCHEME_RE.match(scheme_probe):
        findings.append(
            _finding(
                "RELAY_STATE_SCHEME",
                "RelayState contains an absolute URI scheme",
                scheme=compact.split(":", 1)[0][:32],
            )
        )
    if compact.startswith(("javascript:", "data:", "vbscript:")) or scheme_probe.startswith(("javascript:", "data:", "vbscript:")):
        findings.append(_finding("RELAY_STATE_SCHEME", "RelayState contains an executable URI scheme"))

    if not _ASCII_PRINTABLE_RE.match(decoded) and any(ord(char) < 0x80 for char in decoded if unicodedata.category(char) == "Cf"):
        findings.append(_finding("RELAY_STATE_UNSAFE", "RelayState contains unsafe Unicode formatting"))

    if findings:
        return RelayStateResult(False, tuple(findings), "rejected")

    path_segments = decoded.replace("?", "/", 1).replace("#", "/", 1).split("/")
    if decoded.startswith(".") or any(segment in (".", "..") for segment in path_segments):
        findings.append(
            _finding(
                "RELAY_STATE_UNSAFE",
                "RelayState uses a dot-relative path form",
            )
        )
        return RelayStateResult(False, tuple(findings), "rejected")
    if _TOKEN_RE.match(decoded):
        return RelayStateResult(True, (), "token")
    if decoded.startswith("/") and not decoded.startswith("//") and "\\" not in decoded and _PATH_SAFE_RE.match(decoded):
        return RelayStateResult(True, (), "absolute-path")
    first_segment = decoded.split("/", 1)[0]
    if ":" not in first_segment and not decoded.startswith(".") and "\\" not in decoded and _PATH_SAFE_RE.match(decoded):
        return RelayStateResult(True, (), "relative-path")
    findings.append(
        _finding(
            "RELAY_STATE_UNSAFE",
            "RelayState is neither an opaque token nor a clearly same-origin relative path",
        )
    )
    return RelayStateResult(False, tuple(findings), "rejected")


def validate_relay_state(value: Any, policy: Any = None, max_length: Optional[int] = None) -> RelayStateResult:
    """Return a safe RelayState audit result or raise the first typed failure."""
    result = audit_relay_state(value, policy=policy, max_length=max_length)
    if result.safe:
        return result
    first = result.findings[0]
    raise SamlCageError(first.code, first.detail, first.path, first.message)


__all__ = ("audit_relay_state", "validate_relay_state")
