"""Typed public errors and stable machine-readable codes for pysamlcage."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

_CODE_NAMES = (
    "INVALID_INPUT",
    "INVALID_UTF8",
    "INVALID_OPTIONS",
    "POLICY_INVALID",
    "POLICY_UNKNOWN",
    "POLICY_VIOLATION",
    "MAX_BYTES",
    "MAX_ENCODED_BYTES",
    "BASE64_INVALID",
    "COMPRESSION_INVALID",
    "COMPRESSION_TRUNCATED",
    "COMPRESSION_RATIO_EXCEEDED",
    "XML_MALFORMED",
    "XML_BLOCKED",
    "XML_DEPTH_EXCEEDED",
    "XML_ELEMENT_LIMIT",
    "XML_ATTRIBUTE_LIMIT",
    "XML_TEXT_LIMIT",
    "XML_DOCTYPE_FORBIDDEN",
    "XML_ENTITY_FORBIDDEN",
    "XML_EXTERNAL_ID_FORBIDDEN",
    "XML_PROCESSING_INSTRUCTION_FORBIDDEN",
    "XML_XINCLUDE_FORBIDDEN",
    "NAMESPACE_CONFUSION",
    "ENCRYPTED_XML_UNSUPPORTED",
    "BIDI_CONTROL_FORBIDDEN",
    "ROOT_INVALID",
    "VERSION_INVALID",
    "RESPONSE_ID_MISSING",
    "ASSERTION_MISSING",
    "ASSERTION_ID_MISSING",
    "STATUS_INVALID",
    "SIGNATURE_MISSING",
    "SIGNATURE_AMBIGUITY",
    "XSW_DUPLICATE_ID",
    "XSW_DUPLICATE_ID_CASEFOLD",
    "XSW_ID_INVALID",
    "XSW_MULTIPLE_ASSERTIONS",
    "XSW_NESTED_RESPONSE",
    "XSW_FORBIDDEN_ASSERTION_LOCATION",
    "XSW_UNSIGNED_ASSERTION",
    "XSW_REFERENCE_MISSING",
    "XSW_REFERENCE_EMPTY",
    "XSW_REFERENCE_EXTERNAL",
    "XSW_REFERENCE_NOT_FOUND",
    "XSW_REFERENCE_AMBIGUOUS",
    "XSW_REFERENCE_NOT_ENCLOSING",
    "XSW_REFERENCE_TARGET_INVALID",
    "XSW_MULTIPLE_REFERENCES",
    "XSW_MULTIPLE_SIGNATURES",
    "XSW_SIGNEDINFO_INVALID",
    "XSW_DANGEROUS_TRANSFORM",
    "XSW_TRANSFORM_DENIED",
    "XSW_ENVELOPED_TRANSFORM_MISSING",
    "CANONICALIZATION_DENIED",
    "SIGNATURE_ALGORITHM_WEAK",
    "SIGNATURE_ALGORITHM_DENIED",
    "DIGEST_ALGORITHM_WEAK",
    "DIGEST_ALGORITHM_DENIED",
    "RETRIEVAL_METHOD_SSRF",
    "COMMENT_IDENTITY_INJECTION",
    "CDATA_IDENTITY_INJECTION",
    "MULTIPLE_NAMEID",
    "MULTIPLE_SUBJECT",
    "NAMEID_MISSING",
    "MULTIPLE_ISSUER",
    "ISSUER_MISSING",
    "ISSUER_MISMATCH",
    "IDENTITY_WHITESPACE_CONFUSION",
    "IDENTITY_UNICODE_CONFUSION",
    "SUBJECT_MISSING",
    "DESTINATION_MISSING",
    "DESTINATION_INSECURE",
    "DESTINATION_MISMATCH",
    "AUDIENCE_MISSING",
    "AUDIENCE_MISMATCH",
    "RECIPIENT_MISSING",
    "RECIPIENT_INSECURE",
    "RECIPIENT_MISMATCH",
    "IN_RESPONSE_TO_MISSING",
    "IN_RESPONSE_TO_MISMATCH",
    "IN_RESPONSE_TO_INVALID",
    "TIME_INVALID",
    "TIME_ORDER_INVALID",
    "CONDITIONS_MISSING",
    "CONDITIONS_INCOMPLETE",
    "ASSERTION_NOT_YET_VALID",
    "ASSERTION_EXPIRED",
    "ASSERTION_IMMORTAL",
    "SUBJECT_CONFIRMATION_MISSING",
    "SUBJECT_CONFIRMATION_INCOMPLETE",
    "REPLAY_DETECTED",
    "REPLAY_GUARD_INVALID",
    "RELAY_STATE_INVALID_TYPE",
    "RELAY_STATE_TOO_LONG",
    "RELAY_STATE_CONTROL",
    "RELAY_STATE_SCHEME",
    "RELAY_STATE_PROTOCOL_RELATIVE",
    "RELAY_STATE_CRLF",
    "RELAY_STATE_UNSAFE",
)

ERROR_CODES = dict((name, "PYSAMLCAGE_" + name) for name in _CODE_NAMES)
ERROR_CODES.update(
    {
        "XSW_SIGNATURE_AMBIGUITY": "PYSAMLCAGE_XSW_SIGNATURE_AMBIGUITY",
    }
)
PYSAMLCAGE_ERROR_CODES = ERROR_CODES
CODE = ERROR_CODES

for _constant_name, _constant_value in list(ERROR_CODES.items()):
    globals()[_constant_value] = _constant_value


def freeze_value(value: Any) -> Any:
    """Deeply freeze policy, finding, and result containers.

    Mappings and iterable containers are copied into immutable structures. The
    original caller-owned object is never retained, so later caller mutation
    cannot alter a policy, finding, or result.
    """
    if isinstance(value, Mapping):
        copied = {}
        for key, item in value.items():
            copied[freeze_value(key)] = freeze_value(item)
        return MappingProxyType(copied)
    if isinstance(value, (str, bytes, int, float, bool, type(None))):
        return value
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, (bytearray,)):
        return bytes(value)
    if isinstance(value, (set, frozenset)):
        return tuple(freeze_value(item) for item in sorted(value, key=repr))
    if isinstance(value, (list, tuple)):
        return tuple(freeze_value(item) for item in value)
    try:
        items = list(value)
    except TypeError:
        return value
    return tuple(freeze_value(item) for item in items)


def thaw_value(value: Any) -> Any:
    """Convert frozen containers into ordinary JSON-compatible structures."""
    if isinstance(value, Mapping):
        return dict((key, thaw_value(item)) for key, item in value.items())
    if isinstance(value, tuple):
        return [thaw_value(item) for item in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


class SamlCageError(ValueError):
    """A typed SAML firewall error.

    ``code`` is stable and machine readable, ``detail`` is an immutable
    redacted mapping, and ``path`` identifies the SAML or XML element path
    associated with the failure when one is known.
    """

    def __init__(
        self,
        code: str,
        detail: Optional[Mapping[str, Any]] = None,
        path: str = "",
        message: Optional[str] = None,
    ) -> None:
        if not isinstance(code, str) or not code.startswith("PYSAMLCAGE_"):
            raise ValueError("SamlCageError code must use the PYSAMLCAGE_ prefix")
        self.code = code
        self.detail = freeze_value(dict(detail or {}))
        self.path = path if isinstance(path, str) else ""
        self.message = message or code
        super().__init__(self.message)

    def __str__(self) -> str:
        suffix = " at " + self.path if self.path else ""
        return self.code + suffix

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": type(self).__name__,
            "code": self.code,
            "detail": thaw_value(self.detail),
            "path": self.path,
        }


class SamlPolicyError(SamlCageError):
    """A policy construction or resolution failure."""

    def __init__(self, message: str, field: Optional[str] = None) -> None:
        detail = {"field": field} if field else {}
        super().__init__(ERROR_CODES["POLICY_INVALID"], detail, "", message)
        self.field = field


__all__ = (
    "CODE",
    "ERROR_CODES",
    "PYSAMLCAGE_ERROR_CODES",
    "SamlCageError",
    "SamlPolicyError",
    "freeze_value",
    "thaw_value",
)
