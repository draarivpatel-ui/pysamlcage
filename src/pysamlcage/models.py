"""Immutable public result model for pysamlcage."""
from __future__ import annotations

import collections
from types import MappingProxyType
from typing import Any, Mapping, Optional, Tuple

from .errors import freeze_value, thaw_value


def _immutable_sequence(value: Any) -> Tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        raise TypeError("a sequence of result objects is required, not one scalar")
    return tuple(value)


_FindingBase = collections.namedtuple("_FindingBase", ("code", "message", "path", "detail"))


class SamlFinding(_FindingBase):
    """One immutable security finding."""

    __slots__ = ()

    def __new__(cls, code: str, message: str, path: str = "", detail: Optional[Mapping[str, Any]] = None) -> "SamlFinding":
        if not isinstance(code, str) or not code.startswith("PYSAMLCAGE_"):
            raise ValueError("finding code must use the PYSAMLCAGE_ prefix")
        if not isinstance(message, str) or not message:
            raise ValueError("finding message must be a non-empty string")
        if not isinstance(path, str):
            raise ValueError("finding path must be a string")
        frozen_detail = freeze_value(dict(detail or {}))
        return _FindingBase.__new__(cls, code, message, path, frozen_detail)

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "detail": thaw_value(self.detail),
        }


_StatsBase = collections.namedtuple(
    "_StatsBase",
    (
        "input_bytes",
        "encoded_bytes",
        "xml_bytes",
        "elements",
        "attributes",
        "max_depth_observed",
        "text_characters",
        "comments",
        "cdata_sections",
        "processing_instructions",
        "assertions",
        "signatures",
        "references",
    ),
)


class SamlStats(_StatsBase):
    """Immutable bounded parser and SAML topology counters."""

    __slots__ = ()

    def __new__(
        cls,
        input_bytes: int = 0,
        encoded_bytes: int = 0,
        xml_bytes: int = 0,
        elements: int = 0,
        attributes: int = 0,
        max_depth_observed: int = 0,
        text_characters: int = 0,
        comments: int = 0,
        cdata_sections: int = 0,
        processing_instructions: int = 0,
        assertions: int = 0,
        signatures: int = 0,
        references: int = 0,
    ) -> "SamlStats":
        values = (
            input_bytes,
            encoded_bytes,
            xml_bytes,
            elements,
            attributes,
            max_depth_observed,
            text_characters,
            comments,
            cdata_sections,
            processing_instructions,
            assertions,
            signatures,
            references,
        )
        for value in values:
            if type(value) is not int or value < 0:
                raise ValueError("statistics values must be non-negative integers")
        return _StatsBase.__new__(cls, *values)

    def to_dict(self) -> dict:
        return dict(self._asdict())


_ResultBase = collections.namedtuple(
    "_ResultBase",
    ("safe", "findings", "finding_count", "findings_truncated", "stats", "document", "policy"),
)


class SamlAuditResult(_ResultBase):
    """Immutable result returned by audit_saml_response."""

    __slots__ = ()

    def __new__(
        cls,
        safe: bool,
        findings: Any,
        finding_count: int,
        findings_truncated: bool,
        stats: SamlStats,
        document: Optional[Mapping[str, Any]],
        policy: Any,
    ) -> "SamlAuditResult":
        if type(safe) is not bool or type(findings_truncated) is not bool:
            raise ValueError("result booleans must be booleans")
        finding_tuple = _immutable_sequence(findings)
        for finding in finding_tuple:
            if not isinstance(finding, SamlFinding):
                raise ValueError("result findings must contain only SamlFinding objects")
        if type(finding_count) is not int or finding_count < len(finding_tuple):
            raise ValueError("finding count is inconsistent with stored findings")
        if not isinstance(stats, SamlStats):
            raise ValueError("stats must be a SamlStats object")
        frozen_document = None if document is None else freeze_value(dict(document))
        return _ResultBase.__new__(
            cls,
            safe,
            finding_tuple,
            finding_count,
            findings_truncated,
            stats,
            frozen_document,
            policy,
        )

    def codes(self) -> Tuple[str, ...]:
        return tuple(finding.code for finding in self.findings)

    def to_dict(self) -> dict:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "finding_count": self.finding_count,
            "findings_truncated": self.findings_truncated,
            "stats": self.stats.to_dict(),
            "document": thaw_value(self.document) if self.document is not None else None,
            "policy": self.policy.name if hasattr(self.policy, "name") else str(self.policy),
        }


_RelayBase = collections.namedtuple("_RelayBase", ("safe", "findings", "normalized_form"))


class RelayStateResult(_RelayBase):
    """Immutable result returned by audit_relay_state."""

    __slots__ = ()

    def __new__(cls, safe: bool, findings: Any, normalized_form: str = "") -> "RelayStateResult":
        if type(safe) is not bool:
            raise ValueError("safe must be a boolean")
        finding_tuple = _immutable_sequence(findings)
        for finding in finding_tuple:
            if not isinstance(finding, SamlFinding):
                raise ValueError("relay findings must contain only SamlFinding objects")
        if not isinstance(normalized_form, str):
            raise ValueError("normalized form must be a string")
        return _RelayBase.__new__(cls, safe, finding_tuple, normalized_form)

    def codes(self) -> Tuple[str, ...]:
        return tuple(finding.code for finding in self.findings)

    def to_dict(self) -> dict:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "normalized_form": self.normalized_form,
        }


EMPTY_FROZEN_MAP = MappingProxyType({})

__all__ = (
    "SamlFinding",
    "SamlStats",
    "SamlAuditResult",
    "RelayStateResult",
)
