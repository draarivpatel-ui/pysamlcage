"""Error types and stable public error codes for pyxmlcage."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

XMLCAGE_ERROR_CODES: Dict[str, str] = {
    "DOCTYPE_FORBIDDEN": "XMLCAGE_DOCTYPE_FORBIDDEN",
    "ENTITY_FORBIDDEN": "XMLCAGE_ENTITY_FORBIDDEN",
    "EXTERNAL_ID_FORBIDDEN": "XMLCAGE_EXTERNAL_ID_FORBIDDEN",
    "NOTATION_FORBIDDEN": "XMLCAGE_NOTATION_FORBIDDEN",
    "ATTLIST_FORBIDDEN": "XMLCAGE_ATTLIST_FORBIDDEN",
    "ELEMENT_DECLARATION_FORBIDDEN": "XMLCAGE_ELEMENT_DECLARATION_FORBIDDEN",
    "UNKNOWN_ENTITY": "XMLCAGE_UNKNOWN_ENTITY",
    "ILLEGAL_CHAR_REF": "XMLCAGE_ILLEGAL_CHAR_REF",
    "XINCLUDE_FORBIDDEN": "XMLCAGE_XINCLUDE_FORBIDDEN",
    "PROCESSING_INSTRUCTION_FORBIDDEN": "XMLCAGE_PROCESSING_INSTRUCTION_FORBIDDEN",
    "EXTERNAL_SCHEMA_FORBIDDEN": "XMLCAGE_EXTERNAL_SCHEMA_FORBIDDEN",
    "DUPLICATE_ATTRIBUTE": "XMLCAGE_DUPLICATE_ATTRIBUTE",
    "PROTOTYPE_KEY": "XMLCAGE_PROTOTYPE_KEY",
    "MAX_DEPTH": "XMLCAGE_MAX_DEPTH",
    "MAX_BYTES": "XMLCAGE_MAX_BYTES",
    "MAX_ELEMENTS": "XMLCAGE_MAX_ELEMENTS",
    "MAX_ATTRIBUTES": "XMLCAGE_MAX_ATTRIBUTES",
    "MAX_TEXT_LENGTH": "XMLCAGE_MAX_TEXT_LENGTH",
    "MAX_ATTRIBUTE_VALUE_LENGTH": "XMLCAGE_MAX_ATTRIBUTE_VALUE_LENGTH",
    "MAX_NAME_LENGTH": "XMLCAGE_MAX_NAME_LENGTH",
    "MAX_COMMENTS": "XMLCAGE_MAX_COMMENTS",
    "MAX_ENTITY_REFERENCES": "XMLCAGE_MAX_ENTITY_REFERENCES",
    "MAX_EXPANDED_TEXT_BYTES": "XMLCAGE_MAX_EXPANDED_TEXT_BYTES",
    "MAX_PROCESSING_INSTRUCTIONS": "XMLCAGE_MAX_PROCESSING_INSTRUCTIONS",
    "INVALID_UTF8": "XMLCAGE_INVALID_UTF8",
    "MALFORMED_XML": "XMLCAGE_MALFORMED_XML",
    "ENCODING_MISMATCH": "XMLCAGE_ENCODING_MISMATCH",
    "INVALID_INPUT": "XMLCAGE_INVALID_INPUT",
    "INVALID_OPTIONS": "XMLCAGE_INVALID_OPTIONS",
    "UNSUPPORTED_VALUE": "XMLCAGE_UNSUPPORTED_VALUE",
    "CYCLE_DETECTED": "XMLCAGE_CYCLE_DETECTED",
}

CODE = XMLCAGE_ERROR_CODES

for _constant_name, _constant_value in XMLCAGE_ERROR_CODES.items():
    globals()[_constant_value] = _constant_value


class XmlCageError(ValueError):
    """A security-policy or well-formedness failure raised by pyxmlcage.

    The stable machine-readable code is available as ``code``. ``reason`` is
    the human-readable message without the code prefix. Structured details are
    exposed both in ``details`` and as convenient attributes when present.
    """

    def __init__(self, code: str, message: str, details: Optional[Mapping[str, Any]] = None) -> None:
        self.code = code
        self.reason = message
        clean_details: Dict[str, Any] = {}
        if details:
            for key, value in details.items():
                if value is not None:
                    clean_details[key] = value
        self.details = MappingProxyType(clean_details)
        for key, value in clean_details.items():
            attribute_name = "xml_name" if key == "name" else key
            if attribute_name.isidentifier() and not hasattr(type(self), attribute_name):
                object.__setattr__(self, attribute_name, value)
        super().__init__(code + ": " + message)

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "name": type(self).__name__,
            "code": self.code,
            "reason": self.reason,
        }
        for key in (
            "position",
            "line",
            "column",
            "xml_name",
            "attribute",
            "key",
            "limit",
            "actual",
            "depth",
            "expected",
        ):
            value = getattr(self, key, self.details.get(key))
            if value is not None:
                output[key] = value
        return output


ERROR_CODES = XMLCAGE_ERROR_CODES
