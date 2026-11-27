"""Validated configuration objects for pyxmlcage."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ._xml_errors import XMLCAGE_ERROR_CODES as ERROR
from ._xml_errors import XmlCageError


@dataclass(frozen=True)
class XmlCageOptions:
    """Security policy and resource limits used by the parser and serializer."""

    allow_doctype: bool = False
    allow_xinclude: bool = False
    allow_processing_instructions: bool = False
    allow_xml_stylesheet: bool = False
    allow_external_schema_locations: bool = False
    max_bytes: int = 1048576
    max_depth: int = 32
    max_elements: int = 10000
    max_attributes_per_element: int = 64
    max_total_attributes: int = 25000
    max_text_length: int = 65536
    max_attribute_value_length: int = 8192
    max_name_length: int = 256
    max_comments: int = 1000
    max_entity_references: int = 10000
    max_expanded_text_bytes: int = 1048576
    max_processing_instructions: int = 1000
    max_findings: int = 1024
    proto_policy: str = "reject"


@dataclass(frozen=True)
class XmlCageSerializeOptions(XmlCageOptions):
    """Parser policy plus output formatting controls for serialization."""

    xml_declaration: bool = False
    max_output_bytes: int = 1048576


_OPTION_FIELDS = tuple(field.name for field in dataclasses.fields(XmlCageOptions))
_OPTION_KEYS = frozenset(_OPTION_FIELDS)
_BOOLEAN_KEYS = frozenset(
    (
        "allow_doctype",
        "allow_xinclude",
        "allow_processing_instructions",
        "allow_xml_stylesheet",
        "allow_external_schema_locations",
    )
)
_INTEGER_KEYS = frozenset(
    (
        "max_bytes",
        "max_depth",
        "max_elements",
        "max_attributes_per_element",
        "max_total_attributes",
        "max_text_length",
        "max_attribute_value_length",
        "max_name_length",
        "max_comments",
        "max_entity_references",
        "max_expanded_text_bytes",
        "max_processing_instructions",
        "max_findings",
    )
)
_MINIMUM_ONE_KEYS = frozenset(("max_bytes", "max_depth", "max_elements", "max_name_length", "max_findings"))
_UINT32_MAX = 4294967295


def _invalid_options(message: str, key: Optional[str] = None) -> XmlCageError:
    return XmlCageError(ERROR["INVALID_OPTIONS"], message, {"key": key})


def _mapping_from_options(input_options: Any) -> dict:
    if input_options is None:
        return {}
    if isinstance(input_options, XmlCageOptions):
        return {key: getattr(input_options, key) for key in _OPTION_KEYS}
    if isinstance(input_options, Mapping):
        return dict(input_options)
    raise _invalid_options("options must be a mapping or XmlCageOptions")


def normalize_options(input_options: Any = None, **overrides: Any) -> XmlCageOptions:
    """Validate and normalize parser options.

    Unknown keys, boolean values supplied as integers, integer values supplied
    as booleans, out-of-range limits, and unknown prototype policies are
    programming errors and raise ``XMLCAGE_INVALID_OPTIONS``.
    """

    values = _mapping_from_options(input_options)
    values.update(overrides)
    unknown = sorted(key for key in values if key not in _OPTION_KEYS)
    if unknown:
        raise _invalid_options("unknown option", unknown[0])
    merged = {key: getattr(XmlCageOptions(), key) for key in _OPTION_KEYS}
    for key, value in values.items():
        merged[key] = value

    for key in _BOOLEAN_KEYS:
        if type(merged[key]) is not bool:
            raise _invalid_options(key + " must be a boolean", key)
    for key in _INTEGER_KEYS:
        value = merged[key]
        minimum = 1 if key in _MINIMUM_ONE_KEYS else 0
        if type(value) is not int or value < minimum or value > _UINT32_MAX:
            raise _invalid_options(key + " must be an integer within the supported range", key)
    if merged["proto_policy"] not in ("reject", "allow"):
        raise _invalid_options("proto_policy must be reject or allow", "proto_policy")
    return XmlCageOptions(**merged)


def merge_options(base: XmlCageOptions, overrides: Any = None, **keyword_overrides: Any) -> XmlCageOptions:
    values = _mapping_from_options(base)
    if overrides is not None:
        if not isinstance(overrides, Mapping):
            raise _invalid_options("option overrides must be a mapping")
        values.update(overrides)
    values.update(keyword_overrides)
    return normalize_options(values)


def _mapping_from_serialize_options(input_options: Any) -> dict:
    if isinstance(input_options, XmlCageSerializeOptions):
        values = _mapping_from_options(input_options)
        values["xml_declaration"] = input_options.xml_declaration
        values["max_output_bytes"] = input_options.max_output_bytes
        return values
    return _mapping_from_options(input_options)


def normalize_serialize_options(input_options: Any = None, **overrides: Any) -> XmlCageSerializeOptions:
    values = _mapping_from_serialize_options(input_options)
    values.update(overrides)
    xml_declaration = values.pop("xml_declaration", False)
    max_output_supplied = "max_output_bytes" in values
    max_output_bytes = values.pop("max_output_bytes", None)
    if type(xml_declaration) is not bool:
        raise _invalid_options("xml_declaration must be a boolean", "xml_declaration")
    parser_options = normalize_options(values)
    if not max_output_supplied:
        max_output_bytes = parser_options.max_bytes
    if (
        type(max_output_bytes) is not int
        or max_output_bytes < 1
        or max_output_bytes > _UINT32_MAX
    ):
        raise _invalid_options("max_output_bytes must be an integer within the supported range", "max_output_bytes")
    parser_values = {key: getattr(parser_options, key) for key in _OPTION_KEYS}
    return XmlCageSerializeOptions(
        **parser_values,
        xml_declaration=xml_declaration,
        max_output_bytes=max_output_bytes,
    )


def merge_serialize_options(
    base: XmlCageOptions,
    overrides: Any = None,
    **keyword_overrides: Any,
) -> XmlCageSerializeOptions:
    values = _mapping_from_serialize_options(base)
    if overrides is not None:
        if not isinstance(overrides, Mapping):
            raise _invalid_options("option overrides must be a mapping")
        values.update(overrides)
    values.update(keyword_overrides)
    return normalize_serialize_options(values)
