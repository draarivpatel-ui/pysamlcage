"""Iterative strict XML 1.0 security parser and pre-parse threat scanner."""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from ._xml_config import XmlCageOptions, merge_options, normalize_options
from ._xml_errors import XMLCAGE_ERROR_CODES as ERROR
from ._xml_errors import XmlCageError
from ._xml_model import (
    XmlAttribute,
    XmlCageAuditReport,
    XmlCageFinding,
    XmlCageStats,
    XmlCData,
    XmlComment,
    XmlDeclaration,
    XmlDocument,
    XmlElement,
    XmlProcessingInstruction,
    XmlText,
)

XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace"
XMLNS_NAMESPACE = "http://www.w3.org/2000/xmlns/"
XINCLUDE_NAMESPACE = "http://www.w3.org/2001/XInclude"
XSI_NAMESPACE = "http://www.w3.org/2001/XMLSchema-instance"
DANGEROUS_NAMES = frozenset(("__proto__", "constructor", "prototype"))
MAX_CHARREF_DIGITS = 64

_XML_WHITESPACE = frozenset((0x20, 0x09, 0x0A, 0x0D))
_EXTERNAL_ID_RE = re.compile(r"\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
_PARAMETER_ENTITY_RE = re.compile(r"<!ENTITY\s+%", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_ENCODING_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
_PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_SCHEMA_SPACE_RE = re.compile(r"[ \t\r\n]+")
_ASCII_C0_OR_SPACE = "".join(chr(value) for value in range(0x21))
_MAX_PERCENT_DECODE_PASSES = 8


@dataclass
class _Stats:
    bytes: int = 0
    elements: int = 0
    max_depth_observed: int = 0
    attributes: int = 0
    text_characters: int = 0
    comments: int = 0
    cdata_sections: int = 0
    processing_instructions: int = 0
    entity_references: int = 0
    expanded_text_bytes: int = 0

    def snapshot(self) -> XmlCageStats:
        return XmlCageStats(
            bytes=self.bytes,
            elements=self.elements,
            max_depth_observed=self.max_depth_observed,
            attributes=self.attributes,
            text_characters=self.text_characters,
            comments=self.comments,
            cdata_sections=self.cdata_sections,
            processing_instructions=self.processing_instructions,
            entity_references=self.entity_references,
            expanded_text_bytes=self.expanded_text_bytes,
        )


def _empty_stats() -> _Stats:
    return _Stats()


def _empty_stats_with_bytes(byte_count: int) -> _Stats:
    return _Stats(bytes=byte_count)


def _fail(code: str, message: str, details: Optional[Mapping[str, Any]] = None) -> None:
    raise XmlCageError(code, message, details)


def _is_xml_whitespace_unit(unit: int) -> bool:
    return unit in _XML_WHITESPACE


def _is_ascii_letter(character: str) -> bool:
    return ("A" <= character <= "Z") or ("a" <= character <= "z")


def _is_legal_xml_codepoint(codepoint: int) -> bool:
    return (
        codepoint == 0x9
        or codepoint == 0xA
        or codepoint == 0xD
        or 0x20 <= codepoint <= 0xD7FF
        or 0xE000 <= codepoint <= 0xFFFD
        or 0x10000 <= codepoint <= 0x10FFFF
    )


def validate_xml_characters(text: str) -> None:
    for index, character in enumerate(text):
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            _fail(
                ERROR["MALFORMED_XML"],
                "lone Unicode surrogate is not a legal XML 1.0 character",
                {"position": index, "codepoint": codepoint},
            )
        if not _is_legal_xml_codepoint(codepoint):
            _fail(
                ERROR["MALFORMED_XML"],
                "character is outside the legal XML 1.0 character range",
                {"position": index, "codepoint": codepoint},
            )


def _is_xml_name_start_codepoint(codepoint: int) -> bool:
    return (
        codepoint == 0x3A
        or codepoint == 0x5F
        or 0x41 <= codepoint <= 0x5A
        or 0x61 <= codepoint <= 0x7A
        or 0xC0 <= codepoint <= 0xD6
        or 0xD8 <= codepoint <= 0xF6
        or 0xF8 <= codepoint <= 0x2FF
        or 0x370 <= codepoint <= 0x37D
        or 0x37F <= codepoint <= 0x1FFF
        or 0x200C <= codepoint <= 0x200D
        or 0x2070 <= codepoint <= 0x218F
        or 0x2C00 <= codepoint <= 0x2FEF
        or 0x3001 <= codepoint <= 0xD7FF
        or 0xF900 <= codepoint <= 0xFDCF
        or 0xFDF0 <= codepoint <= 0xFFFD
        or 0x10000 <= codepoint <= 0xEFFFF
    )


def _is_xml_name_codepoint(codepoint: int) -> bool:
    return (
        _is_xml_name_start_codepoint(codepoint)
        or codepoint == 0x2D
        or codepoint == 0x2E
        or 0x30 <= codepoint <= 0x39
        or codepoint == 0xB7
        or 0x300 <= codepoint <= 0x36F
        or codepoint == 0x203F
        or codepoint == 0x2040
    )


def _is_ncname_start(character: str) -> bool:
    codepoint = ord(character)
    return codepoint != 0x3A and _is_xml_name_start_codepoint(codepoint)


def _is_ncname_character(character: str) -> bool:
    codepoint = ord(character)
    return codepoint != 0x3A and _is_xml_name_codepoint(codepoint)


def is_ncname(value: str) -> bool:
    if not value or not _is_ncname_start(value[0]):
        return False
    return all(_is_ncname_character(character) for character in value[1:])


def split_qname(name: str) -> Optional[Tuple[Optional[str], str]]:
    pieces = name.split(":")
    if len(pieces) > 2 or any(piece == "" for piece in pieces):
        return None
    if len(pieces) == 1:
        return None, pieces[0]
    return pieces[0], pieces[1]


def _is_dangerous_xml_name(name: str) -> bool:
    parts = split_qname(name)
    return name in DANGEROUS_NAMES or (parts is not None and parts[1] in DANGEROUS_NAMES)


def validate_qname_or_fail(
    name: str,
    position: Optional[int],
    options: XmlCageOptions,
    kind: str,
) -> Tuple[Optional[str], str]:
    if len(name) > options.max_name_length:
        _fail(
            ERROR["MAX_NAME_LENGTH"],
            "maximum XML name length exceeded",
            {
                "position": position,
                "limit": options.max_name_length,
                "actual": len(name),
                "name": name[:80],
            },
        )
    parts = split_qname(name)
    if parts is None:
        _fail(ERROR["MALFORMED_XML"], "qualified XML name is malformed", {"position": position, "name": name})
    prefix, local_name = parts
    if not is_ncname(local_name) or (prefix is not None and not is_ncname(prefix)):
        _fail(
            ERROR["MALFORMED_XML"],
            "qualified XML name prefix or local part is not a valid NCName",
            {"position": position, "name": name},
        )
    if options.proto_policy == "reject" and _is_dangerous_xml_name(name):
        _fail(
            ERROR["PROTOTYPE_KEY"],
            "prototype pollution name rejected in XML " + kind,
            {"position": position, "name": name, "key": name},
        )
    return parts


class _Context:
    __slots__ = ("text", "pos", "options", "stats", "ns_bindings", "doctype_seen", "open_elements", "root_seen")

    def __init__(self, text: str, options: XmlCageOptions, stats: _Stats) -> None:
        self.text = text
        self.pos = 0
        self.options = options
        self.stats = stats
        self.ns_bindings: Dict[str, str] = {}
        self.doctype_seen = False
        self.open_elements: List[Dict[str, Any]] = []
        self.root_seen = False


def _read_name(ctx: _Context) -> Optional[str]:
    text = ctx.text
    start = ctx.pos
    if start >= len(text) or not _is_xml_name_start_codepoint(ord(text[start])):
        return None
    index = start + 1
    while index < len(text):
        if index - start > ctx.options.max_name_length:
            _fail(
                ERROR["MAX_NAME_LENGTH"],
                "maximum XML name length exceeded",
                {"position": start, "limit": ctx.options.max_name_length, "actual": index - start},
            )
        if not _is_xml_name_codepoint(ord(text[index])):
            break
        index += 1
    name = text[start:index]
    if len(name) > ctx.options.max_name_length:
        _fail(
            ERROR["MAX_NAME_LENGTH"],
            "maximum XML name length exceeded",
            {
                "position": start,
                "limit": ctx.options.max_name_length,
                "actual": len(name),
                "name": name[:80],
            },
        )
    ctx.pos = index
    return name


def _skip_whitespace(ctx: _Context) -> bool:
    moved = False
    while ctx.pos < len(ctx.text) and _is_xml_whitespace_unit(ord(ctx.text[ctx.pos])):
        ctx.pos += 1
        moved = True
    return moved


def _expect_character(ctx: _Context, character: str, message: str) -> None:
    if ctx.pos >= len(ctx.text) or ctx.text[ctx.pos] != character:
        _fail(ERROR["MALFORMED_XML"], message, {"position": ctx.pos})
    ctx.pos += 1


def _normalize_xml_text(input_text: str) -> str:
    text = input_text
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


class _LineIndexer:
    def __init__(self, text: str) -> None:
        self._starts: Optional[List[int]] = None
        self._text = text

    def locate(self, position: int) -> Tuple[int, int]:
        if self._starts is None:
            starts = [0]
            for index, character in enumerate(self._text):
                if character == "\n":
                    starts.append(index + 1)
            self._starts = starts
        end = max(0, min(position, len(self._text)))
        row = bisect.bisect_right(self._starts, end) - 1
        return row + 1, end - self._starts[row] + 1


def _make_finding(
    code: str,
    message: str,
    details: Optional[Mapping[str, Any]] = None,
    line_indexer: Optional[_LineIndexer] = None,
) -> XmlCageFinding:
    clean_details: Dict[str, Any] = {}
    if details:
        for key, value in details.items():
            if value is not None:
                clean_details[key] = value
    position = clean_details.get("position")
    if type(position) is int and line_indexer is not None:
        line, column = line_indexer.locate(position)
        clean_details.setdefault("line", line)
        clean_details.setdefault("column", column)
    return XmlCageFinding(code=code, message=message, details=clean_details)


def _push_limited_finding(
    findings: List[XmlCageFinding],
    options: XmlCageOptions,
    code: str,
    message: str,
    details: Optional[Mapping[str, Any]],
    line_indexer: Optional[_LineIndexer],
) -> None:
    if len(findings) < options.max_findings:
        findings.append(_make_finding(code, message, details, line_indexer))


def _read_markup_keyword(text: str, position: int) -> Tuple[str, str, bool, int]:
    index = position + 2
    exact: List[str] = []
    folded: List[str] = []
    distorted = False
    inspected = 0
    while index < len(text) and inspected < 128 and len(folded) < 24:
        if text.startswith("<!--", index):
            comment_end = text.find("-->", index + 4)
            if comment_end == -1:
                break
            distorted = True
            inspected += comment_end + 3 - index
            index = comment_end + 3
            continue
        character = text[index]
        if _is_ascii_letter(character):
            exact.append(character)
            folded.append(character.upper())
            index += 1
            inspected += 1
            continue
        break
    return "".join(exact), "".join(folded), distorted, index


def _find_markup_end(text: str, position: int, limit: Optional[int] = None) -> int:
    quote: Optional[str] = None
    bracket_depth = 0
    end_limit = len(text) if limit is None else min(limit, len(text))
    for index in range(position + 2, end_limit):
        character = text[index]
        if quote is not None:
            if character == quote:
                quote = None
            continue
        if character in ('"', "'"):
            quote = character
            continue
        if character == "[":
            bracket_depth += 1
            continue
        if character == "]" and bracket_depth > 0:
            bracket_depth -= 1
            continue
        if character == ">" and bracket_depth == 0:
            return index
    return -1


def _external_identifier_position(text: str, start: int, end: int) -> int:
    if end < start:
        return -1
    match = _EXTERNAL_ID_RE.search(text, start, end + 1)
    return -1 if match is None else match.start()


def scan_raw_threats(
    text: str,
    options: XmlCageOptions,
    line_indexer: Optional[_LineIndexer] = None,
) -> Tuple[XmlCageFinding, ...]:
    """Lexically scan for DTD and declaration threats without evaluating them.

    Comments, CDATA sections and processing instructions are skipped as inert
    lexical containers. Declaration keywords are recognized case-insensitively
    and even when split by comments so malformed smuggling attempts are still
    audited as hostile instead of passing through a narrower downstream parser.
    Nested internal-subset scans use an explicit heap stack, never recursive
    Python calls.
    """

    findings: List[XmlCageFinding] = []
    frames: List[Dict[str, int]] = [{"position": 0, "end": len(text), "depth": 0}]

    while frames:
        frame = frames[-1]
        if len(findings) >= options.max_findings:
            break
        if frame["position"] >= frame["end"]:
            frames.pop()
            continue

        position = frame["position"]
        range_end = frame["end"]
        depth = frame["depth"]

        if text.startswith("<!--", position):
            end = text.find("-->", position + 4)
            if end == -1 or end + 3 > range_end:
                frame["position"] = range_end
            else:
                frame["position"] = end + 3
            continue
        if text.startswith("<![CDATA[", position):
            end = text.find("]]>", position + 9)
            if end == -1 or end + 3 > range_end:
                frame["position"] = range_end
            else:
                frame["position"] = end + 3
            continue
        if text.startswith("<?", position):
            end = text.find("?>", position + 2)
            if end == -1 or end + 2 > range_end:
                frame["position"] = range_end
            else:
                frame["position"] = end + 2
            continue

        if text.startswith("<!", position):
            exact, folded, distorted, _keyword_end = _read_markup_keyword(text, position)
            declaration_kind = folded in ("DOCTYPE", "ENTITY", "NOTATION", "ATTLIST", "ELEMENT")
            if declaration_kind:
                end = _find_markup_end(text, position, range_end)
                scan_end = range_end if end == -1 else end + 1
                inclusive_end = scan_end - 1
                canonical = not distorted and exact == folded
                if folded == "DOCTYPE":
                    external_position = _external_identifier_position(text, position, inclusive_end)
                    subset_start = text.find("[", position, scan_end)
                    has_subset = subset_start != -1 and subset_start < scan_end
                    if not options.allow_doctype or not canonical or has_subset:
                        reason = (
                            "DTD internal subsets are forbidden even when a simple DOCTYPE is allowed"
                            if has_subset and options.allow_doctype
                            else "DOCTYPE declarations are forbidden by the XML security policy"
                        )
                        _push_limited_finding(
                            findings,
                            options,
                            ERROR["DOCTYPE_FORBIDDEN"],
                            reason,
                            {"position": position},
                            line_indexer,
                        )
                    if external_position != -1:
                        _push_limited_finding(
                            findings,
                            options,
                            ERROR["EXTERNAL_ID_FORBIDDEN"],
                            "SYSTEM or PUBLIC external identifiers are forbidden",
                            {"position": external_position},
                            line_indexer,
                        )
                    if end == -1:
                        frame["position"] = range_end
                        continue
                    frame["position"] = end + 1
                    if has_subset and depth < 4:
                        frames.append({"position": subset_start + 1, "end": scan_end, "depth": depth + 1})
                    continue
                if folded == "ENTITY":
                    parameter_probe = text[position : min(scan_end, position + 160)]
                    parameter = _PARAMETER_ENTITY_RE.search(parameter_probe) is not None
                    _push_limited_finding(
                        findings,
                        options,
                        ERROR["ENTITY_FORBIDDEN"],
                        "parameter entity declarations are forbidden"
                        if parameter
                        else "custom entity declarations are forbidden",
                        {"position": position, "parameter": parameter},
                        line_indexer,
                    )
                    external_position = _external_identifier_position(text, position, inclusive_end)
                    if external_position != -1:
                        _push_limited_finding(
                            findings,
                            options,
                            ERROR["EXTERNAL_ID_FORBIDDEN"],
                            "SYSTEM or PUBLIC external identifiers are forbidden",
                            {"position": external_position},
                            line_indexer,
                        )
                elif folded == "NOTATION":
                    _push_limited_finding(
                        findings,
                        options,
                        ERROR["NOTATION_FORBIDDEN"],
                        "NOTATION declarations are forbidden",
                        {"position": position},
                        line_indexer,
                    )
                    external_position = _external_identifier_position(text, position, inclusive_end)
                    if external_position != -1:
                        _push_limited_finding(
                            findings,
                            options,
                            ERROR["EXTERNAL_ID_FORBIDDEN"],
                            "SYSTEM or PUBLIC external identifiers are forbidden",
                            {"position": external_position},
                            line_indexer,
                        )
                elif folded == "ATTLIST":
                    _push_limited_finding(
                        findings,
                        options,
                        ERROR["ATTLIST_FORBIDDEN"],
                        "ATTLIST declarations are forbidden",
                        {"position": position},
                        line_indexer,
                    )
                elif folded == "ELEMENT":
                    _push_limited_finding(
                        findings,
                        options,
                        ERROR["ELEMENT_DECLARATION_FORBIDDEN"],
                        "ELEMENT declarations are forbidden",
                        {"position": position},
                        line_indexer,
                    )
                if end == -1:
                    frame["position"] = range_end
                else:
                    frame["position"] = end + 1
                continue

        frame["position"] = position + 1

    return tuple(findings)

def _throw_first_finding(findings: Sequence[XmlCageFinding]) -> None:
    if not findings:
        return
    first = findings[0]
    raise XmlCageError(first.code, first.message, first.details)


def _scan_and_throw(text: str, options: XmlCageOptions) -> None:
    scan_options = merge_options(options, {"max_findings": 1})
    _throw_first_finding(scan_raw_threats(text, scan_options))


def utf8_byte_length(text: str) -> int:
    byte_count = 0
    for character in text:
        codepoint = ord(character)
        if codepoint <= 0x7F:
            byte_count += 1
        elif codepoint <= 0x7FF:
            byte_count += 2
        elif 0xD800 <= codepoint <= 0xDFFF:
            byte_count += 3
        elif codepoint <= 0xFFFF:
            byte_count += 3
        else:
            byte_count += 4
    return byte_count


def _count_entity_reference(ctx: _Context, replacement: str, position: int) -> None:
    ctx.stats.entity_references += 1
    if ctx.stats.entity_references > ctx.options.max_entity_references:
        _fail(
            ERROR["MAX_ENTITY_REFERENCES"],
            "maximum entity or character reference count exceeded",
            {
                "position": position,
                "limit": ctx.options.max_entity_references,
                "actual": ctx.stats.entity_references,
            },
        )
    expansion_bytes = utf8_byte_length(replacement)
    if ctx.stats.expanded_text_bytes + expansion_bytes > ctx.options.max_expanded_text_bytes:
        _fail(
            ERROR["MAX_EXPANDED_TEXT_BYTES"],
            "maximum expanded entity text byte count exceeded",
            {
                "position": position,
                "limit": ctx.options.max_expanded_text_bytes,
                "actual": ctx.stats.expanded_text_bytes + expansion_bytes,
            },
        )
    ctx.stats.expanded_text_bytes += expansion_bytes


def _decode_numeric_reference(body: str, position: int) -> str:
    hexadecimal = body.startswith("#x")
    digits = body[2:] if hexadecimal else body[1:]
    if not digits:
        _fail(ERROR["ILLEGAL_CHAR_REF"], "numeric character reference has no digits", {"position": position})
    if len(digits) > MAX_CHARREF_DIGITS:
        _fail(
            ERROR["ILLEGAL_CHAR_REF"],
            "numeric character reference has an implausibly long digit string",
            {"position": position, "actual": len(digits)},
        )
    value = 0
    base = 16 if hexadecimal else 10
    for character in digits:
        if "0" <= character <= "9":
            digit = ord(character) - ord("0")
        elif hexadecimal and "A" <= character <= "F":
            digit = ord(character) - ord("A") + 10
        elif hexadecimal and "a" <= character <= "f":
            digit = ord(character) - ord("a") + 10
        else:
            _fail(ERROR["ILLEGAL_CHAR_REF"], "numeric character reference contains a non-digit", {"position": position})
        value = value * base + digit
        if value > 0x10FFFF:
            _fail(
                ERROR["ILLEGAL_CHAR_REF"],
                "numeric character reference is outside the Unicode range",
                {"position": position, "actual": value},
            )
    if not _is_legal_xml_codepoint(value):
        _fail(
            ERROR["ILLEGAL_CHAR_REF"],
            "numeric character reference is not a legal XML 1.0 scalar",
            {"position": position, "actual": value},
        )
    return chr(value)


def _parse_reference(ctx: _Context, position: int, end: int) -> Tuple[str, int]:
    text = ctx.text
    cursor = position + 1
    if cursor >= end:
        _fail(ERROR["MALFORMED_XML"], "unterminated entity reference", {"position": position})
    semicolon = cursor
    while semicolon < end and text[semicolon] != ";":
        if semicolon - cursor > ctx.options.max_name_length:
            _fail(
                ERROR["MAX_NAME_LENGTH"],
                "maximum entity reference name length exceeded",
                {"position": position, "limit": ctx.options.max_name_length, "actual": semicolon - cursor},
            )
        semicolon += 1
    if semicolon >= end:
        _fail(ERROR["MALFORMED_XML"], "unterminated entity reference", {"position": position})
    body = text[cursor:semicolon]
    if len(body) > ctx.options.max_name_length:
        _fail(
            ERROR["MAX_NAME_LENGTH"],
            "maximum entity reference name length exceeded",
            {"position": position, "limit": ctx.options.max_name_length, "actual": len(body)},
        )
    if not body:
        _fail(ERROR["MALFORMED_XML"], "empty entity reference", {"position": position})
    if body.startswith("#"):
        replacement = _decode_numeric_reference(body, position)
    elif body == "amp":
        replacement = "&"
    elif body == "lt":
        replacement = "<"
    elif body == "gt":
        replacement = ">"
    elif body == "quot":
        replacement = '"'
    elif body == "apos":
        replacement = "'"
    else:
        _fail(
            ERROR["UNKNOWN_ENTITY"],
            "unknown or custom entity reference rejected",
            {"position": position, "name": body[:80]},
        )
    _count_entity_reference(ctx, replacement, position)
    return replacement, semicolon + 1


def _decode_text_range(ctx: _Context, start: int, end: int, attribute_mode: bool) -> str:
    text = ctx.text
    parts: List[str] = []
    length = 0
    limit = ctx.options.max_attribute_value_length if attribute_mode else ctx.options.max_text_length
    code = ERROR["MAX_ATTRIBUTE_VALUE_LENGTH"] if attribute_mode else ERROR["MAX_TEXT_LENGTH"]
    message = "maximum attribute value length exceeded" if attribute_mode else "maximum text node length exceeded"
    chunk_start = start
    position = start

    def append_part(part: str, part_position: int) -> None:
        nonlocal length
        if length + len(part) > limit:
            _fail(code, message, {"position": part_position, "limit": limit, "actual": length + len(part)})
        length += len(part)
        parts.append(part)

    def flush(until: int) -> None:
        nonlocal chunk_start
        if until <= chunk_start:
            return
        raw = text[chunk_start:until]
        if attribute_mode and ("\t" in raw or "\n" in raw):
            raw = raw.replace("\t", " ").replace("\n", " ")
        append_part(raw, chunk_start)

    while position < end:
        character = text[position]
        if character == "&":
            flush(position)
            replacement, new_position = _parse_reference(ctx, position, end)
            append_part(replacement, position)
            position = new_position
            chunk_start = position
            continue
        if attribute_mode and character == "<":
            _fail(ERROR["MALFORMED_XML"], "raw less-than sign is forbidden in an attribute value", {"position": position})
        position += 1
    flush(end)
    return "".join(parts)


def _increment_elements(ctx: _Context, position: int) -> None:
    if ctx.stats.elements + 1 > ctx.options.max_elements:
        _fail(
            ERROR["MAX_ELEMENTS"],
            "maximum XML element count exceeded",
            {"position": position, "limit": ctx.options.max_elements, "actual": ctx.stats.elements + 1},
        )
    ctx.stats.elements += 1


def _increment_attributes(ctx: _Context, position: int) -> None:
    if ctx.stats.attributes + 1 > ctx.options.max_total_attributes:
        _fail(
            ERROR["MAX_ATTRIBUTES"],
            "maximum total XML attribute count exceeded",
            {"position": position, "limit": ctx.options.max_total_attributes, "actual": ctx.stats.attributes + 1},
        )
    ctx.stats.attributes += 1


def _validate_namespace_uri(value: str, position: Optional[int]) -> None:
    if not value:
        return
    for character in value:
        codepoint = ord(character)
        if _is_xml_whitespace_unit(codepoint) or codepoint < 0x20:
            _fail(ERROR["MALFORMED_XML"], "namespace URI contains whitespace or a control character", {"position": position})


def _apply_namespace_bindings(ctx: _Context, attributes: Sequence[XmlAttribute]) -> List[Tuple[str, bool, Optional[str]]]:
    undo: List[Tuple[str, bool, Optional[str]]] = []
    for attribute in attributes:
        prefix: Optional[str] = None
        if attribute.name == "xmlns":
            prefix = ""
        elif attribute.name.startswith("xmlns:"):
            prefix = attribute.name[6:]
        if prefix is None:
            continue
        value = attribute.value
        _validate_namespace_uri(value, attribute.position)
        if prefix == "xmlns":
            _fail(ERROR["MALFORMED_XML"], "the xmlns prefix must not be rebound", {"position": attribute.position})
        if prefix == "xml" and value != XML_NAMESPACE:
            _fail(ERROR["MALFORMED_XML"], "the xml prefix must bind to its reserved namespace", {"position": attribute.position})
        if prefix != "xml" and value == XML_NAMESPACE:
            _fail(ERROR["MALFORMED_XML"], "the reserved XML namespace must use the xml prefix", {"position": attribute.position})
        if value == XMLNS_NAMESPACE:
            _fail(ERROR["MALFORMED_XML"], "the xmlns namespace URI must not be bound as a normal namespace", {"position": attribute.position})
        if prefix != "" and value == "":
            _fail(ERROR["MALFORMED_XML"], "a prefixed namespace binding must not be empty", {"position": attribute.position})
        undo.append((prefix, prefix in ctx.ns_bindings, ctx.ns_bindings.get(prefix)))
        ctx.ns_bindings[prefix] = value
    return undo


def _undo_namespace_bindings(ctx: _Context, undo: Sequence[Tuple[str, bool, Optional[str]]]) -> None:
    for prefix, had, previous in reversed(undo):
        if had:
            assert previous is not None or prefix in ctx.ns_bindings
            ctx.ns_bindings[prefix] = previous if previous is not None else ""
        else:
            ctx.ns_bindings.pop(prefix, None)


def _lookup_namespace(ctx: _Context, prefix: str) -> Optional[str]:
    if prefix == "xml":
        return XML_NAMESPACE
    if prefix == "xmlns":
        return XMLNS_NAMESPACE
    if prefix in ctx.ns_bindings:
        value = ctx.ns_bindings[prefix]
        return value if value else None
    return None


def _resolve_element_namespace(ctx: _Context, parts: Tuple[Optional[str], str], position: int) -> Optional[str]:
    prefix, _local = parts
    if prefix is None:
        return _lookup_namespace(ctx, "")
    if prefix == "xmlns":
        _fail(ERROR["MALFORMED_XML"], "the xmlns prefix must not be used as an element prefix", {"position": position})
    namespace_uri = _lookup_namespace(ctx, prefix)
    if namespace_uri is None:
        _fail(ERROR["MALFORMED_XML"], "element namespace prefix is not bound", {"position": position, "name": prefix})
    return namespace_uri


def _resolve_attribute_namespaces(ctx: _Context, attributes: List[XmlAttribute]) -> None:
    seen = set()
    for index, attribute in enumerate(attributes):
        if attribute.name == "xmlns" or attribute.name.startswith("xmlns:"):
            attributes[index] = dataclass_replace(attribute, namespace_uri=XMLNS_NAMESPACE)
            attribute = attributes[index]
            continue
        assert attribute.local_name is not None
        namespace_uri: Optional[str] = None
        if attribute.prefix is not None:
            if attribute.prefix == "xmlns":
                _fail(ERROR["MALFORMED_XML"], "the xmlns prefix is reserved", {"position": attribute.position})
            namespace_uri = _lookup_namespace(ctx, attribute.prefix)
            if namespace_uri is None:
                _fail(
                    ERROR["MALFORMED_XML"],
                    "attribute namespace prefix is not bound",
                    {"position": attribute.position, "name": attribute.prefix},
                )
        attributes[index] = dataclass_replace(attribute, namespace_uri=namespace_uri)
        identity = (namespace_uri or "") + "\x01" + attribute.local_name
        if identity in seen:
            _fail(
                ERROR["DUPLICATE_ATTRIBUTE"],
                "duplicate attribute after namespace resolution",
                {"position": attribute.position, "attribute": attribute.name},
            )
        seen.add(identity)


def dataclass_replace(instance: XmlAttribute, **changes: Any) -> XmlAttribute:
    values = {
        "name": instance.name,
        "value": instance.value,
        "prefix": instance.prefix,
        "local_name": instance.local_name,
        "namespace_uri": instance.namespace_uri,
        "position": instance.position,
    }
    values.update(changes)
    return XmlAttribute(**values)


def _normalize_schema_uri_reference(value: str) -> str:
    def conservative_replace(match: re.Match) -> str:
        byte = int(match.group(1), 16)
        if byte < 0x80:
            return chr(byte)
        return match.group(0)

    # RFC 3986 equivalence decoding covers unreserved bytes. Some downstream
    # consumers incorrectly decode reserved ASCII bytes before routing a schema
    # hint, so detect that interpretation conservatively as well. Decode to a
    # fixed point because each '%' can itself be percent-encoded. If an input
    # is still changing after a small bounded number of passes, treat it as a
    # hostile absolute reference rather than guessing how far a downstream
    # consumer will decode it.
    normalized = value.strip()
    for _pass in range(_MAX_PERCENT_DECODE_PASSES):
        decoded = _PERCENT_RE.sub(conservative_replace, normalized)
        if decoded == normalized:
            break
        normalized = decoded
    else:
        return "/"
    return normalized.strip(_ASCII_C0_OR_SPACE)


def _is_external_schema_reference(value: str) -> bool:
    reference = _normalize_schema_uri_reference(value)
    if not reference:
        return False
    if reference.startswith(("//", "\\\\", "/", "\\")):
        return True
    if _SCHEME_RE.match(reference):
        return True
    segments = re.split(r"[\\/]+", reference)
    return ".." in segments


def _schema_attribute_is_external(attribute: XmlAttribute) -> bool:
    assert attribute.local_name is not None
    local_name = attribute.local_name.lower()
    stripped = attribute.value.strip()
    tokens = [] if not stripped else _SCHEMA_SPACE_RE.split(stripped)
    if local_name == "nonamespaceschemalocation":
        return any(_is_external_schema_reference(token) for token in tokens)
    if len(tokens) % 2 == 1:
        return True
    return any(_is_external_schema_reference(tokens[index]) for index in range(1, len(tokens), 2))


def _schema_error_if_external(attribute: XmlAttribute) -> None:
    if _schema_attribute_is_external(attribute):
        _fail(
            ERROR["EXTERNAL_SCHEMA_FORBIDDEN"],
            "external XML schema locations are forbidden",
            {"position": attribute.position, "attribute": attribute.name},
        )


def _check_external_schema_attributes_preflight(ctx: _Context, attributes: Sequence[XmlAttribute]) -> None:
    if ctx.options.allow_external_schema_locations:
        return
    for attribute in attributes:
        assert attribute.local_name is not None
        schema_name = attribute.local_name.lower() in ("schemalocation", "nonamespaceschemalocation")
        if schema_name and attribute.prefix is not None and attribute.prefix.lower() == "xsi":
            _schema_error_if_external(attribute)


def _check_external_schema_attributes_resolved(ctx: _Context, attributes: Sequence[XmlAttribute]) -> None:
    if ctx.options.allow_external_schema_locations:
        return
    for attribute in attributes:
        assert attribute.local_name is not None
        schema_name = attribute.local_name.lower() in ("schemalocation", "nonamespaceschemalocation")
        if schema_name and attribute.namespace_uri == XSI_NAMESPACE:
            _schema_error_if_external(attribute)


def _parse_attribute(ctx: _Context, element_position: int) -> XmlAttribute:
    del element_position
    position = ctx.pos
    name = _read_name(ctx)
    if name is None:
        _fail(ERROR["MALFORMED_XML"], "expected an attribute name", {"position": position})
    parts = validate_qname_or_fail(name, position, ctx.options, "attribute")
    _skip_whitespace(ctx)
    _expect_character(ctx, "=", "expected equals sign after attribute name")
    _skip_whitespace(ctx)
    if ctx.pos >= len(ctx.text) or ctx.text[ctx.pos] not in ('"', "'"):
        _fail(ERROR["MALFORMED_XML"], "attribute value must be quoted", {"position": ctx.pos})
    quote = ctx.text[ctx.pos]
    ctx.pos += 1
    value_start = ctx.pos
    value_end = ctx.text.find(quote, value_start)
    if value_end == -1:
        _fail(ERROR["MALFORMED_XML"], "unterminated attribute value", {"position": value_start})
    value = _decode_text_range(ctx, value_start, value_end, True)
    ctx.pos = value_end + 1
    return XmlAttribute(
        name=name,
        value=value,
        prefix=parts[0],
        local_name=parts[1],
        namespace_uri=None,
        position=position,
    )


def _parse_start_tag(ctx: _Context) -> Dict[str, Any]:
    start_position = ctx.pos
    depth = len(ctx.open_elements) + 1
    if depth > ctx.options.max_depth:
        _fail(
            ERROR["MAX_DEPTH"],
            "maximum XML nesting depth exceeded",
            {"position": start_position, "limit": ctx.options.max_depth, "actual": depth, "depth": depth},
        )
    _increment_elements(ctx, start_position)
    ctx.pos += 1
    name_position = ctx.pos
    name = _read_name(ctx)
    if name is None:
        _fail(ERROR["MALFORMED_XML"], "expected an element name after less-than sign", {"position": name_position})
    parts = validate_qname_or_fail(name, name_position, ctx.options, "element")

    attributes: List[XmlAttribute] = []
    raw_names = set()
    self_closing = False
    had_whitespace = False
    while True:
        whitespace = _skip_whitespace(ctx)
        had_whitespace = had_whitespace or whitespace
        if ctx.text.startswith("/>", ctx.pos):
            ctx.pos += 2
            self_closing = True
            break
        if ctx.pos < len(ctx.text) and ctx.text[ctx.pos] == ">":
            ctx.pos += 1
            break
        if ctx.pos >= len(ctx.text):
            _fail(ERROR["MALFORMED_XML"], "unterminated start tag", {"position": start_position})
        if not had_whitespace:
            _fail(ERROR["MALFORMED_XML"], "attributes must be separated by whitespace", {"position": ctx.pos})
        if len(attributes) >= ctx.options.max_attributes_per_element:
            _fail(
                ERROR["MAX_ATTRIBUTES"],
                "maximum attributes per element exceeded",
                {
                    "position": ctx.pos,
                    "limit": ctx.options.max_attributes_per_element,
                    "actual": len(attributes) + 1,
                },
            )
        attribute = _parse_attribute(ctx, start_position)
        if attribute.name in raw_names:
            _fail(
                ERROR["DUPLICATE_ATTRIBUTE"],
                "duplicate attribute on element",
                {"position": attribute.position, "attribute": attribute.name},
            )
        raw_names.add(attribute.name)
        _increment_attributes(ctx, attribute.position if attribute.position is not None else start_position)
        attributes.append(attribute)
        had_whitespace = False

    undo = _apply_namespace_bindings(ctx, attributes)
    try:
        lowered_name = name.lower()
        if not ctx.options.allow_xinclude and lowered_name.startswith("xi:"):
            _fail(
                ERROR["XINCLUDE_FORBIDDEN"],
                "XInclude elements are forbidden by the XML security policy",
                {"position": start_position, "name": name},
            )
        _check_external_schema_attributes_preflight(ctx, attributes)
        namespace_uri = _resolve_element_namespace(ctx, parts, name_position)
        _resolve_attribute_namespaces(ctx, attributes)
        _check_external_schema_attributes_resolved(ctx, attributes)
        if not ctx.options.allow_xinclude and namespace_uri == XINCLUDE_NAMESPACE:
            _fail(
                ERROR["XINCLUDE_FORBIDDEN"],
                "XInclude elements are forbidden by the XML security policy",
                {"position": start_position, "name": name},
            )
    except Exception:
        _undo_namespace_bindings(ctx, undo)
        raise

    attribute_map = {attribute.name: attribute.value for attribute in attributes}
    element = XmlElement(
        name=name,
        attributes=attribute_map,
        children=[],
        prefix=parts[0],
        local_name=parts[1],
        namespace_uri=namespace_uri,
        attribute_list=list(attributes),
        depth=depth,
    )
    if depth > ctx.stats.max_depth_observed:
        ctx.stats.max_depth_observed = depth
    return {"element": element, "self_closing": self_closing, "undo": undo, "name": name, "depth": depth}


def _parse_end_tag(ctx: _Context) -> None:
    position = ctx.pos
    ctx.pos += 2
    name_position = ctx.pos
    name = _read_name(ctx)
    if name is None:
        _fail(ERROR["MALFORMED_XML"], "expected an element name in end tag", {"position": name_position})
    validate_qname_or_fail(name, name_position, ctx.options, "element")
    _skip_whitespace(ctx)
    _expect_character(ctx, ">", "expected greater-than sign at end of end tag")
    if not ctx.open_elements:
        _fail(ERROR["MALFORMED_XML"], "end tag has no matching start tag", {"position": position, "name": name})
    frame = ctx.open_elements[-1]
    if frame["name"] != name:
        _fail(
            ERROR["MALFORMED_XML"],
            "end tag does not match the open element",
            {"position": position, "name": name, "expected": frame["name"]},
        )
    ctx.open_elements.pop()
    _undo_namespace_bindings(ctx, frame["undo"])


def _parse_comment(ctx: _Context) -> XmlComment:
    position = ctx.pos
    if ctx.stats.comments + 1 > ctx.options.max_comments:
        _fail(
            ERROR["MAX_COMMENTS"],
            "maximum XML comment count exceeded",
            {"position": position, "limit": ctx.options.max_comments, "actual": ctx.stats.comments + 1},
        )
    ctx.stats.comments += 1
    content_start = position + 4
    cursor = content_start
    while True:
        hyphen = ctx.text.find("--", cursor)
        if hyphen == -1:
            _fail(ERROR["MALFORMED_XML"], "unterminated XML comment", {"position": position})
        if hyphen + 2 < len(ctx.text) and ctx.text[hyphen + 2] == ">":
            value = ctx.text[content_start:hyphen]
            ctx.pos = hyphen + 3
            return XmlComment(value)
        _fail(ERROR["MALFORMED_XML"], "double hyphen is forbidden inside an XML comment", {"position": hyphen})


def _parse_cdata(ctx: _Context) -> XmlCData:
    position = ctx.pos
    content_start = position + 9
    end = ctx.text.find("]]>", content_start)
    if end == -1:
        _fail(ERROR["MALFORMED_XML"], "unterminated CDATA section", {"position": position})
    length = end - content_start
    if length > ctx.options.max_text_length:
        _fail(
            ERROR["MAX_TEXT_LENGTH"],
            "maximum CDATA section length exceeded",
            {"position": content_start, "limit": ctx.options.max_text_length, "actual": length},
        )
    ctx.stats.cdata_sections += 1
    ctx.stats.text_characters += length
    value = ctx.text[content_start:end]
    ctx.pos = end + 3
    return XmlCData(value)


def _parse_processing_instruction(ctx: _Context) -> XmlProcessingInstruction:
    position = ctx.pos
    if ctx.stats.processing_instructions + 1 > ctx.options.max_processing_instructions:
        _fail(
            ERROR["MAX_PROCESSING_INSTRUCTIONS"],
            "maximum processing instruction count exceeded",
            {
                "position": position,
                "limit": ctx.options.max_processing_instructions,
                "actual": ctx.stats.processing_instructions + 1,
            },
        )
    ctx.pos += 2
    target_position = ctx.pos
    target = _read_name(ctx)
    if target is None:
        _fail(ERROR["MALFORMED_XML"], "processing instruction target is missing", {"position": target_position})
    target_parts = validate_qname_or_fail(target, target_position, ctx.options, "processing instruction target")
    if target_parts[0] is not None:
        _fail(
            ERROR["MALFORMED_XML"],
            "processing instruction target must be an NCName without a namespace prefix",
            {"position": target_position, "name": target},
        )
    if (
        ctx.pos < len(ctx.text)
        and not _is_xml_whitespace_unit(ord(ctx.text[ctx.pos]))
        and not ctx.text.startswith("?>", ctx.pos)
    ):
        _fail(
            ERROR["MALFORMED_XML"],
            "processing instruction target must be followed by whitespace or its terminator",
            {"position": ctx.pos},
        )
    if ctx.pos < len(ctx.text) and _is_xml_whitespace_unit(ord(ctx.text[ctx.pos])):
        _skip_whitespace(ctx)
    data_start = ctx.pos
    end = ctx.text.find("?>", data_start)
    if end == -1:
        _fail(ERROR["MALFORMED_XML"], "unterminated processing instruction", {"position": position})
    data = ctx.text[data_start:end]
    stylesheet = target.lower() == "xml-stylesheet"
    forbidden = not ctx.options.allow_xml_stylesheet if stylesheet else not ctx.options.allow_processing_instructions
    if forbidden:
        _fail(
            ERROR["PROCESSING_INSTRUCTION_FORBIDDEN"],
            "xml-stylesheet processing instructions are forbidden"
            if stylesheet
            else "processing instructions are forbidden by the XML security policy",
            {"position": position, "name": target},
        )
    if target.lower().startswith("xml") and not stylesheet:
        _fail(
            ERROR["MALFORMED_XML"],
            "processing instruction targets beginning with xml are reserved",
            {"position": target_position},
        )
    ctx.stats.processing_instructions += 1
    ctx.pos = end + 2
    return XmlProcessingInstruction(target, data)


def _parse_version_or_value(ctx: _Context, label: str, position: int) -> str:
    if not ctx.text.startswith(label, ctx.pos):
        _fail(ERROR["MALFORMED_XML"], "expected " + label + " in XML declaration", {"position": ctx.pos})
    ctx.pos += len(label)
    _skip_whitespace(ctx)
    _expect_character(ctx, "=", "expected equals sign in XML declaration")
    _skip_whitespace(ctx)
    if ctx.pos >= len(ctx.text) or ctx.text[ctx.pos] not in ('"', "'"):
        _fail(ERROR["MALFORMED_XML"], "XML declaration values must be quoted", {"position": ctx.pos})
    quote = ctx.text[ctx.pos]
    ctx.pos += 1
    end = ctx.text.find(quote, ctx.pos)
    if end == -1:
        _fail(ERROR["MALFORMED_XML"], "unterminated XML declaration value", {"position": position})
    value = ctx.text[ctx.pos:end]
    ctx.pos = end + 1
    return value


def _parse_xml_declaration(ctx: _Context) -> XmlDeclaration:
    position = ctx.pos
    ctx.pos += 5
    if not _skip_whitespace(ctx):
        _fail(ERROR["MALFORMED_XML"], "XML declaration must have whitespace before version", {"position": position})
    version = _parse_version_or_value(ctx, "version", position)
    if version != "1.0":
        _fail(ERROR["MALFORMED_XML"], "only XML version 1.0 is accepted", {"position": position, "actual": version})
    encoding: Optional[str] = None
    standalone: Optional[bool] = None
    whitespace = _skip_whitespace(ctx)
    if not ctx.text.startswith("?>", ctx.pos):
        if not whitespace:
            _fail(ERROR["MALFORMED_XML"], "XML declaration fields must be separated by whitespace", {"position": ctx.pos})
        if ctx.text.startswith("encoding", ctx.pos):
            encoding_value = _parse_version_or_value(ctx, "encoding", position)
            if not _ENCODING_NAME_RE.match(encoding_value):
                _fail(
                    ERROR["MALFORMED_XML"],
                    "XML declaration encoding name is malformed",
                    {"position": position, "actual": encoding_value},
                )
            encoding = encoding_value
            standalone_whitespace = _skip_whitespace(ctx)
            if not ctx.text.startswith("?>", ctx.pos):
                if not standalone_whitespace:
                    _fail(
                        ERROR["MALFORMED_XML"],
                        "XML declaration fields must be separated by whitespace",
                        {"position": ctx.pos},
                    )
                standalone_value = _parse_version_or_value(ctx, "standalone", position)
                if standalone_value not in ("yes", "no"):
                    _fail(
                        ERROR["MALFORMED_XML"],
                        "standalone must be yes or no",
                        {"position": position, "actual": standalone_value},
                    )
                standalone = standalone_value == "yes"
        else:
            standalone_value = _parse_version_or_value(ctx, "standalone", position)
            if standalone_value not in ("yes", "no"):
                _fail(
                    ERROR["MALFORMED_XML"],
                    "standalone must be yes or no",
                    {"position": position, "actual": standalone_value},
                )
            standalone = standalone_value == "yes"
    if encoding is not None and encoding.lower() != "utf-8":
        _fail(
            ERROR["ENCODING_MISMATCH"],
            "pyxmlcage accepts UTF-8 input only; declared encoding does not match",
            {"position": position, "actual": encoding},
        )
    _skip_whitespace(ctx)
    if not ctx.text.startswith("?>", ctx.pos):
        _fail(ERROR["MALFORMED_XML"], "XML declaration is malformed or has trailing content", {"position": ctx.pos})
    ctx.pos += 2
    return XmlDeclaration(version="1.0", encoding="UTF-8" if encoding is not None else None, standalone=standalone)


def _parse_doctype(ctx: _Context) -> None:
    position = ctx.pos
    if not ctx.text.startswith("<!DOCTYPE", position):
        _fail(ERROR["DOCTYPE_FORBIDDEN"], "DOCTYPE-like markup is forbidden or malformed", {"position": position})
    if ctx.doctype_seen or ctx.root_seen:
        _fail(ERROR["MALFORMED_XML"], "DOCTYPE is only allowed once before the root element", {"position": position})
    ctx.pos += 9
    if not _skip_whitespace(ctx):
        _fail(ERROR["MALFORMED_XML"], "DOCTYPE must have whitespace before its name", {"position": position})
    name_position = ctx.pos
    name = _read_name(ctx)
    if name is None:
        _fail(ERROR["MALFORMED_XML"], "DOCTYPE name is missing", {"position": name_position})
    validate_qname_or_fail(name, name_position, ctx.options, "DOCTYPE")
    _skip_whitespace(ctx)
    if ctx.pos < len(ctx.text) and ctx.text[ctx.pos] == "[":
        _fail(ERROR["DOCTYPE_FORBIDDEN"], "DTD internal subsets are forbidden", {"position": ctx.pos})
    if re.match(r"(?:SYSTEM|PUBLIC)\b", ctx.text[ctx.pos : ctx.pos + 16], re.IGNORECASE):
        _fail(ERROR["EXTERNAL_ID_FORBIDDEN"], "SYSTEM or PUBLIC external identifiers are forbidden", {"position": ctx.pos})
    _expect_character(ctx, ">", "DOCTYPE declaration is malformed")
    ctx.doctype_seen = True


def _append_element(ctx: _Context, document_node: XmlDocument, element: XmlElement) -> None:
    if not ctx.open_elements:
        document_node.root = element
        document_node.children.append(element)
    else:
        ctx.open_elements[-1]["element"].children.append(element)


def _append_content_node(ctx: _Context, node: Any) -> None:
    ctx.open_elements[-1]["element"].children.append(node)


def _parse_text_node(ctx: _Context) -> XmlText:
    position = ctx.pos
    end = ctx.text.find("<", position)
    if end == -1:
        end = len(ctx.text)
    cdata_terminator = ctx.text.find("]]>", position)
    if cdata_terminator != -1 and cdata_terminator < end:
        _fail(
            ERROR["MALFORMED_XML"],
            "CDATA terminator sequence is forbidden in ordinary text",
            {"position": cdata_terminator},
        )
    value = _decode_text_range(ctx, position, end, False)
    ctx.stats.text_characters += len(value)
    ctx.pos = end
    return XmlText(value)


def parse_xml_text(
    text: str,
    options: XmlCageOptions,
    pre_scanned: bool = False,
    stats: Optional[_Stats] = None,
) -> Tuple[XmlDocument, _Stats]:
    """Parse normalized XML text with an explicit heap stack.

    No element, text, or closing-tag handling function invokes itself. Nested
    depth is represented by a Python list used as a stack, so extremely deep
    inputs reach the configured depth policy rather than Python recursion.
    """

    validate_xml_characters(text)
    if not pre_scanned:
        _scan_and_throw(text, options)
    working_stats = stats if stats is not None else _empty_stats_with_bytes(utf8_byte_length(text))
    ctx = _Context(text, options, working_stats)
    document_node = XmlDocument(root=None, xml_declaration=None, children=[], prolog=[], epilog=[])

    if ctx.text.startswith("<?xml", 0) and len(ctx.text) > 5 and _is_xml_whitespace_unit(ord(ctx.text[5])):
        document_node.xml_declaration = _parse_xml_declaration(ctx)

    while ctx.pos < len(ctx.text):
        if not ctx.open_elements:
            if _is_xml_whitespace_unit(ord(ctx.text[ctx.pos])):
                ctx.pos += 1
                continue
            if ctx.text.startswith("<!--", ctx.pos):
                comment = _parse_comment(ctx)
                if ctx.root_seen:
                    document_node.epilog.append(comment)
                else:
                    document_node.prolog.append(comment)
                document_node.children.append(comment)
                continue
            if ctx.text.startswith("<?", ctx.pos):
                instruction = _parse_processing_instruction(ctx)
                if ctx.root_seen:
                    document_node.epilog.append(instruction)
                else:
                    document_node.prolog.append(instruction)
                document_node.children.append(instruction)
                continue
            if ctx.text.startswith("<!", ctx.pos):
                if (
                    not ctx.root_seen
                    and not ctx.doctype_seen
                    and ctx.text.startswith("<!DOCTYPE", ctx.pos)
                    and ctx.options.allow_doctype
                ):
                    _parse_doctype(ctx)
                    continue
                if re.match(r"<!doctype", ctx.text[ctx.pos : ctx.pos + 9], re.IGNORECASE):
                    _fail(
                        ERROR["DOCTYPE_FORBIDDEN"],
                        "DOCTYPE declarations are forbidden by the XML security policy",
                        {"position": ctx.pos},
                    )
                _fail(ERROR["MALFORMED_XML"], "markup declaration is not allowed here", {"position": ctx.pos})
            if ctx.text[ctx.pos] != "<":
                _fail(ERROR["MALFORMED_XML"], "character data is not allowed outside the root element", {"position": ctx.pos})
            if ctx.root_seen:
                _fail(ERROR["MALFORMED_XML"], "XML document must contain exactly one root element", {"position": ctx.pos})
            if ctx.text.startswith("</", ctx.pos):
                _fail(ERROR["MALFORMED_XML"], "end tag has no matching start tag", {"position": ctx.pos})
            opened = _parse_start_tag(ctx)
            ctx.root_seen = True
            _append_element(ctx, document_node, opened["element"])
            if not opened["self_closing"]:
                ctx.open_elements.append(opened)
            else:
                _undo_namespace_bindings(ctx, opened["undo"])
            continue

        if ctx.text.startswith("</", ctx.pos):
            _parse_end_tag(ctx)
            continue
        if ctx.text.startswith("<!--", ctx.pos):
            _append_content_node(ctx, _parse_comment(ctx))
            continue
        if ctx.text.startswith("<![CDATA[", ctx.pos):
            _append_content_node(ctx, _parse_cdata(ctx))
            continue
        if ctx.text.startswith("<?", ctx.pos):
            _append_content_node(ctx, _parse_processing_instruction(ctx))
            continue
        if ctx.text.startswith("<!", ctx.pos):
            if re.match(r"<!doctype", ctx.text[ctx.pos : ctx.pos + 9], re.IGNORECASE):
                _fail(ERROR["DOCTYPE_FORBIDDEN"], "DOCTYPE declarations are forbidden inside the root element", {"position": ctx.pos})
            _fail(ERROR["MALFORMED_XML"], "markup declaration is not allowed inside element content", {"position": ctx.pos})
        if ctx.text[ctx.pos] == "<":
            opened = _parse_start_tag(ctx)
            _append_element(ctx, document_node, opened["element"])
            if not opened["self_closing"]:
                ctx.open_elements.append(opened)
            else:
                _undo_namespace_bindings(ctx, opened["undo"])
            continue
        _append_content_node(ctx, _parse_text_node(ctx))

    if ctx.open_elements:
        frame = ctx.open_elements[-1]
        _fail(
            ERROR["MALFORMED_XML"],
            "document ended before the root element was closed",
            {"position": len(ctx.text), "name": frame["name"]},
        )
    if not ctx.root_seen or document_node.root is None:
        _fail(ERROR["MALFORMED_XML"], "XML document must contain a root element", {"position": len(ctx.text)})
    return document_node, working_stats


def _bytes_input_nbytes(input_data: Any) -> Optional[int]:
    if isinstance(input_data, (bytes, bytearray)):
        return len(input_data)
    if isinstance(input_data, memoryview):
        try:
            return input_data.nbytes
        except (TypeError, ValueError):
            return None
    return None


def _normalize_bytes_input(input_data: Any) -> Optional[bytes]:
    if isinstance(input_data, bytes):
        return input_data
    if isinstance(input_data, bytearray):
        return bytes(input_data)
    if isinstance(input_data, memoryview):
        try:
            return input_data.tobytes()
        except (TypeError, ValueError):
            return None
    return None


def _looks_like_utf16_or_utf32(data: bytes) -> bool:
    if len(data) >= 4:
        if data.startswith(b"\xff\xfe\x00\x00") or data.startswith(b"\x00\x00\xfe\xff"):
            return True
        if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
            return True
    sample = min(len(data), 64)
    if sample < 8:
        return False
    even_zeros = 0
    odd_zeros = 0
    pairs = 0
    for index in range(0, sample - 1, 2):
        pairs += 1
        if data[index] == 0:
            even_zeros += 1
        if data[index + 1] == 0:
            odd_zeros += 1
    return pairs > 0 and (even_zeros / pairs > 0.6 or odd_zeros / pairs > 0.6)


def decode_xml_bytes(input_data: Any, options: XmlCageOptions) -> Tuple[str, int]:
    if isinstance(input_data, str):
        _fail(ERROR["INVALID_INPUT"], "parse_safe_xml_bytes expects bytes, not a string")
    byte_count = _bytes_input_nbytes(input_data)
    if byte_count is None:
        _fail(ERROR["INVALID_INPUT"], "expected bytes, bytearray, or memoryview")
    if byte_count > options.max_bytes:
        error = XmlCageError(
            ERROR["MAX_BYTES"],
            "maximum XML byte length exceeded",
            {"limit": options.max_bytes, "actual": byte_count},
        )
        error.stats = _empty_stats_with_bytes(byte_count).snapshot()
        raise error
    data = _normalize_bytes_input(input_data)
    if data is None:
        _fail(ERROR["INVALID_INPUT"], "expected bytes, bytearray, or memoryview")
    if _looks_like_utf16_or_utf32(data):
        error = XmlCageError(ERROR["INVALID_UTF8"], "input has a UTF-16 or UTF-32 byte pattern; UTF-8 bytes are required")
        error.stats = _empty_stats_with_bytes(len(data)).snapshot()
        raise error
    try:
        return data.decode("utf-8", "strict"), len(data)
    except UnicodeDecodeError:
        error = XmlCageError(ERROR["INVALID_UTF8"], "input is not well-formed UTF-8")
        error.stats = _empty_stats_with_bytes(len(data)).snapshot()
        raise error


def prepare_string_input(input_data: Any, options: XmlCageOptions) -> Tuple[str, int]:
    if not isinstance(input_data, str):
        _fail(ERROR["INVALID_INPUT"], "expected an XML string input")
    byte_count = utf8_byte_length(input_data)
    if byte_count > options.max_bytes:
        error = XmlCageError(
            ERROR["MAX_BYTES"],
            "maximum XML byte length exceeded",
            {"limit": options.max_bytes, "actual": byte_count},
        )
        error.stats = _empty_stats_with_bytes(byte_count).snapshot()
        raise error
    return _normalize_xml_text(input_data), byte_count


def parse_string_with_options(input_data: Any, options: XmlCageOptions) -> XmlDocument:
    text, byte_count = prepare_string_input(input_data, options)
    document, _stats = parse_xml_text(text, options, False, _empty_stats_with_bytes(byte_count))
    return document


def parse_bytes_with_options(input_data: Any, options: XmlCageOptions) -> XmlDocument:
    text, byte_count = decode_xml_bytes(input_data, options)
    normalized = _normalize_xml_text(text)
    document, _stats = parse_xml_text(normalized, options, False, _empty_stats_with_bytes(byte_count))
    return document


def _error_to_finding(error: XmlCageError, line_indexer: Optional[_LineIndexer]) -> XmlCageFinding:
    details: Dict[str, Any] = dict(error.details)
    for key in ("position", "limit", "actual", "depth", "attribute", "key", "expected"):
        value = getattr(error, key, None)
        if value is not None:
            details.setdefault(key, value)
    xml_name = getattr(error, "xml_name", None)
    if xml_name is not None:
        details.setdefault("xml_name", xml_name)
    return _make_finding(error.code, error.reason, details, line_indexer)


def _add_error_finding(
    findings: List[XmlCageFinding],
    error: XmlCageError,
    options: XmlCageOptions,
    line_indexer: Optional[_LineIndexer],
) -> None:
    if len(findings) >= options.max_findings:
        return
    for finding in findings:
        if finding.code == error.code and finding.details.get("position") == error.details.get("position"):
            return
    findings.append(_error_to_finding(error, line_indexer))


def _fallback_stats_for_input(input_data: Any) -> _Stats:
    if isinstance(input_data, str):
        return _empty_stats_with_bytes(utf8_byte_length(input_data))
    byte_count = _bytes_input_nbytes(input_data)
    if byte_count is not None:
        return _empty_stats_with_bytes(byte_count)
    return _empty_stats()


def audit_xml(input_data: Any, options: Any = None, **overrides: Any) -> XmlCageAuditReport:
    normalized = normalize_options(options, **overrides)
    findings: List[XmlCageFinding] = []
    stats = _fallback_stats_for_input(input_data)
    prepared: Optional[Tuple[str, int]] = None
    line_indexer: Optional[_LineIndexer] = None

    if isinstance(input_data, str):
        try:
            prepared = prepare_string_input(input_data, normalized)
        except XmlCageError as error:
            _add_error_finding(findings, error, normalized, None)
            error_stats = getattr(error, "stats", None)
            if isinstance(error_stats, XmlCageStats):
                stats = _Stats(**error_stats.to_dict())
    elif _bytes_input_nbytes(input_data) is not None:
        try:
            text, byte_count = decode_xml_bytes(input_data, normalized)
            prepared = (_normalize_xml_text(text), byte_count)
        except XmlCageError as error:
            _add_error_finding(findings, error, normalized, None)
            error_stats = getattr(error, "stats", None)
            if isinstance(error_stats, XmlCageStats):
                stats = _Stats(**error_stats.to_dict())
    else:
        error = XmlCageError(ERROR["INVALID_INPUT"], "expected an XML string, bytes, bytearray, or memoryview")
        _add_error_finding(findings, error, normalized, None)

    if prepared is not None:
        text, byte_count = prepared
        line_indexer = _LineIndexer(text)
        stats = _empty_stats_with_bytes(byte_count)
        findings.extend(scan_raw_threats(text, normalized, line_indexer)[: max(0, normalized.max_findings - len(findings))])
        try:
            _document, stats = parse_xml_text(text, normalized, True, stats)
        except XmlCageError as error:
            _add_error_finding(findings, error, normalized, line_indexer)

    return XmlCageAuditReport(safe=not findings, findings=tuple(findings), stats=stats.snapshot())


def assert_safe_xml(input_data: Any, options: Any = None, **overrides: Any) -> XmlCageAuditReport:
    report = audit_xml(input_data, options, **overrides)
    if report.safe:
        return report
    first = report.findings[0]
    error = XmlCageError(first.code, first.message, first.details)
    error.findings = report.findings
    error.stats = report.stats
    raise error


def parse_safe_xml(input_data: Any, options: Any = None, **overrides: Any) -> XmlDocument:
    normalized = normalize_options(options, **overrides)
    return parse_string_with_options(input_data, normalized)


def parse_safe_xml_bytes(input_data: Any, options: Any = None, **overrides: Any) -> XmlDocument:
    normalized = normalize_options(options, **overrides)
    return parse_bytes_with_options(input_data, normalized)
