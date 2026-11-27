"""SAML response topology, identity, condition, and replay firewall."""
from __future__ import annotations

import math
import re
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ._input import normalize_saml_input, utf8_len
from ._xml_config import XmlCageOptions
from ._xml_errors import XmlCageError
from ._xml_model import XmlCData, XmlComment, XmlElement, XmlProcessingInstruction, XmlText
from ._xml_parser import _Stats, is_ncname, parse_xml_text
from .errors import ERROR_CODES, SamlCageError
from .models import SamlAuditResult, SamlFinding, SamlStats
from .policy import SamlPolicy, resolve_policy
from .replay import ReplayGuard

SAML_PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML_ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#"
XINCLUDE_NS = "http://www.w3.org/2001/XInclude"
XML_NAMESPACE = "http://www.w3.org/XML/1998/namespace"
SUCCESS_STATUS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER_CONFIRMATION_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

SENSITIVE_IDENTITY_ELEMENTS = frozenset(
    ("NameID", "Issuer", "Audience", "AttributeValue", "StatusCode", "AuthnContextClassRef")
)
TOKEN_IDENTITY_ELEMENTS = frozenset(("NameID", "Issuer", "Audience", "StatusCode", "AuthnContextClassRef"))
SAML_ASSERTION_ELEMENT_NAMES = frozenset(
    (
        "Assertion",
        "Issuer",
        "Subject",
        "NameID",
        "BaseID",
        "EncryptedID",
        "SubjectConfirmation",
        "SubjectConfirmationData",
        "Conditions",
        "Condition",
        "AudienceRestriction",
        "Audience",
        "OneTimeUse",
        "ProxyRestriction",
        "AuthnStatement",
        "AuthnContext",
        "AuthnContextClassRef",
        "AuthnContextDecl",
        "AuthnContextDeclRef",
        "AttributeStatement",
        "Attribute",
        "AttributeValue",
        "Advice",
        "EncryptedAssertion",
        "EncryptedAttribute",
    )
)
SAML_PROTOCOL_ELEMENT_NAMES = frozenset(
    (
        "Response",
        "Status",
        "StatusCode",
        "StatusDetail",
        "StatusMessage",
        "Extensions",
    )
)
XMLDSIG_ELEMENT_NAMES = frozenset(
    (
        "Signature",
        "SignedInfo",
        "CanonicalizationMethod",
        "SignatureMethod",
        "Reference",
        "Transforms",
        "Transform",
        "DigestMethod",
        "DigestValue",
        "SignatureValue",
        "KeyInfo",
        "KeyName",
        "MgmtData",
        "KeyValue",
        "RetrievalMethod",
        "X509Data",
        "X509IssuerSerial",
        "X509IssuerName",
        "X509SerialNumber",
        "X509SKI",
        "X509SubjectName",
        "X509Certificate",
        "X509CRL",
        "PGPData",
        "PGPKeyID",
        "PGPKeyPacket",
        "SPKIData",
        "SPKISexp",
        "Object",
        "Manifest",
        "SignatureProperties",
        "SignatureProperty",
        "DSAKeyValue",
        "RSAKeyValue",
        "Modulus",
        "Exponent",
    )
)
FORBIDDEN_ASSERTION_CONTAINERS = frozenset(("Extensions", "Advice", "Object", "Signature", "Assertion"))
ID_ATTRIBUTE_NAMES = ("ID", "Id", "id", "xml:id")
_BIDI_CODEPOINTS = frozenset(
    (
        0x061C,
        0x200E,
        0x200F,
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
    )
)
_CONTROL_CATEGORIES = frozenset(("Cc", "Cf"))
_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)
_HTTPS_RE = re.compile(r"^https://[^\s/?#]+(?::[0-9]{1,5})?(?:[/?#].*)?$")
_WEAK_ALGORITHM_MARKERS = ("md5", "sha1", "dsa-sha1", "hmac", "rsa-sha1")
_KNOWN_EXACT_ALGORITHM_URIS = {
    "rsa-sha256": frozenset(("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",)),
    "rsa-sha384": frozenset(("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",)),
    "rsa-sha512": frozenset(("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",)),
    "ecdsa-sha256": frozenset(("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",)),
    "ecdsa-sha384": frozenset(("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",)),
    "ecdsa-sha512": frozenset(("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",)),
    "sha256": frozenset((
        "http://www.w3.org/2001/04/xmlenc#sha256",
        "http://www.w3.org/2001/04/xmldsig-more#sha256",
    )),
    "sha384": frozenset((
        "http://www.w3.org/2001/04/xmlenc#sha384",
        "http://www.w3.org/2001/04/xmldsig-more#sha384",
    )),
    "sha512": frozenset((
        "http://www.w3.org/2001/04/xmlenc#sha512",
        "http://www.w3.org/2001/04/xmldsig-more#sha512",
    )),
    "enveloped-signature": frozenset(("http://www.w3.org/2000/09/xmldsig#enveloped-signature",)),
    "xml-exc-c14n": frozenset(("http://www.w3.org/2001/10/xml-exc-c14n#",)),
    "xml-exc-c14n#withcomments": frozenset(("http://www.w3.org/2001/10/xml-exc-c14n#WithComments",)),
    "rec-xml-c14n": frozenset(("http://www.w3.org/TR/2001/REC-xml-c14n-20010315",)),
    "xml-c14n11": frozenset(("http://www.w3.org/2006/12/xml-c14n11",)),
}
_ALGORITHM_TOKEN_MAP = {
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature": "enveloped-signature",
    "http://www.w3.org/2001/10/xml-exc-c14n#": "xml-exc-c14n",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments": "xml-exc-c14n#withcomments",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315": "rec-xml-c14n",
    "http://www.w3.org/2006/12/xml-c14n11": "xml-c14n11",
}

_XML_ERROR_MAP = {
    "XMLCAGE_DOCTYPE_FORBIDDEN": ERROR_CODES["XML_DOCTYPE_FORBIDDEN"],
    "XMLCAGE_ENTITY_FORBIDDEN": ERROR_CODES["XML_ENTITY_FORBIDDEN"],
    "XMLCAGE_EXTERNAL_ID_FORBIDDEN": ERROR_CODES["XML_EXTERNAL_ID_FORBIDDEN"],
    "XMLCAGE_XINCLUDE_FORBIDDEN": ERROR_CODES["XML_XINCLUDE_FORBIDDEN"],
    "XMLCAGE_PROCESSING_INSTRUCTION_FORBIDDEN": ERROR_CODES["XML_PROCESSING_INSTRUCTION_FORBIDDEN"],
    "XMLCAGE_MAX_DEPTH": ERROR_CODES["XML_DEPTH_EXCEEDED"],
    "XMLCAGE_MAX_ELEMENTS": ERROR_CODES["XML_ELEMENT_LIMIT"],
    "XMLCAGE_MAX_ATTRIBUTES": ERROR_CODES["XML_ATTRIBUTE_LIMIT"],
    "XMLCAGE_MAX_TEXT_LENGTH": ERROR_CODES["XML_TEXT_LIMIT"],
    "XMLCAGE_MAX_BYTES": ERROR_CODES["MAX_BYTES"],
    "XMLCAGE_INVALID_UTF8": ERROR_CODES["INVALID_UTF8"],
    "XMLCAGE_UNKNOWN_ENTITY": ERROR_CODES["XML_ENTITY_FORBIDDEN"],
    "XMLCAGE_MAX_PROCESSING_INSTRUCTIONS": ERROR_CODES["XML_PROCESSING_INSTRUCTION_FORBIDDEN"],
}


def _message(code: str) -> str:
    return code.lower().replace("pysamlcage_", "").replace("_", " ")


def _fingerprint(value: str) -> str:
    return sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _redacted(value: str) -> Mapping[str, Any]:
    return {"length": len(value), "sha256_16": _fingerprint(value)}


class ElementInfo:
    """Internal iterative tree index entry with parent and exact path."""

    __slots__ = ("node", "parent", "path", "depth", "order", "children")

    def __init__(self, node: XmlElement, parent: Optional["ElementInfo"], path: str, depth: int, order: int) -> None:
        self.node = node
        self.parent = parent
        self.path = path
        self.depth = depth
        self.order = order
        self.children = []


def _local_name(node: XmlElement) -> str:
    return node.local_name or node.name.split(":", 1)[-1]


def _element_children(node: XmlElement) -> List[XmlElement]:
    return [child for child in node.children if isinstance(child, XmlElement)]


def build_element_index(root: XmlElement) -> Tuple[List[ElementInfo], ElementInfo]:
    """Build a document-order parent and path index with an explicit stack."""
    infos: List[ElementInfo] = []
    root_info_ref: List[ElementInfo] = []
    root_segment = "/" + _local_name(root) + "[1]"
    stack: List[Tuple[XmlElement, Optional[ElementInfo], int, str]] = [(root, None, 0, root_segment)]
    while stack:
        node, parent, depth, path = stack.pop()
        order = len(infos)
        info = ElementInfo(node, parent, path, depth, order)
        infos.append(info)
        if parent is None:
            root_info_ref.append(info)
        children = _element_children(node)
        counts: Dict[Tuple[Optional[str], str], int] = {}
        child_entries: List[Tuple[XmlElement, ElementInfo, int, str]] = []
        for child in children:
            key = (child.namespace_uri, _local_name(child))
            counts[key] = counts.get(key, 0) + 1
            segment = _local_name(child) + "[" + str(counts[key]) + "]"
            child_path = (path or "") + "/" + segment
            child_entries.append((child, info, depth + 1, child_path))
        for entry in reversed(child_entries):
            stack.append(entry)
    by_node_id = dict((id(info.node), info) for info in infos)
    for info in infos:
        info.children = [by_node_id[id(child)] for child in _element_children(info.node)]
    return infos, root_info_ref[0]


def _direct_children(info: ElementInfo, local_name: Optional[str] = None) -> List[ElementInfo]:
    if local_name is None:
        return list(info.children)
    return [child for child in info.children if _local_name(child.node) == local_name]


def _descendants(info: ElementInfo, local_name: Optional[str] = None) -> List[ElementInfo]:
    output = []
    stack = list(reversed(info.children))
    while stack:
        child_info = stack.pop()
        if local_name is None or _local_name(child_info.node) == local_name:
            output.append(child_info)
        for child in reversed(child_info.children):
            stack.append(child)
    return output


def _text_content(info: ElementInfo) -> str:
    parts: List[str] = []
    stack = list(reversed(info.node.children))
    while stack:
        node = stack.pop()
        if isinstance(node, XmlText):
            parts.append(node.value)
        elif isinstance(node, XmlCData):
            parts.append(node.value)
        elif isinstance(node, XmlElement):
            for child in reversed(node.children):
                stack.append(child)
    return "".join(parts)


def _contains_node_type(info: ElementInfo, node_type: Any) -> bool:
    stack = list(info.node.children)
    while stack:
        node = stack.pop()
        if isinstance(node, node_type):
            return True
        if isinstance(node, XmlElement):
            stack.extend(node.children)
    return False


def _attribute(node: XmlElement, name: str) -> Optional[str]:
    value = node.attributes.get(name)
    return value if isinstance(value, str) else None


def _id_attributes(node: XmlElement) -> List[Tuple[str, str]]:
    output = []
    for name in ID_ATTRIBUTE_NAMES:
        value = node.attributes.get(name)
        if isinstance(value, str):
            output.append((name, value))
    for attribute in node.attribute_list:
        if attribute.namespace_uri == XML_NAMESPACE and attribute.local_name == "id" and attribute.name not in ID_ATTRIBUTE_NAMES:
            output.append((attribute.name, attribute.value))
    return output


def _first_id(node: XmlElement) -> Optional[str]:
    values = _id_attributes(node)
    return values[0][1] if values else None


def _is_descendant_of(info: ElementInfo, ancestor: ElementInfo) -> bool:
    current = info.parent
    while current is not None:
        if current is ancestor:
            return True
        current = current.parent
    return False


def _algorithm_token(uri: Optional[str]) -> str:
    if not isinstance(uri, str):
        return ""
    normalized = uri.strip()
    if normalized.lower() in _ALGORITHM_TOKEN_MAP and normalized == normalized.lower():
        normalized = normalized.lower()
    if normalized in _ALGORITHM_TOKEN_MAP:
        return _ALGORITHM_TOKEN_MAP[normalized]
    if "#" in normalized:
        tail = normalized.rsplit("#", 1)[1]
        if tail:
            return tail
    stripped = normalized.rstrip("/")
    if "/" in stripped:
        return stripped.rsplit("/", 1)[1]
    return stripped


def _is_weak_algorithm(token: str) -> bool:
    lowered = token.lower()
    return any(marker in lowered for marker in _WEAK_ALGORITHM_MARKERS)


def _known_algorithm_uri_exact(uri: Optional[str], token: str) -> bool:
    exact = _KNOWN_EXACT_ALGORITHM_URIS.get(token)
    if exact is None:
        return True
    return isinstance(uri, str) and uri in exact


def _parse_saml_time(value: str) -> float:
    match = _TIME_RE.match(value)
    if match is None:
        raise ValueError("not a SAML XML Schema dateTime")
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    microsecond = 0
    if fraction:
        microsecond = int((fraction + "000000")[:6])
    if zone == "Z":
        offset = timezone.utc
    else:
        sign = 1 if zone[0] == "+" else -1
        hours = int(zone[1:3])
        minutes = int(zone[4:6])
        if hours > 23 or minutes > 59:
            raise ValueError("time zone offset is outside the valid range")
        offset = timezone(sign * timedelta(hours=hours, minutes=minutes))
    moment = datetime(
        int(year),
        int(month),
        int(day),
        int(hour),
        int(minute),
        int(second),
        microsecond,
        offset,
    )
    return moment.timestamp()


def _normalize_now(value: Any) -> float:
    if value is None:
        return time.time()
    if type(value) in (int, float):
        if not math.isfinite(float(value)):
            raise ValueError("now must be finite")
        return float(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("now datetime must be timezone aware")
        return value.timestamp()
    if isinstance(value, str):
        return _parse_saml_time(value)
    raise ValueError("now must be a timestamp, datetime, or SAML dateTime string")


def _validate_expected_text(value: Optional[str], field: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise SamlCageError(
            ERROR_CODES["INVALID_OPTIONS"],
            {"field": field},
            "",
            field + " must be a bounded non-empty string",
        )
    for character in value:
        if ord(character) < 0x20 or ord(character) == 0x7F or unicodedata.category(character) == "Cf":
            raise SamlCageError(
                ERROR_CODES["INVALID_OPTIONS"],
                {"field": field},
                "",
                field + " contains control or invisible format characters",
            )
    return value


def _is_https_url(value: str) -> bool:
    if not _HTTPS_RE.match(value):
        return False
    if any(ord(character) < 0x21 or ord(character) == 0x7F for character in value):
        return False
    host_part = value[8:].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not host_part or host_part.startswith(":"):
        return False
    if ":" in host_part:
        port = host_part.rsplit(":", 1)[1]
        if not port.isdigit() or int(port) < 1 or int(port) > 65535:
            return False
    return True


class _FindingCollector:
    def __init__(self, max_findings: int) -> None:
        self.max_findings = max_findings
        self.findings: List[SamlFinding] = []
        self.count = 0

    def add(self, code: str, path: str = "", detail: Optional[Mapping[str, Any]] = None) -> None:
        self.count += 1
        if len(self.findings) < self.max_findings:
            self.findings.append(SamlFinding(code, _message(code), path, detail or {}))

    def add_error(self, error: SamlCageError) -> None:
        self.add(error.code, error.path, dict(error.detail))

    def add_xml_error(self, error: XmlCageError) -> None:
        public_code = _XML_ERROR_MAP.get(error.code, ERROR_CODES["XML_MALFORMED"])
        detail = dict(error.details)
        detail["parser_code"] = error.code
        self.add(public_code, "", detail)


def _scan_bidi_controls(text: str, collector: _FindingCollector) -> None:
    reported = 0
    for position, character in enumerate(text):
        if ord(character) in _BIDI_CODEPOINTS:
            collector.add(
                ERROR_CODES["BIDI_CONTROL_FORBIDDEN"],
                "",
                {"position": position, "codepoint": ord(character)},
            )
            reported += 1
            if reported >= 4:
                break


def _xml_options(policy: SamlPolicy) -> XmlCageOptions:
    return XmlCageOptions(
        allow_doctype=False,
        allow_xinclude=False,
        allow_processing_instructions=False,
        allow_xml_stylesheet=False,
        allow_external_schema_locations=False,
        max_bytes=policy.max_bytes,
        max_depth=policy.max_depth,
        max_elements=policy.max_elements,
        max_attributes_per_element=policy.max_attributes_per_element,
        max_total_attributes=policy.max_total_attributes,
        max_text_length=policy.max_text_length,
        max_attribute_value_length=policy.max_attribute_value_length,
        max_name_length=policy.max_name_length,
        max_comments=policy.max_elements,
        max_entity_references=policy.max_elements * 4,
        max_expanded_text_bytes=policy.max_bytes,
        max_processing_instructions=0,
        max_findings=max(1, policy.max_findings),
        proto_policy="reject",
    )


def _namespace_confusion(info: ElementInfo, expected: str, collector: _FindingCollector) -> None:
    actual = info.node.namespace_uri or ""
    collector.add(
        ERROR_CODES["NAMESPACE_CONFUSION"],
        info.path,
        {
            "element": _local_name(info.node),
            "expected_namespace": expected,
            "actual_namespace": actual[:160],
        },
    )


def _validate_saml_namespaces(infos: Sequence[ElementInfo], collector: _FindingCollector) -> None:
    for info in infos:
        local = _local_name(info.node)
        if local in SAML_ASSERTION_ELEMENT_NAMES and info.node.namespace_uri != SAML_ASSERTION_NS:
            _namespace_confusion(info, SAML_ASSERTION_NS, collector)
        elif local in SAML_PROTOCOL_ELEMENT_NAMES and info.node.namespace_uri != SAML_PROTOCOL_NS:
            _namespace_confusion(info, SAML_PROTOCOL_NS, collector)


def _validate_dsig_namespaces(signature: ElementInfo, collector: _FindingCollector) -> None:
    stack = [signature]
    while stack:
        info = stack.pop()
        if _local_name(info.node) in XMLDSIG_ELEMENT_NAMES and info.node.namespace_uri != XMLDSIG_NS:
            _namespace_confusion(info, XMLDSIG_NS, collector)
        for child in reversed(info.children):
            stack.append(child)


def _collect_ids(infos: Sequence[ElementInfo], collector: _FindingCollector) -> Dict[str, List[ElementInfo]]:
    exact: Dict[str, List[ElementInfo]] = {}
    folded: Dict[str, List[ElementInfo]] = {}
    for info in infos:
        values = _id_attributes(info.node)
        if len(values) > 1:
            collector.add(
                ERROR_CODES["XSW_DUPLICATE_ID"],
                info.path,
                {"attribute_count": len(values), "same_element": True},
            )
        for attribute_name, value in values:
            if not is_ncname(value):
                collector.add(
                    ERROR_CODES["XSW_ID_INVALID"],
                    info.path,
                    {"attribute": attribute_name, "reason": "not-xml-ncname", "id": _redacted(value)},
                )
            exact.setdefault(value, []).append(info)
            folded.setdefault(value.lower(), []).append(info)
    for value, entries in exact.items():
        if len(entries) > 1:
            collector.add(
                ERROR_CODES["XSW_DUPLICATE_ID"],
                entries[1].path,
                {"id": _redacted(value), "occurrences": len(entries), "case_sensitive": True},
            )
    for folded_value, entries in folded.items():
        exact_values = set()
        for entry in entries:
            for _name, value in _id_attributes(entry.node):
                if value.lower() == folded_value:
                    exact_values.add(value)
        if len(exact_values) > 1:
            collector.add(
                ERROR_CODES["XSW_DUPLICATE_ID_CASEFOLD"],
                entries[1].path,
                {"id": _redacted(folded_value), "spellings": len(exact_values)},
            )
    return exact


def _validate_signature_algorithms(
    signature: ElementInfo,
    signed_info: ElementInfo,
    policy: SamlPolicy,
    collector: _FindingCollector,
) -> None:
    signature_methods = _direct_children(signed_info, "SignatureMethod")
    if len(signature_methods) != 1:
        collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], signed_info.path, {"signature_method_count": len(signature_methods)})
    for method in signature_methods[:1]:
        algorithm = _attribute(method.node, "Algorithm")
        token = _algorithm_token(algorithm)
        detail = {"algorithm": token or "missing"}
        if _is_weak_algorithm(token) and policy.reject_weak_algorithms:
            collector.add(ERROR_CODES["SIGNATURE_ALGORITHM_WEAK"], method.path, detail)
        elif policy.enforce_algorithm_allowlist and (
            token not in policy.allowed_signature_methods or not _known_algorithm_uri_exact(algorithm, token)
        ):
            collector.add(ERROR_CODES["SIGNATURE_ALGORITHM_DENIED"], method.path, detail)

    canonicalizers = _direct_children(signed_info, "CanonicalizationMethod")
    if len(canonicalizers) != 1:
        collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], signed_info.path, {"canonicalization_method_count": len(canonicalizers)})
    for method in canonicalizers[:1]:
        token = _algorithm_token(_attribute(method.node, "Algorithm"))
        canonicalization_algorithm = _attribute(method.node, "Algorithm")
        if token not in ("xml-exc-c14n", "xml-exc-c14n#withcomments", "rec-xml-c14n", "xml-c14n11") or not _known_algorithm_uri_exact(canonicalization_algorithm, token):
            collector.add(ERROR_CODES["CANONICALIZATION_DENIED"], method.path, {"algorithm": token or "missing"})

    for retrieval in _descendants(signature, "RetrievalMethod"):
        uri = _attribute(retrieval.node, "URI")
        collector.add(
            ERROR_CODES["RETRIEVAL_METHOD_SSRF"],
            retrieval.path,
            {"external": bool(uri and not uri.startswith("#")), "uri_kind": "fragment" if uri and uri.startswith("#") else "absolute-or-empty"},
        )


def _validate_references(
    signature: ElementInfo,
    signed_info: ElementInfo,
    id_index: Mapping[str, List[ElementInfo]],
    policy: SamlPolicy,
    collector: _FindingCollector,
) -> Tuple[Set[str], Set[str], int]:
    references = _direct_children(signed_info, "Reference")
    signed_assertions: Set[str] = set()
    signed_responses: Set[str] = set()
    if not references:
        collector.add(ERROR_CODES["XSW_REFERENCE_MISSING"], signed_info.path, {})
    if len(references) > 1 and policy.require_single_reference:
        collector.add(ERROR_CODES["XSW_MULTIPLE_REFERENCES"], signed_info.path, {"reference_count": len(references)})
    for reference in references:
        uri = _attribute(reference.node, "URI")
        target_entries: List[ElementInfo] = []
        if uri is None:
            collector.add(ERROR_CODES["XSW_REFERENCE_MISSING"], reference.path, {"attribute": "URI"})
        elif uri == "":
            collector.add(ERROR_CODES["XSW_REFERENCE_EMPTY"], reference.path, {})
        elif not uri.startswith("#"):
            collector.add(ERROR_CODES["XSW_REFERENCE_EXTERNAL"], reference.path, {"uri_kind": "external"})
        else:
            fragment = uri[1:]
            if not fragment:
                collector.add(ERROR_CODES["XSW_REFERENCE_EMPTY"], reference.path, {})
            else:
                target_entries = list(id_index.get(fragment, ()))
                if not target_entries:
                    collector.add(ERROR_CODES["XSW_REFERENCE_NOT_FOUND"], reference.path, {"target": _redacted(fragment)})
                elif len(target_entries) > 1:
                    collector.add(
                        ERROR_CODES["XSW_REFERENCE_AMBIGUOUS"],
                        reference.path,
                        {"target": _redacted(fragment), "occurrences": len(target_entries)},
                    )
        for target in target_entries[:1]:
            target_local = _local_name(target.node)
            if target_local not in ("Response", "Assertion"):
                collector.add(ERROR_CODES["XSW_REFERENCE_TARGET_INVALID"], reference.path, {"target_element": target_local})
            if not _is_descendant_of(signature, target) or signature.parent is None or target.node is not signature.parent.node:
                collector.add(ERROR_CODES["XSW_REFERENCE_NOT_ENCLOSING"], reference.path, {"target_path": target.path})
            target_id = _first_id(target.node)
            if target_id:
                if target_local == "Assertion":
                    signed_assertions.add(target_id)
                elif target_local == "Response":
                    signed_responses.add(target_id)

        digest_methods = _direct_children(reference, "DigestMethod")
        if len(digest_methods) != 1:
            collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], reference.path, {"digest_method_count": len(digest_methods)})
        for digest in digest_methods[:1]:
            token = _algorithm_token(_attribute(digest.node, "Algorithm"))
            detail = {"algorithm": token or "missing"}
            digest_algorithm = _attribute(digest.node, "Algorithm")
            if _is_weak_algorithm(token) and policy.reject_weak_algorithms:
                collector.add(ERROR_CODES["DIGEST_ALGORITHM_WEAK"], digest.path, detail)
            elif policy.enforce_algorithm_allowlist and (
                token not in policy.allowed_digest_methods or not _known_algorithm_uri_exact(digest_algorithm, token)
            ):
                collector.add(ERROR_CODES["DIGEST_ALGORITHM_DENIED"], digest.path, detail)

        digest_values = _direct_children(reference, "DigestValue")
        if len(digest_values) != 1:
            collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], reference.path, {"digest_value_count": len(digest_values)})
        elif not _text_content(digest_values[0]).strip():
            collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], digest_values[0].path, {"digest_value_empty": True})

        transforms = []
        transform_tokens = []
        for transforms_parent in _direct_children(reference, "Transforms"):
            transforms.extend(_direct_children(transforms_parent, "Transform"))
        for transform in transforms:
            algorithm = _attribute(transform.node, "Algorithm")
            token = _algorithm_token(algorithm)
            transform_tokens.append(token)
            lowered = (algorithm or "").lower()
            if "xslt" in lowered or "xpath" in lowered or "xmldsig-filter2" in lowered or "xpath-filter" in lowered:
                collector.add(ERROR_CODES["XSW_DANGEROUS_TRANSFORM"], transform.path, {"algorithm": token or lowered[:64]})
            elif policy.enforce_algorithm_allowlist and (
                token not in policy.allowed_transforms or not _known_algorithm_uri_exact(algorithm, token)
            ):
                collector.add(ERROR_CODES["XSW_TRANSFORM_DENIED"], transform.path, {"algorithm": token or "missing"})
        if policy.require_enveloped_reference and "enveloped-signature" not in transform_tokens:
            collector.add(ERROR_CODES["XSW_ENVELOPED_TRANSFORM_MISSING"], reference.path, {})
    return signed_assertions, signed_responses, len(references)


def _validate_signatures(
    infos: Sequence[ElementInfo],
    id_index: Mapping[str, List[ElementInfo]],
    policy: SamlPolicy,
    collector: _FindingCollector,
) -> Tuple[Set[str], Set[str], int]:
    signatures = [info for info in infos if _local_name(info.node) == "Signature"]
    if policy.require_signature and not signatures:
        collector.add(ERROR_CODES["SIGNATURE_MISSING"], "", {})
    if len(signatures) > 1 and not policy.allow_multiple_signatures:
        collector.add(ERROR_CODES["XSW_MULTIPLE_SIGNATURES"], signatures[1].path, {"signature_count": len(signatures)})
        collector.add(ERROR_CODES["SIGNATURE_AMBIGUITY"], signatures[1].path, {"signature_count": len(signatures)})
    signed_assertions: Set[str] = set()
    signed_responses: Set[str] = set()
    reference_count = 0
    for signature in signatures:
        if signature.node.namespace_uri != XMLDSIG_NS:
            collector.add(ERROR_CODES["SIGNATURE_AMBIGUITY"], signature.path, {"namespace": "unexpected"})
        _validate_dsig_namespaces(signature, collector)
        signature_values = _direct_children(signature, "SignatureValue")
        if len(signature_values) != 1:
            collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], signature.path, {"signature_value_count": len(signature_values)})
        elif not _text_content(signature_values[0]).strip():
            collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], signature_values[0].path, {"signature_value_empty": True})
        signed_infos = _direct_children(signature, "SignedInfo")
        if len(signed_infos) != 1:
            collector.add(ERROR_CODES["XSW_SIGNEDINFO_INVALID"], signature.path, {"signed_info_count": len(signed_infos)})
            continue
        signed_info = signed_infos[0]
        _validate_signature_algorithms(signature, signed_info, policy, collector)
        assertion_ids, response_ids, count = _validate_references(signature, signed_info, id_index, policy, collector)
        signed_assertions.update(assertion_ids)
        signed_responses.update(response_ids)
        reference_count += count
    return signed_assertions, signed_responses, reference_count


def _validate_nested_responses(
    infos: Sequence[ElementInfo],
    root: ElementInfo,
    collector: _FindingCollector,
) -> None:
    for info in infos:
        if info is root:
            continue
        if _local_name(info.node) == "Response":
            collector.add(ERROR_CODES["XSW_NESTED_RESPONSE"], info.path, {"parent": _local_name(info.parent.node) if info.parent is not None else "none"})


def _validate_instant_attribute(element: ElementInfo, attribute_name: str, collector: _FindingCollector) -> None:
    value = _attribute(element.node, attribute_name)
    if value is None:
        collector.add(ERROR_CODES["TIME_INVALID"], element.path, {"attribute": attribute_name, "missing": True})
        return
    try:
        _parse_saml_time(value)
    except (ValueError, OverflowError):
        collector.add(ERROR_CODES["TIME_INVALID"], element.path, {"attribute": attribute_name})


def _validate_assertion_topology(
    assertions: Sequence[ElementInfo],
    signed_assertions: Set[str],
    signed_responses: Set[str],
    policy: SamlPolicy,
    collector: _FindingCollector,
) -> None:
    if not assertions:
        collector.add(ERROR_CODES["ASSERTION_MISSING"], "", {})
        return
    if len(assertions) > 1 and not policy.allow_multiple_assertions:
        collector.add(ERROR_CODES["XSW_MULTIPLE_ASSERTIONS"], assertions[1].path, {"assertion_count": len(assertions)})
    for assertion in assertions:
        if assertion.node.namespace_uri != SAML_ASSERTION_NS:
            collector.add(ERROR_CODES["XSW_FORBIDDEN_ASSERTION_LOCATION"], assertion.path, {"namespace": "unexpected"})
        if _attribute(assertion.node, "Version") != "2.0":
            collector.add(ERROR_CODES["VERSION_INVALID"], assertion.path, {"element": "Assertion"})
        _validate_instant_attribute(assertion, "IssueInstant", collector)
        parent_local = _local_name(assertion.parent.node) if assertion.parent is not None else ""
        if parent_local != "Response":
            collector.add(ERROR_CODES["XSW_FORBIDDEN_ASSERTION_LOCATION"], assertion.path, {"parent": parent_local or "none"})
        current = assertion.parent
        while current is not None:
            current_local = _local_name(current.node)
            if current_local in FORBIDDEN_ASSERTION_CONTAINERS:
                collector.add(ERROR_CODES["XSW_FORBIDDEN_ASSERTION_LOCATION"], assertion.path, {"container": current_local})
                break
            current = current.parent
        assertion_id = _first_id(assertion.node)
        if not assertion_id:
            if policy.require_assertion_id:
                collector.add(ERROR_CODES["ASSERTION_ID_MISSING"], assertion.path, {})
            collector.add(ERROR_CODES["XSW_UNSIGNED_ASSERTION"], assertion.path, {"reason": "missing-id"})
            continue
        covered = assertion_id in signed_assertions
        if not covered and assertion.parent is not None:
            parent_id = _first_id(assertion.parent.node)
            covered = parent_local == "Response" and parent_id in signed_responses
        if not covered and policy.require_signature:
            collector.add(ERROR_CODES["XSW_UNSIGNED_ASSERTION"], assertion.path, {"assertion": _redacted(assertion_id)})


def _validate_root_and_status(root: ElementInfo, policy: SamlPolicy, collector: _FindingCollector) -> None:
    if _local_name(root.node) != "Response" or root.node.namespace_uri != SAML_PROTOCOL_NS:
        collector.add(ERROR_CODES["ROOT_INVALID"], root.path, {"root": _local_name(root.node)})
    if _attribute(root.node, "Version") != "2.0":
        collector.add(ERROR_CODES["VERSION_INVALID"], root.path, {})
    if policy.require_response_id and not _first_id(root.node):
        collector.add(ERROR_CODES["RESPONSE_ID_MISSING"], root.path, {})
    _validate_instant_attribute(root, "IssueInstant", collector)
    statuses = _direct_children(root, "Status")
    if len(statuses) != 1:
        collector.add(ERROR_CODES["STATUS_INVALID"], root.path, {"status_count": len(statuses)})
        return
    codes = _direct_children(statuses[0], "StatusCode")
    if len(codes) != 1 or _attribute(codes[0].node, "Value") != SUCCESS_STATUS:
        collector.add(ERROR_CODES["STATUS_INVALID"], statuses[0].path, {"success_required": True})
        return
    pending = list(codes)
    nested_invalid = False
    nested_count = 0
    while pending:
        status_code = pending.pop()
        nested = _direct_children(status_code, "StatusCode")
        if len(nested) > 1:
            nested_invalid = True
        for child in nested:
            nested_count += 1
            if _attribute(child.node, "Value") != SUCCESS_STATUS:
                nested_invalid = True
        pending.extend(nested)
    if nested_invalid:
        collector.add(ERROR_CODES["STATUS_INVALID"], codes[0].path, {"nested_success_required": True, "nested_count": nested_count})


def _validate_identity_nodes(infos: Sequence[ElementInfo], collector: _FindingCollector) -> None:
    for info in infos:
        local = _local_name(info.node)
        if local not in SENSITIVE_IDENTITY_ELEMENTS:
            continue
        if _contains_node_type(info, XmlComment):
            collector.add(ERROR_CODES["COMMENT_IDENTITY_INJECTION"], info.path, {"element": local})
        if _contains_node_type(info, XmlCData):
            collector.add(ERROR_CODES["CDATA_IDENTITY_INJECTION"], info.path, {"element": local})
        value = _text_content(info)
        if local in TOKEN_IDENTITY_ELEMENTS and any(character.isspace() for character in value):
            collector.add(ERROR_CODES["IDENTITY_WHITESPACE_CONFUSION"], info.path, {"element": local, "value": _redacted(value)})
        confusing = False
        for character in value:
            if ord(character) in _BIDI_CODEPOINTS or unicodedata.category(character) in _CONTROL_CATEGORIES or ord(character) in (0x2028, 0x2029):
                confusing = True
                break
        if confusing:
            collector.add(ERROR_CODES["IDENTITY_UNICODE_CONFUSION"], info.path, {"element": local, "value": _redacted(value)})


def _validate_issuers(
    root: ElementInfo,
    assertions: Sequence[ElementInfo],
    expected_issuer: Optional[str],
    collector: _FindingCollector,
) -> None:
    response_issuers = _direct_children(root, "Issuer")
    if not response_issuers:
        collector.add(ERROR_CODES["ISSUER_MISSING"], root.path, {"location": "Response"})
    elif len(response_issuers) > 1:
        collector.add(ERROR_CODES["MULTIPLE_ISSUER"], response_issuers[1].path, {"location": "Response", "count": len(response_issuers)})
    response_value = _text_content(response_issuers[0]) if response_issuers else None
    if response_value == "":
        collector.add(ERROR_CODES["ISSUER_MISSING"], response_issuers[0].path, {"location": "Response", "empty": True})
    for assertion in assertions:
        assertion_issuers = _direct_children(assertion, "Issuer")
        if not assertion_issuers:
            collector.add(ERROR_CODES["ISSUER_MISSING"], assertion.path, {"location": "Assertion"})
            continue
        if len(assertion_issuers) > 1:
            collector.add(ERROR_CODES["MULTIPLE_ISSUER"], assertion_issuers[1].path, {"location": "Assertion", "count": len(assertion_issuers)})
        assertion_value = _text_content(assertion_issuers[0])
        if assertion_value == "":
            collector.add(ERROR_CODES["ISSUER_MISSING"], assertion_issuers[0].path, {"location": "Assertion", "empty": True})
        if response_value is not None and assertion_value != response_value:
            collector.add(ERROR_CODES["ISSUER_MISMATCH"], assertion_issuers[0].path, {"compared": "response-assertion"})
        if expected_issuer is not None and assertion_value != expected_issuer:
            collector.add(ERROR_CODES["ISSUER_MISMATCH"], assertion_issuers[0].path, {"compared": "expected-assertion"})
    if expected_issuer is not None and response_value is not None and response_value != expected_issuer:
        collector.add(ERROR_CODES["ISSUER_MISMATCH"], response_issuers[0].path, {"compared": "expected-response"})


def _parse_time_attribute(
    element: ElementInfo,
    name: str,
    collector: _FindingCollector,
    required: bool,
) -> Optional[float]:
    value = _attribute(element.node, name)
    if value is None:
        if required:
            collector.add(ERROR_CODES["CONDITIONS_INCOMPLETE"], element.path, {"attribute": name})
        return None
    try:
        return _parse_saml_time(value)
    except (ValueError, OverflowError):
        collector.add(ERROR_CODES["TIME_INVALID"], element.path, {"attribute": name})
        return None


def _validate_conditions(
    assertions: Sequence[ElementInfo],
    policy: SamlPolicy,
    collector: _FindingCollector,
    now_epoch: float,
) -> None:
    for assertion in assertions:
        conditions = _direct_children(assertion, "Conditions")
        if not conditions:
            if policy.require_conditions:
                collector.add(ERROR_CODES["CONDITIONS_MISSING"], assertion.path, {})
            continue
        if len(conditions) > 1:
            collector.add(ERROR_CODES["CONDITIONS_INCOMPLETE"], conditions[1].path, {"condition_count": len(conditions)})
        condition = conditions[0]
        not_before = _parse_time_attribute(condition, "NotBefore", collector, policy.require_conditions)
        not_after = _parse_time_attribute(condition, "NotOnOrAfter", collector, policy.require_not_on_or_after)
        if not_before is not None and not_after is not None:
            if not_before >= not_after:
                collector.add(ERROR_CODES["TIME_ORDER_INVALID"], condition.path, {})
            lifetime = not_after - not_before
            if lifetime > policy.max_assertion_lifetime_seconds:
                collector.add(
                    ERROR_CODES["ASSERTION_IMMORTAL"],
                    condition.path,
                    {"lifetime_seconds": int(lifetime), "limit": policy.max_assertion_lifetime_seconds},
                )
        if not_before is not None and now_epoch + policy.clock_skew_seconds < not_before:
            collector.add(ERROR_CODES["ASSERTION_NOT_YET_VALID"], condition.path, {})
        if not_after is not None and now_epoch - policy.clock_skew_seconds >= not_after:
            collector.add(ERROR_CODES["ASSERTION_EXPIRED"], condition.path, {})


def _validate_audience(
    assertions: Sequence[ElementInfo],
    expected_audience: Optional[str],
    policy: SamlPolicy,
    collector: _FindingCollector,
) -> None:
    for assertion in assertions:
        conditions = _direct_children(assertion, "Conditions")
        if not conditions:
            continue
        audiences: List[ElementInfo] = []
        for condition in conditions:
            for restriction in _direct_children(condition, "AudienceRestriction"):
                audiences.extend(_direct_children(restriction, "Audience"))
        values = [_text_content(audience) for audience in audiences]
        if not values:
            if policy.require_audience or expected_audience is not None:
                collector.add(ERROR_CODES["AUDIENCE_MISSING"], conditions[0].path, {})
        elif expected_audience is not None and expected_audience not in values:
            collector.add(ERROR_CODES["AUDIENCE_MISMATCH"], audiences[0].path, {"audience_count": len(values)})


def _validate_destination_and_subject(
    root: ElementInfo,
    assertions: Sequence[ElementInfo],
    expected_destination: Optional[str],
    expected_in_response_to: Optional[str],
    policy: SamlPolicy,
    collector: _FindingCollector,
    now_epoch: float,
) -> None:
    destination = _attribute(root.node, "Destination")
    if destination is None:
        if policy.require_destination or expected_destination is not None:
            collector.add(ERROR_CODES["DESTINATION_MISSING"], root.path, {})
    else:
        if policy.require_https_destination and not _is_https_url(destination):
            collector.add(ERROR_CODES["DESTINATION_INSECURE"], root.path, {})
        if expected_destination is not None and destination != expected_destination:
            collector.add(ERROR_CODES["DESTINATION_MISMATCH"], root.path, {})
    response_in_response_to = _attribute(root.node, "InResponseTo")
    if response_in_response_to is not None and not is_ncname(response_in_response_to):
        collector.add(ERROR_CODES["IN_RESPONSE_TO_INVALID"], root.path, {"location": "Response", "reason": "not-xml-ncname"})
    if expected_in_response_to is not None:
        if response_in_response_to is None:
            collector.add(ERROR_CODES["IN_RESPONSE_TO_MISSING"], root.path, {"location": "Response"})
        elif response_in_response_to != expected_in_response_to:
            collector.add(ERROR_CODES["IN_RESPONSE_TO_MISMATCH"], root.path, {"location": "Response"})
    elif policy.require_in_response_to and response_in_response_to is None:
        collector.add(ERROR_CODES["IN_RESPONSE_TO_MISSING"], root.path, {"location": "Response"})

    for assertion in assertions:
        subjects = _direct_children(assertion, "Subject")
        if not subjects:
            if policy.require_subject:
                collector.add(ERROR_CODES["SUBJECT_MISSING"], assertion.path, {})
            continue
        if len(subjects) > 1:
            collector.add(ERROR_CODES["MULTIPLE_SUBJECT"], subjects[1].path, {"subject_count": len(subjects)})
        subject = subjects[0]
        if not _direct_children(subject, "NameID") and policy.require_subject:
            collector.add(ERROR_CODES["NAMEID_MISSING"], subject.path, {})
        confirmations = _direct_children(subject, "SubjectConfirmation")
        confirmation_data = []
        if len(confirmations) != 1:
            if confirmations:
                collector.add(ERROR_CODES["SUBJECT_CONFIRMATION_INCOMPLETE"], subject.path, {"confirmation_count": len(confirmations)})
        for confirmation in confirmations[:1]:
            if _attribute(confirmation.node, "Method") != BEARER_CONFIRMATION_METHOD:
                collector.add(ERROR_CODES["SUBJECT_CONFIRMATION_INCOMPLETE"], confirmation.path, {"method": "bearer-required"})
            data_elements = _direct_children(confirmation, "SubjectConfirmationData")
            if len(data_elements) != 1:
                collector.add(ERROR_CODES["SUBJECT_CONFIRMATION_INCOMPLETE"], confirmation.path, {"confirmation_data_count": len(data_elements)})
            confirmation_data.extend(data_elements[:1])
        if not confirmation_data:
            if policy.require_subject_confirmation:
                collector.add(ERROR_CODES["SUBJECT_CONFIRMATION_MISSING"], subject.path, {})
            continue
        for data in confirmation_data:
            recipient = _attribute(data.node, "Recipient")
            if recipient is None:
                if policy.require_recipient:
                    collector.add(ERROR_CODES["RECIPIENT_MISSING"], data.path, {})
            else:
                if policy.require_https_destination and not _is_https_url(recipient):
                    collector.add(ERROR_CODES["RECIPIENT_INSECURE"], data.path, {})
                if expected_destination is not None and recipient != expected_destination:
                    collector.add(ERROR_CODES["RECIPIENT_MISMATCH"], data.path, {})
            not_after = _parse_time_attribute(data, "NotOnOrAfter", collector, policy.require_not_on_or_after)
            if not_after is not None and now_epoch - policy.clock_skew_seconds >= not_after:
                collector.add(ERROR_CODES["ASSERTION_EXPIRED"], data.path, {"location": "SubjectConfirmationData"})
            in_response_to = _attribute(data.node, "InResponseTo")
            if in_response_to is not None and not is_ncname(in_response_to):
                collector.add(ERROR_CODES["IN_RESPONSE_TO_INVALID"], data.path, {"location": "SubjectConfirmationData", "reason": "not-xml-ncname"})
            if expected_in_response_to is not None:
                if in_response_to is None:
                    collector.add(ERROR_CODES["IN_RESPONSE_TO_MISSING"], data.path, {"location": "SubjectConfirmationData"})
                elif in_response_to != expected_in_response_to:
                    collector.add(ERROR_CODES["IN_RESPONSE_TO_MISMATCH"], data.path, {"location": "SubjectConfirmationData"})
            elif policy.require_in_response_to and in_response_to is None:
                collector.add(ERROR_CODES["IN_RESPONSE_TO_MISSING"], data.path, {"location": "SubjectConfirmationData"})


def _validate_nameid_counts(assertions: Sequence[ElementInfo], collector: _FindingCollector) -> None:
    all_nameids: List[ElementInfo] = []
    for assertion in assertions:
        subjects = _direct_children(assertion, "Subject")
        for subject in subjects:
            all_nameids.extend(_direct_children(subject, "NameID"))
    if len(all_nameids) > 1:
        collector.add(ERROR_CODES["MULTIPLE_NAMEID"], all_nameids[1].path, {"count": len(all_nameids)})


def _validate_encrypted_xml(infos: Sequence[ElementInfo], collector: _FindingCollector) -> None:
    for info in infos:
        local = _local_name(info.node)
        if local in ("EncryptedAssertion", "EncryptedID", "EncryptedAttribute"):
            collector.add(ERROR_CODES["ENCRYPTED_XML_UNSUPPORTED"], info.path, {"element": local})


def _validate_xinclude_namespace(infos: Sequence[ElementInfo], collector: _FindingCollector) -> None:
    for info in infos:
        if info.node.namespace_uri == XINCLUDE_NS:
            collector.add(ERROR_CODES["XML_XINCLUDE_FORBIDDEN"], info.path, {"element": _local_name(info.node)})


def _validate_generic_comment_cdata(
    infos: Sequence[ElementInfo],
    policy: SamlPolicy,
    collector: _FindingCollector,
) -> None:
    if policy.allow_comments and policy.allow_cdata:
        return
    for info in infos:
        if not policy.allow_comments and any(isinstance(child, XmlComment) for child in info.node.children):
            collector.add(ERROR_CODES["XML_BLOCKED"], info.path, {"node": "comment"})
            break
    for info in infos:
        if not policy.allow_cdata and any(isinstance(child, XmlCData) for child in info.node.children):
            collector.add(ERROR_CODES["XML_BLOCKED"], info.path, {"node": "cdata"})
            break


def _validate_replay(
    assertions: Sequence[ElementInfo],
    replay_guard: Optional[ReplayGuard],
    collector: _FindingCollector,
    now_epoch: float,
) -> None:
    if replay_guard is None:
        return
    if not isinstance(replay_guard, ReplayGuard):
        raise SamlCageError(
            ERROR_CODES["REPLAY_GUARD_INVALID"],
            {"field": "replay_guard"},
            "",
            "replay_guard must be a ReplayGuard instance",
        )
    if collector.count:
        return
    for assertion in assertions:
        assertion_id = _first_id(assertion.node)
        if not assertion_id:
            continue
        if replay_guard.check_and_register(assertion_id, now_epoch):
            collector.add(ERROR_CODES["REPLAY_DETECTED"], assertion.path, {"assertion": _redacted(assertion_id)})


def _document_summary(
    root: ElementInfo,
    assertions: Sequence[ElementInfo],
    signatures: Sequence[ElementInfo],
    reference_count: int,
    input_encoding: str,
    compressed: bool,
    stats: SamlStats,
) -> Mapping[str, Any]:
    response_id = _first_id(root.node)
    return {
        "root": _local_name(root.node),
        "root_namespace": root.node.namespace_uri or "",
        "response_id_sha256_16": _fingerprint(response_id) if response_id else None,
        "assertion_count": len(assertions),
        "signature_count": len(signatures),
        "reference_count": reference_count,
        "input_encoding": input_encoding,
        "compressed": compressed,
        "comments": stats.comments,
        "cdata_sections": stats.cdata_sections,
    }


def _empty_result(
    collector: _FindingCollector,
    input_bytes: int = 0,
    encoded_bytes: int = 0,
    xml_bytes: int = 0,
    policy: Optional[SamlPolicy] = None,
) -> SamlAuditResult:
    stats = SamlStats(input_bytes=input_bytes, encoded_bytes=encoded_bytes, xml_bytes=xml_bytes)
    return SamlAuditResult(
        False,
        tuple(collector.findings),
        collector.count,
        collector.count > len(collector.findings),
        stats,
        None,
        policy if policy is not None else resolve_policy(None),
    )


def audit_saml_response(
    input_data: Any,
    policy: Any = None,
    *,
    input_encoding: str = "auto",
    base64_input: bool = False,
    redirect_binding: bool = False,
    expected_issuer: Optional[str] = None,
    expected_audience: Optional[str] = None,
    expected_destination: Optional[str] = None,
    expected_in_response_to: Optional[str] = None,
    now: Any = None,
    replay_guard: Optional[ReplayGuard] = None,
) -> SamlAuditResult:
    """Audit a SAML response before XMLDSig verification or SP consumption.

    This function intentionally performs structural and policy validation only.
    It never treats a SignatureValue as cryptographically verified; deploy it in
    front of a trusted XMLDSig verifier so XSW and identity-confusion inputs are
    rejected before signature verification or assertion selection.
    """
    resolved = resolve_policy(policy)
    collector = _FindingCollector(resolved.max_findings)
    expected_issuer = _validate_expected_text(expected_issuer, "expected_issuer")
    expected_audience = _validate_expected_text(expected_audience, "expected_audience")
    expected_destination = _validate_expected_text(expected_destination, "expected_destination")
    expected_in_response_to = _validate_expected_text(expected_in_response_to, "expected_in_response_to")
    try:
        now_epoch = _normalize_now(now)
    except (ValueError, OverflowError) as exc:
        raise SamlCageError(ERROR_CODES["INVALID_OPTIONS"], {"field": "now"}, "", str(exc)) from exc

    try:
        decoded = normalize_saml_input(
            input_data,
            resolved,
            input_encoding=input_encoding,
            base64_input=base64_input,
            redirect_binding=redirect_binding,
        )
    except SamlCageError as error:
        collector.add_error(error)
        return _empty_result(collector, policy=resolved)

    _scan_bidi_controls(decoded.text, collector)
    byte_count = utf8_len(decoded.text)
    mutable_stats = _Stats(bytes=byte_count)
    document = None
    parse_error = None
    try:
        document, mutable_stats = parse_xml_text(decoded.text, _xml_options(resolved), False, mutable_stats)
    except XmlCageError as error:
        parse_error = error
        collector.add_xml_error(error)

    stats = SamlStats(
        input_bytes=decoded.input_bytes,
        encoded_bytes=decoded.encoded_bytes,
        xml_bytes=byte_count,
        elements=mutable_stats.elements,
        attributes=mutable_stats.attributes,
        max_depth_observed=mutable_stats.max_depth_observed,
        text_characters=mutable_stats.text_characters,
        comments=mutable_stats.comments,
        cdata_sections=mutable_stats.cdata_sections,
        processing_instructions=mutable_stats.processing_instructions,
    )

    if parse_error is not None or document is None or document.root is None:
        return SamlAuditResult(
            False,
            tuple(collector.findings),
            collector.count,
            collector.count > len(collector.findings),
            stats,
            None,
            resolved,
        )

    infos, root = build_element_index(document.root)
    assertions = [info for info in infos if _local_name(info.node) == "Assertion"]
    signatures = [info for info in infos if _local_name(info.node) == "Signature"]

    _validate_saml_namespaces(infos, collector)
    _validate_encrypted_xml(infos, collector)
    _validate_xinclude_namespace(infos, collector)
    _validate_generic_comment_cdata(infos, resolved, collector)
    _validate_root_and_status(root, resolved, collector)
    _validate_nested_responses(infos, root, collector)
    id_index = _collect_ids(infos, collector)
    signed_assertions, signed_responses, reference_count = _validate_signatures(infos, id_index, resolved, collector)
    _validate_assertion_topology(assertions, signed_assertions, signed_responses, resolved, collector)
    _validate_identity_nodes(infos, collector)
    _validate_issuers(root, assertions, expected_issuer, collector)
    _validate_nameid_counts(assertions, collector)
    _validate_conditions(assertions, resolved, collector, now_epoch)
    _validate_audience(assertions, expected_audience, resolved, collector)
    _validate_destination_and_subject(
        root,
        assertions,
        expected_destination,
        expected_in_response_to,
        resolved,
        collector,
        now_epoch,
    )
    _validate_replay(assertions, replay_guard, collector, now_epoch)

    stats = SamlStats(
        input_bytes=decoded.input_bytes,
        encoded_bytes=decoded.encoded_bytes,
        xml_bytes=byte_count,
        elements=mutable_stats.elements,
        attributes=mutable_stats.attributes,
        max_depth_observed=mutable_stats.max_depth_observed,
        text_characters=mutable_stats.text_characters,
        comments=mutable_stats.comments,
        cdata_sections=mutable_stats.cdata_sections,
        processing_instructions=mutable_stats.processing_instructions,
        assertions=len(assertions),
        signatures=len(signatures),
        references=reference_count,
    )
    document_info = _document_summary(
        root,
        assertions,
        signatures,
        reference_count,
        decoded.encoding,
        decoded.compressed,
        stats,
    )
    return SamlAuditResult(
        collector.count == 0,
        tuple(collector.findings),
        collector.count,
        collector.count > len(collector.findings),
        stats,
        document_info,
        resolved,
    )


def validate_saml_response(input_data: Any, policy: Any = None, **kwargs: Any) -> SamlAuditResult:
    """Audit a SAML response and raise SamlCageError when it is unsafe."""
    result = audit_saml_response(input_data, policy, **kwargs)
    if result.safe:
        return result
    if result.findings:
        first = result.findings[0]
        error = SamlCageError(first.code, first.detail, first.path, first.message)
    else:
        error = SamlCageError(
            ERROR_CODES["POLICY_VIOLATION"],
            {"finding_count": result.finding_count, "findings_truncated": result.findings_truncated},
            "",
            "SAML response violates the security policy",
        )
    error.result = result
    raise error


def is_safe_saml_response(input_data: Any, policy: Any = None, **kwargs: Any) -> bool:
    """Return True only when the complete SAML firewall policy passes."""
    return audit_saml_response(input_data, policy, **kwargs).safe


__all__ = (
    "SAML_PROTOCOL_NS",
    "SAML_ASSERTION_NS",
    "XMLDSIG_NS",
    "audit_saml_response",
    "validate_saml_response",
    "is_safe_saml_response",
    "build_element_index",
)
