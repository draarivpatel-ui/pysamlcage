"""Pythonic XML document node model produced by the safe parser."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union


def _split_name(name: str) -> Tuple[Optional[str], str]:
    if ":" in name:
        prefix, local = name.split(":", 1)
        return prefix, local
    return None, name


@dataclass(frozen=True)
class XmlDeclaration:
    version: str = "1.0"
    encoding: Optional[str] = None
    standalone: Optional[bool] = None

    @property
    def type(self) -> str:
        return "xml-declaration"


@dataclass(frozen=True)
class XmlAttribute:
    name: str
    value: str
    prefix: Optional[str] = None
    local_name: Optional[str] = None
    namespace_uri: Optional[str] = None
    position: Optional[int] = None

    def __post_init__(self) -> None:
        inferred_prefix, inferred_local = _split_name(self.name)
        if self.prefix is None:
            object.__setattr__(self, "prefix", inferred_prefix)
        if self.local_name is None:
            object.__setattr__(self, "local_name", inferred_local)

    @property
    def type(self) -> str:
        return "attribute"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "prefix": self.prefix,
            "local_name": self.local_name,
            "namespace_uri": self.namespace_uri,
            "value": self.value,
        }


@dataclass(frozen=True)
class XmlText:
    value: str

    @property
    def type(self) -> str:
        return "text"


@dataclass(frozen=True)
class XmlCData:
    value: str

    @property
    def type(self) -> str:
        return "cdata"


@dataclass(frozen=True)
class XmlComment:
    value: str

    @property
    def type(self) -> str:
        return "comment"


@dataclass(frozen=True)
class XmlProcessingInstruction:
    target: str
    data: str = ""

    @property
    def type(self) -> str:
        return "processing-instruction"


XmlLeaf = Union[XmlText, XmlCData, XmlComment, XmlProcessingInstruction]


@dataclass
class XmlElement:
    name: str
    attributes: Mapping[str, str] = field(default_factory=dict)
    children: Iterable[Union["XmlElement", XmlLeaf, str]] = field(default_factory=tuple)
    prefix: Optional[str] = None
    local_name: Optional[str] = None
    namespace_uri: Optional[str] = None
    attribute_list: Iterable[XmlAttribute] = field(default_factory=tuple)
    depth: int = 0

    def __post_init__(self) -> None:
        inferred_prefix, inferred_local = _split_name(self.name)
        if self.prefix is None:
            self.prefix = inferred_prefix
        if self.local_name is None:
            self.local_name = inferred_local
        self.children = list(self.children)
        copied_attributes = dict(self.attributes)
        copied_list = list(self.attribute_list)
        if copied_list and not copied_attributes:
            copied_attributes = {attribute.name: attribute.value for attribute in copied_list}
        elif not copied_list and copied_attributes:
            copied_list = [XmlAttribute(name, value) for name, value in copied_attributes.items()]
        self.attributes = copied_attributes
        self.attribute_list = copied_list

    @property
    def type(self) -> str:
        return "element"

    def append(self, node: Union["XmlElement", XmlLeaf, str]) -> None:
        self.children.append(node)


XmlChild = Union[XmlElement, XmlText, XmlCData, XmlComment, XmlProcessingInstruction, str]


@dataclass
class XmlDocument:
    root: Optional[XmlElement] = None
    xml_declaration: Optional[XmlDeclaration] = None
    children: Iterable[Union[XmlElement, XmlComment, XmlProcessingInstruction]] = field(default_factory=tuple)
    prolog: Iterable[Union[XmlComment, XmlProcessingInstruction]] = field(default_factory=tuple)
    epilog: Iterable[Union[XmlComment, XmlProcessingInstruction]] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        self.children = list(self.children)
        self.prolog = list(self.prolog)
        self.epilog = list(self.epilog)
        if self.root is not None and not any(child is self.root for child in self.children):
            if not self.children:
                self.children = list(self.prolog) + [self.root] + list(self.epilog)
            else:
                epilog_count = len(self.epilog)
                insert_at = len(self.children) - epilog_count if epilog_count <= len(self.children) else len(self.children)
                self.children.insert(insert_at, self.root)

    @property
    def type(self) -> str:
        return "document"


@dataclass(frozen=True)
class XmlCageStats:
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

    def to_dict(self) -> Dict[str, int]:
        return {
            "bytes": self.bytes,
            "elements": self.elements,
            "max_depth_observed": self.max_depth_observed,
            "attributes": self.attributes,
            "text_characters": self.text_characters,
            "comments": self.comments,
            "cdata_sections": self.cdata_sections,
            "processing_instructions": self.processing_instructions,
            "entity_references": self.entity_references,
            "expanded_text_bytes": self.expanded_text_bytes,
        }


@dataclass(frozen=True)
class XmlCageFinding:
    code: str
    message: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", dict(self.details))

    def __getattr__(self, name: str) -> Any:
        details = object.__getattribute__(self, "details")
        if name in details:
            return details[name]
        raise AttributeError(name)

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {"code": self.code, "message": self.message}
        output.update(self.details)
        return output


@dataclass(frozen=True)
class XmlCageAuditReport:
    safe: bool
    findings: Tuple[XmlCageFinding, ...]
    stats: XmlCageStats

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }
