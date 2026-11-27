"""Immutable SAML firewall policy model and built-in presets."""
from __future__ import annotations

import collections
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Optional, Tuple

from .errors import ERROR_CODES, SamlPolicyError

_POLICY_FIELDS = (
    "name",
    "max_bytes",
    "max_encoded_bytes",
    "max_depth",
    "max_elements",
    "max_attributes_per_element",
    "max_total_attributes",
    "max_text_length",
    "max_attribute_value_length",
    "max_name_length",
    "max_findings",
    "max_inflation_ratio",
    "allow_multiple_assertions",
    "allow_multiple_signatures",
    "allow_comments",
    "allow_cdata",
    "require_signature",
    "require_response_id",
    "require_assertion_id",
    "require_subject",
    "require_destination",
    "require_audience",
    "require_conditions",
    "require_subject_confirmation",
    "require_recipient",
    "require_not_on_or_after",
    "require_in_response_to",
    "require_https_destination",
    "require_enveloped_reference",
    "require_single_reference",
    "reject_weak_algorithms",
    "enforce_algorithm_allowlist",
    "allowed_signature_methods",
    "allowed_digest_methods",
    "allowed_transforms",
    "clock_skew_seconds",
    "max_assertion_lifetime_seconds",
    "replay_ttl_seconds",
    "replay_max_entries",
    "max_relay_state_length",
)

_PolicyBase = collections.namedtuple("_PolicyBase", list(_POLICY_FIELDS))

_BOOLEAN_FIELDS = (
    "allow_multiple_assertions",
    "allow_multiple_signatures",
    "allow_comments",
    "allow_cdata",
    "require_signature",
    "require_response_id",
    "require_assertion_id",
    "require_subject",
    "require_destination",
    "require_audience",
    "require_conditions",
    "require_subject_confirmation",
    "require_recipient",
    "require_not_on_or_after",
    "require_in_response_to",
    "require_https_destination",
    "require_enveloped_reference",
    "require_single_reference",
    "reject_weak_algorithms",
    "enforce_algorithm_allowlist",
)

_INTEGER_RANGES = {
    "max_bytes": (128, 1048576),
    "max_encoded_bytes": (128, 2097152),
    "max_depth": (4, 128),
    "max_elements": (16, 100000),
    "max_attributes_per_element": (4, 256),
    "max_total_attributes": (16, 100000),
    "max_text_length": (128, 1048576),
    "max_attribute_value_length": (64, 262144),
    "max_name_length": (32, 4096),
    "max_findings": (0, 1000),
    "max_inflation_ratio": (1, 10000),
    "clock_skew_seconds": (0, 900),
    "max_assertion_lifetime_seconds": (30, 86400),
    "replay_ttl_seconds": (1, 86400),
    "replay_max_entries": (1, 1000000),
    "max_relay_state_length": (32, 8192),
}

_STRING_TUPLE_FIELDS = (
    "allowed_signature_methods",
    "allowed_digest_methods",
    "allowed_transforms",
)

_DEFAULT_SIGNATURE_METHODS = (
    "rsa-sha256",
    "rsa-sha384",
    "rsa-sha512",
    "ecdsa-sha256",
    "ecdsa-sha384",
    "ecdsa-sha512",
)
_DEFAULT_DIGEST_METHODS = ("sha256", "sha384", "sha512")
_DEFAULT_TRANSFORMS = (
    "enveloped-signature",
    "c14n",
    "xml-c14n",
    "xml-c14n11",
    "xml-exc-c14n",
    "xml-exc-c14n#withcomments",
    "rec-xml-c14n",
)


def _fail(message: str, field: str) -> None:
    raise SamlPolicyError(message, field=field)


def _string_tuple(value: Iterable[str], field: str) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        _fail("policy field must be an iterable of strings, not one string", field)
    try:
        items = list(value)
    except TypeError:
        _fail("policy field must be an iterable of strings", field)
    output = []
    seen = set()
    for item in items:
        if not isinstance(item, str) or not item or len(item) > 512:
            _fail("policy string field contains an invalid value", field)
        if any(ord(char) < 0x21 or ord(char) > 0x7E for char in item):
            _fail("policy string field contains non-printable or whitespace text", field)
        cleaned = item.lower()
        if cleaned not in seen:
            seen.add(cleaned)
            output.append(cleaned)
    return tuple(output)


class SamlPolicy(_PolicyBase):
    """Tuple backed immutable SAML security policy.

    Instances have no writable instance attributes, so normal assignment and
    direct object.__setattr__ attempts both fail. Nested string collections are
    copied to tuples during construction. Use with_overrides to derive a new
    validated policy.
    """

    __slots__ = ()

    def __new__(
        cls,
        *,
        name: str = "custom",
        max_bytes: int = 262144,
        max_encoded_bytes: int = 393216,
        max_depth: int = 32,
        max_elements: int = 2000,
        max_attributes_per_element: int = 64,
        max_total_attributes: int = 8192,
        max_text_length: int = 32768,
        max_attribute_value_length: int = 8192,
        max_name_length: int = 256,
        max_findings: int = 128,
        max_inflation_ratio: int = 100,
        allow_multiple_assertions: bool = False,
        allow_multiple_signatures: bool = False,
        allow_comments: bool = False,
        allow_cdata: bool = False,
        require_signature: bool = True,
        require_response_id: bool = True,
        require_assertion_id: bool = True,
        require_subject: bool = True,
        require_destination: bool = True,
        require_audience: bool = True,
        require_conditions: bool = True,
        require_subject_confirmation: bool = True,
        require_recipient: bool = True,
        require_not_on_or_after: bool = True,
        require_in_response_to: bool = False,
        require_https_destination: bool = True,
        require_enveloped_reference: bool = True,
        require_single_reference: bool = True,
        reject_weak_algorithms: bool = True,
        enforce_algorithm_allowlist: bool = True,
        allowed_signature_methods: Iterable[str] = _DEFAULT_SIGNATURE_METHODS,
        allowed_digest_methods: Iterable[str] = _DEFAULT_DIGEST_METHODS,
        allowed_transforms: Iterable[str] = _DEFAULT_TRANSFORMS,
        clock_skew_seconds: int = 120,
        max_assertion_lifetime_seconds: int = 300,
        replay_ttl_seconds: int = 300,
        replay_max_entries: int = 10000,
        max_relay_state_length: int = 512,
    ) -> "SamlPolicy":
        values = {
            "name": name,
            "max_bytes": max_bytes,
            "max_encoded_bytes": max_encoded_bytes,
            "max_depth": max_depth,
            "max_elements": max_elements,
            "max_attributes_per_element": max_attributes_per_element,
            "max_total_attributes": max_total_attributes,
            "max_text_length": max_text_length,
            "max_attribute_value_length": max_attribute_value_length,
            "max_name_length": max_name_length,
            "max_findings": max_findings,
            "max_inflation_ratio": max_inflation_ratio,
            "allow_multiple_assertions": allow_multiple_assertions,
            "allow_multiple_signatures": allow_multiple_signatures,
            "allow_comments": allow_comments,
            "allow_cdata": allow_cdata,
            "require_signature": require_signature,
            "require_response_id": require_response_id,
            "require_assertion_id": require_assertion_id,
            "require_subject": require_subject,
            "require_destination": require_destination,
            "require_audience": require_audience,
            "require_conditions": require_conditions,
            "require_subject_confirmation": require_subject_confirmation,
            "require_recipient": require_recipient,
            "require_not_on_or_after": require_not_on_or_after,
            "require_in_response_to": require_in_response_to,
            "require_https_destination": require_https_destination,
            "require_enveloped_reference": require_enveloped_reference,
            "require_single_reference": require_single_reference,
            "reject_weak_algorithms": reject_weak_algorithms,
            "enforce_algorithm_allowlist": enforce_algorithm_allowlist,
            "allowed_signature_methods": allowed_signature_methods,
            "allowed_digest_methods": allowed_digest_methods,
            "allowed_transforms": allowed_transforms,
            "clock_skew_seconds": clock_skew_seconds,
            "max_assertion_lifetime_seconds": max_assertion_lifetime_seconds,
            "replay_ttl_seconds": replay_ttl_seconds,
            "replay_max_entries": replay_max_entries,
            "max_relay_state_length": max_relay_state_length,
        }
        if not isinstance(name, str) or not name or len(name) > 64:
            _fail("policy name must be a bounded identifier", "name")
        if not all(char.isalnum() or char in "_-" for char in name):
            _fail("policy name must be alphanumeric with optional underscores or hyphens", "name")
        for field in _BOOLEAN_FIELDS:
            if type(values[field]) is not bool:
                _fail("policy option must be boolean: " + field, field)
        for field, (minimum, maximum) in _INTEGER_RANGES.items():
            item = values[field]
            if type(item) is not int or item < minimum or item > maximum:
                _fail("policy integer field is outside its supported range: " + field, field)
        if values["max_encoded_bytes"] < values["max_bytes"]:
            _fail("encoded byte cap must not be below the XML byte cap", "max_encoded_bytes")
        for field in _STRING_TUPLE_FIELDS:
            values[field] = _string_tuple(values[field], field)
        if not values["allowed_signature_methods"]:
            _fail("at least one signature method policy entry is required", "allowed_signature_methods")
        if not values["allowed_digest_methods"]:
            _fail("at least one digest method policy entry is required", "allowed_digest_methods")
        if not values["allowed_transforms"]:
            _fail("at least one transform policy entry is required", "allowed_transforms")
        if values["clock_skew_seconds"] * 2 >= values["max_assertion_lifetime_seconds"]:
            _fail("clock skew is too large for the maximum assertion lifetime", "clock_skew_seconds")
        return _PolicyBase.__new__(cls, *[values[field] for field in _POLICY_FIELDS])

    def with_overrides(self, **overrides: Any) -> "SamlPolicy":
        unknown = []
        for key in overrides:
            if not isinstance(key, str) or key not in _POLICY_FIELDS:
                unknown.append(key)
        if unknown:
            label = unknown[0] if isinstance(unknown[0], str) else "overrides"
            _fail("unknown policy option: " + str(unknown[0]), label)
        values = self._asdict()
        values.update(overrides)
        return SamlPolicy(**values)

    def to_dict(self) -> dict:
        return dict(
            (field, list(value) if isinstance(value, tuple) else value)
            for field, value in self._asdict().items()
        )


STRICT_POLICY = SamlPolicy(name="strict")

ENTERPRISE_POLICY = SamlPolicy(
    name="enterprise",
    max_findings=160,
    require_destination=False,
    require_audience=False,
    require_in_response_to=False,
    clock_skew_seconds=180,
    max_assertion_lifetime_seconds=600,
    replay_ttl_seconds=600,
)

AUDIT_ONLY_POLICY = SamlPolicy(
    name="audit-only",
    max_findings=250,
    allow_comments=True,
    allow_cdata=True,
    require_signature=False,
    require_response_id=False,
    require_assertion_id=False,
    require_subject=False,
    require_destination=False,
    require_audience=False,
    require_conditions=False,
    require_subject_confirmation=False,
    require_recipient=False,
    require_not_on_or_after=False,
    require_in_response_to=False,
    require_https_destination=False,
    require_enveloped_reference=False,
    require_single_reference=False,
    enforce_algorithm_allowlist=False,
    clock_skew_seconds=300,
    max_assertion_lifetime_seconds=3600,
    replay_ttl_seconds=3600,
)

PYSAMLCAGE_POLICIES = MappingProxyType(
    {
        "strict": STRICT_POLICY,
        "enterprise": ENTERPRISE_POLICY,
        "audit-only": AUDIT_ONLY_POLICY,
        "audit": AUDIT_ONLY_POLICY,
    }
)


def get_policy(name: object = "strict") -> SamlPolicy:
    """Return a named immutable policy preset or validate an existing policy."""
    if isinstance(name, SamlPolicy):
        return name
    key = str(name).lower()
    try:
        return PYSAMLCAGE_POLICIES[key]
    except KeyError:
        raise SamlPolicyError("unknown SAML policy preset: " + str(name), field="policy") from None


def create_saml_policy(base: object = "strict", overrides: Optional[Mapping[str, Any]] = None) -> SamlPolicy:
    """Derive a validated immutable policy from a named preset."""
    preset = get_policy(base)
    if overrides is None:
        return preset
    if not isinstance(overrides, Mapping):
        _fail("policy overrides must be a mapping", "overrides")
    return preset.with_overrides(**dict(overrides))


def resolve_policy(value: object = None) -> SamlPolicy:
    """Resolve None, a preset name, a policy object, or a policy mapping."""
    if value is None:
        return STRICT_POLICY
    if isinstance(value, SamlPolicy):
        return value
    if isinstance(value, str):
        return get_policy(value)
    if isinstance(value, Mapping):
        base = value.get("name", "strict")
        if not isinstance(base, str):
            raise SamlPolicyError("policy mapping name must be a string", field="name")
        if base not in PYSAMLCAGE_POLICIES:
            base = "strict"
        patch = dict((key, item) for key, item in value.items() if key != "name")
        return create_saml_policy(base, patch)
    raise SamlPolicyError("policy must be a preset name, mapping, or SamlPolicy", field="policy")


__all__ = (
    "SamlPolicy",
    "STRICT_POLICY",
    "ENTERPRISE_POLICY",
    "AUDIT_ONLY_POLICY",
    "PYSAMLCAGE_POLICIES",
    "get_policy",
    "create_saml_policy",
    "resolve_policy",
)
