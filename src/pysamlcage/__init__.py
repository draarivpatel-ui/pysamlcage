"""pysamlcage: a zero-dependency SAML 2.0 XML security firewall."""
from __future__ import annotations

__version__ = "1.0.0"
PYSAMLCAGE_VERSION = __version__

from .errors import CODE, ERROR_CODES, PYSAMLCAGE_ERROR_CODES, SamlCageError, SamlPolicyError
from .firewall import audit_saml_response, is_safe_saml_response, validate_saml_response
from .models import RelayStateResult, SamlAuditResult, SamlFinding, SamlStats
from .policy import (
    AUDIT_ONLY_POLICY,
    ENTERPRISE_POLICY,
    PYSAMLCAGE_POLICIES,
    STRICT_POLICY,
    SamlPolicy,
    create_saml_policy,
    get_policy,
    resolve_policy,
)
from .relay import audit_relay_state, validate_relay_state
from .replay import ReplayGuard
from .terminal import neutralize_terminal, terminal_safe_data


class SamlCage:
    """Reusable policy-bound facade for SAML response validation."""

    def __init__(self, policy="strict", **overrides) -> None:
        base = resolve_policy(policy)
        self.policy = base.with_overrides(**overrides) if overrides else base

    def audit(self, input_data, **kwargs) -> SamlAuditResult:
        kwargs.setdefault("policy", self.policy)
        return audit_saml_response(input_data, **kwargs)

    def validate(self, input_data, **kwargs) -> SamlAuditResult:
        kwargs.setdefault("policy", self.policy)
        return validate_saml_response(input_data, **kwargs)

    def is_safe(self, input_data, **kwargs) -> bool:
        kwargs.setdefault("policy", self.policy)
        return is_safe_saml_response(input_data, **kwargs)

    @staticmethod
    def audit_relay_state(value, **kwargs) -> RelayStateResult:
        return audit_relay_state(value, **kwargs)


def create_saml_cage(policy="strict", **overrides) -> SamlCage:
    return SamlCage(policy, **overrides)


__all__ = (
    "__version__",
    "PYSAMLCAGE_VERSION",
    "PYSAMLCAGE_ERROR_CODES",
    "ERROR_CODES",
    "CODE",
    "SamlCageError",
    "SamlPolicyError",
    "SamlFinding",
    "SamlStats",
    "SamlAuditResult",
    "RelayStateResult",
    "SamlPolicy",
    "STRICT_POLICY",
    "ENTERPRISE_POLICY",
    "AUDIT_ONLY_POLICY",
    "PYSAMLCAGE_POLICIES",
    "get_policy",
    "create_saml_policy",
    "resolve_policy",
    "ReplayGuard",
    "audit_saml_response",
    "validate_saml_response",
    "is_safe_saml_response",
    "audit_relay_state",
    "validate_relay_state",
    "SamlCage",
    "create_saml_cage",
    "neutralize_terminal",
    "terminal_safe_data",
)
