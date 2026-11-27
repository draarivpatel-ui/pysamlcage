#!/usr/bin/env python3
"""Audit a structurally safe SAML response envelope."""
from __future__ import annotations

from _common import EXPECTATIONS, VALID_RESPONSE
from pysamlcage import audit_saml_response


def main() -> int:
    result = audit_saml_response(VALID_RESPONSE, **EXPECTATIONS)
    print("safe:", result.safe)
    print("assertions:", result.stats.assertions)
    print("signatures:", result.stats.signatures)
    if not result.safe:
        for finding in result.findings:
            print(finding.code, finding.path)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
