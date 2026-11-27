#!/usr/bin/env python3
"""Show deterministic detection of an assertion wrapping topology."""
from __future__ import annotations

from _common import EXPECTATIONS, VALID_RESPONSE
from pysamlcage import audit_saml_response

EVIL_ASSERTION = """<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0" IssueInstant="2026-01-01T00:01:00Z"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>admin@example.com</saml:NameID></saml:Subject></saml:Assertion>"""


def main() -> int:
    wrapped = VALID_RESPONSE.replace("</samlp:Response>", EVIL_ASSERTION + "</samlp:Response>")
    result = audit_saml_response(wrapped, **EXPECTATIONS)
    print("safe:", result.safe)
    print("finding_count:", result.finding_count)
    for finding in result.findings:
        print(finding.code, finding.path)
    return 0 if not result.safe and "PYSAMLCAGE_XSW_MULTIPLE_ASSERTIONS" in result.codes() else 1


if __name__ == "__main__":
    raise SystemExit(main())
