#!/usr/bin/env python3
"""Demonstrate bounded assertion replay detection."""
from __future__ import annotations

from _common import EXPECTATIONS, VALID_RESPONSE
from pysamlcage import ReplayGuard, audit_saml_response


def main() -> int:
    guard = ReplayGuard(ttl_seconds=300, max_entries=100)
    first = audit_saml_response(VALID_RESPONSE, replay_guard=guard, **EXPECTATIONS)
    second = audit_saml_response(VALID_RESPONSE, replay_guard=guard, **EXPECTATIONS)
    print("first_safe:", first.safe)
    print("second_safe:", second.safe)
    print("replay_detected:", "PYSAMLCAGE_REPLAY_DETECTED" in second.codes())
    return 0 if first.safe and not second.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())
