# Security policy

## Supported versions

The `1.0.x` line is the initial supported release line.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability report. Use the repository security advisory flow or contact the maintainers privately through the security contact listed on the repository profile.

Include:

- A minimal SAML XML or RelayState reproduction.
- The affected public API and policy preset.
- The expected and actual finding codes.
- Impact and whether authentication bypass, signature confusion, entity expansion, SSRF, replay, or sensitive-data disclosure is possible.

Do not include real identity-provider certificates, private keys, production assertions, user identifiers, or tenant secrets in a report. Redact them before submission.

## Security design commitments

- Zero runtime dependencies.
- No network access.
- No DTD or custom entity expansion.
- Bounded iterative parsing.
- Pre-copy memoryview validation.
- Streaming decompression byte and ratio caps.
- Signature topology validation before cryptographic verification.
- Redacted finding details.
- Immutable policy and result objects.

## Important boundary

`pysamlcage` is a pre-verification firewall, not a complete cryptographic SAML implementation. A production Service Provider must still use a reviewed XMLDSig verifier and correct identity-provider key management.
