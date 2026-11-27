# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pysamlcage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pysamlcage version or commit.
- The Python version and operating system.
- A minimal SAML XML or RelayState reproduction.
- The affected public API and policy preset.
- The expected and actual finding codes.
- Whether authentication bypass, signature confusion, entity expansion, SSRF, replay or sensitive-data disclosure is possible.

Do not include real identity-provider certificates, private keys, production assertions, user identifiers or tenant secrets in a report. Redact them before submission.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- XML Signature Wrapping topologies XSW 1 through XSW 8, including cloned assertions, duplicate identifiers, decoy references and assertions hidden in unexpected elements.
- Namespace smuggling, incorrect XMLDSig namespaces, encrypted-content fail-open behavior and signature topology confusion.
- DTD, entity expansion, external entity or compression-ratio bypasses.
- NameID comment injection, identity truncation, audience or recipient confusion, replay and RelayState validation bypasses.
- Crashes, unbounded memory use or uncaught exceptions caused by hostile XML input.

Out of scope:

- Cryptographic XMLDSig verification after input passes the firewall.
- Identity-provider key management and certificate chain validation.
- Service Provider application logic that ignores firewall findings.
- SAML features explicitly documented as unsupported, including decryption of encrypted assertions.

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

pysamlcage is a pre-verification firewall, not a complete cryptographic SAML implementation. A production Service Provider must still use a reviewed XMLDSig verifier and correct identity-provider key management.
