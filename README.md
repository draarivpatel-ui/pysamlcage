# pysamlcage

`pysamlcage` is a zero-dependency Python 3.9+ SAML 2.0 XML security firewall for Service Provider integrations. It audits untrusted SAML responses before signature verification, assertion selection, or identity consumption.

The library is a structural and policy firewall. It does not replace a trusted XMLDSig cryptographic verifier. It exists because many enterprise SAML failures happen before cryptography has a chance to help: XML parsers expand hostile entities, wrapping attacks confuse which assertion was signed, identity text is truncated at comments, and replay or audience policy is applied too late.

## Threat model

`pysamlcage` is designed to reject or report:

- XML Signature Wrapping topologies XSW 1 through XSW 8, including cloned assertions, duplicate or schema-invalid identifiers, decoy references, missing enveloped-signature transforms, non-enclosing references, multiple signatures, multiple references, and assertions hidden in `Extensions`, `Advice`, `Object`, or `Signature` elements.
- Namespace smuggling through prefix redefinition, mismatched SAML assertion or protocol namespaces, and incorrect XMLDSig namespaces. Encrypted assertions, encrypted identifiers, and encrypted attributes fail closed because this package does not inspect encrypted plaintext.
- Weak or deprecated XMLDSig algorithms such as MD5, SHA-1, RSA-SHA1, HMAC algorithms, XSLT transforms, and arbitrary XPath transforms.
- External XMLDSig `RetrievalMethod` resolution that can become server-side request forgery.
- XML external entity and DTD attacks covered by CWE-611 and CWE-776, including custom entities, parameter entities, external identifiers, XInclude, stylesheet processing instructions, deep nesting, oversized documents, and compressed deflate bombs.
- Comment-truncation NameID injection associated with CVE-2017-11427, CDATA identity splitting, multiple identity elements, issuer mismatch, invisible Unicode formatting, bidirectional override characters, and whitespace confusion.
- Authentication bypass and confused-deputy risks covered by CWE-287, CWE-347, and CWE-294 through strict status, issuer, audience, destination, recipient, `InResponseTo`, time window, assertion lifetime, and replay checks.
- RelayState open redirects, executable schemes, protocol-relative network paths, CRLF injection, backslash browser confusion, invisible characters, and oversized values.

## Quick start

```python
from pysamlcage import ReplayGuard, audit_saml_response

replay_guard = ReplayGuard(ttl_seconds=300, max_entries=10000)
result = audit_saml_response(
    saml_response_xml_or_base64,
    expected_issuer="https://idp.example",
    expected_audience="https://sp.example/entity",
    expected_destination="https://sp.example/acs",
    expected_in_response_to="_request123",
    replay_guard=replay_guard,
)

if not result.safe:
    for finding in result.findings:
        print(finding.code, finding.path)
```

Use `validate_saml_response` when fail-closed exception behavior is preferred:

```python
from pysamlcage import SamlCageError, validate_saml_response

try:
    validate_saml_response(encoded_response, base64_input=True)
except SamlCageError as error:
    print(error.code, error.path)
```

Use `is_safe_saml_response` for a boolean gate. Use `audit_relay_state` for RelayState values before storing or reflecting them.

## Input modes

The audit API accepts:

- Unicode XML strings.
- UTF-8 `bytes`, `bytearray`, and one-dimensional contiguous single-byte `memoryview` values.
- Base64 encoded SAMLResponse values. Auto-detection is available, and `base64_input=True` makes the mode explicit.
- HTTP Redirect binding values with `redirect_binding=True`. These are strict Base64 values containing raw DEFLATE data. Decompression is streaming, byte capped, ratio capped, and rejects trailing or truncated streams.

Memoryview input is inspected before copying. Byte length, format, item size, dimensions, contiguity, strides, and suboffsets must describe a safe one-dimensional byte view.

## Policies

Three immutable presets are provided:

- `STRICT_POLICY` or `"strict"` requires signed, bounded, audience-restricted, recipient-checked assertions.
- `ENTERPRISE_POLICY` or `"enterprise"` keeps the same active attack defenses while allowing destination and audience expectations to be supplied only when the deployment uses them.
- `AUDIT_ONLY_POLICY` or `"audit-only"` relaxes presence requirements but still reports active XML, wrapping, algorithm, identity, and injection attacks.

Policies are tuple-backed immutable objects. `object.__setattr__` cannot weaken them. Use `create_saml_policy` or `with_overrides` to derive a validated replacement. Mutable caller-owned collections are copied into immutable tuples during construction.

```python
from pysamlcage import create_saml_policy

policy = create_saml_policy("enterprise", {
    "clock_skew_seconds": 60,
    "max_assertion_lifetime_seconds": 300,
})
```

`max_findings=0` is supported for fail-closed deployments that do not want finding details retained. The result still counts violations and `validate_saml_response` still raises.

## What the firewall checks

### XML parser boundary

The internal parser is iterative and namespace aware. It does not use XML entity expansion or a DTD-aware standard-library parser for untrusted input. It rejects document type declarations, entity declarations, external identifiers, XInclude, processing instructions other than the XML declaration, malformed UTF-8, illegal XML characters, duplicate attributes, excessive depth, excessive elements, excessive attributes, oversized text, and byte bombs.

### Signature topology

The firewall indexes every `ID`, `Id`, `id`, and `xml:id` variant before looking at signatures. It detects exact and case-folded duplicate identifiers. Each `ds:Signature` must have unambiguous `SignedInfo` and reference topology. Empty, missing, external, nonexistent, duplicate, non-enclosing, or non-SAML reference targets are rejected. XSLT and arbitrary XPath transforms are rejected. SHA-1 and MD5 family signature and digest algorithms are rejected by strict and enterprise policies.

This topology audit is intentionally performed before cryptographic signature verification. It tells the downstream verifier exactly which enclosing Response or Assertion may be verified and consumed.

### Identity confusion defense

Comments and CDATA sections inside `NameID`, `Issuer`, `Audience`, `AttributeValue`, `StatusCode`, and `AuthnContextClassRef` are findings. Multiple `NameID` or repeated issuer elements, missing issuers, response/assertion issuer mismatches, bidirectional controls, Unicode format characters, and whitespace confusion are findings.

### Assertion and replay policy

The validator checks success status, destination, audience, recipient, `InResponseTo`, `NotBefore`, `NotOnOrAfter`, clock skew, maximum assertion lifetime, and SubjectConfirmationData presence according to the selected policy. `ReplayGuard` provides a bounded TTL cache with deterministic oldest-entry eviction.

### RelayState

`audit_relay_state` accepts empty values, URL-safe opaque tokens, and clearly same-origin relative paths. It rejects absolute schemes, protocol-relative values, backslash network-path confusion, CRLF, controls, Unicode format characters, and overlong input, including repeatedly percent-encoded forms.

## CLI

```sh
pysamlcage audit response.xml --issuer https://idp.example --audience https://sp.example/entity --destination https://sp.example/acs
pysamlcage audit response.b64 --base64 --json
pysamlcage inspect response.xml --json
pysamlcage audit-relay-state /account/home --json
python -m pysamlcage --version
```

When the file argument is omitted, stdin is read with a strict byte cap and strict UTF-8 decoding. At most one trailing newline is removed. Hostile leading or trailing whitespace is never hidden by a broad strip operation. CLI output neutralizes ANSI controls, C0 and C1 controls, Unicode format characters, U+2028, and U+2029.

Exit codes are:

- `0` for safe input or successful inspection.
- `1` for security findings or unavailable structure during inspection.
- `2` for CLI usage, input, or operational errors.

## Finding codes

All public findings and exceptions use stable `PYSAMLCAGE_*` codes. Important families include:

- `PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN`
- `PYSAMLCAGE_XML_ENTITY_FORBIDDEN`
- `PYSAMLCAGE_XML_EXTERNAL_ID_FORBIDDEN`
- `PYSAMLCAGE_XML_XINCLUDE_FORBIDDEN`
- `PYSAMLCAGE_BIDI_CONTROL_FORBIDDEN`
- `PYSAMLCAGE_XSW_DUPLICATE_ID`
- `PYSAMLCAGE_XSW_DUPLICATE_ID_CASEFOLD`
- `PYSAMLCAGE_XSW_MULTIPLE_ASSERTIONS`
- `PYSAMLCAGE_XSW_FORBIDDEN_ASSERTION_LOCATION`
- `PYSAMLCAGE_XSW_UNSIGNED_ASSERTION`
- `PYSAMLCAGE_XSW_REFERENCE_NOT_ENCLOSING`
- `PYSAMLCAGE_XSW_REFERENCE_EXTERNAL`
- `PYSAMLCAGE_XSW_DANGEROUS_TRANSFORM`
- `PYSAMLCAGE_SIGNATURE_ALGORITHM_WEAK`
- `PYSAMLCAGE_DIGEST_ALGORITHM_WEAK`
- `PYSAMLCAGE_RETRIEVAL_METHOD_SSRF`
- `PYSAMLCAGE_COMMENT_IDENTITY_INJECTION`
- `PYSAMLCAGE_CDATA_IDENTITY_INJECTION`
- `PYSAMLCAGE_ISSUER_MISMATCH`
- `PYSAMLCAGE_DESTINATION_MISMATCH`
- `PYSAMLCAGE_AUDIENCE_MISMATCH`
- `PYSAMLCAGE_RECIPIENT_MISMATCH`
- `PYSAMLCAGE_IN_RESPONSE_TO_MISMATCH`
- `PYSAMLCAGE_ASSERTION_EXPIRED`
- `PYSAMLCAGE_ASSERTION_IMMORTAL`
- `PYSAMLCAGE_REPLAY_DETECTED`
- `PYSAMLCAGE_RELAY_STATE_SCHEME`
- `PYSAMLCAGE_RELAY_STATE_PROTOCOL_RELATIVE`

## Security boundary and honest limitations

`pysamlcage` does not perform XMLDSig cryptographic verification, certificate chain validation, key rollover, or IdP metadata trust resolution. Those operations require a reviewed cryptographic SAML implementation. The correct deployment order is:

1. Decode the transport value with `pysamlcage` input bounds.
2. Reject hostile XML, XSW topology, weak algorithms, and identity confusion.
3. Verify the surviving unique reference cryptographically with the trusted SAML verifier.
4. Enforce issuer, audience, destination, recipient, time, `InResponseTo`, and replay policy again in the SP security layer.

The package never includes raw XML, secrets, assertion text, keys, or identity values in findings. Sensitive strings are represented by length and a truncated SHA-256 fingerprint.

## Examples

Run the examples from a source checkout:

```sh
PYTHONPATH=src python3 examples/audit_response.py
PYTHONPATH=src python3 examples/detect_xsw.py
PYTHONPATH=src python3 examples/replay_guard.py
```

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py dist
```

The project uses the `src` layout, has zero runtime dependencies, supports Python 3.9 through 3.13, includes `py.typed`, and verifies both wheel and source distributions in CI.

## Publication status

This repository is prepared for trusted PyPI publication through OpenID Connect. Publishing is triggered only by a published GitHub release and never by manual workflow dispatch.

## License

MIT
