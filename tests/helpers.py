"""Deterministic SAML fixtures and generated-test helpers."""
from __future__ import annotations

import html
from pathlib import Path

from pysamlcage import audit_saml_response

REPO_ROOT = Path(__file__).resolve().parents[1]

NOW = "2026-01-01T00:02:00Z"
ISSUER = "https://idp.example"
AUDIENCE = "https://sp.example/entity"
DESTINATION = "https://sp.example/acs"
REQUEST_ID = "_request123"
RESPONSE_ID = "_response123"
ASSERTION_ID = "_assertion123"
SUCCESS_STATUS = "urn:oasis:names:tc:SAML:2.0:status:Success"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

EXPECTATIONS = {
    "expected_issuer": ISSUER,
    "expected_audience": AUDIENCE,
    "expected_destination": DESTINATION,
    "expected_in_response_to": REQUEST_ID,
    "now": NOW,
}


def esc(value):
    return html.escape(str(value), quote=True)


def audit(xml, **kwargs):
    merged = dict(EXPECTATIONS)
    merged.update(kwargs)
    return audit_saml_response(xml, **merged)


def add_matrix_tests(cls, prefix, cases, runner):
    """Attach one independently counted unittest method per deterministic case."""
    for index, case in enumerate(cases):
        if not isinstance(case, tuple):
            case = (case,)
        name = "test_%s_%03d" % (prefix, index)

        def test_method(self, case=case, runner=runner):
            runner(self, *case)

        test_method.__name__ = name
        test_method.__qualname__ = cls.__name__ + "." + name
        setattr(cls, name, test_method)
    return cls


def signature_xml(
    reference_uri="#_assertion123",
    signature_algorithm=RSA_SHA256,
    digest_algorithm=DIGEST_SHA256,
    transform_algorithms=None,
    extra_reference="",
    key_info="",
    signed_info_extra="",
    signature_value="AA==",
):
    if transform_algorithms is None:
        transform_algorithms = (ENVELOPED, EXC_C14N)
    transforms = "".join('<ds:Transform Algorithm="%s"/>' % esc(item) for item in transform_algorithms)
    return (
        "<ds:Signature>"
        "<ds:SignedInfo>"
        '<ds:CanonicalizationMethod Algorithm="%s"/>' % esc(EXC_C14N)
        + '<ds:SignatureMethod Algorithm="%s"/>' % esc(signature_algorithm)
        + '<ds:Reference URI="%s">' % esc(reference_uri)
        + "<ds:Transforms>"
        + transforms
        + "</ds:Transforms>"
        + '<ds:DigestMethod Algorithm="%s"/>' % esc(digest_algorithm)
        + "<ds:DigestValue>AA==</ds:DigestValue>"
        + "</ds:Reference>"
        + extra_reference
        + signed_info_extra
        + "</ds:SignedInfo>"
        + "<ds:SignatureValue>"
        + esc(signature_value)
        + "</ds:SignatureValue>"
        + key_info
        + "</ds:Signature>"
    )


def subject_xml(
    nameid="user@example.com",
    recipient=DESTINATION,
    request_id=REQUEST_ID,
    not_on_or_after="2026-01-01T00:06:00Z",
    include_confirmation=True,
    nameid_count=1,
    extra_subject="",
):
    nameids = "".join("<saml:NameID>%s</saml:NameID>" % esc(nameid) for _ in range(nameid_count))
    confirmation = ""
    if include_confirmation:
        confirmation = (
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            '<saml:SubjectConfirmationData Recipient="%s" NotOnOrAfter="%s" InResponseTo="%s"/>'
            "</saml:SubjectConfirmation>"
        ) % (esc(recipient), esc(not_on_or_after), esc(request_id))
    return "<saml:Subject>" + nameids + confirmation + extra_subject + "</saml:Subject>"


def conditions_xml(
    audience=AUDIENCE,
    not_before="2026-01-01T00:00:00Z",
    not_on_or_after="2026-01-01T00:05:00Z",
    include=True,
    extra="",
):
    if not include:
        return ""
    return (
        '<saml:Conditions NotBefore="%s" NotOnOrAfter="%s">'
        "<saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>"
        "%s"
        "</saml:Conditions>"
    ) % (esc(not_before), esc(not_on_or_after), esc(audience), extra)


def assertion_xml(
    assertion_id=ASSERTION_ID,
    issuer=ISSUER,
    nameid="user@example.com",
    include_signature=True,
    signature_override=None,
    include_subject=True,
    include_conditions=True,
    issuer_count=1,
    extra_assertion="",
    subject_options=None,
    condition_options=None,
    extra_attributes="",
):
    subject_options = dict(subject_options or {})
    condition_options = dict(condition_options or {})
    issuers = "".join("<saml:Issuer>%s</saml:Issuer>" % esc(issuer) for _ in range(issuer_count))
    signature = signature_override if signature_override is not None else (signature_xml("#" + assertion_id) if include_signature else "")
    merged_subject_options = {"nameid": nameid}
    merged_subject_options.update(subject_options)
    subject = subject_xml(**merged_subject_options) if include_subject else ""
    conditions = conditions_xml(include=include_conditions, **condition_options)
    authn = (
        '<saml:AuthnStatement AuthnInstant="2026-01-01T00:01:00Z">'
        "<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>"
        "</saml:AuthnStatement>"
    )
    return (
        '<saml:Assertion ID="%s" Version="2.0" IssueInstant="2026-01-01T00:01:00Z"%s>'
        % (esc(assertion_id), extra_attributes)
        + issuers
        + signature
        + subject
        + conditions
        + authn
        + extra_assertion
        + "</saml:Assertion>"
    )


def response_xml(
    response_id=RESPONSE_ID,
    issuer=ISSUER,
    destination=DESTINATION,
    request_id=REQUEST_ID,
    assertion=None,
    assertions=None,
    response_signed=False,
    extra_response="",
    status_value=SUCCESS_STATUS,
    include_destination=True,
    include_in_response_to=True,
    extra_attributes="",
    assertion_options=None,
):
    if assertion is None and assertions is None:
        options = dict(assertion_options or {})
        if response_signed:
            options["include_signature"] = False
        assertion = assertion_xml(**options)
    assertion_parts = list(assertions) if assertions is not None else [assertion]
    destination_attr = ' Destination="%s"' % esc(destination) if include_destination else ""
    in_response_attr = ' InResponseTo="%s"' % esc(request_id) if include_in_response_to else ""
    response_signature = ""
    if response_signed:
        response_signature = signature_xml("#" + response_id)
    return (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="%s" Version="2.0" IssueInstant="2026-01-01T00:01:00Z"%s%s%s>'
        % (esc(response_id), destination_attr, in_response_attr, extra_attributes)
        + "<samlp:Issuer>"
        + esc(issuer)
        + "</samlp:Issuer>"
        + '<samlp:Status><samlp:StatusCode Value="'
        + esc(status_value)
        + '"/></samlp:Status>'
        + response_signature
        + "".join(assertion_parts)
        + extra_response
        + "</samlp:Response>"
    )


def valid_response(**kwargs):
    return response_xml(**kwargs)


def evil_assertion(assertion_id="_evil", nameid="admin@example.com", issuer=ISSUER):
    return (
        '<saml:Assertion ID="%s" Version="2.0" IssueInstant="2026-01-01T00:01:00Z">'
        "<saml:Issuer>%s</saml:Issuer>"
        "<saml:Subject><saml:NameID>%s</saml:NameID></saml:Subject>"
        "</saml:Assertion>"
    ) % (esc(assertion_id), esc(issuer), esc(nameid))


def inject_after_first_signature(xml, payload):
    needle = "</ds:Signature>"
    index = xml.index(needle) + len(needle)
    return xml[:index] + payload + xml[index:]


def inject_before_first_signature(xml, payload):
    needle = "<ds:Signature>"
    index = xml.index(needle)
    return xml[:index] + payload + xml[index:]


def nested_response_clone(assertion_xml_value):
    return (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_cloneResponse" Version="2.0" IssueInstant="2026-01-01T00:01:00Z">'
        "<samlp:Issuer>"
        + esc(ISSUER)
        + "</samlp:Issuer>"
        + '<samlp:Status><samlp:StatusCode Value="'
        + esc(SUCCESS_STATUS)
        + '"/></samlp:Status>'
        + assertion_xml_value
        + "</samlp:Response>"
    )


def xsw1_response_after_signature():
    base = valid_response(response_signed=True)
    clone = nested_response_clone(evil_assertion("_xsw1evil"))
    payload = "<samlp:Extensions>" + clone + "</samlp:Extensions>"
    return inject_after_first_signature(base, payload)


def xsw2_response_before_signature():
    base = valid_response(response_signed=True)
    clone = nested_response_clone(evil_assertion("_xsw2evil"))
    payload = "<samlp:Extensions>" + clone + "</samlp:Extensions>"
    return inject_before_first_signature(base, payload)


def xsw3_forged_before_assertion():
    signed = assertion_xml()
    return valid_response(assertions=[evil_assertion("_xsw3evil"), signed])


def xsw4_nested_inside_assertion():
    nested = assertion_xml(include_signature=False, assertion_id="_xsw4copy")
    return valid_response(assertion_options={"extra_assertion": nested})


def xsw5_original_at_end():
    signed_first = assertion_xml(assertion_id="_xsw5signed", nameid="attacker@example.com")
    unsigned_original = assertion_xml(assertion_id="_xsw5original", include_signature=False)
    return valid_response(assertions=[signed_first, unsigned_original])


def xsw6_original_after_signature():
    copy = assertion_xml(assertion_id="_xsw6copy", include_signature=False)
    return valid_response(assertion_options={"extra_assertion": copy})


def xsw7_extensions_wrapped():
    wrapped = "<samlp:Extensions>" + evil_assertion("_xsw7evil") + "</samlp:Extensions>"
    return valid_response(extra_response=wrapped)


def xsw8_object_wrapped():
    copy = assertion_xml(assertion_id="_xsw8copy", include_signature=False)
    object_xml = "<ds:Object>" + copy + "</ds:Object>"
    signature = signature_xml("#" + ASSERTION_ID)[:-len("</ds:Signature>")] + object_xml + "</ds:Signature>"
    return valid_response(assertion_options={"signature_override": signature})
