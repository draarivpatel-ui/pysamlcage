from __future__ import annotations

import unittest

from helpers import (
    ASSERTION_ID,
    DIGEST_SHA256,
    ENVELOPED,
    EXC_C14N,
    RSA_SHA256,
    add_matrix_tests,
    assertion_xml,
    audit,
    evil_assertion,
    signature_xml,
    valid_response,
    xsw1_response_after_signature,
    xsw2_response_before_signature,
    xsw3_forged_before_assertion,
    xsw4_nested_inside_assertion,
    xsw5_original_at_end,
    xsw6_original_after_signature,
    xsw7_extensions_wrapped,
    xsw8_object_wrapped,
)
from pysamlcage import create_saml_policy


def with_signature(signature, extra_assertion="", extra_response=""):
    return valid_response(
        assertion_options={"signature_override": signature, "extra_assertion": extra_assertion},
        extra_response=extra_response,
    )


def expect_xml_code(testcase, xml, code, **kwargs):
    result = audit(xml, **kwargs)
    testcase.assertFalse(result.safe)
    testcase.assertIn(code, result.codes(), result.to_dict())


def reference_block(uri=ASSERTION_ID):
    if not uri.startswith("#"):
        uri = "#" + uri
    return (
        '<ds:Reference URI="%s"><ds:Transforms>'
        '<ds:Transform Algorithm="%s"/><ds:Transform Algorithm="%s"/>'
        '</ds:Transforms><ds:DigestMethod Algorithm="%s"/>'
        "<ds:DigestValue>AA==</ds:DigestValue></ds:Reference>"
    ) % (uri, ENVELOPED, EXC_C14N, DIGEST_SHA256)


def duplicate_assertion_xml(attribute_name, value):
    return (
        '<saml:Assertion %s="%s" Version="2.0" IssueInstant="2026-01-01T00:01:00Z">'
        "<saml:Issuer>https://idp.example</saml:Issuer>"
        "<saml:Subject><saml:NameID>admin@example.com</saml:NameID></saml:Subject>"
        "</saml:Assertion>"
    ) % (attribute_name, value)


def signature_with_algorithm(uri):
    return signature_xml(signature_algorithm=uri)


def signature_with_digest(uri):
    return signature_xml(digest_algorithm=uri)


def signature_with_transform(uri):
    return signature_xml(transform_algorithms=(ENVELOPED, uri))


xsw_factories = (
    ("xsw1", xsw1_response_after_signature),
    ("xsw2", xsw2_response_before_signature),
    ("xsw3", xsw3_forged_before_assertion),
    ("xsw4", xsw4_nested_inside_assertion),
    ("xsw5", xsw5_original_at_end),
    ("xsw6", xsw6_original_after_signature),
    ("xsw7", xsw7_extensions_wrapped),
    ("xsw8", xsw8_object_wrapped),
)


def xsw_variant(testcase, label, factory):
    result = audit(factory())
    testcase.assertFalse(result.safe, label)
    testcase.assertTrue(
        any(code.startswith("PYSAMLCAGE_XSW") for code in result.codes()),
        (label, result.to_dict()),
    )


duplicate_cases = []
for attribute_name in ("ID", "Id", "id", "xml:id"):
    duplicate_cases.append(("exact-" + attribute_name, valid_response(assertions=[assertion_xml(), duplicate_assertion_xml(attribute_name, ASSERTION_ID)]), "PYSAMLCAGE_XSW_DUPLICATE_ID"))
    duplicate_cases.append(("folded-" + attribute_name, valid_response(assertions=[assertion_xml(), duplicate_assertion_xml(attribute_name, ASSERTION_ID.upper())]), "PYSAMLCAGE_XSW_DUPLICATE_ID_CASEFOLD"))
for attribute_name in ("Id", "id", "xml:id"):
    duplicate_cases.append(
        (
            "same-element-" + attribute_name,
            valid_response(assertion_options={"extra_attributes": ' %s="_alternate"' % attribute_name}),
            "PYSAMLCAGE_XSW_DUPLICATE_ID",
        )
    )
duplicate_cases.extend(
    [
        ("response-advice", valid_response(extra_response='<saml:Advice ID="' + ASSERTION_ID + '"/>'), "PYSAMLCAGE_XSW_DUPLICATE_ID"),
        ("response-extension", valid_response(extra_response='<samlp:Extensions><saml:Advice Id="' + ASSERTION_ID + '"/></samlp:Extensions>'), "PYSAMLCAGE_XSW_DUPLICATE_ID"),
        ("nested-object", valid_response(extra_response='<ds:Object><saml:Advice id="' + ASSERTION_ID + '"/></ds:Object>'), "PYSAMLCAGE_XSW_DUPLICATE_ID"),
        ("folded-response", valid_response(extra_response='<saml:Advice ID="' + ASSERTION_ID.upper() + '"/>'), "PYSAMLCAGE_XSW_DUPLICATE_ID_CASEFOLD"),
        ("xml-id-response", valid_response(extra_response='<saml:Advice xml:id="' + ASSERTION_ID + '"/>'), "PYSAMLCAGE_XSW_DUPLICATE_ID"),
    ]
)


def duplicate_id_case(testcase, label, xml, code):
    del label
    expect_xml_code(testcase, xml, code)


reference_cases = [
    ("empty-uri", signature_xml(""), "PYSAMLCAGE_XSW_REFERENCE_EMPTY"),
    ("fragment-only", signature_xml("#"), "PYSAMLCAGE_XSW_REFERENCE_EMPTY"),
    ("external-https", signature_xml("https://evil.example/x#%s" % ASSERTION_ID), "PYSAMLCAGE_XSW_REFERENCE_EXTERNAL"),
    ("external-http", signature_xml("http://evil.example/x#%s" % ASSERTION_ID), "PYSAMLCAGE_XSW_REFERENCE_EXTERNAL"),
    ("protocol-relative", signature_xml("//evil.example/x"), "PYSAMLCAGE_XSW_REFERENCE_EXTERNAL"),
    ("missing-target", signature_xml("#_missing"), "PYSAMLCAGE_XSW_REFERENCE_NOT_FOUND"),
    ("case-mismatch", signature_xml("#" + ASSERTION_ID.upper()), "PYSAMLCAGE_XSW_REFERENCE_NOT_FOUND"),
    ("leading-space", signature_xml(" #" + ASSERTION_ID), "PYSAMLCAGE_XSW_REFERENCE_EXTERNAL"),
    ("trailing-space", signature_xml("#" + ASSERTION_ID + " "), "PYSAMLCAGE_XSW_REFERENCE_NOT_FOUND"),
    ("no-uri", signature_xml("#" + ASSERTION_ID).replace(' URI="#' + ASSERTION_ID + '"', "", 1), "PYSAMLCAGE_XSW_REFERENCE_MISSING"),
    ("multi-reference", signature_xml("#" + ASSERTION_ID, extra_reference=reference_block()), "PYSAMLCAGE_XSW_MULTIPLE_REFERENCES"),
    ("three-reference", signature_xml("#" + ASSERTION_ID, extra_reference=reference_block() + reference_block("_other")), "PYSAMLCAGE_XSW_MULTIPLE_REFERENCES"),
]
reference_cases.extend(
    [
        (
            "invalid-target-advice",
            signature_xml("#_adviceTarget"),
            "PYSAMLCAGE_XSW_REFERENCE_TARGET_INVALID",
            '<saml:Advice ID="_adviceTarget"/>',
            "",
        ),
        (
            "not-enclosing-signature-sibling",
            signature_xml("#" + ASSERTION_ID),
            "PYSAMLCAGE_XSW_REFERENCE_NOT_ENCLOSING",
            "",
            "response-level",
        ),
        (
            "duplicate-reference-target",
            signature_xml("#" + ASSERTION_ID),
            "PYSAMLCAGE_XSW_DUPLICATE_ID",
            assertion_xml(include_signature=False),
            "",
        ),
    ]
)


def reference_attack(testcase, label, signature, code, extra_assertion="", mode=""):
    del label
    if mode == "response-level":
        xml = valid_response(
            assertion_options={"include_signature": False},
            extra_response=signature,
        )
    else:
        xml = with_signature(signature, extra_assertion=extra_assertion)
    expect_xml_code(testcase, xml, code)


weak_signature_uris = [
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
    "http://www.w3.org/2001/04/xmldsig-more#md5",
    "http://www.w3.org/2001/04/xmldsig-more#hmac-md5",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
    "http://www.w3.org/2000/09/xmldsig#sha1",
    "http://www.w3.org/2000/09/xmldsig#RSA-SHA1",
]
accepted_signature_uris = [
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
]
denied_signature_uris = [
    "https://evil.example/rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#RSA-SHA256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
    "http://www.w3.org/2001/04/xmldsig-more#ed25519",
    "urn:example:rsa-sha256",
    "rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224",
    "",
]


def signature_algorithm_attack(testcase, uri):
    expect_xml_code(testcase, with_signature(signature_with_algorithm(uri)), "PYSAMLCAGE_SIGNATURE_ALGORITHM_WEAK")


def signature_algorithm_denied(testcase, uri):
    expect_xml_code(testcase, with_signature(signature_with_algorithm(uri)), "PYSAMLCAGE_SIGNATURE_ALGORITHM_DENIED")


def signature_algorithm_allowed(testcase, uri):
    result = audit(with_signature(signature_with_algorithm(uri)))
    testcase.assertTrue(result.safe, result.to_dict())


weak_digest_uris = [
    "http://www.w3.org/2000/09/xmldsig#sha1",
    "http://www.w3.org/2001/04/xmlenc#md5",
    "http://www.w3.org/2001/04/xmldsig-more#md5",
    "http://www.w3.org/2001/04/xmlenc#sha1",
    "http://www.w3.org/2000/09/xmldsig#SHA1",
    "http://www.w3.org/2001/04/xmldsig-more#hmac-sha1",
]
accepted_digest_uris = [
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmlenc#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
]
denied_digest_uris = [
    "https://evil.example/sha256",
    "http://www.w3.org/2001/04/xmlenc#SHA256",
    "http://www.w3.org/2001/04/xmlenc#sha224",
    "urn:example:sha256",
    "sha256",
    "",
]


def digest_algorithm_attack(testcase, uri):
    expect_xml_code(testcase, with_signature(signature_with_digest(uri)), "PYSAMLCAGE_DIGEST_ALGORITHM_WEAK")


def digest_algorithm_denied(testcase, uri):
    expect_xml_code(testcase, with_signature(signature_with_digest(uri)), "PYSAMLCAGE_DIGEST_ALGORITHM_DENIED")


def digest_algorithm_allowed(testcase, uri):
    result = audit(with_signature(signature_with_digest(uri)))
    testcase.assertTrue(result.safe, result.to_dict())


dangerous_transforms = [
    "http://www.w3.org/TR/1999/REC-xslt-19991116",
    "http://www.w3.org/tr/1999/rec-xslt-19991116",
    "https://evil.example/xslt",
    "http://www.w3.org/2002/06/xmldsig-filter2",
    "http://www.w3.org/TR/1999/REC-xpath-19991116",
    "https://evil.example/xpath",
    "http://www.w3.org/2002/06/xmldsig-xpath",
    "XSLT",
    "xpath",
    "http://www.w3.org/TR/1999/REC-XSLT-19991116",
]
allowed_transforms = [
    EXC_C14N,
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/2006/12/xml-c14n11",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
]
denied_transforms = [
    "https://evil.example/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#withcomments",
    "http://www.w3.org/tr/2001/rec-xml-c14n-20010315",
    "urn:example:c14n",
    "xml-exc-c14n",
    "",
    "http://www.w3.org/2006/12/xml-c14n11#WithComments",
    "https://evil.example/enveloped-signature",
]


def transform_attack(testcase, uri):
    expect_xml_code(testcase, with_signature(signature_with_transform(uri)), "PYSAMLCAGE_XSW_DANGEROUS_TRANSFORM")


def transform_denied(testcase, uri):
    expect_xml_code(testcase, with_signature(signature_with_transform(uri)), "PYSAMLCAGE_XSW_TRANSFORM_DENIED")


def transform_allowed(testcase, uri):
    result = audit(with_signature(signature_with_transform(uri)))
    testcase.assertTrue(result.safe, result.to_dict())


retrieval_cases = [
    "https://evil.example/key",
    "http://evil.example/key",
    "//evil.example/key",
    "ftp://evil.example/key",
    "",
    "#local-key",
    "relative-key",
    "https://169.254.169.254/latest/meta-data",
    "https://evil.example/%2e%2e/key",
    "file:///etc/passwd",
]


def retrieval_case(testcase, uri):
    key_info = '<ds:KeyInfo><ds:RetrievalMethod URI="%s"/></ds:KeyInfo>' % uri.replace("&", "&amp;").replace('"', "&quot;")
    xml = with_signature(signature_xml(key_info=key_info))
    expect_xml_code(testcase, xml, "PYSAMLCAGE_RETRIEVAL_METHOD_SSRF")


structural_cases = []


def structural_attack(testcase, xml, code):
    expect_xml_code(testcase, xml, code)


class XswMatrixTests(unittest.TestCase):
    def test_multiple_assertions_can_be_explicitly_allowed_but_unsigned_is_still_rejected(self):
        policy = create_saml_policy("strict", {"allow_multiple_assertions": True})
        result = audit(xsw3_forged_before_assertion(), policy=policy)
        self.assertFalse(result.safe)
        self.assertNotIn("PYSAMLCAGE_XSW_MULTIPLE_ASSERTIONS", result.codes())
        self.assertIn("PYSAMLCAGE_XSW_UNSIGNED_ASSERTION", result.codes())

    def test_signature_missing_signedinfo(self):
        xml = with_signature("<ds:Signature><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>")
        expect_xml_code(self, xml, "PYSAMLCAGE_XSW_SIGNEDINFO_INVALID")

    def test_signature_multiple_signedinfo(self):
        signature = signature_xml()
        block = signature[signature.index("<ds:SignedInfo>") : signature.index("</ds:SignedInfo>") + len("</ds:SignedInfo>")]
        mutated = signature.replace("</ds:SignedInfo>", "</ds:SignedInfo>" + block, 1)
        xml = with_signature(mutated)
        expect_xml_code(self, xml, "PYSAMLCAGE_XSW_SIGNEDINFO_INVALID")

    def test_signature_wrong_namespace(self):
        signature = signature_xml().replace("<ds:Signature>", '<ds:Signature xmlns:ds="urn:evil:signature">', 1)
        xml = with_signature(signature)
        expect_xml_code(self, xml, "PYSAMLCAGE_SIGNATURE_AMBIGUITY")

    def test_two_signatures_are_ambiguous(self):
        xml = with_signature(signature_xml() + signature_xml())
        expect_xml_code(self, xml, "PYSAMLCAGE_XSW_MULTIPLE_SIGNATURES")
        result = audit(xml)
        self.assertIn("PYSAMLCAGE_SIGNATURE_AMBIGUITY", result.codes())

    def test_response_level_signature_referencing_assertion_is_non_enclosing(self):
        xml = valid_response(assertion_options={"include_signature": False}, extra_response=signature_xml("#" + ASSERTION_ID))
        expect_xml_code(self, xml, "PYSAMLCAGE_XSW_REFERENCE_NOT_ENCLOSING")

    def test_missing_signature_is_rejected_when_required(self):
        xml = valid_response(assertion_options={"include_signature": False})
        expect_xml_code(self, xml, "PYSAMLCAGE_SIGNATURE_MISSING")

    def test_audit_only_reports_unsigned_assertion_without_requiring_signature(self):
        xml = xsw3_forged_before_assertion()
        result = audit(xml, policy="audit-only")
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XSW_MULTIPLE_ASSERTIONS", result.codes())


add_matrix_tests(XswMatrixTests, "xsw_variant", xsw_factories, xsw_variant)
add_matrix_tests(XswMatrixTests, "duplicate_id", duplicate_cases, duplicate_id_case)
add_matrix_tests(XswMatrixTests, "reference", reference_cases, reference_attack)
add_matrix_tests(XswMatrixTests, "sigalg_weak", weak_signature_uris, signature_algorithm_attack)
add_matrix_tests(XswMatrixTests, "sigalg_allowed", accepted_signature_uris, signature_algorithm_allowed)
add_matrix_tests(XswMatrixTests, "sigalg_denied", denied_signature_uris, signature_algorithm_denied)
add_matrix_tests(XswMatrixTests, "digest_weak", weak_digest_uris, digest_algorithm_attack)
add_matrix_tests(XswMatrixTests, "digest_allowed", accepted_digest_uris, digest_algorithm_allowed)
add_matrix_tests(XswMatrixTests, "digest_denied", denied_digest_uris, digest_algorithm_denied)
add_matrix_tests(XswMatrixTests, "transform_dangerous", dangerous_transforms, transform_attack)
add_matrix_tests(XswMatrixTests, "transform_allowed", allowed_transforms, transform_allowed)
add_matrix_tests(XswMatrixTests, "transform_denied", denied_transforms, transform_denied)
add_matrix_tests(XswMatrixTests, "retrieval", retrieval_cases, retrieval_case)

if __name__ == "__main__":
    unittest.main()
