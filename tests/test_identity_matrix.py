from __future__ import annotations

import unittest

from helpers import (
    SUCCESS_STATUS,
    add_matrix_tests,
    audit,
    valid_response,
)


def mutate_nameid(payload):
    return valid_response().replace("user@example.com", payload, 1)


def expect_code(testcase, xml, code):
    result = audit(xml)
    testcase.assertFalse(result.safe)
    testcase.assertIn(code, result.codes(), result.to_dict())


comment_payloads = [
    "admin@example.com<!-- -->.evil.example",
    "admin@example.com<!--truncation-->.evil.example",
    "<!--prefix-->admin@example.com",
    "admin@example.com<!--suffix-->",
    "admin<!--a-->@example.com",
    "admin@<!--a-->example.com",
    "admin@example<!--a-->.com",
    "admin@example.com<!-- one --><!-- two -->.evil.example",
    "admin@example.com<!---->evil.example",
    "admin@example.com<!--\n-->.evil.example",
]


def comment_in_nameid(testcase, payload):
    expect_code(testcase, mutate_nameid(payload), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION")


cdata_payloads = [
    "admin@example.com<![CDATA[.evil.example]]>",
    "<![CDATA[admin@example.com]]>",
    "admin<![CDATA[@]]>example.com",
    "admin@<![CDATA[evil.]]>example.com",
    "admin@example<![CDATA[]]>.com",
    "admin@example.com<![CDATA[ ]]>",
    "<![CDATA[admin]]><![CDATA[@example.com]]>",
    "admin@example.com<![CDATA[\n]]>",
]


def cdata_in_nameid(testcase, payload):
    expect_code(testcase, mutate_nameid(payload), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION")


def response_issuer_mutation(replacement):
    return valid_response().replace(
        "<samlp:Issuer>https://idp.example</samlp:Issuer>",
        "<samlp:Issuer>" + replacement + "</samlp:Issuer>",
        1,
    )


def assertion_issuer_mutation(replacement):
    return valid_response().replace(
        "<saml:Issuer>https://idp.example</saml:Issuer>",
        "<saml:Issuer>" + replacement + "</saml:Issuer>",
        1,
    )


def audience_mutation(replacement):
    return valid_response().replace(
        "<saml:Audience>https://sp.example/entity</saml:Audience>",
        "<saml:Audience>" + replacement + "</saml:Audience>",
        1,
    )


def authn_context_mutation(replacement):
    return valid_response().replace(
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
        replacement,
        1,
    )


def statuscode_mutation(inner):
    return valid_response().replace(
        '<samlp:StatusCode Value="' + SUCCESS_STATUS + '"/>',
        '<samlp:StatusCode Value="' + SUCCESS_STATUS + '">' + inner + "</samlp:StatusCode>",
        1,
    )


def attribute_value_xml(inner):
    return (
        "<saml:AttributeStatement><saml:Attribute Name=\"role\">"
        "<saml:AttributeValue>" + inner + "</saml:AttributeValue>"
        "</saml:Attribute></saml:AttributeStatement>"
    )


sensitive_cases = [
    ("response-issuer-comment", response_issuer_mutation("https://idp.example<!-- -->.evil"), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION"),
    ("response-issuer-cdata", response_issuer_mutation("https://idp.example<![CDATA[.evil]]>"), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION"),
    ("assertion-issuer-comment", assertion_issuer_mutation("https://idp.example<!-- -->.evil"), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION"),
    ("assertion-issuer-cdata", assertion_issuer_mutation("https://idp.example<![CDATA[.evil]]>"), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION"),
    ("audience-comment", audience_mutation("https://sp.example/entity<!-- -->.evil"), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION"),
    ("audience-cdata", audience_mutation("https://sp.example/entity<![CDATA[.evil]]>"), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION"),
    ("authn-context-comment", authn_context_mutation("urn:ok<!-- -->.evil"), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION"),
    ("authn-context-cdata", authn_context_mutation("urn:ok<![CDATA[.evil]]>"), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION"),
    ("statuscode-comment", statuscode_mutation("<!-- -->"), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION"),
    ("statuscode-cdata", statuscode_mutation("<![CDATA[x]]>"), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION"),
    ("attribute-comment", valid_response(assertion_options={"extra_assertion": attribute_value_xml("admin<!-- -->.evil")}), "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION"),
    ("attribute-cdata", valid_response(assertion_options={"extra_assertion": attribute_value_xml("admin<![CDATA[.evil]]>")}), "PYSAMLCAGE_CDATA_IDENTITY_INJECTION"),
]


def sensitive_injection(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


whitespace_payloads = [
    " user@example.com",
    "user@example.com ",
    " user@example.com ",
    "user @example.com",
    "user@example.com\n",
    "user@example.com\t",
    "user@example.com\r",
    "user\u00a0@example.com",
    "user@example.com\u00a0",
    "user  @example.com",
]


def whitespace_nameid(testcase, payload):
    expect_code(testcase, mutate_nameid(payload), "PYSAMLCAGE_IDENTITY_WHITESPACE_CONFUSION")


def whitespace_issuer(testcase, payload):
    expect_code(testcase, assertion_issuer_mutation(payload), "PYSAMLCAGE_IDENTITY_WHITESPACE_CONFUSION")


unicode_characters = [
    "\u200b",
    "\u200c",
    "\u200d",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2060",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
    "\ufeff",
]


def unicode_nameid(testcase, character):
    expect_code(testcase, mutate_nameid("user" + character + "@example.com"), "PYSAMLCAGE_IDENTITY_UNICODE_CONFUSION")


def unicode_issuer(testcase, character):
    expect_code(testcase, assertion_issuer_mutation("https://idp" + character + ".example"), "PYSAMLCAGE_IDENTITY_UNICODE_CONFUSION")


charref_payloads = [
    "user&#x202e;@example.com",
    "user&#8238;@example.com",
    "user&#x200b;@example.com",
    "user&#8203;@example.com",
    "user&#x2066;@example.com",
]


def unicode_charref_nameid(testcase, payload):
    expect_code(testcase, mutate_nameid(payload), "PYSAMLCAGE_IDENTITY_UNICODE_CONFUSION")


structure_cases = [
    ("multiple-nameid-2", valid_response(assertion_options={"subject_options": {"nameid_count": 2}}), "PYSAMLCAGE_MULTIPLE_NAMEID"),
    ("multiple-nameid-3", valid_response(assertion_options={"subject_options": {"nameid_count": 3}}), "PYSAMLCAGE_MULTIPLE_NAMEID"),
    ("multiple-issuer-2", valid_response(assertion_options={"issuer_count": 2}), "PYSAMLCAGE_MULTIPLE_ISSUER"),
    ("multiple-issuer-3", valid_response(assertion_options={"issuer_count": 3}), "PYSAMLCAGE_MULTIPLE_ISSUER"),
    ("missing-assertion-issuer", valid_response(assertion_options={"issuer_count": 0}), "PYSAMLCAGE_ISSUER_MISSING"),
    ("missing-subject", valid_response(assertion_options={"include_subject": False}), "PYSAMLCAGE_SUBJECT_MISSING"),
    ("missing-confirmation", valid_response(assertion_options={"subject_options": {"include_confirmation": False}}), "PYSAMLCAGE_SUBJECT_CONFIRMATION_MISSING"),
    ("empty-response-issuer", response_issuer_mutation(""), "PYSAMLCAGE_ISSUER_MISSING"),
    ("empty-assertion-issuer", assertion_issuer_mutation(""), "PYSAMLCAGE_ISSUER_MISSING"),
    ("mismatch-assertion-issuer", assertion_issuer_mutation("https://evil-idp.example"), "PYSAMLCAGE_ISSUER_MISMATCH"),
]


def structure_case(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


def remove_response_issuer(xml):
    return xml.replace("<samlp:Issuer>https://idp.example</samlp:Issuer>", "", 1)


def duplicate_response_issuer(xml):
    return xml.replace(
        "<samlp:Issuer>https://idp.example</samlp:Issuer>",
        "<samlp:Issuer>https://idp.example</samlp:Issuer><samlp:Issuer>https://idp.example</samlp:Issuer>",
        1,
    )


def duplicate_subject(xml):
    first = xml[xml.index("<saml:Subject>") : xml.index("</saml:Subject>") + len("</saml:Subject>")]
    return xml.replace("</saml:Subject>", "</saml:Subject>" + first, 1)


def remove_nameid(xml):
    return xml.replace("<saml:NameID>user@example.com</saml:NameID>", "", 1)


status_cases = [
    ("failure", valid_response(status_value="urn:oasis:names:tc:SAML:2.0:status:Responder"), "PYSAMLCAGE_STATUS_INVALID"),
    ("authn-failed", valid_response(status_value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"), "PYSAMLCAGE_STATUS_INVALID"),
    ("empty", valid_response(status_value=""), "PYSAMLCAGE_STATUS_INVALID"),
    ("lowercase", valid_response(status_value=SUCCESS_STATUS.lower()), "PYSAMLCAGE_STATUS_INVALID"),
    ("trailing-space", valid_response(status_value=SUCCESS_STATUS + " "), "PYSAMLCAGE_STATUS_INVALID"),
    ("missing-status", valid_response().replace('<samlp:Status><samlp:StatusCode Value="' + SUCCESS_STATUS + '"/></samlp:Status>', "", 1), "PYSAMLCAGE_STATUS_INVALID"),
    ("double-status", valid_response().replace('</samlp:Status>', '</samlp:Status><samlp:Status><samlp:StatusCode Value="' + SUCCESS_STATUS + '"/></samlp:Status>', 1), "PYSAMLCAGE_STATUS_INVALID"),
]


def status_case(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


class IdentityMatrixTests(unittest.TestCase):
    def test_exact_cve_2017_11427_shape(self):
        xml = mutate_nameid("admin@example.com<!-- -->.evil.example")
        expect_code(self, xml, "PYSAMLCAGE_COMMENT_IDENTITY_INJECTION")

    def test_missing_response_issuer(self):
        expect_code(self, remove_response_issuer(valid_response()), "PYSAMLCAGE_ISSUER_MISSING")

    def test_multiple_response_issuers(self):
        expect_code(self, duplicate_response_issuer(valid_response()), "PYSAMLCAGE_MULTIPLE_ISSUER")

    def test_multiple_subjects(self):
        expect_code(self, duplicate_subject(valid_response()), "PYSAMLCAGE_MULTIPLE_SUBJECT")

    def test_missing_nameid(self):
        expect_code(self, remove_nameid(valid_response()), "PYSAMLCAGE_NAMEID_MISSING")

    def test_response_assertion_issuer_mismatch(self):
        xml = assertion_issuer_mutation("https://other-idp.example")
        expect_code(self, xml, "PYSAMLCAGE_ISSUER_MISMATCH")

    def test_expected_issuer_mismatch(self):
        result = audit(valid_response(), expected_issuer="https://other-idp.example")
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_ISSUER_MISMATCH", result.codes())

    def test_comment_in_attribute_value_is_redacted(self):
        secret = "sensitive-role-value-123456"
        xml = valid_response(assertion_options={"extra_assertion": attribute_value_xml(secret + "<!-- -->.evil")})
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertNotIn(secret, str(result.to_dict()))


add_matrix_tests(IdentityMatrixTests, "comment_nameid", comment_payloads, comment_in_nameid)
add_matrix_tests(IdentityMatrixTests, "cdata_nameid", cdata_payloads, cdata_in_nameid)
add_matrix_tests(IdentityMatrixTests, "sensitive", sensitive_cases, sensitive_injection)
add_matrix_tests(IdentityMatrixTests, "whitespace_nameid", whitespace_payloads, whitespace_nameid)
add_matrix_tests(IdentityMatrixTests, "whitespace_issuer", whitespace_payloads, whitespace_issuer)
add_matrix_tests(IdentityMatrixTests, "unicode_nameid", unicode_characters, unicode_nameid)
add_matrix_tests(IdentityMatrixTests, "unicode_issuer", unicode_characters, unicode_issuer)
add_matrix_tests(IdentityMatrixTests, "unicode_charref", charref_payloads, unicode_charref_nameid)
add_matrix_tests(IdentityMatrixTests, "structure", structure_cases, structure_case)
add_matrix_tests(IdentityMatrixTests, "status", status_cases, status_case)

if __name__ == "__main__":
    unittest.main()
