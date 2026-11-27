from __future__ import annotations

import base64
import unittest

from helpers import (
    ASSERTION_ID,
    DESTINATION,
    REQUEST_ID,
    SUCCESS_STATUS,
    add_matrix_tests,
    audit,
    valid_response,
)
from pysamlcage import ReplayGuard, SamlCageError, SamlPolicyError, create_saml_policy


def expect_code(testcase, xml, code, **kwargs):
    result = audit(xml, **kwargs)
    testcase.assertFalse(result.safe)
    testcase.assertIn(code, result.codes(), result.to_dict())


def conditions_response(not_before, not_on_or_after):
    return valid_response(assertion_options={"condition_options": {"not_before": not_before, "not_on_or_after": not_on_or_after}})


time_bad_cases = [
    ("expired", conditions_response("2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_ASSERTON_WRONG"),
]
time_bad_cases = []

time_matrix = [
    ("expired", conditions_response("2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_ASSERTION_EXPIRED", {"now": "2026-01-01T00:10:00Z"}),
    ("not-yet-valid", conditions_response("2026-01-01T00:05:00Z", "2026-01-01T00:05:30Z"), "PYSAMLCAGE_ASSERTION_NOT_YET_VALID", {}),
    ("immortal-301", conditions_response("2026-01-01T00:00:00Z", "2026-01-01T00:05:01Z"), "PYSAMLCAGE_ASSERTION_IMMORTAL", {}),
    ("immortal-day", conditions_response("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"), "PYSAMLCAGE_ASSERTION_IMMORTAL", {}),
    ("equal-order", conditions_response("2026-01-01T00:05:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_ORDER_INVALID", {}),
    ("reverse-order", conditions_response("2026-01-01T00:05:00Z", "2026-01-01T00:04:00Z"), "PYSAMLCAGE_TIME_ORDER_INVALID", {}),
    ("bad-month", conditions_response("2026-13-01T00:00:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("bad-day", conditions_response("2026-01-32T00:00:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("bad-hour", conditions_response("2026-01-01T25:00:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("bad-minute", conditions_response("2026-01-01T00:60:00Z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("no-timezone", conditions_response("2026-01-01T00:00:00", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("lowercase-z", conditions_response("2026-01-01T00:00:00z", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("bad-offset-hour", conditions_response("2026-01-01T00:00:00+24:00", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("bad-offset-minute", conditions_response("2026-01-01T00:00:00+01:60", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("junk", conditions_response("not-a-time", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
    ("empty", conditions_response("", "2026-01-01T00:05:00Z"), "PYSAMLCAGE_TIME_INVALID", {}),
]


def temporal_attack(testcase, label, xml, code, kwargs):
    del label
    expect_code(testcase, xml, code, **kwargs)


valid_time_matrix = [
    ("zulu", "2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z"),
    ("fraction", "2026-01-01T00:00:00.123456Z", "2026-01-01T00:05:00.000Z"),
    ("plus-zero", "2026-01-01T00:00:00+00:00", "2026-01-01T00:05:00+00:00"),
    ("minus-zero", "2026-01-01T00:00:00-00:00", "2026-01-01T00:05:00-00:00"),
    ("plus-offset", "2026-01-01T05:30:00+05:30", "2026-01-01T05:35:00+05:30"),
    ("minus-offset", "2025-12-31T18:30:00-05:30", "2025-12-31T18:35:00-05:30"),
]


def temporal_allowed(testcase, label, not_before, not_on_or_after):
    del label
    result = audit(conditions_response(not_before, not_on_or_after))
    testcase.assertTrue(result.safe, result.to_dict())


def remove_attr(xml, attr):
    import re
    return re.sub(r"\s" + re.escape(attr) + r'="[^"]*"', "", xml, count=1)


condition_structure_cases = [
    ("missing-notbefore", remove_attr(valid_response(), "NotBefore"), "PYSAMLCAGE_CONDITIONS_INCOMPLETE"),
    ("missing-notonorafter", remove_attr(valid_response(), "NotOnOrAfter"), "PYSAMLCAGE_CONDITIONS_INCOMPLETE"),
    ("missing-conditions", valid_response(assertion_options={"include_conditions": False}), "PYSAMLCAGE_CONDITIONS_MISSING"),
    ("double-conditions", valid_response().replace("</saml:Conditions>", "</saml:Conditions><saml:Conditions NotBefore=\"2026-01-01T00:00:00Z\" NotOnOrAfter=\"2026-01-01T00:05:00Z\"/>", 1), "PYSAMLCAGE_CONDITIONS_INCOMPLETE"),
]


def condition_structure(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


def subject_response(**subject_options):
    return valid_response(assertion_options={"subject_options": subject_options})


subject_cases = [
    ("recipient-http", subject_response(recipient="http://sp.example/acs"), "PYSAMLCAGE_RECIPIENT_INSECURE"),
    ("recipient-empty", subject_response(recipient=""), "PYSAMLCAGE_RECIPIENT_INSECURE"),
    ("recipient-mismatch", subject_response(recipient="https://sp.example/other"), "PYSAMLCAGE_RECIPIENT_MISMATCH"),
    ("recipient-protocol-relative", subject_response(recipient="//sp.example/acs"), "PYSAMLCAGE_RECIPIENT_INSECURE"),
    ("recipient-uppercase-scheme", subject_response(recipient="HTTPS://sp.example/acs"), "PYSAMLCAGE_RECIPIENT_INSECURE"),
    ("inresponse-mismatch", subject_response(request_id="_other"), "PYSAMLCAGE_IN_RESPONSE_TO_MISMATCH"),
    ("inresponse-empty", subject_response(request_id=""), "PYSAMLCAGE_IN_RESPONSE_TO_MISMATCH"),
    ("confirmation-expired", subject_response(not_on_or_after="2026-01-01T00:00:00Z"), "PYSAMLCAGE_ASSERTION_EXPIRED", {"now": "2026-01-01T00:10:00Z"}),
    ("confirmation-time-bad", subject_response(not_on_or_after="bad"), "PYSAMLCAGE_TIME_INVALID"),
]


def subject_attack(testcase, label, xml, code, kwargs=None):
    del label
    expect_code(testcase, xml, code, **(kwargs or {}))


destination_cases = [
    ("http", valid_response(destination="http://sp.example/acs"), "PYSAMLCAGE_DESTINATION_INSECURE"),
    ("empty", valid_response(destination=""), "PYSAMLCAGE_DESTINATION_INSECURE"),
    ("mismatch", valid_response(destination="https://sp.example/other"), "PYSAMLCAGE_DESTINATION_MISMATCH"),
    ("trailing-slash", valid_response(destination="https://sp.example/acs/"), "PYSAMLCAGE_DESTINATION_MISMATCH"),
    ("uppercase-scheme", valid_response(destination="HTTPS://sp.example/acs"), "PYSAMLCAGE_DESTINATION_INSECURE"),
    ("protocol-relative", valid_response(destination="//sp.example/acs"), "PYSAMLCAGE_DESTINATION_INSECURE"),
    ("missing", valid_response(include_destination=False), "PYSAMLCAGE_DESTINATION_MISSING"),
    ("bad-port", valid_response(destination="https://sp.example:99999/acs"), "PYSAMLCAGE_DESTINATION_INSECURE"),
    ("zero-port", valid_response(destination="https://sp.example:0/acs"), "PYSAMLCAGE_DESTINATION_INSECURE"),
]


def destination_attack(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


audience_cases = [
    ("mismatch", valid_response(assertion_options={"condition_options": {"audience": "https://other.example/entity"}}), "PYSAMLCAGE_AUDIENCE_MISMATCH"),
    ("empty", valid_response(assertion_options={"condition_options": {"audience": ""}}), "PYSAMLCAGE_AUDIENCE_MISMATCH"),
    ("trailing-space", valid_response(assertion_options={"condition_options": {"audience": "https://sp.example/entity "}}), "PYSAMLCAGE_AUDIENCE_MISMATCH"),
    ("case-mismatch", valid_response(assertion_options={"condition_options": {"audience": "https://sp.example/ENTITY"}}), "PYSAMLCAGE_AUDIENCE_MISMATCH"),
]


def audience_attack(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


inresponse_cases = [
    ("response-mismatch", valid_response(request_id="_other"), "PYSAMLCAGE_IN_RESPONSE_TO_MISMATCH"),
    ("response-empty", valid_response(request_id=""), "PYSAMLCAGE_IN_RESPONSE_TO_MISMATCH"),
    ("response-missing", valid_response(include_in_response_to=False), "PYSAMLCAGE_IN_RESPONSE_TO_MISSING"),
    ("subject-missing", remove_attr(valid_response(), "InResponseTo").replace(' InResponseTo="' + REQUEST_ID + '"', "", 1), "PYSAMLCAGE_IN_RESPONSE_TO_MISSING"),
]


def inresponse_attack(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


def valid_multi_audience(testcase):
    extra = "<saml:AudienceRestriction><saml:Audience>https://other.example</saml:Audience></saml:AudienceRestriction>"
    xml = valid_response(assertion_options={"condition_options": {"extra": extra}})
    result = audit(xml)
    testcase.assertTrue(result.safe, result.to_dict())


xml_attack_cases = [
    ("doctype-uppercase", "<!DOCTYPE x [<!ENTITY e \"x\">]>" + valid_response(), "PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN"),
    ("doctype-lowercase", "<!doctype x [<!ENTITY e \"x\">]>" + valid_response(), "PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN"),
    ("doctype-system", "<!DOCTYPE x SYSTEM \"https://evil.example/x.dtd\">" + valid_response(), "PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN"),
    ("entity-inline", "<!DOCTYPE x [<!ENTITY e \"x\">]>" + valid_response(), "PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN"),
    ("parameter-entity", "<!DOCTYPE x [<!ENTITY % e SYSTEM \"https://evil.example/x\">]>" + valid_response(), "PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN"),
    ("custom-entity-ref", valid_response().replace("user@example.com", "&xxe;"), "PYSAMLCAGE_XML_ENTITY_FORBIDDEN"),
    ("unclosed-root", valid_response()[:-20], "PYSAMLCAGE_XML_MALFORMED"),
    ("mismatched-tag", valid_response().replace("</saml:Assertion>", "</saml:Wrong>", 1), "PYSAMLCAGE_XML_MALFORMED"),
    ("two-roots", valid_response() + valid_response(), "PYSAMLCAGE_XML_MALFORMED"),
    ("text-before-root", "x" + valid_response(), "PYSAMLCAGE_XML_MALFORMED"),
    ("unclosed-comment", valid_response().replace("</samlp:Response>", "<!--</samlp:Response>"), "PYSAMLCAGE_XML_MALFORMED"),
    ("unclosed-cdata", valid_response().replace("</samlp:Response>", "<![CDATA[x</samlp:Response>"), "PYSAMLCAGE_XML_MALFORMED"),
    ("raw-cdata-end", valid_response().replace("user@example.com", "user]]>@example.com"), "PYSAMLCAGE_XML_MALFORMED"),
    ("nul-character", valid_response().replace("user", "u\x00ser"), "PYSAMLCAGE_XML_MALFORMED"),
    ("vertical-tab", valid_response().replace("user", "u\x0bser"), "PYSAMLCAGE_XML_MALFORMED"),
    ("form-feed", valid_response().replace("user", "u\x0cser"), "PYSAMLCAGE_XML_MALFORMED"),
    ("unbound-prefix", valid_response().replace("</samlp:Response>", "<evil:x/></samlp:Response>"), "PYSAMLCAGE_XML_MALFORMED"),
    ("duplicate-attribute", valid_response().replace('Version="2.0"', 'Version="2.0" Version="2.0"', 1), "PYSAMLCAGE_XML_MALFORMED"),
    ("lt-in-attribute", valid_response().replace(DESTINATION, "https://sp.example/<", 1), "PYSAMLCAGE_XML_MALFORMED"),
    ("unquoted-attribute", valid_response().replace('Version="2.0"', "Version=2.0", 1), "PYSAMLCAGE_XML_MALFORMED"),
]


def xml_attack(testcase, label, xml, code):
    del label
    expect_code(testcase, xml, code)


limit_cases = [
    ("bytes", "max_bytes", 128, "PYSAMLCAGE_MAX_BYTES"),
    ("depth", "max_depth", 4, "PYSAMLCAGE_XML_DEPTH_EXCEEDED"),
    ("elements", "max_elements", 16, "PYSAMLCAGE_XML_ELEMENT_LIMIT"),
    ("attributes-element", "max_attributes_per_element", 4, "PYSAMLCAGE_XML_ATTRIBUTE_LIMIT"),
    ("attributes-total", "max_total_attributes", 16, "PYSAMLCAGE_XML_ATTRIBUTE_LIMIT"),
]


def limit_attack(testcase, label, field, value, code):
    del label
    policy = create_saml_policy("strict", {field: value})
    expect_code(testcase, valid_response(), code, policy=policy)


policy_invalid_cases = []
for field, value in [
    ("max_bytes", 0), ("max_bytes", True), ("max_depth", 3), ("max_elements", 15),
    ("max_findings", -1), ("max_findings", 1001), ("clock_skew_seconds", -1),
    ("clock_skew_seconds", 901), ("max_assertion_lifetime_seconds", 29),
    ("max_inflation_ratio", 0), ("max_encoded_bytes", 127), ("replay_max_entries", 0),
    ("max_relay_state_length", 31), ("allow_comments", 1), ("require_signature", "yes"),
    ("allowed_signature_methods", "rsa-sha256"), ("allowed_digest_methods", []),
    ("allowed_transforms", []), ("name", ""), ("name", "bad name"),
]:
    policy_invalid_cases.append((field, value))


def policy_invalid(testcase, field, value):
    with testcase.assertRaises(SamlPolicyError):
        create_saml_policy("strict", {field: value})


def policy_unknown(testcase):
    with testcase.assertRaises(SamlPolicyError):
        create_saml_policy("does-not-exist")


replay_cases = [
    ("ttl-zero", 0, 10),
    ("ttl-negative", -1, 10),
    ("ttl-too-large", 86401, 10),
    ("capacity-zero", 10, 0),
    ("capacity-negative", 10, -1),
    ("capacity-too-large", 10, 1000001),
    ("ttl-bool", True, 10),
    ("capacity-bool", 10, False),
]


def replay_invalid(testcase, label, ttl, capacity):
    del label
    with testcase.assertRaises(SamlCageError):
        ReplayGuard(ttl_seconds=ttl, max_entries=capacity)


encoding_cases = [
    ("bom", b"\xef\xbb\xbf" + valid_response().encode("utf-8"), True),
    ("crlf", valid_response().replace("><", ">\r\n<").encode("utf-8"), True),
    ("latin1-invalid", valid_response().encode("utf-8") + b"\xe9", False),
    ("utf16le", valid_response().encode("utf-16-le"), False),
    ("utf16be", valid_response().encode("utf-16-be"), False),
    ("utf32-pattern", b"\xff\xfe\x00\x00" + valid_response().encode("utf-32-le")[4:], False),
]


def encoding_case(testcase, label, data, should_pass):
    del label
    result = audit(data)
    testcase.assertEqual(result.safe, should_pass, result.to_dict())


base64_cases = [
    ("empty", b"", "PYSAMLCAGE_BASE64_INVALID"),
    ("whitespace-only", b" \r\n\t", "PYSAMLCAGE_BASE64_INVALID"),
    ("bad-padding", b"QQ", "PYSAMLCAGE_BASE64_INVALID"),
    ("bad-character", b"QUJD!!!!", "PYSAMLCAGE_BASE64_INVALID"),
    ("urlsafe-minus", b"QUJD-", "PYSAMLCAGE_BASE64_INVALID"),
    ("urlsafe-underscore", b"QUJD_", "PYSAMLCAGE_BASE64_INVALID"),
]


def base64_attack(testcase, label, data, code):
    del label
    result = audit(data, base64_input=True)
    testcase.assertFalse(result.safe)
    testcase.assertIn(code, result.codes())


class PolicyInputMatrixTests(unittest.TestCase):
    def test_multiple_audiences_allow_exact_expected_match(self):
        valid_multi_audience(self)

    def test_unknown_policy_rejected(self):
        policy_unknown(self)

    def test_now_rejects_naive_datetime(self):
        import datetime
        with self.assertRaises(SamlCageError):
            audit(valid_response(), now=datetime.datetime(2026, 1, 1))

    def test_now_rejects_infinite_number(self):
        with self.assertRaises(SamlCageError):
            audit(valid_response(), now=float("inf"))

    def test_replay_guard_rejects_bad_identifier(self):
        guard = ReplayGuard()
        with self.assertRaises(SamlCageError):
            guard.check_and_register("", now=0.0)

    def test_bom_and_cr_norm_inputs(self):
        for data, expected in ((b"\xef\xbb\xbf" + valid_response().encode(), True), (valid_response().replace("><", ">\r\n<").encode(), True)):
            self.assertEqual(audit(data).safe, expected)


add_matrix_tests(PolicyInputMatrixTests, "temporal", time_matrix, temporal_attack)
add_matrix_tests(PolicyInputMatrixTests, "temporal_valid", valid_time_matrix, temporal_allowed)
add_matrix_tests(PolicyInputMatrixTests, "condition_structure", condition_structure_cases, condition_structure)
add_matrix_tests(PolicyInputMatrixTests, "subject", subject_cases, subject_attack)
add_matrix_tests(PolicyInputMatrixTests, "destination", destination_cases, destination_attack)
add_matrix_tests(PolicyInputMatrixTests, "audience", audience_cases, audience_attack)
add_matrix_tests(PolicyInputMatrixTests, "inresponse", inresponse_cases, inresponse_attack)
add_matrix_tests(PolicyInputMatrixTests, "xmlattack", xml_attack_cases, xml_attack)
add_matrix_tests(PolicyInputMatrixTests, "limit", limit_cases, limit_attack)
add_matrix_tests(PolicyInputMatrixTests, "policyinvalid", policy_invalid_cases, policy_invalid)
add_matrix_tests(PolicyInputMatrixTests, "replayinvalid", replay_cases, replay_invalid)
add_matrix_tests(PolicyInputMatrixTests, "encoding", encoding_cases, encoding_case)
add_matrix_tests(PolicyInputMatrixTests, "base64", base64_cases, base64_attack)

if __name__ == "__main__":
    unittest.main()
