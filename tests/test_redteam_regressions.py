from __future__ import annotations

import unittest

from helpers import (
    ASSERTION_ID,
    DIGEST_SHA256,
    ENVELOPED,
    EXC_C14N,
    RSA_SHA256,
    audit,
    signature_xml,
    valid_response,
)
from pysamlcage import ReplayGuard, SamlPolicyError, audit_saml_response, create_saml_policy


def expect_code(testcase, xml, code, **kwargs):
    result = audit(xml, **kwargs)
    testcase.assertFalse(result.safe)
    testcase.assertIn(code, result.codes(), result.to_dict())


def with_signature(signature):
    return valid_response(assertion_options={"signature_override": signature})


def first_response_issuer_mutation(xml, replacement):
    return xml.replace(
        "<saml:Issuer>https://idp.example</saml:Issuer>",
        replacement,
        1,
    )


def remove_signature_element(signature, name):
    start = signature.index("<ds:" + name + ">")
    end = signature.index("</ds:" + name + ">", start) + len("</ds:" + name + ">")
    return signature[:start] + signature[end:]


def empty_signature_element(signature, name):
    return signature.replace(
        "<ds:" + name + ">AA==</ds:" + name + ">",
        "<ds:" + name + "></ds:" + name + ">",
        1,
    )


class RedTeamRegressionTests(unittest.TestCase):
    def test_success_status_with_nested_failure_is_rejected(self):
        xml = valid_response().replace(
            '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>',
            '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:StatusCode>',
            1,
        )
        expect_code(self, xml, "PYSAMLCAGE_STATUS_INVALID")

    def test_reference_without_transforms_is_rejected(self):
        xml = with_signature(signature_xml("#" + ASSERTION_ID, transform_algorithms=()))
        expect_code(self, xml, "PYSAMLCAGE_XSW_ENVELOPED_TRANSFORM_MISSING")

    def test_reference_without_enveloped_transform_is_rejected(self):
        xml = with_signature(signature_xml("#" + ASSERTION_ID, transform_algorithms=(EXC_C14N,)))
        expect_code(self, xml, "PYSAMLCAGE_XSW_ENVELOPED_TRANSFORM_MISSING")

    def test_response_signature_without_enveloped_transform_is_rejected(self):
        xml = valid_response(response_signed=True).replace('<ds:Transform Algorithm="' + ENVELOPED + '"/>', "", 1)
        expect_code(self, xml, "PYSAMLCAGE_XSW_ENVELOPED_TRANSFORM_MISSING")

    def test_enveloped_requirement_can_be_relaxed_explicitly(self):
        policy = create_saml_policy("strict", {"require_enveloped_reference": False})
        xml = with_signature(signature_xml("#" + ASSERTION_ID, transform_algorithms=(EXC_C14N,)))
        result = audit(xml, policy=policy)
        self.assertTrue(result.safe, result.to_dict())

    def test_missing_and_empty_signature_value_are_rejected(self):
        signature = signature_xml("#" + ASSERTION_ID)
        expect_code(self, with_signature(remove_signature_element(signature, "SignatureValue")), "PYSAMLCAGE_XSW_SIGNEDINFO_INVALID")
        expect_code(self, with_signature(empty_signature_element(signature, "SignatureValue")), "PYSAMLCAGE_XSW_SIGNEDINFO_INVALID")

    def test_missing_and_empty_digest_value_are_rejected(self):
        signature = signature_xml("#" + ASSERTION_ID)
        expect_code(self, with_signature(remove_signature_element(signature, "DigestValue")), "PYSAMLCAGE_XSW_SIGNEDINFO_INVALID")
        expect_code(self, with_signature(empty_signature_element(signature, "DigestValue")), "PYSAMLCAGE_XSW_SIGNEDINFO_INVALID")

    def test_algorithm_uri_surrounding_whitespace_is_rejected(self):
        for algorithm in (" " + RSA_SHA256, RSA_SHA256 + " "):
            with self.subTest(algorithm=algorithm):
                xml = with_signature(signature_xml("#" + ASSERTION_ID, signature_algorithm=algorithm))
                expect_code(self, xml, "PYSAMLCAGE_SIGNATURE_ALGORITHM_DENIED")

    def test_digest_uri_surrounding_whitespace_is_rejected(self):
        xml = with_signature(signature_xml("#" + ASSERTION_ID, digest_algorithm=" " + DIGEST_SHA256))
        expect_code(self, xml, "PYSAMLCAGE_DIGEST_ALGORITHM_DENIED")

    def test_hmac_sha256_is_weak_even_when_allowlist_is_relaxed(self):
        xml = with_signature(signature_xml("#" + ASSERTION_ID, signature_algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"))
        expect_code(self, xml, "PYSAMLCAGE_SIGNATURE_ALGORITHM_WEAK", policy="audit-only")

    def test_custom_xml_dsig_prefix_and_default_namespace_are_accepted(self):
        prefixed = signature_xml("#" + ASSERTION_ID).replace("ds:", "x:")
        prefixed = prefixed.replace("<x:Signature>", '<x:Signature xmlns:x="http://www.w3.org/2000/09/xmldsig#">', 1)
        self.assertTrue(audit(with_signature(prefixed)).safe)

        defaulted = signature_xml("#" + ASSERTION_ID).replace("<ds:", "<").replace("</ds:", "</")
        defaulted = defaulted.replace("<Signature>", '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">', 1)
        self.assertTrue(audit(with_signature(defaulted)).safe)

    def test_saml_child_namespace_redefinition_is_rejected(self):
        xml = first_response_issuer_mutation(
            valid_response(),
            '<saml:Issuer xmlns:saml="http://evil.example">https://idp.example</saml:Issuer>',
        )
        expect_code(self, xml, "PYSAMLCAGE_NAMESPACE_CONFUSION")

    def test_assertion_subject_namespace_redefinition_is_rejected(self):
        xml = valid_response().replace("<saml:Subject>", '<saml:Subject xmlns:saml="http://evil.example">', 1)
        expect_code(self, xml, "PYSAMLCAGE_NAMESPACE_CONFUSION")

    def test_dsig_child_namespace_redefinition_is_rejected(self):
        xml = valid_response().replace("<ds:Reference ", '<ds:Reference xmlns:ds="http://evil.example" ', 1)
        expect_code(self, xml, "PYSAMLCAGE_NAMESPACE_CONFUSION")

    def test_id_values_must_be_xml_ncnames(self):
        for identifier in (" bad", "bad ", "a b", "a:b", "1bad", "-bad"):
            with self.subTest(identifier=identifier):
                xml = valid_response(assertion_options={"assertion_id": identifier})
                expect_code(self, xml, "PYSAMLCAGE_XSW_ID_INVALID")

    def test_unicode_ncname_id_is_accepted(self):
        result = audit(valid_response(assertion_options={"assertion_id": "_café"}))
        self.assertTrue(result.safe, result.to_dict())

    def test_assertion_version_and_issue_instant_are_required(self):
        xml = valid_response()
        start = xml.index("<saml:Assertion ")
        end = xml.index(">", start)
        opening = xml[start:end]
        without_version = xml[:start] + opening.replace(' Version="2.0"', "") + xml[end:]
        without_instant = xml[:start] + opening.replace(' IssueInstant="2026-01-01T00:01:00Z"', "") + xml[end:]
        expect_code(self, without_version, "PYSAMLCAGE_VERSION_INVALID")
        expect_code(self, without_instant, "PYSAMLCAGE_TIME_INVALID")

    def test_response_issue_instant_is_required(self):
        xml = valid_response().replace(
            ' ID="_response123" Version="2.0" IssueInstant="2026-01-01T00:01:00Z"',
            ' ID="_response123" Version="2.0"',
            1,
        )
        expect_code(self, xml, "PYSAMLCAGE_TIME_INVALID")

    def test_subject_confirmation_cardinality_and_bearer_method(self):
        xml = valid_response()
        confirmation = xml[xml.index("<saml:SubjectConfirmation ") : xml.index("</saml:SubjectConfirmation>") + len("</saml:SubjectConfirmation>")]
        doubled = xml.replace("</saml:SubjectConfirmation>", "</saml:SubjectConfirmation>" + confirmation, 1)
        wrong_method = xml.replace('Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"', 'Method="urn:evil:method"', 1)
        expect_code(self, doubled, "PYSAMLCAGE_SUBJECT_CONFIRMATION_INCOMPLETE")
        expect_code(self, wrong_method, "PYSAMLCAGE_SUBJECT_CONFIRMATION_INCOMPLETE")

    def test_unicode_format_character_in_attribute_value_is_rejected(self):
        attribute = '<saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>admin\u200b</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>'
        xml = valid_response(assertion_options={"extra_assertion": attribute})
        expect_code(self, xml, "PYSAMLCAGE_IDENTITY_UNICODE_CONFUSION")

    def test_replay_purge_scans_nonmonotonic_expiry_order(self):
        guard = ReplayGuard(ttl_seconds=10, max_entries=3)
        guard.register("future", now=100.0)
        guard.register("expired-later-entry", now=0.0)
        self.assertEqual(guard.snapshot_size(now=15.0), 1)
        self.assertFalse(guard.is_replay("expired-later-entry", now=15.0))
        self.assertTrue(guard.is_replay("future", now=15.0))

    def test_malformed_policy_mapping_raises_policy_error(self):
        with self.assertRaises(SamlPolicyError):
            audit_saml_response(valid_response(), policy={"name": []})
        with self.assertRaises(SamlPolicyError):
            create_saml_policy("strict", {"unknown-option": True})

    def test_in_response_to_must_be_xml_ncname_when_present(self):
        xml = valid_response(request_id=" bad")
        expect_code(self, xml, "PYSAMLCAGE_IN_RESPONSE_TO_INVALID", expected_in_response_to=None)

    def test_encrypted_assertion_id_and_attribute_fail_closed(self):
        for encrypted in ("EncryptedAssertion", "EncryptedID", "EncryptedAttribute"):
            with self.subTest(encrypted=encrypted):
                xml = valid_response(extra_response='<saml:' + encrypted + ' xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptedData/></saml:' + encrypted + '>')
                expect_code(self, xml, "PYSAMLCAGE_ENCRYPTED_XML_UNSUPPORTED")

    def test_multiple_signature_policy_flag_controls_ambiguity(self):
        xml = valid_response(response_signed=True)
        assertion_signature = signature_xml("#" + ASSERTION_ID)
        xml = xml.replace("<saml:Subject>", assertion_signature + "<saml:Subject>", 1)
        expect_code(self, xml, "PYSAMLCAGE_SIGNATURE_AMBIGUITY")
        relaxed = create_saml_policy("strict", {"allow_multiple_signatures": True})
        result = audit(xml, policy=relaxed)
        self.assertTrue(result.safe, result.to_dict())

    def test_single_reference_requirement_can_be_relaxed_explicitly(self):
        duplicate_reference = (
            '<ds:Reference URI="#' + ASSERTION_ID + '"><ds:Transforms>'
            '<ds:Transform Algorithm="' + ENVELOPED + '"/><ds:Transform Algorithm="' + EXC_C14N + '"/>'
            '</ds:Transforms><ds:DigestMethod Algorithm="' + DIGEST_SHA256 + '"/>'
            "<ds:DigestValue>AA==</ds:DigestValue></ds:Reference>"
        )
        signature = signature_xml("#" + ASSERTION_ID, extra_reference=duplicate_reference)
        xml = with_signature(signature)
        expect_code(self, xml, "PYSAMLCAGE_XSW_MULTIPLE_REFERENCES")
        relaxed = create_saml_policy("strict", {"require_single_reference": False})
        result = audit(xml, policy=relaxed)
        self.assertTrue(result.safe, result.to_dict())


if __name__ == "__main__":
    unittest.main()
