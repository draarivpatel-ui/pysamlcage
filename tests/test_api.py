from __future__ import annotations

import array
import base64
import json
import unittest
import zlib

import pysamlcage
from pysamlcage import (
    AUDIT_ONLY_POLICY,
    ENTERPRISE_POLICY,
    STRICT_POLICY,
    ReplayGuard,
    SamlCageError,
    SamlFinding,
    audit_relay_state,
    audit_saml_response,
    create_saml_policy,
    is_safe_saml_response,
    validate_saml_response,
)

from helpers import (
    ASSERTION_ID,
    EXPECTATIONS,
    REQUEST_ID,
    audit,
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


def deflate_base64(data):
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    compressed = compressor.compress(data) + compressor.flush()
    return base64.b64encode(compressed)


class CoreApiTests(unittest.TestCase):
    def test_valid_assertion_signed_response_is_safe(self):
        result = audit(valid_response())
        self.assertTrue(result.safe, result.to_dict())
        self.assertEqual(result.finding_count, 0)
        self.assertEqual(result.stats.assertions, 1)
        self.assertEqual(result.stats.signatures, 1)
        self.assertEqual(result.stats.references, 1)
        self.assertEqual(result.document["assertion_count"], 1)

    def test_valid_response_signed_envelope_is_safe(self):
        result = audit(valid_response(response_signed=True))
        self.assertTrue(result.safe, result.to_dict())

    def test_validate_returns_safe_result(self):
        result = validate_saml_response(valid_response(), **EXPECTATIONS)
        self.assertTrue(result.safe)

    def test_validate_raises_typed_error_for_hostile_xml(self):
        with self.assertRaises(SamlCageError) as caught:
            validate_saml_response(xsw3_forged_before_assertion(), **EXPECTATIONS)
        self.assertTrue(caught.exception.code.startswith("PYSAMLCAGE_"))
        self.assertTrue(hasattr(caught.exception, "result"))

    def test_is_safe_boolean_gate(self):
        self.assertTrue(is_safe_saml_response(valid_response(), **EXPECTATIONS))
        self.assertFalse(is_safe_saml_response(xsw3_forged_before_assertion(), **EXPECTATIONS))

    def test_facade_uses_bound_policy(self):
        cage = pysamlcage.SamlCage("enterprise")
        result = cage.audit(valid_response(), **EXPECTATIONS)
        self.assertTrue(result.safe)
        self.assertEqual(result.policy.name, "enterprise")

    def test_factory_creates_facade(self):
        cage = pysamlcage.create_saml_cage("strict")
        self.assertTrue(cage.is_safe(valid_response(), **EXPECTATIONS))

    def test_string_bytes_bytearray_and_memoryview_inputs(self):
        xml = valid_response()
        encoded = xml.encode("utf-8")
        self.assertTrue(audit(xml).safe)
        self.assertTrue(audit(encoded).safe)
        self.assertTrue(audit(bytearray(encoded)).safe)
        self.assertTrue(audit(memoryview(encoded)).safe)

    def test_base64_explicit_and_auto_detection(self):
        encoded = base64.b64encode(valid_response().encode("utf-8"))
        self.assertTrue(audit(encoded, base64_input=True).safe)
        self.assertTrue(audit(encoded).safe)
        self.assertTrue(audit(encoded.decode("ascii"), base64_input=True).safe)

    def test_invalid_base64_is_rejected(self):
        result = audit(b"not valid base64!!!!", base64_input=True)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_BASE64_INVALID", result.codes())

    def test_redirect_binding_raw_deflate_roundtrip(self):
        encoded = deflate_base64(valid_response().encode("utf-8"))
        result = audit(encoded, redirect_binding=True)
        self.assertTrue(result.safe, result.to_dict())
        self.assertEqual(result.document["input_encoding"], "deflate")
        self.assertTrue(result.document["compressed"])

    def test_redirect_binding_truncated_stream_rejected(self):
        encoded = deflate_base64(valid_response().encode("utf-8"))
        compressed = base64.b64decode(encoded)
        truncated = base64.b64encode(compressed[:-2])
        result = audit(truncated, redirect_binding=True)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_COMPRESSION_TRUNCATED", result.codes())

    def test_redirect_binding_trailing_data_rejected(self):
        encoded = deflate_base64(valid_response().encode("utf-8"))
        compressed = base64.b64decode(encoded) + b"trailing"
        result = audit(base64.b64encode(compressed), redirect_binding=True)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_COMPRESSION_INVALID", result.codes())

    def test_redirect_binding_ratio_bomb_rejected(self):
        compressed_holder = zlib.compressobj(9, zlib.DEFLATED, -15)
        bomb = compressed_holder.compress(b"A" * 200000) + compressed_holder.flush()
        result = audit(base64.b64encode(bomb), redirect_binding=True)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_COMPRESSION_RATIO_EXCEEDED", result.codes())

    def test_memoryview_multidimensional_rejected_before_copy(self):
        view = memoryview(b"abcd").cast("B", shape=[2, 2])
        result = audit(view)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_INVALID_INPUT", result.codes())
        self.assertEqual(result.findings[0].detail.get("dims"), 2)

    def test_memoryview_noncontiguous_rejected_before_copy(self):
        view = memoryview(bytearray(b"abcdef"))[::2]
        result = audit(view)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_INVALID_INPUT", result.codes())

    def test_memoryview_nonbyte_format_rejected_before_copy(self):
        view = memoryview(array.array("H", [1, 2]))
        result = audit(view)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_INVALID_INPUT", result.codes())

    def test_invalid_input_type_returns_failure_result(self):
        result = audit(object())
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_INVALID_INPUT", result.codes())

    def test_invalid_utf8_bytes_rejected(self):
        result = audit(b"\xff\xfe\xfd")
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_INVALID_UTF8", result.codes())

    def test_utf16_pattern_rejected(self):
        result = audit(valid_response().encode("utf-16-le"))
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_INVALID_UTF8", result.codes())

    def test_doctype_and_entity_declaration_blocked(self):
        xml = "<!DOCTYPE x [<!ENTITY e \"x\">]>" + valid_response()
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN", result.codes())

    def test_unknown_entity_blocked(self):
        xml = valid_response().replace("user@example.com", "&customentity;")
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XML_ENTITY_FORBIDDEN", result.codes())

    def test_billion_laughs_style_entity_block_never_expands(self):
        xml = "<!DOCTYPE x [<!ENTITY a \"123456789\"><!ENTITY b \"&a;&a;&a;\">]>" + valid_response()
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XML_DOCTYPE_FORBIDDEN", result.codes())
        self.assertLess(len(json.dumps(result.to_dict())), 20000)

    def test_xinclude_alternate_prefix_blocked(self):
        xml = valid_response().replace(
            "</samlp:Response>",
            '<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="https://evil.example/x"/></samlp:Response>',
        )
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XML_XINCLUDE_FORBIDDEN", result.codes())

    def test_processing_instruction_blocked(self):
        xml = valid_response().replace("</samlp:Response>", "<?xml-stylesheet href=\"https://evil.example/x\"?></samlp:Response>")
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XML_PROCESSING_INSTRUCTION_FORBIDDEN", result.codes())

    def test_bidi_character_blocked_preparse(self):
        xml = valid_response().replace("user@example.com", "user\u202e@example.com")
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_BIDI_CONTROL_FORBIDDEN", result.codes())
        self.assertIn("PYSAMLCAGE_IDENTITY_UNICODE_CONFUSION", result.codes())

    def test_control_character_blocked(self):
        result = audit(valid_response().replace("user@example.com", "user\x01@example.com"))
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_XML_MALFORMED", result.codes())

    def test_result_is_immutable(self):
        result = audit(valid_response())
        with self.assertRaises(AttributeError):
            object.__setattr__(result, "safe", False)
        with self.assertRaises(AttributeError):
            object.__setattr__(result.stats, "elements", 0)

    def test_policy_is_immutable_even_with_object_setattr(self):
        with self.assertRaises(AttributeError):
            object.__setattr__(STRICT_POLICY, "max_bytes", 1)
        self.assertEqual(STRICT_POLICY.max_bytes, 262144)

    def test_policy_override_copies_string_collections(self):
        methods = ["rsa-sha256"]
        policy = create_saml_policy("strict", {"allowed_signature_methods": methods})
        methods.append("rsa-sha1")
        self.assertEqual(policy.allowed_signature_methods, ("rsa-sha256",))

    def test_finding_deep_freezes_caller_containers(self):
        detail = {"nested": {"items": [1, 2]}}
        finding = SamlFinding("PYSAMLCAGE_POLICY_VIOLATION", "test", "", detail)
        detail["nested"]["items"].append(3)
        self.assertEqual(finding.detail["nested"]["items"], (1, 2))
        with self.assertRaises(TypeError):
            finding.detail["nested"]["items"] = ()

    def test_max_findings_zero_fail_closed(self):
        policy = create_saml_policy("strict", {"max_findings": 0})
        result = audit(xsw3_forged_before_assertion(), policy=policy)
        self.assertFalse(result.safe)
        self.assertGreater(result.finding_count, 0)
        self.assertEqual(result.findings, ())
        self.assertTrue(result.findings_truncated)
        with self.assertRaises(SamlCageError) as caught:
            validate_saml_response(xsw3_forged_before_assertion(), policy=policy, **EXPECTATIONS)
        self.assertEqual(caught.exception.code, "PYSAMLCAGE_POLICY_VIOLATION")

    def test_finding_details_do_not_leak_nameid_secret(self):
        secret = "highly-sensitive-identity-123456789@example.com"
        xml = valid_response(assertion_options={"subject_options": {"nameid": secret}})
        xml = xml.replace(secret, secret + "<!-- -->.evil")
        result = audit(xml)
        self.assertFalse(result.safe)
        rendered = json.dumps(result.to_dict())
        self.assertNotIn(secret, rendered)
        self.assertIn("sha256_16", rendered)

    def test_all_eight_xsw_fixtures_are_rejected(self):
        fixtures = (
            xsw1_response_after_signature,
            xsw2_response_before_signature,
            xsw3_forged_before_assertion,
            xsw4_nested_inside_assertion,
            xsw5_original_at_end,
            xsw6_original_after_signature,
            xsw7_extensions_wrapped,
            xsw8_object_wrapped,
        )
        for index, factory in enumerate(fixtures, 1):
            with self.subTest(xsw=index):
                result = audit(factory())
                self.assertFalse(result.safe)
                self.assertTrue(any(code.startswith("PYSAMLCAGE_XSW") for code in result.codes()), result.codes())

    def test_replay_guard_detects_second_assertion_use(self):
        guard = ReplayGuard(ttl_seconds=300, max_entries=10)
        first = audit(valid_response(), replay_guard=guard)
        second = audit(valid_response(), replay_guard=guard)
        self.assertTrue(first.safe)
        self.assertFalse(second.safe)
        self.assertIn("PYSAMLCAGE_REPLAY_DETECTED", second.codes())

    def test_replay_guard_ttl_expiry(self):
        guard = ReplayGuard(ttl_seconds=10, max_entries=2)
        self.assertFalse(guard.check_and_register("a", now=100.0))
        self.assertTrue(guard.check_and_register("a", now=109.9))
        self.assertFalse(guard.check_and_register("a", now=110.1))

    def test_replay_guard_capacity_evicts_oldest(self):
        guard = ReplayGuard(ttl_seconds=100, max_entries=2)
        guard.check_and_register("a", now=0.0)
        guard.check_and_register("b", now=1.0)
        guard.check_and_register("c", now=2.0)
        self.assertFalse(guard.is_replay("a", now=3.0))
        self.assertTrue(guard.is_replay("b", now=3.0))
        self.assertTrue(guard.is_replay("c", now=3.0))

    def test_relay_state_safe_relative_path(self):
        result = audit_relay_state("/account/home")
        self.assertTrue(result.safe)
        self.assertEqual(result.normalized_form, "absolute-path")

    def test_relay_state_blocks_open_redirect(self):
        for value in ("https://evil.example/", "//evil.example/", "javascript:alert(1)", "/%2f/evil.example"):
            with self.subTest(value=value):
                self.assertFalse(audit_relay_state(value).safe)

    def test_presets_have_expected_names(self):
        self.assertEqual(STRICT_POLICY.name, "strict")
        self.assertEqual(ENTERPRISE_POLICY.name, "enterprise")
        self.assertEqual(AUDIT_ONLY_POLICY.name, "audit-only")
        self.assertIs(pysamlcage.get_policy("audit"), AUDIT_ONLY_POLICY)

    def test_version_and_public_exports(self):
        self.assertEqual(pysamlcage.__version__, "1.0.0")
        for name in ("audit_saml_response", "validate_saml_response", "is_safe_saml_response", "ReplayGuard", "audit_relay_state"):
            self.assertTrue(hasattr(pysamlcage, name), name)

    def test_assertion_id_is_not_leaked_in_replay_detail(self):
        guard = ReplayGuard(ttl_seconds=300, max_entries=10)
        audit(valid_response(), replay_guard=guard)
        result = audit(valid_response(), replay_guard=guard)
        rendered = json.dumps(result.to_dict())
        self.assertNotIn(ASSERTION_ID, rendered)
        self.assertIn("sha256_16", rendered)


if __name__ == "__main__":
    unittest.main()
