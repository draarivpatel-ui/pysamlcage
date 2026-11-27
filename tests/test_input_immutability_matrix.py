from __future__ import annotations

import array
import base64
import unittest
import zlib

from helpers import add_matrix_tests, audit, valid_response
from pysamlcage import (
    ERROR_CODES,
    SamlAuditResult,
    SamlFinding,
    SamlStats,
    create_saml_policy,
)
from pysamlcage.errors import SamlCageError


def deflate_b64(data):
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    compressed = compressor.compress(data) + compressor.flush()
    return base64.b64encode(compressed)


def expect_code(testcase, data, code, **kwargs):
    result = audit(data, **kwargs)
    testcase.assertFalse(result.safe)
    testcase.assertIn("PYSAMLCAGE_" + code, result.codes(), result.to_dict())


valid_xml = valid_response()
valid_bytes = valid_xml.encode("utf-8")

input_valid_cases = [
    ("str", valid_xml),
    ("bytes", valid_bytes),
    ("bytearray", bytearray(valid_bytes)),
    ("memoryview", memoryview(valid_bytes)),
    ("memoryview-cast-c", memoryview(valid_bytes).cast("c")),
    ("memoryview-cast-b", memoryview(valid_bytes).cast("b")),
    ("memoryview-slice-contiguous", memoryview(valid_bytes + b"xx")[:-2]),
    ("bom", b"\xef\xbb\xbf" + valid_bytes),
]


def input_valid(testcase, label, data):
    del label
    result = audit(data)
    testcase.assertTrue(result.safe, result.to_dict())


def input_invalid_type(testcase, data):
    expect_code(testcase, data, "INVALID_INPUT")


input_type_cases = [None, 1, 1.5, True, object(), ["x"], {"x": 1}, (("x",),), (set(("x",)),)]


def memoryview_attack(testcase, label, data):
    del label
    expect_code(testcase, data, "INVALID_INPUT")


memoryview_cases = [
    ("strided", memoryview(valid_bytes + valid_bytes)[::2]),
    ("reversed", memoryview(valid_bytes)[::-1]),
    ("unsigned-short", memoryview(array.array("H", [60, 62]))),
    ("signed-short", memoryview(array.array("h", [60, 62]))),
    ("unsigned-int", memoryview(array.array("I", [60, 62]))),
    ("float", memoryview(array.array("f", [1.0]))),
    ("double", memoryview(array.array("d", [1.0]))),
]


def memoryview_cap(testcase):
    policy = create_saml_policy("strict", {"max_bytes": 1024})
    result = audit(memoryview(valid_bytes), policy=policy, input_encoding="xml")
    testcase.assertFalse(result.safe)
    testcase.assertIn(ERROR_CODES["MAX_BYTES"], result.codes())
    finding = result.findings[result.codes().index(ERROR_CODES["MAX_BYTES"])]
    testcase.assertTrue(finding.detail.get("pre_copy"))


def compressed_valid(testcase):
    result = audit(deflate_b64(valid_bytes), input_encoding="deflate")
    testcase.assertTrue(result.safe, result.to_dict())
    testcase.assertTrue(result.document["compressed"])


def compressed_auto_not_enabled(testcase):
    result = audit(deflate_b64(valid_bytes), input_encoding="xml")
    testcase.assertFalse(result.safe)


compression_cases = [
    ("empty", b"", "BASE64_INVALID"),
    ("not-deflate", base64.b64encode(b"not compressed"), "COMPRESSION_INVALID"),
    ("zlib-wrapper", base64.b64encode(zlib.compress(valid_bytes)), "COMPRESSION_INVALID"),
    ("gzip-ish", base64.b64encode(b"\x1f\x8b" + b"x" * 20), "COMPRESSION_INVALID"),
    ("truncated", base64.b64encode(base64.b64decode(deflate_b64(valid_bytes))[:-2]), "COMPRESSION_TRUNCATED"),
    ("trailing", base64.b64encode(base64.b64decode(deflate_b64(valid_bytes)) + b"x"), "COMPRESSION_INVALID"),
    ("bad-base64", b"!!!!", "BASE64_INVALID"),
]


def compression_attack(testcase, label, data, code):
    del label
    result = audit(data, input_encoding="deflate")
    testcase.assertFalse(result.safe)
    testcase.assertIn("PYSAMLCAGE_" + code, result.codes(), result.to_dict())


def compression_ratio(testcase):
    payload = b"A" * 20000
    policy = create_saml_policy("strict", {"max_inflation_ratio": 4})
    result = audit(deflate_b64(payload), input_encoding="deflate", policy=policy)
    testcase.assertFalse(result.safe)
    testcase.assertIn(ERROR_CODES["COMPRESSION_RATIO_EXCEEDED"], result.codes())


def compression_output_cap(testcase):
    payload = valid_bytes + b" " * 1800
    policy = create_saml_policy("strict", {"max_bytes": 2048, "max_inflation_ratio": 1000})
    result = audit(deflate_b64(payload), input_encoding="deflate", policy=policy)
    testcase.assertFalse(result.safe)
    testcase.assertIn(ERROR_CODES["MAX_BYTES"], result.codes())


def compression_encoded_cap(testcase):
    policy = create_saml_policy("strict", {"max_bytes": 128, "max_encoded_bytes": 128})
    result = audit(deflate_b64(valid_bytes), input_encoding="deflate", policy=policy)
    testcase.assertFalse(result.safe)
    testcase.assertIn(ERROR_CODES["MAX_ENCODED_BYTES"], result.codes())


base64_matrix = []
encoded = base64.b64encode(valid_bytes)
for label, transform in [
    ("plain", encoded),
    ("newline", encoded[:20] + b"\n" + encoded[20:]),
    ("crlf", encoded[:20] + b"\r\n" + encoded[20:]),
    ("spaces", encoded[:20] + b"  " + encoded[20:]),
    ("tab", encoded[:20] + b"\t" + encoded[20:]),
]:
    base64_matrix.append((label, transform, True))
for label, transform in [
    ("badpad", encoded[:-2]),
    ("extra-equals", encoded + b"="),
    ("interior-equals", encoded[:8] + b"=" + encoded[8:]),
    ("urlsafe", encoded.replace(b"+", b"-").replace(b"/", b"_")),
    ("nul", encoded[:10] + b"\x00" + encoded[10:]),
]:
    base64_matrix.append((label, transform, False))


def base64_case(testcase, label, data, expected):
    del label
    result = audit(data, input_encoding="base64")
    testcase.assertEqual(result.safe, expected, result.to_dict())


def auto_base64(testcase):
    result = audit(base64.b64encode(valid_bytes))
    testcase.assertTrue(result.safe, result.to_dict())
    testcase.assertEqual(result.document["input_encoding"], "base64")


immutable_targets = []


class InputImmutabilityMatrixTests(unittest.TestCase):
    def test_memoryview_cap_precopy(self):
        memoryview_cap(self)

    def test_compressed_valid(self):
        compressed_valid(self)

    def test_compressed_xml_mode_rejected(self):
        compressed_auto_not_enabled(self)

    def test_compression_ratio(self):
        compression_ratio(self)

    def test_compression_output_cap(self):
        compression_output_cap(self)

    def test_compression_encoded_cap(self):
        compression_encoded_cap(self)

    def test_auto_base64_detected(self):
        auto_base64(self)

    def test_policy_immutable_assignment(self):
        policy = create_saml_policy("strict")
        with self.assertRaises(AttributeError):
            policy.max_bytes = 1

    def test_policy_immutable_object_setattr(self):
        policy = create_saml_policy("strict")
        with self.assertRaises(AttributeError):
            object.__setattr__(policy, "max_bytes", 1)

    def test_policy_input_list_copied(self):
        methods = ["rsa-sha256"]
        policy = create_saml_policy("strict", {"allowed_signature_methods": methods})
        methods.append("rsa-sha1")
        self.assertEqual(policy.allowed_signature_methods, ("rsa-sha256",))

    def test_finding_detail_immutable(self):
        result = audit(valid_xml.replace("user@example.com", "user@example.com<!-- -->x"))
        finding = result.findings[0]
        with self.assertRaises(TypeError):
            finding.detail["x"] = 1

    def test_result_immutable_assignment(self):
        result = audit(valid_xml)
        with self.assertRaises(AttributeError):
            result.safe = False

    def test_result_object_setattr_blocked(self):
        result = audit(valid_xml)
        with self.assertRaises(AttributeError):
            object.__setattr__(result, "safe", False)

    def test_document_mapping_immutable(self):
        result = audit(valid_xml)
        with self.assertRaises(TypeError):
            result.document["root"] = "x"

    def test_to_dict_mutation_does_not_reenter(self):
        result = audit(valid_xml)
        output = result.to_dict()
        output["document"]["root"] = "changed"
        self.assertEqual(result.document["root"], "Response")

    def test_max_findings_zero_fail_closed(self):
        policy = create_saml_policy("strict", {"max_findings": 0})
        result = audit("<xml/>", policy=policy)
        self.assertFalse(result.safe)
        self.assertEqual(len(result.findings), 0)
        self.assertGreater(result.finding_count, 0)
        self.assertTrue(result.findings_truncated)

    def test_no_raw_xml_secret_in_error(self):
        secret = "ssn-000-00-0000-secret"
        xml = valid_xml.replace("user@example.com", secret + "<!-- -->x")
        result = audit(xml)
        self.assertFalse(result.safe)
        self.assertNotIn(secret, str(result.to_dict()))

    def test_validate_raises_typed_error(self):
        from pysamlcage import validate_saml_response
        with self.assertRaises(SamlCageError) as cm:
            validate_saml_response("<broken>")
        self.assertTrue(cm.exception.code.startswith("PYSAMLCAGE_"))
        self.assertTrue(hasattr(cm.exception, "result"))

    def test_is_safe_boolean(self):
        from pysamlcage import is_safe_saml_response
        self.assertTrue(is_safe_saml_response(valid_xml, now="2026-01-01T00:02:00Z"))
        self.assertFalse(is_safe_saml_response("<broken>", now="2026-01-01T00:02:00Z"))

    def test_stats_immutable(self):
        stats = SamlStats(input_bytes=1)
        with self.assertRaises(AttributeError):
            stats.input_bytes = 2

    def test_finding_constructor_validation(self):
        with self.assertRaises(ValueError):
            SamlFinding("BAD", "message")
        with self.assertRaises(ValueError):
            SamlFinding("PYSAMLCAGE_X", "")

    def test_result_constructor_validation(self):
        with self.assertRaises(ValueError):
            SamlAuditResult(True, (SamlFinding("PYSAMLCAGE_XML_BLOCKED", "x"),), 0, False, SamlStats(), None, create_saml_policy("strict"))

    def test_input_mutation_bytearray_copied(self):
        data = bytearray(valid_bytes)
        result = audit(data)
        data[0:1] = b"X"
        self.assertTrue(result.safe)


add_matrix_tests(InputImmutabilityMatrixTests, "inputvalid", input_valid_cases, input_valid)
add_matrix_tests(InputImmutabilityMatrixTests, "inputtype", input_type_cases, input_invalid_type)
add_matrix_tests(InputImmutabilityMatrixTests, "memoryview", memoryview_cases, memoryview_attack)
add_matrix_tests(InputImmutabilityMatrixTests, "compression", compression_cases, compression_attack)
add_matrix_tests(InputImmutabilityMatrixTests, "base64shape", base64_matrix, base64_case)

if __name__ == "__main__":
    unittest.main()
