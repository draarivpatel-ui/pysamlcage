from __future__ import annotations

import unittest

from helpers import ASSERTION_ID, add_matrix_tests, audit, signature_xml, valid_response


def response_with_signature(**signature_options):
    return valid_response(assertion_options={"signature_override": signature_xml("#" + ASSERTION_ID, **signature_options)})


def expect_code(testcase, xml, code, **kwargs):
    result = audit(xml, **kwargs)
    testcase.assertFalse(result.safe)
    testcase.assertIn("PYSAMLCAGE_" + code, result.codes(), result.to_dict())


signature_algorithms = [
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
    "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
]
signature_cases = [(algorithm, "SIGNATURE_ALGORITHM_WEAK") for algorithm in signature_algorithms]
signature_cases += [
    ("https://evil.example/custom#rsa-sha999", "SIGNATURE_ALGORITHM_DENIED"),
    ("RSA-SHA256", "SIGNATURE_ALGORITHM_DENIED"),
    ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256/extra", "SIGNATURE_ALGORITHM_DENIED"),
    ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha1", "SIGNATURE_ALGORITHM_WEAK"),
]

digest_algorithms = [
    "http://www.w3.org/2000/09/xmldsig#sha1",
    "http://www.w3.org/2001/04/xmlenc#md5",
    "http://www.w3.org/2000/09/xmldsig#md5",
]
digest_cases = [(algorithm, "DIGEST_ALGORITHM_WEAK") for algorithm in digest_algorithms]
digest_cases += [
    ("https://evil.example/custom#sha999", "DIGEST_ALGORITHM_DENIED"),
    ("SHA256", "DIGEST_ALGORITHM_DENIED"),
    ("http://www.w3.org/2001/04/xmlenc#sha256/extra", "DIGEST_ALGORITHM_DENIED"),
]

transform_cases = [
    (("http://www.w3.org/TR/1999/REC-xslt-19991116",), "XSW_DANGEROUS_TRANSFORM"),
    (("http://www.w3.org/TR/xslt",), "XSW_DANGEROUS_TRANSFORM"),
    (("http://www.w3.org/TR/1999/REC-xpath-19991116",), "XSW_DANGEROUS_TRANSFORM"),
    (("http://www.w3.org/2002/06/xmldsig-filter2",), "XSW_DANGEROUS_TRANSFORM"),
    (("https://evil.example/xpath-filter",), "XSW_DANGEROUS_TRANSFORM"),
    (("https://evil.example/custom-transform",), "XSW_TRANSFORM_DENIED"),
    (("",), "XSW_TRANSFORM_DENIED"),
]

retrieval_cases = []
for uri in [
    "https://evil.example/key.xml",
    "http://169.254.169.254/latest/meta-data",
    "file:///etc/passwd",
    "//evil.example/key.xml",
    "ftp://evil.example/key",
    "gopher://evil.example/x",
    "data:text/xml,x",
]:
    key_info = '<ds:KeyInfo><ds:RetrievalMethod URI="%s"/></ds:KeyInfo>' % uri
    retrieval_cases.append((key_info, "RETRIEVAL_METHOD_SSRF"))


def signature_algorithm_case(testcase, algorithm, code):
    expect_code(testcase, response_with_signature(signature_algorithm=algorithm), code)


def digest_algorithm_case(testcase, algorithm, code):
    expect_code(testcase, response_with_signature(digest_algorithm=algorithm), code)


def transform_case(testcase, algorithms, code):
    expect_code(testcase, response_with_signature(transform_algorithms=algorithms), code)


def retrieval_case(testcase, key_info, code):
    expect_code(testcase, response_with_signature(key_info=key_info), code)


reference_cases = []
for index, uri in enumerate([
    "", "https://evil.example/assertion", "ftp://evil.example/x", "#does-not-exist",
    "#", "##double", "#_response123",
]):
    reference_cases.append((uri, index))


def reference_case(testcase, uri, index):
    xml = valid_response(assertion_options={"signature_override": signature_xml(uri)})
    result = audit(xml)
    testcase.assertFalse(result.safe)
    if index in (0, 4):
        testcase.assertIn("PYSAMLCAGE_XSW_REFERENCE_EMPTY", result.codes(), result.to_dict())
    elif index in (1, 2):
        testcase.assertIn("PYSAMLCAGE_XSW_REFERENCE_EXTERNAL", result.codes(), result.to_dict())
    elif index in (3, 5):
        testcase.assertIn("PYSAMLCAGE_XSW_REFERENCE_NOT_FOUND", result.codes(), result.to_dict())
    else:
        testcase.assertIn("PYSAMLCAGE_XSW_REFERENCE_NOT_ENCLOSING", result.codes(), result.to_dict())


multi_reference_cases = [
    signature_xml("#" + ASSERTION_ID, extra_reference='<ds:Reference URI="#' + ASSERTION_ID + '"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference>'),
    signature_xml("#" + ASSERTION_ID, extra_reference='<ds:Reference URI="#_other"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference>'),
    signature_xml("#" + ASSERTION_ID, signed_info_extra='<ds:Reference URI="#' + ASSERTION_ID + '"/>'),
]


def multi_reference_case(testcase, signature):
    expect_code(testcase, valid_response(assertion_options={"signature_override": signature}), "XSW_MULTIPLE_REFERENCES")


canonical_cases = []
for uri in [
    "https://evil.example/c14n",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315/extra",
    "",
    "C14N",
]:
    canonical_cases.append((uri, "CANONICALIZATION_DENIED"))


def canonical_case(testcase, uri, code):
    signature = signature_xml("#" + ASSERTION_ID).replace('Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"', 'Algorithm="' + uri + '"', 1)
    expect_code(testcase, valid_response(assertion_options={"signature_override": signature}), code)


class AlgorithmMatrixTests(unittest.TestCase):
    def test_allowed_rsa_sha256(self):
        result = audit(response_with_signature())
        self.assertTrue(result.safe, result.to_dict())

    def test_weak_algorithm_is_reported_in_audit_only(self):
        xml = response_with_signature(signature_algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1")
        result = audit(xml, policy="audit-only")
        self.assertFalse(result.safe)
        self.assertIn("PYSAMLCAGE_SIGNATURE_ALGORITHM_WEAK", result.codes())

    def test_keyinfo_x509_is_allowed_shape(self):
        xml = response_with_signature(key_info="<ds:KeyInfo><ds:X509Data><ds:X509Certificate>AA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo>")
        result = audit(xml)
        self.assertTrue(result.safe, result.to_dict())

    def test_keyinfo_keyvalue_is_allowed_shape(self):
        xml = response_with_signature(key_info="<ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AA==</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo>")
        result = audit(xml)
        self.assertTrue(result.safe, result.to_dict())


add_matrix_tests(AlgorithmMatrixTests, "sigalg", signature_cases, signature_algorithm_case)
add_matrix_tests(AlgorithmMatrixTests, "digestalg", digest_cases, digest_algorithm_case)
add_matrix_tests(AlgorithmMatrixTests, "transformalg", transform_cases, transform_case)
add_matrix_tests(AlgorithmMatrixTests, "retrieval", retrieval_cases, retrieval_case)
add_matrix_tests(AlgorithmMatrixTests, "reference", reference_cases, reference_case)
add_matrix_tests(AlgorithmMatrixTests, "multireference", multi_reference_cases, multi_reference_case)
add_matrix_tests(AlgorithmMatrixTests, "canonical", canonical_cases, canonical_case)

if __name__ == "__main__":
    unittest.main()
