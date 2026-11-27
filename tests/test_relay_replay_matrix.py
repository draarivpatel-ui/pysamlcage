from __future__ import annotations

import threading
import unittest

from helpers import add_matrix_tests, audit, valid_response
from pysamlcage import ERROR_CODES, ReplayGuard, audit_relay_state, validate_relay_state
from pysamlcage.errors import SamlCageError


def relay_attack(testcase, value, code):
    result = audit_relay_state(value)
    testcase.assertFalse(result.safe)
    testcase.assertIn("PYSAMLCAGE_" + code, result.codes(), result.to_dict())


def relay_safe(testcase, value, form):
    result = audit_relay_state(value)
    testcase.assertTrue(result.safe, result.to_dict())
    testcase.assertEqual(result.normalized_form, form)


scheme_values = [
    "javascript:alert(1)", "JavaScript:alert(1)", "javascript%3aalert(1)",
    "data:text/html,x", "DATA:x", "data%3ax", "vbscript:msgbox(1)",
    "https://evil.example", "http://evil.example", "HTTPS://evil.example",
    "https%3a%2f%2fevil.example", "ftp://evil.example", "file:///etc/passwd",
    "mailto:user@example.com", "intent://x", "chrome://settings",
    "about:blank", "blob:abc", "tel:123", "sms:123",
    "java%73cript:alert(1)", "%6aavascript:alert(1)", "jav\tascript:alert(1)",
    "java\nscript:alert(1)", " javascript:alert(1)",
]
scheme_cases = [(value, "RELAY_STATE_SCHEME") for value in scheme_values]

network_values = [
    "//evil.example", "///evil.example", "//evil.example/path",
    "\\\\evil.example", "\\/evil.example", "/\\evil.example",
    "%2f%2fevil.example", "%252f%252fevil.example", "%5c%5cevil.example",
    "//user@evil.example", "//evil.example@good.example", "//169.254.169.254/latest/meta-data",
    "//127.0.0.1", "//localhost", "//0.0.0.0", "//[::1]",
    "/\\evil.example/path", "\\/evil.example/path", "a\\b", "/a\\b",
]
network_cases = [(value, "RELAY_STATE_PROTOCOL_RELATIVE") for value in network_values]

control_values = [
    "a\rb", "a\nb", "a\r\nb", "a\tb", "a\x00b", "a\x01b", "a\x1bb", "a\x7fb", "a\x85b",
    "a%0db", "a%0ab", "a%00b", "a%1bb", "a%7fb", "a%09b",
    "a\u200bb", "a\u202eb", "a\u2060b", "a\ufeffb", "a\u2028b", "a\u2029b",
]
control_cases = [(value, "RELAY_STATE_CONTROL") for value in control_values]

crlf_values = ["a\rb", "a\nb", "%0d%0aLocation: x", "a%250d%250ab", "\r\n", "a\r", "a\n"]
crlf_cases = [(value, "RELAY_STATE_CRLF") for value in crlf_values]

unsafe_values = [
    "../secret", "./secret", ".hidden", "..", ".", "..%2fsecret", ".%2fsecret",
    "a b", "hello world", "a<b", "a>b", "a\"b", "a'b", "a`b", "a{b", "a}b", "a|b", "a^b",
    "/%2e%2e/x", "a%zzb", "a%ff%feb", "a\xc3\x28b", "a%3cb%3e", "a%22b", "a%60b",
]
unsafe_cases = []
for value in unsafe_values:
    unsafe_cases.append((value, "RELAY_STATE_UNSAFE"))

safe_token_values = [
    "abc", "ABC", "0123456789", "a-b_c.d~e", "x" * 512,
    "SAMLRequestToken123", "~", "-", "_", "a.b-c_d~e",
]
safe_token_cases = [(value, "token") for value in safe_token_values]

safe_path_values = [
    "/dashboard", "/a/b/c", "/a?x=1", "/a#frag",
    "/saml/acs", "/", "/deeply/nested/path/with?query=1&x=2",
]
safe_path_cases = [(value, "absolute-path") for value in safe_path_values]

safe_relative_values = [
    "dashboard/home", "a/b/c", "path?x=1", "path#x", "a/b?next=%2fdashboard",
]
safe_relative_cases = [(value, "relative-path") for value in safe_relative_values]

nonstring_values = [None, 1, 1.5, True, b"abc", bytearray(b"abc"), ["abc"], {"a": 1}, object()]
nonstring_cases = [(value, "RELAY_STATE_INVALID_TYPE") for value in nonstring_values]


def relay_length(testcase, length, limit, expected):
    result = audit_relay_state("a" * length, max_length=limit)
    testcase.assertEqual(result.safe, expected, result.to_dict())
    if not expected:
        testcase.assertIn(ERROR_CODES["RELAY_STATE_TOO_LONG"], result.codes())


length_cases = [
    (1, 1, True), (8, 8, True), (9, 8, False), (512, 512, True), (513, 512, False),
    (8192, 8192, True), (8193, 8192, False),
]


def invalid_max_length(testcase, value):
    with testcase.assertRaises(SamlCageError):
        audit_relay_state("abc", max_length=value)


invalid_limit_cases = [0, -1, 8193, True, False, 1.5, "8"]


class RelayReplayMatrixTests(unittest.TestCase):
    def test_empty_relay_state_is_safe(self):
        result = audit_relay_state("")
        self.assertTrue(result.safe)
        self.assertEqual(result.normalized_form, "empty")

    def test_validate_relay_state_raises(self):
        with self.assertRaises(SamlCageError) as cm:
            validate_relay_state("javascript:alert(1)")
        self.assertEqual(cm.exception.code, ERROR_CODES["RELAY_STATE_SCHEME"])

    def test_validate_relay_state_returns_result(self):
        result = validate_relay_state("token")
        self.assertTrue(result.safe)

    def test_policy_length_override(self):
        result = audit_relay_state("a" * 300, max_length=128)
        self.assertFalse(result.safe)

    def test_audit_relay_result_immutable(self):
        result = audit_relay_state("javascript:alert(1)")
        with self.assertRaises(AttributeError):
            result.safe = True

    def test_replay_first_use_safe_second_replay(self):
        guard = ReplayGuard(ttl_seconds=300, max_entries=10)
        xml = valid_response()
        first = audit(xml, replay_guard=guard)
        second = audit(xml, replay_guard=guard)
        self.assertTrue(first.safe, first.to_dict())
        self.assertFalse(second.safe)
        self.assertIn(ERROR_CODES["REPLAY_DETECTED"], second.codes())

    def test_replay_expires_at_ttl(self):
        guard = ReplayGuard(ttl_seconds=10, max_entries=10)
        self.assertFalse(guard.check_and_register("a", now=100.0))
        self.assertTrue(guard.check_and_register("a", now=109.999))
        self.assertFalse(guard.check_and_register("a", now=110.0))

    def test_replay_capacity_evicts_oldest(self):
        guard = ReplayGuard(ttl_seconds=100, max_entries=2)
        guard.check_and_register("a", now=0.0)
        guard.check_and_register("b", now=1.0)
        guard.check_and_register("c", now=2.0)
        self.assertFalse(guard.is_replay("a", now=3.0))
        self.assertTrue(guard.is_replay("b", now=3.0))
        self.assertTrue(guard.is_replay("c", now=3.0))

    def test_replay_len_and_snapshot(self):
        guard = ReplayGuard(ttl_seconds=10, max_entries=3)
        guard.register("a", now=0.0)
        guard.register("b", now=1.0)
        self.assertEqual(guard.snapshot_size(now=2.0), 2)
        self.assertEqual(guard.snapshot_size(now=11.0), 0)

    def test_replay_clear(self):
        guard = ReplayGuard()
        guard.register("a", now=0.0)
        guard.clear()
        self.assertFalse(guard.is_replay("a", now=1.0))

    def test_replay_thread_atomicity(self):
        guard = ReplayGuard(ttl_seconds=60, max_entries=100)
        outcomes = []
        threads = [threading.Thread(target=lambda: outcomes.append(guard.check_and_register("same", now=0.0))) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(outcomes.count(False), 1)
        self.assertEqual(outcomes.count(True), 19)

    def test_replay_rejects_wrong_guard_type(self):
        with self.assertRaises(SamlCageError):
            audit(valid_response(), replay_guard=object())

    def test_replay_identifier_boundary(self):
        guard = ReplayGuard()
        guard.check_and_register("x" * 1024, now=0.0)
        with self.assertRaises(SamlCageError):
            guard.check_and_register("x" * 1025, now=0.0)


add_matrix_tests(RelayReplayMatrixTests, "relay_scheme", scheme_cases, relay_attack)
add_matrix_tests(RelayReplayMatrixTests, "relay_network", network_cases, relay_attack)
add_matrix_tests(RelayReplayMatrixTests, "relay_control", control_cases, relay_attack)
add_matrix_tests(RelayReplayMatrixTests, "relay_crlf", crlf_cases, relay_attack)
add_matrix_tests(RelayReplayMatrixTests, "relay_unsafe", unsafe_cases, relay_attack)
add_matrix_tests(RelayReplayMatrixTests, "relay_token", safe_token_cases, relay_safe)
add_matrix_tests(RelayReplayMatrixTests, "relay_path", safe_path_cases, relay_safe)
add_matrix_tests(RelayReplayMatrixTests, "relay_relative", safe_relative_cases, relay_safe)
add_matrix_tests(RelayReplayMatrixTests, "relay_nonstring", nonstring_cases, relay_attack)
add_matrix_tests(RelayReplayMatrixTests, "relay_length", length_cases, relay_length)
add_matrix_tests(RelayReplayMatrixTests, "relay_badlimit", invalid_limit_cases, invalid_max_length)

if __name__ == "__main__":
    unittest.main()
