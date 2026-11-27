from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import REPO_ROOT, add_matrix_tests, valid_response
from pysamlcage import neutralize_terminal, terminal_safe_data

ENV = dict(os.environ)
ENV["PYTHONPATH"] = str(REPO_ROOT / "src")


def run_cli(*args, input_data=None):
    return subprocess.run(
        [sys.executable, "-m", "pysamlcage"] + list(args),
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=ENV,
        cwd=str(REPO_ROOT),
        timeout=10,
    )


def saml_args():
    return [
        "--issuer", "https://idp.example",
        "--audience", "https://sp.example/entity",
        "--destination", "https://sp.example/acs",
        "--in-response-to", "_request123",
        "--now", "2026-01-01T00:02:00Z",
    ]


terminal_cases = [
    ("plain", "abc", "abc"),
    ("newline", "a\nb", "a\\x0ab"),
    ("carriage", "a\rb", "a\\x0db"),
    ("tab", "a\tb", "a\\x09b"),
    ("nul", "a\x00b", "a\\x00b"),
    ("escape", "a\x1bb", "a\\x1bb"),
    ("csi", "a\x1b[31mb", "a\\x1b[31mb"),
    ("delete", "a\x7fb", "a\\x7fb"),
    ("c1", "a\x85b", "a\\x85b"),
    ("zero-width", "a\u200bb", "a\\u200bb"),
    ("bidi", "a\u202eb", "a\\u202eb"),
    ("line-separator", "a\u2028b", "a\\u2028b"),
    ("paragraph-separator", "a\u2029b", "a\\u2029b"),
    ("bom", "a\ufeffb", "a\\ufeffb"),
    ("unicode-normal", "a\u00e9b", "a\u00e9b"),
    ("bell", "a\x07b", "a\\x07b"),
    ("backspace", "a\x08b", "a\\x08b"),
    ("vertical-tab", "a\x0bb", "a\\x0bb"),
    ("form-feed", "a\x0cb", "a\\x0cb"),
]


def terminal_case(testcase, label, value, expected):
    del label
    testcase.assertEqual(neutralize_terminal(value), expected)


def tracked_files():
    try:
        output = subprocess.run(
            ["git", "ls-files", "-z"], cwd=str(REPO_ROOT), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5
        ).stdout
        names = [item.decode("utf-8") for item in output.split(b"\0") if item]
    except (OSError, subprocess.SubprocessError):
        names = []
    if names:
        return [REPO_ROOT / name for name in names]
    skipped_dirs = {".git", "__pycache__", ".pytest_cache", "build", "dist"}
    files = []
    for root, dirs, filenames in os.walk(str(REPO_ROOT)):
        dirs[:] = [item for item in dirs if item not in skipped_dirs]
        for filename in filenames:
            if filename.endswith((".pyc", ".pyo")) or filename == ".DS_Store":
                continue
            files.append(Path(root) / filename)
    return files


def read_repo_files():
    result = []
    for path in tracked_files():
        try:
            result.append((path, path.read_text(encoding="utf-8")))
        except UnicodeDecodeError:
            pass
    return result


class CliHygieneMatrixTests(unittest.TestCase):
    def test_cli_audit_valid_stdin_exit_zero(self):
        proc = run_cli("audit", *saml_args(), input_data=valid_response().encode() + b"\n")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertIn(b"safe", proc.stdout)

    def test_cli_audit_invalid_exit_one(self):
        proc = run_cli("audit", *saml_args(), input_data=b"<broken/>")
        self.assertEqual(proc.returncode, 1)

    def test_cli_audit_json(self):
        proc = run_cli("audit", "--json", *saml_args(), input_data=valid_response().encode())
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout.decode())
        self.assertTrue(data["safe"])
        self.assertNotIn("\x1b", proc.stdout.decode())

    def test_cli_inspect_json(self):
        proc = run_cli("inspect", "--json", *saml_args(), input_data=valid_response().encode())
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout.decode())
        self.assertEqual(data["document"]["root"], "Response")

    def test_cli_inspect_malformed_exit_one(self):
        proc = run_cli("inspect", input_data=b"<broken>")
        self.assertEqual(proc.returncode, 1)

    def test_cli_audit_file(self):
        with tempfile.NamedTemporaryFile(delete=True) as handle:
            handle.write(valid_response().encode())
            handle.flush()
            proc = run_cli("audit", handle.name, *saml_args())
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())

    def test_cli_missing_file_exit_two(self):
        proc = run_cli("audit", "does-not-exist.xml")
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"PYSAMLCAGE_INVALID_INPUT", proc.stderr)

    def test_cli_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"1.0.0", proc.stdout)

    def test_cli_no_command_exit_two(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)

    def test_cli_base64(self):
        import base64
        proc = run_cli("audit", "--base64", *saml_args(), input_data=base64.b64encode(valid_response().encode()))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())

    def test_cli_deflate(self):
        import base64, zlib
        compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
        compressed = compressor.compress(valid_response().encode()) + compressor.flush()
        proc = run_cli("audit", "--redirect-binding", *saml_args(), input_data=base64.b64encode(compressed))
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())

    def test_cli_relay_safe(self):
        proc = run_cli("audit-relay-state", "safe-token")
        self.assertEqual(proc.returncode, 0)

    def test_cli_relay_unsafe(self):
        proc = run_cli("audit-relay-state", "javascript:alert(1)")
        self.assertEqual(proc.returncode, 1)

    def test_cli_relay_json(self):
        proc = run_cli("audit-relay-state", "javascript:alert(1)", "--json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout.decode())
        self.assertFalse(data["safe"])

    def test_cli_relay_stdin_invalid_utf8(self):
        proc = run_cli("audit-relay-state", input_data=b"\xff")
        self.assertEqual(proc.returncode, 2)

    def test_cli_output_neutralizes_control(self):
        xml = valid_response().replace("user@example.com", "user@example.com<!--\x1b-->x")
        proc = run_cli("audit", "--json", *saml_args(), input_data=xml.encode())
        self.assertNotIn("\x1b", proc.stdout.decode())

    def test_terminal_safe_data_recursive(self):
        data = terminal_safe_data({"a\x1b": ["x\n", {"b": "\u202e"}]})
        self.assertEqual(data, {"a\\x1b": ["x\\x0a", {"b": "\\u202e"}]})

    def test_hygiene_no_dashes(self):
        bad = []
        for path, text in read_repo_files():
            if chr(0x2014) in text or chr(0x2013) in text:
                bad.append(str(path))
        self.assertEqual(bad, [])

    def test_hygiene_no_local_paths(self):
        needle = "/" + "Users" + "/"
        bad = [str(path) for path, text in read_repo_files() if needle in text]
        self.assertEqual(bad, [])

    def test_hygiene_no_private_mailboxes(self):
        fragments = ["someone" + "@", "handle-redacted286" + "@"]
        bad = []
        for path, text in read_repo_files():
            if any(fragment in text for fragment in fragments):
                bad.append(str(path))
        self.assertEqual(bad, [])

    def test_hygiene_no_trailing_whitespace(self):
        bad = []
        for path, text in read_repo_files():
            for number, line in enumerate(text.splitlines(), 1):
                if line.endswith((" ", "\t")):
                    bad.append(str(path) + ":" + str(number))
        self.assertEqual(bad, [])

    def test_hygiene_python_39_markers(self):
        forbidden = ["tom" + "llib", "datetime" + ".UTC", "str.removeprefix" + " impossible sentinel"]
        bad = []
        for path, text in read_repo_files():
            if path.suffix == ".py" and any(item in text for item in forbidden[:2]):
                bad.append(str(path))
        self.assertEqual(bad, [])

    def test_hygiene_no_secret_prefixes(self):
        prefixes = ["sk" + "-", "ghp" + "_", "github_pat" + "_", "AK" + "IA", "xox" + "b-", "AI" + "za"]
        bad = []
        for path, text in read_repo_files():
            if any(prefix in text for prefix in prefixes):
                bad.append(str(path))
        self.assertEqual(bad, [])

    def test_hygiene_required_files(self):
        for name in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "pyproject.toml", "MANIFEST.in"):
            self.assertTrue((REPO_ROOT / name).is_file(), name)

    def test_hygiene_workflows(self):
        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text()
        publish = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text()
        self.assertIn("ubuntu-24.04", ci)
        self.assertIn("3.13", ci)
        self.assertIn("release", publish)
        self.assertIn("id-token: write", publish)
        self.assertNotIn("workflow_dispatch", publish)

    def test_hygiene_packaging(self):
        text = (REPO_ROOT / "pyproject.toml").read_text()
        self.assertIn('version = "1.0.0"', text)
        self.assertIn("dependencies = []", text)
        self.assertIn("py.typed", text)
        self.assertIn('license = "MIT"', text)

    def test_hygiene_no_compiled_files_tracked(self):
        bad = [str(path) for path in tracked_files() if "__pycache__" in str(path) or str(path).endswith(".pyc")]
        self.assertEqual(bad, [])


add_matrix_tests(CliHygieneMatrixTests, "terminal", terminal_cases, terminal_case)

if __name__ == "__main__":
    unittest.main()
