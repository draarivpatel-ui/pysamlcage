"""Command-line interface for pysamlcage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional

from . import __version__
from .errors import ERROR_CODES, SamlCageError
from .firewall import audit_saml_response
from .relay import audit_relay_state
from .terminal import neutralize_terminal, terminal_safe_data

_STDIN_EXTRA_LIMIT = 2097152


def _read_bounded_stream(stream: Any, limit: int) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise SamlCageError(
            ERROR_CODES["MAX_BYTES"],
            {"limit": limit, "actual": len(data)},
            "",
            "input exceeds the CLI byte bound",
        )
    return data


def _read_input(path: Optional[str], limit: int = _STDIN_EXTRA_LIMIT) -> bytes:
    if path is None or path == "-":
        data = _read_bounded_stream(sys.stdin.buffer, limit)
    else:
        try:
            with Path(path).open("rb") as handle:
                data = _read_bounded_stream(handle, limit)
        except OSError as exc:
            raise SamlCageError(ERROR_CODES["INVALID_INPUT"], {"operation": "read"}, "", "input file cannot be read") from exc
    if data.endswith(b"\n"):
        data = data[:-1]
    return data


def _print_json(value: Any) -> None:
    print(json.dumps(terminal_safe_data(value), sort_keys=True, separators=(",", ":")))


def _print_audit_text(result: Any) -> None:
    state = "safe" if result.safe else "unsafe"
    print("pysamlcage audit: " + state)
    print("findings: " + str(result.finding_count))
    for finding in result.findings:
        path = neutralize_terminal(finding.path or "-")
        print(neutralize_terminal(finding.code) + " " + path)


def _saml_kwargs(args: argparse.Namespace) -> dict:
    encoding = "xml"
    if args.base64:
        encoding = "base64"
    if args.redirect_binding:
        encoding = "deflate"
    return {
        "input_encoding": encoding,
        "base64_input": False,
        "redirect_binding": False,
        "expected_issuer": args.issuer,
        "expected_audience": args.audience,
        "expected_destination": args.destination,
        "expected_in_response_to": args.in_response_to,
        "now": args.now,
    }


def _audit_command(args: argparse.Namespace) -> int:
    data = _read_input(args.file)
    result = audit_saml_response(data, policy=args.policy, **_saml_kwargs(args))
    if args.json:
        _print_json(result.to_dict())
    else:
        _print_audit_text(result)
    return 0 if result.safe else 1


def _inspect_command(args: argparse.Namespace) -> int:
    data = _read_input(args.file)
    result = audit_saml_response(data, policy=args.policy, **_saml_kwargs(args))
    output = {
        "document": result.document and dict(result.document),
        "stats": result.stats.to_dict(),
        "safe": result.safe,
        "finding_count": result.finding_count,
    }
    if args.json:
        _print_json(output)
    else:
        print("pysamlcage inspect")
        if result.document is None:
            print("document: unavailable")
        else:
            for key in sorted(result.document):
                print(neutralize_terminal(key) + ": " + neutralize_terminal(result.document[key]))
        print("elements: " + str(result.stats.elements))
        print("assertions: " + str(result.stats.assertions))
        print("signatures: " + str(result.stats.signatures))
    return 0 if result.document is not None else 1


def _relay_command(args: argparse.Namespace) -> int:
    if args.value is None or args.value == "-":
        raw = _read_input("-")
        try:
            value = raw.decode("utf-8", "strict")
        except UnicodeDecodeError as exc:
            raise SamlCageError(ERROR_CODES["INVALID_UTF8"], {}, "", "RelayState stdin is not strict UTF-8") from exc
    else:
        value = args.value
    result = audit_relay_state(value, policy=args.policy)
    if args.json:
        _print_json(result.to_dict())
    else:
        print("pysamlcage relay-state: " + ("safe" if result.safe else "unsafe"))
        for finding in result.findings:
            print(neutralize_terminal(finding.code))
    return 0 if result.safe else 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pysamlcage",
        description="Zero-dependency SAML 2.0 XML security firewall",
    )
    parser.add_argument("--version", action="version", version="pysamlcage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_saml_arguments(target: argparse.ArgumentParser) -> None:
        target.add_argument("file", nargs="?", help="SAML XML or encoded input file, or stdin when omitted")
        target.add_argument("--policy", default="strict", choices=("strict", "enterprise", "audit-only", "audit"))
        target.add_argument("--base64", action="store_true", help="decode input as Base64 SAMLResponse")
        target.add_argument("--redirect-binding", action="store_true", help="decode Base64 raw-deflate HTTP redirect input")
        target.add_argument("--issuer")
        target.add_argument("--audience")
        target.add_argument("--destination")
        target.add_argument("--in-response-to")
        target.add_argument("--now")
        target.add_argument("--json", action="store_true")

    audit_parser = subparsers.add_parser("audit", help="audit a SAML response")
    add_saml_arguments(audit_parser)
    audit_parser.set_defaults(handler=_audit_command)

    inspect_parser = subparsers.add_parser("inspect", help="show bounded structural SAML metadata")
    add_saml_arguments(inspect_parser)
    inspect_parser.set_defaults(handler=_inspect_command)

    relay_parser = subparsers.add_parser("audit-relay-state", help="audit a RelayState value")
    relay_parser.add_argument("value", nargs="?", help="RelayState value, or stdin when omitted")
    relay_parser.add_argument("--policy", default="strict", choices=("strict", "enterprise", "audit-only", "audit"))
    relay_parser.add_argument("--json", action="store_true")
    relay_parser.set_defaults(handler=_relay_command)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except SamlCageError as error:
        print("pysamlcage error: " + neutralize_terminal(error.code), file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
