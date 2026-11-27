"""Bounded SAML input decoding for XML, form Base64, and redirect binding input."""
from __future__ import annotations

import base64
import collections
import math
import re
import zlib
from typing import Any, Optional, Tuple

from .errors import ERROR_CODES, SamlCageError
from .policy import SamlPolicy

InputDecode = collections.namedtuple(
    "InputDecode",
    ("text", "input_bytes", "encoded_bytes", "encoding", "compressed"),
)

_BASE64_BODY_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_ASCII_WHITESPACE = frozenset((9, 10, 13, 32))


def _err(code: str, message: str, **detail: Any) -> SamlCageError:
    return SamlCageError(ERROR_CODES[code], detail, "", message)


def utf8_len(text: str) -> int:
    count = 0
    for character in text:
        value = ord(character)
        if value <= 0x7F:
            count += 1
        elif value <= 0x7FF:
            count += 2
        elif 0xD800 <= value <= 0xDFFF:
            count += 3
        elif value <= 0xFFFF:
            count += 3
        else:
            count += 4
    return count


def _validate_memoryview_before_copy(view: memoryview, byte_cap: int) -> int:
    """Validate memoryview shape before copying a single byte.

    The nbytes, format, contiguity, item size, dimensions, strides, and
    suboffsets are inspected before tobytes is invoked. This ordering prevents
    a hostile or very large multi-dimensional buffer view from forcing an
    unbounded intermediate copy.
    """
    try:
        nbytes = view.nbytes
    except (TypeError, ValueError) as exc:
        raise _err("INVALID_INPUT", "memoryview byte length cannot be inspected before copying") from exc
    if type(nbytes) is not int or nbytes < 0:
        raise _err("INVALID_INPUT", "memoryview byte length is invalid", nbytes_type=type(nbytes).__name__)
    if nbytes > byte_cap:
        raise _err(
            "MAX_BYTES",
            "maximum XML byte length exceeded before copying memoryview",
            limit=byte_cap,
            actual=nbytes,
            pre_copy=True,
        )
    try:
        ndim = view.ndim
        itemsize = view.itemsize
        format_value = view.format
        contiguous = bool(view.contiguous)
        c_contiguous = bool(view.c_contiguous)
        strides = view.strides
        suboffsets = view.suboffsets
    except (TypeError, ValueError) as exc:
        raise _err("INVALID_INPUT", "memoryview layout cannot be inspected before copying") from exc
    if ndim != 1:
        raise _err("INVALID_INPUT", "memoryview must be one-dimensional before copying", dims=ndim)
    if itemsize != 1 or format_value not in ("B", "b", "c"):
        raise _err(
            "INVALID_INPUT",
            "memoryview must expose one-byte integer or character cells before copying",
            format=str(format_value),
            itemsize=itemsize,
        )
    if not contiguous or not c_contiguous:
        raise _err(
            "INVALID_INPUT",
            "memoryview must be contiguous before copying",
            contiguous=contiguous,
            c_contiguous=c_contiguous,
        )
    if strides not in (None, (1,)) or suboffsets not in (None, ()):
        raise _err("INVALID_INPUT", "memoryview has an unsafe stride or suboffset layout")
    return nbytes


def coerce_bytes(input_data: Any, byte_cap: int) -> Tuple[bytes, int]:
    """Copy or borrow a supported bytes-like value with pre-copy validation."""
    if isinstance(input_data, bytes):
        if len(input_data) > byte_cap:
            raise _err("MAX_BYTES", "maximum input byte length exceeded", limit=byte_cap, actual=len(input_data))
        return input_data, len(input_data)
    if isinstance(input_data, bytearray):
        actual = len(input_data)
        if actual > byte_cap:
            raise _err("MAX_BYTES", "maximum input byte length exceeded", limit=byte_cap, actual=actual)
        return bytes(input_data), actual
    if isinstance(input_data, memoryview):
        actual = _validate_memoryview_before_copy(input_data, byte_cap)
        try:
            copied = input_data.tobytes()
        except (TypeError, ValueError) as exc:
            raise _err("INVALID_INPUT", "memoryview could not be copied after layout validation") from exc
        if len(copied) != actual:
            raise _err("INVALID_INPUT", "memoryview copied byte count changed unexpectedly")
        return copied, actual
    raise _err("INVALID_INPUT", "expected XML text, bytes, bytearray, or memoryview", input_type=type(input_data).__name__)


def _input_to_bytes(input_data: Any, byte_cap: int) -> Tuple[bytes, int, bool]:
    if isinstance(input_data, str):
        byte_count = utf8_len(input_data)
        if byte_count > byte_cap:
            raise _err("MAX_BYTES", "maximum input byte length exceeded", limit=byte_cap, actual=byte_count)
        try:
            return input_data.encode("utf-8", "strict"), byte_count, True
        except UnicodeEncodeError as exc:
            raise _err("INVALID_UTF8", "input text cannot be represented as well-formed UTF-8") from exc
    data, byte_count = coerce_bytes(input_data, byte_cap)
    return data, byte_count, False


def _decode_utf8(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        raise _err("INVALID_UTF8", "input has a UTF-16 or UTF-32 byte pattern; UTF-8 is required")
    sample = data[:64]
    if len(sample) >= 8:
        even_zeros = 0
        odd_zeros = 0
        pairs = 0
        for index in range(0, len(sample) - 1, 2):
            pairs += 1
            if sample[index] == 0:
                even_zeros += 1
            if sample[index + 1] == 0:
                odd_zeros += 1
        if pairs and (even_zeros / float(pairs) > 0.6 or odd_zeros / float(pairs) > 0.6):
            raise _err("INVALID_UTF8", "input has a UTF-16 or UTF-32 byte pattern; UTF-8 is required")
    try:
        return data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise _err("INVALID_UTF8", "input is not well-formed UTF-8") from exc


def _base64_decode_bounded(encoded: bytes, policy: SamlPolicy) -> bytes:
    if len(encoded) > policy.max_encoded_bytes:
        raise _err(
            "MAX_ENCODED_BYTES",
            "maximum encoded SAML input length exceeded",
            limit=policy.max_encoded_bytes,
            actual=len(encoded),
        )
    compact = bytearray()
    whitespace = 0
    for byte in encoded:
        if byte in _ASCII_WHITESPACE:
            whitespace += 1
            continue
        compact.append(byte)
    if whitespace == len(encoded):
        raise _err("BASE64_INVALID", "Base64 SAML input is empty")
    body = bytes(compact)
    if len(body) % 4 != 0 or not _BASE64_BODY_RE.match(body.decode("ascii", "ignore")):
        raise _err("BASE64_INVALID", "Base64 SAML input has invalid characters or padding")
    try:
        decoded = base64.b64decode(body, validate=True)
    except (ValueError, TypeError) as exc:
        raise _err("BASE64_INVALID", "Base64 SAML input cannot be decoded") from exc
    if len(decoded) > policy.max_bytes:
        raise _err(
            "MAX_BYTES",
            "decoded SAML input exceeds the XML byte cap",
            limit=policy.max_bytes,
            actual=len(decoded),
        )
    return decoded


def _check_inflation(output_size: int, compressed_size: int, policy: SamlPolicy) -> None:
    if output_size > policy.max_bytes:
        raise _err(
            "MAX_BYTES",
            "inflated SAML input exceeds the XML byte cap",
            limit=policy.max_bytes,
            actual=output_size,
        )
    denominator = max(1, compressed_size)
    ratio = output_size / float(denominator)
    if math.isfinite(ratio) and ratio > policy.max_inflation_ratio:
        raise _err(
            "COMPRESSION_RATIO_EXCEEDED",
            "deflate expansion ratio exceeded the configured bound",
            ratio=int(ratio),
            limit=policy.max_inflation_ratio,
        )


def _inflate_raw_deflate_bounded(compressed: bytes, policy: SamlPolicy) -> bytes:
    if not compressed:
        raise _err("COMPRESSION_INVALID", "redirect binding compressed input is empty")
    decompressor = zlib.decompressobj(-15)
    output = bytearray()
    offset = 0
    pending = b""
    while offset < len(compressed) or pending:
        if not pending:
            end = min(len(compressed), offset + 1024)
            pending = compressed[offset:end]
            offset = end
        allowance = policy.max_bytes + 1 - len(output)
        if allowance <= 0:
            _check_inflation(len(output) + 1, len(compressed), policy)
        try:
            piece = decompressor.decompress(pending, allowance)
        except zlib.error as exc:
            raise _err("COMPRESSION_INVALID", "redirect binding input is not valid raw deflate") from exc
        output.extend(piece)
        _check_inflation(len(output), len(compressed), policy)
        pending = decompressor.unconsumed_tail
        if not pending and not piece and offset >= len(compressed) and not decompressor.eof:
            break
    allowance = policy.max_bytes + 1 - len(output)
    try:
        tail = decompressor.flush(allowance)
    except zlib.error as exc:
        raise _err("COMPRESSION_INVALID", "redirect binding input cannot be fully inflated") from exc
    output.extend(tail)
    _check_inflation(len(output), len(compressed), policy)
    if not decompressor.eof:
        raise _err("COMPRESSION_TRUNCATED", "redirect binding compressed stream is truncated")
    if decompressor.unused_data:
        raise _err("COMPRESSION_INVALID", "redirect binding compressed stream has trailing data")
    return bytes(output)


def _looks_like_xml(data: bytes) -> bool:
    index = 0
    while index < len(data) and data[index] in _ASCII_WHITESPACE:
        index += 1
    return index < len(data) and data[index] == 0x3C


def _try_auto_base64(data: bytes, policy: SamlPolicy) -> Optional[bytes]:
    if len(data) > policy.max_encoded_bytes:
        return None
    compact = bytes(byte for byte in data if byte not in _ASCII_WHITESPACE)
    if not compact or len(compact) % 4 != 0 or not _BASE64_BODY_RE.match(compact.decode("ascii", "ignore")):
        return None
    try:
        decoded = base64.b64decode(compact, validate=True)
    except (ValueError, TypeError):
        return None
    if len(decoded) > policy.max_bytes:
        raise _err(
            "MAX_BYTES",
            "decoded SAML input exceeds the XML byte cap",
            limit=policy.max_bytes,
            actual=len(decoded),
        )
    return decoded if _looks_like_xml(decoded) else None


def normalize_saml_input(
    input_data: Any,
    policy: SamlPolicy,
    input_encoding: str = "auto",
    base64_input: bool = False,
    redirect_binding: bool = False,
) -> InputDecode:
    """Normalize raw XML, Base64 POST, or raw-deflate redirect input."""
    if base64_input and input_encoding == "auto":
        input_encoding = "base64"
    if redirect_binding:
        input_encoding = "deflate"
    if input_encoding not in ("auto", "xml", "base64", "deflate"):
        raise _err("INVALID_INPUT", "input encoding must be auto, xml, base64, or deflate")

    if input_encoding in ("base64", "deflate"):
        encoded_length = None
        if isinstance(input_data, str):
            encoded_length = utf8_len(input_data)
        elif isinstance(input_data, (bytes, bytearray)):
            encoded_length = len(input_data)
        elif isinstance(input_data, memoryview):
            try:
                encoded_length = input_data.nbytes
            except (TypeError, ValueError):
                encoded_length = None
        if encoded_length is not None and encoded_length > policy.max_encoded_bytes:
            raise _err(
                "MAX_ENCODED_BYTES",
                "maximum encoded SAML input length exceeded before copying",
                limit=policy.max_encoded_bytes,
                actual=encoded_length,
                pre_copy=True,
            )
    if input_encoding == "xml":
        cap = policy.max_bytes
    elif input_encoding in ("base64", "deflate"):
        cap = policy.max_encoded_bytes
    else:
        cap = max(policy.max_bytes, policy.max_encoded_bytes)
    data, byte_count, _from_text = _input_to_bytes(input_data, cap)
    encoded_bytes = 0
    compressed = False
    xml_bytes = data
    actual_encoding = "xml"

    if input_encoding == "deflate":
        encoded_bytes = len(data)
        compressed_bytes = _base64_decode_bounded(data, policy)
        xml_bytes = _inflate_raw_deflate_bounded(compressed_bytes, policy)
        compressed = True
        actual_encoding = "deflate"
    elif input_encoding == "base64":
        encoded_bytes = len(data)
        xml_bytes = _base64_decode_bounded(data, policy)
        actual_encoding = "base64"
    elif input_encoding == "auto" and not _looks_like_xml(data):
        decoded = _try_auto_base64(data, policy)
        if decoded is not None:
            encoded_bytes = len(data)
            xml_bytes = decoded
            actual_encoding = "base64"

    if len(xml_bytes) > policy.max_bytes:
        raise _err("MAX_BYTES", "maximum XML byte length exceeded", limit=policy.max_bytes, actual=len(xml_bytes))
    text = _decode_utf8(xml_bytes)
    if text.startswith("\ufeff"):
        text = text[1:]
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return InputDecode(text, byte_count, encoded_bytes, actual_encoding, compressed)


__all__ = ("InputDecode", "normalize_saml_input", "coerce_bytes", "utf8_len")
