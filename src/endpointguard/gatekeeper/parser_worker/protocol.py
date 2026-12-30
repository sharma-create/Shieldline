"""Strict, bounded message contract for a future isolated parser process.

Messages contain metadata and digests only; the worker input is transported
separately. A worker-reported digest is a claim, not attestation; parser IDs
are consistency fields, not authentication. The future transport must provide
local OS access control. This module does not start a worker or parse files.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any

PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 4096
MAX_INPUT_BYTES = 256 * 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_FINDINGS = 256
MAX_ATTRIBUTES_PER_FINDING = 16
MAX_ATTRIBUTE_TEXT = 512
MAX_JSON_DEPTH = 8

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
_CODE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")


class ProtocolError(ValueError):
    """Message is malformed, over budget, or not bound to its request."""


class ParseStatus(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    FAILED = "failed"
    UNSUPPORTED = "unsupported"


def _valid_text(value: object, *, name: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ProtocolError(f"invalid {name}")
    if any(unicodedata.category(ch) in {"Cc", "Cf", "Cs"} for ch in value):
        raise ProtocolError(f"invalid control character in {name}")
    return value


@dataclass(frozen=True, slots=True)
class ParserRequest:
    """Coordinator-created identity for one exact staged input."""

    request_id: str
    parser_id: str
    parser_version: str
    input_sha256: str
    input_size: int
    version: int = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != PROTOCOL_VERSION:
            raise ProtocolError("unsupported protocol version")
        if not isinstance(self.request_id, str) or not _REQUEST_ID.fullmatch(self.request_id):
            raise ProtocolError("invalid request id")
        if not isinstance(self.parser_id, str) or not _CODE.fullmatch(self.parser_id):
            raise ProtocolError("invalid parser id")
        _valid_text(self.parser_version, name="parser version", maximum=64)
        if not isinstance(self.input_sha256, str) or not _SHA256.fullmatch(self.input_sha256):
            raise ProtocolError("invalid input digest")
        if isinstance(self.input_size, bool) or not isinstance(self.input_size, int):
            raise ProtocolError("invalid input size")
        if not 0 <= self.input_size <= MAX_INPUT_BYTES:
            raise ProtocolError("input exceeds protocol size budget")


def create_request(parser_id: str, parser_version: str,
                   input_sha256: str, input_size: int) -> ParserRequest:
    """Create a request after the coordinator has staged and hashed its input."""
    return ParserRequest(uuid.uuid4().hex, parser_id, parser_version, input_sha256, input_size)


@dataclass(frozen=True, slots=True)
class WorkerFinding:
    """Small bounded fact returned by a worker; not a verdict or action."""

    code: str
    title: str
    attributes: tuple[tuple[str, str | int | float | bool | None], ...] = ()

    def __post_init__(self) -> None:
        _valid_text(self.code, name="finding code", maximum=128)
        if not _CODE.fullmatch(self.code):
            raise ProtocolError("invalid finding code")
        _valid_text(self.title, name="finding title", maximum=512)
        if not isinstance(self.attributes, tuple):
            raise ProtocolError("finding attributes must be immutable pairs")
        if len(self.attributes) > MAX_ATTRIBUTES_PER_FINDING:
            raise ProtocolError("too many finding attributes")
        seen: set[str] = set()
        for pair in self.attributes:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ProtocolError("invalid finding attribute pair")
            key, value = pair
            _valid_text(key, name="attribute key", maximum=64)
            if key in seen:
                raise ProtocolError("duplicate finding attribute")
            seen.add(key)
            if isinstance(value, float) and not math.isfinite(value):
                raise ProtocolError("non-finite finding attribute")
            if value is not None and not isinstance(value, (str, int, float, bool)):
                raise ProtocolError("unsupported finding attribute type")
            if isinstance(value, str):
                _valid_text(value, name="attribute text", maximum=MAX_ATTRIBUTE_TEXT)


@dataclass(frozen=True, slots=True)
class ParserResponse:
    """Worker reply bound to one request and the bytes it actually consumed."""

    request_id: str
    parser_id: str
    parser_version: str
    input_sha256: str
    bytes_consumed: int
    status: ParseStatus
    findings: tuple[WorkerFinding, ...] = ()
    reason_code: str | None = None
    version: int = PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if type(self.version) is not int or self.version != PROTOCOL_VERSION:
            raise ProtocolError("unsupported protocol version")
        if not isinstance(self.request_id, str) or not _REQUEST_ID.fullmatch(self.request_id):
            raise ProtocolError("invalid request id")
        if not isinstance(self.parser_id, str) or not _CODE.fullmatch(self.parser_id):
            raise ProtocolError("invalid parser id")
        _valid_text(self.parser_version, name="parser version", maximum=64)
        if not isinstance(self.input_sha256, str) or not _SHA256.fullmatch(self.input_sha256):
            raise ProtocolError("invalid input digest")
        if isinstance(self.bytes_consumed, bool) or not isinstance(self.bytes_consumed, int):
            raise ProtocolError("invalid consumed byte count")
        if not 0 <= self.bytes_consumed <= MAX_INPUT_BYTES:
            raise ProtocolError("invalid consumed byte count")
        if not isinstance(self.status, ParseStatus):
            raise ProtocolError("invalid response status")
        if not isinstance(self.findings, tuple):
            raise ProtocolError("findings must be an immutable tuple")
        if len(self.findings) > MAX_FINDINGS:
            raise ProtocolError("too many findings")
        if any(not isinstance(finding, WorkerFinding) for finding in self.findings):
            raise ProtocolError("invalid finding record")
        if self.status is not ParseStatus.COMPLETE and self.findings:
            raise ProtocolError("non-complete response cannot carry findings")
        if self.status is ParseStatus.COMPLETE and self.reason_code is not None:
            raise ProtocolError("complete response cannot carry a failure reason")
        if self.status is not ParseStatus.COMPLETE and self.reason_code is None:
            raise ProtocolError("non-complete response requires a reason code")
        if self.reason_code is not None:
            _valid_text(self.reason_code, name="reason code", maximum=128)
            if not _CODE.fullmatch(self.reason_code):
                raise ProtocolError("invalid reason code")


def _response_payload(response: ParserResponse) -> dict[str, Any]:
    return {
        "version": response.version,
        "request_id": response.request_id,
        "parser_id": response.parser_id,
        "parser_version": response.parser_version,
        "input_sha256": response.input_sha256,
        "bytes_consumed": response.bytes_consumed,
        "status": response.status.value,
        "reason_code": response.reason_code,
        "findings": [
            {
                "code": finding.code,
                "title": finding.title,
                "attributes": dict(finding.attributes),
            }
            for finding in response.findings
        ],
    }


def encode_request(request: ParserRequest) -> bytes:
    """Serialize coordinator metadata; never includes a path or file bytes."""
    payload = json.dumps(
        {
            "version": request.version,
            "request_id": request.request_id,
            "parser_id": request.parser_id,
            "parser_version": request.parser_version,
            "input_sha256": request.input_sha256,
            "input_size": request.input_size,
        },
        ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ).encode("ascii")
    if len(payload) > MAX_REQUEST_BYTES:
        raise ProtocolError("request exceeds IPC byte budget")
    return payload


def _validate_binding(response: ParserResponse, request: ParserRequest) -> None:
    if response.request_id != request.request_id:
        raise ProtocolError("response request id mismatch")
    if response.parser_id != request.parser_id or response.parser_version != request.parser_version:
        raise ProtocolError("response parser identity mismatch")
    if response.input_sha256 != request.input_sha256:
        raise ProtocolError("worker input digest mismatch")
    if response.bytes_consumed > request.input_size:
        raise ProtocolError("worker consumed more bytes than requested")
    if response.status is ParseStatus.COMPLETE and response.bytes_consumed != request.input_size:
        raise ProtocolError("complete response did not consume the full input")


def encode_response(response: ParserResponse, request: ParserRequest) -> bytes:
    """Serialize a bounded response after verifying request binding."""
    _validate_binding(response, request)
    try:
        payload = json.dumps(
            _response_payload(response), ensure_ascii=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ProtocolError("response is not serializable") from exc
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ProtocolError("response exceeds IPC byte budget")
    return payload


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ProtocolError(f"invalid JSON number: {value}")


def _check_json_depth(payload: bytes) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ProtocolError("JSON nesting exceeds protocol limit")
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise ProtocolError("malformed JSON nesting")
    if depth != 0 or in_string:
        raise ProtocolError("malformed JSON structure")


def _load_json(payload: bytes) -> object:
    _check_json_depth(payload)
    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except ProtocolError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ProtocolError("malformed IPC JSON") from exc


def decode_request(payload: bytes) -> ParserRequest:
    """Decode a bounded request from IPC; path and content fields are forbidden."""
    if not isinstance(payload, bytes) or len(payload) > MAX_REQUEST_BYTES:
        raise ProtocolError("invalid request byte length")
    raw = _load_json(payload)
    required = {
        "version", "request_id", "parser_id", "parser_version", "input_sha256", "input_size",
    }
    if not isinstance(raw, dict) or set(raw) != required:
        raise ProtocolError("invalid request shape")
    if type(raw["version"]) is not int or raw["version"] != PROTOCOL_VERSION:
        raise ProtocolError("unsupported protocol version")
    return ParserRequest(
        request_id=raw["request_id"],
        parser_id=raw["parser_id"],
        parser_version=raw["parser_version"],
        input_sha256=raw["input_sha256"],
        input_size=raw["input_size"],
        version=raw["version"],
    )


def _parse_finding(raw: object) -> WorkerFinding:
    if not isinstance(raw, dict) or set(raw) != {"code", "title", "attributes"}:
        raise ProtocolError("invalid finding shape")
    attributes = raw["attributes"]
    if not isinstance(attributes, dict):
        raise ProtocolError("invalid finding attributes")
    if len(attributes) > MAX_ATTRIBUTES_PER_FINDING:
        raise ProtocolError("too many finding attributes")
    pairs: list[tuple[str, str | int | float | bool | None]] = []
    for key, value in attributes.items():
        if value is not None and not isinstance(value, (str, int, float, bool)):
            raise ProtocolError("unsupported finding attribute type")
        pairs.append((key, value))
    return WorkerFinding(raw["code"], raw["title"], tuple(pairs))


def decode_response(payload: bytes, request: ParserRequest) -> ParserResponse:
    """Decode hostile IPC bytes and enforce bounds, schema, and digest binding."""
    if not isinstance(payload, bytes):
        raise ProtocolError("IPC payload must be bytes")
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ProtocolError("response exceeds IPC byte budget")
    raw = _load_json(payload)
    required = {
        "version", "request_id", "parser_id", "parser_version", "input_sha256",
        "bytes_consumed", "status", "reason_code", "findings",
    }
    if not isinstance(raw, dict) or set(raw) != required:
        raise ProtocolError("invalid response shape")
    if type(raw["version"]) is not int or raw["version"] != PROTOCOL_VERSION:
        raise ProtocolError("unsupported protocol version")
    try:
        status = ParseStatus(raw["status"])
    except (TypeError, ValueError) as exc:
        raise ProtocolError("invalid response status") from exc
    findings_raw = raw["findings"]
    if not isinstance(findings_raw, list) or len(findings_raw) > MAX_FINDINGS:
        raise ProtocolError("invalid findings collection")
    response = ParserResponse(
        request_id=raw["request_id"],
        parser_id=raw["parser_id"],
        parser_version=raw["parser_version"],
        input_sha256=raw["input_sha256"],
        bytes_consumed=raw["bytes_consumed"],
        status=status,
        findings=tuple(_parse_finding(item) for item in findings_raw),
        reason_code=raw["reason_code"],
        version=raw["version"],
    )
    _validate_binding(response, request)
    return response
