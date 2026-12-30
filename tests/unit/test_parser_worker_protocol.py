"""Adversarial unit tests for the pre-process parser IPC contract."""
from __future__ import annotations

import hashlib
import json
import unittest

from endpointguard.gatekeeper.parser_worker.protocol import (
    MAX_FINDINGS,
    MAX_INPUT_BYTES,
    MAX_JSON_DEPTH,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    ParseStatus,
    ParserRequest,
    ParserResponse,
    ProtocolError,
    WorkerFinding,
    create_request,
    decode_request,
    decode_response,
    encode_request,
    encode_response,
)


def request_for(data: bytes = b"hostile sample") -> ParserRequest:
    return create_request(
        "sample.parser", "1.0.0", hashlib.sha256(data).hexdigest(), len(data)
    )


def complete_response(request: ParserRequest, *, findings=()) -> ParserResponse:
    return ParserResponse(
        request_id=request.request_id,
        parser_id=request.parser_id,
        parser_version=request.parser_version,
        input_sha256=request.input_sha256,
        bytes_consumed=request.input_size,
        status=ParseStatus.COMPLETE,
        findings=tuple(findings),
    )


class RequestContractTests(unittest.TestCase):
    def test_request_round_trip_contains_metadata_only(self):
        request = request_for()
        encoded = encode_request(request)
        decoded = decode_request(encoded)
        self.assertEqual(decoded, request)
        self.assertNotIn(b"hostile sample", encoded)
        self.assertNotIn(b"path", encoded.lower())

    def test_request_rejects_invalid_digest_size_version_and_identity(self):
        base = dict(
            request_id="a" * 32,
            parser_id="sample.parser",
            parser_version="1.0.0",
            input_sha256="b" * 64,
            input_size=0,
        )
        for changes in (
            {"input_sha256": "z" * 64},
            {"input_size": -1},
            {"input_size": MAX_INPUT_BYTES + 1},
            {"input_size": True},
            {"parser_id": "../parser"},
            {"parser_version": "bad\u202eversion"},
            {"version": 1.0},
        ):
            with self.subTest(changes=changes), self.assertRaises(ProtocolError):
                ParserRequest(**(base | changes))

    def test_request_accepts_exact_input_ceiling(self):
        request = create_request("sample.parser", "1.0.0", "a" * 64, MAX_INPUT_BYTES)
        self.assertEqual(request.input_size, MAX_INPUT_BYTES)

    def test_decode_rejects_extra_fields_and_float_protocol_version(self):
        request = request_for()
        raw = json.loads(encode_request(request))
        with self.assertRaises(ProtocolError):
            decode_request(json.dumps(raw | {"path": "C:/untrusted"}).encode())
        raw["version"] = 1.0
        with self.assertRaises(ProtocolError):
            decode_request(json.dumps(raw).encode())

    def test_request_decoder_rejects_duplicate_keys_depth_and_size(self):
        request = request_for()
        encoded = encode_request(request)
        with self.assertRaises(ProtocolError):
            decode_request(encoded.replace(b'"version":1', b'"version":1,"version":1'))
        too_deep = b"[" * (MAX_JSON_DEPTH + 1) + b"0" + b"]" * (MAX_JSON_DEPTH + 1)
        with self.assertRaises(ProtocolError):
            decode_request(too_deep)
        with self.assertRaises(ProtocolError):
            decode_request(b" " * (MAX_REQUEST_BYTES + 1))
        with self.assertRaises(ProtocolError):
            decode_request(b"\xff")


class ResponseContractTests(unittest.TestCase):
    def test_complete_response_round_trip(self):
        request = request_for()
        finding = WorkerFinding(
            "sample.header", "Header field observed", (("kind", "document"), ("offset", 12))
        )
        response = complete_response(request, findings=(finding,))
        self.assertEqual(decode_response(encode_response(response, request), request), response)

    def test_request_id_parser_version_digest_and_byte_count_are_bound(self):
        request = request_for()
        invalid = (
            ParserResponse("c" * 32, request.parser_id, request.parser_version,
                           request.input_sha256, request.input_size, ParseStatus.COMPLETE),
            ParserResponse(request.request_id, "other.parser", request.parser_version,
                           request.input_sha256, request.input_size, ParseStatus.COMPLETE),
            ParserResponse(request.request_id, request.parser_id, "2.0.0",
                           request.input_sha256, request.input_size, ParseStatus.COMPLETE),
            ParserResponse(request.request_id, request.parser_id, request.parser_version,
                           "d" * 64, request.input_size, ParseStatus.COMPLETE),
            ParserResponse(request.request_id, "other.parser", request.parser_version,
                           request.input_sha256, request.input_size, ParseStatus.COMPLETE),
            ParserResponse(request.request_id, request.parser_id, request.parser_version,
                           request.input_sha256, request.input_size - 1, ParseStatus.COMPLETE),
            ParserResponse(request.request_id, request.parser_id, request.parser_version,
                           request.input_sha256, request.input_size + 1, ParseStatus.INCOMPLETE,
                           reason_code="input_mismatch"),
        )
        for response in invalid:
            with self.subTest(response=response), self.assertRaises(ProtocolError):
                encode_response(response, request)

    def test_noncomplete_response_requires_reason_and_cannot_carry_findings(self):
        request = request_for()
        base = dict(
            request_id=request.request_id,
            parser_id=request.parser_id,
            parser_version=request.parser_version,
            input_sha256=request.input_sha256,
            bytes_consumed=0,
            status=ParseStatus.INCOMPLETE,
        )
        with self.assertRaises(ProtocolError):
            ParserResponse(**base)
        with self.assertRaises(ProtocolError):
            ParserResponse(**(base | {
                "reason_code": "partial",
                "findings": (WorkerFinding("sample.fact", "partial fact"),),
            }))

    def test_response_rejects_protocol_shapes_duplicates_nonfinite_and_depth(self):
        request = request_for()
        encoded = encode_response(complete_response(request), request)
        cases = (
            encoded.replace(b'"version":1', b'"version":1,"version":1'),
            encoded.replace(b'"version":1', b'"version":1.0'),
            encoded.replace(b'"findings":[]', b'"findings":[{"code":"x","title":"x","attributes":{"n":NaN}}]'),
            encoded.replace(b'"findings":[]', b'"findings":[{"code":"x","title":"x","attributes":{"k":1,"k":2}}]'),
        )
        for payload in cases:
            with self.subTest(payload=payload[:80]), self.assertRaises(ProtocolError):
                decode_response(payload, request)
        too_deep = b"{" + b'"x":' * (MAX_JSON_DEPTH + 1) + b"0" + b"}" * (MAX_JSON_DEPTH + 1)
        with self.assertRaises(ProtocolError):
            decode_response(too_deep, request)
        with self.assertRaises(ProtocolError):
            decode_response(b"\xff", request)
        with self.assertRaises(ProtocolError):
            decode_response(b" " * (MAX_RESPONSE_BYTES + 1), request)

    def test_response_caps_findings_attributes_and_encoded_bytes(self):
        request = request_for()
        finding = WorkerFinding("sample.fact", "x" * 512)
        with self.assertRaises(ProtocolError):
            complete_response(request, findings=(finding,) * (MAX_FINDINGS + 1))
        with self.assertRaises(ProtocolError):
            WorkerFinding("sample.fact", "fact", (("a", 1),) * 2)
        large = WorkerFinding(
            "sample.fact", "fact", tuple((f"field{i}", "z" * 512) for i in range(16))
        )
        response = complete_response(request, findings=(large,) * MAX_FINDINGS)
        with self.assertRaises(ProtocolError):
            encode_response(response, request)

    def test_invalid_runtime_types_and_controls_fail_as_protocol_errors(self):
        request = request_for()
        with self.assertRaises(ProtocolError):
            ParserResponse(request.request_id, request.parser_id, request.parser_version,
                           request.input_sha256, request.input_size, ParseStatus.COMPLETE,
                           version=1.0)
        with self.assertRaises(ProtocolError):
            WorkerFinding("sample.fact", "unsafe\u202etitle")
        with self.assertRaises(ProtocolError):
            WorkerFinding("sample.fact", "fact", (("bad", object()),))
        with self.assertRaises(ProtocolError):
            ParserResponse(request.request_id, request.parser_id, request.parser_version,
                           request.input_sha256, True, ParseStatus.COMPLETE)

    def test_response_rejects_unknown_fields_and_statuses(self):
        request = request_for()
        raw = json.loads(encode_response(complete_response(request), request))
        with self.assertRaises(ProtocolError):
            decode_response(json.dumps(raw | {"verdict": "clean"}).encode(), request)
        raw["status"] = "clean"
        with self.assertRaises(ProtocolError):
            decode_response(json.dumps(raw).encode(), request)


if __name__ == "__main__":
    unittest.main()
