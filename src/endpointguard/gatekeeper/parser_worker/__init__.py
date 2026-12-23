"""Protocol foundation for a future isolated parser worker.

This package defines only the bounded IPC contract. It does not launch a
process, grant filesystem access, or parse file content.
"""

from .protocol import (
    MAX_FINDINGS,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    PROTOCOL_VERSION,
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

__all__ = [
    "MAX_FINDINGS",
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "PROTOCOL_VERSION",
    "ParseStatus",
    "ParserRequest",
    "ParserResponse",
    "ProtocolError",
    "WorkerFinding",
    "create_request",
    "decode_request",
    "decode_response",
    "encode_request",
    "encode_response",
]
