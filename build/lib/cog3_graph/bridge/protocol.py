"""Strict length-prefixed PHP bridge protocol and versioned envelope validation."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
from pathlib import PurePosixPath
from typing import Any, BinaryIO

PROTOCOL_VERSION = "1.0.0"
MAX_REQUEST_FRAME_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_FRAME_BYTES = 32 * 1024 * 1024
MAX_FILE_BYTES = ((MAX_REQUEST_FRAME_BYTES - 4096) * 3) // 4
ERROR_CODES = frozenset(
    {
        "E_PARSE_SYNTAX",
        "E_PHP_FATAL",
        "E_MEMORY_EXHAUSTED",
        "E_TIMEOUT_FILE",
        "E_PLUGIN_BUDGET_EXCEEDED",
        "E_WORKER_EXITED",
        "E_FRAME_TOO_LARGE",
        "E_PROTOCOL_MISMATCH",
        "E_RECURSION_LIMIT",
        "E_BAD_REQUEST",
        "E_HASH_MISMATCH",
    }
)
_REQUEST_ID_RE = re.compile(r"^req_[a-f0-9]{32}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class BridgeProtocolError(ValueError):
    """Malformed, out-of-version, or oversized bridge protocol data."""

    def __init__(self, message: str, code: str = "E_PROTOCOL_MISMATCH", exit_status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.exit_status = exit_status


def encode_frame(payload: bytes, *, maximum: int) -> bytes:
    if not isinstance(payload, bytes) or len(payload) > maximum or len(payload) > 0xFFFFFFFF:
        raise BridgeProtocolError("IPC frame exceeds the configured size limit.", "E_FRAME_TOO_LARGE")
    return struct.pack(">I", len(payload)) + payload


def read_frame(stream: BinaryIO, *, maximum: int) -> bytes | None:
    """Read exactly one 4-byte big-endian length-prefixed frame; never scans for delimiters."""
    header = _read_exact(stream, 4, allow_initial_eof=True)
    if header is None:
        return None
    length = struct.unpack(">I", header)[0]
    if length > maximum:
        raise BridgeProtocolError("IPC frame length exceeds the configured size limit.", "E_FRAME_TOO_LARGE")
    payload = _read_exact(stream, length, allow_initial_eof=False)
    if payload is None:
        raise BridgeProtocolError("Unexpected end of stream inside IPC frame.", "E_WORKER_EXITED")
    return payload


def write_frame(stream: BinaryIO, payload: bytes, *, maximum: int) -> None:
    frame = encode_frame(payload, maximum=maximum)
    view = memoryview(frame)
    offset = 0
    while offset < len(view):
        written = stream.write(view[offset:])
        if written is None or written <= 0:
            raise BridgeProtocolError("Failed to write a complete IPC frame.", "E_WORKER_EXITED")
        offset += written
    stream.flush()


def _read_exact(stream: BinaryIO, length: int, *, allow_initial_eof: bool) -> bytes | None:
    chunks: list[bytes] = []
    received = 0
    while received < length:
        chunk = stream.read(length - received)
        if not chunk:
            if received == 0 and allow_initial_eof:
                return None
            raise BridgeProtocolError("Unexpected end of stream in IPC frame.", "E_WORKER_EXITED")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def deterministic_request_id(
    *,
    plugin_slug: str,
    plugin_version: str,
    relative_path: str,
    source_sha256: str,
    operation: str = "analyze_file",
    protocol_version: str = PROTOCOL_VERSION,
) -> str:
    if not _SHA256_RE.fullmatch(source_sha256):
        raise BridgeProtocolError("source_sha256 must be a lowercase SHA-256 digest.", "E_BAD_REQUEST")
    material = "\0".join(
        (protocol_version, plugin_slug, plugin_version, relative_path, source_sha256, operation)
    ).encode("utf-8")
    return "req_" + hashlib.sha256(material).hexdigest()[:32]


def build_analyze_file_request(
    *,
    plugin_slug: str,
    plugin_version: str,
    relative_path: str,
    source: bytes,
    attempt: int = 1,
    deadline_ms: int = 10000,
) -> dict[str, Any]:
    path = PurePosixPath(relative_path)
    if (
        not plugin_slug
        or len(plugin_slug) > 128
        or not plugin_version
        or len(plugin_version) > 128
        or not relative_path
        or "\\" in relative_path
        or path.is_absolute()
        or ".." in path.parts
        or path.suffix.lower() != ".php"
    ):
        raise BridgeProtocolError("Request identity or relative PHP path is invalid.", "E_BAD_REQUEST")
    if not isinstance(source, bytes) or len(source) > MAX_FILE_BYTES:
        raise BridgeProtocolError("PHP source exceeds the per-file byte limit.", "E_FRAME_TOO_LARGE")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise BridgeProtocolError("attempt must be a positive integer.", "E_BAD_REQUEST")
    if isinstance(deadline_ms, bool) or not isinstance(deadline_ms, int) or not 100 <= deadline_ms <= 30000:
        raise BridgeProtocolError("deadline_ms must be between 100 and 30000.", "E_BAD_REQUEST")
    digest = hashlib.sha256(source).hexdigest()
    request = {
        "protocol_version": PROTOCOL_VERSION,
        "operation": "analyze_file",
        "request_id": deterministic_request_id(
            plugin_slug=plugin_slug,
            plugin_version=plugin_version,
            relative_path=relative_path,
            source_sha256=digest,
        ),
        "attempt": attempt,
        "plugin": {"slug": plugin_slug, "version": plugin_version},
        "path": relative_path,
        "sha256": digest,
        "bytes": len(source),
        "deadline_ms": deadline_ms,
        "options": {},
        "source_b64": base64.b64encode(source).decode("ascii"),
    }
    if len(json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_REQUEST_FRAME_BYTES:
        raise BridgeProtocolError("Serialized analyze_file request exceeds its frame cap.", "E_FRAME_TOO_LARGE")
    return request


def decode_frame_json(payload: bytes) -> dict[str, Any]:
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BridgeProtocolError("IPC frame is not valid UTF-8 JSON.") from exc
    if not isinstance(value, dict):
        raise BridgeProtocolError("IPC envelope must be a JSON object.")
    return value


def validate_handshake(envelope: dict[str, Any]) -> dict[str, Any]:
    expected = {
        "frame_type", "protocol_version", "php_version", "parser_version", "memory_limit", "cgroup_mode",
        "capabilities",
    }
    if set(envelope) != expected:
        raise BridgeProtocolError("PHP worker handshake fields do not match the protocol schema.")
    if envelope.get("frame_type") != "handshake":
        raise BridgeProtocolError("PHP worker did not send a handshake frame.")
    if envelope.get("protocol_version") != PROTOCOL_VERSION:
        raise BridgeProtocolError("PHP worker protocol version mismatch.", "E_PROTOCOL_MISMATCH")
    for field in ("php_version", "parser_version", "memory_limit", "cgroup_mode"):
        if not isinstance(envelope.get(field), str) or not envelope[field]:
            raise BridgeProtocolError(f"PHP worker handshake is missing {field}.")
    capabilities = envelope.get("capabilities")
    if not isinstance(capabilities, list) or any(not isinstance(item, str) for item in capabilities):
        raise BridgeProtocolError("PHP worker handshake capabilities are malformed.")
    return envelope


def validate_response(envelope: dict[str, Any], request_id: str) -> dict[str, Any]:
    expected = {
        "protocol_version", "request_id", "status", "parser", "error_code", "error", "timing_ms",
        "analysis", "memory_usage_bytes", "memory_peak_bytes",
    }
    if set(envelope) != expected:
        raise BridgeProtocolError("PHP worker response fields do not match the protocol schema.")
    if not _REQUEST_ID_RE.fullmatch(request_id) or envelope.get("request_id") != request_id:
        raise BridgeProtocolError("PHP worker response request_id mismatch.")
    if envelope.get("protocol_version") != PROTOCOL_VERSION:
        raise BridgeProtocolError("PHP worker response protocol version mismatch.", "E_PROTOCOL_MISMATCH")
    if envelope.get("status") not in {"ok", "partial", "error"}:
        raise BridgeProtocolError("PHP worker response status is invalid.")
    if not isinstance(envelope.get("parser"), str) or not envelope["parser"]:
        raise BridgeProtocolError("PHP worker response is missing parser identity.")
    code = envelope.get("error_code")
    if code is not None and (not isinstance(code, str) or code not in ERROR_CODES):
        raise BridgeProtocolError("PHP worker returned an unknown error code.")
    if envelope["status"] == "error" and code is None:
        raise BridgeProtocolError("PHP worker error response must include a known error code.")
    if envelope["status"] == "ok" and code is not None:
        raise BridgeProtocolError("Successful PHP worker response cannot contain an error code.")
    if envelope["status"] in {"ok", "partial"}:
        analysis = envelope.get("analysis")
        required_analysis = {
            "engine", "file", "content_hash", "ast_hash", "parse_errors", "parse_error_messages", "includes",
            "symbols", "inheritance", "hooks", "calls", "superglobals",
        }
        if not isinstance(analysis, dict) or set(analysis) != required_analysis:
            raise BridgeProtocolError("PHP worker response analysis payload is missing required fields.")
        if any(not isinstance(analysis.get(name), list) for name in (
            "parse_error_messages", "symbols", "inheritance", "hooks", "calls", "includes", "superglobals"
        )):
            raise BridgeProtocolError("PHP worker response analysis collections are malformed.")
        for include in analysis["includes"]:
            if not isinstance(include, dict) or set(include) != {
                "operation", "target_path", "raw_expression", "resolution_status",
                "is_dynamic_unresolved", "line", "source_hash",
            }:
                raise BridgeProtocolError("PHP worker include-edge record fields are malformed.")
            include_status = include.get("resolution_status")
            target = include.get("target_path")
            if include_status not in {
                "resolved_plugin_relative", "constant_relative_base_unknown", "unsafe_or_out_of_root", "dynamic_unresolved"
            }:
                raise BridgeProtocolError("PHP worker include-edge resolution status is invalid.")
            if include_status == "resolved_plugin_relative":
                relative = PurePosixPath(target) if isinstance(target, str) else None
                if (
                    relative is None
                    or not target
                    or "\\" in target
                    or relative.is_absolute()
                    or ".." in relative.parts
                    or include.get("is_dynamic_unresolved") is not False
                ):
                    raise BridgeProtocolError("Resolved PHP include target is not a confined relative path.")
            elif target is not None or include.get("is_dynamic_unresolved") is not True:
                raise BridgeProtocolError("Unresolved PHP include target must remain null and marked unresolved.")
            line = include.get("line")
            if isinstance(line, bool) or not isinstance(line, int) or line < 1:
                raise BridgeProtocolError("PHP include edge line citation is invalid.")
            if not isinstance(include.get("source_hash"), str) or not _SHA256_RE.fullmatch(include["source_hash"]):
                raise BridgeProtocolError("PHP include edge source hash is malformed.")
        parse_errors = analysis.get("parse_errors")
        if isinstance(parse_errors, bool) or not isinstance(parse_errors, int) or parse_errors < 0:
            raise BridgeProtocolError("PHP worker parse_errors count is invalid.")
        if envelope["status"] == "partial" and parse_errors == 0:
            raise BridgeProtocolError("Partial PHP worker response must include parse errors.")
        if envelope["status"] == "ok" and parse_errors != 0:
            raise BridgeProtocolError("Successful PHP worker response cannot contain parse errors.")
        if not _SHA256_RE.fullmatch(str(analysis.get("content_hash", ""))) or not _SHA256_RE.fullmatch(
            str(analysis.get("ast_hash", ""))
        ):
            raise BridgeProtocolError("PHP worker analysis hashes are malformed.")
        if any(len(analysis[name]) > 200000 for name in ("symbols", "inheritance", "hooks", "calls", "superglobals")):
            raise BridgeProtocolError("PHP worker analysis collections exceed their record limits.", "E_FRAME_TOO_LARGE")
    timing = envelope.get("timing_ms")
    if isinstance(timing, bool) or not isinstance(timing, int) or timing < 0:
        raise BridgeProtocolError("PHP worker response timing_ms is invalid.")
    for field in ("memory_usage_bytes", "memory_peak_bytes"):
        value = envelope.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise BridgeProtocolError(f"PHP worker response {field} is invalid.")
    return envelope


__all__ = [
    "ERROR_CODES",
    "MAX_FILE_BYTES",
    "MAX_REQUEST_FRAME_BYTES",
    "MAX_RESPONSE_FRAME_BYTES",
    "PROTOCOL_VERSION",
    "BridgeProtocolError",
    "build_analyze_file_request",
    "decode_frame_json",
    "deterministic_request_id",
    "encode_frame",
    "read_frame",
    "validate_handshake",
    "validate_response",
    "write_frame",
]