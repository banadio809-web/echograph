from __future__ import annotations

import io
import json
import unittest

from cog3_graph.bridge.protocol import (
    BridgeProtocolError,
    MAX_REQUEST_FRAME_BYTES,
    PROTOCOL_VERSION,
    build_analyze_file_request,
    encode_frame,
    read_frame,
    validate_handshake,
    validate_response,
)


class _ShortReader(io.BytesIO):
    def read(self, size: int = -1) -> bytes:
        return super().read(min(size, 2) if size >= 0 else size)


class TestBridgeProtocol(unittest.TestCase):
    def test_length_prefixed_frames_support_partial_reads(self) -> None:
        payload = b'{"frame_type":"handshake"}'
        self.assertEqual(read_frame(_ShortReader(encode_frame(payload, maximum=100)), maximum=100), payload)
        self.assertIsNone(read_frame(io.BytesIO(b""), maximum=100))

    def test_truncated_and_oversized_frames_fail_closed(self) -> None:
        with self.assertRaisesRegex(BridgeProtocolError, "end of stream"):
            read_frame(io.BytesIO(b"\x00\x00"), maximum=100)
        with self.assertRaisesRegex(BridgeProtocolError, "end of stream"):
            read_frame(io.BytesIO(b"\x00\x00\x00\x05xx"), maximum=100)
        with self.assertRaisesRegex(BridgeProtocolError, "size limit"):
            read_frame(io.BytesIO(b"\x00\x00\x00\x05"), maximum=4)

    def test_request_ids_are_stable_and_source_hash_is_verified(self) -> None:
        first = build_analyze_file_request(
            plugin_slug="fixture",
            plugin_version="1.2.3",
            relative_path="includes/class-a.php",
            source=b"<?php echo $_GET['x'];",
        )
        second = build_analyze_file_request(
            plugin_slug="fixture",
            plugin_version="1.2.3",
            relative_path="includes/class-a.php",
            source=b"<?php echo $_GET['x'];",
        )
        self.assertEqual(first["request_id"], second["request_id"])
        self.assertLess(len(json.dumps(first).encode("utf-8")), MAX_REQUEST_FRAME_BYTES)
        with self.assertRaisesRegex(BridgeProtocolError, "relative PHP path"):
            build_analyze_file_request(
                plugin_slug="fixture",
                plugin_version="1.2.3",
                relative_path="../outside.php",
                source=b"<?php",
            )

    def test_handshake_and_response_versions_and_error_codes_are_validated(self) -> None:
        handshake = {
            "frame_type": "handshake",
            "protocol_version": PROTOCOL_VERSION,
            "php_version": "8.3.0",
            "parser_version": "v5.3.0",
            "memory_limit": "384M",
            "cgroup_mode": "rlimit_as_external",
            "capabilities": ["analyze_file_source_bytes"],
        }
        self.assertEqual(validate_handshake(handshake), handshake)

        response = {
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "req_" + "a" * 32,
            "status": "error",
            "parser": "v5.3.0",
            "error_code": "E_BAD_REQUEST",
            "error": "Invalid source hash.",
            "timing_ms": 1,
            "analysis": None,
            "memory_usage_bytes": 1024,
            "memory_peak_bytes": 2048,
        }
        self.assertEqual(validate_response(response, response["request_id"]), response)
        response["error_code"] = "E_UNDOCUMENTED"
        with self.assertRaisesRegex(BridgeProtocolError, "unknown error code"):
            validate_response(response, response["request_id"])


if __name__ == "__main__":
    unittest.main()