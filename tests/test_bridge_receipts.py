from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cog3_graph.bridge.receipts import (
    build_receipt_chain,
    verify_receipt_chain,
    write_duckdb_receipts,
    write_receipt_jsonl,
)


class TestBridgeReceipts(unittest.TestCase):
    def test_hash_chain_is_stable_and_excludes_volatile_timing_and_stderr(self) -> None:
        event = {
            "request_id": "req_" + "a" * 32,
            "plugin_slug": "fixture",
            "plugin_version": "1.0.0",
            "path": "includes/a.php",
            "source_sha256": "a" * 64,
            "status": "ok",
            "error_code": None,
            "attempts": 1,
            "parser_version": "v5.3.0",
            "protocol_version": "1.0.0",
            "timing_ms": 4,
            "stderr_summary": "first timing run",
        }
        first, first_hash = build_receipt_chain([event])
        second, second_hash = build_receipt_chain([{**event, "timing_ms": 99, "stderr_summary": "different"}])

        self.assertEqual(first_hash, second_hash)
        self.assertEqual(first[0]["receipt_hash"], second[0]["receipt_hash"])
        self.assertTrue(verify_receipt_chain(first))
        self.assertEqual(first[0]["timing_ms"], 4)

        second[0]["status"] = "error"
        self.assertFalse(verify_receipt_chain(second))

    def test_receipt_jsonl_is_ordered_and_atomic(self) -> None:
        events = [
            {
                "request_id": "req_" + "b" * 32,
                "plugin_slug": "fixture",
                "plugin_version": "1.0.0",
                "path": "z.php",
                "source_sha256": "b" * 64,
                "status": "ok",
                "parser_version": "v5.3.0",
                "protocol_version": "1.0.0",
            },
            {
                "request_id": "req_" + "a" * 32,
                "plugin_slug": "fixture",
                "plugin_version": "1.0.0",
                "path": "a.php",
                "source_sha256": "a" * 64,
                "status": "partial",
                "error_code": "E_PARSE_SYNTAX",
                "parser_version": "v5.3.0",
                "protocol_version": "1.0.0",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bridge_receipts.jsonl"
            receipts, digest = write_receipt_jsonl(target, events)
            self.assertTrue(target.is_file())
            self.assertEqual([item["path"] for item in receipts], ["a.php", "z.php"])
            self.assertEqual(receipts[-1]["receipt_hash"], digest)
            self.assertTrue(verify_receipt_chain(receipts))
            self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 2)

    def test_optional_duckdb_mirror_contains_only_verified_receipts(self) -> None:
        try:
            import duckdb
        except ImportError:
            self.skipTest("Install the optional bridge-receipts extra to test DuckDB mirroring.")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            jsonl = root / "bridge_receipts.jsonl"
            database = root / "bridge_receipts.duckdb"
            events = [
                {
                    "request_id": "req_" + "c" * 32,
                    "plugin_slug": "fixture",
                    "plugin_version": "2.0.0",
                    "path": "plugin.php",
                    "source_sha256": "c" * 64,
                    "status": "ok",
                    "parser_version": "v5.3.0",
                    "protocol_version": "1.0.0",
                }
            ]
            receipts, _ = write_receipt_jsonl(jsonl, events)
            self.assertTrue(
                write_duckdb_receipts(
                    jsonl,
                    database,
                    plugin_slug="fixture",
                    plugin_version="2.0.0",
                )
            )
            connection = duckdb.connect(str(database), read_only=True)
            try:
                self.assertEqual(connection.execute("SELECT count(*) FROM bridge_receipts").fetchone()[0], 1)
                self.assertEqual(
                    connection.execute("SELECT receipt_hash FROM bridge_receipts").fetchone()[0],
                    receipts[0]["receipt_hash"],
                )
                self.assertEqual(connection.execute("SELECT count(*) FROM bridge_receipt_runs").fetchone()[0], 1)
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()