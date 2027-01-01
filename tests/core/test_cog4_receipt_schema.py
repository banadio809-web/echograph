from __future__ import annotations

import json
import sqlite3
import unittest
from pathlib import Path

from cog4_gates.ledger import (
    GATE_REASON_CODES,
    canonical_json,
    compute_evidence_hash,
    compute_fp_sig_hash,
    compute_receipt_hash,
    record_kill_receipt,
    validate_closure_evidence,
    verify_chain,
)
from cog4_gates.models import CandidatePath
from cog4_gates.pipeline import _upsert_candidate
from cog4_gates.schema import init_schema


class TestGateReceiptSchema(unittest.TestCase):
    def test_receipt_schema_reason_codes_match_runtime_allowlist(self) -> None:
        schema_path = Path(__file__).resolve().parents[2] / "cog4_gates" / "gate_receipt.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        schema_gate = schema["properties"]["gate"]["properties"]
        schema_codes = set(schema_gate["reason_code"]["enum"])
        runtime_codes = {code for codes in GATE_REASON_CODES.values() for code in codes}

        self.assertEqual(schema_codes, runtime_codes)
        self.assertEqual(set(schema_gate["id"]["enum"]), {"G0", "G1", "G2", "G2a", "G3", "G3T", "G4", "G5", "G6", "G7", "G8", "G9", "G10"})

    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        init_schema(self.connection)
        candidate = CandidatePath(
            id="closure-test-1",
            class_id="sql_injection",
            engine="builtin",
            canonical_file="vendor/lib/query.php",
            line=14,
            source_node="$_GET['sort']",
            intermediates=["$query = $_GET['sort'];"],
            sink_node="$wpdb->query($query)",
            snippet="$wpdb->query($query);",
            context="",
            hook="",
        )
        _upsert_candidate(self.connection, candidate, reopen_existing=False)
        self.connection.commit()

    def tearDown(self) -> None:
        self.connection.close()

    def test_receipt_wraps_source_binding_and_verifies_against_candidate_row(self) -> None:
        fp_hash = compute_fp_sig_hash("sql_injection", "G1", "EXCLUDED_VENDOR_PATH", "vendor/lib.php")
        record_kill_receipt(
            self.connection,
            candidate_id="closure-test-1",
            gate_id="G1",
            reason_code="EXCLUDED_VENDOR_PATH",
            fp_sig_hash=fp_hash,
            evidence={"matched_segment": "vendor"},
        )
        self.connection.commit()

        result = verify_chain(self.connection)
        self.assertTrue(result.ok, result.reason)
        closure = json.loads(
            self.connection.execute("SELECT evidence_json FROM receipts").fetchone()[0]
        )
        self.assertEqual(closure["record_type"], "gate_closure")
        self.assertEqual(closure["schema_version"], "1.0.0")
        self.assertEqual(closure["candidate"]["file"], "vendor/lib/query.php")
        self.assertEqual(closure["candidate"]["line"], 14)
        self.assertEqual(closure["gate"]["reason_code"], "EXCLUDED_VENDOR_PATH")

        self.connection.execute(
            "UPDATE candidate_paths SET canonical_file = ? WHERE id = ?",
            ("plugin/query.php", "closure-test-1"),
        )
        self.assertFalse(verify_chain(self.connection).ok)

    def test_invalid_reason_or_oversized_evidence_is_rejected_before_kill(self) -> None:
        with self.assertRaisesRegex(ValueError, "reason code"):
            record_kill_receipt(
                self.connection,
                candidate_id="closure-test-1",
                gate_id="G1",
                reason_code="bad reason",
                fp_sig_hash="f" * 64,
                evidence={"proof": True},
            )
        with self.assertRaisesRegex(ValueError, "stable receipt vocabulary"):
            record_kill_receipt(
                self.connection,
                candidate_id="closure-test-1",
                gate_id="G1",
                reason_code="UNKNOWN_WELL_FORMED_REASON",
                fp_sig_hash="f" * 64,
                evidence={"proof": True},
            )
        with self.assertRaisesRegex(ValueError, "64 KiB"):
            record_kill_receipt(
                self.connection,
                candidate_id="closure-test-1",
                gate_id="G1",
                reason_code="EXCLUDED_VENDOR_PATH",
                fp_sig_hash="f" * 64,
                evidence={"large": "x" * 70000},
            )
        status = self.connection.execute(
            "SELECT status FROM candidate_paths WHERE id = ?", ("closure-test-1",)
        ).fetchone()[0]
        self.assertEqual(status, "OPEN")
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 0)

    def test_legacy_evidence_remains_supported(self) -> None:
        valid, reason = validate_closure_evidence(
            {"legacy_gate_detail": "previous schema"},
            candidate_id="closure-test-1",
            gate_id="G1",
            reason_code="EXCLUDED_VENDOR_PATH",
        )
        self.assertTrue(valid, reason)

    def test_verify_chain_accepts_existing_legacy_evidence_rows(self) -> None:
        legacy = {"legacy_gate_detail": "previous schema", "matched_segment": "vendor"}
        evidence_json = canonical_json(legacy)
        evidence_hash = compute_evidence_hash(legacy)
        fp_hash = "a" * 64
        receipt_hash = compute_receipt_hash(
            seq=1,
            candidate_id="closure-test-1",
            gate_id="G1",
            reason_code="EXCLUDED_VENDOR_PATH",
            fp_sig_hash=fp_hash,
            evidence_hash=evidence_hash,
            prev_hash="GENESIS",
        )
        self.connection.execute(
            "UPDATE candidate_paths SET status = 'KILLED_GATE' WHERE id = ?",
            ("closure-test-1",),
        )
        self.connection.execute(
            """INSERT INTO receipts
               (seq,candidate_id,gate_id,reason_code,fp_sig_hash,evidence_json,evidence_hash,prev_hash,receipt_hash)
               VALUES (1,?,?,?,?,?,?,?,?)""",
            (
                "closure-test-1", "G1", "EXCLUDED_VENDOR_PATH", fp_hash, evidence_json,
                evidence_hash, "GENESIS", receipt_hash,
            ),
        )
        self.connection.commit()

        result = verify_chain(self.connection)

        self.assertTrue(result.ok, result.reason)
        self.assertEqual(result.length, 1)


if __name__ == "__main__":
    unittest.main()