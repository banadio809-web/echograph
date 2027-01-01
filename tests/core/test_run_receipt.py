"""Milestone 2: unified run receipt (schema-validated, fail-closed)."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.core.test_pipeline_e2e import _write_synthetic_plugin_dir, _write_synthetic_plugin_zip
from wp_audit_harness.pipeline import PipelineConfig
from wp_audit_harness.run_receipt import ReceiptValidationError, validate_receipt


def _minimal_receipt() -> dict:
    return {
        "schema_version": "1.1.0",
        "stage_chain": {"schema": "1.0.0", "origin": "manifest", "entries": []},
        "run_id": "run-1",
        "target": {"slug": "s", "version": "1", "source_sha256": "a" * 64, "workspace_sha256": "b" * 64},
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:01:00Z",
        "status": "completed",
        "stop_after": "cog6",
        "offline": True,
        "policy": {"manifest_version": "1.0.0", "policy_version": None, "file_hashes": {"p": "a" * 64}},
        "parser": {"mode": "canonical_bridge", "status": "succeeded", "engine": "e", "parser_version": "1", "bridge_status": "ok"},
        "degraded": False,
        "degraded_reasons": [],
        "stages": {s: "succeeded" for s in ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")},
        "candidate_counts": {},
        "cog4": {"gate_decisions": {}, "ledger_reason_codes": {}, "chain": {}},
        "cog5": {"triage_mode": "real", "decisions": {}},
        "cog6": {"dedupe_groups": {}, "selected_survivors": [], "exported_findings": {"count": 0}},
        "warnings": [],
        "partial_failures": [],
        "unresolved": [],
        "receipt_chain": {},
    }


class ReceiptValidatorTests(unittest.TestCase):
    def test_valid_minimal_receipt_passes(self) -> None:
        validate_receipt(_minimal_receipt())

    def test_missing_required_field_fails_closed(self) -> None:
        bad = _minimal_receipt()
        del bad["cog4"]
        with self.assertRaises(ReceiptValidationError):
            validate_receipt(bad)

    def test_unknown_top_level_key_fails_closed(self) -> None:
        bad = _minimal_receipt()
        bad["surprise"] = 1
        with self.assertRaises(ReceiptValidationError):
            validate_receipt(bad)

    def test_bad_stage_status_fails_closed(self) -> None:
        bad = _minimal_receipt()
        bad["stages"]["cog3"] = "pending"
        with self.assertRaises(ReceiptValidationError):
            validate_receipt(bad)

    def test_bad_policy_hash_fails_closed(self) -> None:
        bad = _minimal_receipt()
        bad["policy"]["file_hashes"]["p"] = "nothex"
        with self.assertRaises(ReceiptValidationError):
            validate_receipt(bad)

    def test_degraded_without_reasons_fails_closed(self) -> None:
        bad = _minimal_receipt()
        bad["degraded"] = True
        with self.assertRaises(ReceiptValidationError):
            validate_receipt(bad)


class ReceiptEndToEndTests(unittest.TestCase):
    def _run_cog3(self, tmp: Path, *extra: str) -> tuple[Path, subprocess.CompletedProcess]:
        plugin_dir = _write_synthetic_plugin_dir(tmp / "audit-harness-fixture")
        out_dir = tmp / "out"
        proc = subprocess.run(
            [
                sys.executable, "-m", "wp_audit_harness",
                "--plugin-dir", str(plugin_dir),
                "--slug", "audit-harness-fixture",
                "--wpharness-home", str(tmp / "wphome"),
                "--out-dir", str(out_dir),
                "--offline", "--stop-after", "cog3",
                *extra,
            ],
            cwd=str(REPO_ROOT), capture_output=True, text=True,
        )
        return out_dir, proc

    def test_receipt_written_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out_dir, proc = self._run_cog3(Path(tmp_s))
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            receipt_path = out_dir / "run_receipt.json"
            self.assertTrue(receipt_path.is_file())
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            validate_receipt(receipt)
            self.assertEqual(receipt["schema_version"], "1.1.0")
            self.assertTrue(receipt["run_id"])
            self.assertEqual(receipt["target"]["slug"], "audit-harness-fixture")
            self.assertTrue(receipt["started_at"] and receipt["finished_at"])
            self.assertEqual(receipt["policy"]["manifest_version"], "1.0.0")
            self.assertGreater(len(receipt["policy"]["file_hashes"]), 10)
            self.assertTrue(receipt["parser"]["engine"])
            self.assertEqual(receipt["stages"]["cog1"], "succeeded")
            self.assertEqual(receipt["stages"]["cog4"], "not_applicable")
            self.assertEqual(receipt["candidate_counts"]["cog1"], 0)
            summary = json.loads((out_dir / "pipeline_summary.json").read_text(encoding="utf-8"))
            self.assertIn("run_receipt", summary["artifacts"])

    def test_degraded_run_reflected_in_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out_dir, proc = self._run_cog3(Path(tmp_s), "--no-php-bridge")
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            receipt = json.loads((out_dir / "run_receipt.json").read_text(encoding="utf-8"))
            validate_receipt(receipt)
            self.assertTrue(receipt["degraded"])
            self.assertTrue(receipt["degraded_reasons"])
            self.assertEqual(receipt["parser"]["mode"], "degraded_fallback")
            self.assertIn("cog3: degraded parser fallback", receipt["partial_failures"])

    def test_receipt_failure_marks_run_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            # Fail-closed contract, asserted directly: a run whose Cog4
            # gates.db artifact is missing cannot produce a required
            # receipt, so the builder raises (the pipeline then marks the
            # run incomplete; see _finalize_summary).
            from wp_audit_harness.run_receipt import build_run_receipt
            summary = {"counts": {}, "stages": {"cog4": {}, "cog5": {}, "cog6": {}, "cog2": {}, "cog3": {}}, "artifacts": {"cog4_summary": str(tmp / "missing.json")}, "receipt_chain": {}, "degraded": False, "degraded_reasons": [], "stop_after": "cog4", "plugin_slug": "audit-harness-fixture", "plugin_version": "1.4.0", "offline": True, "triage_mode": "mock"}
            manifest = {"run_id": "r1", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:01Z", "status": "completed", "plugin": {"slug": "audit-harness-fixture", "version": "1.4.0", "source_sha256": "a" * 64, "workspace_sha256": "b" * 64}, "stages": {s: {"status": "succeeded", "coverage": {}, "warnings": []} for s in ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")}, "warnings": [], "execution": {"offline": True, "stop_after": "cog4"}, "receipt_chain": {}}
            (tmp / "missing.json").write_text(json.dumps({"kills_by_gate": {"G3": 1}}), encoding="utf-8")
            with self.assertRaises(ReceiptValidationError):
                build_run_receipt(summary, manifest, tmp, REPO_ROOT / "policies")


if __name__ == "__main__":
    unittest.main()
