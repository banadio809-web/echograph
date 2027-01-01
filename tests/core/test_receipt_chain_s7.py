"""S7: receipt chain unification tests.

Covers: fresh-run chain order/genesis, stage-built-run equivalence,
mid-run partial, tamper cases (byte flip, entry deletion, reorder,
status edit -> first broken stage), duplicate stage supersede,
run_id mismatch rejection, batch receipt refs/counts, dashboard
present/verified/not_checked + broken fixture + historical unknown,
eg migration checksum/backfill/block.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.core.test_pipeline_e2e import _write_synthetic_plugin_dir, _write_synthetic_plugin_zip
from wp_audit_harness.pipeline import PipelineConfig, run_pipeline
from wp_audit_harness.receipt_chain import GENESIS_PREV_HASH, verify_chain
from wp_audit_harness.run_receipt import load_receipt_status, validate_receipt


def _run_full(tmp: Path, stop_after: str = "cog6") -> Path:
    plugin_dir = _write_synthetic_plugin_dir(tmp / "audit-harness-fixture")
    out = tmp / "out"
    run_pipeline(PipelineConfig(out_dir=out, plugin_dir=plugin_dir,
                                  slug="audit-harness-fixture", offline=True,
                                  triage_mode="mock", stop_after=stop_after,
                                  wpharness_home=tmp / "wh", launcher="pipeline"))
    return out


def _manifest(out: Path) -> dict:
    return json.loads((out / "run_manifest.json").read_text(encoding="utf-8"))


def _entries(out: Path) -> list[dict]:
    rec = json.loads((out / "run_receipt.json").read_text(encoding="utf-8"))
    return rec["stage_chain"]["entries"]


class FreshRunChainTests(unittest.TestCase):
    def test_fresh_chain_order_genesis_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s))
            rec = json.loads((out / "run_receipt.json").read_text(encoding="utf-8"))
            validate_receipt(rec)
            self.assertEqual(rec["schema_version"], "1.1.0")
            entries = rec["stage_chain"]["entries"]
            stages = [e["stage"] for e in entries]
            self.assertEqual(stages[:2], ["cog1", "cog2"])
            self.assertEqual(entries[0]["prev_hash"], GENESIS_PREV_HASH)
            self.assertEqual([e["seq"] for e in entries], list(range(len(entries))))
            for prev, cur in zip(entries, entries[1:]):
                self.assertEqual(cur["prev_hash"], prev["hash"])
            verdict = verify_chain(rec["stage_chain"], out, _manifest(out))
            self.assertTrue(verdict["verified"], verdict)
            self.assertEqual(verdict["status"], "valid")
            status = load_receipt_status(out, _manifest(out))
            self.assertTrue(status["present"] and status["verified"])

    def test_partial_stop_reports_valid_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s), stop_after="cog3")
            status = load_receipt_status(out, _manifest(out))
            self.assertTrue(status["verified"], status)
            self.assertEqual(status["status"], "valid_partial")
            self.assertEqual(status["last_stage"], "cog3")


class TamperTests(unittest.TestCase):
    def _tampered(self, out: Path, mutate) -> dict:
        rec = json.loads((out / "run_receipt.json").read_text(encoding="utf-8"))
        mutate(rec)
        (out / "run_receipt.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return load_receipt_status(out, _manifest(out))

    def test_byte_flip_in_entry_breaks_at_that_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s))
            def flip(rec):
                rec["stage_chain"]["entries"][1]["status"] = "failed"
            status = self._tampered(out, flip)
            self.assertFalse(status["verified"])
            self.assertEqual(status["status"], "broken")
            self.assertEqual(status["broken_at"], "cog2")

    def test_entry_deletion_breaks_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s))
            def drop(rec):
                del rec["stage_chain"]["entries"][2]
            status = self._tampered(out, drop)
            self.assertFalse(status["verified"])
            self.assertEqual(status["status"], "broken")

    def test_reorder_breaks_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s))
            def swap(rec):
                e = rec["stage_chain"]["entries"]
                e[1], e[2] = e[2], e[1]
            status = self._tampered(out, swap)
            self.assertFalse(status["verified"])
            self.assertEqual(status["status"], "broken")

    def test_artifact_byte_flip_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s))
            manifest = _manifest(out)
            ref = None
            for name, r in (manifest.get("artifacts") or {}).items():
                if isinstance(r, dict) and r.get("stage") == "cog1" and r.get("path"):
                    _p = Path(r["path"])
                    if not _p.is_absolute():
                        _p = out / _p
                    if _p.is_file():
                        ref = r
                        break
            self.assertIsNotNone(ref)
            p = Path(ref["path"])
            if not p.is_absolute():
                p = out / p
            self.assertTrue(p.is_file())
            data = p.read_bytes()
            # Cog1 artifacts are chmod 0o444 by the manifest writer
            # (cog1_intake/manifest.py); make writable before tampering.
            import os as _os, stat as _stat
            _os.chmod(p, _os.stat(p).st_mode | _stat.S_IWRITE)
            p.write_bytes(data + b" ")
            status = load_receipt_status(out, manifest)
            self.assertFalse(status["verified"], status)
            self.assertEqual(status["status"], "broken")
            self.assertEqual(status["broken_at"], "cog1")

    def test_missing_receipt_never_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            out = _run_full(Path(tmp_s))
            (out / "run_receipt.json").unlink()
            status = load_receipt_status(out, _manifest(out))
            self.assertFalse(status["present"])
            self.assertFalse(status["verified"])
            self.assertEqual(status["status"], "missing")


class StagePathTests(unittest.TestCase):
    def _stage_plugin(self, tmp: Path) -> Path:
        plugin_dir = tmp / "plugin"
        plugin_dir.mkdir()
        (plugin_dir / "plugin.php").write_text(
            "<?php\n/*\nPlugin Name: Stage Contract Fixture\nVersion: 1.0.0\n*/\n", encoding="utf-8")
        return plugin_dir

    def test_stage_sequence_chain_and_payload_status(self) -> None:
        from wp_audit_harness.stage_api import execute_cog_stage, inspect_run
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_dir = self._stage_plugin(tmp)
            run_dir = tmp / "run"
            payloads = {}
            payloads["cog1"] = execute_cog_stage("cog1", run_dir, {"run_id": "s7-stage-1", "plugin_dir": plugin_dir, "launcher": "stage_api"})
            payloads["cog2"] = execute_cog_stage("cog2", run_dir, {"run_id": "s7-stage-1", "as_of": "2026-12-19"})
            payloads["cog3"] = execute_cog_stage("cog3", run_dir, {"run_id": "s7-stage-1"})
            for stage, payload in payloads.items():
                self.assertIn("run_receipt", payload, stage)
                self.assertIsInstance(payload["run_receipt"], dict, stage)
                self.assertTrue(payload["run_receipt"]["present"], (stage, payload["run_receipt"]))
            rec = json.loads((run_dir / "run_receipt.json").read_text(encoding="utf-8"))
            validate_receipt(rec)
            stages = [e["stage"] for e in rec["stage_chain"]["entries"]]
            self.assertEqual(stages[:3], ["cog1", "cog2", "cog3"])
            inspected = inspect_run(run_dir, "s7-stage-1")
            self.assertEqual(inspected["run_receipt_status"]["status"], "valid_partial")
            self.assertTrue(inspected["run_receipt_status"]["verified"])

    def test_mid_run_start_reports_partial(self) -> None:
        from wp_audit_harness.stage_api import execute_cog_stage
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_dir = self._stage_plugin(tmp)
            run_dir = tmp / "run"
            execute_cog_stage("cog1", run_dir, {"run_id": "s7-mid-1", "plugin_dir": plugin_dir})
            execute_cog_stage("cog2", run_dir, {"run_id": "s7-mid-1", "as_of": "2026-12-19"})
            # Remove receipt: next stage starts a mid-run chain honestly.
            receipt_path = run_dir / "run_receipt.json"
            if receipt_path.is_file():
                receipt_path.unlink()
            execute_cog_stage("cog3", run_dir, {"run_id": "s7-mid-1"})
            rec = json.loads(receipt_path.read_text(encoding="utf-8"))
            validate_receipt(rec)
            self.assertTrue(rec["stage_chain"]["origin"].startswith("mid_run:"), rec["stage_chain"]["origin"])
            status = load_receipt_status(run_dir, _manifest(run_dir))
            self.assertEqual(status["status"], "valid_partial")

    def test_foreign_receipt_run_id_rejected_before_work(self) -> None:
        from wp_audit_harness.stage_api import RunContractError, execute_cog_stage
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_dir = self._stage_plugin(tmp)
            run_dir = tmp / "run"
            execute_cog_stage("cog1", run_dir, {"run_id": "s7-owner", "plugin_dir": plugin_dir})
            with self.assertRaises(RunContractError):
                execute_cog_stage("cog2", run_dir, {"run_id": "s7-intruder", "as_of": "2026-12-19"})

    def test_duplicate_stage_supersedes_not_rewrites(self) -> None:
        from wp_audit_harness.stage_api import execute_cog_stage
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_dir = self._stage_plugin(tmp)
            run_dir = tmp / "run"
            execute_cog_stage("cog1", run_dir, {"run_id": "s7-dup-1", "plugin_dir": plugin_dir})
            execute_cog_stage("cog2", run_dir, {"run_id": "s7-dup-1", "as_of": "2026-12-19"})
            before = _entries(run_dir)
            execute_cog_stage("cog2", run_dir, {"run_id": "s7-dup-1", "as_of": "2026-12-19"})
            after = _entries(run_dir)
            self.assertGreaterEqual(len(after), len(before))
            self.assertEqual(after[:len(before)], before)  # history prefix untouched


class BatchReceiptTests(unittest.TestCase):
    def test_batch_record_and_summary_counts(self) -> None:
        from wp_audit_harness.batch import BatchConfig, run_batch
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_zip = _write_synthetic_plugin_zip(tmp / "audit-harness-fixture.zip")
            res = run_batch(BatchConfig(out_dir=tmp / "batch", cache_dir=tmp / "cache",
                                          queue=[{"slug": "audit-harness-fixture", "version": "1.4.0",
                                                  "zip_path": str(plugin_zip), "skip_metadata": True}],
                                          offline=True, stop_after="cog3"))
            self.assertEqual(len(res.completed), 1, res.errors)
            rec = res.completed[0]
            self.assertIn("run_receipt_status", rec)
            self.assertTrue(rec["run_receipt_status"]["present"])
            self.assertTrue(rec["run_receipt_status"]["verified"], rec["run_receipt_status"])
            summary = json.loads((tmp / "batch" / "batch_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["receipts"]["verified"], 1)
            self.assertEqual(summary["receipts"]["present"], 1)

    def test_stage_api_batch_receipt_status(self) -> None:
        from wp_audit_harness.stage_api import run_batch_audits
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_dir = _write_synthetic_plugin_dir(tmp / "audit-harness-fixture")
            result = run_batch_audits(tmp / "sb", [{"plugin_dir": str(plugin_dir), "slug": "audit-harness-fixture"}], stop_after="cog3")
            entry = result["results"][0]
            self.assertTrue(entry["run_receipt_status"]["present"])
            self.assertTrue(entry["run_receipt_status"]["verified"], entry["run_receipt_status"])
            self.assertEqual(result["receipts"]["verified"], 1)


class DashboardReceiptTests(unittest.TestCase):
    def _load_app(self, tmp: Path):
        import importlib.util
        import os
        os.environ.setdefault("TROVE_DIR", str(tmp / "trove"))
        spec = importlib.util.spec_from_file_location(
            "dashboard_app_s7", REPO_ROOT / "control-panel" / "backend" / "app.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_historical_trove_row_unknown_never_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            app = self._load_app(tmp)
            # Historical row: out_dir gone, no receipt_status field.
            rows = app.trove_load()
            self.assertEqual(rows, [])
            historical = {"id": "EG-OLD1", "out_dir": str(tmp / "gone"), "status": "completed"}
            status = app.receipt_status_for(historical["out_dir"])
            self.assertEqual(status["status"], "unknown")
            self.assertFalse(status["verified"])

    def test_dashboard_broken_fixture_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            out = _run_full(tmp)
            app = self._load_app(tmp)
            status = app.receipt_status_for(out)
            self.assertTrue(status["verified"], status)
            rec = json.loads((out / "run_receipt.json").read_text(encoding="utf-8"))
            rec["stage_chain"]["entries"][0]["status"] = "failed"
            (out / "run_receipt.json").write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            broken = app.receipt_status_for(out)
            self.assertFalse(broken["verified"])
            self.assertEqual(broken["status"], "broken")
            self.assertEqual(broken["broken_at"], "cog1")


class EgMigrationChecksumTests(unittest.TestCase):
    def _connect(self, tmp: Path) -> sqlite3.Connection:
        from wp_audit_harness.echograph.store import connect
        return connect(str(tmp / "eg.db"))

    def test_checksums_recorded_and_backfill_stamped(self) -> None:
        from wp_audit_harness.echograph.store import apply_migrations
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            conn = self._connect(tmp)
            applied = apply_migrations(conn)
            self.assertTrue(applied)
            rows = conn.execute(
                "SELECT migration_id, checksum, checksum_backfilled FROM eg_schema_migration ORDER BY migration_id"
            ).fetchall()
            self.assertTrue(all(r[1] and len(r[1]) == 64 for r in rows), rows)
            self.assertTrue(all(r[2] == 0 for r in rows), rows)
            # Legacy DB: strip checksums, expect honest backfill stamp.
            conn.execute("UPDATE eg_schema_migration SET checksum = NULL")
            conn.commit()
            apply_migrations(conn)
            rows = conn.execute(
                "SELECT checksum, checksum_backfilled FROM eg_schema_migration").fetchall()
            self.assertTrue(all(r[1] == 1 for r in rows), rows)
            conn.close()

    def test_tampered_migration_blocks_before_new_apply(self) -> None:
        from wp_audit_harness.echograph.store import MigrationChecksumError, apply_migrations
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            conn = self._connect(tmp)
            apply_migrations(conn)
            # Tamper a recorded checksum (simulates edited applied .sql).
            conn.execute(
                "UPDATE eg_schema_migration SET checksum = 'deadbeef' || substr(checksum, 9) "
                "WHERE migration_id = (SELECT MIN(migration_id) FROM eg_schema_migration)")
            conn.commit()
            # Add a fake new migration that must NOT be applied on mismatch.
            new_sql = Path(__file__).resolve().parents[2] / "wp_audit_harness" / "echograph" / "migrations" / "999_s7_probe.sql"
            new_sql.write_text("CREATE TABLE IF NOT EXISTS eg_s7_probe (id INTEGER);\n", encoding="utf-8")
            try:
                with self.assertRaises(MigrationChecksumError):
                    apply_migrations(conn)
                probe = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='eg_s7_probe'").fetchone()
                self.assertIsNone(probe)
            finally:
                new_sql.unlink(missing_ok=True)
            conn.close()


if __name__ == "__main__":
    unittest.main()