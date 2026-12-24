"""Dashboard data export: counts, queues, data age (2026-12-20)."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from wp_audit_harness.catalogue import CatalogueDriver, split_scope_queues, write_split_queues
from wp_audit_harness.dashboard_export import build_dashboard, export_dashboard
from wp_audit_harness.receipts_migration import (
    GENESIS_PREV_HASH,
    apex_receipt_hash,
    import_apex_receipts,
)


class TestDashboardExport(unittest.TestCase):
    def _fixtures(self, root: Path) -> dict:
        CatalogueDriver(root / "cat").run(
            [{"slug": "mid", "active_installs": 50_000, "version": "1.0"},
             {"slug": "small", "active_installs": 100, "version": "1.0"}],
            lambda e: {"candidates": [
                {"slug": "wf", "vuln_class": "stored_xss",
                 "wordfence": {"tag": "IN_SCOPE_SHAPED"},
                 "patchstack": {"tag": "OUT"}},
                {"slug": "ps", "vuln_class": "sql_injection",
                 "wordfence": {"tag": "OUT"},
                 "patchstack": {"tag": "IN_SCOPE_SHAPED"}},
            ]} if e["slug"] == "mid" else {},
        )
        src = root / "receipts"
        src.mkdir()
        rec = {"signal_id": "sig-0", "verdict": "KILL_FP_2",
               "prev_hash": GENESIS_PREV_HASH}
        rec["hash"] = apex_receipt_hash(rec)
        (src / "sig-0.json").write_text(json.dumps(rec))
        import_apex_receipts(src, root / "migration")
        return {
            "catalogue_state": root / "cat" / "catalogue_state.json",
            "queues_dir": root / "cat" / "queues",
            "annotations_sidecar": root / "cat" / "annotations.jsonl",
            "receipts_manifest": root / "migration" / "apex_receipts_migration.json",
            "batch_state": root / "nope" / "batch_state.json",
        }

    def test_counts_queues_age_and_missing_sources(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kwargs = self._fixtures(root)
            # Age the catalogue state by 2h to exercise staleness.
            old = time.time() - 7200
            os.utime(kwargs["catalogue_state"], (old, old))
            snap = export_dashboard(root / "dashboard.json", **kwargs)
            self.assertTrue((root / "dashboard.json").is_file())
            self.assertFalse(snap["is_realtime"])
            self.assertEqual(snap["counts"]["catalogue"]["total"], 2)
            self.assertEqual(snap["counts"]["catalogue"]["done"], 2)
            self.assertEqual(snap["counts"]["catalogue"]["remaining"], 0)
            self.assertEqual(snap["counts"]["queues"],
                             {"wordfence_main": 1, "patchstack_only": 1,
                              "parked": 0})
            self.assertEqual(
                snap["queues"]["patchstack_only"]["class_breakdown"],
                {"sql_injection": 1})
            self.assertEqual(snap["counts"]["annotations"], 2)
            self.assertEqual(snap["counts"]["apex_receipts"]["count"], 1)
            self.assertIn("kills only",
                          snap["counts"]["apex_receipts"]["semantics"])
            # Missing batch source: null counts, named — never faked zero.
            self.assertIsNone(snap["counts"]["batch"])
            self.assertIn("batch_state", snap["missing_sources"])
            self.assertTrue(snap["data_age"]["stale"])
            self.assertGreaterEqual(
                snap["data_age"]["oldest_source_age_seconds"], 7000)
            self.assertGreaterEqual(
                snap["sources"]["catalogue_state"]["age_seconds"], 7000)

    def test_no_sources_is_honest_empty_snapshot(self):
        snap = build_dashboard()
        self.assertFalse(snap["is_realtime"])
        self.assertIsNone(snap["counts"]["catalogue"])
        self.assertIsNone(snap["data_age"]["oldest_source_age_seconds"])
        self.assertFalse(snap["data_age"]["stale"])


if __name__ == "__main__":
    unittest.main()
