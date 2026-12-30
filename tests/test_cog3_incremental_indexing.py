"""Cog3 incremental indexing regression test (parent wave-2 work).

scan_mode presets now derive incremental=True (except quick): Cog3Indexer
skips unchanged files by content_hash on the second run, and graph facts
(entry_points) survive the skip. Explicit incremental=False always wins
over the preset; fingerprint mismatch forces full reindex internally.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cog3_graph.indexer import Cog3Indexer
from wp_audit_harness.pipeline import PipelineConfig

PLUGIN = """<?php
/*
Plugin Name: Inc Fixture
Version: 1.0.0
*/
add_action('wp_ajax_inc_save', 'inc_save_handler');
function inc_save_handler() {
    if (!current_user_can('manage_options')) { wp_die('Forbidden'); }
    update_option($_POST['k'], $_POST['v']);
}
"""


class ScanModeIncrementalPresetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name)

    def test_full_mode_enables_incremental(self):
        self.assertTrue(PipelineConfig(out_dir=self.out, scan_mode="full").incremental)

    def test_quick_mode_disables_incremental(self):
        self.assertFalse(PipelineConfig(out_dir=self.out, scan_mode="quick").incremental)

    def test_explicit_false_wins_over_preset(self):
        cfg = PipelineConfig(out_dir=self.out, scan_mode="full", incremental=False)
        self.assertFalse(cfg.incremental)

    def test_explicit_true_wins_over_preset(self):
        cfg = PipelineConfig(out_dir=self.out, scan_mode="quick", incremental=True)
        self.assertTrue(cfg.incremental)

    def test_no_mode_defaults_false(self):
        self.assertFalse(PipelineConfig(out_dir=self.out).incremental)


class IncrementalIndexingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.ws = base / "ws"
        self.ws.mkdir()
        (self.ws / "inc.php").write_text(PLUGIN, encoding="utf-8")
        (self.ws / "helper.php").write_text(
            "<?php\nfunction inc_helper() { return 1; }\n", encoding="utf-8"
        )
        self.out = base / "out"
        self.out.mkdir()
        self.elig = self.out / "eligibility.json"
        self.elig.write_text(
            json.dumps({"decision": "AUDIT", "eligible_classes": ["arbitrary_options_update"]}),
            encoding="utf-8",
        )
        self.manifest = self.out / "manifest.json"
        self.manifest.write_text(
            json.dumps({
                "slug": "inc-fixture", "version": "1.0.0",
                "workspace_path": str(self.ws),
                "included_php_files": ["inc.php", "helper.php"],
                "zip_sha256": "0" * 64,
            }),
            encoding="utf-8",
        )
        self.graph = self.out / "code_graph.db"

    def _index(self, incremental: bool):
        return Cog3Indexer(
            manifest_path=str(self.manifest), eligibility_path=str(self.elig),
            db_path=str(self.graph), stubs_dir=str(self.out / "stubs"),
            prefer_php_bridge=False,
        ).run(incremental=incremental)

    def test_second_run_skips_unchanged_files_and_keeps_facts(self):
        r1 = self._index(incremental=True)
        self.assertEqual(r1.files_skipped_content, 0)
        r2 = self._index(incremental=True)
        self.assertEqual(r2.files_total, 2)
        self.assertEqual(r2.files_skipped_content, 2)
        conn = sqlite3.connect(str(self.graph))
        try:
            eps = conn.execute("SELECT hook_name FROM entry_points").fetchall()
        finally:
            conn.close()
        self.assertEqual([e[0] for e in eps], ["wp_ajax_inc_save"])

    def test_changed_file_is_reindexed(self):
        self._index(incremental=True)
        (self.ws / "helper.php").write_text(
            "<?php\nfunction inc_helper() { return 2; }\n", encoding="utf-8"
        )
        r2 = self._index(incremental=True)
        self.assertEqual(r2.files_skipped_content, 1)


if __name__ == "__main__":
    unittest.main()
