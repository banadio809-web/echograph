"""Return-XSS sinks + batch driver regressions (2026-12-19)."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
from cog4_gates.gates import evaluate_all_gates
from wp_audit_harness.batch import (
    BatchConfig,
    MetadataCache,
    load_queue,
    rank_open_candidates,
    run_batch,
)

SMS_LIKE = """<?php
class Abandoned_Carts_Table {
    function column_location( $item ) {
        $location_data = unserialize($item['location']);
        $country = $location_data['country'];
        $city = $location_data['city'];
        $location = $country;
        if (! empty($city) ) {
            $location .= ', ' . $city;
        }
        return sprintf(
            '%s',
            $location
        );
    }
    function column_safe( $item ) {
        return sprintf('%s', esc_html($item['name']));
    }
    function plain_helper( $x ) {
        return sprintf('%s', $x);
    }
    function render_box( $title ) {
        $html = '<div>';
        $html .= $title;
        return $html;
    }
}
"""


class TestReturnXss(unittest.TestCase):
    def _scan(self, code: str):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "plugin.php").write_text(code, encoding="utf-8")
            return scan_workspace_builtin(root)

    def test_sms_alert_return_sprintf_surfaces_and_survives_gates(self):
        cands = [c for c in self._scan(SMS_LIKE) if c.class_id == "xss"]
        hits = [c for c in cands if "$location" in c.snippet]
        self.assertEqual(len(hits), 1, cands)
        self.assertIn("return_sprintf", hits[0].intermediates[0])
        self.assertTrue(hits[0].source_node.startswith("stored:"))
        self.assertFalse(evaluate_all_gates(hits[0]).killed)

    def test_escaped_return_without_output_context_stays_open(self):
        cands = [c for c in self._scan(SMS_LIKE) if c.class_id == "xss"]
        safe = [c for c in cands if "esc_html" in c.snippet]
        self.assertTrue(safe)
        self.assertFalse(evaluate_all_gates(safe[0]).killed)
        self.assertFalse([c for c in cands if c.snippet.strip().endswith("$x);")])

    def test_literal_include_and_literal_echo_skipped(self):
        code = """<?php
include __DIR__ . '/inc/a.php';
require_once plugin_dir_path(__FILE__) . 'inc/b.php';
include $template;
echo 'static text';
echo $name;
"""
        cands = self._scan(code)
        lfi = [c for c in cands if c.class_id == "local_file_inclusion"]
        self.assertEqual([c.snippet for c in lfi], ["include $template;"])
        xss = [c for c in cands if c.class_id == "xss"]
        self.assertEqual([c.snippet for c in xss], ["echo $name;"])


class TestBatchDriver(unittest.TestCase):
    def test_metadata_cache_offline_stale_and_miss(self):
        with tempfile.TemporaryDirectory() as td:
            cache = MetadataCache(Path(td), ttl_hours=24, offline=True)
            with self.assertRaises(FileNotFoundError):
                cache.get("nope")
            rec = {"slug": "x", "version": "1.0", "active_installs": 3000,
                   "fetched_at_epoch": time.time() - 90000}
            (cache.dir / "x.json").write_text(json.dumps(rec), encoding="utf-8")
            got = cache.get("x")
            self.assertTrue(got["metadata_stale"])
            self.assertEqual(got["active_installs"], 3000)

    def test_queue_formats_and_ranking(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "q.txt"
            p.write_text("alpha\n# comment\nbeta\n", encoding="utf-8")
            self.assertEqual([e["slug"] for e in load_queue(p)], ["alpha", "beta"])
        ranked = rank_open_candidates([
            {"class_id": "xss", "source_node": "stored:unserialize(", "slug": "a", "line": 1},
            {"class_id": "privilege_escalation", "source_node": "$_POST", "slug": "b", "line": 2},
        ])
        self.assertEqual(ranked[0]["slug"], "b")

    def test_batch_run_checkpoint_cleanup_triage_hook(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            zpath = root / "demo.zip"
            with zipfile.ZipFile(zpath, "w") as z:
                z.writestr("demo/demo.php", "<?php\n/*\nPlugin Name: Demo\nVersion: 1.0.0\n*/\n"
                           "add_action('wp_ajax_nopriv_x', function(){ echo $_GET['q']; });\n")
            cache = MetadataCache(root / "cache", offline=True)
            (cache.dir / "demo.json").write_text(json.dumps({
                "slug": "demo", "version": "1.0.0", "active_installs": 5000,
                "active_installs_live": 5000, "last_updated": "2026-12-01",
                "download_link": None, "wp_org_listed": True,
                "fetched_at_epoch": time.time(),
            }), encoding="utf-8")
            seen: list = []
            cfg = BatchConfig(
                out_dir=root / "out", cache_dir=root / "cache",
                queue=[{"slug": "demo", "zip_path": str(zpath)}],
                offline=True, as_of="2026-12-19",
                triage_hook=lambda rows: seen.extend(rows),
            )
            result = run_batch(cfg)
            self.assertEqual(len(result.completed), 1, result.errors)
            self.assertEqual(result.completed[0]["active_installs"], 5000)
            self.assertTrue(Path(result.triage_queue_path).is_file())
            # workspace cleaned, state checkpointed, resume skips
            self.assertFalse((root / "out/demo/cog1/demo-1.0.0").exists())
            result2 = run_batch(cfg)
            self.assertEqual(result2.skipped, ["demo"])


if __name__ == "__main__":
    unittest.main()
