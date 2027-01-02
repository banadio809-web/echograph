"""Section 9 item 3: canonical PHP bridge + degraded labelling regression tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog3_graph.bridge.worker import PHPBridgeWorkerPool
from cog3_graph.indexer import BridgeRequiredError, Cog3Indexer

MAIN = "<?php\nfunction demo_cb() { echo esc_html($_GET['t'] ?? ''); }\n"


class ParserConsolidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.plugin_dir = self.root / "plugin"
        self.plugin_dir.mkdir(parents=True)
        (self.plugin_dir / "sample-plugin.php").write_text(MAIN, encoding="utf-8")
        self.manifest_path = self.root / "workspace_manifest.json"
        self.manifest_path.write_text(json.dumps({
            "plugin": {"slug": "sample-plugin", "version": "1.2.3"},
            "zip_sha256": "a" * 64,
            "workspace_root": str(self.plugin_dir),
            "included_php_files": ["sample-plugin.php"],
        }), encoding="utf-8")
        self.eligibility_path = self.root / "eligibility_decision.json"
        self.eligibility_path.write_text(json.dumps({
            "eligible_classes": [], "role_mask": {},
        }), encoding="utf-8")
        self.db_path = self.root / "code_graph.db"
        self.stubs_dir = self.root / "stubs"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _indexer(self, **kw) -> Cog3Indexer:
        return Cog3Indexer(self.manifest_path, self.eligibility_path, self.db_path, self.stubs_dir, **kw)

    def test_no_bridge_flag_labels_run_degraded(self) -> None:
        res = self._indexer(prefer_php_bridge=False).run(incremental=False)
        self.assertTrue(res.degraded)
        self.assertIn("python_fallback_requested_no_bridge", res.degraded_reasons)
        self.assertEqual(res.degraded_files, ["sample-plugin.php"])

    def test_startup_failure_labels_run_degraded(self) -> None:
        ix = self._indexer()
        ix._php_bin = "php"
        ix._use_bridge = True
        from cog3_graph.bridge.protocol import BridgeProtocolError
        with mock.patch.object(PHPBridgeWorkerPool, "create", side_effect=BridgeProtocolError("fake startup failure", "E_WORKER_EXITED")):
            res = ix.run(incremental=False)
        self.assertTrue(res.degraded)
        self.assertIn("bridge_status:incomplete", res.degraded_reasons)

    def test_require_bridge_fails_closed_without_bridge(self) -> None:
        ix = self._indexer(prefer_php_bridge=False, require_php_bridge=True)
        with self.assertRaises(BridgeRequiredError):
            ix.run(incremental=False)

    def test_python_fallback_disabled_fails_closed(self) -> None:
        ix = self._indexer(prefer_php_bridge=False, allow_python_fallback=False)
        with self.assertRaises(BridgeRequiredError):
            ix.run(incremental=False)

    def test_tree_sitter_off_by_default(self) -> None:
        ix = self._indexer(prefer_php_bridge=False)
        parsed = ix._resolve_fallback("sample-plugin.php", MAIN, MAIN.encode("utf-8"), tree_sitter_allowed=True)
        self.assertEqual(parsed["bridge_parser"], "python-fallback-ast")
        self.assertTrue(parsed["degraded"])

    def test_config_rejects_require_and_no_bridge(self) -> None:
        from wp_audit_harness.pipeline import PipelineConfig
        cfg = PipelineConfig(out_dir=self.root, prefer_php_bridge=False, require_php_bridge=True)
        self.assertTrue(cfg.require_php_bridge)
        self.assertFalse(cfg.prefer_php_bridge)


if __name__ == "__main__":
    unittest.main()
