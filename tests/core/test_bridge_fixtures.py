from __future__ import annotations

import hashlib
import json
import shutil
import unittest
from pathlib import Path

from cog3_graph.bridge.protocol import build_analyze_file_request
from cog3_graph.bridge.worker import PHPBridgeWorker

_ROOT = Path(__file__).resolve().parents[2]
_FIXTURE_ROOT = _ROOT / "cog3_graph"
_MANIFEST = _FIXTURE_ROOT / "bridge" / "fixtures" / "manifest.json"
_PHP_BRIDGE = _FIXTURE_ROOT / "php_bridge"
_AUTOLOAD = _PHP_BRIDGE / "vendor" / "autoload.php"
_PHP = shutil.which("php")


class TestBridgeFailureFixtures(unittest.TestCase):
    def test_fixture_inventory_pins_size_hash_and_expected_outcome(self) -> None:
        manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "1.0.0")
        self.assertGreaterEqual(len(manifest["fixtures"]), 5)
        for fixture in manifest["fixtures"]:
            path = (_FIXTURE_ROOT / fixture["path"]).resolve(strict=True)
            self.assertIn(_FIXTURE_ROOT.resolve(), path.parents)
            # Git may convert LF fixtures to CRLF in Windows worktrees.
            # Pin hashes to canonical repository bytes on every OS.
            source = path.read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(len(source), fixture["bytes"], fixture["path"])
            self.assertEqual(hashlib.sha256(source).hexdigest(), fixture["sha256"], fixture["path"])
            self.assertIn(fixture["status"], {"ok", "partial", "error"})
            self.assertTrue(fixture["labels"])

    @unittest.skipUnless(_PHP is not None and _AUTOLOAD.is_file(), "Optional PHP parser bridge is not installed")
    def test_php_worker_matches_static_fixture_goldens_without_execution(self) -> None:
        manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
        worker = PHPBridgeWorker.create(_PHP, _PHP_BRIDGE / "parse_plugin.php", _AUTOLOAD)
        try:
            for fixture in manifest["fixtures"]:
                path = _FIXTURE_ROOT / fixture["path"]
                result = worker.parse_file(
                    plugin_slug="fixture-corpus",
                    plugin_version="1.0.0",
                    relative_path=fixture["path"],
                    source=path.read_bytes(),
                )
                self.assertEqual(result.status, fixture["status"], fixture["path"])
                self.assertEqual(result.error_code, fixture["error_code"], fixture["path"])
                self.assertIsNotNone(result.analysis, fixture["path"])
                self.assertEqual(result.analysis["file"], fixture["path"])
                if fixture["path"] == "php_bridge/fixtures/include-paths.php":
                    include_edges = result.analysis["includes"]
                    self.assertEqual(len(include_edges), 4)
                    statuses = {edge["resolution_status"] for edge in include_edges}
                    self.assertIn("resolved_plugin_relative", statuses)
                    self.assertIn("dynamic_unresolved", statuses)
                    self.assertIn("unsafe_or_out_of_root", statuses)
                if fixture["status"] == "partial":
                    self.assertGreater(result.analysis["parse_errors"], 0)
        finally:
            worker.close()

    def test_same_relative_path_in_different_plugins_has_distinct_request_ids(self) -> None:
        first = build_analyze_file_request(
            plugin_slug="plugin-a",
            plugin_version="1.0.0",
            relative_path="includes/shared.php",
            source=b"<?php function shared_fixture() {}",
        )
        second = build_analyze_file_request(
            plugin_slug="plugin-b",
            plugin_version="1.0.0",
            relative_path="includes/shared.php",
            source=b"<?php function shared_fixture() {}",
        )
        self.assertNotEqual(first["request_id"], second["request_id"])


if __name__ == "__main__":
    unittest.main()