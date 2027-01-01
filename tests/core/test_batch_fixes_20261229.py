"""Regression tests for the 150-plugin batch audit fixes (2026-12-29).

Covers: Cog1 bundled-SDK standalone intake (cmb2), Cog5->Cog6 intra-plugin
duplicate elimination, SARIF severity levels, EchoSpider Requires Plugins
parsing. Cog6 cache fixes live in tests/test_cog6.py.
"""
from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from cog1_intake.canonicalizer import discover_plugin_candidates
from cog6_export.sarif_export import sarif_level_for_cwe
from cog7_seven.echospider_pipeline import required_plugins_for_zip
from wp_audit_harness.pipeline import adapt_survivors_for_cog6


class TestBundledSdkStandaloneIntake(unittest.TestCase):
    def _write_sdk_plugin(self, root: Path) -> Path:
        d = root / "cmb2"
        d.mkdir(parents=True)
        (d / "init.php").write_text(
            "<?php\n/**\n * Plugin Name: CMB2\n * Version: 2.13.5\n * Text Domain: cmb2\n */\n",
            encoding="utf-8",
        )
        return d

    def test_cmb2_standalone_is_discovered_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            self._write_sdk_plugin(Path(td))
            cands = discover_plugin_candidates(Path(td), requested_slug="cmb2")
            self.assertTrue(cands)
            self.assertEqual(cands[0].rel_path, "cmb2/init.php")

    def test_cmb2_bundled_copy_still_rejected_for_other_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_sdk_plugin(root)
            (root / "other-plugin.php").write_text(
                "<?php\n/**\n * Plugin Name: Other\n * Version: 1.0.0\n * Text Domain: other-plugin\n */\n",
                encoding="utf-8",
            )
            cands = discover_plugin_candidates(root, requested_slug="other-plugin")
            self.assertTrue(cands)
            self.assertEqual(cands[0].header.plugin_name, "Other")


class TestSurvivorDedupe(unittest.TestCase):
    def test_exact_duplicates_collapse_keeping_strongest(self) -> None:
        manifest = {"slug": "p", "plugin_name": "P", "version": "1.0.0"}
        recs = [
            {"finding_id": "f1", "file_path": "a.php", "line_start": 10,
             "vuln_class": "FILE_READ", "vulnerability_type": "file_read",
             "reachability_rationale": "short",
             "verified_citations": [{"verbatim": "readfile($x);"}]},
            {"finding_id": "f2", "file_path": "a.php", "line_start": 10,
             "vuln_class": "FILE_READ", "vulnerability_type": "FILE_READ",
             "reachability_rationale": "much longer rationale here",
             "verified_citations": [{"verbatim": "readfile($x);"}]},
            {"finding_id": "f3", "file_path": "a.php", "line_start": 11,
             "vuln_class": "FILE_READ", "vulnerability_type": "FILE_READ",
             "reachability_rationale": "other line"},
        ]
        out = adapt_survivors_for_cog6(recs, manifest)
        self.assertEqual(len(out), 2)
        ids = {r["finding_id"] for r in out}
        self.assertEqual(ids, {"f2", "f3"})
        for r in out:
            self.assertNotIn("_superseded", r)
            self.assertNotIn("_dedupe_strength", r)


class TestSarifSeverity(unittest.TestCase):
    def test_levels_by_cwe(self) -> None:
        self.assertEqual(sarif_level_for_cwe("CWE-22"), "error")
        self.assertEqual(sarif_level_for_cwe("CWE-862"), "error")
        self.assertEqual(sarif_level_for_cwe("CWE-601"), "note")
        self.assertEqual(sarif_level_for_cwe("CWE-9999"), "warning")


class TestRequiredPlugins(unittest.TestCase):
    def test_parse_requires_plugins_header(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            z = Path(td) / "p.zip"
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("p/main.php", "<?php\n/*\nPlugin Name: P\nRequires Plugins: woocommerce, elementor\n*/\n")
            self.assertEqual(required_plugins_for_zip(z), ["woocommerce", "elementor"])

    def test_missing_zip_fails_soft(self) -> None:
        self.assertEqual(required_plugins_for_zip("Z:/nope.zip"), [])


if __name__ == "__main__":
    unittest.main()
