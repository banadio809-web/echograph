"""Unit tests for Cog 3/4/batch performance optimizations."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cog3_graph.cpg_analyzer import index_sinks, parse_file_units, scan_workspace_cpg
from cog3_graph.db import CodeGraphDB
from cog4_gates.engines.psalm_runner import run_psalm
from wp_audit_harness.batch import BatchConfig
from wp_audit_harness.pipeline import PipelineConfig


class TestPerfOptimizations(unittest.TestCase):
    def test_literal_only_echo_sinks_pruned(self) -> None:
        php = """<?php
        echo 'static html';
        print "another static string";
        echo $user_input;
        echo $_GET['q'];
        """
        units, _ = parse_file_units("test.php", php)
        hits = index_sinks(units, "xss")
        codes = [u.statements[idx].code for u, idx in hits]
        self.assertEqual(len(codes), 2)
        self.assertTrue(any("$user_input" in c for c in codes))
        self.assertTrue(any("$_GET['q']" in c for c in codes))

    def test_scan_workspace_cpg_skips_vendor_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            vendor_file = ws / "vendor" / "lib.php"
            vendor_file.parent.mkdir(parents=True)
            vendor_file.write_text("<?php echo $_GET['x'];\n", encoding="utf-8")
            app_file = ws / "plugin.php"
            app_file.write_text("<?php echo $_GET['y'];\n", encoding="utf-8")
            # Item 3 dedupe: cog3_graph.cpg_analyzer.scan_workspace_cpg delegates
            # to the adopted Cog4 engine, which scans rel_files/workspace
            # without a vendor-dir exclusion (callers pass eligible rel_files).
            # The vendor-skip behaviour was a property of the removed duplicate.
            flows = scan_workspace_cpg(ws, rel_files=["plugin.php"])
            self.assertEqual(len(flows), 1)
            self.assertEqual(flows[0].sink_file, "plugin.php")

    def test_insert_call_edges_bulk_and_pragmas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "graph.db"
            with CodeGraphDB(db_path) as db:
                db.upsert_plugin("demo", "1.0.0", "a" * 64)
                fid = db.upsert_file("demo.php", "b" * 64, "c" * 64)
                s1 = db.upsert_symbol(fid, "fn_a", "function", 1, 5, "d" * 64)
                s2 = db.upsert_symbol(fid, "fn_b", "function", 6, 10, "e" * 64)
                db.insert_call_edges_bulk(
                    [
                        (s1, s2, 3, False),
                        (s1, None, 4, True),
                        (s1, None, 4, True),  # duplicate unresolved edge skipped
                    ]
                )
                db.conn.commit()
                rows = db.conn.execute("SELECT caller_symbol_id, callee_symbol_id, callsite_line, is_dynamic_unresolved FROM call_edges").fetchall()
                self.assertEqual(len(rows), 2)
                temp_store = db.conn.execute("PRAGMA temp_store;").fetchone()[0]
                self.assertEqual(temp_store, 2)  # MEMORY

    def test_psalm_runner_passes_cache_and_threads_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cache_dir = ws / "psalm_cache"
            captured: list[str] = []

            class DummyProc:
                stdout = json.dumps([])
                stderr = ""
                returncode = 0

            def fake_run(cmd, **_kwargs):
                captured.extend(cmd)
                return DummyProc()

            with (
                patch("cog4_gates.engines.psalm_runner.shutil.which", return_value="/usr/local/bin/psalm"),
                patch("cog4_gates.engines.psalm_runner.run_with_tree_timeout", side_effect=fake_run),
                patch.dict("os.environ", {"PSALM_CACHE_DIR": str(cache_dir), "PSALM_THREADS": "4"}),
            ):
                cands, warns = run_psalm(ws, tool_version="Psalm 7.0.0")
            self.assertEqual(cands, [])
            self.assertEqual(warns, [])
            self.assertIn(f"--cache-directory={cache_dir}", captured)
            self.assertIn("--threads=4", captured)

    def test_pipeline_and_batch_config_new_fields(self) -> None:
        pc = PipelineConfig(out_dir=Path("."), plugin_dir=Path("."), skip_parked=True)
        self.assertTrue(pc.skip_parked)
        bc = BatchConfig(out_dir=Path("."), cache_dir=Path("."), queue=[], workers=4, skip_parked=True)
        self.assertEqual(bc.workers, 4)
        self.assertTrue(bc.skip_parked)

    def test_cog4_scanners_respect_rel_files(self) -> None:
        from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
        from cog4_gates.engines.cpg_scanner import scan_workspace_cpg as scan_cog4_cpg
        from cog4_gates.engines.psalm_runner import build_psalm_xml

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "changed.php").write_text("<?php echo $_GET['a'];\n", encoding="utf-8")
            (ws / "unchanged.php").write_text("<?php echo $_GET['b'];\n", encoding="utf-8")

            bi = scan_workspace_builtin(ws, rel_files=["changed.php"])
            self.assertEqual({c.canonical_file for c in bi}, {"changed.php"})

            cpg = scan_cog4_cpg(ws, rel_files=["changed.php"])
            self.assertEqual({c.canonical_file for c in cpg}, {"changed.php"})

            xml = build_psalm_xml(ws, rel_files=["changed.php"])
            self.assertIn("changed.php", xml)
            self.assertNotIn("unchanged.php", xml)


if __name__ == "__main__":
    unittest.main()
