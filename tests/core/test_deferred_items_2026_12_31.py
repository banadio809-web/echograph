"""Deferred-item completion (2026-12-31): lab transport seam, runtime_lab
argv anchor, and fingerprint_v2 dual-write/backfill."""
import tempfile
import unittest
from pathlib import Path


class TestLabTransportSeam(unittest.TestCase):
    def test_run_echograph_passes_lab_transport_offline(self):
        import cog4_gates.engines.echograph_runner as er
        import wp_audit_harness.echograph.runner as runner_mod
        captured = {}

        def fake_run_differential(hd, base, events, transport=None, ledger_path=None, **kw):
            captured["transport"] = transport
            captured["base"] = base
            return {"verdict": "confirmed_candidate", "runs": []}

        orig = runner_mod.run_differential
        runner_mod.run_differential = fake_run_differential
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                ws = root / "plugin"
                ws.mkdir()
                (ws / "demo.php").write_text(
                    "<?php add_action('wp_ajax_nopriv_demo_save','demo_save');"
                    "function demo_save(){$n=$_POST['o'];"
                    "update_option($n,$_POST['v']);}\n",
                    encoding="utf-8")
                paths, warnings, summary = er.run_echograph(
                    ws, slug="demo-plugin", version="1.0", installs=5000,
                    out_dir=root / "cog4", lab_base_url="http://127.0.0.1:8080",
                    lab_events_path=root / "events.jsonl",
                    lab_transport=lambda *a, **k: (200, "{}"))
            self.assertIn("transport", captured)
            self.assertIsNotNone(captured["transport"])
            self.assertEqual(paths[0].metadata["echograph_dynamic_verdict"], "confirmed")
        finally:
            runner_mod.run_differential = orig


class TestRuntimeLabAnchor(unittest.TestCase):
    def test_non_docker_argv_refused(self):
        import os
        from runtime_lab.runner import _run_command
        with self.assertRaises(ValueError):
            _run_command(["rm", "-rf", "/"], env=dict(os.environ), timeout=5)
        with self.assertRaises(ValueError):
            _run_command([], env=dict(os.environ), timeout=5)


class TestFingerprintV2DualWrite(unittest.TestCase):
    def test_column_dual_populate_and_backfill(self):
        from cog3_graph.duckdb_store import MergeDaemon, candidate_fingerprint_v2
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "t.duckdb"
            md = MergeDaemon(db)
            try:
                cols = [r[0] for r in md.conn.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_name='candidates'").fetchall()]
                self.assertIn("fingerprint_v2", cols)
                md.conn.execute(
                    "INSERT INTO analysis.candidates (fingerprint, slug, bug_class, entry_kind, "
                    "normalized_action, sink_kind, sink_symbol) VALUES "
                    "('v1x','demo','sql_injection','ajax','act','sql','wpdb::get_results')"
                )
                n = md.backfill_fingerprint_v2()
                self.assertGreaterEqual(n, 1)
                got = md.conn.execute("SELECT fingerprint_v2 FROM analysis.candidates").fetchone()[0]
                expect = candidate_fingerprint_v2("demo", "sql_injection", "ajax", "act", "sql", "wpdb::get_results")
                self.assertEqual(got, expect)
                self.assertEqual(md.backfill_fingerprint_v2(), 0)
            finally:
                md.close()


if __name__ == "__main__":
    unittest.main()