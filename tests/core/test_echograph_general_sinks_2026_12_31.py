"""EchoGraph general-sink extension + Lab A bridge (2026-12-31)."""
import tempfile
import unittest
from pathlib import Path


class TestGeneralSinkScan(unittest.TestCase):
    def test_file_read_and_rce_and_privesc_candidates(self):
        from wp_audit_harness.echograph.candidates import scan_plugin
        files = {"demo.php": (
            "<?php\n"
            "add_action('wp_ajax_nopriv_demo_read', 'demo_read');\n"
            "function demo_read() { readfile($_GET['f']); }\n"
            "add_action('wp_ajax_nopriv_demo_exec', 'demo_exec');\n"
            "function demo_exec() { eval($_POST['code']); }\n"
            "add_action('wp_ajax_nopriv_demo_role', 'demo_role');\n"
            "function demo_role() { $u = wp_create_user($_POST['x']); }\n"
            "add_action('wp_ajax_nopriv_demo_safe', 'demo_safe');\n"
            "function demo_safe() { readfile('fixed.txt'); }\n"
        )}
        res = scan_plugin("demo-plugin", "1.0", files, active_installs=5000)
        hints = {c["vuln_class_hint"] for c in res["candidates"]}
        self.assertIn("arbitrary_file_read", hints)
        self.assertIn("rce", hints)
        self.assertIn("privesc_admin", hints)
        # literal-only readfile must NOT be emitted by the general rule
        readfiles = [c for c in res["candidates"] if c["sink"]["target"] == "readfile"]
        self.assertEqual(len(readfiles), 1)

    def test_option_candidates_unchanged(self):
        from wp_audit_harness.echograph.candidates import scan_plugin
        files = {"demo.php": (
            "<?php add_action('wp_ajax_nopriv_save','save_anything');\n"
            "function save_anything() { update_option($_POST['o'], $_POST['v']); }\n"
        )}
        res = scan_plugin("demo-plugin", "1.0", files, active_installs=5000)
        opt = [c for c in res["candidates"] if c["vuln_class_hint"] == "arbitrary_options_update"]
        self.assertEqual(len(opt), 1)
        self.assertEqual(opt[0]["sink"]["target"], "update_option")


class TestRunnerClasses(unittest.TestCase):
    def test_run_echograph_emits_general_classes(self):
        from cog4_gates.engines.echograph_runner import run_echograph
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text(
                "<?php add_action('wp_ajax_nopriv_demo_read','demo_read');"
                "function demo_read(){ readfile($_GET['f']); }\n",
                encoding="utf-8")
            paths, warnings, summary = run_echograph(
                ws, slug="demo-plugin", version="1.0", installs=5000,
                out_dir=root / "cog4")
            self.assertEqual(warnings, [])
            classes = {p.class_id for p in paths}
            self.assertIn("arbitrary_file_read", classes)
            cats = summary.get("category_counts") or {}
            # category_counts may be keyed by scope category; accept either
            self.assertTrue(cats.get("arbitrary_file_read") == 1 or summary.get("candidates") == 1, cats)

    def test_ineligible_general_class_skipped(self):
        from cog4_gates.engines.echograph_runner import run_echograph
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text(
                "<?php add_action('wp_ajax_nopriv_demo_read','demo_read');"
                "function demo_read(){ readfile($_GET['f']); }\n",
                encoding="utf-8")
            paths, warnings, summary = run_echograph(
                ws, slug="demo-plugin", version="1.0", installs=5000,
                eligible_classes={"sql_injection"})
            self.assertEqual(paths, [])
            self.assertEqual(summary["status"], "skipped_ineligible_class")


class TestLabBridge(unittest.TestCase):
    def test_trace_to_events_shape(self):
        from wp_audit_harness.echograph.lab_bridge import trace_to_events
        trace = {"schema_version": "1.0.0",
                 "ajax_actions": ["demo_read", "demo_other"],
                 "rest_routes": [], "shortcodes": [],
                 "cap_checks": [], "option_writes": [{"name": "x"}],
                 "blocked_outbound_http_count": 0}
        hyp = {"entrypoint_id": "wp_ajax_demo_read",
               "manifest": {"sink_hooks": [{"target": "readfile", "oracle": "state"}]}}
        events = trace_to_events(trace, hyp)
        kinds = [e["kind"] for e in events]
        self.assertIn("dispatch", kinds)
        self.assertIn("sink", kinds)
        disp = [e for e in events if e["kind"] == "dispatch"][0]
        self.assertEqual(disp["target"], "wp_ajax_demo_read")
        sink = [e for e in events if e["kind"] == "sink"][0]
        self.assertEqual(sink["target"], "readfile")


if __name__ == "__main__":
    unittest.main()