from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cog4_gates.engines.echograph_runner import (
    echograph_candidate_to_path,
    run_echograph,
)
from cog4_gates.pipeline import run_cog4_pipeline


def _candidate(**over):
    base = {
        "candidate_id": "cand-abc123",
        "origin": "echograph_adapter",
        "plugin_slug": "demo-plugin",
        "plugin_version": "1.0",
        "actor": "anonymous",
        "vuln_class_hint": "arbitrary_options_update",
        "entrypoint": {
            "kind": "ajax", "id": "wp_ajax_nopriv_demo_save",
            "callback": "demo_save", "callback_state": "resolved",
        },
        "source": {"kind": "superglobal", "path": "_POST['opt_name']", "type": "string"},
        "sink": {"target": "update_option", "site": "demo.php:12", "arg": 0,
                 "context_hint": "option_name"},
        "static_path": ["request:_POST['opt_name']", "update_option"],
        "sanitizers_observed": [],
        "guards_observed": [],
        "literals": {"name_expr": "$_POST['opt_name']", "value_expr": "$_POST['opt_val']"},
        "parameters": [{"name": "_POST['opt_name']", "required": True, "type": "string"}],
        "static_confidence": 0.9,
        "active_installs": 5000,
    }
    base.update(over)
    return base


class TestEchoGraphAdapter(unittest.TestCase):
    def test_candidate_to_path_maps_sink_actor_and_scope(self) -> None:
        path = echograph_candidate_to_path(
            _candidate(), {"verdict": "in_scope", "category": "arbitrary_options_update", "score": 140.0}
        )
        self.assertEqual(path.engine, "echograph")
        self.assertEqual(path.class_id, "arbitrary_options_update")
        self.assertEqual(path.canonical_file, "demo.php")
        self.assertEqual(path.line, 12)
        self.assertEqual(path.sink_node, "update_option")
        self.assertEqual(path.hook, "ajax:wp_ajax_nopriv_demo_save")
        self.assertEqual(path.metadata["authority"], "candidate_only")
        self.assertEqual(path.metadata["echograph_scope"]["verdict"], "in_scope")
        self.assertTrue(path.id.startswith("echograph-"))
        self.assertTrue(path.sig_hash)

    def test_candidate_to_path_handles_missing_site_line(self) -> None:
        cand = _candidate(sink={"target": "update_option", "site": "weird.php"})
        path = echograph_candidate_to_path(cand, {})
        self.assertEqual(path.canonical_file, "weird.php")
        self.assertEqual(path.line, 1)

    def test_scan_plugin_emits_candidate_and_writes_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_nopriv_demo_save', 'demo_save');\n"
                "function demo_save() {\n"
                "    $name = $_POST['opt_name'];\n"
                "    update_option($name, $_POST['opt_val']);\n"
                "}\n",
                encoding="utf-8",
            )
            out = root / "cog4"
            paths, warnings, summary = run_echograph(
                ws, slug="demo-plugin", version="1.0", installs=5000,
                eligible_classes=None, out_dir=out,
            )
            self.assertEqual(warnings, [])
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["php_files"], 1)
            self.assertEqual(summary["entrypoints"], 1)
            self.assertEqual(summary["handlers_resolved"], 1)
            self.assertEqual(summary["candidates"], 1)
            self.assertEqual(summary["verdict_counts"].get("in_scope"), 1)
            self.assertEqual(len(paths), 1)
            self.assertTrue(paths[0].canonical_file.endswith("demo.php"))
            self.assertTrue((out / "echograph_candidates.jsonl").is_file())
            self.assertTrue((out / "echograph_summary.json").is_file())
            row = json.loads((out / "echograph_candidates.jsonl").read_text(encoding="utf-8").splitlines()[0])
            self.assertIn("candidate", row)
            self.assertIn("echograph_scope", row)

    def test_ineligible_class_is_skipped_without_scanning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text("<?php update_option($_POST['x'], 1);", encoding="utf-8")
            paths, warnings, summary = run_echograph(
                ws, slug="demo-plugin", version="1.0", installs=5000,
                eligible_classes={"sql_injection"},
            )
            self.assertEqual(paths, [])
            self.assertEqual(warnings, [])
            self.assertEqual(summary["status"], "skipped_ineligible_class")
            self.assertEqual(summary["candidates"], 0)

    def test_missing_workspace_is_non_fatal_error_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope"
            paths, warnings, summary = run_echograph(
                missing, slug="demo-plugin", version="1.0", installs=5000,
            )
            self.assertEqual(paths, [])
            self.assertEqual(summary["status"], "error")
            self.assertTrue(warnings)
            self.assertIn("error", summary)

    def test_scan_failure_from_scanner_is_non_fatal(self) -> None:
        from unittest import mock
        from cog4_gates.engines import echograph_runner

        def boom(*_a, **_k):
            raise RuntimeError("scanner exploded")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text("<?php ?>", encoding="utf-8")
            with mock.patch("wp_audit_harness.echograph.candidates.scan_plugin", side_effect=boom):
                paths, warnings, summary = echograph_runner.run_echograph(
                    ws, slug="demo-plugin", version="1.0", installs=5000,
                )
            self.assertEqual(paths, [])
            self.assertEqual(summary["status"], "error")
            self.assertIn("scanner exploded", summary["error"])
            self.assertTrue(any("EchoGraph" in w for w in warnings))


class TestCog4EchoGraphWiring(unittest.TestCase):
    def test_cog4_runs_echograph_and_marks_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "plugin.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_nopriv_demo_save', 'demo_save');\n"
                "function demo_save() {\n"
                "    update_option($_POST['opt_name'], $_POST['opt_val']);\n"
                "}\n",
                encoding="utf-8",
            )
            eligibility = root / "eligibility.json"
            eligibility.write_text(
                json.dumps({"eligible_classes": ["arbitrary_options_update"]}),
                encoding="utf-8",
            )
            db = root / "cog4.db"
            summary = run_cog4_pipeline(
                db_path=db, workspace=ws, eligibility_path=eligibility,
                use_echograph=True, use_builtin=False, use_cpg=False,
                echograph_slug="demo-plugin", echograph_version="1.0",
                echograph_installs=5000,
            )
            self.assertEqual(summary.engine_statuses["echograph"], "completed_with_witnesses")
            self.assertEqual(summary.echograph_summary["status"], "ok")
            self.assertEqual(summary.echograph_summary["candidates"], 1)
            conn = sqlite3.connect(db)
            try:
                rows = conn.execute(
                    "SELECT class_id, status, canonical_file, line FROM candidate_paths WHERE engine='echograph'"
                ).fetchall()
            finally:
                conn.close()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "arbitrary_options_update")

    def test_echograph_not_requested_when_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "plugin.php").write_text("<?php echo 'x';", encoding="utf-8")
            eligibility = root / "eligibility.json"
            eligibility.write_text(json.dumps({"eligible_classes": ["sql_injection"]}), encoding="utf-8")
            summary = run_cog4_pipeline(
                db_path=root / "cog4.db", workspace=ws, eligibility_path=eligibility,
                use_builtin=False, use_cpg=False,
            )
            self.assertEqual(summary.engine_statuses.get("echograph"), "not_requested")
            self.assertEqual(summary.echograph_summary.get("status"), "not_requested")

    def test_php_worker_incomplete_reports_completed_partial(self) -> None:
        # Regression guard: the rollup treats partial dynamic coverage as
        # completed_partial (not failed), so Cog4 is not stamped INCOMPLETE.
        from types import SimpleNamespace
        from unittest import mock

        worker_result = SimpleNamespace(
            status="incomplete",
            candidates=[],
            warnings=["unresolved callback dynamic_handler"],
            hook_registrations=[],
            filter_edges=[],
            parse_errors=[],
            worker_version="1.0",
            dependency_version="1.0",
            coverage={"functions": 1},
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "plugin.php").write_text("<?php echo 'x';", encoding="utf-8")
            eligibility = root / "eligibility.json"
            eligibility.write_text(json.dumps({"eligible_classes": ["sql_injection"]}), encoding="utf-8")
            with mock.patch("cog4_gates.pipeline.run_php_worker", return_value=worker_result), \
                 mock.patch("cog4_gates.pipeline.shutil.which", return_value=None):
                summary = run_cog4_pipeline(
                    db_path=root / "cog4.db", workspace=ws, eligibility_path=eligibility,
                    use_builtin=False, use_cpg=False, use_php_worker=True,
                )
            self.assertEqual(summary.engine_statuses["php_worker"], "completed_partial")
            self.assertEqual(
                summary.coverage_details["php_worker_analysis"]["status"], "incomplete"
            )

        # A hard worker error must still roll up as failed.
        worker_result.status = "error"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "plugin.php").write_text("<?php echo 'x';", encoding="utf-8")
            eligibility = root / "eligibility.json"
            eligibility.write_text(json.dumps({"eligible_classes": ["sql_injection"]}), encoding="utf-8")
            with mock.patch("cog4_gates.pipeline.run_php_worker", return_value=worker_result), \
                 mock.patch("cog4_gates.pipeline.shutil.which", return_value=None):
                summary = run_cog4_pipeline(
                    db_path=root / "cog4.db", workspace=ws, eligibility_path=eligibility,
                    use_builtin=False, use_cpg=False, use_php_worker=True,
                )
            self.assertEqual(summary.engine_statuses["php_worker"], "failed")

    def test_snippet_reconstructs_sink_call_for_gate_parsing(self) -> None:
        path = echograph_candidate_to_path(_candidate(), {})
        self.assertEqual(
            path.snippet,
            "update_option($_POST['opt_name'], $_POST['opt_val'])",
        )

    def test_literal_option_name_is_killed_by_g2_like_builtin(self) -> None:
        from cog4_gates.gates import evaluate_all_gates

        cand = _candidate(
            entrypoint={
                "kind": "ajax", "id": "wp_ajax_aip_map_url_action",
                "callback": "map_url", "callback_state": "resolved",
            },
            literals={
                "name_expr": '"advancediFrameParameterData"',
                "value_expr": "$paramData",
                "option_name": "advancediFrameParameterData",
            },
            sink={"target": "update_option", "site": "advanced-iframe.php:1445",
                  "arg": 1, "context_hint": "option_value"},
        )
        path = echograph_candidate_to_path(cand, {})
        decision = evaluate_all_gates(path, wordfence_decjan_mode=False)
        self.assertTrue(decision.killed)
        self.assertEqual(decision.reason_code, "LITERAL_OPTION_NAME")

    def test_private_and_nopriv_entrypoints_collapse_to_one_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_demo_save', 'demo_save');\n"
                "add_action('wp_ajax_nopriv_demo_save', 'demo_save');\n"
                "function demo_save() {\n"
                "    update_option($_POST['opt_name'], $_POST['opt_val']);\n"
                "    wp_die();\n"
                "}\n",
                encoding="utf-8",
            )
            paths, warnings, summary = run_echograph(
                ws, slug="demo-plugin", version="1.0", installs=5000,
                eligible_classes=None,
            )
            self.assertEqual(warnings, [])
            self.assertEqual(summary["raw_candidates"], 2)
            self.assertEqual(summary["duplicates_collapsed"], 1)
            self.assertEqual(summary["candidates"], 1)
            self.assertEqual(len(paths), 1)
            # The anonymous (nopriv) entrypoint carries the higher scope score
            # and must be the survivor; the priv sibling is recorded on it.
            self.assertIn("nopriv", paths[0].hook)
            dups = paths[0].metadata["echograph_duplicate_entrypoints"]
            self.assertEqual(len(dups), 1)
            self.assertIn("wp_ajax_demo_save", dups[0]["hook"])
            self.assertEqual(len(dups[0]["candidate_id"]), len("cand-") + 16)


class TestCog4CrossEngineCoalescing(unittest.TestCase):
    def test_cross_engine_same_site_collapses_to_primary_with_corroboration(self) -> None:
        from cog4_gates.engines.builtin_scanner import scan_workspace_builtin

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_nopriv_demo_save', 'demo_save');\n"
                "function demo_save() {\n"
                "    $name = $_POST['opt_name'];\n"
                "    update_option($name, $_POST['opt_val']);\n"
                "}\n",
                encoding="utf-8",
            )
            scan_workspace_builtin(
                ws, eligible_classes={"arbitrary_options_update"},
            )
            elig = root / "eligibility.json"
            elig.write_text(json.dumps({"eligible_classes": ["arbitrary_options_update"]}), encoding="utf-8")
            db = root / "cog4.db"
            summary = run_cog4_pipeline(
                db_path=db, workspace=ws, eligibility_path=elig,
                use_builtin=False, use_cpg=False, use_echograph=True,
                echograph_slug="demo-plugin", echograph_version="1.0",
                echograph_installs=5000,
            )
            self.assertEqual(summary.merged_duplicate_count, 0)
            self.assertEqual(summary.open_count, 1)
            conn = sqlite3.connect(db)
            try:
                rows = conn.execute(
                    "SELECT engine, status, metadata_json FROM candidate_paths WHERE canonical_file='demo.php'"
                ).fetchall()
            finally:
                conn.close()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "echograph")
            self.assertEqual(rows[0][1], "OPEN")
            self.assertEqual(summary.chain_status, "VERIFY_OK")

    def test_builtin_and_echograph_duplicate_site_merge_and_chain_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "plugin"
            ws.mkdir()
            (ws / "demo.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_nopriv_demo_save', 'demo_save');\n"
                "function demo_save() {\n"
                "    $name = $_POST['opt_name'];\n"
                "    update_option($name, $_POST['opt_val']);\n"
                "}\n",
                encoding="utf-8",
            )
            elig = root / "eligibility.json"
            elig.write_text(json.dumps({"eligible_classes": ["arbitrary_options_update"]}), encoding="utf-8")
            db = root / "cog4.db"
            # First seed the echograph row alone so it is OPEN.
            first = run_cog4_pipeline(
                db_path=db, workspace=ws, eligibility_path=elig,
                use_builtin=False, use_cpg=False, use_echograph=True,
                echograph_slug="demo-plugin", echograph_version="1.0",
                echograph_installs=5000,
            )
            self.assertEqual(first.open_count, 1)
            # Then run builtin on top; same site/class must coalesce, not double-count.
            summary = run_cog4_pipeline(
                db_path=db, workspace=ws, eligibility_path=elig,
                use_builtin=True, use_cpg=False, use_echograph=False,
            )
            self.assertEqual(summary.merged_duplicate_count, 1)
            self.assertEqual(summary.open_count, 1)
            self.assertEqual(summary.chain_status, "VERIFY_OK")
            self.assertEqual(len(summary.merged_duplicates), 1)
            record = summary.merged_duplicates[0]
            self.assertEqual(record["primary_engine"], "builtin")
            self.assertEqual(record["merged_engines"], ["echograph"])
            conn = sqlite3.connect(db)
            try:
                statuses = dict(conn.execute(
                    "SELECT engine, status FROM candidate_paths WHERE canonical_file='demo.php'"
                ).fetchall())
                primary_meta = json.loads(conn.execute(
                    "SELECT metadata_json FROM candidate_paths WHERE status='OPEN'"
                ).fetchone()[0])
            finally:
                conn.close()
            self.assertEqual(statuses.get("echograph"), "MERGED")
            self.assertEqual(statuses.get("builtin"), "OPEN")
            corr = primary_meta["corroborating_engines"]
            self.assertEqual(corr[0]["engine"], "echograph")
            self.assertIn("echograph_scope", corr[0])


if __name__ == "__main__":
    unittest.main()
