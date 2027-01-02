from __future__ import annotations

import shutil
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog4_gates.engines import php_worker_runner
from cog4_gates.pipeline import run_cog4_pipeline


_PHP_WORKER_DIR = Path(__file__).resolve().parents[1]
_PHP_WORKER_AVAILABLE = shutil.which("php") is not None and (_PHP_WORKER_DIR / "vendor" / "autoload.php").is_file()


class TestPHPWorker(unittest.TestCase):
    def test_missing_php_is_explicitly_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(php_worker_runner.shutil, "which", return_value=None):
                result = php_worker_runner.run_php_worker(Path(tmp))

        self.assertEqual(result.status, "incomplete")
        self.assertEqual(result.candidates, [])
        self.assertIn("not installed", result.warnings[0])

    @unittest.skipUnless(_PHP_WORKER_AVAILABLE, "PHP CLI and optional Composer worker dependencies are not installed")
    def test_worker_emits_cited_candidates_and_hook_coverage_without_executing_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            (workspace / "plugin.php").write_text(
                "<?php\n"
                "const ACTION_PREFIX = 'wp_ajax_nopriv_';\n"
                "add_action(ACTION_PREFIX . 'save_item', 'save_item');\n"
                "function save_item() {\n"
                "    $safe_id = absint($_GET['id']);\n"
                "    global $wpdb;\n"
                "    $wpdb->query('SELECT * FROM wp_posts WHERE ID = ' . $_GET['id']);\n"
                "    $wpdb->query('SELECT * FROM wp_posts WHERE ID = ' . $safe_id);\n"
                "    echo esc_html($_POST['title']);\n"
                "    echo $_POST['body'];\n"
                "    update_option($_POST['option_name'], $_POST['value']);\n"
                "}\n",
                encoding="utf-8",
            )

            with mock.patch.object(
                php_worker_runner.subprocess, "run", wraps=php_worker_runner.subprocess.run
            ) as subprocess_run:
                result = php_worker_runner.run_php_worker(workspace)
            self.assertNotIn("PHP worker failed", " ".join(result.warnings), subprocess_run.call_args)

        self.assertEqual(result.status, "incomplete")
        self.assertEqual(result.dependency_version, "5.3.0", result.warnings)
        self.assertTrue(any("not evidence of safety" in warning for warning in result.warnings))
        self.assertTrue(any(item["hook"] == "wp_ajax_nopriv_save_item" and item["resolved"] for item in result.hook_registrations))
        self.assertEqual(result.coverage["pass_statuses"]["interprocedural_taint"], "not_implemented")
        sql_findings = [candidate for candidate in result.candidates if candidate.class_id == "sql_injection"]
        self.assertEqual(len(sql_findings), 1)
        self.assertIn("$_GET['id']", sql_findings[0].source_node)
        self.assertTrue(any(candidate.class_id == "xss" for candidate in result.candidates))
        self.assertTrue(any(candidate.class_id == "arbitrary_options_update" for candidate in result.candidates))
        for candidate in result.candidates:
            evidence = candidate.metadata["php_worker_evidence"]
            self.assertEqual(evidence["authority"], "candidate_only")
            self.assertTrue(evidence["source_citations"])
            self.assertLessEqual(len(evidence["backward_slice"]["lines"]), 35)
            self.assertTrue(evidence["backward_slice"]["lines"])

    @unittest.skipUnless(_PHP_WORKER_AVAILABLE, "PHP CLI and optional Composer worker dependencies are not installed")
    def test_cog4_records_worker_candidates_and_partial_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace = root / "plugin"
            workspace.mkdir()
            (workspace / "plugin.php").write_text(
                "<?php\n"
                "function audit_query() {\n"
                "    global $wpdb;\n"
                "    $wpdb->query('SELECT * FROM wp_posts WHERE ID = ' . $_GET['id']);\n"
                "}\n",
                encoding="utf-8",
            )
            eligibility = root / "eligibility.json"
            eligibility.write_text(json.dumps({"eligible_classes": ["sql_injection"]}), encoding="utf-8")

            summary = run_cog4_pipeline(
                db_path=root / "cog4.db",
                workspace=workspace,
                eligibility_path=eligibility,
                use_php_worker=True,
                use_builtin=False,
                use_cpg=False,
            )

            # Partial dynamic coverage is reported distinctly (completed_partial)
            # so Cog4 rollups do not stamp INCOMPLETE for it; the raw worker
            # status stays "incomplete" in coverage_details.
            self.assertEqual(summary.engine_statuses["php_worker"], "completed_partial")
            self.assertEqual(summary.coverage_details["php_worker_analysis"]["status"], "incomplete")
            connection = sqlite3.connect(root / "cog4.db")
            try:
                rows = connection.execute(
                    "SELECT metadata_json FROM candidate_paths WHERE engine = 'php_worker'"
                ).fetchall()
            finally:
                connection.close()
            self.assertTrue(rows)
            evidence = json.loads(rows[0][0])["php_worker_evidence"]
            self.assertEqual(evidence["authority"], "candidate_only")
            self.assertTrue(evidence["backward_slice"]["lines"])

    @unittest.skipUnless(_PHP_WORKER_AVAILABLE, "PHP CLI and optional Composer worker dependencies are not installed")
    def test_adapter_rejects_tampered_citation_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            (workspace / "plugin.php").write_text(
                "<?php\necho $_GET['value'];\n",
                encoding="utf-8",
            )
            result = php_worker_runner.run_php_worker(workspace)
            self.assertTrue(result.response["findings"])
            response = result.response
            response["findings"][0]["citation"]["file"] = "../outside.php"

            with self.assertRaisesRegex(ValueError, "unsafe citation path"):
                php_worker_runner._validate_response(workspace, response)


if __name__ == "__main__":
    unittest.main()