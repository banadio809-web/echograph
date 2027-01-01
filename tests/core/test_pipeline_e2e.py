"""End-to-end offline integration tests for the unified wp_audit_harness pipeline (Cogs 1-6)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cog3_graph.db import CodeGraphDB
from wp_audit_harness.pipeline import PipelineConfig, run_pipeline


MAIN_PLUGIN_PHP = r"""<?php
/**
 * Plugin Name: Audit Harness Fixture
 * Plugin URI: https://example.org/audit-harness-fixture
 * Description: Minimal synthetic WordPress plugin fixture for defensive static audit integration tests.
 * Version: 1.4.0
 * Author: Defensive Test Suite
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('wp_ajax_nopriv_ahf_lookup', 'ahf_lookup_handler');
function ahf_lookup_handler() {
    global $wpdb;
    $id = isset($_POST['item_id']) ? $_POST['item_id'] : '';
    $row = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}ahf_items WHERE id = " . $id);
    wp_send_json_success($row);
}

add_action('wp_ajax_ahf_safe_update', 'ahf_safe_update_handler');
function ahf_safe_update_handler() {
    if (!current_user_can('manage_options')) {
        wp_die('Forbidden', 403);
    }
    check_ajax_referer('ahf_nonce', 'nonce');
    $label = isset($_POST['label']) ? sanitize_text_field($_POST['label']) : '';
    update_option('ahf_label', $label);
    wp_send_json_success(array('label' => esc_html($label)));
}
"""

VENDOR_PHP = "<?php\n// Synthetic vendored dependency excluded by Cog 1 noise filter.\nfunction vendor_noop() { return 1; }\n"


def _write_synthetic_plugin_zip(zip_path: Path) -> Path:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("audit-harness-fixture/audit-harness-fixture.php", MAIN_PLUGIN_PHP)
        zf.writestr("audit-harness-fixture/vendor/lib/noop.php", VENDOR_PHP)
        zf.writestr("audit-harness-fixture/readme.txt", "=== Audit Harness Fixture ===\nStable tag: 1.4.0\n")
    return zip_path


def _write_synthetic_plugin_dir(plugin_dir: Path) -> Path:
    plugin_dir.mkdir(parents=True, exist_ok=True)
    (plugin_dir / "audit-harness-fixture.php").write_text(MAIN_PLUGIN_PHP, encoding="utf-8")
    vendor_dir = plugin_dir / "vendor" / "lib"
    vendor_dir.mkdir(parents=True, exist_ok=True)
    (vendor_dir / "noop.php").write_text(VENDOR_PHP, encoding="utf-8")
    return plugin_dir


class TestPipelineEndToEnd(unittest.TestCase):
    def test_canonical_graph_contains_cog4_and_cog5_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_zip = _write_synthetic_plugin_zip(root / "audit-harness-fixture.zip")
            config = PipelineConfig(
                out_dir=root / "audit_out",
                plugin_zip=plugin_zip,
                slug="audit-harness-fixture",
                offline=True,
                triage_mode="mock",
                max_tokens=25000,
                as_of="2026-12-19",
                wpharness_home=root / "wphome",
            )
            summary = run_pipeline(config)
            with CodeGraphDB.open_readonly(summary.artifacts["canonical_graph_shard"]) as graph:
                self.assertEqual(graph.conn.execute("SELECT COUNT(*) FROM graph_runs").fetchone()[0], 1)
                self.assertGreater(graph.conn.execute("SELECT COUNT(*) FROM finding_occurrences").fetchone()[0], 0)
                self.assertGreater(graph.conn.execute("SELECT COUNT(*) FROM gate_decisions").fetchone()[0], 0)
                self.assertGreater(
                    graph.conn.execute("SELECT COUNT(*) FROM audit_receipts WHERE producer = 'cog4'").fetchone()[0],
                    0,
                )
                occurrence_ids = [
                    bytes(row[0])
                    for row in graph.conn.execute(
                        "SELECT occurrence_id FROM finding_occurrences ORDER BY occurrence_id"
                    ).fetchall()
                ]
            repeated = run_pipeline(replace(config, out_dir=root / "audit_out_repeated"))
            self.assertEqual(summary.artifacts["adr_run_id"], repeated.artifacts["adr_run_id"])
            self.assertEqual(summary.artifacts["graph_shard_blob_sha256"], repeated.artifacts["graph_shard_blob_sha256"])
            with CodeGraphDB.open_readonly(repeated.artifacts["canonical_graph_shard"]) as graph:
                repeated_occurrence_ids = [
                    bytes(row[0])
                    for row in graph.conn.execute(
                        "SELECT occurrence_id FROM finding_occurrences ORDER BY occurrence_id"
                    ).fetchall()
                ]
            self.assertEqual(occurrence_ids, repeated_occurrence_ids)

    def test_full_offline_pipeline_from_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plugin_zip = _write_synthetic_plugin_zip(tmp_path / "audit-harness-fixture.zip")
            out_dir = tmp_path / "audit_out"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "wp_audit_harness",
                    "--plugin-zip",
                    str(plugin_zip),
                    "--slug",
                    "audit-harness-fixture",
                    "--out-dir",
                    str(out_dir),
                    "--wpharness-home",
                    str(tmp_path / "wphome"),
                    "--offline",
                    "--triage-mode",
                    "mock",
                    "--max-tokens",
                    "25000",
                    "--as-of",
                    "2026-12-19",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")

            summary_path = out_dir / "pipeline_summary.json"
            self.assertTrue(summary_path.is_file())
            summary = json.loads(summary_path.read_text(encoding="utf-8"))

            self.assertEqual(summary["plugin_slug"], "audit-harness-fixture")
            self.assertEqual(summary["plugin_version"], "1.4.0")
            self.assertTrue(summary["offline"])
            self.assertEqual(summary["triage_mode"], "mock")
            self.assertFalse(summary["auto_submitted"])
            self.assertTrue(Path(summary["artifacts"]["adr_control_db"]).is_file())

            run_manifest_path = out_dir / "run_manifest.json"
            self.assertTrue(run_manifest_path.is_file())
            run_manifest = json.loads(run_manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(summary["run_id"], run_manifest["run_id"])
            php_bridge_status = run_manifest["coverage"]["cog3_php_bridge"]["status"]
            bridge_incomplete = php_bridge_status in {"incomplete", "unavailable"}
            self.assertEqual(run_manifest["status"], "incomplete" if bridge_incomplete else "completed")
            self.assertEqual(run_manifest["plugin"]["slug"], "audit-harness-fixture")
            self.assertEqual(run_manifest["plugin"]["version"], "1.4.0")
            self.assertRegex(run_manifest["plugin"]["source_sha256"], r"^[a-f0-9]{64}$")
            self.assertRegex(run_manifest["plugin"]["workspace_sha256"], r"^[a-f0-9]{64}$")
            self.assertEqual(run_manifest["receipt_chain"]["verified"], True)
            for stage in ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6"):
                expected_stage_status = "incomplete" if stage == "cog3" and bridge_incomplete else "succeeded"
                self.assertEqual(run_manifest["stages"][stage]["status"], expected_stage_status)
            for artifact in run_manifest["artifacts"].values():
                self.assertRegex(artifact["sha256"], r"^[a-f0-9]{64}$")

            for stage in ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6"):
                self.assertIn(stage, summary["stages"])
                expected_stage_status = "INCOMPLETE" if stage == "cog3" and bridge_incomplete else "OK"
                self.assertEqual(summary["stages"][stage]["status"], expected_stage_status)

            self.assertGreaterEqual(summary["counts"]["files_ingested"], 1)
            self.assertGreaterEqual(summary["counts"]["files_excluded"], 1)
            self.assertIn("eligibility_verdict", summary["counts"])
            self.assertIn("graph_nodes", summary["counts"])
            self.assertIn("graph_edges", summary["counts"])
            self.assertIn("graph_paths", summary["counts"])
            self.assertIn("killed_paths", summary["counts"])
            self.assertIn("survivor_verdicts", summary["counts"])
            self.assertIn("kill_verdicts", summary["counts"])
            self.assertIn("dedupe_verdicts", summary["counts"])
            self.assertTrue(summary["receipt_chain"]["ok"])
            self.assertEqual(summary["receipt_chain"]["status"], "VERIFY_OK")

            for key in (
                "workspace_manifest",
                "eligibility_decision",
                "code_graph_db",
                "cog4_summary",
                "survivors_raw_jsonl",
                "survivors_jsonl",
                "sarif",
                "remediation_jsonl",
                "dedupe_summary",
                "workflow_db",
                "run_manifest",
                "pipeline_summary",
            ):
                self.assertTrue(Path(summary["artifacts"][key]).is_file(), f"Missing artifact: {key}")

            sarif = json.loads(Path(summary["artifacts"]["sarif"]).read_text(encoding="utf-8"))
            self.assertEqual(sarif.get("version"), "2.1.0")

    def test_plugin_dir_stop_after_cog3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plugin_dir = _write_synthetic_plugin_dir(tmp_path / "audit-harness-fixture")
            out_dir = tmp_path / "out_cog3"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "wp_audit_harness",
                    "--plugin-dir",
                    str(plugin_dir),
                    "--slug",
                    "audit-harness-fixture",
                    "--wpharness-home",
                    str(Path(tmp_path) / "wphome"),
                    "--out-dir",
                    str(out_dir),
                    "--offline",
                    "--stop-after",
                    "cog3",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            summary = json.loads((out_dir / "pipeline_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(list(summary["stages"].keys()), ["cog1", "cog2", "cog3"])
            self.assertNotIn("cog4", summary["stages"])
            self.assertTrue((out_dir / "cog3" / "code_graph.db").is_file())
            run_manifest = json.loads((out_dir / "run_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(run_manifest["status"], "incomplete")
            php_bridge_status = run_manifest["coverage"]["cog3_php_bridge"]["status"]
            expected_cog3_status = "incomplete" if php_bridge_status in {"incomplete", "unavailable"} else "succeeded"
            self.assertEqual(run_manifest["stages"]["cog3"]["status"], expected_cog3_status)
            self.assertEqual(run_manifest["stages"]["cog4"]["status"], "skipped")

    def test_own_bounty_and_mvdp_index_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plugin_zip = _write_synthetic_plugin_zip(tmp_path / "audit-harness-fixture.zip")
            out_dir = tmp_path / "out_bounty"
            mvdp_index = REPO_ROOT / "policies" / "mvdp-index.sample.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "wp_audit_harness",
                    "--plugin-zip",
                    str(plugin_zip),
                    "--slug",
                    "audit-harness-fixture",
                    "--wpharness-home",
                    str(Path(tmp_path) / "wphome"),
                    "--out-dir",
                    str(out_dir),
                    "--offline",
                    "--own-bounty",
                    "--mvdp-index",
                    str(mvdp_index),
                    "--stop-after",
                    "cog2",
                    "--as-of",
                    "2026-12-19",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
            summary = json.loads((out_dir / "pipeline_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stages"]["cog2"]["status"], "OK")
            self.assertIn(
                summary["counts"]["eligibility_verdict"],
                {"AUDIT", "PARK", "ROUTE_PATCHSTACK", "ROUTE_WORDFENCE", "ROUTE_OWN_PROGRAM", "ROUTE_HACKERONE"},
            )


if __name__ == "__main__":
    unittest.main()
