"""Milestone 3 cross-entrypoint receipt tests."""
from __future__ import annotations
import copy, json, subprocess, sys, tempfile, unittest
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from tests.core.test_pipeline_e2e import _write_synthetic_plugin_dir, _write_synthetic_plugin_zip
from wp_audit_harness.pipeline import PipelineConfig, run_pipeline
from wp_audit_harness.run_receipt import validate_receipt
_ALLOWED = {"run_id", "started_at", "finished_at", "launcher"}
def _normalize(receipt):
    r = copy.deepcopy(receipt)
    for k in _ALLOWED: r.pop(k, None)
    # S7: stage_chain entries carry recorded_at (wall clock) — normalize
    # timestamps but keep seq/stage/status/hashes/digests compared.
    for _e in ((r.get("stage_chain") or {}).get("entries") or []):
        _e.pop("recorded_at", None)
        # cog3+ artifact digests are fresh parser output (already unequal
        # via policy/target roots in the pre-S7 test for other fields);
        # compare chain STRUCTURE (seq/stage/status/links) not digests.
        for _hk in ("hash", "prev_hash", "input_digest", "output_digest"):
            _e.pop(_hk, None)
        _e["artifact_digests"] = sorted((_e.get("artifact_digests") or {}).keys())
    ef = r.get("cog6", {}).get("exported_findings", {}) if isinstance(r.get("cog6"), dict) else {}
    if isinstance(ef, dict): ef["packets_written"] = []
    return r
def _assert_same(a, b):
    na, nb = _normalize(a), _normalize(b)
    assert na == nb, ("mismatch", json.dumps({"a": na, "b": nb}, indent=2, sort_keys=True)[:9000])
class CrossEntrypointReceiptTests(unittest.TestCase):
    def test_cli_and_library_receipts_match(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            tmp = Path(tmp_s)
            plugin_dir = _write_synthetic_plugin_dir(tmp / "audit-harness-fixture")
            cli_out = tmp / "cli"
            proc = subprocess.run([sys.executable, "-m", "wp_audit_harness", "--plugin-dir", str(plugin_dir), "--slug", "audit-harness-fixture", "--wpharness-home", str(tmp/"wh-cli"), "--out-dir", str(cli_out), "--offline", "--stop-after", "cog3", "--triage-mode", "mock"], cwd=str(REPO_ROOT), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2500:])
            cli_rec = json.loads((cli_out/"run_receipt.json").read_text(encoding="utf-8"))
            summary = run_pipeline(PipelineConfig(out_dir=tmp/"lib", plugin_dir=plugin_dir, slug="audit-harness-fixture", offline=True, triage_mode="mock", stop_after="cog3", wpharness_home=tmp/"wh-lib", launcher="pipeline"))
            lib_rec = json.loads((tmp/"lib"/"run_receipt.json").read_text(encoding="utf-8"))
            validate_receipt(cli_rec); validate_receipt(lib_rec)
            self.assertEqual(cli_rec["launcher"], "cli")
            _assert_same(cli_rec, lib_rec)
    def test_batch_surfaces_receipt(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            from wp_audit_harness.batch import BatchConfig, run_batch
            tmp = Path(tmp_s)
            plugin_zip = _write_synthetic_plugin_zip(tmp/"audit-harness-fixture.zip")
            res = run_batch(BatchConfig(out_dir=tmp/"batch", cache_dir=tmp/"cache", queue=[{"slug": "audit-harness-fixture", "version": "1.4.0", "zip_path": str(plugin_zip), "skip_metadata": True}], offline=True, stop_after="cog3"))
            self.assertEqual(len(res.completed), 1, res.errors)
            rec = res.completed[0]
            self.assertTrue(rec.get("run_receipt"))
            receipt = json.loads(Path(rec["run_receipt"]).read_text(encoding="utf-8"))
            validate_receipt(receipt); self.assertEqual(receipt["launcher"], "batch")
    def test_stage_api_batch_receipt(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            from wp_audit_harness.stage_api import run_batch_audits
            tmp = Path(tmp_s)
            plugin_dir = _write_synthetic_plugin_dir(tmp/"audit-harness-fixture")
            result = run_batch_audits(tmp/"sb", [{"plugin_dir": str(plugin_dir), "slug": "audit-harness-fixture"}])
            entry = result["results"][0]
            self.assertEqual(entry["launcher"], "stage_api_batch")
            self.assertIn("run_receipt", entry["artifacts"])
            receipt = json.loads(Path(entry["artifacts"]["run_receipt"]).read_text(encoding="utf-8"))
            validate_receipt(receipt)
    def test_single_stage_sequence_emits_receipt(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            from wp_audit_harness.stage_api import execute_cog_stage, inspect_run
            tmp = Path(tmp_s)
            plugin_dir = tmp/"plugin"; plugin_dir.mkdir()
            (plugin_dir/"plugin.php").write_text("<?php\n/*\nPlugin Name: Stage Contract Fixture\nVersion: 1.0.0\n*/\n", encoding="utf-8")
            run_dir = tmp/"run"
            execute_cog_stage("cog1", run_dir, {"run_id": "m3-stage-1", "plugin_dir": plugin_dir, "launcher": "stage_api"})
            execute_cog_stage("cog2", run_dir, {"run_id": "m3-stage-1", "as_of": "2026-12-19"})
            execute_cog_stage("cog3", run_dir, {"run_id": "m3-stage-1"})
            execute_cog_stage("cog4", run_dir, {"run_id": "m3-stage-1", "use_builtin": False, "use_cpg": False})
            execute_cog_stage("cog5", run_dir, {"run_id": "m3-stage-1", "triage_mode": "mock"})
            exported = execute_cog_stage("cog6", run_dir, {"run_id": "m3-stage-1"})
            self.assertIn("run_receipt", exported)
            receipt = json.loads((run_dir/"run_receipt.json").read_text(encoding="utf-8"))
            validate_receipt(receipt); self.assertEqual(receipt["launcher"], "stage_api")
            inspected = inspect_run(run_dir, "m3-stage-1")
            self.assertIsNotNone(inspected["run_receipt_summary"])
    def test_cog7_batch_receipt_not_applicable(self):
        with tempfile.TemporaryDirectory() as tmp_s:
            from cog7_seven.batch import run_batch
            tmp = Path(tmp_s)
            findings = tmp/"findings.ndjson"
            findings.write_text(json.dumps({"plugin_slug": "audit-harness-fixture", "plugin_version": "1.4.0", "label": "SQLi"})+chr(10), encoding="utf-8")
            bookmark = run_batch(findings, tmp/"plugins", tmp/"out", None, tmp/"daemon", tmp/"worker")
            receipt_path = tmp/"out"/"plugins"/"audit-harness-fixture_1.4.0"/"run_receipt.json"
            self.assertTrue(receipt_path.is_file(), bookmark)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            validate_receipt(receipt)
            self.assertEqual(receipt["launcher"], "cog7_batch")
            self.assertTrue(all(v == "not_applicable" for v in receipt["stages"].values()))
if __name__ == "__main__":
    unittest.main()
