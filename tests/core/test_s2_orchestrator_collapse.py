"""S2: orchestrator collapse + degraded propagation + exit codes."""
from __future__ import annotations
import json, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class S2OrchestratorCollapseTests(unittest.TestCase):
    def test_duplicate_wiring_deleted(self):
        import wp_audit_harness.pipeline as pl
        self.assertFalse(hasattr(pl, "execute_cog_stage"))
        self.assertTrue(hasattr(pl, "_operation_payload"))

    def test_resume_at_cog4_matches_fresh_receipt_subset(self):
        from wp_audit_harness.pipeline import PipelineConfig, run_pipeline
        from wp_audit_harness.stage_api import execute_cog_stage
        from tests.core.test_pipeline_e2e import _write_synthetic_plugin_dir
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            plugin_dir = _write_synthetic_plugin_dir(tmp / "p")
            run_dir = tmp / "run"
            execute_cog_stage("cog1", run_dir, {"run_id": "s2-1", "plugin_dir": plugin_dir})
            execute_cog_stage("cog2", run_dir, {"run_id": "s2-1", "as_of": "2026-12-19"})
            execute_cog_stage("cog3", run_dir, {"run_id": "s2-1"})
            execute_cog_stage("cog4", run_dir, {"run_id": "s2-1"})
            resumed = json.loads((run_dir / "pipeline_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(resumed["stages"]["cog1"].get("resumed"), True)
            self.assertEqual(resumed["entry_stage"], "cog4")
            fresh = run_pipeline(PipelineConfig(
                out_dir=tmp / "fresh", plugin_dir=plugin_dir, slug="audit-harness-fixture",
                offline=True, triage_mode="mock", stop_after="cog4", wpharness_home=tmp / "wh"))
            self.assertEqual(fresh.stages["cog4"]["status"], resumed["stages"]["cog4"]["status"] if resumed["stages"]["cog4"]["status"] != "OK" else "OK")

    def test_resume_wrong_run_id_rejected(self):
        from wp_audit_harness.stage_api import execute_cog_stage, RunContractError
        from tests.core.test_pipeline_e2e import _write_synthetic_plugin_dir
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            plugin_dir = _write_synthetic_plugin_dir(tmp / "p")
            run_dir = tmp / "run"
            execute_cog_stage("cog1", run_dir, {"run_id": "s2-2", "plugin_dir": plugin_dir})
            with self.assertRaises(RunContractError):
                execute_cog_stage("cog2", run_dir, {"run_id": "nope", "as_of": "2026-12-19"})

    def test_entry_stage_validation(self):
        from wp_audit_harness.pipeline import PipelineConfig
        with self.assertRaises(ValueError):
            PipelineConfig(out_dir=Path("x"), entry_stage="cog5", stop_after="cog3")
        with self.assertRaises(ValueError):
            PipelineConfig(out_dir=Path("x"), entry_stage="bogus")

    def test_batch_degraded_reasons_propagated(self):
        from wp_audit_harness import batch as batch_mod
        class FakeSummary:
            artifacts = {}; degraded = True; degraded_reasons = ["bridge_missing"]
            degraded_label = "degraded"; run_id = "r1"; plugin_version = "1.0.0"
            counts = {}; receipt_chain = {"status": "ok"}; stages = {}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            import zipfile
            z = tmp / "demo.zip"
            with zipfile.ZipFile(z, "w") as zz:
                zz.writestr("demo/demo.php", "<?php\n/*\nPlugin Name: Demo\nVersion: 1.0.0\n*/\n")
            cfg = batch_mod.BatchConfig(out_dir=tmp/"b", cache_dir=tmp/"c",
                queue=[{"slug":"demo","zip_path":str(z),"skip_metadata":True,"version":"1.0.0"}],
                offline=True, stop_after="cog3")
            with mock.patch.object(batch_mod, "run_pipeline", lambda c: FakeSummary()):
                res = batch_mod.run_batch(cfg)
            self.assertEqual(res.completed[0]["degraded_reasons"], ["bridge_missing"])
            self.assertEqual(res.completed[0]["degraded_label"], "degraded")
            self.assertEqual(res.completed[0]["stop_after"], "cog3")
            summary = json.loads((tmp/"b"/"batch_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["degraded_count"], 1)
            self.assertEqual(summary["degraded_reasons"]["demo"], ["bridge_missing"])

    def test_stage_api_batch_degraded_and_isolation_counts(self):
        from wp_audit_harness import stage_api
        import wp_audit_harness.pipeline as pipeline_mod
        class S:
            run_id = "r"; plugin_slug = "x"; plugin_version = "1"
            stages = {"cog1": {"status": "OK"}}; counts = {}; artifacts = {"run_receipt": "x"}
            degraded = True; degraded_reasons = ["r1"]; degraded_label = "degraded"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            d1 = tmp/"p1"; d1.mkdir(); (d1/"p.php").write_text("<?php\n")
            d2 = tmp/"p2"; d2.mkdir(); (d2/"p.php").write_text("<?php\n")
            def flaky(config):
                if config.out_dir.name.endswith("0001"):
                    raise RuntimeError("boom")
                return S()
            with mock.patch.object(pipeline_mod, "run_pipeline", flaky):
                result = stage_api.run_batch_audits(tmp/"out",
                    [{"plugin_dir": str(d1), "slug": "one"}, {"plugin_dir": str(d2), "slug": "two"}],
                    stop_after="cog3", triage_mode="mock")
            self.assertEqual(result["failed"], 1)
            self.assertEqual(result["degraded"], 1)
            self.assertEqual(result["results"][1]["degraded_reasons"], ["r1"])
            self.assertEqual(result["results"][1]["degraded_label"], "degraded")
            self.assertEqual(result["results"][1]["stop_after"], "cog3")

    def test_cog7_candidate_and_http_probe_exit_codes(self):
        import cog7_seven.candidate_pipeline as cp
        import cog7_seven.http_probe as hp
        fake = {"plugins_seen": 0, "plugins_processed": 0, "new_plugins_this_run": 0,
                "total_findings_seen": 0, "findings_processed": 0, "candidate_records": 0,
                "obligation_records": 0, "errors": 1, "processed_plugin_keys": [], "elapsed_s": 0}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            with mock.patch.object(cp, "run_candidate_pipeline", lambda f, o: fake):
                self.assertEqual(cp.main(["--findings", str(tmp/"f"), "--out", str(tmp/"o")]), 1)
            with mock.patch.object(hp, "run_fast_batch", lambda **k: {"errors": 0}):
                self.assertEqual(hp.main(["--findings", str(tmp/"f"), "--plugins-dir", str(tmp/"p"),
                    "--out", str(tmp/"o2"), "--accounts", str(tmp/"a")]), 0)


if __name__ == "__main__":
    unittest.main()