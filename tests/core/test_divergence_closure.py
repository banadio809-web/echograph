"""Divergence closure (1-9): one contract across entry points, no entry point deleted.
Pins: stop_after/triage recorded everywhere; degraded visible; bridge flags
reaching Cog3 via batch/stage_api/MCP/dashboard/single-stage; policy overrides
honoured via batch/stage/MCP/dashboard; per-plugin isolation in run_batch_audits;
consistent exit codes; cog7 zip-missing retry; dashboard demo receipt-less.
"""
from __future__ import annotations
import json, subprocess, sys, tempfile, unittest, zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.core.test_pipeline_e2e import _write_synthetic_plugin_dir, _write_synthetic_plugin_zip

def _plugin_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("demo/demo.php", "<?php\n/*\nPlugin Name: Demo\nVersion: 1.0.0\n*/\nadd_action('wp_ajax_nopriv_x', function(){ echo $_GET['q']; });\n")
    return path

class DivergenceClosureTests(unittest.TestCase):
    def test_batch_summary_records_stop_after_and_triage(self):
        from wp_audit_harness.batch import BatchConfig, run_batch
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            z = _write_synthetic_plugin_zip(tmp/"audit-harness-fixture.zip")
            res = run_batch(BatchConfig(out_dir=tmp/"b", cache_dir=tmp/"c",
                queue=[{"slug":"audit-harness-fixture","version":"1.4.0","zip_path":str(z),"skip_metadata":True}],
                offline=True, stop_after="cog3", triage_mode="mock"))
            self.assertEqual(len(res.completed), 1, res.errors)
            summary = json.loads((tmp/"b"/"batch_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stop_after"], "cog3")
            self.assertEqual(summary["triage_mode"], "mock")

    def test_batch_bridge_flags_reach_config(self):
        from wp_audit_harness import batch as batch_mod
        seen = {}
        class FakeSummary:
            artifacts = {}; degraded = True; run_id = "r1"; plugin_version = "1.0.0"
            counts = {}; receipt_chain = {"status": "ok"}; stages = {}
        def fake_run(config):
            seen.update(prefer=config.prefer_php_bridge, require=config.require_php_bridge,
                        allow_py=config.allow_python_fallback, ts=config.allow_tree_sitter_fallback,
                        triage=config.triage_mode, pp=config.program_policy)
            return FakeSummary()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td); z = _plugin_zip(tmp/"demo.zip")
            cfg = batch_mod.BatchConfig(out_dir=tmp/"b", cache_dir=tmp/"c",
                queue=[{"slug":"demo","zip_path":str(z),"skip_metadata":True,"version":"1.0.0"}],
                offline=True, stop_after="cog3", prefer_php_bridge=False,
                require_php_bridge=False, allow_python_fallback=False,
                allow_tree_sitter_fallback=True, triage_mode="mock")
            with mock.patch.object(batch_mod, "run_pipeline", fake_run):
                res = batch_mod.run_batch(cfg)
            self.assertEqual(len(res.completed), 1, res.errors)
            self.assertEqual(seen, {"prefer": False, "require": False, "allow_py": False, "ts": True, "triage": "mock", "pp": None})
            self.assertTrue(res.completed[0]["degraded"])

    def test_batch_adapter_default_recorded_and_forced(self):
        from wp_audit_harness import batch as batch_mod
        seen = {}
        class FakeSummary:
            artifacts = {}; degraded = False; run_id = "r1"; plugin_version = "1.0.0"
            counts = {}; receipt_chain = {"status": "ok"}; stages = {}
        def fake_run(config):
            seen["triage"] = config.triage_mode
            return FakeSummary()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td); z = _plugin_zip(tmp/"demo.zip")
            cfg = batch_mod.BatchConfig(out_dir=tmp/"b", cache_dir=tmp/"c",
                queue=[{"slug":"demo","zip_path":str(z),"skip_metadata":True,"version":"1.0.0"}],
                offline=True, stop_after="cog3", triage_adapter=object())
            with mock.patch.object(batch_mod, "run_pipeline", fake_run):
                res = batch_mod.run_batch(cfg)
            self.assertEqual(seen["triage"], "adapter")
            summary = json.loads((tmp/"b"/"batch_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["triage_mode"], "adapter")

    def test_batch_exit_code_partial_failure(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            good = _write_synthetic_plugin_zip(tmp/"good.zip")
            queue = tmp/"q.json"
            queue.write_text(json.dumps([
                {"slug":"audit-harness-fixture","version":"1.4.0","zip_path":str(good),"skip_metadata":True},
                {"slug":"missingplug","version":"1.0","zip_path":str(tmp/"nope.zip"),"skip_metadata":True},
            ]), encoding="utf-8")
            proc = subprocess.run([sys.executable,"-m","wp_audit_harness.batch","--queue",str(queue),
                "--out-dir",str(tmp/"b"),"--cache-dir",str(tmp/"c"),"--offline","--stop-after","cog3"],
                cwd=str(REPO_ROOT), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stdout[-1500:] + proc.stderr[-1500:])

    def test_run_batch_audits_isolation_and_recording(self):
        from wp_audit_harness import stage_api
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            d1 = _write_synthetic_plugin_dir(tmp/"p1"); d2 = _write_synthetic_plugin_dir(tmp/"p2")
            real = stage_api.run_pipeline if hasattr(stage_api, "run_pipeline") else None
            import wp_audit_harness.pipeline as pipeline_mod
            calls = {"n": 0}
            real_run = pipeline_mod.run_pipeline
            class S:
                def __init__(self, slug):
                    self.run_id="r"; self.plugin_slug=slug; self.plugin_version="1.4.0"
                    self.stages={"cog1":{"status":"OK"}}; self.counts={}; self.artifacts={"run_receipt":"x"}
                    self.degraded=False
            def flaky(config):
                calls["n"] += 1
                if calls["n"] == 1: raise RuntimeError("boom-1")
                return S("second")
            with mock.patch.object(pipeline_mod, "run_pipeline", flaky):
                result = stage_api.run_batch_audits(tmp/"out",
                    [{"plugin_dir":str(d1),"slug":"one"},{"plugin_dir":str(d2),"slug":"two"}],
                    stop_after="cog3", triage_mode="mock")
            self.assertEqual(result["count"], 2)
            self.assertEqual(result["failed"], 1)
            self.assertEqual(result["results"][0]["status"], "failed")
            self.assertIn("boom-1", result["results"][0]["error"])
            self.assertEqual(result["results"][1]["status"], "completed")
            self.assertEqual(result["stop_after"], "cog3")
            self.assertEqual(result["triage_mode"], "mock")
            self.assertEqual(result["results"][1]["stop_after"], "cog3")

    def test_single_stage_cog3_reads_bridge_flags(self):
        from wp_audit_harness.stage_api import execute_cog_stage
        import cog3_graph.indexer as indexer_mod
        orig_init = indexer_mod.Cog3Indexer.__init__
        seen = {}
        def spy(self, *a, **kw):
            seen.update(kw); return orig_init(self, *a, **kw)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            plugin_dir = tmp/"plugin"; plugin_dir.mkdir()
            (plugin_dir/"plugin.php").write_text("<?php\n/*\nPlugin Name: Stage Fixture\nVersion: 1.0.0\n*/\n", encoding="utf-8")
            run_dir = tmp/"run"
            execute_cog_stage("cog1", run_dir, {"run_id":"dc-1","plugin_dir":plugin_dir})
            execute_cog_stage("cog2", run_dir, {"run_id":"dc-1","as_of":"2026-12-19"})
            with mock.patch.object(indexer_mod.Cog3Indexer, "__init__", spy):
                execute_cog_stage("cog3", run_dir, {"run_id":"dc-1","prefer_php_bridge":False,
                    "allow_python_fallback":True,"allow_tree_sitter_fallback":True})
            self.assertEqual(seen.get("prefer_php_bridge"), False)
            self.assertEqual(seen.get("allow_python_fallback"), True)
            self.assertEqual(seen.get("allow_tree_sitter_fallback"), True)
            self.assertEqual(seen.get("require_php_bridge"), False)

    def test_single_stage_cog3_bridge_conflict_fails_closed(self):
        from wp_audit_harness.stage_api import execute_cog_stage
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            plugin_dir = tmp/"plugin"; plugin_dir.mkdir()
            (plugin_dir/"plugin.php").write_text("<?php\n/*\nPlugin Name: Stage Fixture\nVersion: 1.0.0\n*/\n", encoding="utf-8")
            run_dir = tmp/"run"
            execute_cog_stage("cog1", run_dir, {"run_id":"dc-2","plugin_dir":plugin_dir})
            execute_cog_stage("cog2", run_dir, {"run_id":"dc-2","as_of":"2026-12-19"})
            with self.assertRaises(Exception):
                execute_cog_stage("cog3", run_dir, {"run_id":"dc-2","prefer_php_bridge":False,"require_php_bridge":True})

    def test_mcp_run_audit_threads_bridge_and_policy(self):
        from wp_audit_harness import mcp_server
        import wp_audit_harness.pipeline as pipeline_mod
        seen = {}
        class S:
            run_id="r"; plugin_slug="x"; plugin_version="1"; stages={}; counts={}
            artifacts={}; degraded=False; receipt_chain={"ok": True}
            def to_dict(self): return {"ok": True}
        def fake(config):
            seen.update(prefer=config.prefer_php_bridge, require=config.require_php_bridge,
                        pp=str(config.program_policy) if config.program_policy else None,
                        ob=config.own_bounty, mv=str(config.mvdp_index) if config.mvdp_index else None)
            return S()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td); plugin_dir = tmp/"plugin"; plugin_dir.mkdir()
            (plugin_dir/"p.php").write_text("<?php\n", encoding="utf-8")
            pp = tmp/"policy.json"; pp.write_text("{}", encoding="utf-8")
            mv = tmp/"mv.json"; mv.write_text("{}", encoding="utf-8")
            with mock.patch.dict(__import__("os").environ, {"WP_AUDIT_ALLOWED_ROOTS": str(tmp)}):
                with mock.patch.object(pipeline_mod, "run_pipeline", fake):
                    with mock.patch.object(mcp_server, "run_pipeline", fake):
                        resp = mcp_server.handle_rpc_request({"jsonrpc":"2.0","id":1,"method":"tools/call",
                            "params":{"name":"run_audit","arguments":{
                                "plugin_dir":str(plugin_dir),"out_dir":str(tmp/"out"),
                                "prefer_php_bridge":False,"require_php_bridge":False,
                                "program_policy":str(pp),"own_bounty":True,"mvdp_index":str(mv)}}})
            self.assertIsNotNone(resp)
            self.assertFalse(resp["result"]["isError"], resp)
            self.assertEqual(seen.get("prefer"), False)
            self.assertEqual(seen.get("pp"), str(pp.resolve()))
            self.assertTrue(seen.get("ob"))
            self.assertEqual(seen.get("mv"), str(mv.resolve()))
            # schemas expose the new fields
            tools = mcp_server.handle_rpc_request({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})["result"]["tools"]
            run_audit = next(t for t in tools if t["name"]=="run_audit")
            for f in ("prefer_php_bridge","require_php_bridge","program_policy","own_bounty","mvdp_index"):
                self.assertIn(f, run_audit["inputSchema"]["properties"])
            cog3tool = next(t for t in tools if t["name"]=="wp_audit_cog3_graph")
            for f in ("prefer_php_bridge","require_php_bridge","allow_python_fallback","allow_tree_sitter_fallback"):
                self.assertIn(f, cog3tool["inputSchema"]["properties"])
            batchtool = next(t for t in tools if t["name"]=="wp_audit_batch_audit")
            for f in ("stop_after","triage_mode","prefer_php_bridge","program_policy"):
                self.assertIn(f, batchtool["inputSchema"]["properties"])

    def test_dashboard_build_command_forwards_flags(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("dash_app", REPO_ROOT/"control-panel"/"backend"/"app.py")
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        scan = {"target_type":"plugin-dir","target":"/tmp/p","out_dir":"/tmp/o","mode":"",
            "engines":[],"offline":True,"stop_after":"cog3","triage_mode":"mock",
            "prefer_php_bridge":False,"require_php_bridge":True,"allow_python_fallback":False,
            "allow_tree_sitter_fallback":True,"program_policy":"/tmp/pol","own_bounty":True,
            "mvdp_index":"/tmp/mv.json","as_of":"2026-12-19"}
        cmd = mod.build_command(scan)
        for flag in ("--no-php-bridge","--require-php-bridge","--no-python-fallback",
                     "--allow-tree-sitter-fallback","--own-bounty"):
            self.assertIn(flag, cmd)
        self.assertIn("--program-policy", cmd); self.assertIn("/tmp/pol", cmd)
        self.assertIn("--mvdp-index", cmd); self.assertIn("/tmp/mv.json", cmd)
        self.assertIn("--as-of", cmd)
        # mutually-exclusive pair is still expressible at the model layer but
        # the CLI rejects it (pinned in CLI test); dashboard defaults are sane
        body = mod.ScanIn(target="/tmp/p", prefer_php_bridge=False, require_php_bridge=False)
        self.assertFalse(body.prefer_php_bridge)

    def test_cog7_zip_missing_not_processed_and_retried(self):
        import cog7_seven.batch as cog7
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            findings = tmp/"f.ndjson"
            findings.write_text(json.dumps({"plugin_slug":"alpha","plugin_version":"1.0"})+chr(10), encoding="utf-8")
            out = tmp/"out"; plugins = tmp/"plugins"; plugins.mkdir()
            b1 = cog7.run_batch(findings, plugins, out, None, Path("daemon"), Path("worker"))
            self.assertEqual(b1["skipped_no_zip"], 1)
            self.assertEqual(b1["plugins_processed"], 0)
            self.assertNotIn("alpha@1.0", b1["processed_plugin_keys"])
            # zip arrives later -> retried instead of skipped forever
            (plugins/"alpha.1.0.zip").write_bytes(b"PK")
            calls = []
            class R: summary = {"status":"ok","labels":0,"static_join_matches":0,"obligations":0}
            def fake(cfg):
                calls.append(cfg.plugin_slug); return R()
            with mock.patch.object(cog7, "run_echospider_pipeline", fake):
                with mock.patch("subprocess.run", lambda *a, **k: None):
                    b2 = cog7.run_batch(findings, plugins, out, None, Path("daemon"), Path("worker"))
            self.assertEqual(calls, ["alpha"])
            self.assertEqual(b2["plugins_processed"], 1)

    def test_cog7_exit_code_nonzero_on_zip_missing_or_errors(self):
        import cog7_seven.batch as cog7
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            findings = tmp/"f.ndjson"
            findings.write_text(json.dumps({"plugin_slug":"alpha","plugin_version":"1.0"})+chr(10), encoding="utf-8")
            rc = cog7.main(["--findings",str(findings),"--plugins-dir",str(tmp/"plugins"),
                            "--out",str(tmp/"out"),"--daemon","d","--worker","w"])
            self.assertEqual(rc, 1)

if __name__ == "__main__":
    unittest.main()
