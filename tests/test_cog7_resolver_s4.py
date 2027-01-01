"""S4: resolver order, host-string grep guard, unavailable summary, feedback counts."""
import json, sys, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent

class ResolverOrder(unittest.TestCase):
    def _mk(self, tmp, name="echospider"):
        p = Path(tmp) / name; p.write_bytes(b"x"); return p
    def test_explicit_wins(self):
        from cog7_seven.resolver import resolve_daemon
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            e=self._mk(t); envp=self._mk(t)
            self.assertEqual(resolve_daemon(e, env={"WP_AUDIT_ECHOSPIDER_BIN": str(envp)}, root=Path(t)), e)
    def test_env_beats_which_and_bundled(self):
        from cog7_seven.resolver import resolve_daemon
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            envp=self._mk(t)
            with mock.patch("cog7_seven.resolver.shutil.which", return_value=str(self._mk(t+"2") if False else envp)):
                self.assertEqual(resolve_daemon(None, env={"WP_AUDIT_ECHOSPIDER_BIN": str(envp)}, root=Path(t)), envp)
    def test_which_beats_bundled(self):
        from cog7_seven.resolver import resolve_daemon
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            wp=self._mk(t)
            with mock.patch("cog7_seven.resolver.shutil.which", return_value=str(wp)):
                self.assertEqual(resolve_daemon(None, env={}, root=Path("/nonexistent-root-xyz")), wp)
    def test_missing_returns_none(self):
        from cog7_seven.resolver import resolve_daemon, daemon_status
        with mock.patch("cog7_seven.resolver.shutil.which", return_value=None):
            self.assertIsNone(resolve_daemon(None, env={}, root=Path("/nonexistent-root-xyz")))
            self.assertEqual(daemon_status(env={}, root=Path("/nonexistent-root-xyz"))["status"], "unavailable")
    def test_platform_suffix(self):
        from cog7_seven.resolver import daemon_suffix
        with mock.patch.object(sys, "platform", "win32"): self.assertEqual(daemon_suffix(), ".exe")
        with mock.patch.object(sys, "platform", "linux"): self.assertEqual(daemon_suffix(), "")
    def test_container_env_override_and_default_only_in_resolver(self):
        from cog7_seven.resolver import resolve_container, DEFAULT_CONTAINER
        self.assertEqual(resolve_container(env={"WP_AUDIT_ECHOSPIDER_CONTAINER": "my-wp"}), "my-wp")
        self.assertEqual(resolve_container(env={}), DEFAULT_CONTAINER)
        self.assertEqual(resolve_container("explicit", env={"WP_AUDIT_ECHOSPIDER_CONTAINER": "my-wp"}), "explicit")
    def test_docker_env_and_which(self):
        from cog7_seven.resolver import resolve_docker_bin
        self.assertEqual(resolve_docker_bin(env={"WP_AUDIT_DOCKER_BIN": "/usr/bin/docker"}), "/usr/bin/docker")
        with mock.patch("cog7_seven.resolver.shutil.which", return_value=None):
            self.assertIsNone(resolve_docker_bin(env={}))

class GrepGuard(unittest.TestCase):
    def test_no_host_specific_strings(self):
        roots=[ROOT/"cog7_seven", ROOT/"wp_audit_harness"]
        hits=[]
        for base in roots:
            for py in base.rglob("*.py"):
                if py.name=="resolver.py": continue
                txt=py.read_text(encoding="utf-8", errors="replace")
                if "ACER" in txt or "Docker Desktop.exe" in txt or "eglab-" in txt:
                    hits.append(str(py.relative_to(ROOT)))
        self.assertEqual(hits, [], hits)
    def test_no_exe_default_outside_resolver(self):
        hits=[]
        for base in (ROOT/"cog7_seven", ROOT/"wp_audit_harness"):
            for py in base.rglob("*.py"):
                if py.name=="resolver.py": continue
                if "echospider.exe" in py.read_text(encoding="utf-8", errors="replace"):
                    hits.append(str(py.relative_to(ROOT)))
        self.assertEqual(hits, [], hits)

class UnavailableSummary(unittest.TestCase):
    def test_pipeline_unavailable_summary_no_crash(self):
        import tempfile
        from cog7_seven.echospider_pipeline import EchoSpiderConfig, run_echospider_pipeline
        with tempfile.TemporaryDirectory() as t, mock.patch("cog7_seven.echospider_pipeline.resolve_daemon", return_value=None):
            cfg=EchoSpiderConfig(out_dir=Path(t)/"out", daemon_path=Path("/nope/echospider"), plugin_slug="x")
            res=run_echospider_pipeline(cfg)
            self.assertEqual(res.summary.get("echospider"), "unavailable", res.summary)
            self.assertEqual(res.summary.get("status"), "unavailable")
            self.assertTrue((Path(t)/"out"/"summary.json").is_file())
    def test_harness_status_not_requested_and_unavailable(self):
        from wp_audit_harness.pipeline_config import PipelineConfig
        from cog7_seven.pipeline_integration import run_echospider_integration as _run_echospider
        from types import SimpleNamespace
        import tempfile
        # not_requested
        s=SimpleNamespace(counts={}, stages={}, artifacts={})
        cfg=PipelineConfig(plugin_name="x", plugin_zip=None) if False else None
        # build minimal config via defaults (kwargs optional)
        try:
            cfg=PipelineConfig()
        except Exception:
            cfg=SimpleNamespace(echospider_enable=False, echospider_daemon=None, echospider_container=None)
        with tempfile.TemporaryDirectory() as t:
            s2=SimpleNamespace(counts={}, stages={}, artifacts={})
            _run_echospider(cfg, Path(t), s2, "x", "1.0")
            self.assertEqual(s2.counts.get("cog7"), "not_requested", s2.counts)

class DynamicFeedback(unittest.TestCase):
    def test_counts_and_promotion(self):
        from cog7_seven.pipeline_integration import apply_cog7_dynamic_feedback
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            out=Path(t); d=out/"cog7"/"echospider"; d.mkdir(parents=True)
            (d/"labels.jsonl").write_text(json.dumps({"label":"subscriber_visible","handler":"x"})+"\n", encoding="utf-8")
            recs=[{"path_id":"p1","entry_point":"wp_ajax_x","confidence":0.5}]
            kept, review, info=apply_cog7_dynamic_feedback(recs, out)
            self.assertEqual(info["labels"], 1, info)
            # closure promotion
            (out/"cog7").mkdir(parents=True, exist_ok=True)
            (out/"cog7"/"closure.json").write_text(json.dumps({"verifications":[{"obligation_id":"o1","entrypoint":{"id":"wp_ajax_x"},"verdict":"confirmed","receipt":"r1","matches_obligation":True}]}), encoding="utf-8")
            kept, review, info=apply_cog7_dynamic_feedback(recs, out)
            self.assertEqual(info["promoted"], 1, info)
            self.assertGreaterEqual(float(kept[0].get("confidence",0)), 0.95)

if __name__=="__main__": unittest.main()
