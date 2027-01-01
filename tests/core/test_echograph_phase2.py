import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.events import (
    EventEmitter, load_events, redact, summarize_arg,
    summarize_events, validate_event)
from wp_audit_harness.echograph.sandbox import (
    ExecutionRunner, SandboxProfile, SeedSpec, SnapshotManager,
    canonical_state_hash, doctor, extract_manifest,
    validate_manifest)
from wp_audit_harness.echograph.safety import SafetyError

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "experimental" / "echograph-lab" / "agent.php"


class TestEvents(unittest.TestCase):
    def test_emit_validate_and_sequence(self):
        emitter = EventEmitter("exe_1", actor="subscriber")
        first = emitter.emit("request_start", method="POST", path="/x")
        second = emitter.emit("sink", target="wpdb::get_results",
                              args=["SELECT 1"])
        validate_event(first)
        self.assertEqual((first["seq"], second["seq"]), (1, 2))
        self.assertEqual(second["args"][0]["preview"], "SELECT 1")

    def test_redaction(self):
        self.assertEqual(redact({"password": "hunter2"})["password"],
                         "[redacted]")
        self.assertNotIn("hunter2",
                         redact("Authorization: Bearer hunter2"))
        summary = summarize_arg(0, {"cookie": "abc", "q": "x"})
        self.assertNotIn("abc", summary["preview"])

    def test_truncation_marker_and_echo_tokens(self):
        summary = summarize_arg(0, "eg7f3ka9c2" + "x" * 100,
                                echo_tokens=("eg7f3ka9c2",),
                                max_preview_bytes=16)
        self.assertTrue(summary["truncated"])
        self.assertIn("[truncated", summary["preview"])
        self.assertEqual(summary["echo_matches"][0]["range"], [0, 10])

    def test_event_cap_is_explicit(self):
        emitter = EventEmitter("exe_cap", max_events=2)
        emitter.emit("request_start")
        emitter.emit("sink", target="echo", args=["hi"])
        cap = emitter.emit("sink", target="echo", args=["again"])
        self.assertEqual(cap["kind"], "error")
        self.assertEqual(cap["code"], "event_cap_reached")
        self.assertIsNone(emitter.emit("request_end"))
        self.assertEqual(emitter.dropped, 2)

    def test_jsonl_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            emitter = EventEmitter("exe_file", path=path)
            emitter.emit("request_start")
            emitter.emit("request_end")
            events = load_events(path)
            self.assertEqual([e["kind"] for e in events],
                             ["request_start", "request_end"])


    def test_summarize_events_compact(self):
        emitter = EventEmitter("exe_sum")
        emitter.emit("request_start", method="POST", path="/x")
        emitter.emit("dispatch", target="wp_ajax_nopriv_x",
                     callbacks=[{"priority": 10, "callback": "cb"}])
        emitter.emit("sink", target="wpdb::get_results",
                     args=["SELECT " + "x" * 500])
        emitter.emit("coverage", driver="pcov",
                     files={"/plugins/a/a.php": [1, 2]})
        emitter.emit("request_end")
        summary = summarize_events(emitter.events)
        self.assertEqual(summary["by_kind"]["sink"], 1)
        self.assertEqual(summary["dispatch"][0]["callbacks"], ["cb"])
        self.assertLessEqual(len(summary["sinks"][0]["preview"]), 160)
        self.assertEqual(summary["coverage_files"],
                         ["/plugins/a/a.php"])

    def test_agent_coverage_scope_contract(self):
        php = AGENT.read_text(encoding="utf-8")
        self.assertIn("coverage_scope_missing", php)
        self.assertIn("manifest['coverage']['scope']", php)
        self.assertIn("plugin_slug", php)
        self.assertNotIn("$scope === '' ||", php)


class TestSandboxCore(unittest.TestCase):
    def test_seed_spec_deterministic(self):
        self.assertEqual(SeedSpec().seed_hash, SeedSpec().seed_hash)
        roles = [u["role"] for u in SeedSpec().users]
        self.assertIn("subscriber", roles)
        self.assertIn("administrator", roles)

    def test_profile_rejects_external_target(self):
        SandboxProfile().validate()
        with self.assertRaises(SafetyError):
            SandboxProfile(
                base_url="https://example.com").validate()

    def test_manifest_validation(self):
        good = {"manifest_id": "man_1", "hypothesis_id": "H-1",
                "profile": "native_instrumented",
                "sink_hooks": [{"target": "echo", "arg": 0,
                                "oracle": "dom"}]}
        self.assertEqual(validate_manifest(good), [])
        self.assertTrue(validate_manifest({"profile": "nope"}))

    def test_doctor_degrades_without_tools(self):
        report = doctor(which=lambda name: None)
        self.assertEqual(report["status"], "degraded")
        self.assertTrue(all(c["status"] == "missing"
                            for c in report["checks"]))

    def test_doctor_host_wp_optional(self):
        paths = {"docker": "/usr/bin/docker", "php": "/usr/bin/php",
                 "wp": None}
        class Result:
            stdout = "tool version 1.0\n"
            stderr = ""
        report = doctor(which=lambda name: paths[name],
                        run=lambda *a, **k: Result())
        self.assertEqual(report["status"], "ok")
        wp_check = [c for c in report["checks"]
                    if c["tool"] == "wp"][0]
        self.assertFalse(wp_check["required_on_host"])

    def test_extract_manifest_by_slug(self):
        payload = {"hypotheses": [{
            "plugin_slug": "eg-fixture-sqli-vuln",
            "hypothesis_id": "H-1",
            "manifest": {"manifest_id": "man_1", "hypothesis_id": "H-1",
                         "profile": "native_instrumented",
                         "sink_hooks": [{"target": "wpdb::get_results",
                                         "arg": 0, "oracle": "sql"}]}}]}
        manifest = extract_manifest(
            payload, plugin_slug="eg-fixture-sqli-vuln")
        self.assertEqual(manifest["manifest_id"], "man_1")
        with self.assertRaises(ValueError):
            extract_manifest(payload, plugin_slug="nope")

    def test_snapshot_restore_byte_identical_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = SnapshotManager(Path(tmp))
            state = {"options": {"blogname": "EchoGraph Sandbox"},
                     "users": ["eg_subscriber"]}
            snapshot_id = manager.create(state)
            mutated = {"options": {"blogname": "changed"}, "users": []}
            self.assertNotEqual(canonical_state_hash(mutated),
                                manager.state_hash(snapshot_id))
            restored = manager.restore(snapshot_id)
            self.assertEqual(restored, state)
            self.assertEqual(canonical_state_hash(restored),
                             manager.state_hash(snapshot_id))

    def test_crash_and_timeout_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = SnapshotManager(Path(tmp))
            snapshot_id = manager.create({"options": {"a": 1}})
            runner = ExecutionRunner(manager, snapshot_id)
            crash = runner.run_command(
                [sys.executable, "-c", "raise SystemExit(3)"])
            self.assertEqual(crash["status"], "crashed")
            self.assertEqual(crash["restored_state_hash"],
                             manager.state_hash(snapshot_id))
            slow = runner.run_command(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                timeout=0.2)
            self.assertEqual(slow["status"], "timeout")
            ok = runner.run_command([sys.executable, "-c", "print('ok')"])
            self.assertEqual(ok["status"], "ok")
            self.assertEqual(runner.resets, 3)


class TestAgentAndCli(unittest.TestCase):
    def test_agent_static_contract(self):
        php = AGENT.read_text(encoding="utf-8")
        self.assertIn("agent_degraded", php)
        self.assertIn("uopz_set_hook", php)
        self.assertIn("extension_loaded('uopz')", php)
        self.assertIn("ob_start", php)
        self.assertNotIn("$_COOKIE", php)
        self.assertNotIn("HTTP_AUTHORIZATION", php)
        self.assertIn("EG_MANIFEST", php)
        self.assertIn("EG_EVENTS", php)

    def test_compile_cli_no_runtime_warning(self):
        result = subprocess.run(
            [sys.executable, "-W", "error::RuntimeWarning", "-m",
             "wp_audit_harness.echograph", "compile",
             "tests/core/fixtures/echograph/candidates.example.jsonl",
             "--policies", "policies/echograph"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["stats"]["emitted_hypotheses"], 6)


if __name__ == "__main__":
    unittest.main()
