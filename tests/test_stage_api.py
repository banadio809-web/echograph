from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.stage_api import (
    RunContractError,
    RunEvidence,
    execute_cog_stage,
    execute_stage_operation,
    inspect_run,
    read_run_artifact,
)


class TestStageApi(unittest.TestCase):
    def test_stage_api_records_and_verifies_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state = RunEvidence.create(tmp_path, run_id="plugin-run-1", offline=True)
            with self.assertRaisesRegex(RunContractError, "requires cog1"):
                state.start_stage("cog2")

            artifact = tmp_path / "workspace.json"
            artifact.write_text('{"files": []}\n', encoding="utf-8")
            state.start_stage("cog1")
            state.finish_stage(
                "cog1",
                artifacts={"workspace_manifest": (artifact, "workspace_manifest")},
                coverage={"php_files": 0},
            )
            state.start_stage("cog2", required_artifacts=("workspace_manifest",))
            state.finish_stage("cog2", coverage={"decision": "PARK"})

            loaded = RunEvidence.load(tmp_path)
            self.assertEqual(loaded.run_id, "plugin-run-1")
            self.assertTrue(loaded.manifest["artifacts"]["workspace_manifest"]["sha256"])
            self.assertEqual(loaded.manifest["stages"]["cog2"]["coverage"]["decision"], "PARK")

    def test_stage_api_rejects_tampered_artifacts_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state = RunEvidence.create(tmp_path, run_id="tamper-check")
            artifact = tmp_path / "result.json"
            artifact.write_text("original", encoding="utf-8")
            state.start_stage("cog1")
            state.finish_stage(
                "cog1",
                artifacts={"result": (artifact, "test_result")},
            )

            artifact.write_text("changed", encoding="utf-8")
            with self.assertRaisesRegex(RunContractError, "hash or size"):
                RunEvidence.load(tmp_path)
            with self.assertRaisesRegex(RunContractError, "escapes"):
                state.resolve_artifact("../outside.json")

    def test_execute_stage_operation_marks_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = RunEvidence.create(Path(tmp), run_id="operation-failure")

            def fail():
                raise RuntimeError("stage failed")

            with self.assertRaisesRegex(RuntimeError, "stage failed"):
                execute_stage_operation(state, "cog1", fail)
            self.assertEqual(state.manifest["stages"]["cog1"]["status"], "failed")

    def test_stage_operations_run_only_requested_cog_and_resume_by_run_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plugin_dir = tmp_path / "plugin"
            plugin_dir.mkdir()
            (plugin_dir / "plugin.php").write_text(
                "<?php\n/*\nPlugin Name: Stage Contract Fixture\nVersion: 1.0.0\n*/\n",
                encoding="utf-8",
            )
            run_dir = tmp_path / "run"

            intake = execute_cog_stage(
                "cog1",
                run_dir,
                {"run_id": "stage-run-1", "plugin_dir": plugin_dir},
            )
            self.assertEqual(intake["run_id"], "stage-run-1")
            self.assertEqual(intake["stage"], "cog1")
            self.assertEqual(intake["status"], "succeeded")

            with self.assertRaisesRegex(RunContractError, "does not match"):
                execute_cog_stage("cog2", run_dir, {"run_id": "other-run"})

            eligibility = execute_cog_stage("cog2", run_dir, {"run_id": "stage-run-1", "as_of": "2026-12-19"})
            self.assertEqual(eligibility["stage"], "cog2")
            graph = execute_cog_stage("cog3", run_dir, {"run_id": "stage-run-1"})
            self.assertEqual(graph["stage"], "cog3")

            state = RunEvidence.load(run_dir)
            self.assertIn(state.manifest["stages"]["cog3"]["status"], {"succeeded", "incomplete"})
            self.assertEqual(state.manifest["stages"]["cog4"]["status"], "pending")
            self.assertEqual(state.manifest["stages"]["cog5"]["status"], "pending")

            gates = execute_cog_stage(
                "cog4",
                run_dir,
                {"run_id": "stage-run-1", "use_builtin": False, "use_cpg": False},
            )
            self.assertEqual(gates["stage"], "cog4")
            with self.assertRaisesRegex(RunContractError, "max_tokens"):
                execute_cog_stage(
                    "cog5",
                    run_dir,
                    {"run_id": "stage-run-1", "triage_mode": "mock", "max_tokens": 0},
                )
            invalid_limits = (
                {"context_lines": -1},
                {"context_lines": 101},
                {"context_lines": True},
                {"context_lines": "12"},
                {"max_tokens": "invalid"},
            )
            for limits in invalid_limits:
                with self.subTest(limits=limits), self.assertRaises(RunContractError):
                    execute_cog_stage(
                        "cog5",
                        run_dir,
                        {"run_id": "stage-run-1", "triage_mode": "mock", **limits},
                    )
            cog5_status = RunEvidence.load(run_dir).manifest["stages"]["cog5"]["status"]
            self.assertEqual(cog5_status, "pending")
            triage = execute_cog_stage("cog5", run_dir, {"run_id": "stage-run-1", "triage_mode": "mock"})
            self.assertEqual(triage["stage"], "cog5")
            exported = execute_cog_stage("cog6", run_dir, {"run_id": "stage-run-1"})
            self.assertEqual(exported["stage"], "cog6")

            inspected = inspect_run(run_dir, "stage-run-1")
            self.assertIn(inspected["status"], {"completed", "incomplete"})
            self.assertTrue(
                all(inspected["stages"][f"cog{n}"]["status"] in {"succeeded", "incomplete"} for n in range(1, 7))
            )
            page = read_run_artifact(run_dir, "stage-run-1", "eligibility_decision", limit=10)
            self.assertGreater(page["returned"], 0)
            self.assertIn('"decision"', page["text"])


if __name__ == "__main__":
    unittest.main()
