from __future__ import annotations

import json
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog4_gates.engines import opengrep_runner


class TestOpengrepScope(unittest.TestCase):
    def _mock_opengrep(self, capture: list[list[str]]):
        def run(command, **kwargs):
            capture.append(command)
            return subprocess.CompletedProcess(command, 0, json.dumps({"results": []}), "")

        return (
            mock.patch.object(opengrep_runner.shutil, "which", return_value="opengrep"),
            mock.patch.object(opengrep_runner, "run_with_tree_timeout", side_effect=run),
        )

    def test_incremental_opengrep_receives_only_changed_workspace_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            workspace = tmp_path / "plugin"
            (workspace / "includes").mkdir(parents=True)
            changed = workspace / "includes" / "changed.php"
            unchanged = workspace / "includes" / "unchanged.php"
            changed.write_text("<?php echo $_GET['x'];", encoding="utf-8")
            unchanged.write_text("<?php echo 'static';", encoding="utf-8")
            commands: list[list[str]] = []
            p_which, p_run = self._mock_opengrep(commands)
            with p_which, p_run:
                candidates, warnings = opengrep_runner.run_opengrep(
                    workspace,
                    rel_files=["includes/changed.php"],
                )

            self.assertEqual(candidates, [])
            self.assertEqual(warnings, [])
            self.assertEqual(commands[0][-1], str(changed.resolve()))
            self.assertNotIn(str(unchanged.resolve()), commands[0])
            self.assertNotIn(str(workspace.resolve()), commands[0])

    def test_full_sweep_remains_available_when_no_changed_file_scope_is_given(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            commands: list[list[str]] = []
            p_which, p_run = self._mock_opengrep(commands)
            with p_which, p_run:
                opengrep_runner.run_opengrep(workspace)

            self.assertEqual(commands[0][-1], str(workspace.resolve()))

    def test_changed_paths_cannot_escape_or_follow_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            commands: list[list[str]] = []
            p_which, p_run = self._mock_opengrep(commands)
            with p_which, p_run:
                with self.assertRaisesRegex(ValueError, "workspace-relative"):
                    opengrep_runner.run_opengrep(workspace, rel_files=["../outside.php"])

                (workspace / "linked.php").write_text("<?php", encoding="utf-8")
                with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=lambda self: self.name == "linked.php"):
                    with self.assertRaisesRegex(ValueError, "Symlink"):
                        opengrep_runner.run_opengrep(workspace, rel_files=["linked.php"])

    def test_empty_or_removed_incremental_targets_are_explicitly_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            commands: list[list[str]] = []
            p_which, p_run = self._mock_opengrep(commands)
            with p_which, p_run:
                _, warnings = opengrep_runner.run_opengrep(workspace, rel_files=[])
                self.assertTrue(warnings and "No existing changed files" in warnings[0])
                _, warnings = opengrep_runner.run_opengrep(workspace, rel_files=["removed.php"])
                self.assertTrue(warnings and "No existing changed files" in warnings[0])
                self.assertEqual(commands, [])

    def test_cog4_passes_incremental_scope_and_records_full_sweep_override(self) -> None:
        import cog4_gates.pipeline as cog4_pipeline

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            workspace = tmp_path / "plugin"
            workspace.mkdir()
            changed_file = workspace / "changed.php"
            changed_file.write_text("<?php echo $_GET['x'];", encoding="utf-8")
            eligibility = tmp_path / "eligibility.json"
            eligibility.write_text(json.dumps({"eligible_classes": ["xss"]}), encoding="utf-8")
            seen_scopes: list[list[str] | None] = []
            db_path = tmp_path / "cog4.db"

            def fake_opengrep(workspace, *, eligible_classes, rel_files, raw_sarif_path=None):
                seen_scopes.append(rel_files)
                return [], []

            with (
                mock.patch.object(cog4_pipeline, "run_opengrep", side_effect=fake_opengrep),
                mock.patch.object(cog4_pipeline, "probe_cli_version", return_value="opengrep-test-1"),
            ):
                baseline = cog4_pipeline.run_cog4_pipeline(
                    db_path=db_path,
                    workspace=workspace,
                    eligibility_path=eligibility,
                    use_psalm=False,
                    use_opengrep=True,
                    use_builtin=False,
                    use_cpg=False,
                )
                incremental = cog4_pipeline.run_cog4_pipeline(
                    db_path=db_path,
                    workspace=workspace,
                    eligibility_path=eligibility,
                    use_psalm=False,
                    use_opengrep=True,
                    use_builtin=False,
                    use_cpg=False,
                    rel_files=["changed.php"],
                )
                full_sweep = cog4_pipeline.run_cog4_pipeline(
                    db_path=db_path,
                    workspace=workspace,
                    eligibility_path=eligibility,
                    use_psalm=False,
                    use_opengrep=True,
                    use_builtin=False,
                    use_cpg=False,
                    rel_files=[],
                    opengrep_full_sweep=True,
                )

            self.assertEqual(incremental.cache_fingerprint_components, baseline.cache_fingerprint_components)
            self.assertEqual(seen_scopes, [None, ["changed.php"], None])
            self.assertTrue(baseline.cache_invalidated)
            self.assertFalse(incremental.cache_invalidated)
            self.assertEqual(incremental.coverage_details["opengrep"], "changed_files")
            self.assertEqual(full_sweep.coverage_details["opengrep"], "full_workspace")
            connection = sqlite3.connect(db_path)
            try:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 0)
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()