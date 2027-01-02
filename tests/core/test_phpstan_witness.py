from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog4_gates.engines import phpstan_runner, psalm_runner


class TestPhpstanWitness(unittest.TestCase):
    def test_phpstan_json_diagnostics_normalize_to_non_authoritative_witnesses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            workspace = tmp_path / "plugin"
            workspace.mkdir()
            source = workspace / "includes" / "types.php"
            source.parent.mkdir()
            source.write_text("<?php", encoding="utf-8")
            data = {
                "files": {
                    str(source): {
                        "messages": [
                            {
                                "message": "Method returns mixed; expected int.",
                                "line": 12,
                                "identifier": "return.type",
                            }
                        ]
                    },
                    str(tmp_path / "outside.php"): {
                        "messages": [{"message": "outside root", "line": 1}]
                    },
                }
            }

            witnesses = phpstan_runner.parse_phpstan_json(data, workspace=workspace)

            self.assertEqual(len(witnesses), 1)
            self.assertEqual(witnesses[0].class_id, "type_witness")
            self.assertEqual(witnesses[0].engine, "phpstan")
            self.assertEqual(witnesses[0].canonical_file, "includes/types.php")
            self.assertIs(witnesses[0].metadata["authoritative"], False)

    def test_missing_phpstan_is_unknown_not_a_clean_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(phpstan_runner.shutil, "which", return_value=None):
                witnesses, warnings = phpstan_runner.run_phpstan(Path(tmp))
            self.assertEqual(witnesses, [])
            self.assertTrue(warnings and "type witness unavailable" in warnings[0])

    def test_phpstan_uses_generated_config_and_changed_file_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            workspace = tmp_path / "plugin"
            workspace.mkdir()
            changed = workspace / "changed.php"
            changed.write_text("<?php", encoding="utf-8")
            stubs_dir = tmp_path / "generated-stubs"
            stubs_dir.mkdir()
            stub_file = stubs_dir / "wp-rest.php"
            stub_file.write_text("<?php class WP_REST_Request {}", encoding="utf-8")
            commands = []
            configs = []

            def run(command, **kwargs):
                commands.append((command, kwargs))
                config_argument = next(arg for arg in command if arg.startswith("--configuration="))
                configs.append(Path(config_argument.split("=", 1)[1]).read_text(encoding="utf-8"))
                return subprocess.CompletedProcess(
                    command,
                    1,
                    json.dumps({"files": {str(changed): {"messages": []}}}),
                    "",
                )

            with (
                mock.patch.object(phpstan_runner.shutil, "which", return_value="phpstan"),
                mock.patch.object(phpstan_runner, "run_with_tree_timeout", side_effect=run),
            ):
                witnesses, warnings = phpstan_runner.run_phpstan(
                    workspace,
                    stubs_dir=stubs_dir,
                    rel_files=["changed.php"],
                )

            self.assertEqual(witnesses, [])
            self.assertEqual(warnings, [])
            command, kwargs = commands[0]
            self.assertEqual(command[-1], str(changed.resolve()))
            self.assertIn("--error-format=json", command)
            self.assertEqual(kwargs["cwd"], workspace.resolve())
            self.assertIn("scanFiles:", configs[0])
            self.assertIn(json.dumps(str(stub_file.resolve())), configs[0])

    def test_phpstan_rejects_changed_path_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            with mock.patch.object(phpstan_runner.shutil, "which", return_value="phpstan"):
                with self.assertRaisesRegex(ValueError, "workspace-relative"):
                    phpstan_runner.run_phpstan(workspace, rel_files=["../outside.php"])

    def test_psalm_major_version_is_pinned_before_reports_are_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            commands = []

            def unsupported(command, **kwargs):
                commands.append(command)
                return subprocess.CompletedProcess(command, 0, "Psalm 6.99.0", "")

            with (
                mock.patch.object(psalm_runner.shutil, "which", return_value="psalm"),
                mock.patch.object(psalm_runner.subprocess, "run", side_effect=unsupported),
            ):
                candidates, warnings = psalm_runner.run_psalm(workspace)
            self.assertEqual(candidates, [])
            self.assertTrue(warnings and "expected Psalm 7" in warnings[0])
            self.assertEqual(len(commands), 1)
            self.assertEqual(commands[0], ["psalm", "--version"])

    def test_psalm_7_canary_accepts_normalized_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "plugin"
            workspace.mkdir()
            commands = []

            def run(command, **kwargs):
                commands.append(command)
                return subprocess.CompletedProcess(command, 0, "[]", "")

            with (
                mock.patch.object(psalm_runner.shutil, "which", return_value="psalm"),
                mock.patch.object(psalm_runner, "probe_cli_version", return_value="Psalm 7.1.0"),
                mock.patch.object(psalm_runner, "run_with_tree_timeout", side_effect=run),
            ):
                candidates, warnings = psalm_runner.run_psalm(workspace)
            self.assertEqual(candidates, [])
            self.assertEqual(warnings, [])
            self.assertEqual(len(commands), 1)
            self.assertIn("--taint-analysis", commands[0])


if __name__ == "__main__":
    unittest.main()