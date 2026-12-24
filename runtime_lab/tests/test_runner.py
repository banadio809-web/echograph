from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from runtime_lab import runner


class TestRuntimeLabRunner(unittest.TestCase):
    def test_execution_requires_explicit_consent_before_any_docker_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with mock.patch.object(runner.subprocess, "run") as docker_run:
                result = runner.run_runtime_trace(
                    plugin_dir=root,
                    plugin_slug="fixture-plugin",
                    plugin_file="plugin.php",
                    output_dir=root / "trace",
                    allowed_roots=(root,),
                    wordpress_image="wordpress:cli@sha256:" + "a" * 64,
                    database_image="mariadb:11@sha256:" + "b" * 64,
                    confirm_execution=False,
                )

        self.assertEqual(result.status, "refused")
        self.assertIn("confirm_execution=true", result.warnings[0])
        docker_run.assert_not_called()

    def test_unpinned_images_are_refused_before_docker_is_started(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            plugin = root / "plugin"
            plugin.mkdir()
            (plugin / "plugin.php").write_text("<?php\n", encoding="utf-8")
            with (
                mock.patch.dict("os.environ", {"WP_AUDIT_RUNTIME_LAB_ENABLED": "1"}),
                mock.patch.object(runner.subprocess, "run") as docker_run,
            ):
                result = runner.run_runtime_trace(
                    plugin_dir=plugin,
                    plugin_slug="fixture-plugin",
                    plugin_file="plugin.php",
                    output_dir=root / "trace",
                    allowed_roots=(root,),
                    wordpress_image="wordpress:cli:latest",
                    database_image="mariadb:latest",
                    confirm_execution=True,
                )

        self.assertEqual(result.status, "refused")
        self.assertIn("sha256 digest", result.warnings[0])
        docker_run.assert_not_called()

    def test_runtime_lab_is_disabled_by_default_even_with_call_consent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            plugin = root / "plugin"
            plugin.mkdir()
            (plugin / "plugin.php").write_text("<?php\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {}, clear=True):
                with mock.patch.object(runner.subprocess, "run") as docker_run:
                    result = runner.run_runtime_trace(
                        plugin_dir=plugin,
                        plugin_slug="fixture-plugin",
                        plugin_file="plugin.php",
                        output_dir=root / "trace",
                        allowed_roots=(root,),
                        wordpress_image="wordpress:cli@sha256:" + "a" * 64,
                        database_image="mariadb:11@sha256:" + "b" * 64,
                        confirm_execution=True,
                    )

        self.assertEqual(result.status, "refused")
        self.assertIn("disabled by default", result.warnings[0])
        docker_run.assert_not_called()

    def test_compose_preflight_requires_internal_network_and_read_only_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            plugin = root / "plugin"
            plugin.mkdir()
            trace_file = root / "trace.json"
            wordpress = "wordpress:cli@sha256:" + "a" * 64
            database = "mariadb:11@sha256:" + "b" * 64
            volumes = [
                {"type": "bind", "source": str(plugin), "target": "/lab/plugin", "read_only": True},
                {"type": "bind", "source": str(trace_file), "target": "/trace/trace.json", "read_only": False},
                {"type": "bind", "source": str(root / "tracer.php"), "target": "/lab/auditor-tracer.php", "read_only": True},
                {"type": "bind", "source": str(root / "run.sh"), "target": "/lab/run.sh", "read_only": True},
                {"type": "bind", "source": str(root / "php.ini"), "target": "/usr/local/etc/php/conf.d/lab.ini", "read_only": True},
            ]
            service = {
                "read_only": True,
                "privileged": False,
                "network_mode": None,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "pids_limit": 128,
                "mem_limit": "768m",
                "cpus": 1,
                "volumes": volumes,
            }
            config = {
                "services": {
                    "wordpress": {**service, "image": wordpress},
                    "db": {**{key: value for key, value in service.items() if key != "volumes"}, "image": database},
                },
                "networks": {"lab": {"internal": True}},
            }

            valid, _ = runner._verify_compose_config(
                config,
                plugin_dir=plugin,
                trace_file=trace_file,
                wordpress_image=wordpress,
                database_image=database,
            )
            self.assertTrue(valid)

            config["networks"]["lab"]["internal"] = False
            valid, reason = runner._verify_compose_config(
                config,
                plugin_dir=plugin,
                trace_file=trace_file,
                wordpress_image=wordpress,
                database_image=database,
            )
            self.assertFalse(valid)
            self.assertIn("internal/no-egress", reason)

    def test_plugin_file_cannot_escape_selected_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            plugin = root / "plugin"
            plugin.mkdir()
            with self.assertRaisesRegex(ValueError, "relative PHP path"):
                runner._validate_plugin_file(plugin, "../escape.php")


if __name__ == "__main__":
    unittest.main()