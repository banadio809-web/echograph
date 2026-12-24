"""Unit tests for the zero-dependency stdio MCP server."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog3_graph.db import CodeGraphDB
from wp_audit_harness.mcp_server import handle_rpc_request


class TestMcpServer(unittest.TestCase):
    def test_initialize_and_tools_list(self) -> None:
        init_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "wp-audit-harness")

        list_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert list_resp is not None
        tools = list_resp["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertTrue({"run_audit", "get_audit_summary", "list_candidates", "query_code_graph", "run_tests"} <= names)
        self.assertTrue(
            {
                "wp_audit_cog1_intake",
                "wp_audit_cog2_eligibility",
                "wp_audit_cog3_graph",
                "wp_audit_cog4_gates",
                "wp_audit_cog5_triage",
                "wp_audit_cog6_export",
                "wp_audit_inspect_run",
                "wp_audit_read_artifact",
                "wp_audit_batch_audit",
                "wp_audit_runtime_lab_trace",
            } <= names
        )
        inspect = next(tool for tool in tools if tool["name"] == "wp_audit_inspect_run")
        self.assertTrue(inspect["annotations"]["readOnlyHint"])
        self.assertTrue(inspect["annotations"]["idempotentHint"])
        runtime = next(tool for tool in tools if tool["name"] == "wp_audit_runtime_lab_trace")
        self.assertTrue(runtime["annotations"]["destructiveHint"])

    def test_runtime_lab_tool_requires_consent_and_pinned_local_images(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            plugin_dir = root / "plugin"
            plugin_dir.mkdir()
            (plugin_dir / "plugin.php").write_text("<?php\n", encoding="utf-8")
            output_dir = root / "trace"
            arguments = {
                "plugin_dir": str(plugin_dir),
                "plugin_slug": "fixture-plugin",
                "plugin_file": "plugin.php",
                "output_dir": str(output_dir),
                "wordpress_image": "wordpress:cli:latest",
                "database_image": "mariadb:latest",
                "confirm_execution": False,
            }
            with mock.patch.dict(
                os.environ,
                {
                    "WP_AUDIT_ALLOWED_ROOTS": str(root),
                    "WP_AUDIT_RUNTIME_LAB_ENABLED": "1",
                },
            ):
                with mock.patch("runtime_lab.runner._run_command") as docker_command:
                    refused = handle_rpc_request({
                        "jsonrpc": "2.0",
                        "id": 20,
                        "method": "tools/call",
                        "params": {"name": "wp_audit_runtime_lab_trace", "arguments": arguments},
                    })
                    assert refused is not None
                    self.assertTrue(refused["result"]["isError"])
                    docker_command.assert_not_called()

                    arguments["confirm_execution"] = True
                    unpinned = handle_rpc_request({
                        "jsonrpc": "2.0",
                        "id": 21,
                        "method": "tools/call",
                        "params": {"name": "wp_audit_runtime_lab_trace", "arguments": arguments},
                    })
                    assert unpinned is not None
                    self.assertFalse(unpinned["result"]["isError"])
                    self.assertEqual(unpinned["result"]["structuredContent"]["status"], "refused")
                    self.assertIn("sha256 digest", unpinned["result"]["structuredContent"]["warnings"][0])
                    docker_command.assert_not_called()

    def test_stage_tools_validate_schema_and_resume_with_run_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            plugin_dir = root / "plugin"
            plugin_dir.mkdir()
            (plugin_dir / "plugin.php").write_text(
                "<?php\n/*\nPlugin Name: MCP Stage Fixture\nVersion: 1.0.0\n*/\n",
                encoding="utf-8",
            )
            run_dir = root / "run"

            with mock.patch.dict(os.environ, {"WP_AUDIT_ALLOWED_ROOTS": str(root)}):
                invalid = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "wp_audit_cog1_intake",
                        "arguments": {
                            "run_dir": str(run_dir),
                            "plugin_dir": str(plugin_dir),
                            "extra": True,
                        },
                    },
                })
                assert invalid is not None
                self.assertTrue(invalid["result"]["isError"])
                self.assertIn("unknown properties", invalid["result"]["structuredContent"]["error"])

                intake = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "wp_audit_cog1_intake",
                        "arguments": {
                            "run_dir": str(run_dir),
                            "run_id": "mcp-stage-run",
                            "plugin_dir": str(plugin_dir),
                        },
                    },
                })
                assert intake is not None
                self.assertFalse(intake["result"]["isError"])
                self.assertEqual(intake["result"]["structuredContent"]["run_id"], "mcp-stage-run")

                eligibility = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "wp_audit_cog2_eligibility",
                        "arguments": {"run_dir": str(run_dir), "run_id": "mcp-stage-run"},
                    },
                })
                assert eligibility is not None
                self.assertFalse(eligibility["result"]["isError"])
                self.assertEqual(eligibility["result"]["structuredContent"]["stage"], "cog2")

                inspected = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {
                        "name": "wp_audit_inspect_run",
                        "arguments": {"run_dir": str(run_dir), "run_id": "mcp-stage-run"},
                    },
                })
                assert inspected is not None
                self.assertFalse(inspected["result"]["isError"])
                payload = inspected["result"]["structuredContent"]
                self.assertEqual(payload["stages"]["cog2"]["status"], "succeeded")
                self.assertEqual(payload["stages"]["cog3"]["status"], "pending")

                artifact = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {
                        "name": "wp_audit_read_artifact",
                        "arguments": {
                            "run_dir": str(run_dir),
                            "run_id": "mcp-stage-run",
                            "artifact": "eligibility_decision",
                            "limit": 10,
                        },
                    },
                })
                assert artifact is not None
                self.assertFalse(artifact["result"]["isError"])
                self.assertIn('"decision"', artifact["result"]["structuredContent"]["text"])

    def test_query_code_graph_respects_allowed_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            db_path = root / "code_graph.db"
            with CodeGraphDB(db_path) as db:
                db.upsert_plugin("demo", "1.0.0", "a" * 64)
                fid = db.upsert_file("plugin.php", "b" * 64, "c" * 64)
                sid = db.upsert_symbol(
                    file_id=fid,
                    fqname="Demo\\cb",
                    sym_type="function",
                    start_line=5,
                    end_line=10,
                    ast_hash="d" * 64,
                    role_tag="none",
                    confidence=0.5,
                )
                db.upsert_entry_point(
                    hook_type="ajax_nopriv",
                    hook_name="wp_ajax_nopriv_demo",
                    callback_symbol_id=sid,
                    auth_context="unauthenticated",
                    permission_callback=None,
                    source_hash="e" * 64,
                )
                db.conn.commit()

            with mock.patch.dict(os.environ, {"WP_AUDIT_ALLOWED_ROOTS": str(root)}):
                ok_resp = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "query_code_graph",
                        "arguments": {"db_path": str(db_path), "table": "entry_points"},
                    },
                })
                assert ok_resp is not None
                self.assertFalse(ok_resp["result"]["isError"])
                payload = json.loads(ok_resp["result"]["content"][0]["text"])
                self.assertEqual(payload["count"], 1)
                self.assertEqual(payload["rows"][0]["hook_name"], "wp_ajax_nopriv_demo")

            with mock.patch.dict(os.environ, {"WP_AUDIT_ALLOWED_ROOTS": str(root / "other")}):
                blocked = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "query_code_graph",
                        "arguments": {"db_path": str(db_path), "table": "entry_points"},
                    },
                })
                assert blocked is not None
                self.assertTrue(blocked["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
