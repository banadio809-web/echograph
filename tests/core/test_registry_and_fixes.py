"""Regression tests for RegistryStore, class/CWE mappings, MCP symbols fix, and Psalm temp config."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cog3_graph.db import CodeGraphDB
from cog4_gates.engines import psalm_runner
from cog5_agent.real_adapter import normalize_vuln_class
from wp_audit_harness.mcp_server import handle_rpc_request
from wp_audit_harness.pipeline import _COG4_CLASS_TO_COG5_CLASS, _VULN_TO_CWE
from wp_audit_harness.registry import RegistryStore


class TestRegistryAndFixes(unittest.TestCase):
    def test_registry_skip_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "registry.db"
            with RegistryStore(db) as reg:
                self.assertEqual(reg.backend, "sqlite")
                self.assertFalse(reg.should_skip("demo", "1.0.0"))
                reg.record_version(
                    slug="demo",
                    version="1.0.0",
                    status="COMPLETED",
                    zip_sha256="a" * 64,
                    active_installs=1000,
                    wp_org_listed=True,
                    open_count=2,
                    files=[
                        {"path": "plugin.php", "sha256": "1" * 64},
                        {"path": "old.php", "sha256": "2" * 64},
                    ],
                )
                self.assertTrue(reg.should_skip("demo", "1.0.0", zip_sha256="a" * 64))
                self.assertFalse(reg.should_skip("demo", "1.0.0", zip_sha256="b" * 64))
                prev = reg.record_version(
                    slug="demo",
                    version="1.1.0",
                    status="COMPLETED",
                    zip_sha256="c" * 64,
                    files=[
                        {"path": "plugin.php", "sha256": "9" * 64},
                        {"path": "new.php", "sha256": "3" * 64},
                    ],
                )
                self.assertEqual(prev, "1.0.0")
                diff = reg.diff_versions("demo", "1.0.0", "1.1.0")
                self.assertEqual(diff.added, ["new.php"])
                self.assertEqual(diff.removed, ["old.php"])
                self.assertEqual(diff.changed, ["plugin.php"])
                self.assertEqual(diff.unchanged_count, 0)

    def test_vuln_class_and_cwe_mappings(self) -> None:
        self.assertEqual(normalize_vuln_class("unserialize"), "obj_inj")
        self.assertEqual(normalize_vuln_class("exec"), "rce")
        self.assertEqual(normalize_vuln_class("arbitrary_file_deletion"), "file_delete")
        for src in ("unserialize", "exec", "privilege_escalation", "arbitrary_file_deletion"):
            mapped = _COG4_CLASS_TO_COG5_CLASS[src]
            self.assertIn(mapped, _VULN_TO_CWE)
        for norm in ("OBJ_INJ", "FILE_UPLOAD", "FILE_READ", "FILE_DELETE", "OPTIONS_UPDATE", "CMDI", "AUTHZ", "IDOR"):
            self.assertIn(norm, _VULN_TO_CWE)

    def test_mcp_query_symbols_uses_type_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            db_path = root / "code_graph.db"
            with CodeGraphDB(db_path) as db:
                db.upsert_plugin("demo", "1.0.0", "a" * 64)
                fid = db.upsert_file("plugin.php", "b" * 64, "c" * 64)
                db.upsert_symbol(
                    file_id=fid,
                    fqname="Demo\\helper",
                    sym_type="function",
                    start_line=1,
                    end_line=5,
                    ast_hash="d" * 64,
                )
                db.conn.commit()
            with mock.patch.dict(os.environ, {"WP_AUDIT_ALLOWED_ROOTS": str(root)}):
                resp = handle_rpc_request({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "query_code_graph",
                        "arguments": {"db_path": str(db_path), "table": "symbols"},
                    },
                })
            assert resp is not None
            self.assertFalse(resp["result"]["isError"])
            payload = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(payload["count"], 1)
            self.assertEqual(payload["rows"][0]["sym_type"], "function")

    def test_psalm_runner_does_not_write_into_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fake_proc = mock.Mock(stdout="[]", stderr="", returncode=0)
            with mock.patch.object(psalm_runner.shutil, "which", return_value="/usr/local/bin/psalm"), \
                 mock.patch.object(psalm_runner, "run_with_tree_timeout", return_value=fake_proc) as run_mock:
                cands, warns = psalm_runner.run_psalm(ws, tool_version="Psalm 7.0.0")
            self.assertEqual(cands, [])
            self.assertEqual(warns, [])
            self.assertFalse((ws / ".cog4_psalm.xml").exists())
            cmd = run_mock.call_args[0][0]
            cfg_arg = next(a for a in cmd if a.startswith("--config="))
            self.assertNotIn(str(ws), cfg_arg)


if __name__ == "__main__":
    unittest.main()
