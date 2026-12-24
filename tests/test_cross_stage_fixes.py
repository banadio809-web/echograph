"""Regression tests for cross-stage manifest, eligibility, and symbol-seeding fixes."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cog2_eligibility.evaluator import evaluate_finding, evaluate_plugin
from cog2_eligibility.policy_loader import load_policy_bundle, parse_iso_date
from cog3_graph.db import CodeGraphDB
from cog3_graph.indexer import Cog3Indexer
from cog4_gates.schema import init_schema as init_cog4_schema
from cog5_agent.db import connect_db, init_db as init_cog5_db
from wp_audit_harness.pipeline import bridge_cog4_open_paths_to_cog5_db

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"


class TestCrossStageFixes(unittest.TestCase):
    def test_cog3_indexer_accepts_cog1_manifest_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ws = tmp_path / "workspace"
            ws.mkdir()
            (ws / "plugin.php").write_text(
                "<?php\n"
                "add_action('wp_ajax_nopriv_demo', 'demo_cb');\n"
                "function demo_cb() { echo $_GET['x']; }\n",
                encoding="utf-8",
            )
            manifest_path = tmp_path / "workspace_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "slug": "demo-plugin",
                        "version": "1.0.0",
                        "zip_sha256": "a" * 64,
                        "workspace_path": str(ws),
                        "included_php_files": [
                            {"path": "plugin.php", "size_bytes": 80, "sha256": "b" * 64}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            elig_path = tmp_path / "eligibility_decision.json"
            elig_path.write_text(
                json.dumps({"eligible_classes": ["xss"]}),
                encoding="utf-8",
            )
            db_path = tmp_path / "code_graph.db"
            stubs_dir = tmp_path / "stubs"
            res = Cog3Indexer(
                manifest_path=manifest_path,
                eligibility_path=elig_path,
                db_path=db_path,
                stubs_dir=stubs_dir,
                prefer_php_bridge=False,
            ).run()
            self.assertEqual(res.files_indexed, 1)
            self.assertGreaterEqual(res.symbols_count, 1)
            self.assertGreaterEqual(res.entry_points_count, 1)

    def test_cog2_supports_wp_org_listed_and_active_installs_live(self) -> None:
        bundle = load_policy_bundle(POLICIES_DIR, as_of=parse_iso_date("2026-11-01"))
        manifest = {
            "slug": "tiny-high-threat",
            "active_installs_live": 100,
            "last_updated": "2026-10-15",
            "wp_org_listed": True,
        }
        phase_a = evaluate_plugin(manifest, bundle)
        self.assertEqual(phase_a.decision, "AUDIT")
        phase_b = evaluate_finding(
            manifest,
            {
                "vuln_class": "rce",
                "attacker_role": "unauth",
                "cvss": 9.8,
                "attack_complexity": "L",
                "near_default": True,
                "wp_org_listed": True,
            },
            bundle,
        )
        self.assertEqual(phase_b.decision, "ROUTE_WORDFENCE")

    def test_pipeline_seeds_cog3_symbols_and_sets_ajax_nopriv_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            c3_path = tmp_path / "cog3.db"
            c4_path = tmp_path / "cog4.db"
            c5_path = tmp_path / "cog5.db"

            with CodeGraphDB(c3_path) as c3:
                c3.upsert_plugin("demo", "1.0.0", "a" * 64)
                fid = c3.upsert_file("plugin.php", "b" * 64, "c" * 64)
                sid = c3.upsert_symbol(
                    file_id=fid,
                    fqname="Demo\\guard_check",
                    sym_type="function",
                    start_line=10,
                    end_line=20,
                    ast_hash="d" * 64,
                    role_tag="guard",
                    confidence=0.9,
                )
                c3.upsert_entry_point(
                    hook_type="ajax_nopriv",
                    hook_name="wp_ajax_nopriv_demo",
                    callback_symbol_id=sid,
                    auth_context="unauthenticated",
                    permission_callback=None,
                    source_hash="e" * 64,
                )
                c3.conn.commit()

            c4 = sqlite3.connect(str(c4_path))
            try:
                init_cog4_schema(c4)
                c4.execute(
                    """
                    INSERT INTO candidate_paths (
                        id, class_id, engine, canonical_file, line,
                        source_node, intermediates, sink_node, snippet, context, hook, sig_hash, status
                    ) VALUES ('c1', 'xss', 'builtin', 'plugin.php', 12,
                              'guard_check', '[]', 'echo', 'echo $_GET[\"x\"];', '', '', 'sig1', 'OPEN')
                    """
                )
                c4.commit()
            finally:
                c4.close()

            inserted = bridge_cog4_open_paths_to_cog5_db(
                cog4_db_path=c4_path,
                cog5_db_path=c5_path,
                plugin_slug="demo",
                plugin_version="1.0.0",
                source_hash="a" * 64,
                cog3_db_path=c3_path,
            )
            self.assertEqual(inserted, 1)

            c5 = connect_db(str(c5_path))
            try:
                init_cog5_db(c5)
                sym = c5.execute("SELECT fqname, role, file, line FROM symbols").fetchone()
                self.assertIsNotNone(sym)
                self.assertEqual(sym["fqname"], "Demo\\guard_check")
                self.assertEqual(sym["role"], "guard")
                self.assertEqual(sym["file"], "plugin.php")
                self.assertEqual(sym["line"], 10)

                cp = c5.execute("SELECT auth_context FROM candidate_paths").fetchone()
                self.assertEqual(cp["auth_context"], "unauthenticated")
            finally:
                c5.close()


if __name__ == "__main__":
    unittest.main()
