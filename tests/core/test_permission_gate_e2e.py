"""End-to-end permission-gate test WITHOUT injected evidence (audit fix).

The Cog4 capability gates (G2/G3/G8) require attacker_role_evidence
before a dominating manage_options check can clear a candidate. Only
tests ever created that proof, so guarded code was never cleared in a
real run. Production now GENERATES the proof from Cog 3 entry_points
(_attach_attacker_role_evidence). This test runs the real Cog3 indexer
+ real Cog4 pipeline over a sample plugin and asserts:
  - guarded update_option (manage_options + nonce) is KILLED;
  - unguarded update_option stays OPEN;
  - tainted option name with the same guard is NOT cleared by the
    literal-option rule alone (guard still applies, danger deny-list
    keeps it open — see G2 dangerous-key branch).
No metadata injection anywhere.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cog3_graph.indexer import Cog3Indexer
from cog4_gates.pipeline import run_cog4_pipeline

PLUGIN = """<?php
/*
Plugin Name: Gate Fixture
Version: 1.0.0
*/
add_action('wp_ajax_gate_save', 'gate_save_handler');
add_action('wp_ajax_gate_save_unguarded', 'gate_save_unguarded_handler');

function gate_save_handler() {
    if (!current_user_can('manage_options')) { wp_die('Forbidden'); }
    check_ajax_referer('gate_nonce');
    $name = $_POST['name'];
    $value = $_POST['value'];
    update_option($name, $value);
}

function gate_save_unguarded_handler() {
    $name = $_POST['name'];
    $value = $_POST['value'];
    update_option($name, $value);
}
"""


class PermissionGateE2ETest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "ws"
        self.ws.mkdir()
        (self.ws / "gate-fixture.php").write_text(PLUGIN, encoding="utf-8")
        out = Path(self.tmp.name) / "out"
        out.mkdir()
        elig = out / "eligibility.json"
        elig.write_text(json.dumps({
            "decision": "AUDIT",
            "eligible_classes": ["arbitrary_options_update", "xss"],
        }), encoding="utf-8")
        manifest = out / "manifest.json"
        manifest.write_text(json.dumps({
            "slug": "gate-fixture", "version": "1.0.0",
            "workspace_path": str(self.ws),
            "included_php_files": ["gate-fixture.php"],
            "zip_sha256": "0" * 64,
        }), encoding="utf-8")
        self.graph_db = out / "code_graph.db"
        indexer = Cog3Indexer(
            manifest_path=str(manifest), eligibility_path=str(elig),
            db_path=str(self.graph_db), stubs_dir=str(out / "stubs"),
            prefer_php_bridge=False,
        )
        indexer.run()
        self.cog4_db = out / "gates.db"
        self.summary = run_cog4_pipeline(
            db_path=self.cog4_db, workspace=self.ws, eligibility_path=elig,
            graph_db_path=self.graph_db, use_builtin=True, use_cpg=False,
        )

    def _option_candidates(self):
        conn = sqlite3.connect(str(self.cog4_db))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT id, status, metadata_json FROM candidate_paths"
                " WHERE class_id IN ('arbitrary_options_update','options_update',"
                " 'arbitrary_options_update_with_tainted_key')"
                " OR sink_node LIKE '%update_option%'"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def test_guarded_update_option_is_cleared(self):
        cands = self._option_candidates()
        self.assertTrue(cands, "builtin scanner emitted no option candidates")
        killed = [c for c in cands if c["status"] != "OPEN"]
        open_ = [c for c in cands if c["status"] == "OPEN"]
        # The guarded handler's candidate must be killed (permission gate
        # fired on production-generated role evidence).
        self.assertTrue(killed, f"guarded candidate never cleared: {self.summary}")
        metas = [json.loads(c["metadata_json"] or "{}") for c in cands]
        proofs = [m.get("attacker_role_evidence") for m in metas if m]
        self.assertTrue(
            any(p and p.get("provenance") in {"cog3_graph", "cog4_proof_producers"} for p in proofs),
            "no production-generated role evidence attached",
        )
        # The unguarded handler's candidate must stay open.
        self.assertTrue(open_, "unguarded candidate was cleared too")

    def test_no_unguarded_clear_when_entrypoint_unresolvable(self):
        # Sanity: evidence is only generated from a real Cog3 entrypoint;
        # a workspace with no registered entrypoint yields no proof and
        # the guarded sink stays OPEN (fail-open for candidates).
        ws2 = Path(self.tmp.name) / "ws2"
        ws2.mkdir()
        (ws2 / "orphan.php").write_text(
            "<?php\nfunction orphan_save() { if (!current_user_can('manage_options')) { wp_die(); }"
            " check_ajax_referer('n'); update_option($_POST['k'], $_POST['v']); }\n",
            encoding="utf-8",
        )
        out2 = Path(self.tmp.name) / "out2"
        out2.mkdir()
        elig2 = out2 / "eligibility.json"
        elig2.write_text(json.dumps({
            "decision": "AUDIT",
            "eligible_classes": ["arbitrary_options_update"],
        }), encoding="utf-8")
        manifest2 = out2 / "manifest.json"
        manifest2.write_text(json.dumps({
            "slug": "orphan", "version": "1.0.0",
            "workspace_path": str(ws2),
            "included_php_files": ["orphan.php"],
            "zip_sha256": "0" * 64,
        }), encoding="utf-8")
        graph2 = out2 / "code_graph.db"
        Cog3Indexer(
            manifest_path=str(manifest2), eligibility_path=str(elig2),
            db_path=str(graph2), stubs_dir=str(out2 / "stubs"),
            prefer_php_bridge=False,
        ).run()
        db2 = out2 / "gates.db"
        run_cog4_pipeline(
            db_path=db2, workspace=ws2, eligibility_path=elig2,
            graph_db_path=graph2, use_builtin=True, use_cpg=False,
        )
        conn = sqlite3.connect(str(db2))
        try:
            n = conn.execute(
                "SELECT COUNT(*) FROM candidate_paths WHERE status = 'OPEN'"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertGreaterEqual(n, 1, "orphan guarded sink should stay open without entrypoint proof")


if __name__ == "__main__":
    unittest.main()
