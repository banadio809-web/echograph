"""Scanner -> Cog5 feed + canonical fingerprint dedupe (audit P0-1, P1-8).

A Go/PHP scanner-only finding must reach the Cog5 DB as an OPEN path so
Cog5 triage/Cog6 export can see it; a scanner finding that duplicates a
Cog4 OPEN path (same canonical fingerprint) must MERGE evidence instead
of creating a second triage target.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cog5_agent.db import init_db as init_cog5_db
from cog5_agent.db import connect_db
from cog5_agent.real_adapter import normalize_vuln_class
from wp_audit_harness.pipeline import (
    _canonical_fingerprint,
    _scanner_category_to_cog4,
    bridge_scanner_candidates_to_cog5_db,
)


def _scanner_candidate(**over) -> dict:
    cand = {
        "candidate_id": "scan-cand-1",
        "plugin_slug": "demo",
        "plugin_version": "1.0",
        "actor": "subscriber",
        "vuln_class_hint": "Remote Code Execution",
        "scanner_category": "Remote Code Execution",
        "scanner_cvss": 9.8,
        "scanner_severity": "critical",
        "scanner_bounty_tier": "critical",
        "scanner_privilege_rank": 1,
        "scanner_active_installs": 5000,
        "scanner_taint_sources": ["$_POST['x']"],
        "scanner_title": "Code execution",
        "sanitizers_observed": [],
        "guards_observed": [],
        "evidence_refs": ["scanner:abc"],
        "source": {"path": "demo.php", "kind": "superglobal"},
        "sink": {"target": "eval", "site": "demo.php", "line": 42},
        "entrypoint": {"kind": "ajax", "raw_kind": "ajax_priv", "nopriv": False,
                       "id": "wp_ajax_demo", "hook": "wp_ajax_demo", "line": 10,
                       "permission_callback_name": ""},
        "static_path": [],
    }
    cand.update(over)
    return cand


class ScannerCategoryMappingTest(unittest.TestCase):
    def test_php_categories_map(self):
        self.assertEqual(_scanner_category_to_cog4("Remote Code Execution"), "rce")
        self.assertEqual(_scanner_category_to_cog4("Stored XSS"), "stored_xss")
        self.assertEqual(_scanner_category_to_cog4("SQL Injection"), "sql_injection")
        self.assertEqual(_scanner_category_to_cog4("Arbitrary File Write"), "arbitrary_file_write")
        self.assertEqual(_scanner_category_to_cog4("Open Redirect"), "open_redirect")
        self.assertEqual(_scanner_category_to_cog4("sql_injection"), "sql_injection")


class ClassCompletenessTest(unittest.TestCase):
    def test_no_known_class_normalizes_to_unknown(self):
        # Audit P0-6: every Cog4 class the bridge emits must survive
        # normalize_vuln_class; none may collapse to "unknown".
        from wp_audit_harness.pipeline import _COG4_CLASS_TO_COG5_CLASS

        for cog4_class, cog5_name in _COG4_CLASS_TO_COG5_CLASS.items():
            with self.subTest(cog4_class=cog4_class):
                self.assertNotEqual(normalize_vuln_class(cog5_name), "unknown")
        for raw in ("auth_bypass", "arbitrary_file_write", "open_redirect",
                    "info_disclosure", "session_fixation", "stored_xss",
                    "reflected_xss", "dom_xss"):
            with self.subTest(raw=raw):
                self.assertNotEqual(normalize_vuln_class(raw), "unknown")


class ScannerFeedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "agent.db"
        conn = connect_db(str(self.db))
        init_cog5_db(conn)
        conn.commit()
        conn.close()

    def _rows(self):
        conn = sqlite3.connect(str(self.db))
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute("SELECT * FROM candidate_paths").fetchall()
        finally:
            conn.close()

    def test_scanner_only_finding_reaches_cog5(self):
        counts = bridge_scanner_candidates_to_cog5_db(
            cog5_db_path=self.db,
            candidates=[_scanner_candidate()],
            plugin_slug="demo", plugin_version="1.0", source_hash="h",
        )
        self.assertEqual(counts["inserted"], 1)
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["vuln_class"], "rce")
        ann = json.loads(rows[0]["annotations_json"])
        self.assertEqual(ann["origin"], "go_scanner")
        self.assertEqual(ann["scanner_severity"], "critical")
        self.assertIn("scanner:abc", ann["evidence_refs"])

    def test_duplicate_merges_instead_of_double_triage(self):
        # Pre-seed a Cog4-style OPEN row with the same fingerprint.
        fp = _canonical_fingerprint("demo.php", 42, "eval", "rce")
        conn = sqlite3.connect(str(self.db))
        conn.execute(
            "INSERT INTO candidate_paths (path_id, plugin_slug, plugin_version,"
            " entry_point, entry_file, entry_line, intermediate_nodes,"
            " sink_symbol, sink_file, sink_line, vuln_class, auth_context,"
            " rank_score, status, source_hash, annotations_json)"
            " VALUES ('p_existing','demo','1.0','wp_ajax_demo','demo.php',10,'[]',"
            " 'eval','demo.php',42,'rce','subscriber',0.5,'OPEN','h',?)",
            (json.dumps({"_canonical_fingerprint": fp, "evidence_refs": ["cog4:x"]}),),
        )
        conn.commit()
        conn.close()

        counts = bridge_scanner_candidates_to_cog5_db(
            cog5_db_path=self.db,
            candidates=[_scanner_candidate()],
            plugin_slug="demo", plugin_version="1.0", source_hash="h",
        )
        self.assertEqual(counts["merged"], 1)
        self.assertEqual(counts["inserted"], 0)
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        ann = json.loads(rows[0]["annotations_json"])
        self.assertIn("scanner:abc", ann["evidence_refs"])
        self.assertIn("cog4:x", ann["evidence_refs"])

    def test_nopriv_scanner_candidate_is_unauthenticated(self):
        cand = _scanner_candidate(
            entrypoint={"kind": "ajax", "raw_kind": "ajax_nopriv", "nopriv": True,
                        "id": "wp_ajax_nopriv_demo", "hook": "wp_ajax_nopriv_demo",
                        "line": 5, "permission_callback_name": ""},
        )
        counts = bridge_scanner_candidates_to_cog5_db(
            cog5_db_path=self.db, candidates=[cand],
            plugin_slug="demo", plugin_version="1.0", source_hash="h",
        )
        self.assertEqual(counts["inserted"], 1)
        self.assertEqual(self._rows()[0]["auth_context"], "unauthenticated")


if __name__ == "__main__":
    unittest.main()
