"""Cog5 multi-signal ranking + budget-deferred review queue (P0-7/P1-9)."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from cog5_agent.db import connect_db, init_db
from cog5_agent.loop import Cog5Loop, RunResult, _deferred_review_record
from cog5_agent.primitives import Cog5Primitives
from cog5_agent.ranking import compute_rank, rescore_open_paths, score_components


def _rce():
    return {"vuln_class": "rce", "auth_context": "unauthenticated",
            "annotations": {"scanner_cvss_score": 9.8}}


def _subscriber_xss():
    return {"vuln_class": "stored_xss", "auth_context": "subscriber",
            "annotations": {"scanner_cvss": 6.1, "static_confidence": 0.7}}


def _admin_info():
    return {"vuln_class": "info_disclosure", "auth_context": "administrator",
            "annotations": {"scanner_privilege_rank": 5}}


class ScoringTest(unittest.TestCase):
    def test_ordering_unauth_rce_gt_subscriber_xss_gt_admin_guarded(self):
        rce, xss, admin = compute_rank(_rce()), compute_rank(_subscriber_xss()), compute_rank(_admin_info())
        self.assertGreater(rce, xss)
        self.assertGreater(xss, admin)

    def test_rank_always_in_unit_interval(self):
        records = [
            _rce(), _subscriber_xss(), _admin_info(), {}, {"rank_score": 5},
            {"vuln_class": "rce", "auth_context": "anonymous",
             "annotations": {"scanner_cvss_score": 99, "static_confidence": -3}},
            {"vuln_class": "xss", "annotations": {"match_quality": 7}},
        ]
        for rec in records:
            with self.subTest(rec=rec):
                self.assertTrue(0.0 <= compute_rank(rec) <= 1.0)

    def test_no_signal_fallback_unchanged(self):
        # Old binary behaviour: 0.8 unauthenticated / 0.5 otherwise, and a
        # stored rank is preserved when no other signal exists.
        self.assertEqual(compute_rank({"vuln_class": "unknown", "auth_context": "unauthenticated"}), 0.8)
        self.assertEqual(compute_rank({"vuln_class": "", "auth_context": "subscriber"}), 0.5)
        self.assertEqual(compute_rank({"rank_score": 0.83}), 0.83)
        self.assertEqual(compute_rank({}), 0.5)

    def test_components_and_join_signal_consumed_read_only(self):
        rec = {"vuln_class": "sqli", "auth_context": "subscriber",
               "annotations": {"signal_level": "corroborated", "match_quality": 0.8}}
        comps = score_components(rec)
        self.assertEqual(comps["class"], 0.92)
        self.assertAlmostEqual(comps["join"], 0.9)
        self.assertGreater(compute_rank(rec), compute_rank(
            {"vuln_class": "sqli", "auth_context": "subscriber"}))

    def test_attacker_role_evidence_lowers_rank(self):
        guarded = {"vuln_class": "xss", "auth_context": "subscriber",
                   "annotations": {"attacker_role_evidence": {
                       "attacker_roles": ["administrator"], "cannot_satisfy": True}}}
        self.assertLess(compute_rank(guarded), compute_rank(
            {"vuln_class": "xss", "auth_context": "subscriber", "annotations": {}}))

    def test_severity_word_used_when_no_cvss(self):
        rec = {"vuln_class": "xss", "auth_context": "subscriber",
               "annotations": {"scanner_severity": "critical"}}
        self.assertEqual(score_components(rec)["cvss"], 0.95)


class RescoreTest(unittest.TestCase):
    def _seed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = Path(tmp.name) / "agent.db"
        conn = connect_db(str(db))
        init_db(conn)
        rows = [
            ("p_aaaa01", "rce", "unauthenticated", 0.8, {"scanner_cvss_score": 9.8}),
            ("p_aaaa02", "stored_xss", "subscriber", 0.5,
             {"scanner_cvss": 6.1, "static_confidence": 0.7}),
            ("p_aaaa03", "info_disclosure", "administrator", 0.5,
             {"scanner_privilege_rank": 5}),
            ("p_aaaa04", "unknown", "unauthenticated", 0.8, {}),  # fallback row
        ]
        for pid, cls, auth, rank, ann in rows:
            conn.execute(
                "INSERT INTO candidate_paths (path_id, entry_point, entry_file, entry_line,"
                " sink_symbol, sink_file, sink_line, vuln_class, auth_context, rank_score,"
                " status, source_hash, annotations_json) VALUES (?,?,?,?,?,?,?,?,?,?,'OPEN','h',?)",
                (pid, "wp_ajax_x", "a.php", 1, "sink", "a.php", 2, cls, auth, rank,
                 json.dumps(ann)),
            )
        conn.commit()
        return conn, db

    def test_rescore_orders_and_preserves_fallback(self):
        conn, _ = self._seed()
        try:
            changed = rescore_open_paths(conn)
            self.assertGreaterEqual(changed, 3)
            ranks = {r[0]: r[1] for r in conn.execute(
                "SELECT path_id, rank_score FROM candidate_paths").fetchall()}
            self.assertGreater(ranks["p_aaaa01"], ranks["p_aaaa02"])
            self.assertGreater(ranks["p_aaaa02"], ranks["p_aaaa03"])
            self.assertEqual(ranks["p_aaaa04"], 0.8)  # no-signal fallback untouched
            self.assertTrue(all(0.0 <= v <= 1.0 for v in ranks.values()))
            # Idempotent.
            self.assertEqual(rescore_open_paths(conn), 0)
        finally:
            conn.close()


class DeferredReviewTest(unittest.TestCase):
    def test_deferred_record_shape(self):
        outcome = {"kind": "deferred", "path_id": "p_abc123", "reason": "budget",
                   "summary": {"vuln_class": "rce", "auth_context": "unauthenticated",
                               "rank_score": 0.99, "entry_point": "wp_ajax_x",
                               "sink_symbol": "eval", "sink_file": "a.php"}}
        rec = _deferred_review_record(outcome)
        self.assertEqual(rec["path_id"], "p_abc123")
        self.assertEqual(rec["disposition"], "DEFERRED")
        self.assertEqual(rec["rank_score"], 0.99)

    def test_budget_deferred_path_lands_in_review_queue_not_lost(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        plugin = root / "plugin"
        plugin.mkdir()
        (plugin / "a.php").write_text(
            "<?php add_action('wp_ajax_nopriv_x','h'); function h(){ eval($_POST['x']); }\n",
            encoding="utf-8")
        db = root / "agent.db"
        conn = connect_db(str(db))
        init_db(conn)
        conn.execute(
            "INSERT INTO candidate_paths (path_id, entry_point, entry_file, entry_line,"
            " sink_symbol, sink_file, sink_line, vuln_class, auth_context, rank_score,"
            " status, source_hash, annotations_json) VALUES ('p_def001','wp_ajax_nopriv_x','a.php',1,"
            "'eval','a.php',1,'rce','unauthenticated',0.8,'OPEN','h',?)",
            (json.dumps({"scanner_cvss_score": 9.8}),),
        )
        conn.commit()

        from cog5_agent.contracts import BudgetExceededError

        class AlwaysBudget:
            def propose_symbols(self, c, d):
                return []

            def triage_path(self, s, sl, d, primitives=None):
                raise BudgetExceededError("token budget exhausted in test")

        prims = Cog5Primitives(conn, plugin, dry_run=False)
        result = Cog5Loop(prims, AlwaysBudget()).run()
        self.assertEqual(result.deferred_count, 1)
        self.assertEqual(len(result.deferred_records), 1)
        self.assertEqual(result.deferred_records[0]["path_id"], "p_def001")
        self.assertEqual(result.survivors_count, 0)
        status = conn.execute(
            "SELECT status FROM candidate_paths WHERE path_id='p_def001'").fetchone()[0]
        self.assertEqual(status, "DEFERRED")
        # Rescored before triage paging.
        rank = conn.execute(
            "SELECT rank_score FROM candidate_paths WHERE path_id='p_def001'").fetchone()[0]
        self.assertGreater(rank, 0.8)
        conn.close()


if __name__ == "__main__":
    unittest.main()
