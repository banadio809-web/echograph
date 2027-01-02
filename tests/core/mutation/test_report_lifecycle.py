"""Gap-10 lifecycle/module tests: report_lifecycle + review_queue CLI."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cog6_export.report_lifecycle import (
    InvalidTransition, LifecycleTracker, load_lifecycle_state,
    record_lifecycle_event, transition, validate_packet_completeness,
)
from cog6_export.scope_engine.ledger import Ledger


GOOD_WF = {
    "software_name": "Demo Plugin", "software_slug": "demo", "version": "<= 1.2.3",
    "type_of_software": "WordPress Plugin",
    "description": "Missing capability check on the settings path allows subscribers to update options.",
    "impact_statement": "Subscribers can overwrite plugin options without authorization.",
    "poc_type": "php", "poc_text": "POST /wp-admin/admin-ajax.php with action=demo_update",
    "environment": "WordPress 6.7, PHP 8.2, local lab",
    "cwe": "CWE-862", "auth_level": "Subscriber",
    "ai_disclosure": "AI-assisted static analysis, human verified.",
    "video_poc_recorded": True,
}
GOOD_PS = {
    "description": "Missing capability check on settings update.",
    "demonstrated_security_impact": "Subscribers can overwrite plugin options.",
    "how_to_reproduce": ("1. Install demo plugin 1.2.3 in an isolated local lab. "
                         "2. Log in as a subscriber. 3. POST admin-ajax action=demo_update "
                         "with option value, observe the setting changes without capability."),
    "documented_usage_and_configuration": "Default plugin settings, no custom config.",
    "owasp_2021": "A01:2021 - Broken Access Control",
}


class TestTransitions(unittest.TestCase):
    def test_happy_path(self):
        s = "draft"
        s = transition(s, "mark_ready")
        self.assertEqual(s, "ready_for_review")
        s = transition(s, "submit")
        self.assertEqual(s, "submitted")
        s = transition(s, "program_ack")
        self.assertEqual(s, "pending_program")
        s = transition(s, "accept")
        self.assertEqual(s, "accepted")
        s = transition(s, "patch_detected")
        self.assertEqual(s, "patched")
        s = transition(s, "request_retest")
        self.assertEqual(s, "retest_requested")
        s = transition(s, "retest_result", result="fixed")
        self.assertEqual(s, "retested_fixed")

    def test_fail_closed(self):
        with self.assertRaises(InvalidTransition):
            transition("draft", "submit")
        with self.assertRaises(InvalidTransition):
            transition("withdrawn", "mark_ready")
        with self.assertRaises(InvalidTransition):
            transition("draft", "bogus_event")
        with self.assertRaises(InvalidTransition):
            transition("retest_requested", "retest_result")


class TestCompleteness(unittest.TestCase):
    def test_good_packets_complete(self):
        self.assertTrue(validate_packet_completeness(GOOD_WF, "wordfence")["complete"])
        self.assertTrue(validate_packet_completeness(GOOD_PS, "patchstack")["complete"])

    def test_placeholders_never_ready(self):
        bad = dict(GOOD_WF, poc_text="[TODO after local lab CONFIRMED: human-supplied PoC]")
        v = validate_packet_completeness(bad, "wordfence")
        self.assertFalse(v["complete"])
        self.assertTrue(any("placeholder" in m for m in v["missing"]))

    def test_wordfence_impact_rules(self):
        bad = dict(GOOD_WF, impact_statement="One. Two sentences here.")
        self.assertFalse(validate_packet_completeness(bad, "wordfence")["complete"])
        bad2 = dict(GOOD_WF, impact_statement="x" * 201)
        self.assertFalse(validate_packet_completeness(bad2, "wordfence")["complete"])

    def test_patchstack_owasp_unmapped_warns(self):
        v = validate_packet_completeness(dict(GOOD_PS, owasp_2021="unmapped"), "patchstack")
        self.assertTrue(any("unmapped" in w for w in v["warnings"]))


class TestTrackerAndStore(unittest.TestCase):
    def test_tracker_with_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = Ledger(Path(td) / "ledger.jsonl")
            tr = LifecycleTracker(ledger=ledger)
            tr.open_report("fp1", "wordfence")
            tr.advance("fp1", "mark_ready")
            tr.advance("fp1", "submit", packet=GOOD_WF, program="wordfence")
            self.assertEqual(tr.state("fp1"), "submitted")
            tr.advance("fp1", "accept")
            out = tr.record_outcome("fp1", "accepted")
            self.assertEqual(out["event"], "outcome")
            self.assertGreaterEqual(len(tr.history("fp1")), 4)

    def test_store_bridge_and_cli(self):
        from wp_audit_harness.echograph.store import LifecycleStore, connect
        from wp_audit_harness.echograph import review_queue
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "eg.db")
            store = LifecycleStore(connect(db))
            # Minimal root-cause row so eg_report FK is satisfiable.
            store.conn.execute(
                "INSERT OR IGNORE INTO eg_root_cause(root_cause_id, fingerprint, status, created_at, updated_at) "
                "VALUES ('RC-test', 'fp-test', 'unreviewed', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')")
            store.conn.commit()
            res = record_lifecycle_event(store, "RC-test", "rep-1", "mark_ready", actor="tester")
            self.assertEqual(res["state"], "ready_for_review")
            self.assertEqual(load_lifecycle_state(store, "RC-test", "rep-1"), "ready_for_review")
            with self.assertRaises(InvalidTransition):
                record_lifecycle_event(store, "RC-test", "rep-1", "accept")
            # CLI: valid transition exit 0, invalid exit 2, validate-packet exit codes.
            rc = review_queue.main(["report-lifecycle", "--db", db, "--root-cause", "RC-test",
                                    "--report-key", "rep-2", "--event", "mark_ready", "--actor", "tester"])
            self.assertEqual(rc, 0)
            rc2 = review_queue.main(["report-lifecycle", "--db", db, "--root-cause", "RC-test",
                                     "--report-key", "rep-2", "--event", "accept", "--actor", "tester"])
            self.assertEqual(rc2, 2)
            pf = Path(td) / "packet.json"
            pf.write_text(json.dumps(GOOD_WF), encoding="utf-8")
            rc3 = review_queue.main(["validate-packet", "--db", db, "--file", str(pf), "--program", "wordfence"])
            self.assertEqual(rc3, 0)
            pf.write_text(json.dumps({"software_name": "x"}), encoding="utf-8")
            rc4 = review_queue.main(["validate-packet", "--db", db, "--file", str(pf), "--program", "wordfence"])
            self.assertEqual(rc4, 2)
            store.conn.close()


if __name__ == "__main__":
    unittest.main()