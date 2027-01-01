import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cog2_eligibility.decision import EligibilityDecision
from wp_audit_harness.echograph.models import Hypothesis, plugin_identity
from wp_audit_harness.echograph.priors import expected_value
from wp_audit_harness.echograph.review_queue import (
    build_queue, build_review_groups, ingest_duplicate_signals, main,
    ingest_variant_leads, match_duplicate_catalog, propose_root_cause_links)
from wp_audit_harness.echograph.store import LifecycleStore, connect
from wp_audit_harness.variant_miner import mine_patch_variants


def hypothesis(slug="first-plugin", name="save", source_sha256="a" * 64):
    return Hypothesis(
        hypothesis_id="H-" + slug + "-" + name,
        plugin_slug=slug,
        plugin_version="1.0.0",
        source_sha256=source_sha256,
        vuln_class="unauthorized_state_write",
        entrypoint_kind="ajax",
        entrypoint_id="wp_ajax_nopriv_shared_save",
        source_path="includes/save.php",
        actor="anonymous",
        sink_kind="update_option",
        sink_site="includes/save.php:42-" + name,
        context="option_write")


def routed_decision(decision="ROUTE_PATCHSTACK", policy_version="policy-1"):
    return EligibilityDecision(
        phase="PHASE_B",
        decision=decision,
        eligible_classes=("unauthorized_state_write",)
        if decision != "PARK" else (),
        max_attacker_role="UNAUTH" if decision != "PARK" else "NONE",
        role_mask={},
        install_risk_flag="NONE",
        policy_version=policy_version,
        mvdp_status="UNLISTED",
        reasons=("test decision",))


class TestExpectedValue(unittest.TestCase):
    def test_computes_transparent_uncertainty_and_capacity_inputs(self):
        result = expected_value({
            "program_decision": "ROUTE_PATCHSTACK",
            "research_scope": "in_scope",
            "payout_band": {"low": 100, "high": 300, "currency": "USD"},
            "detector_reliability": 0.8,
            "calibration_ref": "held-out-regression-fixture-v1",
            "calibration_split": "held_out",
            "duplicate_probability": 0.1,
            "duplicate_probability_source": "reviewed-label-corpus",
            "rejection_probability": 0.2,
            "rejection_probability_source": "held-out-outcomes",
            "payout_source": "test-program-band",
            "proof_minutes": 20,
            "package_minutes": 10,
            "effort_source": "measured-triage-history",
            "pending_report_slots": 2,
            "pending_report_capacity": 4,
            "capacity_source": "operator-queue-state",
            "vuln_class": "sqli",
            "attacker_role": "UNAUTH",
            "eligible_install_band": "50000+"})
        self.assertEqual(result["score"], 2.56)
        self.assertEqual(result["expected_value_low"], 57.6)
        self.assertEqual(result["expected_value_high"], 172.8)
        self.assertEqual(result["currency"], "USD")
        self.assertTrue(result["calibrated"])
        self.assertEqual(result["unknown_inputs"], [])
        self.assertEqual(result["unknown_provenance"], [])
        self.assertEqual(result["vuln_class"], "sqli")

    def test_missing_inputs_and_policy_park_never_get_an_ev_score(self):
        missing = expected_value({"program_decision": "ROUTE_PATCHSTACK"})
        self.assertIsNone(missing["score"])
        self.assertIn("payout_band", missing["unknown_inputs"])
        uncalibrated = expected_value({"static_confidence": 0.9})
        self.assertFalse(uncalibrated["calibrated"])
        self.assertEqual(uncalibrated["probability_source"],
                         "uncalibrated_static_confidence")
        self.assertTrue(uncalibrated["hold_reasons"])

        parked = expected_value({
            "program_decision": "PARK", "research_scope": "in_scope",
            "payout_band": {"low": 100, "high": 300, "currency": "USD"},
            "detector_reliability": 0.8, "duplicate_probability": 0.1,
            "calibration_ref": "held-out-regression-fixture-v1",
            "calibration_split": "held_out",
            "rejection_probability": 0.1, "proof_minutes": 20,
            "package_minutes": 10, "pending_report_slots": 1,
            "pending_report_capacity": 4,
            "duplicate_probability_source": "reviewed-label-corpus",
            "rejection_probability_source": "held-out-outcomes",
            "payout_source": "test-program-band",
            "effort_source": "measured-triage-history",
            "capacity_source": "operator-queue-state"})
        self.assertIsNone(parked["score"])
        self.assertIn("Cog 2 has no eligible route", parked["hold_reasons"][0])
        self.assertNotIn("program_decision", parked["unknown_inputs"])

    def test_invalid_probability_and_effort_are_rejected(self):
        with self.assertRaises(ValueError):
            expected_value({"duplicate_probability": 1.5})
        with self.assertRaises(ValueError):
            expected_value({"proof_minutes": -1, "package_minutes": 5})


class TestReviewQueue(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.store = LifecycleStore(self.conn)
        self.hypotheses = []
        for slug, sha in (("first-plugin", "a" * 64),
                          ("second-plugin", "b" * 64)):
            item = hypothesis(slug=slug, source_sha256=sha).to_dict()
            item["shared_component_id"] = "vendor/shared-save"
            source = self.store.record_source({
                "slug": slug, "version": "1.0.0",
                "status": "downloaded", "sha256": sha})
            occurrence = self.store.record_candidate(
                item, source_version_id=source["source_version_id"])
            self.hypotheses.append((item, occurrence))

    def tearDown(self):
        self.conn.close()

    def test_route_priority_dedupe_risk_and_unknowns_are_explained(self):
        item, occurrence = self.hypotheses[0]
        self.store.record_program_decision(
            occurrence, routed_decision().to_dict())
        inputs = {occurrence: {
            "research_scope": "in_scope",
            "payout_band": {"low": 100, "high": 300, "currency": "USD"},
            "detector_reliability": 0.8,
            "calibration_ref": "held-out-regression-fixture-v1",
            "calibration_split": "held_out",
            "duplicate_probability": 0.1,
            "duplicate_probability_source": "reviewed-label-corpus",
            "rejection_probability": 0.2,
            "rejection_probability_source": "held-out-outcomes",
            "proof_minutes": 20, "package_minutes": 10,
            "effort_source": "measured-triage-history",
            "payout_source": "test-program-band",
            "pending_report_slots": 2, "pending_report_capacity": 4}}
        rows = build_queue(self.store, inputs, current_policy_version="policy-1")
        row = next(item for item in rows
                   if item["occurrence_id"] == occurrence)
        self.assertEqual(row["route_state"], "routed")
        self.assertEqual(row["program_decision"]["decision"],
                         "ROUTE_PATCHSTACK")
        self.assertEqual(row["ranking"]["score"], 2.56)
        self.assertEqual(row["ranking"]["vuln_class"],
                         "unauthorized_state_write")
        self.assertFalse(row["ranking"]["policy_stale"])
        self.assertFalse(row["verified"])
        stale = next(item for item in build_queue(
            self.store, inputs, current_policy_version="policy-2")
                     if item["occurrence_id"] == occurrence)
        self.assertEqual(stale["route_state"], "policy_stale")
        self.assertIsNone(stale["ranking"]["score"])

    def test_changed_source_holds_old_occurrences(self):
        item, occurrence = self.hypotheses[0]
        self.store.record_program_decision(
            occurrence, routed_decision().to_dict())
        self.store.record_source({
            "slug": item["plugin_slug"], "version": "1.0.0",
            "status": "downloaded", "sha256": "c" * 64})
        row = next(item for item in build_queue(self.store)
                   if item["occurrence_id"] == occurrence)
        self.assertEqual(row["route_state"], "source_stale")
        self.assertIsNone(row["ranking"]["score"])
        self.assertEqual(row["candidate_status"], "stale")

    def test_parked_route_is_not_overridden_and_known_duplicates_hold(self):
        _, occurrence = self.hypotheses[0]
        self.store.record_program_decision(
            occurrence, routed_decision("PARK").to_dict())
        ingest_duplicate_signals(self.store, [{
            "occurrence_id": occurrence, "signal_type": "advisory",
            "external_ref": "CVE-2099-1234",
            "evidence": {"source": "fixture advisory"}}])
        ranking = {occurrence: {
            "research_scope": "in_scope",
            "payout_band": {"low": 100, "high": 300, "currency": "USD"},
            "detector_reliability": 0.8,
            "calibration_ref": "held-out-regression-fixture-v1",
            "calibration_split": "held_out",
            "duplicate_probability": 0.1,
            "duplicate_probability_source": "reviewed-label-corpus",
            "rejection_probability": 0.2,
            "rejection_probability_source": "held-out-outcomes",
            "proof_minutes": 20, "package_minutes": 10,
            "effort_source": "measured-triage-history",
            "payout_source": "test-program-band",
            "pending_report_slots": 1, "pending_report_capacity": 4}}
        row = next(item for item in build_queue(self.store, ranking)
                   if item["occurrence_id"] == occurrence)
        self.assertEqual(row["route_state"], "policy_hold")
        self.assertIsNone(row["ranking"]["score"])
        self.assertTrue(row["duplicate_signals"])
        self.assertIn("known-issue/submission signals require review",
                      row["hold_reasons"])

    def test_root_cause_links_are_reviewable_not_silent_merges(self):
        count = propose_root_cause_links(self.store)
        self.assertGreaterEqual(count, 1)
        links = self.conn.execute(
            "SELECT relation, status, evidence_json FROM eg_root_cause_link"
        ).fetchall()
        self.assertTrue(links)
        self.assertTrue(all(link[1] == "proposed" for link in links))
        self.assertTrue(all(json.loads(link[2])["review_required"]
                            for link in links))
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM eg_candidate_occurrence").fetchone()[0], 2)
        groups = build_review_groups(self.store)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["state"], "needs_link_review")
        self.assertEqual(len(groups[0]["root_cause_ids"]), 2)
        self.assertFalse(groups[0]["merged"])
        link = self.conn.execute(
            "SELECT link_id FROM eg_root_cause_link LIMIT 1").fetchone()[0]
        self.store.review_root_cause_link(
            link, "accepted", "same shared component trace", "reviewer")
        self.assertEqual(self.conn.execute(
            "SELECT status FROM eg_root_cause_link WHERE link_id = ?",
            (link,)).fetchone()[0], "accepted")
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM eg_candidate_occurrence").fetchone()[0], 2)

    def test_generic_cross_plugin_handler_names_do_not_auto_group(self):
        connection = sqlite3.connect(":memory:")
        store = LifecycleStore(connection)
        for slug, sha in (("generic-one", "d" * 64),
                          ("generic-two", "e" * 64)):
            item = hypothesis(slug=slug, source_sha256=sha).to_dict()
            source = store.record_source({
                "slug": slug, "version": "1.0.0",
                "status": "downloaded", "sha256": sha})
            store.record_candidate(
                item, source_version_id=source["source_version_id"])
        self.assertEqual(propose_root_cause_links(store), 0)
        connection.close()

    def test_catalog_matches_are_exact_signals_not_duplicate_verdicts(self):
        item, occurrence = self.hypotheses[0]
        catalog = [{
            "signal_type": "patched_changelog",
            "external_ref": "vendor/changelog#1.0.0",
            "plugin_slug": item["plugin_slug"],
            "affected_versions": ["1.0.0"],
            "handler": item["entrypoint_id"],
            "source_path": item["source_path"],
            "sink_kind": item["sink_kind"],
        }]
        self.assertEqual(match_duplicate_catalog(self.store, catalog), 1)
        self.assertEqual(match_duplicate_catalog(self.store, catalog), 1)
        signal = self.conn.execute(
            "SELECT status, evidence_json FROM eg_duplicate_signal "
            "WHERE occurrence_id = ?", (occurrence,)).fetchone()
        self.assertEqual(signal[0], "unreviewed")
        self.assertEqual(json.loads(signal[1])["match_basis"],
                         "plugin_handler_sink_match")
        self.assertFalse(json.loads(signal[1])["automatic_duplicate_verdict"])

    def test_report_selection_is_per_plugin_and_never_packet_readiness(self):
        item, occurrence = self.hypotheses[0]
        root = item["root_cause_id"]
        self.store.record_report_selection(
            root, plugin_identity(item["plugin_slug"]), "selected",
            "lowest-risk affected plugin", "reviewer")
        row = next(item for item in build_queue(self.store)
                   if item["occurrence_id"] == occurrence)
        self.assertEqual(row["report_selection"]["selection"], "selected")
        self.assertFalse(row["verified"])

    def test_operator_actions_require_reasons_and_preserve_assignment(self):
        root = self.hypotheses[0][0]["root_cause_id"]
        self.store.record_review_action(root, "assign", "prove the lead",
                                        "reviewer", assignee="analyst")
        self.store.record_review_action(root, "snooze", "waiting on scope",
                                        "reviewer", snooze_until=
                                        "2027-01-02T00:00:00+00:00")
        row = self.conn.execute(
            "SELECT state, assignee, snooze_until FROM eg_review_queue "
            "WHERE root_cause_id = ?", (root,)).fetchone()
        self.assertEqual(tuple(row), (
            "snoozed", "analyst", "2027-01-02T00:00:00+00:00"))
        with self.assertRaises(ValueError):
            self.store.record_review_action(root, "reject", "", "reviewer")

    def test_cli_lists_and_records_human_actions(self):
        item, _ = self.hypotheses[0]
        root = item["root_cause_id"]
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "queue.sqlite3"
            connection = connect(str(db))
            store = LifecycleStore(connection)
            source = store.record_source({
                "slug": item["plugin_slug"], "version": "1.0.0",
                "status": "downloaded", "sha256": "a" * 64})
            store.record_candidate(
                item, source_version_id=source["source_version_id"])
            connection.close()
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["list", "--db", str(db)]), 0)
            self.assertEqual(json.loads(output.getvalue())["count"], 1)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([
                    "assign", "--db", str(db), "--root-cause", root,
                    "--assignee", "analyst", "--reason", "review lead"]), 0)
            connection = connect(str(db))
            state = connection.execute(
                "SELECT state, assignee FROM eg_review_queue "
                "WHERE root_cause_id = ?", (root,)).fetchone()
            self.assertEqual(tuple(state), ("assigned", "analyst"))
            connection.close()

    def test_variant_lead_needs_human_approval_before_scan_work(self):
        candidate, occurrence = self.hypotheses[0]
        source_id = candidate["source_version_id"]
        leads = mine_patch_variants([
            {"name": "admin_save", "operation": "save",
             "guards": ["capability"], "plugin": candidate["plugin_slug"],
             "target_plugin_version": "1.0.0"},
            {"name": "public_save", "operation": "save", "guards": [],
             "plugin": candidate["plugin_slug"],
             "target_plugin_version": "1.0.0",
             "source_occurrence_id": occurrence,
             "source_version_id": source_id},
        ])
        lead = next(item for item in leads
                    if item.get("source_occurrence_id") == occurrence)
        self.assertFalse(lead["verified"])
        self.assertEqual(ingest_variant_leads(self.store, [lead]), 1)
        row = next(item for item in build_queue(self.store)
                   if item["occurrence_id"] == occurrence)
        self.assertEqual(row["variant_leads"][0]["status"], "candidate")
        self.assertEqual(self.store.pending_work_count(), 2)

        status = self.store.review_variant_lead(
            lead["variant_id"], "accepted", "source checked manually",
            "reviewer")
        self.assertEqual(status, "approved_for_scan")
        self.assertEqual(self.store.pending_work_count(), 3)
        self.assertEqual(self.conn.execute(
            "SELECT status FROM eg_candidate_occurrence "
            "WHERE occurrence_id = ?", (occurrence,)).fetchone()[0],
            "candidate")


if __name__ == "__main__":
    unittest.main()