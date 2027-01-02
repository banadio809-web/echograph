import json
import tempfile
import unittest
from pathlib import Path
from wp_audit_harness.echograph.feedback import TriageLabel
from wp_audit_harness.echograph.models import Hypothesis
from wp_audit_harness.echograph.outcome_feedback import (
    benchmark_records_from_labels, calibrated_reliability, detector_calibration,
    evaluate_feedback_loop, join_outcomes_to_queue, labels_from_artifacts,
    record_program_outcome, verdict_to_triage_label)
from wp_audit_harness.echograph.store import LifecycleStore, connect

def _store(tmp):
    store = LifecycleStore(connect(str(Path(tmp)/"t.db")))
    src = store.record_source({"slug":"Acme-Plugin","version":"1.0.0","status":"downloaded","sha256":"a"*64})
    hyp = Hypothesis(
        hypothesis_id="H-acme-save",
        plugin_slug="Acme-Plugin",
        plugin_version="1.0.0",
        source_sha256="a" * 64,
        vuln_class="unauthorized_state_write",
        entrypoint_kind="ajax",
        entrypoint_id="wp_ajax_nopriv_acme_save",
        source_path="includes/save.php",
        actor="anonymous",
        sink_kind="option",
        sink_site="includes/save.php:42",
        context="option_write",
    )
    occ = store.record_candidate(hyp, source_version_id=src["source_version_id"])
    return store, occ, hyp

def _labels(n, real=0, detector="det"):
    return [
        TriageLabel(
            candidate_id=f"c{i}",
            triage="real" if i < real else "fp_pattern",
            detector=detector,
        )
        for i in range(n)
    ]

class TestVerdictMapping(unittest.TestCase):
    def test_confirmed_real_inconclusive_none_refuted_not_real(self):
        self.assertEqual(
            verdict_to_triage_label(
                {"verdict":"confirmed_candidate","hypothesis_id":"H1"}, detector="d"
            ).triage,
            "real",
        )
        self.assertIsNone(verdict_to_triage_label({"verdict":"inconclusive","hypothesis_id":"H1"}))
        self.assertIsNone(verdict_to_triage_label({}))
        lab = verdict_to_triage_label(
            {
                "verdict":"refuted_candidate",
                "hypothesis_id":"H1",
                "vuln_class":"sqli",
                "actor":"subscriber",
            }
        )
        self.assertIn(
            lab.triage,
            (
                "fp_pattern",
                "gated_by_capability",
                "gated_by_nonce",
                "gated_by_signature",
                "known",
                "duplicate",
                "out_of_scope",
                "needs_auth",
                "unresolved",
            ),
        )
        self.assertNotEqual(lab.triage, "real")
        self.assertEqual(lab.vuln_class, "sqli")
        self.assertEqual(lab.privilege, "subscriber")

class TestOutcome(unittest.TestCase):
    def test_unknown_rejected(self):
        with self.assertRaises(ValueError):
            record_program_outcome(object(), "occ", "bogus")

    def test_record_and_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, occ, _ = _store(tmp)
            r1 = record_program_outcome(store, occ, "accepted", payout_usd=500.0, program="patchstack")
            self.assertFalse(r1["duplicate"])
            self.assertEqual(r1["outcome"], "accepted")
            r2 = record_program_outcome(store, occ, "accepted", payout_usd=500.0, program="patchstack")
            self.assertTrue(r2["duplicate"])
            rows = store.conn.execute("SELECT COUNT(*) FROM eg_queue_score WHERE occurrence_id=?", (occ,)).fetchone()[0]
            self.assertGreaterEqual(rows, 1)
            store.conn.close()

class TestCalibrationThreshold(unittest.TestCase):
    def test_29_uncalibrated_30_calibrated(self):
        self.assertIsNone(calibrated_reliability(_labels(29, real=29), "det"))
        self.assertFalse(detector_calibration(_labels(29, real=29))["per_detector"]["det"]["calibrated"])
        labs = _labels(30, real=15)
        self.assertTrue(detector_calibration(labs)["per_detector"]["det"]["calibrated"])
        self.assertEqual(calibrated_reliability(labs, "det"), 0.5)

class TestJoinIdempotent(unittest.TestCase):
    def test_join_twice_second_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, occ, _ = _store(tmp)
            out = [{"occurrence_id": occ, "outcome": "payout", "payout_usd": 250.0, "program": "wordfence"}]
            j1 = join_outcomes_to_queue(store, out)
            j2 = join_outcomes_to_queue(store, out)
            self.assertEqual(j1["joined"], 1)
            self.assertEqual(j2["joined"], 0)
            self.assertEqual(j2["skipped"], 1)
            store.conn.close()

class TestBenchmarkAndLoop(unittest.TestCase):
    def test_pending_skipped(self):
        labs = [TriageLabel(candidate_id="c1", triage="real", outcome="pending", vuln_class="sqli"),
                TriageLabel(candidate_id="c2", triage="real", outcome="accepted", vuln_class="sqli"),
                TriageLabel(candidate_id="c3", triage="fp_pattern", outcome="rejected", vuln_class="sqli")]
        recs = benchmark_records_from_labels(labs)
        self.assertEqual(len(recs), 2)
        self.assertEqual({r.truth for r in recs}, {"positive","negative"})

    def test_empty_insufficient(self):
        self.assertEqual(evaluate_feedback_loop([])["status"], "insufficient_data")

class TestArtifactsRoundTrip(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"v.jsonl"
            p.write_text("\n".join(json.dumps(x) for x in [
                {"verdict":"confirmed_candidate","hypothesis_id":"H1","vuln_class":"sqli"},
                {"verdict":"inconclusive","hypothesis_id":"H2"},
                {"verdict":"refuted_candidate","hypothesis_id":"H3"}])+"\n", encoding="utf-8")
            labs = labels_from_artifacts([p])
            self.assertEqual(len(labs), 2)
            self.assertEqual(labs[0].triage, "real")
            self.assertNotEqual(labs[1].triage, "real")

if __name__ == "__main__":
    unittest.main()