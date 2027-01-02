"""Critique integration: decision (§9), prover (§10), lifecycle (§11),
coverage (§10.3), feedback (§12) — report regressions."""
from __future__ import annotations
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.decision import (
    InMemoryKnownIndex, collapse_root_causes, known_check, route_group,
    ScopeRule, score_group,
)
from wp_audit_harness.echograph.recipe import (
    extract_recipe, judge, advance_step, oracle_for_class,
)
from wp_audit_harness.echograph.lifecycle import (
    stable_candidate_id, FetcherStore, FetcherRecord, reconcile_denominators,
)
from wp_audit_harness.echograph.coverage import attribute_events, classify_failure
from wp_audit_harness.echograph.feedback import TriageLabel, precision_by, calibration
from wp_audit_harness.variant_miner import (
    extract_patch_pattern, variant_groups_for_guards,
    echograph_evidence_merge as evidence_merge,
)


def row(fid, slug="demo", entry="wp_ajax_save", sink="update_option", actor="subscriber", **kw):
    d = {"finding_id": fid, "plugin_slug": slug, "file_path": "includes/settings.php",
         "entrypoint": entry, "missing_control": "capability", "sink_type": sink,
         "auth_context": actor, "actor": actor, "version": "1.0",
         "triage_mode": "mock", "reachability_evaluated": False, **kw}
    return d


class DecisionTests(unittest.TestCase):
    def test_collapse_by_root_cause_not_line(self):
        rows = [row("a", ), row("b"), row("c", sink="get_option")]
        groups = collapse_root_causes(rows)
        by_sink = {tuple(g.key)[3]: g for g in groups}
        self.assertEqual(by_sink["update-option"].finding_ids, ["a", "b"])

    def test_library_correlation_across_plugins(self):
        r1 = row("a", slug="google-apps-login", entry="unknown")
        r2 = row("b", slug="google-sitemap-plugin", entry="unknown")
        # same bundled file name -> same component fingerprint
        for r in (r1, r2):
            r["file_path"] = "lib/google/client.php"
        groups = collapse_root_causes([r1, r2])
        fps = {g.component_fingerprint for g in groups}
        self.assertEqual(len(fps), 1)

    def test_known_check_states(self):
        g = collapse_root_causes([row("a")])[0]
        idx = InMemoryKnownIndex([{"slug": "demo", "vuln_class": "*", "id": "CVE-1", "fixed_in": "1.1"}])
        self.assertEqual(known_check(g, row("a"), idx).status, "fixed")
        self.assertEqual(known_check(g, row("a"), None).status, "unrun")

    def test_routing_fail_closed_on_unknown(self):
        rules = [ScopeRule("wordfence", 1000, None, "subscriber"),
                 ScopeRule("patchstack", 1000, None, "subscriber")]
        self.assertEqual(route_group("options_update", "subscriber", 5000, rules), "both")
        self.assertEqual(route_group("options_update", "unknown", 5000, rules), "unknown")
        self.assertEqual(route_group("options_update", "subscriber", None, rules), "unknown")

    def test_ev_mock_capped(self):
        f = row("a")
        g = collapse_root_causes([f])[0]
        ev = score_group(g, f, installs=5000, known_status="clear", routing="both",
                         payout_table={"*": 1000.0})
        self.assertLessEqual(ev.p_real, 0.15)
        self.assertGreater(ev.ev_usd, 0)


class ProverTests(unittest.TestCase):
    def test_recipe_extraction(self):
        f = row("a", **{"code_slice": "$x = $_POST['v']; check_ajax_referer('act');"})
        r = extract_recipe(f)
        names = {p["name"] for p in r.params}
        self.assertIn("v", names)
        self.assertEqual(r.oracle, "state")
        self.assertTrue(r.endpoint)

    def test_judge_requires_both_controls(self):
        self.assertEqual(judge("html", {"oracle_states": ["tag_breakout"]},
                               {"oracle_states": ["escaped"]}).verdict, "CONFIRMED")
        self.assertEqual(judge("html", {"oracle_states": ["text_node"]},
                               {"oracle_states": ["escaped"]}).verdict, "REFUTED")
        self.assertEqual(judge("state", {"changed": True}, {"changed": True}).verdict, "INCONCLUSIVE")
        self.assertEqual(judge("state", {"changed": True}, {"changed": False},
                               exposure_only=True).verdict, "EXPOSURE_ONLY")

    def test_no_silent_skips(self):
        with self.assertRaises(ValueError):
            advance_step([], "proven")
        self.assertEqual(advance_step(["grouped"], "ev_ranked"), ["grouped", "ev_ranked"])

    def test_oracle_map(self):
        self.assertEqual(oracle_for_class("sqli"), "sql")
        self.assertEqual(oracle_for_class("nonsense"), "state")


class LifecycleTests(unittest.TestCase):
    def test_stable_id_survives_line_drift(self):
        a = row("a")
        b = row("other-id")
        a["line_start"] = 10
        b["line_start"] = 99
        self.assertEqual(stable_candidate_id(a), stable_candidate_id(b))

    def test_fetcher_requeue_only_on_change(self):
        with tempfile.TemporaryDirectory() as t:
            s = FetcherStore(Path(t) / "f.db")
            s.upsert(FetcherRecord("demo", "1.0", "abc", 5000, "2026-01-01", scan_state="scanned"))
            self.assertFalse(s.needs_scan("demo", "1.0", "abc"))
            self.assertTrue(s.needs_scan("demo", "1.1", "abc"))
            s.close()

    def test_reconcile_denominators(self):
        d = reconcile_denominators({"a", "b"}, {"b", "c"})
        self.assertFalse(d["reconciled"])
        self.assertEqual(d["only_in_candidates"], ["a"])


class CoverageFeedbackVariantTests(unittest.TestCase):
    def test_baseline_attribution(self):
        base = [{"kind": "nonce", "path": "/a"}]
        tgt = [{"kind": "nonce", "path": "/a"}, {"kind": "ajax", "path": "/b"}]
        self.assertEqual(attribute_events(base, tgt), [{"kind": "ajax", "path": "/b"}])

    def test_failure_taxonomy(self):
        # Canonical EchoSpider/pipeline taxonomy (see coverage.py docstring);
        # legacy names remain available via canonical_failure().
        self.assertEqual(classify_failure(crashed=True), "worker_failed")
        self.assertEqual(classify_failure(timed_out=True), "resource_limit")
        self.assertEqual(classify_failure("Fatal error: Class 'X' not found"), "activation_fatal")

    def test_precision_and_calibration(self):
        labels = [TriageLabel("c1", "real", detector="d1", vuln_class="sqli"),
                  TriageLabel("c2", "gated_by_capability", detector="d1", vuln_class="sqli")]
        p = precision_by(labels)
        self.assertEqual(p["overall"]["precision"], 0.5)
        self.assertEqual(p["by_detector"]["d1"]["precision"], 0.5)
        cal = calibration(labels, {"c1": 0.9, "c2": 0.1})
        self.assertEqual(cal["0.9"]["observed_real_rate"], 1.0)

    def test_patch_variant_mining(self):
        pat = extract_patch_pattern("update_option(x)", "update_option(x); wp_verify_nonce(n)", slug="demo")
        self.assertIn("nonce", pat.added_guards)
        f1 = row("a")
        f2 = row("b", entry="wp_ajax_other")
        groups = variant_groups_for_guards(
            [(f1, "update_option(x)"), (f2, "wp_verify_nonce(n); update_option(x)")],
            pat,
        )
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["finding_ids"], ["a"])

    def test_evidence_merge_no_silent_drop(self):
        merged = evidence_merge([
            {"candidate_id": "c1", "source": "static"},
            {"candidate_id": "c1", "source": "lab", "vuln_class": "sqli"},
        ])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["_sources"], ["static", "lab"])


if __name__ == "__main__":
    unittest.main()
