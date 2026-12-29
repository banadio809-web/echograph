"""Policy regression tests ported from APEX eligibility (2026-12-19).

Ground truth: work/scope-wordfence-patchstack-2026-12-19.md.
"""
import json
import shutil
import tempfile
import unittest
from datetime import date
from pathlib import Path

from cog2_eligibility import (
    evaluate_finding, load_policy_bundle, revalidate_report_routing,
    routing_matrix)

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = REPO_ROOT / "policies"


def manifest(slug="acme", installs=3000, listed=True, updated="2026-11-01", **kw):
    d = {"slug": slug, "version": "1.0", "active_installs": installs,
         "last_updated": updated, "is_wp_org_listed": listed}
    d.update(kw)
    return d


def finding(cls, role="unauth", cvss=7.0, **kw):
    d = {"vuln_class": cls, "attacker_role": role, "cvss": cvss,
         "attack_complexity": "L", "near_default": True}
    d.update(kw)
    return d


class TestPolicyRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.pdir = Path(self.tmp.name) / "policies"
        shutil.copytree(POLICY_DIR, self.pdir)

    def tearDown(self):
        self.tmp.cleanup()

    def bundle(self, as_of=date(2026, 12, 19)):
        return load_policy_bundle(self.pdir, as_of=as_of)

    def test_sms_alert_parks_wordfence_slowdown_passes_mvdp(self):
        # sms-alert 4.0.5, 3,000 installs, unauth stored XSS, mVDP $250.
        # Live mvdp-index.json shipped in policies/ lists sms-alert.
        b = self.bundle()
        dec = evaluate_finding(
            manifest("sms-alert", 3000),
            finding("stored_xss", "unauth", 6.1, near_default=False), b)
        self.assertEqual(dec.mvdp_status, "LISTED")
        self.assertEqual(dec.decision, "ROUTE_PATCHSTACK")
        self.assertTrue(any("MVDP" in r for r in dec.reasons))
        # Without mVDP listing it must not route Wordfence in slow-down.
        (self.pdir / "mvdp-index.json").write_text(json.dumps(
            {"updated_at": "2026-12-19T00:00:00Z", "slugs": []}))
        dec2 = evaluate_finding(
            manifest("sms-alert", 3000),
            finding("stored_xss", "unauth", 6.1, near_default=False),
            self.bundle())
        self.assertNotEqual(dec2.decision, "ROUTE_WORDFENCE")

    def test_sqli_not_wordfence_high_threat(self):
        b = self.bundle()  # slow-down window
        dec = evaluate_finding(manifest(installs=3000),
                               finding("sqli", cvss=9.8), b)
        self.assertNotEqual(dec.decision, "ROUTE_WORDFENCE")
        # Normal window: SQLi is Common/Dangerous 500+, not 25+.
        bn = self.bundle(date(2027, 2, 1))
        dec_small = evaluate_finding(manifest(installs=100),
                                     finding("sqli", cvss=9.8), bn)
        self.assertNotEqual(dec_small.decision, "ROUTE_WORDFENCE")
        dec_500 = evaluate_finding(manifest(installs=600),
                                   finding("sqli", cvss=9.8), bn)
        self.assertEqual(dec_500.decision, "ROUTE_WORDFENCE")

    def test_reflected_xss_ssrf_idor_out_at_wordfence(self):
        bn = self.bundle(date(2027, 2, 1))
        for cls in ("reflected_xss", "ssrf", "idor",
                    "missing_auth_state_change", "arbitrary_shortcode_execution",
                    "lfi"):
            dec = evaluate_finding(manifest(installs=3000),
                                   finding(cls, cvss=8.0), bn)
            self.assertNotEqual(dec.decision, "ROUTE_WORDFENCE", cls)

    def test_lfi_all_other_only_at_50k(self):
        bn = self.bundle(date(2027, 2, 1))
        dec = evaluate_finding(manifest(installs=60000),
                               finding("lfi", cvss=7.5), bn)
        self.assertEqual(dec.decision, "ROUTE_WORDFENCE")

    def test_wp_org_band_and_premium(self):
        bn = self.bundle(date(2027, 2, 1))
        # 30 installs high-threat, not WP.org listed -> no WF.
        dec = evaluate_finding(manifest(installs=30, listed=False),
                               finding("rce", cvss=9.8), bn)
        self.assertNotEqual(dec.decision, "ROUTE_WORDFENCE")
        # 5,000 installs, not listed -> WF ok (band only below 1,000).
        dec2 = evaluate_finding(manifest(installs=5000, listed=False),
                                finding("rce", cvss=9.8), bn)
        self.assertEqual(dec2.decision, "ROUTE_WORDFENCE")
        # Premium below 1,000 excluded even if listed.
        dec3 = evaluate_finding(
            manifest(installs=500, listed=True, is_premium=True),
            finding("rce", cvss=9.8), bn)
        self.assertNotEqual(dec3.decision, "ROUTE_WORDFENCE")

    def test_patchstack_conditionals(self):
        b = self.bundle()
        # Reflected XSS click-required (runs_on_open False) parks.
        dec = evaluate_finding(manifest(installs=5000),
                               finding("reflected_xss", cvss=6.0,
                                       xss_runs_on_open=False), b)
        self.assertEqual(dec.decision, "PARK")
        dec_ok = evaluate_finding(manifest(installs=5000),
                                  finding("reflected_xss", cvss=6.0,
                                          xss_runs_on_open=True), b)
        self.assertEqual(dec_ok.decision, "ROUTE_PATCHSTACK")
        # Blind SSRF / generic SSRF / missing-auth rejected.
        for cls in ("blind_ssrf", "ssrf", "missing_auth_state_change"):
            dec = evaluate_finding(manifest(installs=5000),
                                   finding(cls, cvss=8.0), b)
            self.assertEqual(dec.decision, "PARK", cls)
        # IDOR needs significance flag.
        dec = evaluate_finding(manifest(installs=5000),
                               finding("idor", "subscriber", 6.0), b)
        self.assertEqual(dec.decision, "PARK")
        dec = evaluate_finding(manifest(installs=5000),
                               finding("idor", "subscriber", 6.0,
                                       idor_significant=True), b)
        self.assertEqual(dec.decision, "ROUTE_PATCHSTACK")
        # Shortcode Contributor parks even though class accepted.
        dec = evaluate_finding(manifest(installs=5000),
                               finding("arbitrary_shortcode_execution",
                                       "contributor", 7.0), b)
        self.assertEqual(dec.decision, "PARK")

    def test_live_mvdp_index(self):
        idx = json.loads((POLICY_DIR / "mvdp-index.json").read_text())
        self.assertGreater(len(idx["slugs"]), 1000)
        self.assertIn("sms-alert", idx["slugs"])
        self.assertIn("elementor", idx["slugs"])

    def test_routing_matrix_exposes_active_versioned_rules(self):
        bundle = self.bundle()
        matrix = routing_matrix(bundle)
        self.assertEqual(matrix["policy_version"], bundle.policy_version)
        self.assertEqual(matrix["active_wordfence_window"],
                         "wordfence-slowdown")
        self.assertEqual(
            matrix["routing_authority"],
            "Cog 2 evaluator; research ranking is separate")
        self.assertTrue(any(
            route["decision"] == "ROUTE_WORDFENCE"
            and "class_tiers" in route for route in matrix["routes"]))

    def test_report_revalidation_checks_source_policy_and_route_without_readiness(self):
        bundle = self.bundle()
        plugin = manifest(installs=6000)
        issue = finding("sqli", cvss=9.8)
        previous = evaluate_finding(plugin, issue, bundle)
        current = revalidate_report_routing(
            previous, plugin, issue, bundle, "a" * 64, "a" * 64)
        self.assertTrue(current.routing_current)
        self.assertTrue(current.source_current)
        self.assertTrue(current.policy_current)
        self.assertTrue(current.decision_unchanged)
        self.assertFalse(current.to_dict()["report_ready"])

        changed_source = revalidate_report_routing(
            previous, plugin, issue, bundle, "a" * 64, "b" * 64)
        self.assertFalse(changed_source.routing_current)
        self.assertIn("SOURCE_CHANGED", changed_source.reasons[0])

        policies = json.loads(
            (self.pdir / "wordfence-normal.json").read_text(encoding="utf-8"))
        policies["version"] = str(policies.get("version", "unknown")) + "-next"
        (self.pdir / "wordfence-normal.json").write_text(
            json.dumps(policies), encoding="utf-8")
        changed_bundle = self.bundle()
        changed_policy = revalidate_report_routing(
            previous, plugin, issue, changed_bundle, "a" * 64, "a" * 64)
        self.assertFalse(changed_policy.policy_current)
        self.assertFalse(changed_policy.routing_current)


if __name__ == "__main__":
    unittest.main()


class TestScannerEligibilityVocabulary(unittest.TestCase):
    def test_builtin_scanner_matches_policy_classes(self):
        from cog4_gates.engines.builtin_scanner import scan_workspace_builtin
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "a.php").write_text(
                "<?php echo $_GET['x']; $wpdb->query($q); update_option('k',$v);")
            cands = scan_workspace_builtin(
                ws, eligible_classes={"stored_xss", "sqli", "arbitrary_option_update"})
            self.assertEqual({c.class_id for c in cands},
                             {"xss", "sql_injection", "arbitrary_options_update"})
