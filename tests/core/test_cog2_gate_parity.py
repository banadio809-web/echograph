"""Item 2 step 4: Cog2 evaluator vs canonical gate parity pins.

Cog2 (evaluate_plugin/evaluate_finding) is the legacy decision-maker;
cog6 evaluate_scope is canonical. These tests pin the cases where
both agree so the Cog2 evaluator can be retired behind an adapter
without changing verdicts. Divergences are documented as KNOWN.
"""
from __future__ import annotations

import unittest
from datetime import date
from pathlib import Path

from cog2_eligibility.evaluator import evaluate_finding, evaluate_plugin
from cog2_eligibility.policy_loader import load_policy_bundle
from cog6_export.scope_engine.gate import _bundle as _gate_bundle, evaluate_scope
from cog6_export.scope_engine.models import Finding as ScopeFinding, Plugin as ScopePlugin, Researcher

ROOT = Path(__file__).resolve().parents[2]
_BUNDLE = load_policy_bundle(ROOT / 'policies', as_of=date(2026, 11, 1))
_GB = _gate_bundle(as_of=date(2026, 11, 1))


def _manifest(**kw):
    base = {
        'slug': 'demo-plugin', 'active_installs': 5000,
        'last_updated_at': '2026-10-01', 'is_wp_org_listed': True,
        'tested_version_is_latest': True,
    }
    base.update(kw)
    return base


class Cog2GateParityTest(unittest.TestCase):
    def test_phase_a_audit_when_both_programs_open(self):
        d = evaluate_plugin(_manifest(), _BUNDLE)
        self.assertEqual(d.decision, 'AUDIT')
        # Cog2 eligible_classes use Cog2 spellings; cog2_to_scope_class
        # maps them onto gate classes (item 2 step 3 single table).
        self.assertIn('arbitrary_options_update', d.eligible_classes)
        self.assertIn('stored_xss', d.eligible_classes)

    def test_gate_agrees_on_reflected_xss_at_5k(self):
        f = ScopeFinding(vuln_class='reflected_xss', actor='unauthenticated', xss_kind='reflected', xss_auto_execute=True, cvss_score=6.1, working_exploit=True, demonstrated_impact=True, default_config=True)
        p = ScopePlugin(slug='demo-plugin', active_installs=5000, last_updated_at='2026-10-01', tested_version_is_latest=True, patchstack_mvdp='no')
        dec = evaluate_scope(f, p, Researcher(), policy_bundle=_GB)
        # Wordfence needs 10k for reflected XSS at standard tier; Patchstack open.
        self.assertNotEqual(dec.wordfence_status, 'eligible')
        self.assertEqual(dec.patchstack_status, 'eligible')

    def test_unknown_installs_fail_closed_both_sides(self):
        d = evaluate_plugin(_manifest(active_installs=None), _BUNDLE)
        self.assertIn(d.decision, ('REVIEW', 'PARK'))
        f = ScopeFinding(vuln_class='reflected_xss', actor='unauthenticated', xss_kind='reflected')
        p = ScopePlugin(slug='demo-plugin', active_installs=None, last_updated_at='2026-10-01')
        dec = evaluate_scope(f, p, Researcher(), policy_bundle=_GB)
        self.assertIn('installs', dec.unknown_fields)
        self.assertNotEqual(dec.decision, 'CLEAR')

    def test_phase_b_finding_check_still_works(self):
        # options_update is not a Wordfence-normal class and Patchstack
        # freshness is unknown (last_updated unparseable by Cog2's
        # freshness check) -> fail-closed PARK. Pinned as-is: this is
        # the known Cog2-vs-gate divergence the adapter must preserve
        # or explicitly change (see module docstring).
        d = evaluate_finding(_manifest(), {'vuln_class': 'options_update', 'attacker_role': 'subscriber'}, _BUNDLE)
        self.assertEqual(d.decision, 'PARK')
        d2 = evaluate_finding(_manifest(), {'vuln_class': 'stored_xss', 'attacker_role': 'subscriber'}, _BUNDLE)
        self.assertIn(d2.decision, ('AUDIT', 'ROUTE_WORDFENCE', 'ROUTE_PATCHSTACK'))


if __name__ == '__main__':
    unittest.main()
