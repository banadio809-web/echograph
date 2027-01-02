"""Scope-routing wiring for Cog 6: advisory decision + ledger lock."""

from __future__ import annotations

import tempfile
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace

from cog6_export.scope_routing import evaluate_scope_routing
from cog6_export.scope_engine import Ledger, RouteDecision


def _finding(**overrides):
    base = dict(
        plugin_slug="example",
        missing_control="missing_authorization",
        auth_context="Unauthenticated",
        sink_type="echo",
        cwe_candidate="CWE-79",
        vulnerability_type="REFLECTED_XSS",
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _manifest(evidence=None):
    raw = {"scope_evidence": evidence} if evidence else {}
    return SimpleNamespace(raw=raw)


def _eligibility():
    return SimpleNamespace(raw={})


FULL_EVIDENCE = {
    "plugin": {
        "active_installs": 5000,
        "last_updated_at": "2026-11-01",
        "patchstack_mvdp": "no",
        "tested_version_is_latest": True,
    },
    "finding": {
        "xss_auto_execute": True,
        "cvss_score": 6.1,
        "known_duplicate": "no",
        "working_exploit": True,
        "demonstrated_impact": True,
        "default_config": True,
    },
}


class TestScopeRoutingAdapter(unittest.TestCase):
    def test_reflected_xss_small_plugin_routes_patchstack(self) -> None:
        result = evaluate_scope_routing(
            _finding(), _manifest(FULL_EVIDENCE), _eligibility()
        )
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(result["decision"]["route_to"], "patchstack")
        self.assertIn("wordfence", result["decision"]["do_not_submit_to"])
        self.assertEqual(result["blocked_programs"], [])

    def test_missing_evidence_does_not_fabricate_eligibility(self) -> None:
        result = evaluate_scope_routing(_finding(), _manifest(), _eligibility())
        self.assertEqual(result["status"], "evaluated")
        self.assertNotEqual(result["wordfence"]["status"], "eligible")
        self.assertIn(result["decision"]["route_to"], {"hold", "none", "patchstack"})


    def test_wordfence_holiday_window_is_applied_to_packet_routing(self) -> None:
        def route_finding(vulnerability_type, installs=5000, finding_evidence=None, as_of=None):
            evidence = {
                "plugin": {
                    "active_installs": installs,
                    "last_updated_at": "2026-12-01",
                    "patchstack_mvdp": "no",
                },
                "finding": finding_evidence or {},
            }
            return evaluate_scope_routing(
                _finding(vulnerability_type=vulnerability_type),
                _manifest(evidence),
                _eligibility(),
                as_of=as_of,
            )

        rce = route_finding("RCE", installs=999)
        self.assertEqual(rce["wordfence_window"], "slowdown")
        self.assertEqual(rce["wordfence"]["status"], "ineligible")
        rce_eligible = route_finding("RCE", installs=1000)
        self.assertEqual(rce_eligible["wordfence"]["status"], "eligible")

        xss = route_finding("Stored XSS", installs=100000)
        self.assertEqual(xss["wordfence"]["status"], "ineligible")

        upload_unknown = route_finding("Arbitrary File Upload")
        self.assertEqual(upload_unknown["wordfence"]["status"], "ineligible")
        upload_proven = route_finding(
            "Arbitrary File Upload", finding_evidence={"php_file_impact": True}
        )
        self.assertEqual(upload_proven["wordfence"]["status"], "eligible")

        auth_unknown = route_finding("Authentication Bypass to Admin")
        self.assertEqual(auth_unknown["wordfence"]["status"], "ineligible")
        auth_proven = route_finding(
            "Authentication Bypass to Admin",
            finding_evidence={"admin_target": True},
        )
        self.assertEqual(auth_proven["wordfence"]["status"], "eligible")

        normal = route_finding("RCE", installs=500, as_of=date(2027, 1, 16))
        self.assertEqual(normal["wordfence_window"], "standard")
        self.assertEqual(normal["wordfence"]["status"], "eligible")

    def test_ledger_lock_blocks_other_program(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "scope-ledger.jsonl"
            first = evaluate_scope_routing(
                _finding(), _manifest(FULL_EVIDENCE), _eligibility(),
                ledger_path=ledger_path,
            )
            Ledger(ledger_path).lock(
                first["fingerprint"],
                RouteDecision("patchstack", "patchstack_only"),
            )
            second = evaluate_scope_routing(
                _finding(), _manifest(FULL_EVIDENCE), _eligibility(),
                ledger_path=ledger_path,
            )
            self.assertEqual(second["blocked_programs"], ["wordfence"])
            self.assertEqual(second["decision"]["route_basis"], "ledger_lock")


if __name__ == "__main__":
    unittest.main()
