"""Scope-routing wiring for Cog 6: advisory decision + ledger lock."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cog6_export.scope_routing import evaluate_scope_routing
from scope import Ledger, RouteDecision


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
