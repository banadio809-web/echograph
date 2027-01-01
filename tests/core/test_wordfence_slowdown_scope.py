"""Regression tests for the temporary Wordfence holiday scope."""

from __future__ import annotations

import unittest
from datetime import date
from pathlib import Path

from cog2_eligibility import evaluate_finding, load_policy_bundle


POLICY_DIR = Path(__file__).resolve().parents[2] / "policies"


def _manifest(installs: int = 1000) -> dict:
    return {
        "slug": "holiday-scope-fixture",
        "active_installs": installs,
        "last_updated": "2026-12-01",
        "is_wp_org_listed": False,
    }


def _finding(vuln_class: str, role: str = "unauth") -> dict:
    result = {
        "vuln_class": vuln_class,
        "attacker_role": role,
        "cvss": 9.8,
        # These are not holiday-window eligibility requirements.
        "near_default": False,
        "attack_complexity": "H",
    }
    if vuln_class.startswith("arbitrary_php_file_"):
        result["php_file_impact"] = True
    if vuln_class in {
        "authentication_bypass_to_admin", "privilege_escalation_to_admin"
    }:
        result["admin_target"] = True
    return result


class WordfenceSlowdownScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = load_policy_bundle(POLICY_DIR, as_of=date(2026, 12, 24))

    def test_all_seven_high_threat_labels_pass_at_1000(self) -> None:
        labels = (
            "rce",
            "arbitrary_php_file_upload",
            "arbitrary_php_file_read",
            "arbitrary_php_file_deletion",
            "arbitrary_options_update",
            "authentication_bypass_to_admin",
            "privilege_escalation_to_admin",
        )
        for label in labels:
            with self.subTest(label=label):
                decision = evaluate_finding(_manifest(), _finding(label), self.bundle)
                self.assertEqual(decision.decision, "ROUTE_WORDFENCE", decision.reasons)

    def test_999_installs_does_not_pass_wordfence(self) -> None:
        for label in ("rce", "arbitrary_options_update"):
            with self.subTest(label=label):
                decision = evaluate_finding(
                    _manifest(999), _finding(label), self.bundle
                )
                self.assertNotEqual(decision.decision, "ROUTE_WORDFENCE")

    def test_only_unauth_subscriber_and_customer_are_allowed(self) -> None:
        for role in ("unauth", "subscriber", "customer"):
            with self.subTest(role=role):
                decision = evaluate_finding(
                    _manifest(), _finding("rce", role), self.bundle
                )
                self.assertEqual(decision.decision, "ROUTE_WORDFENCE")
        for role in ("contributor", "author", "editor", "administrator"):
            with self.subTest(role=role):
                decision = evaluate_finding(
                    _manifest(), _finding("rce", role), self.bundle
                )
                self.assertNotEqual(decision.decision, "ROUTE_WORDFENCE")

    def test_normal_only_classes_never_route_to_wordfence_in_window(self) -> None:
        for label in ("sqli", "stored_xss", "reflected_xss", "csrf"):
            with self.subTest(label=label):
                decision = evaluate_finding(
                    _manifest(100_000), _finding(label), self.bundle
                )
                self.assertNotEqual(decision.decision, "ROUTE_WORDFENCE")

    def test_option_update_aliases_are_canonical(self) -> None:
        for label in ("arbitrary_option_update", "arbitrary_options_update"):
            with self.subTest(label=label):
                decision = evaluate_finding(
                    _manifest(), _finding(label), self.bundle
                )
                self.assertEqual(decision.decision, "ROUTE_WORDFENCE", decision.reasons)

    def test_manual_mode_override_selects_holiday_policy(self) -> None:
        from wp_audit_harness.pipeline import _apply_wordfence_decjan_override

        normal = load_policy_bundle(POLICY_DIR, as_of=date(2027, 1, 16))
        self.assertEqual(normal.wordfence_window_name, "wordfence-normal")
        forced = _apply_wordfence_decjan_override(normal, True)
        self.assertEqual(forced.wordfence_window_name, "wordfence-slowdown")
        self.assertEqual(
            forced.wordfence_active["install_floors"]["high_threat"][
                "min_active_installs"
            ],
            1000,
        )
        self.assertEqual(
            _apply_wordfence_decjan_override(normal, False),
            normal,
        )

    def test_php_and_admin_impact_evidence_is_required(self) -> None:
        for label in (
            "arbitrary_file_upload",
            "arbitrary_file_read",
            "arbitrary_file_deletion",
            "auth_bypass",
            "priv_esc",
        ):
            with self.subTest(label=label):
                decision = evaluate_finding(
                    _manifest(), _finding(label), self.bundle
                )
                self.assertNotEqual(decision.decision, "ROUTE_WORDFENCE")
                self.assertTrue(
                    any("WORDFENCE_IMPACT_EVIDENCE_REQUIRED" in reason
                        for reason in decision.reasons)
                )


if __name__ == "__main__":
    unittest.main()
