"""Targeted adapter-contract tests for the Cog2 -> Cog5/Cog6 handoff.

Guards the two failure modes called out in the adapter review:

1. Cog 2 ownership routes (ROUTE_HACKERONE, ROUTE_OWN_PROGRAM) must not
   be silently converted to an empty program list / out-of-scope in the
   Cog6 adapter, and Cog5's real merge must not PARK them.
2. Mock triage must stay isolated from real findings: mock rows are
   partitioned into the review queue and never reach Cog6 packets.
"""

from __future__ import annotations

import unittest

from cog5_agent.eligibility_merge import merge_eligibility
from cog5_agent.pattern_adapter import DeterministicMockAdapter
from cog5_agent.real_adapter import RealTriageAdapter
from cog5_agent.reachability import trace_reachability
from cog6_export.models import EligibilityDecision
from wp_audit_harness.pipeline_adapters import adapt_eligibility_for_cog6
from wp_audit_harness.pipeline_cog7_hooks import split_mock_survivors, stamp_survivor_provenance


def _decision(
    decision: str,
    *,
    eligible_classes: tuple[str, ...] = ("options_update",),
    max_attacker_role: str = "SUBSCRIBER",
    phase: str = "PHASE_A",
) -> dict:
    return {
        "schema_version": "1.0.0",
        "phase": phase,
        "decision": decision,
        "eligible_classes": list(eligible_classes),
        "max_attacker_role": max_attacker_role,
        "install_risk_flag": "NONE",
        "policy_version": "test-policy",
        "mvdp_status": "UNLISTED",
        "reasons": ["test reason"],
    }


def _slice(*segments: tuple[str, str, list[tuple[int, str]]]) -> dict:
    return {
        "segments": [
            {
                "role": role,
                "file": file,
                "code": "\n".join(f"{n}| {code}" for n, code in lines),
            }
            for role, file, lines in segments
        ]
    }


def _summary(entry: str, vuln: str = "options_update", auth: str = "subscriber") -> dict:
    return {
        "path_id": "p_abc123",
        "entry_point": entry,
        "auth_context": auth,
        "sink_symbol": "update_option",
        "vuln_class": vuln,
        "annotations": {},
    }


def _clear_checker():
    from cog5_agent.dedupe import (
        DedupeChecker,
        GitHubIssuesSource,
        OSVSource,
        WordfenceFeedCacheSource,
    )

    return DedupeChecker(
        sources=[
            WordfenceFeedCacheSource(entries=[]),
            OSVSource(entries=[]),
            GitHubIssuesSource(entries=[]),
        ]
    )


class TestAdaptEligibilityForCog6(unittest.TestCase):
    def test_ownership_routes_map_to_their_programs_and_explicit_in_scope(self) -> None:
        hackerone = adapt_eligibility_for_cog6(
            _decision("ROUTE_HACKERONE", eligible_classes=(), max_attacker_role="NONE")
        )
        self.assertEqual(hackerone["eligible_programs"], ["automattic_hackerone"])
        self.assertTrue(hackerone["in_scope_flag"])
        self.assertEqual(hackerone["exclusion_reason"], "")

        own_program = adapt_eligibility_for_cog6(
            _decision("ROUTE_OWN_PROGRAM", eligible_classes=(), max_attacker_role="NONE")
        )
        self.assertEqual(own_program["eligible_programs"], ["own_public_bounty"])
        self.assertTrue(own_program["in_scope_flag"])
        self.assertEqual(own_program["exclusion_reason"], "")

    def test_adapted_ownership_routes_are_valid_at_the_cog6_model_boundary(self) -> None:
        for decision, expected in (
            ("ROUTE_HACKERONE", ("automattic_hackerone",)),
            ("ROUTE_OWN_PROGRAM", ("own_public_bounty",)),
        ):
            with self.subTest(decision=decision):
                adapted = adapt_eligibility_for_cog6(
                    _decision(decision, eligible_classes=(), max_attacker_role="NONE")
                )
                model = EligibilityDecision.from_dict(adapted)
                self.assertTrue(model.in_scope_flag)
                self.assertEqual(model.eligible_programs, expected)

    def test_wordfence_and_patchstack_routes_are_unchanged(self) -> None:
        for decision, expected in (
            ("AUDIT", ("wordfence", "patchstack")),
            ("ROUTE_WORDFENCE", ("wordfence",)),
            ("ROUTE_PATCHSTACK", ("patchstack",)),
        ):
            with self.subTest(decision=decision):
                adapted = adapt_eligibility_for_cog6(
                    _decision(decision, phase="PHASE_A")
                )
                self.assertEqual(tuple(adapted["eligible_programs"]), expected)
                self.assertTrue(adapted["in_scope_flag"])
                self.assertEqual(adapted["exclusion_reason"], "")

    def test_park_and_review_remain_explicit_out_of_scope(self) -> None:
        park = adapt_eligibility_for_cog6(_decision("PARK"))
        self.assertEqual(park["eligible_programs"], [])
        self.assertFalse(park["in_scope_flag"])
        self.assertIn("test reason", park["exclusion_reason"])

        review = adapt_eligibility_for_cog6(_decision("REVIEW"))
        self.assertEqual(review["eligible_programs"], [])
        self.assertFalse(review["in_scope_flag"])
        self.assertIn("test reason", review["exclusion_reason"])

    def test_stale_program_fields_in_input_cannot_override_the_route(self) -> None:
        payload = _decision("ROUTE_HACKERONE", eligible_classes=(), max_attacker_role="NONE")
        payload["eligible_programs"] = ["wordfence"]
        payload["in_scope_flag"] = False
        payload["exclusion_reason"] = "stale"
        adapted = adapt_eligibility_for_cog6(payload)
        self.assertEqual(adapted["eligible_programs"], ["automattic_hackerone"])
        self.assertTrue(adapted["in_scope_flag"])
        self.assertEqual(adapted["exclusion_reason"], "")


class TestMergeEligibilityOwnershipRoutes(unittest.TestCase):
    def _reach(self, cap: str | None = None):
        lines = [(10, "add_action('wp_ajax_save', 'save');")]
        if cap:
            lines.append((12, f"if (!current_user_can('{cap}')) {{ wp_die(); }}"))
        return trace_reachability(
            _summary("wp_ajax_save"),
            _slice(
                ("entry_callback", "a.php", lines),
                ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")]),
            ),
        )

    def test_phase_a_ownership_routes_survive_with_their_programs(self) -> None:
        # Phase A ownership decisions carry no per-finding eligible classes
        # and max_attacker_role="NONE" (a sentinel, not a WordPress role).
        for decision, expected in (
            ("ROUTE_HACKERONE", ("automattic_hackerone",)),
            ("ROUTE_OWN_PROGRAM", ("own_public_bounty",)),
        ):
            with self.subTest(decision=decision):
                merged = merge_eligibility(
                    eligibility=_decision(
                        decision, eligible_classes=(), max_attacker_role="NONE"
                    ),
                    reachability=self._reach(),
                    vuln_class="options_update",
                    dedupe_status="CLEAR",
                )
                self.assertEqual(merged.disposition, "SURVIVOR")
                self.assertEqual(merged.programs, expected)

    def test_phase_b_ownership_routes_survive_with_their_programs(self) -> None:
        for decision, expected in (
            ("ROUTE_HACKERONE", ("automattic_hackerone",)),
            ("ROUTE_OWN_PROGRAM", ("own_public_bounty",)),
        ):
            with self.subTest(decision=decision):
                merged = merge_eligibility(
                    eligibility=_decision(
                        decision,
                        eligible_classes=("options_update",),
                        max_attacker_role="SUBSCRIBER",
                        phase="PHASE_B",
                    ),
                    reachability=self._reach(),
                    vuln_class="options_update",
                    dedupe_status="CLEAR",
                )
                self.assertEqual(merged.disposition, "SURVIVOR")
                self.assertEqual(merged.programs, expected)

    def test_phase_b_ownership_with_none_sentinel_still_survives(self) -> None:
        # A minimal Phase B payload may reuse the Cog2 NONE sentinel;
        # ownership routes must not be PARKed on that sentinel.
        merged = merge_eligibility(
            eligibility=_decision(
                "ROUTE_HACKERONE",
                eligible_classes=("options_update",),
                max_attacker_role="NONE",
                phase="PHASE_B",
            ),
            reachability=self._reach(),
            vuln_class="options_update",
            dedupe_status="CLEAR",
        )
        self.assertEqual(merged.disposition, "SURVIVOR")
        self.assertEqual(merged.programs, ("automattic_hackerone",))

    def test_phase_b_ownership_real_high_ceiling_still_parks(self) -> None:
        merged = merge_eligibility(
            eligibility=_decision(
                "ROUTE_OWN_PROGRAM",
                eligible_classes=("options_update",),
                max_attacker_role="SUBSCRIBER",
                phase="PHASE_B",
            ),
            reachability=self._reach(cap="edit_posts"),
            vuln_class="options_update",
            dedupe_status="CLEAR",
        )
        self.assertEqual(merged.disposition, "PARK")
        self.assertTrue(
            any("exceeds eligibility ceiling" in r for r in merged.reasons)
        )

    def test_ownership_route_class_still_parks_when_outside_eligible_classes(self) -> None:
        merged = merge_eligibility(
            eligibility=_decision(
                "ROUTE_OWN_PROGRAM",
                eligible_classes=("sqli",),
                max_attacker_role="SUBSCRIBER",
                phase="PHASE_B",
            ),
            reachability=self._reach(),
            vuln_class="options_update",
            dedupe_status="CLEAR",
        )
        self.assertEqual(merged.disposition, "PARK")
        self.assertIn("not in eligible_classes", "; ".join(merged.reasons))


class TestRealAdapterOwnershipRoutes(unittest.TestCase):
    def _adapter(self, eligibility: dict) -> RealTriageAdapter:
        return RealTriageAdapter(
            eligibility=eligibility,
            dedupe_checker=_clear_checker(),
            plugin_slug="demo-plugin",
            plugin_version="1.0.0",
            require_eligibility=True,
            require_dedupe=True,
        )

    def test_real_adapter_survives_ownership_route_and_names_the_program(self) -> None:
        adapter = self._adapter(
            _decision("ROUTE_HACKERONE", eligible_classes=(), max_attacker_role="NONE")
        )
        decision = adapter.triage_path(
            _summary("wp_ajax_nopriv_save", auth="unauth"),
            _slice(
                ("entry_callback", "a.php", [
                    (10, "add_action('wp_ajax_nopriv_save', 'save');"),
                    (12, "check_ajax_referer('n');"),
                ]),
                ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")]),
            ),
        )
        self.assertEqual(decision["tool"], "emit_finding")
        self.assertEqual(decision["payload"]["verdict"], "SURVIVOR")
        self.assertIn("automattic_hackerone", decision["payload"]["rationale"])


class TestMockTriageIsolation(unittest.TestCase):
    def test_mock_adapter_output_is_unverified_not_evidence(self) -> None:
        decision = DeterministicMockAdapter().triage_path(
            _summary("wp_ajax_nopriv_save", auth="unauth"),
            _slice(
                ("sink", "a.php", [(14, "update_option('x', $_POST['v']);")])
            ),
        )
        payload = decision["payload"]
        self.assertEqual(payload["auth_context"], "unknown")
        self.assertEqual(payload["confidence"], 0.0)
        self.assertIn("not a confirmed vulnerability", payload["rationale"])

    def test_mock_rows_are_partitioned_out_of_cog6_findings(self) -> None:
        rows = stamp_survivor_provenance(
            [{"path_id": "p_mock", "triage_mode": "real", "reachability_evaluated": True}],
            triage_mode="mock",
            config_fingerprint="fp",
            engine_set=[],
        )
        verified, mock = split_mock_survivors(rows)
        self.assertEqual(verified, [])
        self.assertEqual(len(mock), 1)
        self.assertEqual(mock[0]["triage_mode"], "mock")
        self.assertFalse(mock[0]["reachability_evaluated"])

    def test_real_rows_remain_verified(self) -> None:
        rows = stamp_survivor_provenance(
            [{"path_id": "p_real", "triage_mode": "mock", "reachability_evaluated": False}],
            triage_mode="real",
            config_fingerprint="fp",
            engine_set=["php"],
        )
        verified, mock = split_mock_survivors(rows)
        self.assertEqual(len(verified), 1)
        self.assertEqual(mock, [])
        self.assertTrue(verified[0]["reachability_evaluated"])
        self.assertEqual(verified[0]["triage_mode"], "real")


if __name__ == "__main__":
    unittest.main()