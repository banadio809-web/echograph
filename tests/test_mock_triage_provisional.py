"""Mock triage must not present unverified hints as security conclusions."""

from __future__ import annotations

import unittest

from cog5_agent.llm import DeterministicMockAdapter


class MockTriageProvisionalEvidenceTests(unittest.TestCase):
    def test_mock_candidate_does_not_claim_role_or_failed_disproof_checks(self) -> None:
        decision = DeterministicMockAdapter().triage_path(
            {
                "path_id": "p_a1b2c3",
                "vuln_class": "options_update",
                "auth_context": "subscriber",
                "sink_symbol": "update_option('WPLANG', $locale)",
                "annotations": {},
            },
            {
                "segments": [
                    {
                        "role": "sink",
                        "file": "includes/site.php",
                        "code": "87| update_option('WPLANG', $locale);",
                    }
                ]
            },
            "test-contracts",
        )

        self.assertEqual(decision["tool"], "emit_finding")
        payload = decision["payload"]
        self.assertEqual(payload["auth_context"], "unknown")
        self.assertEqual(payload["confidence"], 0.0)
        self.assertEqual(
            set(payload["disproof_checks"].values()),
            {"not_evaluated_mock_mode"},
        )
        self.assertIn("not a confirmed vulnerability", payload["rationale"].lower())
        self.assertIn("unverified", payload["rationale"].lower())


if __name__ == "__main__":
    unittest.main()
