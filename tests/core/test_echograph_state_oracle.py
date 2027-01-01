import unittest

from wp_audit_harness.echograph.oracles import state_oracle


class TestStateOracle(unittest.TestCase):
    def test_only_changed_expected_canary_is_supported(self):
        before = {"option:canary": "seed"}
        after = {"option:canary": "request-token"}
        result = state_oracle(
            before, after, "option:canary", "request-token")
        self.assertTrue(result["changed"])
        self.assertTrue(result["token_present"])
        self.assertTrue(result["effect_supported"])
        self.assertEqual(result["status"], "supported")

    def test_unchanged_or_wrong_value_is_not_supported(self):
        before = {"option:canary": "seed"}
        unchanged = state_oracle(
            before, dict(before), "option:canary", "request-token")
        self.assertFalse(unchanged["effect_supported"])
        self.assertEqual(unchanged["status"], "unchanged")
        wrong = state_oracle(
            before, {"option:canary": "other-token"},
            "option:canary", "request-token")
        self.assertTrue(wrong["changed"])
        self.assertFalse(wrong["token_present"])
        self.assertEqual(wrong["status"], "changed_without_expected_token")


if __name__ == "__main__":
    unittest.main()