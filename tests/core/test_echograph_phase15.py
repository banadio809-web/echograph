
import unittest

from wp_audit_harness.echograph.frontier import build_frontier, guard_state


def cand(**kw):
    base = {
        "candidate_id": "cand-x", "plugin_slug": "p", "entrypoint": "wp_ajax_x",
        "actor": "subscriber", "guards": [], "sink": "update_option",
        "site": "p/a.php:10", "option_name": "p_settings",
        "name_expr": "'p_settings'", "source_path": "post",
        "score": 119.0, "verdict": "in_scope_weak", "active_installs": 10000,
    }
    base.update(kw)
    return base


class TestPhase15(unittest.TestCase):
    def test_duplicates_collapse(self):
        cands = [cand(candidate_id=f"c{i}", source_path=f"f{i}") for i in range(5)]
        _, weak, unique, capped = build_frontier(cands)
        self.assertEqual(len(weak), 5)
        self.assertEqual(len(unique), 1)
        self.assertEqual(len(unique[0]["source_paths"]), 5)

    def test_unguarded_settings_beats_nonce_benign(self):
        a = cand(plugin_slug="a", entrypoint="wp_ajax_a", site="a/a.php:1")
        b = cand(plugin_slug="b", entrypoint="wp_ajax_nopriv_b", actor="anonymous",
                 guards=["nonce:b-nonce"], option_name="b_fresh_install",
                 site="b/b.php:1", score=125.0)
        _, _, _, capped = build_frontier([b, a])
        self.assertEqual(capped[0]["plugin_slug"], "a")

    def test_per_plugin_cap(self):
        cands = [cand(site=f"p/a.php:{i}", entrypoint=f"wp_ajax_{i}")
                 for i in range(10)]
        _, _, unique, capped = build_frontier(cands, per_plugin_cap=3)
        self.assertEqual(len(unique), 10)
        self.assertEqual(len(capped), 3)

    def test_unresolved_name_flagged(self):
        c = cand(option_name=None, name_expr="$began", actor="anonymous",
                 entrypoint="x/v1/webhook")
        _, _, unique, _ = build_frontier([c])
        self.assertTrue(unique[0]["name_unresolved"])
        self.assertEqual(unique[0]["option_relevance"], "unresolved")

    def test_guard_states(self):
        self.assertEqual(guard_state(cand()), "none")
        self.assertEqual(guard_state(cand(guards=["nonce:x"])), "nonce_only")
        self.assertEqual(
            guard_state(cand(guards=["capability:edit_posts (non-dominating)",
                                     "nonce:x"])),
            "capability_nondominating")
        self.assertEqual(
            guard_state(cand(guards=[{"kind": "nonce", "detail": "x",
                                      "dominates": True}])),
            "nonce_only")


if __name__ == "__main__":
    unittest.main()
