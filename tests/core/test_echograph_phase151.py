
import unittest

from wp_audit_harness.echograph.frontier import build_frontier, guard_state, explicit_verdict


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


class TestPhase151(unittest.TestCase):
    def test_duplicates_collapse(self):
        cands = [cand(candidate_id=f"c{i}", source_path=f"f{i}") for i in range(5)]
        _, weak, unique, capped = build_frontier(cands)
        self.assertEqual(len(weak), 5)
        self.assertEqual(len(unique), 1)

    def test_unguarded_settings_beats_nonce_benign(self):
        a = cand(plugin_slug="a", entrypoint="wp_ajax_a", site="a/a.php:1")
        b = cand(plugin_slug="b", entrypoint="wp_ajax_nopriv_b", actor="anonymous",
                 guards=["nonce:b-nonce"], option_name="b_fresh_install",
                 site="b/b.php:1", score=125.0)
        _, _, _, capped = build_frontier([b, a])
        self.assertEqual(capped[0]["plugin_slug"], "a")

    def test_scope_field_instead_of_verdict(self):
        c = cand()
        del c["verdict"]
        c["scope"] = "in_scope_weak"
        _, weak, unique, _ = build_frontier([c])
        self.assertEqual(len(weak), 1)

    def test_nested_verdict(self):
        c = cand()
        del c["verdict"]
        c["classification"] = {"verdict": "in-scope-weak"}
        self.assertEqual(explicit_verdict(c), "in-scope-weak")
        _, weak, _, _ = build_frontier([c])
        self.assertEqual(len(weak), 1)

    def test_field_aliases(self):
        c = {"id": "c1", "slug": "gpt3", "hook": "wp_ajax_save", "auth": "subscriber",
             "function": "update_option", "file": "gpt3/a.php", "line": 403,
             "option": "aipkit_settings", "source": "post", "priority": 119.0,
             "installs": 10000, "scope": "weak", "guards": []}
        _, weak, unique, capped = build_frontier([c])
        self.assertEqual(len(weak), 1)
        self.assertEqual(capped[0]["plugin_slug"], "gpt3")
        self.assertEqual(capped[0]["site"], "gpt3/a.php:403")
        self.assertEqual(capped[0]["option_relevance"], "sensitive")

    def test_guard_dict_type_key(self):
        c = cand(guards=[{"type": "nonce", "name": "x", "dominates": True}])
        self.assertEqual(guard_state(c), "nonce_only")


if __name__ == "__main__":
    unittest.main()
