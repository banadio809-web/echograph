
import copy
import unittest

from wp_audit_harness.echograph.frontier import build_frontier, group_by_entrypoint, normalize
from tests.core.test_echograph_phase152 import SAMPLE, variant


class TestPhase153(unittest.TestCase):
    def test_dominating_manage_options_is_out(self):
        c = variant(guards_observed=[
            {"detail": "manage_options", "dominates": True, "kind": "capability", "via": "guard"},
            {"detail": "x_nonce", "dominates": True, "kind": "nonce", "via": "guard"},
        ])
        self.assertEqual(normalize(c)["verdict"], "out_of_scope_actor")

    def test_nondominating_manage_options_stays_weak(self):
        c = variant(guards_observed=[
            {"detail": "manage_options", "dominates": False, "kind": "capability", "via": "guard"},
        ])
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_arg0_resolved_name_is_weak_not_strong(self):
        c = variant(sink={"arg": 0, "context_hint": "option_name"})
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_arg0_unresolved_superglobal_name_is_strong(self):
        c = variant(sink={"arg": 0, "context_hint": "option_name"},
                    literals={"name_expr": "$_POST['option']", "option_name": None},
                    storage_container="option:")
        self.assertEqual(normalize(c)["verdict"], "in_scope")

    def test_entrypoint_grouping_collapses_sinks(self):
        cands = []
        for i, name in enumerate(["$began", "$error_at", "$error"]):
            c = variant(plugin_slug="funnelkit", actor="anonymous", guards_observed=[],
                        candidate_id=f"c{i}",
                        entrypoint={"id": "fkwcs/v1/webhook", "callback": "webhook_listener"},
                        sink={"arg": 1, "context_hint": "option_value",
                              "site": f"funnelkit/webhook.php:{170 + i}", "target": "update_option"},
                        literals={"name_expr": name, "option_name": None},
                        storage_container="option:")
            cands.append(c)
        _, weak, unique, capped = build_frontier(cands)
        groups = group_by_entrypoint(unique)
        self.assertEqual(len(unique), 3)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["sink_count"], 3)
        self.assertEqual(len(groups[0]["option_names"]), 3)


if __name__ == "__main__":
    unittest.main()
