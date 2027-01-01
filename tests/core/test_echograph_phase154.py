
import unittest

from wp_audit_harness.echograph.frontier import (
    apply_triage, build_frontier, group_by_entrypoint, guard_detail_counts,
)
from tests.core.test_echograph_phase152 import variant


def groups_for(*cands):
    _, _, unique, _ = build_frontier(list(cands))
    return group_by_entrypoint(unique), unique


class TestPhase154(unittest.TestCase):
    def test_manual_kill_removed_from_kept(self):
        c = variant(plugin_slug="funnelkit", actor="anonymous", guards_observed=[],
                    entrypoint={"id": "fkwcs/v1/webhook", "callback": "webhook_listener"})
        groups, _ = groups_for(c)
        kept, killed = apply_triage(groups, [
            {"plugin_slug": "funnelkit", "entrypoint": "fkwcs/v1/webhook",
             "verdict": "manual_kill", "reason": "signature verified"}])
        self.assertEqual(kept, [])
        self.assertEqual(killed[0]["manual_reason"], "signature verified")

    def test_manual_pending_annotates_but_keeps(self):
        c = variant(plugin_slug="xagio-seo", guards_observed=[
            {"detail": "xagio_nonce", "dominates": True, "kind": "nonce", "via": "guard"}],
            entrypoint={"id": "admin_post_xagio_save_settings", "callback": "saveSettings"})
        groups, _ = groups_for(c)
        kept, killed = apply_triage(groups, [
            {"plugin_slug": "xagio-seo", "entrypoint": "admin_post_xagio_save_settings",
             "verdict": "manual_pending", "reason": "nonce mint reachability"}])
        self.assertEqual(len(kept), 1)
        self.assertEqual(killed, [])
        self.assertEqual(kept[0]["manual_verdict"], "manual_pending")

    def test_guard_detail_counts(self):
        c1 = variant(guards_observed=[
            {"detail": "xagio_nonce", "dominates": True, "kind": "nonce", "via": "guard"}])
        c2 = variant(candidate_id="c2", guards_observed=[
            {"detail": "xagio_nonce", "dominates": True, "kind": "nonce", "via": "guard"},
            {"detail": "manage_bookings", "dominates": False, "kind": "capability", "via": "guard"}],
            sink={"arg": 1, "context_hint": "option_value",
                  "site": "x/y.php:2", "target": "update_option"})
        _, unique = groups_for(c1, c2)
        counts = guard_detail_counts(unique)
        self.assertEqual(counts["nonce:xagio_nonce"], 2)
        self.assertEqual(counts["capability:manage_bookings (non-dominating)"], 1)


if __name__ == "__main__":
    unittest.main()
