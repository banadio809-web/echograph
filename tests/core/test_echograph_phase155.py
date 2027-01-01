
import unittest

from wp_audit_harness.echograph.frontier import (
    apply_triage, build_frontier, group_by_entrypoint, normalize,
)
from tests.core.test_echograph_phase152 import variant


class TestPhase155(unittest.TestCase):
    def test_dominating_manage_woocommerce_is_out(self):
        c = variant(guards_observed=[
            {"detail": "manage_woocommerce", "dominates": True,
             "kind": "capability", "via": "guard"}])
        self.assertEqual(normalize(c)["verdict"], "out_of_scope_actor")

    def test_dominating_custom_admin_cap_is_out(self):
        c = variant(guards_observed=[
            {"detail": "aipkit_manage_settings", "dominates": True,
             "kind": "capability", "via": "guard"}])
        self.assertEqual(normalize(c)["verdict"], "out_of_scope_actor")

    def test_wildcard_triage_annotates_plugin(self):
        c = variant(plugin_slug="xagio-seo", guards_observed=[
            {"detail": "xagio_nonce", "dominates": True, "kind": "nonce", "via": "guard"}],
            entrypoint={"id": "admin_post_xagio_save_settings", "callback": "saveSettings"})
        _, _, unique, _ = build_frontier([c])
        groups = group_by_entrypoint(unique)
        kept, killed = apply_triage(groups, [
            {"plugin_slug": "xagio-seo", "entrypoint": "*",
             "verdict": "manual_live", "reason": "review form nonce"}])
        self.assertEqual(len(kept), 1)
        self.assertEqual(killed, [])
        self.assertEqual(kept[0]["manual_verdict"], "manual_live")


if __name__ == "__main__":
    unittest.main()
