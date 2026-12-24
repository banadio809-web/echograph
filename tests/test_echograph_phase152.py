
import unittest

from wp_audit_harness.echograph.frontier import build_frontier, normalize

SAMPLE = {
    "active_installs": 1000, "actor": "subscriber",
    "candidate_id": "cand-7529aaadd870c36f",
    "entrypoint": {"callback": "handle_save", "callback_state": "resolved",
                   "id": "admin_post_alg_wc_atcbl_save", "kind": "admin_post"},
    "evidence_refs": ["add-to-cart-button-labels-for-woocommerce/includes/admin/class-alg-wc-atcbl-admin.php:509"],
    "guards_observed": [
        {"detail": "dynamic:self::cap()", "dominates": True, "kind": "capability", "via": "guard"},
        {"detail": "alg_wc_atcbl_*", "dominates": True, "kind": "nonce", "via": "guard"},
    ],
    "literals": {"name_expr": "$pre . 'all_products_enabled'",
                 "nonce_action": "alg_wc_atcbl_*",
                 "option_name": "alg_wc_add_to_cart_button_labels_all_products_enabled",
                 "value_expr": "self::yes_no( $post, 'enabled' )"},
    "origin": "echograph_adapter",
    "parameters": [{"name": "post", "required": True, "type": "string"}],
    "plugin_slug": "add-to-cart-button-labels-for-woocommerce",
    "plugin_version": "3.0.0",
    "sanitizers_observed": ["sanitize_key"],
    "sink": {"arg": 1, "context_hint": "option_value",
             "site": "add-to-cart-button-labels-for-woocommerce/includes/admin/class-alg-wc-atcbl-admin.php:509",
             "target": "update_option"},
    "source": {"kind": "superglobal", "path": "post", "type": "string"},
    "static_confidence": 0.8,
    "static_path": ["request:post", "update_option"],
    "storage_container": "option:alg_wc_add_to_cart_button_labels_all_products_enabled",
    "vuln_class_hint": "arbitrary_options_update",
}


def variant(**kw):
    import copy
    c = copy.deepcopy(SAMPLE)
    for k, v in kw.items():
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            c[k].update(v)
        else:
            c[k] = v
    return c


class TestPhase152(unittest.TestCase):
    def test_sample_record_is_weak(self):
        n = normalize(SAMPLE)
        self.assertEqual(n["verdict"], "in_scope_weak")
        self.assertEqual(n["entrypoint"], "admin_post_alg_wc_atcbl_save")
        self.assertEqual(n["sink"], "update_option")
        self.assertTrue(n["site"].endswith(":509"))
        self.assertEqual(n["source_path"], "post")
        self.assertGreater(n["score"], 100)

    def test_admin_actor_out_of_scope(self):
        self.assertEqual(normalize(variant(actor="admin"))["verdict"], "out_of_scope_actor")

    def test_name_arg_is_strong(self):
        # Superseded in 15.3: arg 0 with a resolved name is weak.
        c = variant(sink={"arg": 0, "context_hint": "option_name"})
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_superglobal_name_expr_is_strong(self):
        c = variant(literals={"name_expr": "$_POST['option']", "option_name": None},
                    storage_container="option:")
        self.assertEqual(normalize(c)["verdict"], "in_scope")

    def test_unresolved_constant_name_still_weak(self):
        c = variant(plugin_slug="gpt3-ai-content-generator", active_installs=10000,
                    literals={"name_expr": "self::SETTINGS_OPTION_NAME", "option_name": None},
                    storage_container="option:", guards_observed=[])
        _, weak, unique, capped = build_frontier([c])
        self.assertEqual(len(weak), 1)
        self.assertTrue(capped[0]["name_unresolved"])
        self.assertEqual(capped[0]["guard_state"], "none")

    def test_unguarded_settings_outranks_guarded_sample(self):
        gpt = variant(plugin_slug="gpt3-ai-content-generator", active_installs=10000,
                      candidate_id="cand-gpt", guards_observed=[],
                      entrypoint={"id": "wp_ajax_aipkit_save_image_settings", "callback": "ajax_save_image_settings"},
                      literals={"name_expr": "self::SETTINGS_OPTION_NAME",
                                "option_name": "aipkit_image_generator_settings"})
        _, _, _, capped = build_frontier([SAMPLE, gpt])
        self.assertEqual(capped[0]["plugin_slug"], "gpt3-ai-content-generator")


if __name__ == "__main__":
    unittest.main()
