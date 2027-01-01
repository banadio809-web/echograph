
import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import (
    guard_state, normalize,
)
from tests.core.test_echograph_phase152 import variant

HANDLER = (
    "class Model {"
    " public static function save() {"
    "  update_option('x_settings', $_POST['v']); }"
    " %s }"
)
REGISTER = "add_action('wp_ajax_x_save', ['Model', 'save']);"


def scan(files):
    result = scan_plugin("x-plugin", "1.0", files,
                         active_installs=10000)
    assert len(result["candidates"]) == 1, result
    return result["candidates"][0]


def verdict(candidate):
    return normalize(candidate)["verdict"]


def gate_guards(candidate):
    return [g for g in candidate["guards_observed"]
            if g.get("via", "").startswith("registration_gate")]


class TestPhase1561(unittest.TestCase):
    def test_positive_capability_if_gates_registration(self):
        c = scan({"model.php": "<?php " + HANDLER % (
            "public static function initialize() {"
            " if (current_user_can('manage_options')) {"
            + REGISTER + " } }")})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(gate_guards(c)[0]["detail"],
                         "manage_options")
        self.assertEqual(gate_guards(c)[0]["via"],
                         "registration_gate")
        self.assertIn("registration_gate", c["entrypoint"])
        self.assertEqual(
            guard_state(normalize(c)), "registration_gate")

    def test_early_return_boolean_constant_gates(self):
        # Xagio shape: constant defined from user_can on the
        # current user, model registration behind !CONST return.
        c = scan({
            "core.php": "<?php class Core {"
                        " public static function init() {"
                        "  $current_user = wp_get_current_user();"
                        "  define('X_HAS_ADMIN_PERMISSIONS',"
                        "   user_can($current_user,"
                        "    'manage_options')); } }",
            "model.php": "<?php " + HANDLER % (
                "public static function initialize() {"
                " if (!X_HAS_ADMIN_PERMISSIONS) { return; }"
                + REGISTER + " }"),
        })
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(gate_guards(c)[0]["gate_kind"],
                         "early_return")

    def test_ungated_registration_stays_weak(self):
        c = scan({"model.php": "<?php " + HANDLER % (
            "public static function initialize() {"
            + REGISTER + " }")})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_is_admin_is_not_an_actor_gate(self):
        c = scan({"model.php": "<?php " + HANDLER % (
            "public static function initialize() {"
            " if (is_admin()) {" + REGISTER + " } }")})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_gate_after_registration_does_not_count(self):
        c = scan({"model.php": "<?php " + HANDLER % (
            "public static function initialize() {"
            + REGISTER +
            " if (current_user_can('manage_options')) {"
            "  do_thing(); } }")})
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_caller_chain_gate_propagates(self):
        c = scan({"all.php":
                  "<?php define('X_HAS_ADMIN',"
                  " current_user_can('manage_options'));"
                  " class Loader {"
                  "  public static function load() {"
                  "   if (X_HAS_ADMIN) {"
                  "    Model::initialize(); } } }"
                  + HANDLER % (
                      "public static function initialize() {"
                      + REGISTER + " }")})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(gate_guards(c)[0]["via"],
                         "registration_gate_caller")

    def test_one_ungated_caller_kills_propagation(self):
        c = scan({"all.php":
                  "<?php define('X_HAS_ADMIN',"
                  " current_user_can('manage_options'));"
                  " class Loader {"
                  "  public static function load() {"
                  "   if (X_HAS_ADMIN) {"
                  "    Model::initialize(); } } }"
                  " class Other {"
                  "  public static function go() {"
                  "   Model::initialize(); } }"
                  + HANDLER % (
                      "public static function initialize() {"
                      + REGISTER + " }")})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_static_true_constant_is_not_a_gate(self):
        c = scan({"all.php":
                  "<?php define('X_HAS_ADMIN', true);"
                  + HANDLER % (
                      "public static function initialize() {"
                      " if (X_HAS_ADMIN) {" + REGISTER
                      + " } }")})
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_user_can_on_other_user_is_not_a_gate(self):
        c = scan({"all.php":
                  "<?php define('X_HAS_ADMIN',"
                  " user_can($admin_id, 'manage_options'));"
                  + HANDLER % (
                      "public static function initialize() {"
                      " if (X_HAS_ADMIN) {" + REGISTER
                      + " } }")})
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_gated_rest_route_is_out(self):
        c = scan({"model.php": "<?php " + HANDLER % (
            "public static function initialize() {"
            " if (current_user_can('manage_options')) {"
            "  register_rest_route('x/v1', '/save', array("
            "   'methods' => 'POST',"
            "   'callback' => array('Model', 'save'),"
            "   'permission_callback' => '__return_true'));"
            " } }")})
        self.assertEqual(c["actor"], "anonymous")
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_frontier_prices_caller_gate_guard(self):
        c = variant(guards_observed=[
            {"detail": "manage_options", "dominates": True,
             "kind": "capability",
             "via": "registration_gate_caller"}])
        n = normalize(c)
        self.assertEqual(n["verdict"], "out_of_scope_actor")
        self.assertEqual(guard_state(n), "registration_gate")


if __name__ == "__main__":
    unittest.main()
