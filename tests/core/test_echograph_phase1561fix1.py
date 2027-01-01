import unittest

from tests.core.test_echograph_phase1561 import (
    HANDLER, REGISTER, gate_guards, scan, verdict,
)

CORE = (
    "<?php class Core {"
    " public static function getUserPermissions() {"
    "  $current_user = wp_get_current_user();"
    "  if (!isset($current_user->ID) ||"
    "      0 == $current_user->ID) {"
    "   define('X_HAS_ADMIN_PERMISSIONS', false);"
    "   return; }"
    "  define('X_HAS_ADMIN_PERMISSIONS',"
    "   user_can($current_user, 'manage_options')); } }"
)
EARLY_RETURN_MODEL = (
    "<?php " + HANDLER % (
        "public static function initialize() {"
        " if (!X_HAS_ADMIN_PERMISSIONS) return;"
        + REGISTER + " }")
)

class TestPhase1561Fix1(unittest.TestCase):
    def test_false_fallback_does_not_poison_gate(self):
        c = scan({"core.php": CORE,
                  "model.php": EARLY_RETURN_MODEL})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(gate_guards(c)[0]["detail"],
                         "manage_options")
        self.assertEqual(gate_guards(c)[0]["gate_kind"],
                         "early_return")

    def test_false_fallback_positive_if_gates(self):
        c = scan({
            "core.php": CORE,
            "model.php": "<?php " + HANDLER % (
                "public static function initialize() {"
                " if (X_HAS_ADMIN_PERMISSIONS) {"
                + REGISTER + " } }"),
        })
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(gate_guards(c)[0]["gate_kind"],
                         "positive_if")

    def test_true_fallback_still_poisons(self):
        core = CORE.replace(
            "define('X_HAS_ADMIN_PERMISSIONS', false)",
            "define('X_HAS_ADMIN_PERMISSIONS', true)")
        c = scan({"core.php": core,
                  "model.php": EARLY_RETURN_MODEL})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_unknown_definition_still_poisons(self):
        core = CORE.replace(
            "define('X_HAS_ADMIN_PERMISSIONS', false)",
            "define('X_HAS_ADMIN_PERMISSIONS',"
            " get_option('x_flag'))")
        c = scan({"core.php": core,
                  "model.php": EARLY_RETURN_MODEL})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_only_false_definition_stays_weak(self):
        c = scan({
            "core.php": "<?php define("
                        "'X_HAS_ADMIN_PERMISSIONS', false);",
            "model.php": EARLY_RETURN_MODEL,
        })
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_other_user_cap_with_false_fallback_weak(self):
        core = CORE.replace(
            "user_can($current_user, 'manage_options')",
            "user_can($admin_id, 'manage_options')")
        c = scan({"core.php": core,
                  "model.php": EARLY_RETURN_MODEL})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(gate_guards(c), [])

    def test_never_true_conjunction_does_not_poison(self):
        core = CORE.replace(
            "define('X_HAS_ADMIN_PERMISSIONS', false)",
            "define('X_HAS_ADMIN_PERMISSIONS',"
            " false && $flag)")
        c = scan({"core.php": core,
                  "model.php": EARLY_RETURN_MODEL})
        self.assertEqual(verdict(c), "out_of_scope_actor")

if __name__ == "__main__":
    unittest.main()
