import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import normalize

REG = "add_action('wp_ajax_x_save', ['Model', 'save']);"

def scan_action(action, extra=""):
    body = ("<?php\nclass Model { public static function save() {"
            " if (!wp_verify_nonce($_POST['nonce'], '%s'))"
            " { exit; }"
            " update_option('x_settings', $_POST['v']);"
            " } }\n" % action)
    result = scan_plugin("x-plugin", "1.0",
                         {"a.php": body + extra + "\n" + REG},
                         active_installs=10000)
    assert len(result["candidates"]) == 1, result
    return result["candidates"][0]

def nonce_guard(c):
    guards = [g for g in normalize(c)["guards"]
              if g["kind"] == "nonce"]
    assert len(guards) == 1, guards
    return guards[0]

class TestCoreMintedNonceGate(unittest.TestCase):
    def test_wp_rest_no_mint_stays_weak(self):
        c = scan_action("wp_rest")
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")
        self.assertEqual(nonce_guard(c)["exposure"], "unknown")

    def test_wp_rest_admin_mint_not_admin_only(self):
        extra = ("function x_render() {"
                 " if (current_user_can('manage_options')) {"
                 " echo wp_create_nonce('wp_rest'); } }")
        c = scan_action("wp_rest", extra)
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")
        self.assertNotIn(nonce_guard(c)["exposure"],
                         ("admin_only", "unminted"))

    def test_log_out_stays_weak(self):
        c = scan_action("log-out")
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_bulk_prefix_stays_weak(self):
        c = scan_action("bulk-posts")
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_activate_plugin_prefix_stays_weak(self):
        c = scan_action("activate-plugin_foo/foo.php")
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_verify_theme_editor_email_stays_weak(self):
        c = scan_action("verify-theme-editor-email")
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_plugin_action_still_unminted(self):
        c = scan_action("x_save")
        self.assertEqual(normalize(c)["verdict"],
                         "out_of_scope_actor")
        self.assertEqual(nonce_guard(c)["exposure"], "unminted")

    def test_settings_fields_mints_options_action(self):
        extra = "function x_render() { settings_fields('x_group'); }"
        c = scan_action("x_group-options", extra)
        guard = nonce_guard(c)
        self.assertTrue(guard["mint_sites"], guard)
        self.assertNotEqual(guard["exposure"], "unminted")
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

    def test_settings_fields_dynamic_group(self):
        extra = ("function x_render($id) {"
                 " settings_fields('x_' . $id . '_group'); }")
        c = scan_action("x_5_group-options", extra)
        guard = nonce_guard(c)
        self.assertTrue(guard["mint_sites"], guard)
        self.assertEqual(normalize(c)["verdict"], "in_scope_weak")

if __name__ == "__main__":
    unittest.main()
