import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import normalize


def one(files):
    result = scan_plugin("x-plugin", "1.0", files,
                         active_installs=50000)
    assert len(result["candidates"]) == 1, result
    return result["candidates"][0]


def verdict(c):
    return normalize(c)["verdict"]


def caps(c):
    return [g for g in c["guards_observed"]
            if g["kind"] == "capability"]


class TestWpErrorPermission(unittest.TestCase):
    def test_jeg_shape_kills(self):
        c = one({"a.php": """<?php
function x_permission_check_admin() {
    if (!current_user_can('manage_options')) {
        return new WP_Error('forbidden', 'Forbidden',
                            array('status' => 403));
    }
    return true;
}
class Api {
    public function save($r) {
        update_option('x_settings', $r->get_param('v'));
    }
    public function boot() {
        register_rest_route('x/v1', '/save', array(
            'methods' => 'POST',
            'callback' => array($this, 'save'),
            'permission_callback' => 'x_permission_check_admin',
        ));
    }
}
"""})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertTrue(any(
            g["detail"] == "manage_options" and g["dominates"]
            for g in caps(c)), caps(c))

    def test_return_true_bypass_stays_weak(self):
        c = one({"a.php": """<?php
function x_permission_check_admin() {
    if (!empty($_GET['debug'])) { return true; }
    if (!current_user_can('manage_options')) {
        return new WP_Error('forbidden', 'Forbidden');
    }
    return true;
}
class Api {
    public function save($r) {
        update_option('x_settings', $r->get_param('v'));
    }
    public function boot() {
        register_rest_route('x/v1', '/save', array(
            'methods' => 'POST',
            'callback' => array($this, 'save'),
            'permission_callback' => 'x_permission_check_admin',
        ));
    }
}
"""})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertFalse(any(g["dominates"] for g in caps(c)))


class TestDelegatedPermission(unittest.TestCase):
    def test_sureforms_shape_kills(self):
        c = one({"a.php": """<?php
class Helper {
    public static function current_user_can(
            $cap = 'manage_options') {
        return current_user_can($cap);
    }
    public static function get_items_permissions_check() {
        if (self::current_user_can()) {
            return true;
        }
        return new WP_Error('rest_cannot_view', 'No');
    }
}
class Api {
    public function save($r) {
        update_option('x_settings', $r->get_param('v'));
    }
    public function boot() {
        register_rest_route('x/v1', '/save', [
            'methods' => 'POST',
            'callback' => [$this, 'save'],
            'permission_callback' =>
                [Helper::class, 'get_items_permissions_check'],
        ]);
    }
}
"""})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertTrue(any(
            g["detail"] == "manage_options" and g["dominates"]
            for g in caps(c)), caps(c))


class TestEnforcingHelper(unittest.TestCase):
    PLUGIN = """<?php
function x_verify_ajax_nonce($request_data,
                             $allowed_roles = null) {
    if (!defined('DOING_AJAX') || !DOING_AJAX) {
        return;
    }
    if (!function_exists('wp_verify_nonce')) {
        return;
    }
    if (empty($request_data['nonce']) ||
            !wp_verify_nonce($request_data['nonce'], 'x_nonce')) {
        wp_die('Unauthorized request');
    }
    if ($allowed_roles) {
        $has_permission = false;
        foreach ($allowed_roles as $role) {
            if (current_user_can($role)) {
                $has_permission = true;
                break;
            }
        }
        if (!$has_permission) {
            wp_die('Unauthorized request');
        }
    } else {
        if (!current_user_can('manage_options')) {
            wp_die('Unauthorized request');
        }
    }
}
class Model {
    public static function save() {
        x_verify_ajax_nonce($_REQUEST%s);
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
function x_mint() { echo wp_create_nonce('x_nonce'); }
add_action('wp_enqueue_scripts', 'x_mint');
"""

    def test_default_roles_kills(self):
        c = one({"a.php": self.PLUGIN % ""})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertTrue(any(
            g["detail"] == "manage_options" and g["dominates"]
            for g in caps(c)), caps(c))

    def test_subscriber_role_list_stays_weak(self):
        c = one({"a.php": self.PLUGIN % ", ['subscriber']"})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertFalse(any(
            g["detail"] == "manage_options" and g["dominates"]
            for g in caps(c)), caps(c))


class TestNamespacedGuards(unittest.TestCase):
    def test_wp2fa_shape_kills(self):
        c = one({"a.php": """<?php
class Settings_Page {
    public static function can_manage_settings(): bool {
        if (!\\current_user_can(
                \\is_multisite() ? 'manage_network_options'
                                : 'manage_options')) {
            return false;
        }
        if (empty(get_option('limit_access'))) {
            return true;
        }
        $owner = (int) get_option('last_updated_by');
        return 0 === $owner ||
            $owner === \\get_current_user_id();
    }
    public static function ajax_save() {
        $nonce = isset($_POST['nonce'])
            ? \\sanitize_text_field(\\wp_unslash($_POST['nonce']))
            : '';
        if (!\\wp_verify_nonce($nonce, 'x_save_nonce')) {
            \\wp_send_json_error(
                array('message' => 'Security check failed'), 403);
        }
        if (!Settings_Page::can_manage_settings()) {
            \\wp_send_json_error(
                array('message' => 'No permission'), 403);
        }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save',
           ['Settings_Page', 'ajax_save']);
"""})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertTrue(any(
            g["detail"].startswith("any_of:") and g["dominates"]
            for g in caps(c)), caps(c))
        nonces = [g for g in c["guards_observed"]
                  if g["kind"] == "nonce"]
        self.assertTrue(any(g["dominates"] for g in nonces),
                        nonces)

    def test_any_of_with_low_branch_stays_weak(self):
        c = one({"a.php": """<?php
class Model {
    public static function save() {
        if (!current_user_can(
                is_multisite() ? 'manage_network_options'
                               : 'read')) {
            wp_send_json_error(array('m' => 'no'), 403);
        }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
"""})
        self.assertEqual(verdict(c), "in_scope_weak")


class TestCachedCapHelper(unittest.TestCase):
    PLUGIN = """<?php
class Model {
    public function user_can_manage(): bool {
        if (isset(x_loader()->user_can_manage)) {
            return x_loader()->user_can_manage;
        }
        if (wp_doing_cron() ||
                (defined('WP_CLI') && WP_CLI)) {
            x_loader()->user_can_manage = true;
            return true;
        }
        if (!is_user_logged_in()) {
            x_loader()->user_can_manage = false;
            return false;
        }
        if (!current_user_can('manage_burst_statistics')) {
            x_loader()->user_can_manage = false;
            return false;
        }
        x_loader()->user_can_manage = %s;
        return true;
    }
    public function save() {
        if (!$this->user_can_manage()) {
            wp_send_json_error(array('m' => 'no'), 403);
        }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
"""

    def test_burst_shape_kills(self):
        c = one({"a.php": self.PLUGIN % "true"})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertTrue(any(
            g["detail"] == "manage_burst_statistics"
            and g["dominates"] for g in caps(c)), caps(c))


class TestCoreMintedNonceGate(unittest.TestCase):
    def scan_action(self, action, extra=""):
        return one({"a.php": """<?php
%s
class Model {
    public static function save() {
        if (!wp_verify_nonce($_POST['nonce'], '%s')) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
""" % (extra, action)})

    def test_core_actions_stay_weak(self):
        for action in ("wp_rest", "log-out", "bulk-posts",
                       "activate-plugin_foo/foo.php",
                       "verify-theme-editor-email"):
            c = self.scan_action(action)
            self.assertEqual(verdict(c), "in_scope_weak", action)

    def test_wp_rest_admin_mint_not_admin_only(self):
        extra = ("function x_render() {"
                 " if (current_user_can('manage_options')) {"
                 " echo wp_create_nonce('wp_rest'); } }")
        c = self.scan_action("wp_rest", extra)
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_settings_fields_mints_options_action(self):
        extra = "function x_render() { settings_fields('x_group'); }"
        c = self.scan_action("x_group-options", extra)
        guard = [g for g in c["guards_observed"]
                 if g["kind"] == "nonce"][0]
        self.assertTrue(guard["mint_sites"], guard)

    def test_settings_fields_dynamic_group(self):
        extra = ("function x_render($id) {"
                 " settings_fields('x_' . $id . '_group'); }")
        c = self.scan_action("x_5_group-options", extra)
        guard = [g for g in c["guards_observed"]
                 if g["kind"] == "nonce"][0]
        self.assertTrue(guard["mint_sites"], guard)


if __name__ == "__main__":
    unittest.main()
