import unittest

from tests.core.test_echograph_phase158 import scan, verdict

REG = "add_action('wp_ajax_x_save', ['Model', 'save']);"


def run(handler, extra=""):
    return scan({"a.php": "<?php\n" + extra + """
class Model {
    public static function save() {
%s
    }
}
""" % handler + REG})


class TestJsonErrorTerminator(unittest.TestCase):
    def test_seopress_shape_caller_guard_helper_sink(self):
        c = scan({"a.php": """<?php
function x_capability($cap, $context = '') {
    $newcap = apply_filters('x_capability', $cap, $context);
    if (!current_user_can($newcap)) { return $cap; }
    return $newcap;
}
function x_fn() {
    if (isset($_POST['urls'])) {
        update_option('x_opts',
            sanitize_text_field(wp_unslash($_POST['urls'])));
    }
}
function x_post() {
    check_ajax_referer('x_nonce');
    if (!current_user_can(
            x_capability('manage_options', PagesAdmin::INSTANT))) {
        wp_send_json_error(null, 403);
    }
    x_fn();
    wp_send_json_success(array());
}
add_action('wp_ajax_x_post', 'x_post');
"""})
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_compound_or_condition(self):
        c = scan({"a.php": """<?php
class Plugin {
    public function isUserAllowedToEdit() {
        return current_user_can($this->getAccessCapability());
    }
    public function getAccessCapability() {
        return (empty($this->settings->access_level)
            ? 'manage_options' : $this->settings->access_level);
    }
}
class Notices {
    public function processBackgroundAction() {
        global $wpgmza;
        if (empty($_POST['relay'])
                || empty($_POST['wpgmza_security'])
                || !wp_verify_nonce(
                    sanitize_text_field(
                        wp_unslash($_POST['wpgmza_security'])),
                    'wpgmza_ajaxnonce')
                || !$wpgmza->isUserAllowedToEdit()) {
            wp_send_json_error('failed');
        }
        update_option('x_dismissed', date('Y-m-d'));
    }
}
add_action('wp_ajax_x_action',
    ['Notices', 'processBackgroundAction']);
"""})
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_and_condition_stays_nondominating(self):
        # Falsity of (!cap && !nonce) implies cap OR nonce,
        # not the cap alone.
        c = run("""
        if (!current_user_can('manage_options')
                && !wp_verify_nonce($_POST['n'], 'x_save')) {
            wp_send_json_error(null, 403);
        }
        update_option('x_settings', $_POST['v']);""")
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_nonterminating_branch_stays_weak(self):
        c = run("""
        if (!current_user_can('manage_options')) {
            $denied = true;
        }
        update_option('x_settings', $_POST['v']);""")
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_json_die_short_circuit(self):
        c = run("""
        current_user_can('manage_options')
            || wp_send_json_error(null, 403);
        update_option('x_settings', $_POST['v']);""")
        self.assertEqual(verdict(c), "out_of_scope_actor")


SCHEMA = """
function x_current_user_allowed() {
    $saswp_roles = get_option('x_role_based_access',
        array('administrator'));
    $currentUser = wp_get_current_user();
    $currentuserrole = array();
    foreach ($saswp_roles as $role) {
        switch ($role) {
            case 'administrator':
                if (user_can($currentUser, 'manage_options')) {
                    $currentuserrole[] = 'administrator';
                }
                break;
            case 'subscriber':
                if (user_can($currentUser, 'read')) {
                    $currentuserrole[] = 'subscriber';
                }
                break;
            default:
                if (user_can($currentUser, $role)) {
                    $currentuserrole[] = $role;
                }
                break;
        }
    }
    if (is_array($currentuserrole)) {
        $hasrole = array_intersect($currentuserrole, $saswp_roles);
        if (!empty($hasrole)) {
            return reset($hasrole);
        }
    }
    return false;
}
function x_get_capability_by_role($role) {
    return $role === 'administrator' ? 'manage_options' : 'read';
}
function x_current_user_can() {
    $capability = x_current_user_allowed()
        ? x_get_capability_by_role(x_current_user_allowed())
        : 'manage_options';
    return $capability;
}
"""


class TestRoleAccessProvider(unittest.TestCase):
    def run_schema(self, extra):
        return run("""
        if (!current_user_can(x_current_user_can())) { exit; }
        update_option('x_settings', $_POST['v']);""", extra)

    def test_schema_shape(self):
        c = self.run_schema(SCHEMA)
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_subscriber_in_default_roles_stays_weak(self):
        c = self.run_schema(SCHEMA.replace(
            "array('administrator')",
            "array('administrator', 'subscriber')"))
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_true_fallback_stays_weak(self):
        c = self.run_schema(SCHEMA.replace(
            "    return false;\n}\nfunction x_get_capability",
            "    return true;\n}\nfunction x_get_capability"))
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_low_literal_branch_stays_weak(self):
        c = self.run_schema(SCHEMA.replace(
            ": 'manage_options';", ": 'read';"))
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_reassigned_allowed_list_stays_weak(self):
        c = self.run_schema(SCHEMA.replace(
            "$currentUser = wp_get_current_user();",
            "$saswp_roles = array('subscriber');\n"
            "    $currentUser = wp_get_current_user();"))
        self.assertEqual(verdict(c), "in_scope_weak")


if __name__ == "__main__":
    unittest.main()
