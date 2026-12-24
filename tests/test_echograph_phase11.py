"""EchoGraph Phase 11: candidate precision pass."""
import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.scope import scope_record

MAIN = """<?php
add_action('admin_post_save_group', 'save_group');
function save_group() {
    $type = sanitize_text_field($_POST['type']);
    update_option('xagio_' . $type . '_settings',
                  $_POST['value']);
}
add_action('wp_ajax_page_save', 'page_save');
function page_save() {
    $page = $_POST['curent_page'];
    update_option("wpdevart_page_{$page}", $_POST['data']);
}
add_action('wp_ajax_full_save', 'full_save');
function full_save() {
    update_option(sanitize_key($_POST['option_name']),
                  $_POST['option_value']);
}
add_action('wp_ajax_allow_save', 'allow_save');
function allow_save() {
    $name = $_POST['name'];
    if (!in_array($name, array('my_notice', 'my_banner'),
                  true)) { return; }
    update_option($name, $_POST['value']);
}
add_action('wp_ajax_template_save', 'template_save');
function template_save() {
    update_option('XAGIO_CF_DEFAULT_TEMPLATE',
                  $_POST['templateName']);
}
add_action('wp_ajax_guarded_helper', array('Ctl', 'save'));
class Ctl {
    private $namespace = 'demo/v1';
    public function verify_request() {
        if (!current_user_can('manage_options')) {
            wp_die('no');
        }
        check_ajax_referer('ctl_nonce');
    }
    public function save() {
        $this->verify_request();
        update_option($_POST['option_name'],
                      $_POST['option_value']);
    }
    public function rest_save($request) {
        update_option($request->get_param('name'),
                      $request->get_param('value'));
    }
    public function can_manage() {
        return current_user_can('manage_options');
    }
    public function register() {
        register_rest_route($this->namespace, '/settings',
            array('methods' => 'POST',
                  'callback' => array($this, 'rest_save'),
                  'permission_callback' =>
                      array($this, 'can_manage')));
    }
}
"""


def scan():
    return scan_plugin("demo", "1.0", {"demo/demo.php": MAIN},
                       active_installs=50000)


class TestPrecision(unittest.TestCase):
    def setUp(self):
        self.cands = scan()["candidates"]
        self.by_entry = {}
        for cand in self.cands:
            self.by_entry.setdefault(
                cand["entrypoint"]["id"], []).append(cand)

    def test_prefixed_name_is_weak(self):
        cand = self.by_entry["admin_post_save_group"][0]
        self.assertEqual(cand["name_control"]["kind"],
                         "embedded")
        row = scope_record(cand)
        self.assertEqual(row["strength"], "prefixed")
        self.assertEqual(row["verdict"], "in_scope_weak")

    def test_interpolated_prefix_is_weak(self):
        cand = self.by_entry["wp_ajax_page_save"][0]
        self.assertEqual(cand["name_control"]["kind"],
                         "embedded")
        self.assertEqual(scope_record(cand)["verdict"],
                         "in_scope_weak")

    def test_full_name_still_arbitrary(self):
        cand = self.by_entry["wp_ajax_full_save"][0]
        self.assertEqual(cand["name_control"]["kind"], "full")
        row = scope_record(cand)
        self.assertEqual(row["strength"], "arbitrary")
        self.assertEqual(row["verdict"], "in_scope")

    def test_allowlist_is_weak(self):
        cand = self.by_entry["wp_ajax_allow_save"][0]
        self.assertEqual(cand["name_control"]["kind"],
                         "allowlisted")
        self.assertEqual(
            cand["name_control"]["allowlist"],
            ["my_notice", "my_banner"])
        self.assertEqual(scope_record(cand)["verdict"],
                         "in_scope_weak")

    def test_template_param_not_sensitive(self):
        cand = self.by_entry["wp_ajax_template_save"][0]
        row = scope_record(cand)
        self.assertEqual(row["strength"], "value_only")
        self.assertEqual(row["verdict"], "in_scope_weak")

    def test_guard_helper_dominates(self):
        cand = self.by_entry["wp_ajax_guarded_helper"][0]
        caps = [g for g in cand["guards_observed"]
                if g["kind"] == "capability"]
        self.assertTrue(caps and caps[0]["dominates"])
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")

    def test_rest_namespace_and_permission_resolved(self):
        cand = self.by_entry["demo/v1/settings"][0]
        caps = [g for g in cand["guards_observed"]
                if g["kind"] == "capability"
                and g["detail"] == "manage_options"]
        self.assertTrue(caps)
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")


if __name__ == "__main__":
    unittest.main()
