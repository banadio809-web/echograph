"""EchoGraph Phase 13: allowlist-through-variable, loop
terminators, dynamic nonce/capability resolution."""
import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.scope import scope_record
from wp_audit_harness.echograph.candidate_extractor import (
    allowlist_sites, exposure_hint, nonce_sites)

MAIN = """<?php
add_action('wp_ajax_import_settings', array('Imp', 'import'));
add_action('admin_post_ai_use', 'ai_use');
add_action('wp_ajax_unused_check', 'unused_check');
add_action('wp_ajax_positive_branch', 'positive_branch');
class Imp {
    private $capability = 'manage_options';
    private static function exportOptionKeys() {
        return array('imp_notice', 'imp_banner');
    }
    private static function defaults() {
        return array('imp_color' => 'red',
                     'imp_size' => 'large');
    }
    public function import() {
        check_ajax_referer('imp_nonce');
        $allowed_options = self::exportOptionKeys();
        foreach ($_POST['options'] as $key => $value) {
            if (!in_array($key, $allowed_options, TRUE)) {
                continue;
            }
            update_option($key, $value);
        }
        $allowed2 = array_keys(self::defaults());
        foreach ($_POST['more'] as $k2 => $v2) {
            if (!in_array($k2, $allowed2, true)) continue;
            update_option($k2, $v2);
        }
    }
    public function can() {
        return current_user_can($this->capability);
    }
    public function register() {
        register_rest_route('imp/v1', '/settings', array(
            'methods' => 'POST',
            'callback' => array($this, 'rest_save'),
            'permission_callback' => array($this, 'can')));
    }
    public function rest_save($request) {
        update_option($request->get_param('name'),
                      $request->get_param('value'));
    }
    public function mint() {
        wp_nonce_field('imp_nonce');
    }
    public function boot() {
        add_action('login_form', array($this, 'mint'));
    }
}
function ai_use() {
    check_admin_referer('ai_use_' . $_POST['id']);
    foreach ($_POST['items'] as $key => $value) {
        if (!current_user_can('edit_post', $value)) {
            continue;
        }
        update_option($key, $value);
    }
}
function unused_check() {
    $name = $_POST['name'];
    $ok = in_array($name, array('a', 'b'), true);
    update_option($name, $_POST['value']);
}
function positive_branch() {
    $name = $_POST['name'];
    if (in_array($name, array('x_notice'), true)) {
        update_option($name, $_POST['value']);
    }
}
add_action('wp_ajax_sensitive_allow', 'sensitive_allow');
function sensitive_allow() {
    $name = $_POST['name'];
    $allowed = array('default_role', 'my_notice');
    if (!in_array($name, $allowed, true)) { return; }
    update_option($name, $_POST['value']);
}
"""


def scan():
    return scan_plugin("demo", "1.0", {"demo/demo.php": MAIN},
                       active_installs=50000)


class TestPhase13(unittest.TestCase):
    def setUp(self):
        self.cands = scan()["candidates"]
        self.by_entry = {}
        for cand in self.cands:
            self.by_entry.setdefault(
                cand["entrypoint"]["id"], []).append(cand)

    def test_variable_allowlist_via_method(self):
        cands = self.by_entry["wp_ajax_import_settings"]
        kinds = [c["name_control"]["kind"] for c in cands]
        self.assertEqual(kinds, ["allowlisted", "allowlisted"])
        self.assertEqual(cands[0]["name_control"]["allowlist"],
                         ["imp_banner", "imp_notice"])
        self.assertEqual(cands[1]["name_control"]["allowlist"],
                         ["imp_color", "imp_size"])
        for cand in cands:
            self.assertEqual(scope_record(cand)["verdict"],
                             "in_scope_weak")

    def test_unused_in_array_does_not_constrain(self):
        cand = self.by_entry["wp_ajax_unused_check"][0]
        self.assertEqual(cand["name_control"]["kind"], "full")
        self.assertEqual(scope_record(cand)["verdict"],
                         "in_scope")

    def test_positive_branch_allowlist(self):
        cand = self.by_entry["wp_ajax_positive_branch"][0]
        self.assertEqual(cand["name_control"]["kind"],
                         "allowlisted")
        self.assertEqual(cand["name_control"]["allowlist"],
                         ["x_notice"])

    def test_sensitive_allowlist_stays_in_scope(self):
        cand = self.by_entry["wp_ajax_sensitive_allow"][0]
        self.assertEqual(cand["name_control"]["kind"],
                         "allowlisted")
        row = scope_record(cand)
        self.assertEqual(row["strength"], "sensitive_value")
        self.assertEqual(row["verdict"], "in_scope")

    def test_continue_guard_dominates_and_dynamic_nonce(self):
        cand = self.by_entry["admin_post_ai_use"][0]
        caps = [g for g in cand["guards_observed"]
                if g["kind"] == "capability"]
        self.assertTrue(caps and caps[0]["dominates"])
        self.assertEqual(caps[0]["detail"], "edit_post")
        nonces = [g["detail"] for g in cand["guards_observed"]
                  if g["kind"] == "nonce"]
        self.assertIn("ai_use_*", nonces)
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")

    def test_capability_property_resolved(self):
        cand = self.by_entry["imp/v1/settings"][0]
        caps = [g for g in cand["guards_observed"]
                if g["kind"] == "capability"]
        self.assertTrue(any(g["detail"] == "manage_options"
                            for g in caps))
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")

    def test_triage_allowlist_and_anon_nonce(self):
        cand = self.by_entry["wp_ajax_import_settings"][0]
        sites = allowlist_sites(cand, {"demo/demo.php": MAIN})
        self.assertTrue(any(s["method"] == "exportOptionKeys"
                            for s in sites))
        nonce = nonce_sites("imp_nonce", {"demo/demo.php": MAIN})
        self.assertIn("anonymous-reachable",
                      exposure_hint(nonce))


if __name__ == "__main__":
    unittest.main()
