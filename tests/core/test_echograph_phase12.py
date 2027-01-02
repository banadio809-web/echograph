"""EchoGraph Phase 12: triage + resolution honesty."""
import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.scope import scope_record
from wp_audit_harness.echograph.candidate_extractor import (
    exposure_hint, nonce_sites)

IMPORT = """<?php
add_action('admin_post_demo_import', 'demo_import');
function demo_import() {
    check_admin_referer('demo_nonce');
    $decoded = json_decode(file_get_contents(
        $_FILES['import_file']['tmp_name']), true);
    foreach ($decoded as $key => $value) {
        update_option($key, $value);
    }
}
add_action('admin_menu', 'demo_menu');
function demo_menu() {
    add_menu_page('Demo', 'Demo', 'manage_options',
                  'demo', 'demo_page');
}
function demo_page() {
    wp_nonce_field('demo_nonce');
}
"""

AMBIG = """<?php
class A { public function check_permissions() {
    return true; } }
class B { public function check_permissions() {
    return current_user_can('manage_options'); } }
class C {
    private $handler;
    public function register() {
        register_rest_route('demo/v1', '/settings', array(
            'methods' => 'POST',
            'callback' => array($this, 'save'),
            'permission_callback' => array(
                $this->handler, 'check_permissions')));
    }
    public function save($request) {
        update_option($request->get_param('name'),
                      $request->get_param('value'));
    }
}
"""

GUARDS = """<?php
add_action('wp_ajax_demo_a', 'demo_a');
function demo_a() {
    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('msg' => 'no'));
    }
    update_option('demo_a', $_POST['v']);
}
add_action('wp_ajax_demo_b', 'demo_b');
function demo_b() {
    $can = current_user_can('manage_options');
    if (!$can) { return; }
    update_option('demo_b', $_POST['v']);
}
add_action('wp_ajax_demo_c', 'demo_c');
function demo_c() {
    if (current_user_can('manage_options')) {
        update_option('demo_c', $_POST['v']);
    }
}
add_action('wp_ajax_demo_d', 'demo_d');
function demo_d() {
    $name = 'demo_d_option';
    update_option($name, $_POST['v']);
    update_option(Registry::REPORTED, $_POST['v']);
    update_option($this->opt_name, $_POST['v']);
}
class Registry { const REPORTED = 'demo_reported'; }
class Holder { private $opt_name = 'demo_holder'; }
"""


def scan(text):
    return scan_plugin("demo", "1.0", {"demo/demo.php": text},
                       active_installs=50000)["candidates"]


class TestTriage(unittest.TestCase):
    def test_import_survivor_shape(self):
        cands = scan(IMPORT)
        # General-sinks pass also emits the file_get_contents
        # candidate feeding json_decode; the update_option survivor
        # is the one under test here.
        cands = [c for c in cands
                 if c["sink"]["target"] == "update_option"]
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0]["name_control"]["kind"],
                         "full")
        # phase157 contract: nonce minted only behind a
        # manage_options menu, so the effective actor is
        # admin even though admin_post admits subscribers.
        guard = cands[0]["guards_observed"][0]
        self.assertEqual(guard["exposure"], "admin_only")
        self.assertEqual(guard["mint_caps"],
                         ["manage_options"])
        self.assertEqual(scope_record(cands[0])["verdict"],
                         "out_of_scope_actor")

    def test_nonce_minted_behind_menu(self):
        sites = nonce_sites("demo_nonce",
                            {"demo/demo.php": IMPORT})
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["function"], "demo_page")
        regs = sites[0]["registrations"]
        self.assertTrue(any(
            r["capability"] == "manage_options" for r in regs))
        self.assertIn("menu capability", exposure_hint(sites))


class TestResolution(unittest.TestCase):
    def test_ambiguous_permission_not_anonymous(self):
        cands = scan(AMBIG)
        self.assertEqual(len(cands), 1)
        self.assertNotEqual(cands[0]["actor"], "anonymous")
        self.assertTrue(cands[0]["entrypoint"].get(
            "permission_unresolved"))

    def test_guard_dominance_patterns(self):
        cands = scan(GUARDS)
        by_entry = {c["entrypoint"]["id"]: c for c in cands
                    if c["entrypoint"]["id"].endswith(
                        ("_a", "_b", "_c"))}
        for entry in ("wp_ajax_demo_a", "wp_ajax_demo_b",
                      "wp_ajax_demo_c"):
            caps = [g for g in by_entry[entry]["guards_observed"]
                    if g["kind"] == "capability"]
            self.assertTrue(caps and caps[0]["dominates"],
                            entry)
            self.assertEqual(
                scope_record(by_entry[entry])["verdict"],
                "out_of_scope_actor", entry)

    def test_option_name_resolution(self):
        cands = [c for c in scan(GUARDS)
                 if c["entrypoint"]["id"] == "wp_ajax_demo_d"]
        names = sorted(c["literals"].get("option_name")
                       for c in cands)
        self.assertEqual(names, ["demo_d_option",
                                 "demo_holder",
                                 "demo_reported"])


if __name__ == "__main__":
    unittest.main()
