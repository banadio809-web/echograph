"""EchoGraph Phase 10: options candidate adapter."""
import tempfile
import unittest
import zipfile
from pathlib import Path

from wp_audit_harness.echograph.candidates import (
    scan_corpus, scan_plugin, slug_version_from_filename)
from wp_audit_harness.echograph.scope import scope_record

MAIN = """<?php
add_action('wp_ajax_nopriv_save_anything', 'save_anything');
function save_anything() {
    $name = $_POST['option_name'];
    $value = sanitize_text_field($_POST['option_value']);
    update_option($name, $value);
}
add_action('wp_ajax_set_role_default', array('Admin', 'set_default'));
class Admin {
    public function set_default() {
        check_ajax_referer('set_default_nonce');
        update_option('default_role', $_POST['role']);
    }
    public function guarded() {
        if (!current_user_can('manage_options')) { return; }
        update_option('siteurl', $_POST['url']);
    }
}
add_action('wp_ajax_guarded_save', array('Admin', 'guarded'));
add_action('wp_ajax_loop_save', 'loop_save');
function loop_save() {
    foreach ($_POST['settings'] as $key => $val) {
        update_option($key, $val);
    }
}
add_action('wp_ajax_via_helper', 'via_helper');
function via_helper() {
    persist_setting($_POST['notice']);
}
function persist_setting($value) {
    update_option('my_notice', $value);
}
add_action('wp_ajax_no_source', 'no_source');
function no_source() {
    update_option('fixed', 'constant');
}
register_rest_route('demo/v1', '/settings', array(
    'methods' => 'POST',
    'callback' => 'rest_save',
    'permission_callback' => '__return_true',
));
function rest_save($request) {
    update_option('admin_email', $request->get_param('email'));
}
"""


def scan():
    return scan_plugin("demo", "1.0", {"demo/demo.php": MAIN},
                       active_installs=50000)


class TestScanPlugin(unittest.TestCase):
    def setUp(self):
        self.result = scan()
        self.cands = self.result["candidates"]
        self.by_entry = {}
        for cand in self.cands:
            self.by_entry.setdefault(
                cand["entrypoint"]["id"], []).append(cand)

    def test_entrypoints_and_resolution(self):
        self.assertEqual(self.result["entrypoints"], 7)
        self.assertEqual(self.result["handlers_resolved"], 7)

    def test_arbitrary_name_nopriv_in_scope(self):
        cand = self.by_entry["wp_ajax_nopriv_save_anything"][0]
        self.assertEqual(cand["sink"]["arg"], 0)
        self.assertEqual(cand["actor"], "anonymous")
        self.assertEqual(cand["source"]["path"], "option_name")
        row = scope_record(cand)
        self.assertEqual(row["verdict"], "in_scope")
        self.assertEqual(row["strength"], "arbitrary")

    def test_sensitive_value_with_nonce_only(self):
        cand = self.by_entry["wp_ajax_set_role_default"][0]
        self.assertEqual(cand["sink"]["arg"], 1)
        self.assertEqual(cand["literals"]["option_name"],
                         "default_role")
        self.assertEqual(cand["guards_observed"][0]["kind"],
                         "nonce")
        row = scope_record(cand)
        self.assertEqual(row["verdict"], "in_scope")
        self.assertEqual(row["strength"], "sensitive_value")

    def test_capability_guard_out_of_scope_actor(self):
        cand = self.by_entry["wp_ajax_guarded_save"][0]
        guards = [g for g in cand["guards_observed"]
                  if g["kind"] == "capability"]
        self.assertTrue(guards and guards[0]["dominates"])
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")

    def test_foreach_name_control(self):
        cand = self.by_entry["wp_ajax_loop_save"][0]
        self.assertEqual(cand["sink"]["arg"], 0)

    def test_helper_expansion(self):
        cand = self.by_entry["wp_ajax_via_helper"][0]
        self.assertEqual(cand["literals"]["option_name"],
                         "my_notice")
        self.assertIn("helper:persist_setting",
                      cand["static_path"])

    def test_no_source_no_candidate(self):
        self.assertNotIn("wp_ajax_no_source", self.by_entry)

    def test_rest_open_permission(self):
        cand = self.by_entry["demo/v1/settings"][0]
        self.assertEqual(cand["actor"], "anonymous")
        self.assertEqual(cand["entrypoint"]
                         ["permission_callback"], "__return_true")
        self.assertEqual(scope_record(cand)["strength"],
                         "sensitive_value")


class TestCorpus(unittest.TestCase):
    def test_slug_version_matching(self):
        installs = {"contact-form-7": 5000000, "smtp": 1000,
                    "3d-flipbook-dflip-lite": 2000}
        self.assertEqual(
            slug_version_from_filename(
                "contact-form-7.5.9.zip", installs),
            ("contact-form-7", "5.9"))
        self.assertEqual(
            slug_version_from_filename("smtp.zip", installs),
            ("smtp", "unknown"))
        self.assertEqual(
            slug_version_from_filename(
                "3d-flipbook-dflip-lite.2.4@37.zip", installs),
            ("3d-flipbook-dflip-lite", "2.4@37"))
        self.assertEqual(
            slug_version_from_filename(
                "unknown-plugin.2.4@37.zip", installs),
            ("unknown-plugin.2.4@37", "unknown"))

    def test_scan_corpus_filters_installs_and_vendor(self):
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(Path(tmp, "demo.1.0.zip"),
                                 "w") as z:
                z.writestr("demo/demo.php", MAIN)
                z.writestr("demo/vendor/lib.php", MAIN)
            with zipfile.ZipFile(Path(tmp, "tiny.1.0.zip"),
                                 "w") as z:
                z.writestr("tiny/tiny.php", MAIN)
            result = scan_corpus(
                tmp, {"demo": 50000, "tiny": 10})
            summary = result["summary"]
            self.assertEqual(summary["plugins_scanned"], 1)
            self.assertEqual(summary["zips_skipped_below_min"], 1)
            self.assertEqual(summary["php_files"], 1)
            self.assertGreaterEqual(summary["in_scope"], 4)
            self.assertTrue(summary["top"])


if __name__ == "__main__":
    unittest.main()
