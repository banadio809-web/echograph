"""EchoGraph Phase 14: selection taint, foreach key sets,
capability resolution through methods/filters/constants."""
import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.scope import scope_record
from wp_audit_harness.echograph.candidate_extractor import allowlist_sites

MAIN = """<?php
add_action('admin_post_ai_use', array('AI', 'handle_use'));
add_action('wp_ajax_trp_save', 'trp_save');
add_action('wp_ajax_aip_save', array('Aip', 'save'));
add_action('wp_ajax_direct', 'direct');
class Admin {
    public static function cap() {
        return 'manage_woocommerce';
    }
}
class AI {
    private static function guard($task) {
        check_admin_referer('ai_' . $task);
        if (!current_user_can(Admin::cap())) {
            wp_die('no');
        }
    }
    private static function saved() {
        return get_transient('ai_suggest');
    }
    public static function handle_use() {
        self::guard('use');
        $saved = self::saved();
        $i = isset($_POST['i']) ? absint($_POST['i']) : -1;
        if (!$saved || !isset($saved['list'][$i])) {
            wp_safe_redirect('/');
            exit;
        }
        $s = $saved['list'][$i];
        $target = $saved['target'];
        $pairs = array();
        if ('all' === $target) {
            $pairs = array(
                'labels_all_single' => $s['single'],
                'labels_all_archive' => $s['shop'],
            );
        } elseif (0 === strpos($target, 'type:')) {
            $type = substr($target, 5);
            $pairs = array(
                PerType::option_key('single', $type, '')
                    => $s['single'],
            );
        }
        foreach ($pairs as $key => $value) {
            if ('' !== $value) {
                update_option($key, $value);
            }
        }
    }
}
function trp_save() {
    check_ajax_referer('trp_save');
    if (!current_user_can(
            apply_filters('trp_capability',
                          'manage_options'))) {
        wp_die('no');
    }
    update_option('trp_settings', $_POST['scope']);
}
class Aip {
    private const CAP_MANAGE = 'manage_options';
    public function save() {
        check_ajax_referer('aip_save');
        if (!current_user_can(self::CAP_MANAGE)) {
            wp_die('no');
        }
        update_option('aip_settings', $_POST['enabled']);
    }
}
class Other {
    private const CAP_MANAGE = 'edit_posts';
}
function direct() {
    $name = $_POST['name'];
    $data = $_POST['data'];
    update_option($name, $data[$_POST['k']]);
}
"""


class TestPhase14(unittest.TestCase):
    def setUp(self):
        self.cands = scan_plugin(
            "demo", "1.0", {"demo/demo.php": MAIN},
            active_installs=50000)["candidates"]
        self.by_entry = {}
        for cand in self.cands:
            self.by_entry.setdefault(
                cand["entrypoint"]["id"], []).append(cand)

    def test_ai_use_killed_three_ways(self):
        cand = self.by_entry["admin_post_ai_use"][0]
        self.assertEqual(cand["name_control"]["kind"],
                         "allowlisted")
        self.assertIn("labels_all_single",
                      cand["name_control"]["allowlist"])
        caps = [g["detail"] for g in cand["guards_observed"]
                if g["kind"] == "capability"]
        self.assertIn("manage_woocommerce", caps)
        nonces = [g["detail"] for g in cand["guards_observed"]
                  if g["kind"] == "nonce"]
        self.assertIn("ai_*", nonces)
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")

    def test_apply_filters_default_cap(self):
        cand = self.by_entry["wp_ajax_trp_save"][0]
        caps = [g["detail"] for g in cand["guards_observed"]
                if g["kind"] == "capability"]
        self.assertIn("manage_options", caps)
        self.assertEqual(scope_record(cand)["verdict"],
                         "out_of_scope_actor")

    def test_class_scoped_constant_cap(self):
        cand = self.by_entry["wp_ajax_aip_save"][0]
        caps = [g["detail"] for g in cand["guards_observed"]
                if g["kind"] == "capability"]
        self.assertIn("manage_options", caps)

    def test_direct_source_still_full(self):
        cand = self.by_entry["wp_ajax_direct"][0]
        self.assertEqual(cand["name_control"]["kind"], "full")
        self.assertEqual(scope_record(cand)["verdict"],
                         "in_scope")

    def test_triage_no_allowlist_noise(self):
        cand = self.by_entry["wp_ajax_direct"][0]
        self.assertEqual(
            allowlist_sites(cand, {"demo/demo.php": MAIN}), [])


if __name__ == "__main__":
    unittest.main()
