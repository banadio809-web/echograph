import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import (
    frontier_score, guard_state, normalize)

UPDATE = "update_option('x_settings', $_POST['v']);"
HANDLER = "check_ajax_referer('x_save_nonce');\n" + UPDATE

def run(handler, extra=""):
    body = extra + """
class Model {
    public static function save() {
        %s
    }
}
add_action('wp_ajax_x_save', ['Model', 'save']);
""" % handler
    files = {'a.php': '<?php\n' + body}
    result = scan_plugin('x-plugin', '1.0', files,
                         active_installs=10000)
    assert len(result['candidates']) == 1, result
    return normalize(result['candidates'][0])

def nonce_guard(row):
    return [g for g in row['guards']
            if g.get('kind') == 'nonce'][0]

class TestUnmintedNonce(unittest.TestCase):
    def test_unminted_literal_goes_out(self):
        row = run(HANDLER)
        self.assertEqual(row['verdict'], 'out_of_scope_actor')
        guard = nonce_guard(row)
        self.assertEqual(guard['exposure'], 'unminted')
        self.assertEqual(guard['mint_sites'], [])
        self.assertEqual(guard_state(row), 'nonce_unminted')
        _, state, _, reasons = frontier_score(row)
        self.assertEqual(state, 'nonce_unminted')
        self.assertTrue(any('never minted' in r for r in reasons))

    def test_minted_publicly_stays_weak(self):
        extra = ("function x_form() {"
                 " echo wp_nonce_field('x_save_nonce'); }\n"
                 "add_shortcode('x_form', 'x_form');\n")
        row = run(HANDLER, extra)
        self.assertEqual(row['verdict'], 'in_scope_weak')
        self.assertNotEqual(nonce_guard(row)['exposure'],
                            'unminted')

    def test_dynamic_mint_that_can_match_stays_weak(self):
        extra = ("function x_mint($id) {"
                 " return wp_create_nonce('x_' . $id); }\n")
        row = run(HANDLER, extra)
        self.assertEqual(row['verdict'], 'in_scope_weak')
        guard = nonce_guard(row)
        self.assertNotEqual(guard['exposure'], 'unminted')
        self.assertTrue(guard['mint_sites'])

    def test_prefix_verify_action_stays_weak(self):
        handler = ("check_ajax_referer('x_' . sanitize_text_field("
                   "wp_unslash($_POST['id'])));\n" + UPDATE)
        row = run(handler)
        self.assertEqual(row['verdict'], 'in_scope_weak')

    def test_default_action_stays_weak(self):
        handler = "check_ajax_referer('-1');\n" + UPDATE
        row = run(handler)
        self.assertEqual(row['verdict'], 'in_scope_weak')

    def test_nondominating_unminted_stays_weak(self):
        handler = ("if (!wp_verify_nonce(sanitize_text_field("
                   "wp_unslash($_POST['_wpnonce'])),"
                   " 'x_save_nonce')) { $denied = true; }\n"
                   + UPDATE)
        row = run(handler)
        self.assertEqual(row['verdict'], 'in_scope_weak')
        self.assertFalse(nonce_guard(row)['dominates'])

if __name__ == '__main__':
    unittest.main()
