import json
import tempfile
import unittest
from pathlib import Path

from cog4_gates.pipeline import _candidates_fingerprint
from wp_audit_harness.echograph.candidates import scan_plugin

MAIN = """<?php
add_action('wp_ajax_nopriv_save_anything', 'save_anything');
function save_anything() {
    $name = $_POST['option_name'];
    $value = sanitize_text_field($_POST['option_value']);
    update_option($name, $value);
}
add_action('wp_ajax_guarded_save', 'guarded_save');
function guarded_save() {
    if (!current_user_can('manage_options')) { return; }
    update_option('siteurl', $_POST['url']);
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

GOLDEN = Path(__file__).with_name("candidates_golden.json")


class TestCandidatesGolden(unittest.TestCase):
    def test_scan_plugin_matches_golden(self):
        res = scan_plugin("demo", "1.0", {"demo/demo.php": MAIN}, active_installs=50000)
        actual = json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False) + chr(10)
        expected = GOLDEN.read_text(encoding="utf-8")
        self.assertEqual(actual, expected)
        self.assertEqual(res["entrypoints"], 4)
        self.assertEqual(len(res["candidates"]), 3)


class TestCandidatesFingerprint(unittest.TestCase):
    def test_file_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "wp_audit_harness" / "echograph" / "candidates.py"
            f.parent.mkdir(parents=True)
            f.write_text("x = 1\n", encoding="utf-8")
            before = _candidates_fingerprint(root)
            f.write_text("x = 2\n", encoding="utf-8")
            self.assertNotEqual(before, _candidates_fingerprint(root))

    def test_package_tree_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "wp_audit_harness" / "echograph" / "candidates"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("x = 1\n", encoding="utf-8")
            (pkg / "taint.py").write_text("y = 1\n", encoding="utf-8")
            before = _candidates_fingerprint(root)
            (pkg / "taint.py").write_text("y = 2\n", encoding="utf-8")
            self.assertNotEqual(before, _candidates_fingerprint(root))
            (pkg / "rules").mkdir()
            (pkg / "rules" / "x.py").write_text("z = 1\n", encoding="utf-8")
            after = _candidates_fingerprint(root)
            (pkg / "rules" / "x.py").write_text("z = 2\n", encoding="utf-8")
            self.assertNotEqual(after, _candidates_fingerprint(root))


if __name__ == "__main__":
    unittest.main()
