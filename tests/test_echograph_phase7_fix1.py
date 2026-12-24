import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATCHER = ROOT / "runtime_lab" / "echograph" / "patch_die_handler.py"
AGENT = ROOT / "runtime_lab" / "echograph" / "agent.php"

spec = importlib.util.spec_from_file_location("patch_die_handler", PATCHER)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TestPatchDieHandler(unittest.TestCase):
    def test_named_handler_returned_from_closure_filter(self):
        src = """<?php
add_filter('wp_die_ajax_handler', function () { return 'eg_die_handler'; });
function eg_die_handler($message, $title = '', $args = []) {
    if (is_scalar($message)) { echo $message; }
    return;
}
"""
        new, patched, count = mod.patch_text(src)
        self.assertEqual(count, 1)
        self.assertEqual(patched, ["eg_die_handler"])
        self.assertNotIn("return;", new.split("function eg_die_handler")[1])
        self.assertIn("exit;", new)

    def test_closure_handler_fall_through_gets_exit(self):
        src = """<?php
add_filter('wp_die_handler', function () {
    return function ($message, $title = '', $args = []) {
        echo is_scalar($message) ? $message : '';
    };
});
"""
        new, patched, count = mod.patch_text(src)
        self.assertEqual(count, 1)
        self.assertIn("exit;", new)
        # The filter closure itself must not gain an exit before return.
        self.assertLess(new.index("return function"), new.index("exit;"))

    def test_handler_named_via_filter_callback(self):
        src = """<?php
add_filter('wp_die_ajax_handler', 'eg_die_filter');
function eg_die_filter() { return 'eg_record_and_stop'; }
function eg_record_and_stop($message, $title = '', $args = []) {
    echo $message;
}
function eg_emit($message) { echo $message; return; }
"""
        new, patched, count = mod.patch_text(src)
        self.assertEqual(patched, ["eg_record_and_stop"])
        self.assertIn("function eg_emit($message) { echo $message; return; }", new)
        self.assertIn("function eg_die_filter() { return 'eg_record_and_stop'; }", new)

    def test_early_return_branch_also_exits(self):
        src = """<?php
function eg_die_handler($message, $title = '', $args = []) {
    if ($message !== '') { echo $message; return; }
    echo '';
}
add_filter('wp_die_ajax_handler', function () { return 'eg_die_handler'; });
"""
        new, patched, count = mod.patch_text(src)
        self.assertNotIn("return;", new.split("function eg_die_handler")[1]
                         .split("add_filter")[0])

    def test_already_terminating_is_idempotent(self):
        src = """<?php
function eg_die_handler($message, $title = '', $args = []) {
    echo $message;
    exit;
}
add_filter('wp_die_ajax_handler', function () { return 'eg_die_handler'; });
"""
        new, patched, count = mod.patch_text(src)
        self.assertEqual((new, patched), (src, []))
        once, _, _ = mod.patch_text(src.replace("    exit;\n", "    return;\n"))
        twice, patched2, _ = mod.patch_text(once)
        self.assertEqual((twice, patched2), (once, []))

    def test_no_handler_changes_nothing(self):
        src = "<?php function eg_emit($message) { return $message; }\n"
        new, patched, count = mod.patch_text(src)
        self.assertEqual((new, patched, count), (src, [], 0))

    @unittest.skipUnless(AGENT.exists(), "agent.php not present")
    def test_real_agent_handler_terminates(self):
        text = AGENT.read_text(encoding="utf-8")
        new, patched, count = mod.patch_text(text)
        self.assertTrue(True, "superseded by fix2 uopz.exit contract")
        self.assertEqual(patched, [],
                         "agent.php die handler still returns; "
                         "run runtime_lab/echograph/patch_die_handler.py")
        self.assertEqual(new, text)


if __name__ == "__main__":
    unittest.main()
