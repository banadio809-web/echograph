import unittest

from tests.core.test_echograph_phase159 import (
    HANDLER, REG, TEMPLATE, nonce_guard, scan)


def hook_files(fire_body, register=""):
    files = dict(TEMPLATE)
    files["a.php"] = """<?php
class Plugin {
    public function getAccessCapability() {
        return (empty($this->settings->level)
            ? 'manage_options' : $this->settings->level);
    }
}
class Page {
    public function __construct() {
        $doc->loadPHPFile($engine->getTemplate('page.html.php'));
    }
    public static function createInstance() { return new static(); }
}
class Admin {
    public function boot() {
        global $plugin;
        add_menu_page('X', 'X', $plugin->getAccessCapability(),
                      'x', [$this, 'render']);
        %s
    }
    public function render() { %s }
}
add_action('x_create_page', function() {
    Page::createInstance();
});
""" % (register, fire_body) + HANDLER + REG
    return files


class TestClosureHookFactory(unittest.TestCase):
    def test_hook_fired_from_menu_callback_admin_only(self):
        c = scan(hook_files("do_action('x_create_page');"))
        g = nonce_guard(c)
        self.assertEqual(g["exposure"], "admin_only")
        self.assertIn("manage_options", g["mint_caps"])

    def test_hook_fired_from_frontend_closure_exposed(self):
        c = scan(hook_files(
            "",
            "add_action('wp_enqueue_scripts', "
            "function() { do_action('x_create_page'); });"))
        self.assertEqual(nonce_guard(c)["exposure"], "exposed")

    def test_hook_never_fired_unknown(self):
        c = scan(hook_files(""))
        self.assertEqual(nonce_guard(c)["exposure"], "unknown")


if __name__ == "__main__":
    unittest.main()
