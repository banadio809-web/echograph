import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import normalize

REG = "add_action('wp_ajax_x_save', ['Model', 'save']);"
HANDLER = """
class Model {
    public static function save() {
        if (!wp_verify_nonce($_POST['nonce'], 'x_save')) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
"""


def scan(files):
    result = scan_plugin("x-plugin", "1.0", files, active_installs=10000)
    assert len(result["candidates"]) == 1, result
    return result["candidates"][0]


def nonce_guard(c):
    return [g for g in c["guards_observed"]
            if g["kind"] == "nonce"][0]


TEMPLATE = {"html/page.html.php":
            "<div data-nonce=\"<?php echo wp_create_nonce('x_save'); ?>\"></div>"}


def page_files(cap_expr):
    files = dict(TEMPLATE)
    files["a.php"] = """<?php
class Plugin {
    public function getAccessCapability() {
        return empty($this->settings->level)
            ? 'manage_options' : $this->settings->level;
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
        add_menu_page('X', 'X', %s, 'x', [$this, 'render']);
    }
    public function render() { Page::createInstance(); }
}
""" % cap_expr + HANDLER + REG
    return files


class TestTemplateMint(unittest.TestCase):
    def test_menu_cap_provider_admin_only(self):
        c = scan(page_files("$plugin->getAccessCapability()"))
        g = nonce_guard(c)
        self.assertEqual(g["exposure"], "admin_only")
        self.assertIn("manage_options", g["mint_caps"])

    def test_menu_cap_unresolved_unknown_not_exposed(self):
        c = scan(page_files("$cap"))
        self.assertEqual(nonce_guard(c)["exposure"], "unknown")

    def test_menu_cap_low_exposed(self):
        c = scan(page_files("'read'"))
        self.assertEqual(nonce_guard(c)["exposure"], "exposed")


def route_files(route):
    return {"a.php": """<?php
class Rest {
    protected function addNonce($route) {
        $this->table[$route] = wp_create_nonce('x_' . $route);
    }
    public function registerRoute($route) {
        $this->addNonce($route);
    }
    public function boot() {
        $this->registerRoute('%s');
    }
}
add_action('wp_enqueue_scripts', ['Rest', 'boot']);
""" % route + HANDLER.replace("x_save", "x_installer") + REG}


class TestParamDomainMint(unittest.TestCase):
    def test_route_domain_excludes_installer(self):
        c = scan(route_files("/markers"))
        g = nonce_guard(c)
        self.assertEqual(g["detail"], "x_installer")
        self.assertNotEqual(g["exposure"], "exposed")
        self.assertEqual(g["mint_sites"], [])

    def test_route_domain_matching_route_keeps_site(self):
        c = scan(route_files("installer"))
        g = nonce_guard(c)
        self.assertEqual(len(g["mint_sites"]), 1)


if __name__ == "__main__":
    unittest.main()
