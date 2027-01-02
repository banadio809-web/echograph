import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import guard_state, normalize

REG = "add_action('wp_ajax_x_save', ['Model', 'save']);"


def scan(files):
    if isinstance(files, str):
        if not files.lstrip().startswith("<?php"):
            files = "<?php\n" + files
        files = {"a.php": files}
    result = scan_plugin("x-plugin", "1.0", files, active_installs=10000)
    assert len(result["candidates"]) == 1, result
    return result["candidates"][0]


def verdict(c):
    return normalize(c)["verdict"]


def cap_guards(c):
    return [g for g in c["guards_observed"] if g["kind"] == "capability"]


class TestGlobalSingletonPredicate(unittest.TestCase):
    FILES = {"a.php": """<?php
class Plugin {
    public function isUserAllowedToEdit() {
        return current_user_can($this->getAccessCapability());
    }
    public function getAccessCapability() {
        return (empty($this->settings->access_level)
            ? 'manage_options' : $this->settings->access_level);
    }
}
function x_mint_nonce() {
    echo wp_create_nonce('x_save');
}
add_action('wp_enqueue_scripts', 'x_mint_nonce');
class Model {
    public static function save() {
        global $plugin;
        if (!wp_verify_nonce($_POST['nonce'], 'x_save')) { exit; }
        if (!$plugin->isUserAllowedToEdit()) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
function x_render() { return wp_create_nonce('x_save'); }
""" + REG}

    def test_resolves_to_default_cap(self):
        c = scan(self.FILES)
        self.assertEqual(verdict(c), "out_of_scope_actor")
        caps = cap_guards(c)
        self.assertTrue(any(g["detail"] == "manage_options"
                            and g["dominates"] for g in caps), caps)

    def test_ignored_return_stays_weak(self):
        files = {"a.php": self.FILES["a.php"].replace(
            "if (!$plugin->isUserAllowedToEdit()) { exit; }",
            "$plugin->isUserAllowedToEdit();")}
        c = scan(files)
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_ambiguous_definitions_stay_weak(self):
        files = {"a.php": self.FILES["a.php"] + """
class Other {
    public function isUserAllowedToEdit() {
        return current_user_can('read');
    }
}
"""}
        c = scan(files)
        self.assertEqual(verdict(c), "in_scope_weak")


class TestTernaryDefaultCap(unittest.TestCase):
    def run_body(self, cap_expr):
        return scan({"a.php": """<?php
class Model {
    public static function save() {
        if (!current_user_can(%s)) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
""" % cap_expr + REG})

    def test_empty_ternary(self):
        c = self.run_body(
            "empty($s->level) ? 'manage_options' : $s->level")
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_not_empty_ternary(self):
        c = self.run_body(
            "!empty($s->level) ? $s->level : 'manage_options'")
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_elvis(self):
        c = self.run_body("$s->level ?: 'manage_options'")
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_low_default_stays_weak(self):
        c = self.run_body("empty($s->level) ? 'read' : $s->level")
        self.assertEqual(verdict(c), "in_scope_weak")


class TestProviderPassthrough(unittest.TestCase):
    def test_filter_passthrough(self):
        c = scan({"a.php": """<?php
function x_capability($cap, $context) {
    return apply_filters('x_capability', $cap, $context);
}
class Model {
    public static function save() {
        if (!current_user_can(x_capability('manage_options', 'save'))) {
            exit;
        }
        update_option('x_settings', $_POST['v']);
    }
}
""" + REG})
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_provider_returning_other_stays_dynamic(self):
        c = scan({"a.php": """<?php
function x_capability($cap, $context) {
    return $context;
}
class Model {
    public static function save() {
        if (!current_user_can(x_capability('manage_options', 'save'))) {
            exit;
        }
        update_option('x_settings', $_POST['v']);
    }
}
""" + REG})
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertEqual(guard_state(normalize(c)),
                         "capability_dynamic_unresolved")


class TestFrontierCapVocabulary(unittest.TestCase):
    def test_administrator_role_cap(self):
        c = scan({"a.php": """<?php
class Model {
    public static function save() {
        if (!current_user_can('administrator')) { exit; }
        update_option('x_settings', $_POST['v']);
    }
}
""" + REG})
        self.assertEqual(verdict(c), "out_of_scope_actor")


if __name__ == "__main__":
    unittest.main()
