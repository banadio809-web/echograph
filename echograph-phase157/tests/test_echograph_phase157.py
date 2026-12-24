import unittest

from wp_audit_harness.echograph.candidates import scan_plugin
from wp_audit_harness.echograph.frontier import (
    guard_state, normalize,
)
from wp_audit_harness.echograph.scope import scope_record

REG = "add_action('wp_ajax_x_save', ['Model', 'save']);"


def handler(body, extra=""):
    return {"a.php": "<?php class Model {"
                     " public static function save() { "
                     + body + " } " + extra + " } " + REG}


def scan(files, count=1):
    result = scan_plugin("x-plugin", "1.0", files,
                         active_installs=10000)
    assert len(result["candidates"]) == count, result
    return result["candidates"]


def one(files):
    return scan(files)[0]


def verdict(candidate):
    return normalize(candidate)["verdict"]


def state(candidate):
    return guard_state(normalize(candidate))


def guards(candidate, kind=None):
    out = candidate["guards_observed"]
    if kind:
        out = [g for g in out if g["kind"] == kind]
    return out


class TestCapabilityFilter(unittest.TestCase):
    def test_positive(self):
        c = one(handler(
            "if (apply_filters('x_can',"
            " current_user_can('manage_options'))) {"
            " update_option('x_settings', $_POST['v']); }"))
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(state(c), "capability_dominating")
        self.assertEqual(guards(c, "capability")[0]["filter_tag"],
                         "x_can")

    def test_negated_terminating(self):
        c = one(handler(
            "if (!apply_filters('x_can',"
            " current_user_can('manage_options'))) { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_assigned(self):
        c = one(handler(
            "$ok = apply_filters('x_can',"
            " current_user_can('manage_options'));"
            " if (!$ok) { return; }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_or_die(self):
        c = one(handler(
            "apply_filters('x_can',"
            " current_user_can('manage_options')) || wp_die();"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_return_true_override_stays(self):
        c = one(handler(
            "if (apply_filters('x_can',"
            " current_user_can('manage_options'))) {"
            " update_option('x_settings', $_POST['v']); }",
            extra="public static function boot() {"
                  " add_filter('x_can', '__return_true'); }"))
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertFalse(guards(c, "capability")[0]["dominates"])

    def test_or_force_bypass_stays(self):
        c = one(handler(
            "if (current_user_can('manage_options')"
            " || !empty($_POST['force'])) {"
            " update_option('x_settings', $_POST['v']); }"))
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertFalse(guards(c, "capability")[0]["dominates"])

    def test_and_force_terminating_stays(self):
        c = one(handler(
            "if (!current_user_can('manage_options')"
            " && !empty($_POST['force'])) { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "in_scope_weak")


class TestTokenGuards(unittest.TestCase):
    def test_strict_option_secret(self):
        c = one(handler(
            "$secret = get_option('x_secret');"
            " if (!isset($_POST['token'])"
            " || $_POST['token'] !== $secret) { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(state(c), "token_guard")
        self.assertTrue(guards(c, "token")[0]["fails_closed"])

    def test_strict_empty_default_unproven(self):
        c = one(handler(
            "$secret = get_option('x_secret', '');"
            " if (($_POST['token'] ?? '') !== $secret)"
            " { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(state(c), "token_guard_unproven")
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_hash_equals_nonempty_secret(self):
        c = one(handler(
            "$secret = get_option('x_secret');"
            " if (empty($secret)"
            " || !hash_equals($secret, $_POST['token'] ?? ''))"
            " { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertTrue(
            guards(c, "token")[0]["empty_secret_checked"])

    def test_hash_equals_maybe_empty_stays(self):
        c = one(handler(
            "$secret = get_option('x_secret');"
            " if (!hash_equals($secret, $_POST['token'] ?? ''))"
            " { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(state(c), "token_guard_unproven")
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_hash_equals_provided_nonempty(self):
        c = one(handler(
            "$secret = get_option('x_secret');"
            " if (empty($_POST['token'])"
            " || !hash_equals($secret, $_POST['token']))"
            " { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_loose_post_unproven(self):
        c = one(handler(
            "$secret = get_option('x_secret');"
            " if ($_POST['token'] != $secret) { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(state(c), "token_guard_unproven")

    def test_loose_header_nonempty_secret(self):
        c = one(handler(
            "$secret = get_option('x_secret');"
            " $h = $_SERVER['HTTP_X_TOKEN'] ?? '';"
            " if (empty($secret) || $h != $secret) { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(guards(c, "token")[0]["comparison"],
                         "loose_header")

    def test_hardcoded_token_is_not_a_guard(self):
        c = one(handler(
            "if (($_POST['token'] ?? '') !== 'abc123secret')"
            " { wp_die(); }"
            " update_option('x_settings', $_POST['v']);"))
        self.assertEqual(guards(c, "token"), [])
        self.assertEqual(verdict(c), "in_scope_weak")


class TestDynamicFilterName(unittest.TestCase):
    def test_dynamic_tag_fixed_default(self):
        c = one(handler(
            "update_option(apply_filters($_POST['tag'],"
            " 'x_settings'), $_POST['v']);"))
        self.assertEqual(
            c["literals"]["option_name"], "x_settings")
        self.assertEqual(c["name_control"]["kind"],
                         "allowlisted")

    def test_dynamic_tag_tainted_default(self):
        c = one(handler(
            "update_option(apply_filters($_POST['tag'],"
            " $_POST['name']), $_POST['v']);"))
        self.assertEqual(verdict(c), "in_scope")
        self.assertEqual(c["name_control"]["kind"], "full")

    def test_registered_literal_sensitive_allowlist(self):
        c = one({"a.php":
                 "<?php class Model {"
                 " public static function save() {"
                 "  update_option(apply_filters('x_name',"
                 "   'x_settings'), $_POST['v']); }"
                 " public static function names($v) {"
                 "  return 'default_role'; }"
                 " public static function boot() {"
                 "  add_filter('x_name', ['Model', 'names']); }"
                 " } " + REG})
        self.assertEqual(verdict(c), "in_scope")
        self.assertIn("default_role",
                      c["name_control"]["allowlist"])


class TestNonceExposure(unittest.TestCase):
    def plugin(self, mint, boot):
        return {"a.php":
                "<?php class Model {"
                " public static function save() {"
                "  check_ajax_referer('x_nonce');"
                "  update_option('x_settings', $_POST['v']); }"
                " public static function page() { " + mint + " }"
                " public static function boot() { " + boot + " }"
                " } " + REG}

    def test_admin_menu_mint(self):
        c = one(self.plugin(
            "wp_nonce_field('x_nonce');",
            "add_options_page('X', 'X', 'manage_options',"
            " 'x', ['Model', 'page']);"))
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(state(c), "nonce_admin_only")
        self.assertEqual(guards(c, "nonce")[0]["mint_caps"],
                         ["manage_options"])

    def test_frontend_mint_stays(self):
        c = one({"a.php":
                 "<?php class Model {"
                 " public static function save() {"
                 "  check_ajax_referer('x_nonce');"
                 "  update_option('x_settings', $_POST['v']); }"
                 " public static function form() {"
                 "  wp_nonce_field('x_nonce'); }"
                 " public static function boot() {"
                 "  add_shortcode('x_form', ['Model', 'form']); }"
                 " } " + REG})
        self.assertEqual(state(c), "nonce_only")
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_low_cap_mint_stays(self):
        c = one(self.plugin(
            "if (current_user_can('read')) {"
            " wp_nonce_field('x_nonce'); }",
            "add_menu_page('X', 'X', 'read', 'x',"
            " ['Model', 'page']);"))
        self.assertEqual(state(c), "nonce_only")
        self.assertEqual(verdict(c), "in_scope_weak")


class TestRestPermission(unittest.TestCase):
    def rest(self, perm):
        return {"a.php":
                "<?php class Model {"
                " public static function save($r) {"
                "  update_option('x_settings',"
                "   $r->get_param('v')); }"
                " public static function perm($r) { " + perm + " }"
                " public static function boot() {"
                "  $args = ['methods' => 'POST',"
                "   'callback' => ['Model', 'save'],"
                "   'permission_callback' => ['Model', 'perm']];"
                "  register_rest_route('x/v1', '/save', $args); }"
                " }"}

    def test_shared_args_capability(self):
        c = one(self.rest(
            "return current_user_can('manage_options');"))
        self.assertEqual(verdict(c), "out_of_scope_actor")

    def test_return_true_bypass_is_anonymous(self):
        c = one(self.rest(
            "if (!empty($_GET['debug'])) { return true; }"
            " return current_user_can('manage_options');"))
        self.assertEqual(c["actor"], "anonymous")
        self.assertEqual(verdict(c), "in_scope_weak")
        self.assertFalse(
            guards(c, "capability")[0]["dominates"])

    def test_logged_in_bypass_is_not_anonymous(self):
        c = one(self.rest(
            "if (is_user_logged_in()) { return true; }"
            " return current_user_can('manage_options');"))
        self.assertNotEqual(c["actor"], "anonymous")
        self.assertEqual(verdict(c), "in_scope_weak")

    def test_token_permission(self):
        c = one(self.rest(
            "$secret = get_option('x_secret');"
            " return !empty($secret) && hash_equals($secret,"
            "  $r->get_header('x-token') ?? '');"))
        self.assertEqual(verdict(c), "out_of_scope_actor")
        self.assertEqual(state(c), "token_guard")

    def test_capability_filter_permission(self):
        c = one({"a.php":
                 "<?php class Model {"
                 " public static function save($r) {"
                 "  update_option('x_settings',"
                 "   $r->get_param('v')); }"
                 " public static function boot() {"
                 "  register_rest_route('x/v1', '/save',"
                 "   ['methods' => 'POST',"
                 "    'callback' => ['Model', 'save'],"
                 "    'permission_callback' => function() {"
                 "     return apply_filters('x_can',"
                 "      current_user_can('manage_options')); }]); }"
                 " }"})
        self.assertEqual(verdict(c), "out_of_scope_actor")


class TestDelegatedGuards(unittest.TestCase):
    def test_siteground_authenticate_hmac(self):
        c = one({"a.php": """<?php
class Api {
 public function authenticate($raw) {
  $data = json_decode($raw, true);
  $psk = get_option('sg_psk');
  if (empty($psk) || empty($data['auth'])) { wp_die(); }
  $expected = sha1($this->prepare($data) . $psk);
  if (!hash_equals($expected, $data['auth'])) { wp_die(); }
 }
 public function prepare($d) { return $d['cmd']; }
}
class Transfer {
 private $api_service;
 public function __construct() {
  $this->api_service = new Api();
 }
 public function endpoint() {
  if (empty($_POST['data'])) { wp_die(); }
  $this->api_service->authenticate(
      stripcslashes($_POST['data']));
  $data = json_decode($_POST['data'], true);
  update_option('sg_progress', $data['progress']);
 }
 public static function boot() {
  add_action('wp_ajax_nopriv_sg_status',
             [new Transfer(), 'endpoint']);
 }
}
"""})
        self.assertEqual(verdict(c), "out_of_scope_actor")
        token = guards(c, "token")[0]
        self.assertEqual(token["via"], "authenticate")
        self.assertEqual(token["secret_source"],
                         "derived_get_option")
        self.assertTrue(token["fails_closed"])
        self.assertEqual(
            scope_record(c)["actor_requirement"], "above_low")

    def test_background_maybe_handle_dynamic_nonce(self):
        candidates = scan({"a.php": """<?php
abstract class AsyncReq {
 protected $identifier = 'x_bg';
 public function maybe_handle() {
  check_ajax_referer($this->identifier, 'nonce');
  $this->handle();
  wp_die();
 }
 abstract protected function handle();
}
class Bg extends AsyncReq {
 protected $identifier = 'x_bg';
 protected function handle() {
  update_option('x_settings', $_POST['v']);
 }
 public function boot() {
  add_action('wp_ajax_x_bg', [$this, 'maybe_handle']);
  add_action('wp_ajax_nopriv_x_bg', [$this, 'maybe_handle']);
 }
}
"""}, count=2)
        actors = {c["actor"] for c in candidates}
        self.assertEqual(actors, {"subscriber", "anonymous"})
        for c in candidates:
            nonce = guards(c, "nonce")[0]
            self.assertEqual(nonce["detail"], "x_bg")
            self.assertTrue(nonce["dominates"])
            self.assertEqual(state(c), "nonce_only")


if __name__ == "__main__":
    unittest.main()
