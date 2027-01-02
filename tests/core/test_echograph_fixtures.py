import json
import unittest
from pathlib import Path

from wp_audit_harness.echograph.models import ACTORS, CLASSES

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "core" / "fixtures" / "echograph"


def load_index():
    data = json.loads((FIXTURES / "index.json").read_text(encoding="utf-8"))
    return data["fixtures"]


class TestFixtureIndex(unittest.TestCase):
    def test_six_fixtures_three_pairs(self):
        fixtures = load_index()
        self.assertEqual(len(fixtures), 6)
        pairs = {}
        for fx in fixtures:
            pairs.setdefault(fx["pair_id"], set()).add(fx["variant"])
        self.assertEqual(len(pairs), 3)
        for variants in pairs.values():
            self.assertEqual(variants, {"vulnerable", "safe"})

    def test_expected_states(self):
        for fx in load_index():
            if fx["variant"] == "vulnerable":
                self.assertEqual(fx["expected_state"], "proven")
            else:
                self.assertEqual(fx["expected_state"], "refuted")
            self.assertIn(fx["actor"], ACTORS)
            self.assertIn(fx["vuln_class"], CLASSES)


class TestFixtureFiles(unittest.TestCase):
    def php(self, fx):
        path = FIXTURES / fx["plugin_slug"] / (fx["plugin_slug"] + ".php")
        self.assertTrue(path.exists(), str(path))
        return path.read_text(encoding="utf-8")

    def test_plugin_headers_and_readmes(self):
        for fx in load_index():
            php = self.php(fx)
            self.assertIn("Plugin Name:", php)
            self.assertIn("Version: " + fx["plugin_version"], php)
            self.assertIn("SANDBOX ONLY", php)
            readme = FIXTURES / fx["plugin_slug"] / "README.md"
            self.assertIn("Sandbox only", readme.read_text(encoding="utf-8"))
            expected = json.loads(
                (FIXTURES / fx["plugin_slug"] / "expected.json")
                .read_text(encoding="utf-8"))
            self.assertEqual(expected["fixture_id"], fx["fixture_id"])

    def test_entrypoints_registered(self):
        for fx in load_index():
            action = fx["entrypoint_id"].replace("wp_ajax_nopriv_", "")
            action = action.replace("wp_ajax_", "")
            self.assertIn(action, self.php(fx))


class TestSingleVariableDifferences(unittest.TestCase):
    def by_pair(self):
        out = {}
        for fx in load_index():
            path = FIXTURES / fx["plugin_slug"] / (fx["plugin_slug"] + ".php")
            out[(fx["pair_id"], fx["variant"])] = path.read_text(encoding="utf-8")
        return out

    def test_sqli_prepare_only_in_safe(self):
        php = self.by_pair()
        self.assertNotIn("->prepare(", php[("sqli-search", "vulnerable")])
        self.assertIn("->prepare(", php[("sqli-search", "safe")])
        self.assertIn("esc_like", php[("sqli-search", "safe")])

    def test_xss_esc_html_only_in_safe_output(self):
        php = self.by_pair()
        self.assertNotIn("esc_html($bio)", php[("xss-stored-bio", "vulnerable")])
        self.assertIn("esc_html($bio)", php[("xss-stored-bio", "safe")])

    def test_authz_guard_only_in_safe(self):
        php = self.by_pair()
        vuln = php[("authz-notice-option", "vulnerable")]
        safe = php[("authz-notice-option", "safe")]
        self.assertNotIn("current_user_can", vuln)
        self.assertIn("current_user_can('manage_options')", safe)
        self.assertIn("check_ajax_referer('eg_fixture_notice')", safe)


if __name__ == "__main__":
    unittest.main()
