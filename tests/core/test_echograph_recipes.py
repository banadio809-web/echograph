import json
import tempfile
import unittest
from pathlib import Path

from cog7_seven.scanner_bridge import findings_to_candidates
from wp_audit_harness.echograph.compiler import (
    compile_candidates, load_candidates, load_policies)
from wp_audit_harness.echograph.recipes import (
    RequestRecipe, build_request_recipe, validate_request_recipe)
from wp_audit_harness.echograph.runner import derive_template, run_differential
from wp_audit_harness.echograph.safety import ResourceCaps, SafetyError
from wp_audit_harness.echograph.state import run_state_differential

ROOT = Path(__file__).resolve().parents[2]


class TestRequestRecipe(unittest.TestCase):
    def test_scanner_parameters_flow_to_typed_local_recipe(self):
        candidate, unknown = findings_to_candidates([{
            "plugin_slug": "recipe-fixture",
            "plugin_version": "1.0.0",
            "sha256": "a" * 64,
            "privilege": "subscriber",
            "category": "Broken Access Control",
            "entry": {"kind": "ajax_nopriv",
                      "hook": "wp_ajax_nopriv_recipe_update",
                      "file": "recipe.php", "line": 12},
            "sink": {"name": "update_option", "file": "recipe.php",
                     "line": 24},
            "code_slice": (
                "function recipe_update() { "
                "check_ajax_referer('recipe_update', 'security'); "
                "$message = sanitize_text_field($_POST['message']); "
                "update_option('recipe_canary', $message); }"),
            "evidence": {"taint_sources": ["$_POST[message]"]},
        }])
        self.assertEqual(unknown, [])
        self.assertEqual(candidate[0]["parameters"][0]["name"], "message")
        self.assertEqual(candidate[0]["parameters"][0]["location"], "form")
        recipe = build_request_recipe(candidate[0])
        self.assertIsInstance(RequestRecipe.from_dict(recipe), RequestRecipe)
        self.assertEqual(recipe["method"], "POST")
        self.assertEqual(recipe["path"], "/wp-admin/admin-ajax.php")
        self.assertEqual(recipe["primary_parameter"], "message")
        self.assertEqual(recipe["parameters"][0]["source"], "$_POST['message']")
        self.assertEqual(recipe["authentication"]["nonce"]["parameter"],
                         "security")
        self.assertEqual(recipe["authentication"]["nonce"]["action"],
                         "recipe_update")
        self.assertEqual(recipe["expected_effect"]["kind"], "option_value_change")
        self.assertTrue(recipe["cleanup"]["required"])
        self.assertEqual(recipe["controls"]["positive"]["actor"],
                         "administrator")
        self.assertTrue(recipe["controls"]["negative"]["required"])

    def test_compiler_preserves_recipe_and_runner_uses_only_relative_path(self):
        candidates = load_candidates(
            ROOT / "tests/core/fixtures/echograph/candidates.example.jsonl")
        policies = load_policies(ROOT / "policies/echograph")
        result = compile_candidates(candidates, policies)
        hypothesis = next(item for item in result.hypotheses
                          if item.plugin_slug == "eg-fixture-authz-vuln")
        recipe = hypothesis.genome_constraints["request_recipe"]
        self.assertEqual(recipe["primary_parameter"], "message")
        template = derive_template(hypothesis.to_dict())
        self.assertEqual(template["path"], "/wp-admin/admin-ajax.php")
        self.assertEqual(template["params"]["action"],
                         "eg_fixture_update_notice")
        self.assertEqual(template["method"], "POST")

    def test_missing_extraction_is_explicit_and_never_guessed_as_url(self):
        recipe = build_request_recipe({
            "plugin_slug": "unknown-route",
            "entrypoint": {"kind": "shortcode", "id": "render_widget"},
            "source": {"kind": "stored", "path": "post_content"},
            "sink": {"target": "echo", "site": "plugin.php:10"},
        })
        self.assertEqual(recipe["status"], "incomplete")
        self.assertIn("request_path", recipe["missing"])
        self.assertIn("primary_parameter", recipe["missing"])
        with self.assertRaises(ValueError):
            validate_request_recipe({**recipe, "path": "https://example.com"})

    def test_schema_and_recipe_reject_remote_or_unsafe_paths(self):
        candidate = {
            "plugin_slug": "local-test",
            "entrypoint": {"kind": "ajax",
                           "id": "wp_ajax_nopriv_local_save"},
            "source": {"kind": "superglobal", "path": "message"},
            "sink": {"target": "update_option", "site": "p.php:1"},
        }
        recipe = build_request_recipe(candidate)
        validate_request_recipe(recipe)
        for path in ("//attacker.test/x", "https://attacker.test/x",
                     "/wp-json/../admin", "/%252e%252e/admin",
                     "/%0dheader", "relative-no-slash"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_request_recipe({**recipe, "path": path})
        validate_request_recipe({**recipe, "path": "/local/path"})

    def test_unsupported_method_is_explicit_incomplete_data(self):
        recipe = build_request_recipe({
            "plugin_slug": "unsupported-method",
            "entrypoint": {"kind": "rest", "id": "/wp/v2/eg",
                           "route": "/wp/v2/eg", "methods": ["PUT"]},
            "request_method": "PUT",
            "parameters": [{"name": "id", "location": "json",
                            "tainted": True}],
            "source": {"kind": "rest_param", "path": "id"},
            "sink": {"target": "update_post_meta", "site": "p.php:1"},
            "storage_container": "post_meta:canary",
        })
        self.assertIsNone(recipe["method"])
        self.assertIn("request_method", recipe["missing"])
        self.assertEqual(recipe["method_source"], "unsupported_method:PUT")

    def test_runner_caps_executions_before_transport(self):
        hypothesis = {
            "hypothesis_id": "H-cap", "plugin_slug": "local-fixture",
            "entrypoint_kind": "ajax",
            "entrypoint_id": "wp_ajax_nopriv_local_save",
            "vuln_class": "sqli", "source_path": "message",
        }
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SafetyError):
                run_differential(
                    hypothesis, "http://127.0.0.1:8080",
                    Path(tmp) / "events.jsonl",
                    transport=lambda *args: calls.append(args),
                    variants=["benign"] * 251)
        self.assertEqual(calls, [])

    def test_runner_rejects_oversized_http_response(self):
        hypothesis = {
            "hypothesis_id": "H-response-cap",
            "plugin_slug": "local-fixture",
            "entrypoint_kind": "ajax",
            "entrypoint_id": "wp_ajax_nopriv_local_save",
            "vuln_class": "sqli", "source_path": "message",
        }
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SafetyError):
                run_differential(
                    hypothesis, "http://127.0.0.1:8080",
                    Path(tmp) / "events.jsonl",
                    transport=lambda *_: (200, "x" * 33),
                    variants=["benign"],
                    caps=ResourceCaps(max_response_bytes=32))


if __name__ == "__main__":
    unittest.main()