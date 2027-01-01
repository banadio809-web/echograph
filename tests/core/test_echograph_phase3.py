import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.compiler import (
    compile_candidates, load_candidates, load_policies)
from wp_audit_harness.echograph.oracles import (
    html_oracle, sql_oracle, state_oracle)
from wp_audit_harness.echograph.provenance import (
    ProvenanceLedger, classify_site, classify_transformation)
from wp_audit_harness.echograph.tokens import (
    make_token, probe_value, token_set)

ROOT = Path(__file__).resolve().parents[2]


class TestTokens(unittest.TestCase):
    def test_deterministic_and_variant_bound(self):
        a = make_token("H-1", "q", "benign")
        self.assertEqual(a, make_token("H-1", "q", "benign"))
        self.assertNotEqual(a, make_token("H-1", "q", "quote"))
        self.assertTrue(a.startswith("eg_"))

    def test_probe_value_keeps_token(self):
        token = make_token("H-1", "q", "boolean")
        self.assertIn(token, probe_value(token, "boolean"))
        with self.assertRaises(ValueError):
            probe_value(token, "nope")

    def test_token_set_shape(self):
        entries = token_set("H-1", ["q"])
        self.assertEqual(len(entries), 5)
        self.assertEqual({e["parameter"] for e in entries}, {"q"})

    def test_manifest_carries_echo_tokens(self):
        candidates = load_candidates(
            ROOT / "tests/core/fixtures/echograph/candidates.example.jsonl")
        policies = load_policies(ROOT / "policies/echograph")
        result = compile_candidates(candidates, policies)
        manifest = result.hypotheses[0].manifest
        self.assertEqual(len(manifest["echo_tokens"]), 5)
        self.assertEqual(manifest["echo_tokens"][0]["parameter"], "q")

    def test_agent_normalizes_structured_echo_tokens(self):
        php = (ROOT / "experimental" / "echograph-lab" / "agent.php").read_text(
            encoding="utf-8")
        self.assertIn("isset($entry['token'])", php)
        self.assertIn("(string) $entry['token']", php)


class TestOracles(unittest.TestCase):
    def test_sql_contained_literal(self):
        token = make_token("H-1", "q", "benign")
        sql = "SELECT * FROM wp_posts WHERE post_title LIKE '%" \
            + token + "%'"
        self.assertEqual(sql_oracle(sql, token)["state"],
                         "contained_literal")

    def test_sql_boolean_injection(self):
        token = make_token("H-1", "q", "boolean")
        sql = "SELECT * FROM t WHERE x LIKE '%" \
            + probe_value(token, "boolean") + "%'"
        self.assertEqual(sql_oracle(sql, token)["state"],
                         "boolean_injection")

    def test_sql_comment_and_absent(self):
        token = make_token("H-1", "q", "comment")
        sql = "SELECT * FROM t WHERE x = '" \
            + probe_value(token, "comment") + "'"
        self.assertEqual(sql_oracle(sql, token)["state"],
                         "comment_truncation")
        self.assertEqual(sql_oracle("SELECT 1", token)["state"],
                         "absent")

    def test_html_contexts(self):
        token = make_token("H-1", "bio", "benign")
        self.assertEqual(
            html_oracle("<p>" + token + "</p>", token)["state"],
            "text_node")
        self.assertEqual(
            html_oracle('<a title="' + token + '">x</a>',
                        token)["state"], "attribute_context")
        self.assertEqual(
            html_oracle("<script>var x='" + token + "';</script>",
                        token)["state"], "script_context")

    def test_html_tag_breakout(self):
        token = make_token("H-1", "bio", "html")
        html = "<p>" + probe_value(token, "html") + "</p>"
        self.assertEqual(html_oracle(html, token)["state"],
                         "tag_breakout")

    def test_state_oracle(self):
        result = state_oracle({"notice": "a"}, {"notice": "b"},
                              "notice")
        self.assertTrue(result["changed"])


class TestProvenance(unittest.TestCase):
    def test_classify_site(self):
        self.assertEqual(classify_site(
            "/var/www/html/wp-includes/option.php",
            "eg-fixture-sqli-vuln"), "core")
        self.assertEqual(classify_site(
            "/var/www/html/wp-content/plugins/eg-fixture-sqli-vuln/x.php",
            "eg-fixture-sqli-vuln"), "plugin")

    def test_transformation(self):
        token = make_token("H-1", "q", "benign")
        self.assertEqual(
            classify_transformation("x " + token, token, token),
            "raw")
        self.assertEqual(
            classify_transformation("nothing", token, token),
            "absent")

    def test_ledger_observes_sink_with_oracle(self):
        ledger = ProvenanceLedger()
        entries = token_set("H-1", ["q"])
        benign = entries[0]
        ledger.issue("H-1", benign, execution_id="exe_1")
        events = [{
            "kind": "sink", "target": "wpdb::get_results",
            "execution_id": "exe_1", "seq": 3,
            "site": {"file": "/var/www/html/wp-content/plugins/"
                             "eg-fixture-sqli-vuln/x.php",
                     "line": 29},
            "args": [{"preview": "SELECT * FROM t WHERE x LIKE '%"
                                 + benign["token"] + "%'"}],
        }, {
            "kind": "sink", "target": "wpdb::get_results",
            "execution_id": "exe_1", "seq": 2,
            "site": {"file": "/var/www/html/wp-includes/option.php",
                     "line": 297},
            "args": [{"preview": "SELECT option_name FROM wp_options"}],
        }]
        observed = ledger.observe_events(
            events, plugin_slug="eg-fixture-sqli-vuln")
        self.assertEqual(len(observed), 1)
        detail = observed[0].detail
        self.assertEqual(detail["site_scope"], "plugin")
        self.assertEqual(detail["oracle"]["state"],
                         "contained_literal")

    def test_ledger_jsonl_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            ledger = ProvenanceLedger(path)
            ledger.issue("H-1", token_set("H-1", ["q"])[0])
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(json.loads(lines[0])["kind"], "issued")


if __name__ == "__main__":
    unittest.main()
