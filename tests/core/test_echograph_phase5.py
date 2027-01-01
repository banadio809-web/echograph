import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.oracles import sql_oracle
from wp_audit_harness.echograph.replay import (
    choose_minimized_variant, replay_minimized)
from wp_audit_harness.echograph.runner import run_differential
from wp_audit_harness.echograph.tokens import token_set

ROOT = Path(__file__).resolve().parents[2]


def hypothesis(slug="eg-fixture-sqli-vuln", hid="H-1a4feb770025"):
    return {
        "hypothesis_id": hid,
        "plugin_slug": slug,
        "actor": "anonymous",
        "entrypoint_id": "wp_ajax_nopriv_eg_fixture_search",
        "entrypoint_kind": "ajax",
        "vuln_class": "sqli",
        "source_path": "q",
        "manifest": {
            "sink_hooks": [{"target": "wpdb::get_results",
                            "arg": 0, "oracle": "sql"}],
            "echo_tokens": token_set(hid, ["q"]),
        },
    }


def transport_factory(events_path, slug, escape=False):
    def transport(method, url, params, timeout):
        value = params["q"]
        if escape:
            value = value.replace("'", "''")
        events = [
            {"kind": "dispatch",
             "target": "wp_ajax_nopriv_eg_fixture_search",
             "callbacks": [{"callback": "eg_fixture_search"}]},
            {"kind": "sink", "target": "wpdb::get_results",
             "execution_id": "exe_1", "seq": 3,
             "site": {"file": "/var/www/html/wp-content/plugins/"
                              + slug + "/x.php", "line": 29},
             "args": [{"preview":
                       "SELECT ID FROM wp_posts WHERE post_title "
                       "LIKE '%" + value + "%'"}]},
        ]
        with open(events_path, "a", encoding="utf-8") as fh:
            for event in events:
                fh.write(json.dumps(event) + "\n")
        return 200, '{"success":true,"data":[]}0'
    return transport


class TestEscapedQuoteOracle(unittest.TestCase):
    def test_doubled_quote_contained(self):
        sql = "SELECT * FROM t WHERE x LIKE '%eg_abc'' OR ''1''=''1%'"
        self.assertEqual(sql_oracle(sql, "eg_abc")["state"],
                         "contained_literal")

    def test_backslash_quote_contained(self):
        sql = "SELECT * FROM t WHERE x LIKE '%eg_abc\\' OR 1=1%'"
        self.assertEqual(sql_oracle(sql, "eg_abc")["state"],
                         "contained_literal")

    def test_real_breakout_still_breakout(self):
        sql = "SELECT * FROM t WHERE x LIKE '%eg_abc' OR '1'='1%'"
        self.assertEqual(sql_oracle(sql, "eg_abc")["state"],
                         "boolean_injection")


class TestSafeRefutation(unittest.TestCase):
    def test_safe_variant_refuted(self):
        hyp = hypothesis(slug="eg-fixture-sqli-safe",
                         hid="H-safe00000001")
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            result = run_differential(
                hyp, "http://127.0.0.1:8080", events,
                transport=transport_factory(
                    events, "eg-fixture-sqli-safe", escape=True))
            self.assertEqual(result["verdict"], "refuted_candidate")
            self.assertEqual(
                result["obligations"]["O4"]["status"], "unsupported")
            for code in ("O1", "O2", "O3", "O5"):
                self.assertEqual(
                    result["obligations"][code]["status"],
                    "supported", code)
            for run in result["runs"]:
                self.assertEqual(run["oracle_states"],
                                 ["contained_literal"], run["variant"])


class TestReplay(unittest.TestCase):
    def _prior_run(self, events):
        return run_differential(
            hypothesis(), "http://127.0.0.1:8080", events,
            transport=transport_factory(
                events, "eg-fixture-sqli-vuln"))

    def test_choose_shortest_breakout(self):
        entries = {e["variant"]: e
                   for e in token_set("H-1a4feb770025", ["q"])}
        prior = {"runs": [
            {"variant": "boolean",
             "oracle_states": ["boolean_injection"]},
            {"variant": "quote",
             "oracle_states": ["quote_breakout"]},
            {"variant": "benign",
             "oracle_states": ["contained_literal"]}]}
        self.assertEqual(choose_minimized_variant(prior, entries),
                         "quote")

    def test_replay_minimized_supports_o6(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            prior = self._prior_run(events)
            result = replay_minimized(
                hypothesis(), prior, "http://127.0.0.1:8080", events,
                transport=transport_factory(
                    events, "eg-fixture-sqli-vuln"))
            self.assertEqual(result["O6"]["status"], "supported")
            self.assertEqual(result["verdict"], "confirmed")
            probe = result["minimized_probe"]
            self.assertEqual(probe["variant"], "quote")
            self.assertTrue(probe["value"].endswith("'"))
            self.assertIn("action=eg_fixture_search", probe["curl"])
            self.assertEqual(result["benign"]["oracle_states"],
                             ["contained_literal"])

    def test_replay_without_breakout_rejected(self):
        entries = {e["variant"]: e
                   for e in token_set("H-1a4feb770025", ["q"])}
        with self.assertRaises(ValueError):
            choose_minimized_variant(
                {"runs": [{"variant": "benign",
                           "oracle_states": ["contained_literal"]}]},
                entries)


class TestSafeComposeOverride(unittest.TestCase):
    def test_override_mounts_safe_only(self):
        text = (ROOT / "experimental" / "echograph-lab"
                / "docker-compose.safe.yml").read_text(
                    encoding="utf-8")
        self.assertIn("eg-fixture-sqli-safe", text)
        self.assertIn("EG_PLUGIN_PATH", text)


if __name__ == "__main__":
    unittest.main()
