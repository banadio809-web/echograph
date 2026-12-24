import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.runner import (
    derive_template, run_differential, select_hypothesis)
from wp_audit_harness.echograph.safety import SafetyError
from wp_audit_harness.echograph.tokens import token_set

ROOT = Path(__file__).resolve().parents[1]


def hypothesis():
    return {
        "hypothesis_id": "H-1a4feb770025",
        "plugin_slug": "eg-fixture-sqli-vuln",
        "actor": "anonymous",
        "entrypoint_id": "wp_ajax_nopriv_eg_fixture_search",
        "entrypoint_kind": "ajax",
        "vuln_class": "sqli",
        "source_path": "q",
        "manifest": {
            "sink_hooks": [{"target": "wpdb::get_results",
                            "arg": 0, "oracle": "sql"}],
            "echo_tokens": token_set("H-1a4feb770025", ["q"]),
        },
    }


def fake_agent_transport(events_path):
    def transport(method, url, params, timeout):
        value = params["q"]
        events = [
            {"kind": "request_start"},
            {"kind": "dispatch",
             "target": "wp_ajax_nopriv_eg_fixture_search",
             "callbacks": [{"callback": "eg_fixture_search"}]},
            {"kind": "sink", "target": "wpdb::get_results",
             "execution_id": "exe_1", "seq": 3,
             "site": {"file": "/var/www/html/wp-content/plugins/"
                              "eg-fixture-sqli-vuln/x.php",
                      "line": 29},
             "args": [{"preview":
                       "SELECT ID FROM wp_posts WHERE post_title "
                       "LIKE '%" + value + "%'"}]},
            {"kind": "request_end"},
        ]
        with open(events_path, "a", encoding="utf-8") as fh:
            for event in events:
                fh.write(json.dumps(event) + "\n")
        return 200, '{"success":true,"data":[]}0'
    return transport


class TestRunner(unittest.TestCase):
    def test_derive_ajax_template(self):
        template = derive_template(hypothesis())
        self.assertEqual(template["path"], "/wp-admin/admin-ajax.php")
        self.assertEqual(template["params"]["action"],
                         "eg_fixture_search")

    def test_derive_unknown_entrypoint_rejected(self):
        bad = hypothesis()
        bad["entrypoint_id"] = "shortcode:thing"
        bad["entrypoint_kind"] = "shortcode"
        with self.assertRaises(ValueError):
            derive_template(bad)

    def test_external_target_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SafetyError):
                run_differential(hypothesis(), "http://example.com",
                                 Path(tmp) / "events.jsonl")

    def test_differential_confirms_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            result = run_differential(
                hypothesis(), "http://127.0.0.1:8080", events,
                transport=fake_agent_transport(events))
            self.assertEqual(result["verdict"], "confirmed_candidate")
            for code in ("O1", "O2", "O3", "O4", "O5"):
                self.assertEqual(
                    result["obligations"][code]["status"],
                    "supported", code)
            self.assertEqual(result["obligations"]["O6"]["status"],
                             "pending")
            states = {r["variant"]: r["oracle_states"]
                      for r in result["runs"]}
            self.assertEqual(states["benign"], ["contained_literal"])
            self.assertEqual(states["boolean"],
                             ["boolean_injection"])

    def test_variant_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            result = run_differential(
                hypothesis(), "http://127.0.0.1:8080", events,
                transport=fake_agent_transport(events),
                variants=["benign", "boolean"])
            self.assertEqual([r["variant"] for r in result["runs"]],
                             ["benign", "boolean"])

    def test_select_hypothesis(self):
        payload = {"hypotheses": [hypothesis()]}
        found = select_hypothesis(
            payload, plugin_slug="eg-fixture-sqli-vuln")
        self.assertEqual(found["hypothesis_id"], "H-1a4feb770025")
        with self.assertRaises(ValueError):
            select_hypothesis(payload, plugin_slug="nope")


if __name__ == "__main__":
    unittest.main()
