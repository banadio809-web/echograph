import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.provenance import (
    ProvenanceLedger, classify_transformation, like_escape,
    normalize_token_text)
from wp_audit_harness.echograph.replay import build_curl
from wp_audit_harness.echograph.runner import run_differential
from wp_audit_harness.echograph.tokens import token_set


def esc_like(text):
    return (text.replace("\\", "\\\\")
            .replace("_", "\\_").replace("%", "\\%"))


class TestLikeEscapedToken(unittest.TestCase):
    def test_like_escape_escapes_token_underscore(self):
        self.assertEqual(like_escape("eg_abc"), "eg\\_abc")

    def test_normalize_finds_like_escaped_token(self):
        text = "LIKE '%eg\\_abc'' OR ''1''=''1%'"
        found = normalize_token_text(text, "eg_abc")
        self.assertIsNotNone(found)
        normalized, form = found
        self.assertEqual(form, "like_escaped")
        self.assertIn("eg_abc'' OR", normalized)

    def test_classify_like_escaped(self):
        token = "eg_abc"
        value = token + "' OR '1'='1"
        text = "LIKE '%" + esc_like(value).replace("'", "''") + "%'"
        self.assertEqual(
            classify_transformation(text, token, value),
            "like_escaped")

    def test_ledger_observes_esc_like_sink(self):
        ledger = ProvenanceLedger()
        entry = {"token": "eg_abc123", "parameter": "q",
                 "variant": "boolean",
                 "value": "eg_abc123' OR '1'='1"}
        ledger.issue("H-x", entry)
        sql = ("SELECT ID FROM wp_posts WHERE post_title LIKE '%"
               + esc_like(entry["value"]).replace("'", "''")
               + "%'")
        events = [{"kind": "sink", "target": "wpdb::get_results",
                   "execution_id": "exe_1", "seq": 3,
                   "site": {"file": "/var/www/html/wp-content/"
                                    "plugins/eg-fixture-sqli-safe"
                                    "/x.php", "line": 21},
                   "args": [{"preview": sql}]}]
        observations = ledger.observe_events(
            events, plugin_slug="eg-fixture-sqli-safe")
        self.assertEqual(len(observations), 1)
        detail = observations[0].detail
        self.assertEqual(detail["transformation"], "like_escaped")
        self.assertEqual(detail["oracle"]["state"],
                         "contained_literal")


class TestSafeRefutationRealistic(unittest.TestCase):
    def test_esc_like_plus_prepare_refutes(self):
        hid = "H-21a18540c06f"
        hyp = {
            "hypothesis_id": hid,
            "plugin_slug": "eg-fixture-sqli-safe",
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
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            def transport(method, url, params, timeout):
                like = "%" + esc_like(params["q"]) + "%"
                sql = ("SELECT ID, post_title FROM wp_posts WHERE "
                       "post_title LIKE '"
                       + like.replace("'", "''")
                       + "' AND post_status = 'publish' LIMIT 10")
                rows = [
                    {"kind": "dispatch",
                     "target": "wp_ajax_nopriv_eg_fixture_search",
                     "callbacks": [{"callback":
                                     "eg_fixture_search"}]},
                    {"kind": "sink", "target": "wpdb::get_results",
                     "execution_id": "exe_1", "seq": 3,
                     "site": {"file": "/var/www/html/wp-content/"
                                      "plugins/eg-fixture-sqli-safe"
                                      "/eg-fixture-sqli-safe.php",
                              "line": 21},
                     "args": [{"preview": sql}]},
                ]
                with open(events, "a", encoding="utf-8") as fh:
                    for row in rows:
                        fh.write(json.dumps(row) + "\n")
                return 200, '{"success":true,"data":[]}0'
            result = run_differential(
                hyp, "http://127.0.0.1:8080", events,
                transport=transport)
            self.assertEqual(result["verdict"], "refuted_candidate")
            for run in result["runs"]:
                self.assertEqual(run["oracle_states"],
                                 ["contained_literal"],
                                 run["variant"])
                self.assertEqual(
                    run["observations"][0]["transformation"],
                    "like_escaped", run["variant"])
            for code in ("O1", "O2", "O3", "O5"):
                self.assertEqual(
                    result["obligations"][code]["status"],
                    "supported", code)
            self.assertEqual(
                result["obligations"]["O4"]["status"], "unsupported")


class TestBuildCurl(unittest.TestCase):
    def test_powershell_quoting(self):
        curl = build_curl(
            "http://127.0.0.1:8080",
            {"method": "POST", "path": "/wp-admin/admin-ajax.php"},
            {"action": "eg_fixture_search",
             "q": "eg_e253506f2e4833de'"})
        expected = chr(34) + "q=eg_e253506f2e4833de" + chr(39) + chr(34)
        self.assertIn(expected, curl)
        self.assertNotIn(chr(39) + chr(34) + chr(39), curl)


if __name__ == "__main__":
    unittest.main()
