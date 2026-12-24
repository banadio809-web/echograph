import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.provenance import (
    ProvenanceLedger, classify_transformation, like_escape,
    normalize_token_text, sql_escape)
from wp_audit_harness.echograph.runner import run_differential
from wp_audit_harness.echograph.tokens import token_set


def esc_like(text):
    return (text.replace("\\", "\\\\")
            .replace("_", "\\_").replace("%", "\\%"))


def mysqli_escape(text):
    return (text.replace("\\", "\\\\")
            .replace("'", "\\'").replace('"', '\\"'))


def safe_sql(value):
    """Faithful safe fixture: esc_like, then prepare %s escape."""
    like = "%" + esc_like(value) + "%"
    return ("SELECT ID, post_title FROM wp_posts WHERE "
            "post_title LIKE '" + mysqli_escape(like)
            + "' AND post_status = 'publish' LIMIT 10")


class TestDoubleEscapedToken(unittest.TestCase):
    def test_token_form_has_two_backslashes(self):
        form = sql_escape(like_escape("eg_abc"))
        self.assertEqual(form, "eg" + chr(92) * 2 + "_abc")

    def test_normalize_finds_double_escaped_token(self):
        sql = safe_sql("eg_540152b44eea139b")
        self.assertIn("eg" + chr(92) * 2 + "_540152", sql)
        found = normalize_token_text(sql, "eg_540152b44eea139b")
        self.assertIsNotNone(found)
        normalized, form = found
        self.assertEqual(form, "like_sql_escaped")
        self.assertIn("eg_540152b44eea139b%'", normalized)

    def test_classify_like_sql_escaped(self):
        token = "eg_183bd4ba748acf0d"
        value = token + "' OR '1'='1"
        self.assertEqual(
            classify_transformation(safe_sql(value), token, value),
            "like_sql_escaped")

    def test_ledger_observes_real_safe_sink(self):
        ledger = ProvenanceLedger()
        entry = {"token": "eg_183bd4ba748acf0d", "parameter": "q",
                 "variant": "boolean",
                 "value": "eg_183bd4ba748acf0d' OR '1'='1"}
        ledger.issue("H-21a18540c06f", entry)
        events = [{"kind": "sink", "target": "wpdb::get_results",
                   "execution_id": "exe_1", "seq": 3,
                   "site": {"file": "/var/www/html/wp-content/"
                                    "plugins/eg-fixture-sqli-safe"
                                    "/x.php", "line": 21},
                   "args": [{"preview": safe_sql(entry["value"])}]}]
        observations = ledger.observe_events(
            events, plugin_slug="eg-fixture-sqli-safe")
        self.assertEqual(len(observations), 1)
        detail = observations[0].detail
        self.assertEqual(detail["transformation"],
                         "like_sql_escaped")
        self.assertEqual(detail["oracle"]["state"],
                         "contained_literal")


class TestSafeRefutationFaithful(unittest.TestCase):
    def test_esc_like_plus_prepare_mysqli_refutes(self):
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
                     "args": [{"preview": safe_sql(params["q"])}]},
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
                    "like_sql_escaped", run["variant"])
            for code in ("O1", "O2", "O3", "O5"):
                self.assertEqual(
                    result["obligations"][code]["status"],
                    "supported", code)
            self.assertEqual(
                result["obligations"]["O4"]["status"], "unsupported")


if __name__ == "__main__":
    unittest.main()
