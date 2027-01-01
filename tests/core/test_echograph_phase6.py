import html as html_lib
import json
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.provenance import (
    classify_transformation)
from wp_audit_harness.echograph.runner import oracle_kind
from wp_audit_harness.echograph.safety import ResourceCaps, SafetyError
from wp_audit_harness.echograph.stored import (
    harvest_nonce, run_stored_differential)
from wp_audit_harness.echograph.tokens import token_set


class FakeSession:
    """Simulates login, nonce form, writer ajax, reader page."""

    def __init__(self, events_path, safe=False):
        self.events_path = Path(events_path)
        self.safe = safe
        self.bio = ""
        self.logged_in = False

    def _emit(self, rows):
        with open(self.events_path, "a", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")

    def login(self, username, password):
        self.logged_in = password == "eg-sandbox-only"
        return self.logged_in

    def get(self, path):
        rendered = (html_lib.escape(self.bio, quote=True)
                    if self.safe else self.bio)
        page = ('<form><input type="hidden" id="_wpnonce" '
                'name="_wpnonce" value="abc123nonce">'
                '<textarea name="bio"></textarea></form>'
                '<div class="eg-fixture-bio">' + rendered
                + "</div>")
        self._emit([
            {"kind": "storage_read",
             "target": "usermeta:eg_fixture_bio", "args": []},
            {"kind": "sink", "target": "echo",
             "execution_id": "exe_r", "seq": 9,
             "site": {"file": "output_buffer", "line": 0},
             "args": [{"preview": page}]},
        ])
        return 200, page

    def post(self, path, params):
        assert params.get("_wpnonce") == "abc123nonce"
        self.bio = params["bio"]
        self._emit([
            {"kind": "dispatch",
             "target": "wp_ajax_eg_fixture_save_bio",
             "callbacks": [{"callback": "closure"}]},
            {"kind": "storage_write",
             "target": "usermeta:eg_fixture_bio",
             "args": [{"preview": self.bio}]},
        ])
        return 200, '{"success":true,"data":{"saved":true}}0'


def hypothesis(slug):
    hid = "H-xssphase6test"
    return {
        "hypothesis_id": hid,
        "plugin_slug": slug,
        "actor": "subscriber",
        "entrypoint_id": "wp_ajax_eg_fixture_save_bio",
        "entrypoint_kind": "ajax",
        "vuln_class": "xss",
        "source_path": "bio",
        "storage_chain": ["usermeta:eg_fixture_bio"],
        "manifest": {
            "sink_hooks": [{"target": "echo", "arg": 0,
                            "oracle": "dom"}],
            "storage_observe": ["usermeta:eg_fixture_bio"],
            "echo_tokens": token_set(hid, ["bio"]),
        },
    }


class TestStoredDifferential(unittest.TestCase):
    def test_dom_oracle_maps_to_html(self):
        self.assertEqual(
            oracle_kind(hypothesis("eg-fixture-xss-vuln")), "html")

    def test_harvest_nonce(self):
        page = '<input name="_wpnonce" value="xyz789">'
        self.assertEqual(harvest_nonce(page), "xyz789")
        custom = '<input value="custom&amp;nonce" name="security">'
        self.assertEqual(harvest_nonce(custom, "security"),
                         "custom&nonce")
        self.assertIsNone(harvest_nonce(custom, "security\r\nX-Test"))
        self.assertIsNone(harvest_nonce("<p>none</p>"))

    def test_html_escaped_classification(self):
        token = "eg_abc123"
        value = token + '"><svg onload=alert(1)>'
        text = html_lib.escape(value, quote=True)
        self.assertEqual(
            classify_transformation(text, token, value),
            "html_escaped")

    def test_vuln_confirmed_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            result = run_stored_differential(
                hypothesis("eg-fixture-xss-vuln"),
                "http://127.0.0.1:8080", events,
                session=FakeSession(events, safe=False))
            self.assertEqual(result["verdict"],
                             "confirmed_candidate")
            probe = result["runs"][1]
            self.assertEqual(probe["oracle_states"],
                             ["tag_breakout"])
            self.assertTrue(probe["storage_write_token"])
            self.assertTrue(probe["storage_read"])
            for code in ("O1", "O2", "O3", "O4", "O5"):
                self.assertEqual(
                    result["obligations"][code]["status"],
                    "supported", code)

    def test_safe_refuted_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            result = run_stored_differential(
                hypothesis("eg-fixture-xss-safe"),
                "http://127.0.0.1:8080", events,
                session=FakeSession(events, safe=True))
            self.assertEqual(result["verdict"],
                             "refuted_candidate")
            probe = result["runs"][1]
            self.assertEqual(probe["oracle_states"], ["text_node"])
            self.assertEqual(
                probe["observations"][0]["transformation"],
                "html_escaped")
            self.assertEqual(
                result["obligations"]["O4"]["status"],
                "unsupported")

    def test_oversized_session_response_is_rejected(self):
        class OversizedSession(FakeSession):
            def get(self, _path):
                return 200, "x" * 33

        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            session = OversizedSession(events)
            with self.assertRaises(SafetyError):
                run_stored_differential(
                    hypothesis("eg-fixture-xss-vuln"),
                    "http://127.0.0.1:8080", events, session=session,
                    caps=ResourceCaps(max_response_bytes=32))


class TestAgentEchoExcerpt(unittest.TestCase):
    def test_agent_echo_excerpt_contract(self):
        agent = (Path(__file__).resolve().parents[2]
                 / "experimental" / "echograph-lab" / "agent.php")
        text = agent.read_text(encoding="utf-8")
        self.assertIn("function eg_agent_echo_excerpt", text)
        self.assertIn("eg_agent_echo_excerpt($buffer)", text)


if __name__ == "__main__":
    unittest.main()
