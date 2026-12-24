import unittest

from wp_audit_harness.echograph.oracles import html_oracle
from wp_audit_harness.echograph.provenance import (
    classify_transformation)
from wp_audit_harness.echograph.stored import (
    run_stored_differential)
from test_echograph_phase6 import FakeSession, hypothesis

TOKEN = "eg_616ed8d79967f8c9"
VALUE = TOKEN + '\"><svg onload=alert(1)>'


class TexturizingSession(FakeSession):
    """Reader page passes through wptexturize, as live WP did."""

    def get(self, path):
        original = self.bio
        self.bio = original.replace('"', "&#8243;")
        try:
            return super().get(path)
        finally:
            self.bio = original


class TestTexturizedBreakout(unittest.TestCase):
    def test_observed_live_string_is_tag_breakout(self):
        page = ('<div class="eg-fixture-bio">' + TOKEN
                + "&#8243;><svg onload=alert(1)></div>")
        result = html_oracle(page, TOKEN)
        self.assertEqual(result["state"], "tag_breakout")

    def test_direct_tag_in_text_context_is_breakout(self):
        page = "<div>" + TOKEN + "<svg onload=alert(1)></div>"
        self.assertEqual(html_oracle(page, TOKEN)["state"],
                         "tag_breakout")

    def test_attribute_breakout_still_breakout(self):
        page = ('<div title="' + TOKEN
                + '\"><svg onload=alert(1)>">x</div>')
        self.assertEqual(html_oracle(page, TOKEN)["state"],
                         "tag_breakout")

    def test_benign_closing_tag_stays_text_node(self):
        page = ('<div class="eg-fixture-bio">' + TOKEN
                + "</div></p>")
        self.assertEqual(html_oracle(page, TOKEN)["state"],
                         "text_node")

    def test_escaped_safe_form_stays_text_node(self):
        page = ("<div>" + TOKEN
                + "&quot;&gt;&lt;svg onload=alert(1)&gt;</div>")
        self.assertEqual(html_oracle(page, TOKEN)["state"],
                         "text_node")

    def test_wp_texturized_transformation(self):
        page = ("<div>" + TOKEN
                + "&#8243;><svg onload=alert(1)></div>")
        self.assertEqual(
            classify_transformation(page, TOKEN, VALUE),
            "wp_texturized")

    def test_stored_vuln_confirms_through_texturize(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.jsonl"
            result = run_stored_differential(
                hypothesis("eg-fixture-xss-vuln"),
                "http://127.0.0.1:8080", events,
                session=TexturizingSession(events, safe=False))
            self.assertEqual(result["verdict"],
                             "confirmed_candidate")
            probe = result["runs"][1]
            self.assertEqual(probe["oracle_states"],
                             ["tag_breakout"])
            self.assertEqual(
                probe["observations"][0]["transformation"],
                "wp_texturized")
            for code in ("O1", "O2", "O3", "O4", "O5"):
                self.assertEqual(
                    result["obligations"][code]["status"],
                    "supported", code)


if __name__ == "__main__":
    unittest.main()
