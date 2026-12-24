"""EchoGraph Phase 8 fix: installs enrichment."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wp_audit_harness.echograph.installs import (
    cache_fresh, enrich, main, parse_plugin_info,
    slug_from_filename, slugs_from_dir, slugs_from_state)


class TestParse(unittest.TestCase):
    def test_plugin_info(self):
        info = parse_plugin_info({
            "slug": "akismet", "active_installs": 5000000,
            "version": "5.3", "last_updated": "2026-12-01",
            "rating": 90, "num_ratings": 1000,
            "downloaded": 99999999})
        self.assertEqual(info["active_installs"], 5000000)
        self.assertEqual(info["slug"], "akismet")

    def test_closed_plugin_is_none_not_zero(self):
        self.assertIsNone(parse_plugin_info(
            {"error": "Plugin not found."}))
        self.assertIsNone(parse_plugin_info(False))
        self.assertIsNone(parse_plugin_info(None))


class TestSlugSources(unittest.TestCase):
    def test_state_shapes(self):
        shapes = [
            {"akismet": {"version": "5.3", "sha256": "x",
                         "filename": "akismet.5.3.zip",
                         "last_updated": "2026-12-01"}},
            {"plugins": {"hello-dolly": {"version": "1.7"}}},
            [{"slug": "jetpack", "version": "13.0"}],
            {"records": [{"slug": "wordfence"}]},
        ]
        expected = [["akismet"], ["hello-dolly"], ["jetpack"],
                    ["wordfence"]]
        for shape, want in zip(shapes, expected):
            self.assertEqual(slugs_from_state(shape), want)

    def test_filename_slugs(self):
        self.assertEqual(slug_from_filename("akismet.5.3.1.zip"),
                         "akismet")
        self.assertEqual(
            slug_from_filename("contact-form-7.5.9.zip"),
            "contact-form-7")
        self.assertEqual(slug_from_filename("hello-dolly.zip"),
                         "hello-dolly")
        self.assertIsNone(slug_from_filename(".hidden.zip"))

    def test_dir_scan_skips_state_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "akismet.5.3.zip").write_text("x")
            Path(tmp, "tiny-plugin.1.0.zip").write_text("x")
            Path(tmp, ".fetch_recent_plugins_state.json") \
                .write_text("{}")
            self.assertEqual(slugs_from_dir(tmp),
                             ["akismet", "tiny-plugin"])


FAKE = {
    "big-plugin": {"slug": "big-plugin",
                   "active_installs": 200000},
    "small-plugin": {"slug": "small-plugin",
                     "active_installs": 300},
    "edge-plugin": {"slug": "edge-plugin",
                    "active_installs": 1000},
}


class TestEnrich(unittest.TestCase):
    def test_summary_counts(self):
        result = enrich(
            ["big-plugin", "small-plugin", "edge-plugin",
             "closed-plugin"],
            fetch=lambda slug: FAKE.get(slug), delay=0)
        self.assertEqual(result["installs"], {
            "big-plugin": 200000, "small-plugin": 300,
            "edge-plugin": 1000})
        summary = result["summary"]
        self.assertEqual(summary["at_or_above_min"], 2)
        self.assertEqual(summary["below_min"], 1)
        self.assertEqual(summary["missing_or_closed"],
                         ["closed-plugin"])

    def test_fetch_error_reported_not_fatal(self):
        def boom(slug):
            raise OSError("network down")
        result = enrich(["big-plugin"], fetch=boom, delay=0)
        self.assertEqual(result["installs"], {})
        self.assertIn("big-plugin", result["summary"]["errors"])

    def test_cache_freshness_and_use(self):
        now = datetime.now(timezone.utc)
        fresh = {"slug": "big-plugin", "active_installs": 5,
                 "fetched_at": now.isoformat()}
        stale = {"slug": "big-plugin", "active_installs": 5,
                 "fetched_at": (now - timedelta(days=30))
                 .isoformat()}
        self.assertTrue(cache_fresh(fresh, 7))
        self.assertFalse(cache_fresh(stale, 7))
        calls = []
        result = enrich(
            ["big-plugin"],
            fetch=lambda slug: calls.append(slug) or FAKE[slug],
            cache={"big-plugin": fresh}, delay=0)
        self.assertEqual(calls, [])
        self.assertEqual(result["summary"]["from_cache"], 1)
        self.assertEqual(result["installs"]["big-plugin"], 5)

    def test_cli_from_state_with_warm_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp, "state.json")
            state.write_text(json.dumps(
                {"big-plugin": {"version": "1.0",
                                "sha256": "x"}}))
            cache = Path(tmp, "cache.json")
            cache.write_text(json.dumps({"big-plugin": {
                "slug": "big-plugin", "active_installs": 200000,
                "fetched_at": datetime.now(timezone.utc)
                .isoformat()}}))
            out = Path(tmp, "installs.json")
            rc = main(["--state", str(state),
                       "--out", str(out),
                       "--detail", str(Path(tmp, "detail.json")),
                       "--cache", str(cache), "--delay", "0"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text()),
                             {"big-plugin": 200000})


if __name__ == "__main__":
    unittest.main()
