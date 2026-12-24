"""EchoGraph Phase 9: scope-filtered corpus acquisition."""
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.corpus import (
    acquire, parse_query_page, scan)


def plugin(slug, installs, version="1.0"):
    return {"slug": slug, "version": version,
            "active_installs": installs,
            "last_updated": "2026-12-22",
            "download_link": "https://example.test/%s.zip" % slug}


class TestParse(unittest.TestCase):
    def test_query_page(self):
        plugins, info = parse_query_page({
            "info": {"page": 1, "pages": 10, "results": 1000},
            "plugins": [
                {"slug": "big", "version": "2.0",
                 "active_installs": 50000,
                 "download_link": "https://x/big.zip"},
                {"name": "no slug"},
                "junk",
            ]})
        self.assertEqual(len(plugins), 1)
        self.assertEqual(plugins[0]["active_installs"], 50000)
        self.assertEqual(info["pages"], 10)

    def test_garbage_payload(self):
        self.assertEqual(parse_query_page(False), ([], {}))
        self.assertEqual(parse_query_page(None), ([], {}))


PAGES = {
    1: ([plugin("tiny-a", 10), plugin("big-a", 5000),
         plugin("known-a", 9000), plugin("edge", 1000)],
        {"pages": 3}),
    2: ([plugin("tiny-b", 999), plugin("big-b", 200000),
         plugin("big-a", 5000)], {"pages": 3}),
    3: ([plugin("big-c", 3000)], {"pages": 3}),
}


class TestScan(unittest.TestCase):
    def test_filters_known_below_and_dupes(self):
        result = scan(lambda p: PAGES[p], limit=50,
                      known={"known-a"})
        slugs = [p["slug"] for p in result["selected"]]
        self.assertEqual(slugs,
                         ["big-b", "big-a", "big-c", "edge"])
        summary = result["summary"]
        self.assertEqual(summary["skipped_known"], 1)
        self.assertEqual(summary["below_min"], 2)
        self.assertEqual(summary["pages_scanned"], 3)

    def test_limit_stops_paging(self):
        calls = []

        def fetch(page):
            calls.append(page)
            return PAGES[page]

        result = scan(fetch, limit=2, known={"known-a"})
        self.assertEqual(len(result["selected"]), 2)
        self.assertEqual(calls, [1])

    def test_empty_page_stops(self):
        result = scan(lambda p: ([], {}), limit=5)
        self.assertEqual(result["selected"], [])
        self.assertEqual(result["summary"]["pages_scanned"], 1)


class TestAcquire(unittest.TestCase):
    def test_download_and_skip_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "big-a.1.0.zip").write_bytes(b"old")
            downloads = []

            def fake_download(url, dest):
                downloads.append(url)
                Path(dest).write_bytes(b"zip")
                return "deadbeef"

            result = acquire(
                [plugin("big-a", 5000), plugin("big-b", 9000)],
                tmp, download=fake_download, delay=0)
            statuses = {r["slug"]: r["status"]
                        for r in result["records"]}
            self.assertEqual(statuses, {
                "big-a": "already_present",
                "big-b": "downloaded"})
            self.assertEqual(len(downloads), 1)
            self.assertTrue(Path(tmp, "big-b.1.0.zip").exists())

    def test_download_error_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            def boom(url, dest):
                raise OSError("down")
            result = acquire([plugin("big-a", 5000)], tmp,
                             download=boom, delay=0)
            self.assertEqual(result["records"][0]["status"],
                             "error")
            self.assertIn("big-a", result["errors"])


if __name__ == "__main__":
    unittest.main()
