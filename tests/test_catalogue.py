"""Catalogue driver: middle-path bands, checkpoint/resume, split queues,
hourly annotation sidecar (2026-12-20)."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from wp_audit_harness.catalogue import (
    CatalogueDriver,
    annotate_hourly,
    band_for_installs,
    hourly_delivery,
    order_catalogue,
    split_scope_queues,
    write_split_queues,
)


def entry(slug, installs, version="1.0"):
    return {"slug": slug, "active_installs": installs, "version": version}


class TestBands(unittest.TestCase):
    def test_band_boundaries(self):
        cases = {24: None, 25: "25-999", 999: "25-999", 1000: "1k-9999",
                 9999: "1k-9999", 10000: "10k-500k", 500000: "10k-500k",
                 500001: ">500k", 5_000_000: ">500k", None: None, "x": None}
        for installs, band in cases.items():
            self.assertEqual(band_for_installs(installs), band, installs)

    def test_middle_path_order_and_parking(self):
        ordered, parked = order_catalogue([
            entry("huge", 900_000), entry("small", 100),
            entry("mid-b", 50_000), entry("mid-a", 200_000),
            entry("lowk", 5_000), entry("tiny", 10),
            {"slug": "unknown"}, entry("mid-a", 300_000),
        ])
        self.assertEqual([e["slug"] for e in ordered],
                         ["mid-a", "mid-b", "huge", "lowk", "small"])
        self.assertEqual(ordered[0]["active_installs"], 300_000)  # dup: highest wins
        reasons = {p["slug"]: p["park_reason"] for p in parked}
        self.assertIn("below 25", reasons["tiny"])
        self.assertIn("unknown", reasons["unknown"])
        self.assertIn("duplicate", reasons["mid-a"])


WF = {"slug": "wf", "vuln_class": "stored_xss",
      "wordfence": {"tag": "IN_SCOPE_SHAPED"}, "patchstack": {"tag": "OUT"}}
BOTH = {"slug": "both", "vuln_class": "sql_injection",
        "wordfence": {"tag": "IN_SCOPE_SHAPED"},
        "patchstack": {"tag": "IN_SCOPE_SHAPED"}}
PS = {"slug": "ps", "vuln_class": "stored_xss",
      "wordfence": {"tag": "OUT"}, "patchstack": {"tag": "IN_SCOPE_SHAPED"}}
REV = {"slug": "rev", "wordfence": {"tag": "REVIEW"},
       "patchstack": {"tag": "REVIEW"}}


class TestSplitQueues(unittest.TestCase):
    def test_split_and_hourly_delivery(self):
        split = split_scope_queues([WF, BOTH, PS, REV, {"slug": "untagged"}])
        self.assertEqual([c["slug"] for c in split["wordfence_main"]],
                         ["wf", "both"])
        self.assertEqual([c["slug"] for c in split["patchstack_only"]], ["ps"])
        self.assertEqual(len(split["parked"]), 2)
        delivery = hourly_delivery(split, patchstack_only_path="/q/ps.json")
        self.assertEqual(delivery["wordfence_shaped"], split["wordfence_main"])
        self.assertEqual(delivery["patchstack_only_count"], 1)
        self.assertEqual(delivery["patchstack_only_breakdown"],
                         {"stored_xss": 1})
        self.assertEqual(delivery["patchstack_only_full_list"], "/q/ps.json")

    def test_route_and_programs_shapes(self):
        split = split_scope_queues([
            {"slug": "a", "route": "PATCHSTACK"},
            {"slug": "b", "priority_programs": ["wordfence", "patchstack"]},
            {"slug": "c", "route": "PARKED"},
        ])
        self.assertEqual([c["slug"] for c in split["wordfence_main"]], ["b"])
        self.assertEqual([c["slug"] for c in split["patchstack_only"]], ["a"])
        self.assertEqual([c["slug"] for c in split["parked"]], ["c"])

    def test_write_split_queues(self):
        with tempfile.TemporaryDirectory() as td:
            paths = write_split_queues(split_scope_queues([WF, PS]), td)
            self.assertTrue(Path(paths["wordfence_main"]).name
                            == "priority-queue.json")
            self.assertEqual(
                json.loads(Path(paths["patchstack_only"]).read_text())[0]["slug"],
                "ps")


class TestAnnotationSidecar(unittest.TestCase):
    def test_idempotent_within_hour_source_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            sidecar = Path(td) / "annotations.jsonl"
            cands = [dict(WF), dict(PS)]
            now = datetime(2026, 12, 20, 13, 5, tzinfo=timezone.utc)
            first = annotate_hourly(cands, sidecar, now=now)
            second = annotate_hourly(cands, sidecar, now=now)
            third = annotate_hourly(
                cands, sidecar,
                now=datetime(2026, 12, 20, 14, 5, tzinfo=timezone.utc))
            self.assertEqual((first["written"], second["written"],
                              second["skipped_already_annotated"],
                              third["written"]), (2, 0, 2, 2))
            rows = [json.loads(l) for l in sidecar.read_text().splitlines()]
            self.assertEqual(rows[0]["hour_bucket"], "2026-12-20T13")
            self.assertEqual(rows[0]["annotation"]["route"], "WORDFENCE")
            self.assertTrue(all(r["source_untouched"] for r in rows))
            self.assertNotIn("annotation", cands[0])


class TestDriverCheckpointResume(unittest.TestCase):
    ENTRIES = [entry("mid", 50_000), entry("huge", 900_000),
               entry("small", 100)]

    def test_run_checkpoint_resume_and_split_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            seen = []

            def handler(e):
                seen.append(e["slug"])
                return {"candidates": [WF, PS]} if e["slug"] == "mid" else {}

            driver = CatalogueDriver(td)
            r1 = driver.run(self.ENTRIES, handler, max_items=2)
            self.assertEqual(seen, ["mid", "huge"])  # middle-path order
            self.assertEqual(r1.remaining, 1)
            state = json.loads(Path(r1.state_path).read_text())
            self.assertEqual(state["band_counts"],
                             {"10k-500k": 1, ">500k": 1, "25-999": 1})
            self.assertIsNone(state["in_flight"])
            queues = Path(td) / "queues"
            self.assertEqual(len(json.loads(
                (queues / "priority-queue.json").read_text())), 1)
            self.assertTrue((Path(td) / "annotations.jsonl").is_file())

            seen.clear()
            r2 = CatalogueDriver(td).run(self.ENTRIES, handler)
            self.assertEqual(seen, ["small"])  # done slugs skipped on resume
            self.assertEqual(sorted(r2.skipped_done), ["huge", "mid"])
            self.assertEqual(r2.remaining, 0)

    def test_fingerprint_mismatch_refused_and_error_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            def boom(e):
                raise RuntimeError("nope")

            r = CatalogueDriver(td).run(self.ENTRIES, boom)
            self.assertEqual(len(r.errors), 3)
            self.assertEqual(r.remaining, 0)
            with self.assertRaises(ValueError):
                CatalogueDriver(td).run([entry("other", 50_000)], boom)
            # retry_errors re-runs errored slugs
            seen = []
            CatalogueDriver(td, retry_errors=True).run(
                self.ENTRIES, lambda e: seen.append(e["slug"]) or {})
            self.assertEqual(len(seen), 3)


if __name__ == "__main__":
    unittest.main()
