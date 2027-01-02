import os
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.models import Hypothesis
from wp_audit_harness.echograph.store import LifecycleStore, connect
from wp_audit_harness.variant_miner import (
    FLAG_ENV, VariantSimilarityIndex, auto_return_to_queue,
    enqueue_patch_variants, extract_patch_diff, fingerprint_code,
    mine_variants_end_to_end, validate_variant_record,
)

SAMPLE_DIFF = """Index: patched-plugin/includes/save.php
===================================================================
--- patched-plugin/includes/save.php\t(revision 1)
+++ patched-plugin/includes/save.php\t(revision 2)
@@ -10,3 +10,5 @@
 function save() {
+    if (!current_user_can('manage_options')) { return; }
+    check_admin_referer('save_nonce');
     update_option('x', $_POST['v']);
 }
"""

GIT_DIFF = """diff --git a/patched-plugin/includes/save.php b/patched-plugin/includes/save.php
--- a/patched-plugin/includes/save.php
+++ b/patched-plugin/includes/save.php
@@ -1,2 +1,3 @@
 function save() {
+    if (!current_user_can('manage_options')) { return; }
     update_option('x', $_POST['v']);
"""

UNPATCHED_CODE = "function save() { update_option('x', $_POST['v']); }"
PATCHED_CODE = ("function save() { if (!current_user_can('manage_options')) { return; } "
                "check_admin_referer('save_nonce'); update_option('x', $_POST['v']); }")


class TestExtractPatchDiff(unittest.TestCase):
    def test_svn_unified_diff(self):
        result = extract_patch_diff(SAMPLE_DIFF, slug="patched-plugin")
        self.assertEqual(result["slug"], "patched-plugin")
        self.assertIn("capability", result["added_guards"])
        self.assertIn("nonce", result["added_guards"])
        self.assertEqual(result["pattern"]["added_guards"], result["added_guards"])
        self.assertTrue(result["changed_files"])
        first = result["changed_files"][0]
        self.assertIn("save.php", first["path"])
        self.assertIn("capability", first["guards_after"])
        self.assertNotIn("capability", first["guards_before"])

    def test_git_diff(self):
        result = extract_patch_diff(GIT_DIFF, slug="patched-plugin")
        self.assertIn("capability", result["added_guards"])
        self.assertTrue(any("save.php" in f["path"] for f in result["changed_files"]))

    def test_empty_diff_is_fail_closed(self):
        result = extract_patch_diff("")
        self.assertEqual(result["added_guards"], [])
        self.assertEqual(result["changed_files"], [])


class TestSimilarityIndex(unittest.TestCase):
    def test_save_load_query(self):
        index = VariantSimilarityIndex()
        index.add_fingerprint("a", fingerprint_code(UNPATCHED_CODE))
        index.add_fingerprint("b", {"tokens": ["alpha", "beta"]})
        index.add_fingerprint("c", "function other() { return 1; }")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "index.json"
            index.save(path)
            loaded = VariantSimilarityIndex.load(path)
        hits = loaded.query(fingerprint_code(UNPATCHED_CODE)["tokens"], threshold=0.9)
        self.assertEqual([h["id"] for h in hits], ["a"])
        self.assertEqual(hits[0]["similarity"], 1.0)
        # ranked: exact match outranks weaker overlap
        weak = loaded.query(["alpha", "beta", "gamma"], threshold=0.5)
        self.assertTrue(weak)
        self.assertEqual(weak[0]["id"], "b")


class TestEndToEnd(unittest.TestCase):
    def _handlers(self):
        return {
            "patched-plugin": [
                {"name": "save", "operation": "save",
                 "guards": ["capability", "nonce"], "code": PATCHED_CODE,
                 "plugin": "patched-plugin", "source_occurrence_id": "OCC-src"},
            ],
            "unpatched-plugin": [
                {"name": "save", "operation": "save", "guards": [],
                 "code": UNPATCHED_CODE, "plugin": "unpatched-plugin"},
            ],
        }

    def test_finds_unpatched_sibling_of_patched_guard(self):
        records = mine_variants_end_to_end(
            self._handlers(), patch_diffs=[SAMPLE_DIFF], threshold=0.9)
        for record in records:
            validate_variant_record(record)
            self.assertFalse(record["verified"])
            self.assertEqual(record["proof_level"], "similarity_lead")
        patch_records = [r for r in records if r["scope"] == "patch_diff"]
        self.assertTrue(patch_records, records)
        self.assertTrue(any(
            r["plugin"] == "unpatched-plugin"
            and "capability" in (r.get("missing_guards") or [])
            for r in patch_records))

    def test_no_diff_no_patch_records(self):
        records = mine_variants_end_to_end(self._handlers(), threshold=0.9)
        for record in records:
            validate_variant_record(record)
        self.assertFalse(any(r["scope"] == "patch_diff" for r in records))


class TestQueueReturn(unittest.TestCase):
    def _store_with_candidate(self, tmpdir):
        db = Path(tmpdir) / "queue.db"
        conn = connect(str(db))
        store = LifecycleStore(conn)
        sha = "a" * 64
        source = store.record_source({
            "slug": "patched-plugin", "version": "1.0.0",
            "status": "downloaded", "sha256": sha})
        item = Hypothesis(
            hypothesis_id="H-patched-plugin-save",
            plugin_slug="patched-plugin", plugin_version="1.0.0",
            source_sha256=sha, vuln_class="unauthorized_state_write",
            entrypoint_kind="ajax", entrypoint_id="wp_ajax_nopriv_save",
            source_path="includes/save.php", actor="anonymous",
            sink_kind="update_option", sink_site="includes/save.php:42-save",
            context="option_write").to_dict()
        occurrence = store.record_candidate(
            item, source_version_id=source["source_version_id"])
        return conn, store, occurrence

    def test_auto_return_and_enqueue_use_real_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn, store, occurrence = self._store_with_candidate(tmp)
            self.assertTrue(occurrence)
            handlers = {
                "patched-plugin": [{"name": "save", "operation": "save",
                                    "guards": ["capability", "nonce"],
                                    "code": PATCHED_CODE,
                                    "plugin": "patched-plugin",
                                    "source_occurrence_id": occurrence}],
                "unpatched-plugin": [{"name": "save", "operation": "save",
                                      "guards": [], "code": UNPATCHED_CODE,
                                      "plugin": "unpatched-plugin"}],
            }
            records = mine_variants_end_to_end(handlers,
                                               patch_diffs=[SAMPLE_DIFF])
            for record in records:
                validate_variant_record(record)
            # Patch-diff records anchor on the patched occurrence (real id),
            # so at least one is enqueueable; unanchored ones are skipped.
            enqueued = auto_return_to_queue(records, store)
            self.assertGreaterEqual(enqueued, 1)
            rows = conn.execute(
                "SELECT COUNT(*) FROM eg_variant_lead").fetchone()
            self.assertGreaterEqual(rows[0], enqueued)
            # enqueue_patch_variants wrapper (flat handler list form)
            flat = [h for group in handlers.values() for h in group]
            again = enqueue_patch_variants(store, [SAMPLE_DIFF], flat)
            self.assertGreaterEqual(again, 1)
            conn.close()

    def test_records_without_source_are_skipped_not_fabricated(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn, store, occurrence = self._store_with_candidate(tmp)
            records = mine_variants_end_to_end(
                {"unpatched-plugin": [{"name": "save", "operation": "save",
                                       "guards": [], "code": UNPATCHED_CODE,
                                       "plugin": "unpatched-plugin"}]},
                patch_diffs=[SAMPLE_DIFF])
            enqueued = auto_return_to_queue(records, store)
            # No handler carries a source occurrence -> nothing enqueued,
            # and no occurrence was invented for the store.
            self.assertEqual(enqueued, 0)
            rows = conn.execute(
                "SELECT COUNT(*) FROM eg_variant_lead").fetchone()
            self.assertEqual(rows[0], 0)
            conn.close()


class TestCliFlag(unittest.TestCase):
    def test_flag_off_returns_2_even_with_patch_diffs_and_queue(self):
        from wp_audit_harness.variant_miner import main
        saved = os.environ.pop(FLAG_ENV, None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                diff_path = Path(tmp) / "p.diff"
                diff_path.write_text(SAMPLE_DIFF, encoding="utf-8")
                code = main(["--patch-diffs", str(diff_path),
                             "--queue-db", str(Path(tmp) / "q.db"),
                             "--out", str(Path(tmp) / "out.jsonl")])
                self.assertEqual(code, 2)
        finally:
            if saved is not None:
                os.environ[FLAG_ENV] = saved


if __name__ == "__main__":
    unittest.main()
