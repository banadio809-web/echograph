import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from wp_audit_harness.echograph.advisory_feed import (
    ingest_advisory_feed, normalize_osv_record, normalize_patchstack_record,
    normalize_wordfence_record, normalize_wpsec_record, poll_feed)
from wp_audit_harness.echograph.models import Hypothesis
from wp_audit_harness.echograph.review_queue import build_review_groups, main
from wp_audit_harness.echograph.semantic_dedupe import (
    apply_human_merge, propose_semantic_links, semantic_fingerprint, similarity)
from wp_audit_harness.echograph.store import LifecycleStore, connect


def candidate(slug, name="save", sha="a" * 64, **overrides):
    item = Hypothesis(
        hypothesis_id="H-%s-%s" % (slug, name),
        plugin_slug=slug,
        plugin_version="1.0.0",
        source_sha256=sha,
        vuln_class="unauthorized_state_write",
        entrypoint_kind="ajax",
        entrypoint_id="wp_ajax_nopriv_%s_%s" % (slug.replace("-", "_"), name),
        source_path="includes/%s.php" % name,
        actor="anonymous",
        sink_kind="update_option",
        sink_site="includes/%s.php:42-%s" % (name, name),
        context="option_write",
    ).to_dict()
    item.update(overrides)
    return item


def bug(slug, handler, path, line, actor="anonymous", **overrides):
    base = candidate(slug, sha="f" * 64)
    base.update({
        "entrypoint_id": handler, "source_path": path, "actor": actor,
        "sink_site": "%s:%s" % (path, line),
        "vuln_class": "sqli", "sink_kind": "wpdb_query",
        "guard_expectation": "none_observed", "context": "sql_query",
        "entrypoint_kind": "ajax",
    })
    base.update(overrides)
    return base


class _StoreCase(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.store = LifecycleStore(self.conn)
        self.occurrences = {}

    def tearDown(self):
        self.conn.close()

    def add(self, item, sha=None):
        sha = sha or item.get("source_sha256") or ("a" * 64)
        item = dict(item)
        item["source_sha256"] = sha
        source = self.store.record_source({
            "slug": item["plugin_slug"], "version": item.get("plugin_version", "1.0.0"),
            "status": "downloaded", "sha256": sha})
        occurrence = self.store.record_candidate(
            item, source_version_id=source["source_version_id"])
        self.occurrences[item["plugin_slug"]] = occurrence
        return occurrence


class TestNormalizers(unittest.TestCase):
    def test_wordfence(self):
        out = normalize_wordfence_record({
            "id": "WF-1", "slug": "First-Plugin",
            "vulnerability_type": "SQL Injection", "title": "SQL injection",
            "introduced_version": "1.0.0", "patched_version": "1.0.1",
            "disclosure_date": "2026-01-02"})
        self.assertEqual(out["source"], "wordfence")
        self.assertEqual(out["external_id"], "WF-1")
        self.assertEqual(out["slug"], "first-plugin")
        self.assertEqual(out["introduced"], "1.0.0")
        self.assertEqual(out["fixed"], "1.0.1")
        self.assertEqual(out["vuln_class"], "sql injection")
        self.assertEqual(out["published"], "2026-01-02")
        self.assertEqual(set(out), {"source", "external_id", "slug", "introduced",
                                    "fixed", "vuln_class", "title", "published"})

    def test_patchstack(self):
        out = normalize_patchstack_record({
            "id": "PS-9", "plugin": "second-plugin", "type": "XSS",
            "title": "Stored XSS", "affected_from": "2.0",
            "fixed_in": "2.1", "published_date": "2026-02-03"})
        self.assertEqual(out["source"], "patchstack")
        self.assertEqual(out["external_id"], "PS-9")
        self.assertEqual(out["slug"], "second-plugin")
        self.assertEqual(out["introduced"], "2.0")
        self.assertEqual(out["fixed"], "2.1")
        self.assertEqual(out["vuln_class"], "xss")

    def test_wpsec(self):
        out = normalize_wpsec_record({
            "id": "SEC-3", "slug": "third-plugin", "vuln_type": "CSRF",
            "description": "CSRF on settings", "introduced": "0.9",
            "patched_in": "1.0", "date_published": "2026-03-04"})
        self.assertEqual(out["source"], "wpsec")
        self.assertEqual(out["external_id"], "SEC-3")
        self.assertEqual(out["slug"], "third-plugin")
        self.assertEqual(out["fixed"], "1.0")
        self.assertEqual(out["vuln_class"], "csrf")

    def test_osv(self):
        out = normalize_osv_record({
            "id": "OSV-2026-1", "summary": "SQLi in save handler",
            "published": "2026-04-05T00:00:00Z",
            "affected": [{"package": {"name": "fourth-plugin"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [
                              {"introduced": "1.2.0"}, {"fixed": "1.2.1"}]}]}],
            "database_specific": {"vuln_class": "sqli"}})
        self.assertEqual(out["source"], "osv")
        self.assertEqual(out["external_id"], "OSV-2026-1")
        self.assertEqual(out["slug"], "fourth-plugin")
        self.assertEqual(out["introduced"], "1.2.0")
        self.assertEqual(out["fixed"], "1.2.1")
        self.assertEqual(out["vuln_class"], "sqli")
        self.assertEqual(out["title"], "SQLi in save handler")

    def test_missing_id_fails_closed(self):
        for fn in (normalize_wordfence_record, normalize_patchstack_record,
                   normalize_wpsec_record, normalize_osv_record):
            with self.assertRaises(ValueError):
                fn({"title": "no id"})


class TestSemanticSimilarity(unittest.TestCase):
    def test_identical_scores_one(self):
        a = bug("plug-a", "handler_a", "a.php", 1)
        b = bug("plug-b", "handler_b", "b.php", 99, actor="subscriber")
        self.assertEqual(similarity(a, b), 1.0)

    def test_different_scores_low(self):
        a = bug("plug-a", "handler_a", "a.php", 1)
        other = candidate("plug-c", sha="b" * 64)
        other.update({"vuln_class": "xss", "sink_kind": "echo",
                      "guard_expectation": "capability_and_nonce",
                      "context": "html_output", "entrypoint_kind": "rest"})
        score = similarity(a, other)
        self.assertLess(score, 0.6)
        self.assertGreaterEqual(score, 0.0)

    def test_fingerprint_collides_cross_plugin_but_not_slug_sensitive(self):
        a = bug("plug-a", "handler_a", "includes/a.php", 10)
        b = bug("other-plugin", "totally_different_handler", "lib/other/z.php", 777,
                actor="administrator")
        # sink aliases collide too: wpdb_query == sql_query
        b["sink_kind"] = "sql_query"
        self.assertEqual(semantic_fingerprint(a), semantic_fingerprint(b))
        c = bug("plug-a", "handler_a", "includes/a.php", 10, sink_kind="echo",
                vuln_class="xss")
        self.assertNotEqual(semantic_fingerprint(a), semantic_fingerprint(c))


class TestFeedIngest(_StoreCase):
    def test_ingest_creates_unreviewed_signals_only(self):
        occ = self.add(candidate("first-plugin"))
        records = [normalize_wordfence_record({
            "id": "WF-77", "slug": "first-plugin",
            "vulnerability_type": "unauthorized_state_write",
            "title": "Unauthenticated option write",
            "introduced_version": "1.0.0", "patched_version": "1.0.1"})]
        result = ingest_advisory_feed(self.store, records)
        self.assertEqual(result["ingested"], 1)
        self.assertEqual(result["signals_created"], 1)
        rows = self.conn.execute(
            "SELECT signal_type, status, evidence_json FROM eg_duplicate_signal "
            "WHERE occurrence_id = ?", (occ,)).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "advisory")
        self.assertEqual(rows[0][1], "unreviewed")
        evidence = json.loads(rows[0][2])
        self.assertTrue(evidence["review_required"])
        self.assertFalse(evidence["automatic_duplicate_verdict"])
        self.assertFalse(evidence["merged"])
        # No merge happened: still one occurrence, no links.
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM eg_candidate_occurrence").fetchone()[0], 1)
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM eg_root_cause_link").fetchone()[0], 0)

    def test_ingest_respects_min_similarity_and_slug(self):
        self.add(candidate("first-plugin"))
        self.add(candidate("second-plugin", sha="b" * 64))
        records = [normalize_patchstack_record({
            "id": "PS-1", "plugin": "unrelated-plugin", "type": "xss",
            "title": "unrelated xss", "affected_from": "1.0"})]
        result = ingest_advisory_feed(self.store, records, min_similarity=0.9)
        self.assertEqual(result["signals_created"], 0)

    def test_poll_feed_partial_failure(self):
        occ = self.add(candidate("first-plugin"))

        def transport(url):
            if "bad" in url:
                raise RuntimeError("boom")
            return [{"id": "WF-5", "slug": "first-plugin",
                     "vulnerability_type": "unauthorized_state_write",
                     "title": "Unauthenticated option write",
                     "introduced_version": "1.0.0", "patched_version": "1.0.1"}]

        summary = poll_feed(self.store, [
            {"name": "good", "url": "https://feed.example/good.json", "source": "wordfence"},
            {"name": "bad", "url": "https://feed.example/bad.json", "source": "wordfence"},
        ], transport=transport)
        self.assertFalse(summary["ok"])
        self.assertEqual(summary["sources"][0]["status"], "ok")
        self.assertEqual(summary["sources"][1]["status"], "error")
        self.assertIn("boom", summary["sources"][1]["error"])
        self.assertEqual(summary["signals_created"], 1)
        row = self.conn.execute(
            "SELECT status FROM eg_duplicate_signal WHERE occurrence_id = ?",
            (occ,)).fetchone()
        self.assertEqual(row[0], "unreviewed")


class TestSemanticLinksAndHumanMerge(_StoreCase):
    def setUp(self):
        super().setUp()
        self.add(bug("plug-a", "handler_a", "includes/a.php", 10), sha="a" * 64)
        self.add(bug("plug-b", "handler_b", "other/b.php", 20), sha="b" * 64)
        # An unrelated third bug must not be linked at the default threshold.
        other = candidate("plug-c", sha="c" * 64)
        other.update({"vuln_class": "xss", "sink_kind": "echo",
                      "guard_expectation": "capability", "context": "html_output",
                      "entrypoint_kind": "rest"})
        self.add(other, sha="c" * 64)

    def test_propose_semantic_links_threshold_filtering(self):
        count = propose_semantic_links(self.store, threshold=0.6)
        self.assertEqual(count, 1)
        links = self.conn.execute(
            "SELECT relation, status, evidence_json FROM eg_root_cause_link").fetchall()
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0][0], "semantic_similar")
        self.assertEqual(links[0][1], "proposed")
        evidence = json.loads(links[0][2])
        self.assertTrue(evidence["fingerprint_match"])
        self.assertTrue(evidence["review_required"])
        self.assertFalse(evidence["automatic_merge"])
        self.assertFalse(evidence["merged"])
        # A threshold above the (perfect) pair's score proposes nothing new.
        self.assertEqual(propose_semantic_links(self.store, threshold=1.0), 1)
        with self.assertRaises(ValueError):
            propose_semantic_links(self.store, threshold=1.5)

    def test_human_merge_sets_merged_and_signal(self):
        propose_semantic_links(self.store)
        link_id = self.conn.execute(
            "SELECT link_id FROM eg_root_cause_link").fetchone()[0]
        result = apply_human_merge(self.store, link_id, "reviewer", "same bug, two clones")
        self.assertTrue(result["merged"])
        self.assertEqual(result["status"], "accepted")
        row = self.conn.execute(
            "SELECT status, evidence_json FROM eg_root_cause_link WHERE link_id = ?",
            (link_id,)).fetchone()
        self.assertEqual(row[0], "accepted")
        evidence = json.loads(row[1])
        self.assertTrue(evidence["merged"])
        self.assertEqual(evidence["canonical_root_cause_id"],
                         result["canonical_root_cause_id"])
        # Loser occurrences carry a merged_into signal; identities preserved.
        loser_occ = self.occurrences[
            "plug-b" if result["loser_root_cause_id"] !=
            self._root_of("plug-a") else "plug-a"]
        signal = self.conn.execute(
            "SELECT signal_type, status, evidence_json FROM eg_duplicate_signal "
            "WHERE occurrence_id = ?", (loser_occ,)).fetchone()
        self.assertIsNotNone(signal)
        self.assertEqual(signal[0], "merged_into")
        self.assertEqual(signal[1], "accepted")
        self.assertTrue(json.loads(signal[2])["merged"])
        self.assertEqual(self.conn.execute(
            "SELECT COUNT(*) FROM eg_candidate_occurrence").fetchone()[0], 3)
        # Review action recorded on the canonical root cause.
        action = self.conn.execute(
            "SELECT action FROM eg_review_action WHERE root_cause_id = ? "
            "ORDER BY created_at DESC LIMIT 1",
            (result["canonical_root_cause_id"],)).fetchone()
        self.assertIsNotNone(action)
        # Queue grouping reflects the merge.
        groups = build_review_groups(self.store)
        merged_groups = [g for g in groups if g["merged"]]
        self.assertEqual(len(merged_groups), 1)
        self.assertEqual(len(merged_groups[0]["root_cause_ids"]), 2)
        self.assertFalse(merged_groups[0]["review_required"])

    def _root_of(self, slug):
        return self.conn.execute(
            "SELECT root_cause_id FROM eg_candidate_occurrence WHERE occurrence_id = ?",
            (self.occurrences[slug],)).fetchone()[0]

    def test_human_merge_is_fail_closed(self):
        propose_semantic_links(self.store)
        link_id = self.conn.execute(
            "SELECT link_id FROM eg_root_cause_link").fetchone()[0]
        with self.assertRaises(ValueError):
            apply_human_merge(self.store, link_id, "", "no actor")
        with self.assertRaises(ValueError):
            apply_human_merge(self.store, link_id, "reviewer", "")
        with self.assertRaises(ValueError):
            apply_human_merge(self.store, "LNK-missing", "reviewer", "reason")
        # Still proposed after the failed attempts.
        self.assertEqual(self.conn.execute(
            "SELECT status FROM eg_root_cause_link WHERE link_id = ?",
            (link_id,)).fetchone()[0], "proposed")

    def test_plain_accept_without_merge_is_not_merged(self):
        propose_semantic_links(self.store)
        link_id = self.conn.execute(
            "SELECT link_id FROM eg_root_cause_link").fetchone()[0]
        self.store.review_root_cause_link(
            link_id, "accepted", "looks similar", "reviewer")
        evidence = json.loads(self.conn.execute(
            "SELECT evidence_json FROM eg_root_cause_link WHERE link_id = ?",
            (link_id,)).fetchone()[0])
        self.assertFalse(evidence.get("merged", False))
        self.assertNotIn("canonical_root_cause_id", evidence)


class TestCli(_StoreCase):
    def test_feed_poll_propose_and_merge_commands(self):
        self.add(bug("plug-a", "handler_a", "includes/a.php", 10), sha="a" * 64)
        self.add(bug("plug-b", "handler_b", "other/b.php", 20), sha="b" * 64)
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "q.sqlite3"
            conn = connect(str(db))
            store = LifecycleStore(conn)
            for slug, sha in (("plug-a", "a" * 64), ("plug-b", "b" * 64)):
                src = store.record_source({"slug": slug, "version": "1.0.0",
                                           "status": "downloaded", "sha256": sha})
                item = bug(slug, "h_" + slug, "%s.php" % slug, 5)
                item["source_sha256"] = sha
                store.record_candidate(item, source_version_id=src["source_version_id"])
            conn.close()

            feed = Path(tmp) / "feed.jsonl"
            feed.write_text(json.dumps({
                "id": "WF-9", "slug": "plug-a", "vulnerability_type": "sqli",
                "title": "SQL injection", "introduced_version": "1.0.0",
                "patched_version": "1.0.1"}) + "\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["feed-poll", "--db", str(db),
                                       "--file", str(feed),
                                       "--source", "wordfence"]), 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["ingested"], 1)
            self.assertGreaterEqual(payload["signals_created"], 1)

            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["propose-semantic", "--db", str(db)]), 0)
            self.assertEqual(json.loads(out.getvalue())["proposed_links"], 1)

            conn = connect(str(db))
            link_id = conn.execute(
                "SELECT link_id FROM eg_root_cause_link").fetchone()[0]
            conn.close()
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["merge-link", "--db", str(db),
                                       "--link-id", link_id,
                                       "--actor", "reviewer",
                                       "--reason", "verified same bug"]), 0)
            merged = json.loads(out.getvalue())
            self.assertTrue(merged["merged"])
            self.assertEqual(merged["status"], "accepted")


if __name__ == "__main__":
    unittest.main()