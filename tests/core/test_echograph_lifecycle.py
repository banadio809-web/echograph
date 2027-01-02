import sqlite3
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.echograph.corpus import acquire
from wp_audit_harness.echograph.models import (
    Hypothesis, normalize_plugin_slug, source_version_identity)
from wp_audit_harness.echograph.store import (
    LifecycleStore, MIGRATIONS_DIR, apply_migrations, connect)


def hypothesis(version="1.0.0", source_sha256="a" * 64):
    return Hypothesis(
        hypothesis_id="H-acme-save",
        plugin_slug="Acme-Plugin",
        plugin_version=version,
        source_sha256=source_sha256,
        vuln_class="unauthorized_state_write",
        entrypoint_kind="ajax",
        entrypoint_id="wp_ajax_nopriv_acme_save",
        source_path="includes/save.php",
        actor="anonymous",
        sink_kind="option",
        sink_site="includes/save.php:42",
        context="option_write")


class TestLifecycleIdentities(unittest.TestCase):
    def test_slug_and_source_identity_are_normalized_and_content_addressed(self):
        self.assertEqual(normalize_plugin_slug(" 3D-Flipbook-DFlip-Lite "),
                         "3d-flipbook-dflip-lite")
        self.assertEqual(
            source_version_identity("ACME-Plugin", "1.0.0", "abc"),
            source_version_identity("acme-plugin", "1.0.0", "abc"))
        self.assertNotEqual(
            source_version_identity("acme-plugin", "1.0.0", "abc"),
            source_version_identity("acme-plugin", "1.0.0", "def"))

    def test_hypothesis_exposes_distinct_lineage_ids(self):
        current = hypothesis()
        changed = hypothesis(version="1.0.0", source_sha256="b" * 64)
        data = current.to_dict()
        self.assertTrue(data["plugin_id"].startswith("P-"))
        self.assertNotEqual(current.source_version_id,
                            changed.source_version_id)
        self.assertNotEqual(current.occurrence_id, changed.occurrence_id)
        self.assertEqual(current.root_cause_id, changed.root_cause_id)
        self.assertNotEqual(current.obligation_identity("O1"),
                            changed.obligation_identity("O1"))


class TestLifecycleStore(unittest.TestCase):
    def test_migrations_are_versioned_and_idempotent(self):
        conn = sqlite3.connect(":memory:")
        self.assertEqual(apply_migrations(conn), [
            "001_eg_tables.sql", "002_lifecycle_store.sql",
            "003_review_queue.sql", "004_variant_leads.sql",
            "005_work_lease.sql"])
        self.assertEqual(apply_migrations(conn), [])
        store = LifecycleStore(conn)
        self.assertIn("eg_candidate_occurrence", store.tables())
        self.assertIn("eg_lifecycle_event", store.tables())

    def test_existing_phase_zero_database_upgrades_in_place(self):
        conn = sqlite3.connect(":memory:")
        conn.executescript(
            (MIGRATIONS_DIR / "001_eg_tables.sql").read_text(
                encoding="utf-8"))
        conn.commit()
        self.assertEqual(apply_migrations(conn), [
            "001_eg_tables.sql", "002_lifecycle_store.sql",
            "003_review_queue.sql", "004_variant_leads.sql",
            "005_work_lease.sql"])
        self.assertEqual(len(LifecycleStore(conn).tables()), 29)

    def test_source_change_stales_occurrence_and_queues_once(self):
        conn = sqlite3.connect(":memory:")
        apply_migrations(conn)
        store = LifecycleStore(conn)
        first = store.record_source({
            "slug": "Acme-Plugin", "version": "1.0.0",
            "active_installs": 100, "last_updated": "2026-01-01",
            "status": "downloaded", "sha256": "a" * 64})
        self.assertTrue(first["changed"])
        self.assertTrue(first["requeue"])
        occurrence = store.record_candidate(
            hypothesis(), source_version_id=first["source_version_id"])
        self.assertEqual(store.record_candidate(
            hypothesis(), source_version_id=first["source_version_id"]),
            occurrence)

        unchanged = store.record_source({
            "slug": "acme-plugin", "version": "1.0.0",
            "active_installs": 120, "last_updated": "2026-01-01",
            "status": "already_present", "sha256": "a" * 64})
        self.assertFalse(unchanged["changed"])
        self.assertFalse(unchanged["requeue"])

        changed = store.record_source({
            "slug": "acme-plugin", "version": "1.0.0",
            "active_installs": 120, "last_updated": "2026-02-01",
            "status": "downloaded", "sha256": "b" * 64})
        self.assertTrue(changed["changed"])
        self.assertTrue(changed["requeue"])
        self.assertEqual(store.occurrence_status(occurrence), "stale")
        self.assertEqual(store.pending_work_count(), 2)

    def test_obligations_and_reports_have_stable_idempotent_ids(self):
        conn = sqlite3.connect(":memory:")
        store = LifecycleStore(conn)
        source = store.record_source({
            "slug": "Acme-Plugin", "version": "1.0.0",
            "status": "downloaded", "sha256": "a" * 64})
        occurrence = store.record_candidate(
            hypothesis(), source_version_id=source["source_version_id"])
        obligation = store.record_obligation(occurrence, "O1")
        event_count = conn.execute(
            "SELECT COUNT(*) FROM eg_lifecycle_event").fetchone()[0]
        self.assertEqual(store.record_obligation(occurrence, "O1"),
                         obligation)
        root_cause_id = hypothesis().root_cause_id
        report_id = store.record_report(root_cause_id, "wordfence:123")
        report_event_count = conn.execute(
            "SELECT COUNT(*) FROM eg_lifecycle_event").fetchone()[0]
        self.assertEqual(store.record_report(root_cause_id, "wordfence:123"),
                         report_id)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM eg_lifecycle_event")
            .fetchone()[0], report_event_count)
        self.assertEqual(event_count + 1, report_event_count)


class TestCorpusLifecycleAdapter(unittest.TestCase):
    def test_acquire_persists_identity_and_change_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "archives"
            db = Path(tmp) / "lifecycle.sqlite3"

            def downloader(_url, dest):
                dest.write_bytes(b"plugin archive v1")
                import hashlib
                return hashlib.sha256(dest.read_bytes()).hexdigest()

            selected = [{
                "slug": "Acme-Plugin", "version": "1.0.0",
                "active_installs": 100, "last_updated": "2026-01-01",
                "download_link": "https://local.test/plugin.zip"}]
            first = acquire(selected, out, download=downloader, delay=0,
                            lifecycle_db=db)
            second = acquire(selected, out, download=downloader, delay=0,
                             lifecycle_db=db, refresh=True)
            self.assertEqual(first["records"][0]["plugin_id"],
                             second["records"][0]["plugin_id"])
            self.assertTrue(first["records"][0]["source_changed"])
            self.assertFalse(second["records"][0]["source_changed"])
            conn = connect(str(db))
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM eg_source_version")
                .fetchone()[0], 1)
            conn.close()

    def test_failed_fetch_is_retained_without_claiming_a_source_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "lifecycle.sqlite3"
            result = acquire([{
                "slug": "Acme-Plugin", "version": "1.0.0",
                "active_installs": 100, "download_link": None}],
                Path(tmp) / "archives", lifecycle_db=db)
            self.assertEqual(result["records"][0]["status"],
                             "no_download_link")
            conn = connect(str(db))
            fetch = conn.execute(
                "SELECT fetch_status, source_version_id FROM eg_corpus_fetch"
            ).fetchone()
            self.assertEqual(tuple(fetch), ("no_download_link", None))
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM eg_source_version")
                .fetchone()[0], 0)
            conn.close()


if __name__ == "__main__":
    unittest.main()