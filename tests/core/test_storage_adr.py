from __future__ import annotations

import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cog1_intake.artifact_ledger import tree_sha256
from wp_audit_harness.pipeline import PipelineConfig, run_pipeline
from wp_audit_harness.registry import RegistryStore
from wp_audit_harness.storage_ports import StorageContext, resolve_wpharness_home
from wp_audit_harness.storage_adr import (
    BlobStore,
    ControlDB,
    derive_artifact_id,
    derive_file_id,
    derive_finding_fingerprint,
    derive_finding_occurrence_id,
    derive_idempotency_key,
    derive_plugin_version_key,
    derive_symbol_id,
    domain_hash,
    finalize_graph_shard,
    generate_uuidv7,
    init_wpharness_home,
    normalize_php_symbol,
    normalize_rel_path,
    uuidv7_str,
    utc_now_us,
    write_staging_batch,
)


class TestStorageAdr(unittest.TestCase):
    def test_wpharness_home_idempotent_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            l1 = init_wpharness_home(tmp)
            l2 = init_wpharness_home(tmp)
            self.assertEqual(l1, l2)
            self.assertTrue(l1.blob_root.is_dir())
            self.assertTrue(l1.staging_root.is_dir())
            self.assertTrue(l1.control_db.parent.is_dir())
            self.assertTrue(l1.shards_completed.is_dir())

    def test_domain_separated_ids_and_normalizers(self) -> None:
        self.assertEqual(normalize_rel_path("a\\b\\./c.php"), "a/b/c.php")
        with self.assertRaises(ValueError):
            normalize_rel_path("../escape.php")
        self.assertEqual(normalize_php_symbol("\\MyPlugin\\Admin\\Save"), "myplugin\\admin\\save")

        art = derive_artifact_id(b"plugin-zip-bytes")
        self.assertEqual(len(art), 32)
        self.assertEqual(art, hashlib.sha256(b"plugin-zip-bytes").digest())
        self.assertNotEqual(domain_hash("file_id", "x"), domain_hash("symbol_id", "x"))

        pk = derive_plugin_version_key("My-Plugin", "1.2.3", art)
        fid = derive_file_id(art, "includes/main.php", hashlib.sha256(b"<?php").digest())
        sid = derive_symbol_id(art, "method", "\\MyClass::Run")
        fp1 = derive_finding_fingerprint("My-Plugin", "WPAH-SQL", "\\MyClass::Run", "$_GET", "sql", "src->sink")
        fp2 = derive_finding_fingerprint("my-plugin", "WPAH-SQL", "myclass::run", "$_GET", "sql", "src->sink")
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(pk), 32)
        self.assertEqual(len(fid), 32)
        self.assertEqual(len(sid), 32)
        self.assertEqual(len(derive_finding_occurrence_id(fp1, art)), 32)

    def test_uuidv7_monotonic_and_format(self) -> None:
        ids = [generate_uuidv7() for _ in range(25)]
        self.assertTrue(all(len(i) == 16 for i in ids))
        self.assertEqual(ids, sorted(ids))
        s = uuidv7_str(ids[0])
        self.assertEqual(s[14], "7")

    def test_blob_store_put_verify_dedup_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bs = BlobStore(Path(tmp) / "blobs")
            r1 = bs.put_bytes(b"hello world", role="plugin_archive")
            r2 = bs.put_bytes(b"hello world", role="plugin_archive")
            self.assertEqual(r1.sha256, r2.sha256)
            self.assertTrue(r1.storage_key.startswith(f"sha256/{r1.sha256[:2]}/{r1.sha256[2:4]}/"))
            self.assertTrue(bs.verify_blob(r1.sha256))
            self.assertEqual(bs.get_bytes(r1.sha256), b"hello world")

            # Tamper and verify detection
            blob_path = bs.path_for(r1.sha256)
            blob_path.write_bytes(b"tampered!!!")
            self.assertFalse(bs.verify_blob(r1.sha256))
            q = bs.quarantine_blob(r1.sha256)
            self.assertIsNotNone(q)
            self.assertTrue(q.exists())

    def test_control_db_jobs_leases_labels_outbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(tmp)
            with ControlDB(layout.control_db) as cdb:
                art_id = cdb.register_artifact(
                    slug="demo-plugin",
                    version="1.0.0",
                    sha256_hex=hashlib.sha256(b"zip").hexdigest(),
                    size_bytes=3,
                )
                idem = derive_idempotency_key("audit", art_id, "default", "1.0.0", "v1", "1", "cfg")
                j1 = cdb.create_job("audit", artifact_id=art_id, idempotency_key=idem)
                j2 = cdb.create_job("audit", artifact_id=art_id, idempotency_key=idem)
                self.assertEqual(j1, j2)

                claimed = cdb.claim_job("worker-1", lease_seconds=60)
                self.assertIsNotNone(claimed)
                self.assertIsNone(cdb.claim_job("worker-2", lease_seconds=60))
                self.assertTrue(cdb.heartbeat_job(j1, "worker-1", lease_seconds=120))
                self.assertFalse(cdb.heartbeat_job(j1, "worker-2", lease_seconds=120))
                cdb.complete_job(j1, "worker-1")

                cdb.append_label(subject_type="finding", subject_id="occ_1", label="needs_review")
                cdb.append_label(subject_type="finding", subject_id="occ_1", label="confirmed")
                row = cdb._conn.execute(
                    "SELECT label FROM label_current WHERE subject_id = 'occ_1'"
                ).fetchone()
                self.assertEqual(row["label"], "confirmed")

                cdb.append_outbox(aggregate_type="job", aggregate_id=uuidv7_str(j1), event_type="job.done", payload={"ok": True})
                first_outbox_id = cdb.append_outbox(
                    aggregate_type="job",
                    aggregate_id=uuidv7_str(j1),
                    event_type="job.done.idempotent",
                    payload={"ok": True},
                    idempotency_key="test-job-done",
                )
                repeated_outbox_id = cdb.append_outbox(
                    aggregate_type="job",
                    aggregate_id=uuidv7_str(j1),
                    event_type="job.done.idempotent",
                    payload={"ok": True},
                    idempotency_key="test-job-done",
                )
                self.assertEqual(first_outbox_id, repeated_outbox_id)
                self.assertEqual(len(cdb.pending_outbox()), 2)

    def test_start_job_recovers_expired_local_worker_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(tmp)
            with ControlDB(layout.control_db) as cdb:
                artifact = cdb.register_artifact(
                    slug="demo-plugin", version="1.0.0",
                    sha256_hex=hashlib.sha256(b"zip").hexdigest(), size_bytes=3,
                )
                key = derive_idempotency_key("audit", artifact, "default", "1.0.0", "v1", "1", "cfg")
                job = cdb.create_job("audit", artifact_id=artifact, idempotency_key=key)
                with cdb._tx_immediate():
                    cdb._conn.execute(
                        "UPDATE jobs SET status='leased', lease_owner=?, lease_expires_at=?, attempt_count=1 WHERE job_id=?",
                        ("wpharness:999999999:dead", utc_now_us() + 60_000_000, job),
                    )
                self.assertTrue(cdb.start_job(job, "wpharness:12345:retry", lease_seconds=60))
                row = cdb._conn.execute(
                    "SELECT lease_owner, attempt_count FROM jobs WHERE job_id=?", (job,)
                ).fetchone()
                self.assertEqual(row["lease_owner"], "wpharness:12345:retry")
                self.assertEqual(row["attempt_count"], 2)
                recovered = cdb._conn.execute(
                    "SELECT COUNT(*) FROM job_events WHERE job_id=? AND event_type='lease_recovered'", (job,)
                ).fetchone()[0]
                self.assertEqual(recovered, 1)

    def test_start_job_preserves_active_remote_lease(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(tmp)
            with ControlDB(layout.control_db) as cdb:
                artifact = cdb.register_artifact(
                    slug="demo-plugin", version="1.0.0",
                    sha256_hex=hashlib.sha256(b"zip").hexdigest(), size_bytes=3,
                )
                key = derive_idempotency_key("audit", artifact, "default", "1.0.0", "v1", "1", "cfg")
                job = cdb.create_job("audit", artifact_id=artifact, idempotency_key=key)
                with cdb._tx_immediate():
                    cdb._conn.execute(
                        "UPDATE jobs SET status='leased', lease_owner=?, lease_expires_at=?, attempt_count=1 WHERE job_id=?",
                        ("remote-worker:node-a", utc_now_us() + 60_000_000, job),
                    )
                self.assertFalse(cdb.start_job(job, "wpharness:12345:retry", lease_seconds=60))

    def test_control_migration_checksum_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(tmp)
            ControlDB(layout.control_db).close()
            with closing(sqlite3.connect(layout.control_db)) as conn:
                conn.execute("UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 2")
                conn.commit()
            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                ControlDB(layout.control_db)

    def test_shard_finalization_and_staging_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(tmp)
            active = layout.shards_active / "job1" / "graph.sqlite3"
            active.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(active))
            conn.execute("CREATE TABLE nodes (id INTEGER PRIMARY KEY, kind TEXT)")
            conn.execute("INSERT INTO nodes(kind) VALUES ('sink')")
            conn.commit()
            conn.close()

            bs = BlobStore(layout.blob_root)
            with ControlDB(layout.control_db) as cdb:
                fin = finalize_graph_shard(
                    active,
                    layout.shards_completed,
                    run_id_str="run-test-1",
                    blob_store=bs,
                    control_db=cdb,
                    compress=True,
                )
            self.assertEqual(fin["compression"], "gzip")
            self.assertTrue(bs.verify_blob(fin["stored_sha256"]))

            batch = write_staging_batch(
                layout.staging_root,
                "finding_observations",
                [{"slug": "demo", "line": 12}],
                producer_run_id="run-test-1",
            )
            self.assertEqual(batch["row_count"], 1)
            self.assertTrue(Path(batch["manifest_path"]).is_file())

    def test_pipeline_and_registry_wire_wpharness_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plugin_dir = tmp_path / "plugin"
            plugin_dir.mkdir()
            (plugin_dir / "plugin.php").write_text(
                "<?php\n/*\nPlugin Name: ADR Test Plugin\nVersion: 1.0.0\n*/\necho 'ok';\n",
                encoding="utf-8",
            )
            home = tmp_path / "wphome"
            out_dir = tmp_path / "out"
            config = PipelineConfig(
                out_dir=out_dir,
                plugin_dir=plugin_dir,
                offline=True,
                stop_after="cog4",
                wpharness_home=home,
            )
            summary = run_pipeline(config)
            self.assertIn("adr_control_db", summary.artifacts)
            self.assertTrue(Path(summary.artifacts["adr_control_db"]).is_file())
            with RegistryStore.from_wpharness_home(home) as reg:
                version = reg.lookup_version("adr-test-plugin", "1.0.0")
                self.assertIsNotNone(version)
                # Offline/unknown installs -> REVIEW (not PARK): registry
                # stays INCOMPLETE so a later run re-checks routing.
                self.assertEqual(summary.counts.get("eligibility_verdict"), "REVIEW")
                self.assertEqual(version["status"], "INCOMPLETE")
            self.assertEqual(
                summary.artifacts["artifact_sha256"],
                tree_sha256(plugin_dir),
            )
            with closing(sqlite3.connect(home / "control" / "control.sqlite3")) as conn:
                event_count = conn.execute("SELECT COUNT(*) FROM audit_run_events").fetchone()[0]
            repeated = run_pipeline(replace(config, out_dir=tmp_path / "out-repeated"))
            self.assertEqual(summary.artifacts["artifact_id"], repeated.artifacts["artifact_id"])
            self.assertEqual(summary.artifacts["adr_run_id"], repeated.artifacts["adr_run_id"])
            self.assertEqual(summary.artifacts["adr_job_id"], repeated.artifacts["adr_job_id"])
            with closing(sqlite3.connect(home / "control" / "control.sqlite3")) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM artifact_observations").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit_run_events").fetchone()[0], event_count)

    def test_home_registry_uses_canonical_control_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(Path(tmp) / "home")
            with RegistryStore.from_wpharness_home(layout.home) as reg:
                registry_db_path = Path(reg.url)
                reg.record_version(
                    slug="demo-plugin",
                    version="1.2.3",
                    status="COMPLETED",
                    zip_sha256=hashlib.sha256(b"archive").hexdigest(),
                    files=[{"rel_path": "plugin.php", "content_hash": "abc"}],
                )

            self.assertEqual(layout.control_db, registry_db_path)
            with closing(sqlite3.connect(layout.control_db)) as conn:
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM plugin_versions").fetchone()[0],
                    1,
                )

    def test_home_registry_imports_legacy_database_without_deleting_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            layout = init_wpharness_home(Path(tmp) / "home")
            legacy_path = layout.home / "control" / "registry.db"
            with RegistryStore(legacy_path) as legacy:
                legacy.record_version(
                    slug="legacy-plugin",
                    version="2.0.0",
                    status="COMPLETED",
                    zip_sha256=hashlib.sha256(b"legacy archive").hexdigest(),
                    files=[{"rel_path": "legacy.php", "content_hash": "legacy-hash"}],
                )

            with StorageContext.open(layout.home) as storage:
                with RegistryStore.from_control_db(storage.control) as canonical:
                    imported = canonical.lookup_version("legacy-plugin", "2.0.0")
                    self.assertIsNotNone(imported)
                    self.assertEqual(imported["zip_sha256"], hashlib.sha256(b"legacy archive").hexdigest())
                    self.assertEqual(
                        canonical.diff_versions("legacy-plugin", "2.0.0", "2.0.0").unchanged_count,
                        1,
                    )
            self.assertTrue(legacy_path.is_file())

    def test_storage_home_resolution_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            explicit = Path(tmp) / "explicit"
            environment = Path(tmp) / "environment"
            with patch.dict("os.environ", {"WPHARNESS_HOME": str(environment)}):
                self.assertEqual(resolve_wpharness_home(explicit), explicit.resolve())
                self.assertEqual(resolve_wpharness_home(), environment.resolve())

    def test_failed_intake_is_recorded_in_control_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plugin_dir = root / "invalid-plugin"
            plugin_dir.mkdir()
            (plugin_dir / "readme.txt").write_text("not a plugin", encoding="utf-8")
            home = root / "wphome"

            with self.assertRaises(Exception):
                run_pipeline(
                    PipelineConfig(
                        out_dir=root / "out",
                        plugin_dir=plugin_dir,
                        slug="invalid-plugin",
                        offline=True,
                        wpharness_home=home,
                    )
                )

            with closing(sqlite3.connect(home / "control" / "control.sqlite3")) as conn:
                self.assertEqual(conn.execute("SELECT status FROM audit_runs").fetchone()[0], "failed")
                self.assertEqual(conn.execute("SELECT status FROM jobs").fetchone()[0], "failed")
                self.assertIsNotNone(
                    conn.execute(
                        "SELECT 1 FROM audit_run_events WHERE stage = 'cog1' AND status = 'failed'"
                    ).fetchone()
                )


if __name__ == "__main__":
    unittest.main()
