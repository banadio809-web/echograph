from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cog3_graph.db import CodeGraphDB
from cog5_agent.db import connect_db, init_db
from wp_audit_harness.storage_adr import (
    derive_finding_fingerprint,
    derive_finding_occurrence_id,
    rehydrate_graph_shard,
)
from wp_audit_harness.storage_ports import StorageContext


class TestGraphShard(unittest.TestCase):
    def test_stable_ids_finalize_and_rehydrate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            content = b"<?php function demo_run() { return true; }\n"
            (source / "plugin.php").write_bytes(content)
            storage = StorageContext.open(root / "home")
            try:
                storage.begin_run(
                    source_path=source,
                    slug="demo-plugin",
                    version="1.0.0",
                    config_hash="graph-shard-test",
                )
                shard = storage.graph_for_run()
                self.assertTrue(shard.db_path.is_relative_to(storage.layout.shards_active))
                with shard.open_writer() as graph:
                    graph.upsert_plugin("demo-plugin", "1.0.0", storage.artifact_sha256 or "")
                    content_hash = hashlib.sha256(content).hexdigest()
                    file_id = graph.upsert_file("plugin.php", content_hash, content_hash)
                    graph.upsert_symbol(
                        file_id=file_id,
                        fqname="demo_run",
                        sym_type="function",
                        start_line=1,
                        end_line=1,
                        ast_hash=content_hash,
                        confidence=0.9,
                    )
                    counts = graph.sync_stable_entity_ids(shard.run_id_str, shard.artifact_id)
                    self.assertEqual(counts["files"], 1)
                    self.assertEqual(counts["symbols"], 1)
                    self.assertGreaterEqual(graph.rebuild_fts(), 2)
                    file_stable_id = bytes(
                        graph.conn.execute("SELECT stable_id FROM files WHERE path = 'plugin.php'").fetchone()[0]
                    )

                receipt = shard.finalize("completed")
                repeated_receipt = shard.finalize("completed")
                self.assertEqual(receipt["uncompressed_sha256"], repeated_receipt["uncompressed_sha256"])
                self.assertTrue(repeated_receipt["idempotent"])
                restored = rehydrate_graph_shard(
                    storage.blobs,
                    stored_sha256=receipt["stored_sha256"],
                    manifest_path=receipt["manifest_path"],
                    destination=root / "restored" / "graph.sqlite3",
                )
                self.assertTrue(restored["verified"])
                self.assertEqual(restored["sha256"], receipt["uncompressed_sha256"])
                with CodeGraphDB.open_readonly(restored["path"]) as graph:
                    self.assertEqual(
                        bytes(graph.conn.execute("SELECT stable_id FROM files WHERE path = 'plugin.php'").fetchone()[0]),
                        file_stable_id,
                    )
                    self.assertEqual(graph.conn.execute("SELECT COUNT(*) FROM graph_runs").fetchone()[0], 1)
                    self.assertEqual(graph.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                storage.finish_run("completed")
            finally:
                storage.close()

    def test_two_run_shards_have_writer_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "plugin.zip"
            source.write_bytes(b"deterministic archive bytes")
            first = StorageContext.open(root / "home")
            second = StorageContext.open(root / "home")
            try:
                first.begin_run(
                    source_path=source,
                    slug="demo-plugin",
                    version="1.0.0",
                    config_hash="profile-a",
                )
                second.begin_run(
                    source_path=source,
                    slug="demo-plugin",
                    version="1.0.0",
                    config_hash="profile-b",
                )
                shard_a = first.graph_for_run()
                shard_b = second.graph_for_run()
                self.assertNotEqual(shard_a.db_path, shard_b.db_path)
                with shard_a.open_writer() as graph_a:
                    graph_a.upsert_plugin("demo-plugin", "1.0.0", first.artifact_sha256 or "")
                    graph_a.upsert_file("only-first.php", "a" * 64, "b" * 64)
                with shard_b.open_writer() as graph_b:
                    self.assertEqual(graph_b.conn.execute("SELECT COUNT(*) FROM files").fetchone()[0], 0)
                    self.assertEqual(graph_b.conn.execute("SELECT COUNT(*) FROM symbols").fetchone()[0], 0)
            finally:
                first.fail_run(RuntimeError("test cleanup"))
                second.fail_run(RuntimeError("test cleanup"))
                first.close()
                second.close()

    def test_cog5_receipts_and_state_accesses_import_into_shard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "plugin.zip"
            source.write_bytes(b"plugin archive")
            storage = StorageContext.open(root / "home")
            try:
                storage.begin_run(
                    source_path=source,
                    slug="demo-plugin",
                    version="1.0.0",
                    config_hash="cog5-import-test",
                )
                shard = storage.graph_for_run()
                candidate_id = "candidate-001"
                fingerprint = derive_finding_fingerprint(
                    "demo-plugin", "SQLI", "wpdb::query", "$_POST", "sql", "$_POST -> $wpdb->query"
                )
                occurrence_id = derive_finding_occurrence_id(fingerprint, shard.artifact_id)
                with shard.open_writer() as graph:
                    graph.conn.execute(
                        "INSERT INTO finding_occurrences(occurrence_id, finding_fingerprint, run_id, candidate_id, "
                        "slug, version, vuln_class, source_node, sink_node, file_path, line, status, evidence_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            occurrence_id, fingerprint, shard.run_id_str, candidate_id, "demo-plugin", "1.0.0",
                            "SQLI", "$_POST", "wpdb::query", "plugin.php", 12, "OPEN", "{}",
                        ),
                    )

                cog5_path = root / "cog5.db"
                conn = connect_db(cog5_path)
                try:
                    init_db(conn)
                    conn.execute(
                        "INSERT INTO candidate_paths(path_id, plugin_slug, plugin_version, entry_point, entry_file, "
                        "entry_line, intermediate_nodes, sink_symbol, sink_file, sink_line, vuln_class, auth_context, "
                        "status, source_hash, annotations_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            candidate_id, "demo-plugin", "1.0.0", "ajax_handler", "plugin.php", 1, "[]",
                            "wpdb::query", "plugin.php", 12, "SQLI", "unauthenticated", "REVIEWED",
                            "source-hash", json.dumps({"triage": "checked"}),
                        ),
                    )
                    conn.execute(
                        "INSERT INTO receipts(path_id, verdict, disproof_check, source_hash, citation_json, rationale, "
                        "prev_hash, receipt_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            candidate_id, "survived", "reachability", "source-hash",
                            json.dumps({"file": "plugin.php", "line": 12}), "source reaches sink",
                            "0" * 64, "a" * 64, shard.created_at,
                        ),
                    )
                    conn.execute(
                        "INSERT INTO survivors(record_id, path_id, payload_json, created_at) VALUES (?, ?, ?, ?)",
                        ("survivor-001", candidate_id, json.dumps({"approved": False}), shard.created_at),
                    )
                    conn.commit()
                finally:
                    conn.close()

                imported = shard.record_cog5_evidence(cog5_path)
                self.assertEqual(imported, {"receipts": 1, "state_accesses": 1, "survivors": 1})
                with CodeGraphDB(shard.db_path, readonly=True) as graph:
                    finding = graph.conn.execute(
                        "SELECT status, evidence_json FROM finding_occurrences WHERE occurrence_id = ?",
                        (occurrence_id,),
                    ).fetchone()
                    self.assertEqual(finding["status"], "SURVIVOR")
                    self.assertIn("cog5_annotations", finding["evidence_json"])
                    self.assertEqual(graph.conn.execute("SELECT COUNT(*) FROM audit_receipts WHERE producer='cog5'").fetchone()[0], 1)
                    self.assertEqual(graph.conn.execute("SELECT COUNT(*) FROM state_accesses").fetchone()[0], 1)
            finally:
                storage.fail_run(RuntimeError("test cleanup"))
                storage.close()


if __name__ == "__main__":
    unittest.main()