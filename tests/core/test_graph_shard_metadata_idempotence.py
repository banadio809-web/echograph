import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from wp_audit_harness.storage_adr import finalize_graph_shard


def make_db(path, *, fingerprint, symbol_name="demo", stable_value="1",
            crash_counts="{}"):
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            "CREATE TABLE index_metadata "
            "(key TEXT PRIMARY KEY, value TEXT)"
        )
        conn.execute(
            "CREATE TABLE symbols (id INTEGER PRIMARY KEY, name TEXT)"
        )
        conn.executemany(
            "INSERT INTO index_metadata (key, value) VALUES (?, ?)",
            [
                ("incremental_fingerprint_v2", fingerprint),
                (
                    "incremental_fingerprint_components_v2",
                    json.dumps({"harness_source_sha256": fingerprint}),
                ),
                ("php_bridge_crash_counts_v1", crash_counts),
                ("schema_version", stable_value),
            ],
        )
        conn.execute(
            "INSERT INTO symbols (id, name) VALUES (1, ?)", (symbol_name,)
        )
        conn.commit()
    finally:
        conn.close()
    return path


class GraphShardMetadataIdempotenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.completed = self.root / "completed"

    def finalize(self, db, **kwargs):
        kwargs.setdefault("run_id_str", "run-1")
        kwargs.setdefault("slug", "demo")
        kwargs.setdefault("version", "1.0.0")
        return finalize_graph_shard(db, self.completed, **kwargs)

    def test_metadata_only_diff_reuses_existing_shard(self):
        first = self.finalize(
            make_db(self.root / "a.sqlite3", fingerprint="aaa"),
            run_status="incomplete",
        )
        second = self.finalize(
            make_db(
                self.root / "b.sqlite3",
                fingerprint="bbb",
                crash_counts='{"worker": 2}',
            ),
            run_status="completed",
        )
        self.assertEqual(second["clean_path"], first["clean_path"])
        self.assertEqual(
            second["uncompressed_sha256"], first["uncompressed_sha256"]
        )
        self.assertTrue(second["idempotent"])
        self.assertEqual(second["manifest"]["run_status"], "completed")
        conn = sqlite3.connect(
            "file:{}?mode=ro".format(second["clean_path"]), uri=True
        )
        try:
            row = conn.execute(
                "SELECT value FROM index_metadata "
                "WHERE key = 'incremental_fingerprint_v2'"
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row[0], "aaa")

    def test_graph_row_diff_still_conflicts(self):
        self.finalize(make_db(self.root / "a.sqlite3", fingerprint="aaa"))
        with self.assertRaisesRegex(
            RuntimeError, "Immutable graph shard conflict"
        ):
            self.finalize(
                make_db(
                    self.root / "b.sqlite3",
                    fingerprint="bbb",
                    symbol_name="changed",
                )
            )

    def test_stable_metadata_diff_still_conflicts(self):
        self.finalize(make_db(self.root / "a.sqlite3", fingerprint="aaa"))
        with self.assertRaisesRegex(
            RuntimeError, "Immutable graph shard conflict"
        ):
            self.finalize(
                make_db(
                    self.root / "b.sqlite3",
                    fingerprint="bbb",
                    stable_value="2",
                )
            )

    def test_compressed_metadata_only_diff_reuses_existing_gzip(self):
        first = self.finalize(
            make_db(self.root / "a.sqlite3", fingerprint="aaa"),
            compress=True,
        )
        second = self.finalize(
            make_db(self.root / "b.sqlite3", fingerprint="bbb"),
            compress=True,
        )
        self.assertEqual(second["stored_sha256"], first["stored_sha256"])
        self.assertEqual(
            second["uncompressed_sha256"], first["uncompressed_sha256"]
        )


if __name__ == "__main__":
    unittest.main()
