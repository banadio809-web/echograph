"""Tests for duckdb_layer.py and the SQLite→DuckDB migration."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

duckdb = pytest.importorskip("duckdb")

pytestmark = [pytest.mark.plan_04_new]


# ── Feature flag ─────────────────────────────────────────────────────────

class TestFeatureFlag:
    def test_duckdb_flag_off_by_default(self):
        from cog4_gates.duckdb_layer import feature_enabled
        old = os.environ.pop("WP_AUDIT_DUCKDB", None)
        try:
            assert not feature_enabled()
        finally:
            if old is not None:
                os.environ["WP_AUDIT_DUCKDB"] = old

    def test_duckdb_flag_on(self):
        from cog4_gates.duckdb_layer import feature_enabled
        os.environ["WP_AUDIT_DUCKDB"] = "1"
        try:
            assert feature_enabled()
        finally:
            os.environ.pop("WP_AUDIT_DUCKDB", None)

    def test_motherduck_flag(self):
        from cog4_gates.duckdb_layer import motherduck_enabled
        old = os.environ.pop("WP_AUDIT_MOTHERDUCK", None)
        try:
            assert not motherduck_enabled()
        finally:
            if old is not None:
                os.environ["WP_AUDIT_MOTHERDUCK"] = old


# ── Schema creation ──────────────────────────────────────────────────────

class TestSchema:
    def test_create_schema(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)
            tables = [r[0] for r in con.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema='main'"
            ).fetchall()]
            assert "findings" in tables
            assert "candidates" in tables
            assert "obligations" in tables
            assert "advisory_entries" in tables

    def test_insert_and_query_findings(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

            con.execute(
                "INSERT INTO findings (candidate_id, slug, version, sink_function, severity, confidence, scan_run_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, now())",
                ["cand-1", "test-plugin", "1.0.0", "wp_remote_get", "high", 0.9, "run-1"],
            )
            rows = con.execute(
                "SELECT candidate_id, slug, version, sink_function FROM findings"
            ).fetchall()
            assert len(rows) == 1
            assert rows[0][0] == "cand-1"
            assert rows[0][1] == "test-plugin"

    def test_insert_candidates(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

            con.execute(
                "INSERT INTO candidates (candidate_id, slug, version, origin, signal_level, entrypoint_kind, sink_kind) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                ["cand-2", "plug", "2.0.0", "go_scan", "candidate", "ajax", "xss"],
            )
            rows = con.execute("SELECT candidate_id, signal_level FROM candidates").fetchall()
            assert len(rows) == 1
            assert rows[0][1] == "candidate"

    def test_insert_obligations(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

            con.execute(
                "INSERT INTO obligations (obligation_id, candidate_id, kind, status, verified) "
                "VALUES (?, ?, ?, ?, ?)",
                ["obl-1", "cand-2", "authorization", "open", False],
            )
            rows = con.execute("SELECT obligation_id, kind, verified FROM obligations").fetchall()
            assert len(rows) == 1
            assert rows[0][2] == False

    def test_insert_advisories(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

            con.execute(
                "INSERT INTO advisory_entries (advisory_id, source, summary, severity, patched_versions, vulnerable_ranges) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ["GHSA-TEST", "osv", "Test vuln", 9.8, '["1.2.3"]', '[">=0,<1.2.3"]'],
            )
            rows = con.execute("SELECT advisory_id, source, severity FROM advisory_entries").fetchall()
            assert len(rows) == 1
            assert rows[0][2] == 9.8


# ── Enriched findings view ───────────────────────────────────────────────

class TestEnrichedView:
    def test_enriched_findings_join(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema, query_findings_with_advisories
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

            con.execute(
                "INSERT INTO findings (candidate_id, slug, version, sink_function) VALUES (?, ?, ?, ?)",
                ["cand-1", "test-plugin", "1.1.0", "wp_remote_get"],
            )
            con.execute(
                "INSERT INTO advisory_entries (advisory_id, source, plugin_slug, severity, vulnerable_ranges) "
                "VALUES (?, ?, ?, ?, ?)",
                ["GHSA-TEST", "osv", "test-plugin", 9.8, '[">=0,<1.2.3"]'],
            )
            rows = query_findings_with_advisories(con)
            assert len(rows) == 1
            assert rows[0]["advisory_id"] == "GHSA-TEST"
            assert rows[0]["advisory_cvss"] == 9.8

    def test_enriched_no_match(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema, query_findings_with_advisories
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

            con.execute(
                "INSERT INTO findings (candidate_id, slug, version) VALUES (?, ?, ?)",
                ["cand-2", "safe-plugin", "2.0.0"],
            )
            con.execute(
                "INSERT INTO advisory_entries (advisory_id, source, plugin_slug, severity, vulnerable_ranges) "
                "VALUES (?, ?, ?, ?, ?)",
                ["GHSA-TEST", "osv", "completely-different-plugin", 9.8, '[">=0,<1.0.0"]'],
            )
            rows = query_findings_with_advisories(con)
            assert len(rows) == 0  # no advisory for this slug


# ── DuckDB file operations ───────────────────────────────────────────────

class TestFileOperations:
    def test_open_existing(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)

        with duckdb_connection(db_path) as con2:
            tables = [r[0] for r in con2.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema='main'"
            ).fetchall()]
            assert "findings" in tables

    def test_close_and_reopen(self, tmp_path):
        from cog4_gates.duckdb_layer import duckdb_connection, init_schema
        db_path = tmp_path / "test.duckdb"
        with duckdb_connection(db_path) as con:
            init_schema(con)
            con.execute("INSERT INTO findings (candidate_id, slug, version) VALUES (?, ?, ?)", ["x", "y", "1.0"])

        with duckdb_connection(db_path) as con2:
            rows = con2.execute("SELECT candidate_id FROM findings").fetchall()
            assert len(rows) == 1


# ── Migration script ─────────────────────────────────────────────────────

class TestMigration:
    def test_migrate_control_plane(self, tmp_path):
        """Test that the migration script works with a small SQLite DB."""
        # Create a mini control DB
        control_path = tmp_path / "control.sqlite3"
        src = sqlite3.connect(str(control_path))
        src.execute("CREATE TABLE test_table (id INTEGER PRIMARY KEY, name VARCHAR)")
        src.execute("INSERT INTO test_table VALUES (1, 'hello')")
        src.execute("INSERT INTO test_table VALUES (2, 'world')")
        src.commit()
        src.close()

        # Run migration via the module
        from tools.migrate_sqlite_to_duckdb import _export_table_from_sqlite

        duck_path = tmp_path / "out.duckdb"
        duck = duckdb.connect(str(duck_path))
        src2 = sqlite3.connect(str(control_path))
        n = _export_table_from_sqlite(src2, duck, "test_table")
        assert n == 2

        rows = duck.execute("SELECT name FROM test_table ORDER BY id").fetchall()
        assert len(rows) == 2
        assert rows[0][0] == "hello"
        assert rows[1][0] == "world"
        duck.close()
        src2.close()

    def test_migrate_composite_pk(self, tmp_path):
        """Test migration handles composite primary keys (e.g., blob_refs)."""
        control_path = tmp_path / "control.sqlite3"
        src = sqlite3.connect(str(control_path))
        src.execute("""
            CREATE TABLE blob_refs (
                sha256 TEXT NOT NULL,
                owner_type TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at INTEGER,
                PRIMARY KEY (sha256, owner_type, owner_id, role)
            )
        """)
        src.execute("INSERT INTO blob_refs VALUES ('abc', 'plugin', 'p1', 'scan', 100)")
        src.commit()
        src.close()

        from tools.migrate_sqlite_to_duckdb import _export_table_from_sqlite

        duck_path = tmp_path / "out.duckdb"
        duck = duckdb.connect(str(duck_path))
        src2 = sqlite3.connect(str(control_path))
        n = _export_table_from_sqlite(src2, duck, "blob_refs")
        assert n == 1
        rows = duck.execute("SELECT sha256, owner_type FROM blob_refs").fetchall()
        assert rows[0] == ("abc", "plugin")
        duck.close()
        src2.close()
