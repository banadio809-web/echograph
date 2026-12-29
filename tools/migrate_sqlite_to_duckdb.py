#!/usr/bin/env python3
"""Migrate SQLite data from ADR-0001 control plane + graph shards into DuckDB.

Idempotent: re-running overwrites by primary key. Requires DuckDB >= 1.4 and
the sqlite extension (bundled with DuckDB).

Usage:
    python tools/migrate_sqlite_to_duckdb.py \
        --control var/wp-audit-harness/control/control.sqlite3 \
        --shards var/wp-audit-harness/shards \
        --output duckdb/echo_graph.duckdb

Tables exported from control.sqlite3 (if present):
    plugins, artifacts, artifact_observations, jobs, job_events, audit_runs,
    review_items, label_events, suppression_events, blobs, blob_refs,
    ingest_batches, outbox_events, plugin_versions, version_files, audit_run_events

Tables exported from each graph.sqlite3 shard (UNION ALL across shards):
    plugins, files, symbols, entry_points, call_edges, include_edges,
    data_flow_edges, semantic_facts, candidate_paths, receipts, graph_runs,
    graph_provenance, finding_occurrences, gate_decisions, state_accesses,
    audit_receipts
"""

from __future__ import annotations

import argparse
import glob
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import duckdb


CONTROL_TABLES = [
    "plugins", "artifacts", "artifact_observations", "jobs", "job_events",
    "audit_runs", "review_items", "label_events", "suppression_events",
    "blobs", "blob_refs", "ingest_batches", "outbox_events",
    "plugin_versions", "version_files", "audit_run_events",
]

SHARD_TABLES = [
    "plugins", "files", "symbols", "entry_points", "call_edges", "include_edges",
    "data_flow_edges", "semantic_facts", "candidate_paths", "receipts",
    "graph_runs", "graph_provenance", "finding_occurrences", "gate_decisions",
    "state_accesses", "audit_receipts",
]


def _sqlite_to_duckdb_type(sqlite_type: str) -> str:
    """Map SQLite column type to DuckDB type."""
    t = (sqlite_type or "").upper()
    if "BLOB" in t or "BYTEA" in t:
        return "BLOB"
    if "INT" in t:
        return "BIGINT"
    if "REAL" in t or "FLOA" in t or "DOUB" in t:
        return "DOUBLE"
    if "BOOL" in t:
        return "BOOLEAN"
    if "TIMESTAMP" in t or "DATE" in t:
        return "TIMESTAMP"
    if "JSON" in t:
        return "JSON"
    return "VARCHAR"


def _export_table_from_sqlite(
    src_conn: sqlite3.Connection,
    duck_con: duckdb.DuckDBPyConnection,
    table: str,
    *,
    replace: bool = True,
) -> int:
    """Export one table from SQLite to DuckDB. Returns row count."""
    # Check if table exists in source
    exists = src_conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    if exists is None:
        return 0

    # Get schema
    cols = src_conn.execute(f"PRAGMA table_info({table})").fetchall()
    if not cols:
        return 0

    # Get primary key info (may be composite)
    pk_cols = [c[1] for c in cols if c[5]]  # c[5] is pk index (1-based, 0 = no pk)
    col_defs = []
    for cid, name, typ, notnull, default, pk in cols:
        dbt = _sqlite_to_duckdb_type(typ)
        col_defs.append(f'"{name}" {dbt}')
    if len(pk_cols) == 1:
        col_defs.append(f'PRIMARY KEY ("{pk_cols[0]}")')
    elif len(pk_cols) > 1:
        pk_list = ", ".join(f'"{c}"' for c in pk_cols)
        col_defs.append(f'PRIMARY KEY ({pk_list})')
    ddl = f'CREATE TABLE IF NOT EXISTS "{table}" ({", ".join(col_defs)})'
    if replace:
        duck_con.execute(f'DROP TABLE IF EXISTS "{table}"')
    duck_con.execute(ddl)

    # Read all rows
    rows = src_conn.execute(f"SELECT * FROM {table}").fetchall()
    if not rows:
        return 0

    col_names = [c[1] for c in cols]
    placeholders = ", ".join(["?"] * len(col_names))
    quoted_cols = ", ".join(f'"{c}"' for c in col_names)

    # Insert in batches
    batch_size = 5000
    for i in range(0, len(rows), batch_size):
        batch = rows[i:i + batch_size]
        duck_con.executemany(
            f'INSERT INTO "{table}" ({quoted_cols}) VALUES ({placeholders})',
            batch,
        )
    return len(rows)


def _export_shard_table(
    shard_path: Path,
    duck_con: duckdb.DuckDBPyConnection,
    table: str,
    *,
    replace: bool = False,
) -> int:
    """Export one table from one graph shard into DuckDB (UNION ALL via append)."""
    if not shard_path.exists():
        return 0
    try:
        src = sqlite3.connect(str(shard_path))
        src.row_factory = sqlite3.Row
        exists = src.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
        if exists is None:
            src.close()
            return 0
        # Get schema from first shard that has this table
        cols = src.execute(f"PRAGMA table_info({table})").fetchall()
        if not cols:
            src.close()
            return 0

        # Get primary key info (may be composite)
        pk_cols = [c[1] for c in cols if c[5]]
        col_defs = []
        for cid, name, typ, notnull, default, pk in cols:
            dbt = _sqlite_to_duckdb_type(typ)
            col_defs.append(f'"{name}" {dbt}')
        if len(pk_cols) == 1:
            col_defs.append(f'PRIMARY KEY ("{pk_cols[0]}")')
        elif len(pk_cols) > 1:
            pk_list = ", ".join(f'"{c}"' for c in pk_cols)
            col_defs.append(f'PRIMARY KEY ({pk_list})')
        ddl = f'CREATE TABLE IF NOT EXISTS "{table}" ({", ".join(col_defs)})'
        if replace:
            duck_con.execute(f'DROP TABLE IF EXISTS "{table}"')
        duck_con.execute(ddl)

        rows = src.execute(f"SELECT * FROM {table}").fetchall()
        if not rows:
            src.close()
            return 0
        col_names = [c[1] for c in cols]
        placeholders = ", ".join(["?"] * len(col_names))
        quoted_cols = ", ".join(f'"{c}"' for c in col_names)
        batch_size = 5000
        for i in range(0, len(rows), batch_size):
            batch = rows[i:i + batch_size]
            duck_con.executemany(
                f'INSERT INTO "{table}" ({quoted_cols}) VALUES ({placeholders})',
                batch,
            )
        src.close()
        return len(rows)
    except Exception as e:
        print(f"  WARN: shard {shard_path} table {table}: {e}", file=sys.stderr)
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", required=True, help="Path to control.sqlite3")
    parser.add_argument("--shards", required=True, help="Path to shards directory")
    parser.add_argument("--output", required=True, help="Output DuckDB file path")
    parser.add_argument("--replace", action="store_true", help="Drop existing tables first")
    parser.add_argument("--skip-shards", action="store_true", help="Only migrate control plane")
    args = parser.parse_args(argv)

    control_path = Path(args.control)
    if not control_path.exists():
        print(f"ERROR: control DB not found: {control_path}", file=sys.stderr)
        return 1

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Open DuckDB
    duck_con = duckdb.connect(str(out_path))
    # Load sqlite extension for ATTACH if needed (not used here, we read via sqlite3 module)
    duck_con.execute("LOAD parquet")
    duck_con.execute("LOAD json")

    total_rows = 0

    print(f"Migrating control plane: {control_path}")
    src = sqlite3.connect(str(control_path))
    for table in CONTROL_TABLES:
        n = _export_table_from_sqlite(src, duck_con, table, replace=args.replace)
        if n:
            print(f"  {table}: {n} rows")
            total_rows += n
    src.close()

    if not args.skip_shards:
        print(f"Migrating graph shards: {args.shards}")
        shard_files = sorted(glob.glob(str(Path(args.shards) / "*" / "graph.sqlite3")))
        if not shard_files:
            shard_files = sorted(glob.glob(str(Path(args.shards) / "*" / "*" / "graph.sqlite3")))
        print(f"  Found {len(shard_files)} shards")
        for table in SHARD_TABLES:
            total = 0
            for shard in shard_files:
                n = _export_shard_table(Path(shard), duck_con, table, replace=(args.replace and shard == shard_files[0]))
                total += n
            if total:
                print(f"  {table}: {total} rows (across shards)")
                total_rows += total

    # Create analytical views (only if source tables exist)
    print("Creating analytical views...")
    existing_tables = {r[0] for r in duck_con.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='main'"
    ).fetchall()}

    if "findings" in existing_tables and "advisory_entries" in existing_tables:
        duck_con.execute("""
            CREATE OR REPLACE VIEW enriched_findings AS
            SELECT
                f.*,
                a.advisory_id,
                a.source AS advisory_source,
                a.severity AS advisory_cvss,
                a.patched_versions,
                a.vulnerable_ranges
            FROM findings f
            LEFT JOIN advisory_entries a
              ON a.plugin_slug = f.slug
             AND f.version IN (SELECT unnest(a.vulnerable_ranges))
            WHERE a.advisory_id IS NOT NULL
        """)
    if "candidates" in existing_tables and "obligations" in existing_tables:
        duck_con.execute("""
            CREATE OR REPLACE VIEW candidate_obligations AS
            SELECT c.candidate_id, c.slug, c.version, c.signal_level,
                   o.obligation_id, o.kind, o.status, o.verified, o.receipt
            FROM candidates c
            LEFT JOIN obligations o ON o.candidate_id = c.candidate_id
        """)

    duck_con.close()
    print(f"\nDone. {total_rows} rows migrated to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
