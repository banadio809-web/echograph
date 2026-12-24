"""SQLite schema management for Cog 3/4 code_graph.db (7-table layout)."""

from __future__ import annotations

import sqlite3

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS files (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_path  TEXT NOT NULL UNIQUE,
    sha256          TEXT NOT NULL DEFAULT '',
    is_vendor       INTEGER NOT NULL DEFAULT 0,
    is_test         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS symbols (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER REFERENCES files(id),
    fqname          TEXT NOT NULL,
    kind            TEXT NOT NULL, -- 'function' | 'method' | 'class'
    visibility      TEXT NOT NULL DEFAULT 'public',
    start_line      INTEGER NOT NULL DEFAULT 0,
    end_line        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS calls (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_symbol   TEXT NOT NULL,
    callee_name     TEXT NOT NULL,
    canonical_file  TEXT NOT NULL,
    line            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hooks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    hook_name       TEXT NOT NULL,
    callback        TEXT NOT NULL,
    canonical_file  TEXT NOT NULL,
    line            INTEGER NOT NULL DEFAULT 0,
    priority        INTEGER NOT NULL DEFAULT 10
);

CREATE TABLE IF NOT EXISTS taint_flows (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_file  TEXT NOT NULL,
    source_node     TEXT NOT NULL,
    sink_node       TEXT NOT NULL,
    intermediates   TEXT NOT NULL DEFAULT '[]',
    line            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS candidate_paths (
    id              TEXT PRIMARY KEY,
    class_id        TEXT NOT NULL,
    engine          TEXT NOT NULL,
    canonical_file  TEXT NOT NULL,
    line            INTEGER NOT NULL DEFAULT 0,
    source_node     TEXT NOT NULL,
    intermediates   TEXT NOT NULL DEFAULT '[]',
    sink_node       TEXT NOT NULL,
    snippet         TEXT NOT NULL DEFAULT '',
    context         TEXT NOT NULL DEFAULT '',
    hook            TEXT NOT NULL DEFAULT '',
    sig_hash        TEXT NOT NULL DEFAULT '',
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'OPEN'
);

CREATE TABLE IF NOT EXISTS receipts (
    seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id    TEXT NOT NULL REFERENCES candidate_paths(id),
    gate_id         TEXT NOT NULL,
    reason_code     TEXT NOT NULL,
    fp_sig_hash     TEXT NOT NULL,
    evidence_json   TEXT NOT NULL,
    evidence_hash   TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    receipt_hash    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cog4_metadata (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_candidate_status ON candidate_paths(status);
CREATE INDEX IF NOT EXISTS idx_candidate_class ON candidate_paths(class_id);
CREATE INDEX IF NOT EXISTS idx_receipts_fp_sig ON receipts(fp_sig_hash);
CREATE INDEX IF NOT EXISTS idx_receipts_candidate ON receipts(candidate_id);
"""


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all 7 tables and indexes if they do not already exist."""
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(SCHEMA_SQL)
    columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(candidate_paths)")}
    if "metadata_json" not in columns:
        conn.execute("ALTER TABLE candidate_paths ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'")
    conn.commit()
