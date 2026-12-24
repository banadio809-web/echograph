"""SQLite schema and hash-chain receipt helpers for the 7-table code_graph.db."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

GENESIS_HASH = "sha256:" + ("0" * 64)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS files (
    file_id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    source_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'plugin_source'
);

CREATE TABLE IF NOT EXISTS symbols (
    symbol_id TEXT PRIMARY KEY,
    fqname TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL DEFAULT 'method',
    role TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL,
    end_line INTEGER NOT NULL DEFAULT 0,
    snippet TEXT NOT NULL,
    confidence REAL NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS data_flow_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    symbol_id TEXT NOT NULL,
    target_var TEXT NOT NULL,
    source_expr TEXT NOT NULL,
    line INTEGER NOT NULL,
    is_sanitized INTEGER NOT NULL DEFAULT 0,
    sanitizer_fqname TEXT,
    FOREIGN KEY(symbol_id) REFERENCES symbols(symbol_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS call_edges (
    edge_id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_fqname TEXT NOT NULL,
    callee_fqname TEXT NOT NULL,
    file TEXT NOT NULL,
    line INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS candidate_paths (
    path_id TEXT PRIMARY KEY,
    plugin_slug TEXT NOT NULL DEFAULT 'unknown-plugin',
    plugin_version TEXT NOT NULL DEFAULT '0.0.0',
    entry_point TEXT NOT NULL,
    entry_file TEXT NOT NULL,
    entry_line INTEGER NOT NULL,
    intermediate_nodes TEXT NOT NULL DEFAULT '[]',
    sink_symbol TEXT NOT NULL,
    sink_file TEXT NOT NULL,
    sink_line INTEGER NOT NULL,
    vuln_class TEXT NOT NULL,
    auth_context TEXT NOT NULL,
    rank_score REAL NOT NULL DEFAULT 0.5,
    status TEXT NOT NULL DEFAULT 'OPEN',
    source_hash TEXT NOT NULL,
    annotations_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS receipts (
    receipt_id INTEGER PRIMARY KEY AUTOINCREMENT,
    path_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    disproof_check TEXT NOT NULL,
    source_hash TEXT NOT NULL,
    citation_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    receipt_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS survivors (
    record_id TEXT PRIMARY KEY,
    path_id TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect_db(db_path: str | Path) -> sqlite3.Connection:
    """Open SQLite connection with row dictionary access and foreign keys enabled."""
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create the 7-table code_graph.db schema if not already present."""
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def compute_receipt_hash(
    *,
    prev_hash: str,
    path_id: str,
    verdict: str,
    disproof_check: str,
    source_hash: str,
    citation: dict[str, Any],
    rationale: str,
) -> str:
    """Compute canonical SHA-256 digest matching Cog 4's prev_hash chaining format."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "path_id": path_id,
            "verdict": verdict,
            "disproof_check": disproof_check,
            "source_hash": source_hash,
            "citation": citation,
            "rationale": rationale,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def latest_receipt_hash(conn: sqlite3.Connection) -> str:
    """Return the latest receipt_hash in the chain, or GENESIS_HASH if empty."""
    row = conn.execute("SELECT receipt_hash FROM receipts ORDER BY receipt_id DESC LIMIT 1").fetchone()
    return str(row["receipt_hash"]) if row is not None else GENESIS_HASH


def verify_receipt_chain(conn: sqlite3.Connection) -> tuple[bool, int, str]:
    """Verify unbroken SHA-256 hash-chain continuity across all rows in `receipts`."""
    rows = conn.execute(
        "SELECT receipt_id, path_id, verdict, disproof_check, source_hash, "
        "citation_json, rationale, prev_hash, receipt_hash "
        "FROM receipts ORDER BY receipt_id ASC"
    ).fetchall()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return False, int(row["receipt_id"]), f"prev_hash mismatch at receipt_id={row['receipt_id']}"
        citation = json.loads(row["citation_json"])
        recomputed = compute_receipt_hash(
            prev_hash=row["prev_hash"],
            path_id=row["path_id"],
            verdict=row["verdict"],
            disproof_check=row["disproof_check"],
            source_hash=row["source_hash"],
            citation=citation,
            rationale=row["rationale"],
        )
        if row["receipt_hash"] != recomputed:
            return False, int(row["receipt_id"]), f"receipt_hash mismatch at receipt_id={row['receipt_id']}"
        expected_prev = row["receipt_hash"]
    return True, len(rows), expected_prev


def sha256_file(path: Path) -> str:
    """Compute prefixed SHA-256 hash of a file on disk."""
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return f"sha256:{digest}"
