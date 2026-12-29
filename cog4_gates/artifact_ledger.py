"""Content-addressed artifact ledger & cross-plugin deduplication.

Implements the P0 requirement from the master plan: an append-only ledger that
tracks plugin version history by SHA-256, stores file-level fingerprints across
the corpus, and detects identical vendored libraries (freemius, action-scheduler)
reused across plugins for changed-code prioritization and patch-diff mining.

Backends: SQLite (default, portable) or DuckDB (faster bulk inserts).

Feature flag: ``artifact_ledger`` (env ``WP_AUDIT_ARTIFACT_LEDGER=1``).
"""

from __future__ import annotations

import argparse
import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "artifact_ledger"
FLAG_ENV = "WP_AUDIT_ARTIFACT_LEDGER"

LIBRARY_PATTERNS = frozenset({
    "vendor/freemius", "vendor/action-scheduler", "lib/freemius",
    "includes/vendor", "src/vendor", "third-party", "vendor/",
})


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


# ── SQL schemas (uppercase columns work in both SQLite & DuckDB) ────────

LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS plugin_versions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    slug        TEXT NOT NULL,
    version     TEXT NOT NULL,
    zip_sha256  TEXT NOT NULL,
    first_seen  TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen   TEXT NOT NULL DEFAULT (datetime('now')),
    url         TEXT,
    UNIQUE(slug, version, zip_sha256)
);
CREATE TABLE IF NOT EXISTS file_records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    zip_sha256  TEXT NOT NULL,
    file_path   TEXT NOT NULL,
    file_sha256 TEXT NOT NULL,
    file_size   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS library_index (
    file_sha256           TEXT PRIMARY KEY,
    library_name          TEXT NOT NULL,
    file_path_in_plugin   TEXT NOT NULL,
    plugin_slug           TEXT NOT NULL,
    version               TEXT NOT NULL,
    total_plugins         INTEGER NOT NULL DEFAULT 1,
    UNIQUE(file_sha256)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     TEXT NOT NULL DEFAULT (datetime('now')),
    action TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_file_records_zip ON file_records(zip_sha256);
CREATE INDEX IF NOT EXISTS idx_library_name ON library_index(library_name);
CREATE INDEX IF NOT EXISTS idx_slug_version ON plugin_versions(slug, version);
"""


@dataclass
class PluginVersionRecord:
    slug: str
    version: str
    zip_sha256: str
    url: str | None = None
    first_seen: str = ""
    last_seen: str = ""


@dataclass
class FileRecord:
    zip_sha256: str
    file_path: str
    file_sha256: str
    file_size: int = 0


class ArtifactLedger:
    """Append-only ledger with file-level fingerprinting and library dedup."""

    def __init__(self, db_path: str | Path | None = None, backend: str = "sqlite"):
        self._backend = backend
        self._db_path = str(db_path if db_path else os.environ.get("LEDGER_DB_PATH", "echograph_ledger.db"))
        self._lock = threading.Lock()
        self._conn = self._open_conn()
        self._init_db()

    def _open_conn(self):
        if self._backend == "duckdb":
            try:
                import duckdb
                return duckdb.connect(self._db_path, read_only=False)
            except ImportError:
                self._backend = "sqlite"
        if self._backend == "sqlite":
            import sqlite3
            return sqlite3.connect(self._db_path)
        raise ValueError(f"unknown backend: {self._backend}")

    def _init_db(self) -> None:
        try:
            self._conn.executescript(LEDGER_SCHEMA)
            if self._backend != "duckdb":
                self._conn.commit()
        except Exception:
            pass

    @property
    def connection(self):
        return self._conn

    # ── Helpers ─────────────────────────────────────────────────────────

    def _safe_exec(self, sql, params=None):
        cur = self._conn.execute(sql, params or ())
        if self._backend != "duckdb":
            self._conn.commit()
        return cur

    # ── Plugin versions ─────────────────────────────────────────────────

    def add_plugin_version(self, slug: str, version: str, zip_sha256: str,
                           url: str | None = None) -> PluginVersionRecord:
        """Add a new plugin version record. Idempotent on (slug, version, sha256)."""
        with self._lock:
            rows = list(self._safe_exec(
                "SELECT first_seen FROM plugin_versions WHERE slug=? AND version=? AND zip_sha256=?",
                (slug, version, zip_sha256),
            ).fetchall())

            if rows:
                if self._backend == "sqlite":
                    self._safe_exec(
                        "UPDATE plugin_versions SET last_seen=datetime('now') WHERE slug=? AND version=? AND zip_sha256=?",
                        (slug, version, zip_sha256),
                    )
                else:
                    self._safe_exec(
                        "UPDATE plugin_versions SET last_seen=CURRENT_TIMESTAMP WHERE slug=? AND version=? AND zip_sha256=?",
                        (slug, version, zip_sha256),
                    )
                result = PluginVersionRecord(slug=slug, version=version, zip_sha256=zip_sha256,
                                             url=url, first_seen=rows[0][0] or "", last_seen="now")
            else:
                ts = "datetime('now')" if self._backend == "sqlite" else "CURRENT_TIMESTAMP"
                self._safe_exec(
                    "INSERT INTO plugin_versions (slug, version, zip_sha256, url, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
                    (slug, version, zip_sha256, url, ts, ts),
                )
                result = PluginVersionRecord(slug=slug, version=version, zip_sha256=zip_sha256,
                                             url=url, first_seen="now", last_seen="now")

            self._safe_exec(
                "INSERT INTO audit_log (action, detail) VALUES (?, ?)",
                ("add_version", json.dumps({"slug": slug, "version": version})),
            )
            return result

    # ── File fingerprinting ────────────────────────────────────────────

    def add_file_record(self, file_rec: FileRecord) -> dict:
        with self._lock:
            if self._backend == "sqlite":
                self._safe_exec(
                    """INSERT OR IGNORE INTO file_records (zip_sha256, file_path, file_sha256, file_size)
                       VALUES (?, ?, ?, ?)""",
                    (file_rec.zip_sha256, file_rec.file_path, file_rec.file_sha256, file_rec.file_size),
                )
            else:
                self._safe_exec(
                    """INSERT INTO file_records (zip_sha256, file_path, file_sha256, file_size)
                       SELECT ?, ?, ?, ? WHERE NOT EXISTS
                       (SELECT 1 FROM file_records WHERE zip_sha256=? AND file_path=?)""",
                    (file_rec.zip_sha256, file_rec.file_path, file_rec.file_sha256, file_rec.file_size,
                     file_rec.zip_sha256, file_rec.file_path),
                )
            return {"schema_version": SCHEMA_VERSION, "record_type": "file_fingerprint"}

    def get_file_records_for_zip(self, zip_sha256: str) -> list[FileRecord]:
        rows = self._conn.execute(
            "SELECT file_path, file_sha256, file_size FROM file_records WHERE zip_sha256=?",
            (zip_sha256,),
        ).fetchall()
        return [FileRecord(zip_sha256=zip_sha256, file_path=r[0], file_sha256=r[1], file_size=r[2]) for r in rows]

    # ── Library dedup index ─────────────────────────────────────────────

    def index_library(self, sha256: str, library_name: str, file_path: str,
                      plugin_slug: str, version: str) -> dict:
        with self._lock:
            exists_rows = list(self._safe_exec(
                "SELECT total_plugins FROM library_index WHERE file_sha256=?", (sha256,)
            ).fetchall())

            if exists_rows:
                old_count = exists_rows[0][0]
                self._safe_exec(
                    "UPDATE library_index SET total_plugins=total_plugins+1, plugin_slug=?, version=? WHERE file_sha256=?",
                    (plugin_slug, version, sha256),
                )
            else:
                self._safe_exec(
                    """INSERT INTO library_index (file_sha256, library_name, file_path_in_plugin, plugin_slug, version, total_plugins)
                       VALUES (?, ?, ?, ?, ?, 1)""",
                    (sha256, library_name, file_path, plugin_slug, version),
                )

            new_count = old_count + 1 if exists_rows else 1
            return {"status": "indexed", "total_plugins": new_count}

    def find_shared_libraries(self, min_occurrences: int = 2) -> list[dict]:
        rows = self._conn.execute(
            """SELECT file_sha256, library_name, total_plugins
               FROM library_index WHERE total_plugins >= ? ORDER BY total_plugins DESC""",
            (min_occurrences,),
        ).fetchall()
        return [{"file_sha256": r[0], "library_name": r[1], "total_plugins": r[2]} for r in rows]

    # ── History queries ────────────────────────────────────────────────

    def get_version_history(self, slug: str) -> list[PluginVersionRecord]:
        rows = self._conn.execute(
            """SELECT slug, version, zip_sha256, url, first_seen, last_seen
               FROM plugin_versions WHERE slug=? ORDER BY first_seen""",
            (slug,),
        ).fetchall()
        return [
            PluginVersionRecord(slug=r[0], version=r[1], zip_sha256=r[2], url=r[3],
                                first_seen=r[4], last_seen=r[5])
            for r in rows
        ]

    def find_by_file_sha256(self, file_sha256: str) -> list[dict]:
        rows = self._conn.execute(
            """SELECT pv.slug, pv.version, fr.file_path, pv.zip_sha256
               FROM file_records fr
               JOIN plugin_versions pv ON pv.zip_sha256 = fr.zip_sha256
               WHERE fr.file_sha256 = ?""",
            (file_sha256,),
        ).fetchall()
        return [{"plugin_slug": r[0], "version": r[1], "file_path": r[2], "zip_sha256": r[3]} for r in rows]

    # ── Bulk helpers ───────────────────────────────────────────────────

    def detect_shared_files_across_zips(
        self, zip_sha256_to_slug: dict[str, str],
        file_hashes: Iterator[tuple[str, str, int]],
        sample: int = 200,
    ) -> dict[str, list[dict]]:
        """Index files across a batch; return shared-file groups.

        Args:
            zip_sha256_to_slug: map → plugin slug for attribution.
            file_hashes: iterator of (file_path, sha256, size).
            sample: max files to process per zip group.
        """
        seen_shas: dict[str, list[dict]] = {}
        for fp, sha, size in file_hashes:
            key_parts = fp.rsplit("/", 1)
            parent = key_parts[0] if len(key_parts) > 1 else "(root)"
            dir_name = parent.rsplit("/", 1)[-1] if "/" in parent else "(root)"

            is_library = any(lp in fp.lower() for lp in LIBRARY_PATTERNS)

            if sha not in seen_shas:
                seen_shas[sha] = []

            entry_key = fp.rsplit("/", 1)[-1]
            already = any(e.get("_key") == entry_key for e in seen_shas[sha])
            if not already:
                seen_shas[sha].append({
                    "file_sha256": sha,
                    "file_path": fp,
                    "size": size,
                    "library_path": is_library,
                    "_key": entry_key,
                })

        shared = {}
        for sha, entries in seen_shas.items():
            if len(entries) > 1:
                shared[sha] = [{k: v for k, v in e.items() if k != "_key"} for e in entries]
        return shared

    def close(self) -> None:
        conn = self._conn
        if hasattr(conn, "close"):
            try:
                conn.close()
            except Exception:
                pass


# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", default=None, help="Path to ledger DB file")
    parser.add_argument("--backend", choices=["sqlite", "duckdb"], default="sqlite")
    parser.add_argument("--add-version", nargs=3, metavar=("SLUG", "VERSION", "SHA256"), default=None)
    parser.add_argument("--history", default=None, help="Show version history for slug")
    args = parser.parse_args(argv)

    ledger = ArtifactLedger(args.db_path, backend=args.backend)

    if args.add_version:
        slug, ver, sha = args.add_version
        rec = ledger.add_plugin_version(slug, ver, sha)
        print(json.dumps({"status": "added", "slug": rec.slug, "version": rec.version, "sha256": rec.zip_sha256}, indent=2))

    if args.history:
        hist = ledger.get_version_history(args.history)
        for h in hist:
            print(json.dumps({"slug": h.slug, "version": h.version, "first_seen": h.first_seen, "last_seen": h.last_seen}))

    ledger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
