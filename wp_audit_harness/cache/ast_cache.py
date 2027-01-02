"""Global AST/summary cache keyed by file hash plus parser and stub versions.

Plan 02 (Wave 1). The cache stores JSON-serializable parse results in
content-addressed blobs and tracks a small SQLite index with hit counts.
Changing parser or stub version changes the key, so stale parses are never
reused. Invalidation is version-based, never time-based.

Wire-or-quarantine (2026-12-29): WIRED. The sieve flag
``zip_stream_sieve_ast_cache`` (WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE=1)
claimed this cache but nothing called it. Cog3Indexer._parse_file now
consults it when that flag is on; cache dir from WP_AUDIT_AST_CACHE_DIR
(default <graph-db dir>/ast_cache). Parser result is cached only when
JSON-serializable and hash-matched; any failure falls back to live parse.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AstCache:  # WIRED 2026-12-29: Cog3Indexer._parse_file consults this when WIRED_FLAG on
    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "ast_cache.sqlite3"
        self._conn = sqlite3.connect(str(self.index_path))
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ast_cache_entries (
                file_sha256 TEXT NOT NULL,
                parser_version TEXT NOT NULL,
                stub_version TEXT NOT NULL,
                ast_blob_path TEXT NOT NULL,
                symbol_summary_path TEXT,
                created_at TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (file_sha256, parser_version, stub_version)
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "AstCache":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _blob_path(self, digest: str) -> Path:
        return self.blobs / digest[:2] / digest[2:4] / digest

    def _read_blob(self, rel_or_abs: str) -> Any | None:
        path = Path(rel_or_abs)
        if not path.is_absolute():
            path = self.root / path
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _write_blob(self, payload: Any) -> str:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(encoded).hexdigest()
        path = self._blob_path(digest)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + f".{id(encoded)}.tmp")
            tmp.write_bytes(encoded)
            tmp.replace(path)
        return path.relative_to(self.root).as_posix()

    def lookup(
        self,
        file_sha256: str,
        *,
        parser_version: str,
        stub_version: str,
    ) -> tuple[Any | None, bool]:
        row = self._conn.execute(
            "SELECT ast_blob_path FROM ast_cache_entries "
            "WHERE file_sha256 = ? AND parser_version = ? AND stub_version = ?",
            (file_sha256, parser_version, stub_version),
        ).fetchone()
        if row is None:
            return None, False
        payload = self._read_blob(str(row[0]))
        if payload is None:
            return None, False
        self._conn.execute(
            "UPDATE ast_cache_entries SET hit_count = hit_count + 1 "
            "WHERE file_sha256 = ? AND parser_version = ? AND stub_version = ?",
            (file_sha256, parser_version, stub_version),
        )
        self._conn.commit()
        return payload, True

    def get_or_parse(
        self,
        file_bytes: bytes,
        parse: Callable[[bytes], Any],
        *,
        parser_version: str,
        stub_version: str,
    ) -> tuple[Any, bool]:
        """Return ``(payload, cache_hit)``; parse only on a cache miss."""
        file_sha = hashlib.sha256(file_bytes).hexdigest()
        cached, hit = self.lookup(file_sha, parser_version=parser_version, stub_version=stub_version)
        if hit:
            return cached, True
        payload = parse(file_bytes)
        blob_rel = self._write_blob(payload)
        summary_rel = None
        if isinstance(payload, dict) and "symbol_summary" in payload:
            summary_rel = self._write_blob(payload["symbol_summary"])
        self._conn.execute(
            """
            INSERT INTO ast_cache_entries(
                file_sha256, parser_version, stub_version, ast_blob_path,
                symbol_summary_path, created_at, hit_count
            ) VALUES (?, ?, ?, ?, ?, ?, 0)
            ON CONFLICT(file_sha256, parser_version, stub_version) DO UPDATE SET
                ast_blob_path = excluded.ast_blob_path,
                symbol_summary_path = excluded.symbol_summary_path,
                created_at = excluded.created_at,
                hit_count = 0
            """,
            (file_sha, parser_version, stub_version, blob_rel, summary_rel, _now()),
        )
        self._conn.commit()
        return payload, False

    def stats(self) -> dict[str, int]:
        entries = self._conn.execute("SELECT COUNT(*) FROM ast_cache_entries").fetchone()[0]
        hits = self._conn.execute("SELECT COALESCE(SUM(hit_count), 0) FROM ast_cache_entries").fetchone()[0]
        return {"entries": int(entries), "hits": int(hits)}
