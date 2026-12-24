"""Persistent plugin & version registry for repeat-skipping and version diffing.

Supports zero-dependency SQLite (default, WAL mode) and optional external
PostgreSQL 16 (`WP_AUDIT_REGISTRY_URL=postgresql://...`) via `psycopg` (v3)
or `psycopg2` if installed.
"""

from __future__ import annotations

import os
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .storage_adr import ControlDB, init_wpharness_home

DEFAULT_REGISTRY_PATH = Path(".wp-audit-cache/registry.db")

_SQLITE_SCHEMA = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS plugin_versions (
    slug            TEXT NOT NULL,
    version         TEXT NOT NULL,
    zip_sha256      TEXT,
    active_installs INTEGER,
    last_updated    TEXT,
    wp_org_listed   INTEGER,
    status          TEXT NOT NULL,
    open_count      INTEGER DEFAULT 0,
    survivor_count  INTEGER DEFAULT 0,
    prev_version    TEXT,
    audited_at      TEXT NOT NULL,
    PRIMARY KEY (slug, version)
);

CREATE TABLE IF NOT EXISTS version_files (
    slug          TEXT NOT NULL,
    version       TEXT NOT NULL,
    rel_path      TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    ast_hash      TEXT,
    PRIMARY KEY (slug, version, rel_path),
    FOREIGN KEY (slug, version) REFERENCES plugin_versions(slug, version) ON DELETE CASCADE
);
"""

_PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS plugin_versions (
    slug            TEXT NOT NULL,
    version         TEXT NOT NULL,
    zip_sha256      TEXT,
    active_installs INTEGER,
    last_updated    TEXT,
    wp_org_listed   BOOLEAN,
    status          TEXT NOT NULL,
    open_count      INTEGER DEFAULT 0,
    survivor_count  INTEGER DEFAULT 0,
    prev_version    TEXT,
    audited_at      TEXT NOT NULL,
    PRIMARY KEY (slug, version)
);

CREATE TABLE IF NOT EXISTS version_files (
    slug          TEXT NOT NULL,
    version       TEXT NOT NULL,
    rel_path      TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    ast_hash      TEXT,
    PRIMARY KEY (slug, version, rel_path),
    FOREIGN KEY (slug, version) REFERENCES plugin_versions(slug, version) ON DELETE CASCADE
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class VersionDiff:
    slug: str
    old_version: str
    new_version: str
    added: list[str]
    removed: list[str]
    changed: list[str]
    unchanged_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_sqlite_path(url: str | Path) -> Path:
    raw = str(url)
    for prefix in ("sqlite:///", "sqlite://"):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
            break
    return Path(raw).expanduser().resolve()


class RegistryStore:
    """Unified SQLite/PostgreSQL registry storing audited plugin versions & file hashes."""

    def __init__(
        self,
        url: str | Path | None = None,
        *,
        control_db: ControlDB | None = None,
        owns_control_db: bool = False,
    ) -> None:
        raw_url = str(url or os.environ.get("WP_AUDIT_REGISTRY_URL") or DEFAULT_REGISTRY_PATH)
        if control_db is not None:
            raw_url = str(control_db.path)
        self.url = raw_url
        self.backend = "postgres" if raw_url.startswith(("postgresql://", "postgres://")) else "sqlite"
        self._ph = "%s" if self.backend == "postgres" else "?"
        self._owns_connection = control_db is None or owns_control_db

        if control_db is not None:
            self._conn = control_db._conn
        elif self.backend == "postgres":
            self._conn = self._connect_postgres(raw_url)
            with self._conn.cursor() as cur:
                cur.execute(_PG_SCHEMA)
            self._conn.commit()
        else:
            db_path = _normalize_sqlite_path(raw_url)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(db_path))
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SQLITE_SCHEMA)
            self._conn.commit()

    @staticmethod
    def _connect_postgres(dsn: str) -> Any:
        try:
            import psycopg  # type: ignore[import-not-found]
            return psycopg.connect(dsn)
        except ImportError:
            pass
        try:
            import psycopg2  # type: ignore[import-not-found]
            return psycopg2.connect(dsn)
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL registry URL requires 'psycopg' (v3) or 'psycopg2'. "
                "Install one (e.g. pip install 'psycopg[binary]') or use a SQLite path."
            ) from exc

    def close(self) -> None:
        if self._owns_connection:
            self._conn.close()

    def __enter__(self) -> "RegistryStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self._conn.commit()
        else:
            self._conn.rollback()
        self.close()

    def _fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        if self.backend == "postgres":
            with self._conn.cursor() as cur:
                cur.execute(sql, params)
                cols = [d[0] for d in cur.description or ()]
                return [dict(zip(cols, row)) for row in cur.fetchall()]
        rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def _fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self._fetchall(sql, params)
        return rows[0] if rows else None

    def _execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        if self.backend == "postgres":
            with self._conn.cursor() as cur:
                cur.execute(sql, params)
        else:
            self._conn.execute(sql, params)

    @classmethod
    def from_wpharness_home(cls, home: str | Path | None = None) -> "RegistryStore":
        """Open the canonical registry tables in WPHARNESS_HOME/control.sqlite3."""
        layout = init_wpharness_home(home)
        control = ControlDB(layout.control_db)
        store = cls(control_db=control, owns_control_db=True)
        store._import_legacy_home_registry(layout.home / "control" / "registry.db")
        return store

    @classmethod
    def from_control_db(cls, control_db: ControlDB) -> "RegistryStore":
        """Borrow an existing canonical control connection."""
        return cls(control_db=control_db)

    @classmethod
    def import_legacy_home(cls, control_db: ControlDB, home: str | Path) -> None:
        """Import any prior home-local registry rows into the canonical database."""
        layout = init_wpharness_home(home)
        store = cls.from_control_db(control_db)
        store._import_legacy_home_registry(layout.home / "control" / "registry.db")

    def _import_legacy_home_registry(self, legacy_path: Path) -> None:
        if not legacy_path.is_file() or legacy_path.resolve() == Path(self.url).resolve():
            return
        legacy = sqlite3.connect(f"file:{legacy_path.resolve().as_posix()}?mode=ro", uri=True)
        legacy.row_factory = sqlite3.Row
        try:
            try:
                versions = legacy.execute(
                    "SELECT slug, version, zip_sha256, active_installs, last_updated, wp_org_listed, "
                    "status, open_count, survivor_count, prev_version, audited_at FROM plugin_versions "
                    "ORDER BY audited_at ASC"
                ).fetchall()
            except sqlite3.OperationalError:
                return
            for row in versions:
                if self.lookup_version(str(row["slug"]), str(row["version"])) is not None:
                    continue
                files = legacy.execute(
                    "SELECT rel_path, content_hash, ast_hash FROM version_files WHERE slug = ? AND version = ?",
                    (row["slug"], row["version"]),
                ).fetchall()
                self.record_version(
                    slug=str(row["slug"]),
                    version=str(row["version"]),
                    status=str(row["status"]),
                    zip_sha256=row["zip_sha256"],
                    active_installs=row["active_installs"],
                    last_updated=row["last_updated"],
                    wp_org_listed=bool(row["wp_org_listed"]) if row["wp_org_listed"] is not None else None,
                    open_count=int(row["open_count"] or 0),
                    survivor_count=int(row["survivor_count"] or 0),
                    audited_at=row["audited_at"],
                    files=[dict(file_row) for file_row in files],
                )
        finally:
            legacy.close()

    def lookup_version(self, slug: str, version: str) -> dict[str, Any] | None:
        p = self._ph
        return self._fetchone(
            f"SELECT slug, version, zip_sha256, active_installs, last_updated, "
            f"wp_org_listed, status, open_count, survivor_count, prev_version, audited_at "
            f"FROM plugin_versions WHERE slug = {p} AND version = {p}",
            (slug, version),
        )

    def get_latest_version(self, slug: str) -> dict[str, Any] | None:
        p = self._ph
        return self._fetchone(
            f"SELECT slug, version, zip_sha256, status, prev_version, audited_at "
            f"FROM plugin_versions WHERE slug = {p} ORDER BY audited_at DESC LIMIT 1",
            (slug,),
        )

    def should_skip(
        self,
        slug: str,
        version: str,
        *,
        zip_sha256: str | None = None,
        skip_statuses: tuple[str, ...] = ("COMPLETED", "PARKED"),
    ) -> bool:
        row = self.lookup_version(slug, version)
        if row is None:
            return False
        if row.get("status") not in skip_statuses:
            return False
        if zip_sha256 and row.get("zip_sha256") and row.get("zip_sha256") != zip_sha256:
            return False
        return True

    def record_version(
        self,
        *,
        slug: str,
        version: str,
        status: str,
        zip_sha256: str | None = None,
        active_installs: int | None = None,
        last_updated: str | None = None,
        wp_org_listed: bool | None = None,
        open_count: int = 0,
        survivor_count: int = 0,
        files: list[dict[str, Any]] | None = None,
        audited_at: str | None = None,
    ) -> str | None:
        p = self._ph
        ts = audited_at or _utc_now_iso()
        latest = self.get_latest_version(slug)
        prev_version = None
        if latest and latest.get("version") != version:
            prev_version = str(latest["version"])

        listed_val: Any = wp_org_listed
        if self.backend == "sqlite" and wp_org_listed is not None:
            listed_val = 1 if wp_org_listed else 0

        self._execute(
            f"""
            INSERT INTO plugin_versions (
                slug, version, zip_sha256, active_installs, last_updated,
                wp_org_listed, status, open_count, survivor_count, prev_version, audited_at
            ) VALUES ({p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p})
            ON CONFLICT(slug, version) DO UPDATE SET
                zip_sha256 = EXCLUDED.zip_sha256,
                active_installs = EXCLUDED.active_installs,
                last_updated = EXCLUDED.last_updated,
                wp_org_listed = EXCLUDED.wp_org_listed,
                status = EXCLUDED.status,
                open_count = EXCLUDED.open_count,
                survivor_count = EXCLUDED.survivor_count,
                prev_version = COALESCE(EXCLUDED.prev_version, plugin_versions.prev_version),
                audited_at = EXCLUDED.audited_at
            """,
            (
                slug,
                version,
                zip_sha256,
                active_installs,
                last_updated,
                listed_val,
                status,
                int(open_count),
                int(survivor_count),
                prev_version,
                ts,
            ),
        )

        if files:
            for item in files:
                rel_path = str(item.get("rel_path") or item.get("path") or "")
                content_hash = str(item.get("content_hash") or item.get("sha256") or "")
                ast_hash = item.get("ast_hash")
                if not rel_path or not content_hash:
                    continue
                self._execute(
                    f"""
                    INSERT INTO version_files (slug, version, rel_path, content_hash, ast_hash)
                    VALUES ({p}, {p}, {p}, {p}, {p})
                    ON CONFLICT(slug, version, rel_path) DO UPDATE SET
                        content_hash = EXCLUDED.content_hash,
                        ast_hash = EXCLUDED.ast_hash
                    """,
                    (slug, version, rel_path, content_hash, ast_hash),
                )
        self._conn.commit()
        return prev_version

    def _file_map(self, slug: str, version: str) -> dict[str, tuple[str, str | None]]:
        p = self._ph
        rows = self._fetchall(
            f"SELECT rel_path, content_hash, ast_hash FROM version_files "
            f"WHERE slug = {p} AND version = {p}",
            (slug, version),
        )
        return {
            str(r["rel_path"]): (str(r["content_hash"]), str(r["ast_hash"]) if r.get("ast_hash") is not None else None)
            for r in rows
        }

    def diff_versions(self, slug: str, old_version: str, new_version: str) -> VersionDiff:
        old_map = self._file_map(slug, old_version)
        new_map = self._file_map(slug, new_version)
        old_keys = set(old_map)
        new_keys = set(new_map)

        added = sorted(new_keys - old_keys)
        removed = sorted(old_keys - new_keys)
        changed: list[str] = []
        unchanged = 0
        for rel in sorted(old_keys & new_keys):
            old_c, old_a = old_map[rel]
            new_c, new_a = new_map[rel]
            if old_a is not None and new_a is not None:
                is_diff = old_a != new_a
            else:
                is_diff = old_c != new_c
            if is_diff:
                changed.append(rel)
            else:
                unchanged += 1

        return VersionDiff(
            slug=slug,
            old_version=old_version,
            new_version=new_version,
            added=added,
            removed=removed,
            changed=changed,
            unchanged_count=unchanged,
        )

    def list_plugins(self, *, slug: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        p = self._ph
        limit = max(1, min(1000, int(limit)))
        if slug:
            return self._fetchall(
                f"SELECT slug, version, zip_sha256, status, open_count, survivor_count, "
                f"prev_version, audited_at FROM plugin_versions "
                f"WHERE slug = {p} ORDER BY audited_at DESC LIMIT {p}",
                (slug, limit),
            )
        return self._fetchall(
            f"SELECT slug, version, zip_sha256, status, open_count, survivor_count, "
            f"prev_version, audited_at FROM plugin_versions "
            f"ORDER BY audited_at DESC LIMIT {p}",
            (limit,),
        )
