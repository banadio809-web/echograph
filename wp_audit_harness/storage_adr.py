"""ADR-0001 storage architecture implementation (stdlib-only core).

Implements the single-host, offline-first storage stack specified in
`docs/adr/ADR-0001-storage-architecture.md`:
- `WPHARNESS_HOME` runtime layout initializer
- Domain-separated 32-byte SHA-256 entity ID derivation (`wpharness:v1:...`)
- Monotonic UUIDv7 operational ID generator (16-byte binary + canonical string)
- Content-addressed blob store (`blobs/sha256/ab/cd/<full_sha256>`) with fsync + atomic rename
- `ControlDB` (`control.sqlite3`, WAL mode) with jobs, leases, artifacts, audit_runs,
  label_events, suppression_events, blob manifest, ingest_batches, and outbox_events
- Graph shard finalization (`VACUUM INTO`, integrity check, optional compression, blob link)
- Corpus staging batch writer (JSONL default; optional Parquet hook if pyarrow/duckdb installed)

Zero external dependencies required for all core paths.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import posixpath
import shutil
import sqlite3
import threading
import time
import unicodedata
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 4
DEFAULT_WPHARNESS_HOME = Path("var/wp-audit-harness")

_LAYOUT_SUBDIRS: tuple[str, ...] = (
    "control/backups",
    "catalog/backups",
    "lake/data",
    "staging/parquet",
    "staging/rejected",
    "shards/active",
    "shards/completed",
    "blobs/sha256",
    "blobs/tmp",
    "blobs/quarantine",
    "inbox/artifacts",
    "inbox/audit-results",
    "inbox/trace-batches",
    "work/jobs",
    "work/sandboxes",
    "indexes/vectors",
    "indexes/graph-exports",
    "indexes/search",
    "exports/sarif",
    "exports/jsonl",
    "exports/packets",
    "receipts/ingest",
    "receipts/backup",
    "receipts/compaction",
    "locks",
    "logs",
    "tmp",
)

# ---------------------------------------------------------------------------
# Timestamp & Normalization Helpers (ADR Section 7.1)
# ---------------------------------------------------------------------------


def utc_now_us() -> int:
    return time.time_ns() // 1_000


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_slug(slug: str) -> str:
    return str(slug or "").strip().lower()


def normalize_rel_path(path: str) -> str:
    raw = unicodedata.normalize("NFC", str(path or "").replace("\\", "/"))
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"Relative path must not contain '..': {path!r}")
    return posixpath.normpath("/".join(parts)) if parts else ""


def normalize_php_symbol(fq_name: str) -> str:
    """Canonicalize PHP class/function/interface/trait/method name to lowercase."""
    return str(fq_name or "").strip().lstrip("\\").lower()


# ---------------------------------------------------------------------------
# Monotonic UUIDv7 Generator (pure stdlib)
# ---------------------------------------------------------------------------

_uuidv7_lock = threading.Lock()
_uuidv7_last_ms = -1
_uuidv7_last_seq = 0


def generate_uuidv7() -> bytes:
    """Generate a 16-byte RFC 9562 UUIDv7 (time-ordered, monotonic within process)."""
    global _uuidv7_last_ms, _uuidv7_last_seq
    with _uuidv7_lock:
        now_ms = time.time_ns() // 1_000_000
        if now_ms > _uuidv7_last_ms:
            _uuidv7_last_ms = now_ms
            _uuidv7_last_seq = int.from_bytes(os.urandom(2), "big") & 0x0FFF
        else:
            _uuidv7_last_seq = (_uuidv7_last_seq + 1) & 0x0FFF
            if _uuidv7_last_seq == 0:
                _uuidv7_last_ms += 1
        ts_ms = _uuidv7_last_ms
        seq = _uuidv7_last_seq

    raw = bytearray(16)
    raw[0:6] = (ts_ms & ((1 << 48) - 1)).to_bytes(6, "big")
    rand_a = (0x7 << 12) | seq
    raw[6:8] = rand_a.to_bytes(2, "big")
    rand_b = bytearray(os.urandom(8))
    rand_b[0] = (rand_b[0] & 0x3F) | 0x80  # RFC 4122 variant 10
    raw[8:16] = rand_b
    return bytes(raw)


def uuidv7_str(raw: bytes | None = None) -> str:
    data = raw if raw is not None else generate_uuidv7()
    if len(data) != 16:
        raise ValueError("UUIDv7 must be exactly 16 bytes")
    return str(uuid.UUID(bytes=data))


# ---------------------------------------------------------------------------
# Domain-Separated Binary SHA-256 Entity IDs (ADR Section 7.2 & 7.3)
# ---------------------------------------------------------------------------


def _encode_field(value: str | bytes) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return str(value).encode("utf-8")


def domain_hash(entity_type: str, *fields: str | bytes) -> bytes:
    """Compute sha256('wpharness:v1:<entity_type>' + '\\0' + f1 + '\\0' + f2 ...)."""
    h = hashlib.sha256()
    h.update(f"wpharness:v1:{entity_type}".encode("utf-8"))
    for f in fields:
        h.update(b"\x00")
        h.update(_encode_field(f))
    return h.digest()


def domain_hash_hex(entity_type: str, *fields: str | bytes) -> str:
    return domain_hash(entity_type, *fields).hex()


def derive_artifact_id(content_or_sha256: bytes | str) -> bytes:
    if isinstance(content_or_sha256, str):
        cleaned = content_or_sha256.strip().lower()
        if len(cleaned) == 64:
            return bytes.fromhex(cleaned)
        return hashlib.sha256(cleaned.encode("utf-8")).digest()
    if len(content_or_sha256) == 32:
        return bytes(content_or_sha256)
    return hashlib.sha256(content_or_sha256).digest()


def derive_plugin_version_key(slug: str, version: str, artifact_id: bytes | str) -> bytes:
    return domain_hash("plugin_version_key", normalize_slug(slug), str(version).strip(), derive_artifact_id(artifact_id))


def derive_file_id(artifact_id: bytes | str, rel_path: str, file_sha256: bytes | str) -> bytes:
    return domain_hash("file_id", derive_artifact_id(artifact_id), normalize_rel_path(rel_path), derive_artifact_id(file_sha256))


def derive_symbol_id(artifact_id: bytes | str, kind: str, fq_name: str, disambiguator: str = "") -> bytes:
    return domain_hash("symbol_id", derive_artifact_id(artifact_id), kind.lower().strip(), normalize_php_symbol(fq_name), disambiguator)


def derive_entrypoint_id(artifact_id: bytes | str, kind: str, canonical_name: str, symbol_id: bytes) -> bytes:
    return domain_hash("entrypoint_id", derive_artifact_id(artifact_id), kind.lower().strip(), canonical_name, symbol_id)


def derive_pattern_fingerprint(rule_id: str, source_kind: str, sink_kind: str, flow_summary: str, guard_class: str = "") -> bytes:
    return domain_hash("pattern_fingerprint", rule_id, source_kind, sink_kind, flow_summary, guard_class)


def derive_finding_fingerprint(slug: str, rule_id: str, sink_symbol: str, source_kind: str, sink_kind: str, flow_summary: str) -> bytes:
    return domain_hash("finding_fingerprint", normalize_slug(slug), rule_id, normalize_php_symbol(sink_symbol), source_kind, sink_kind, flow_summary)


def derive_finding_occurrence_id(finding_fp: bytes, artifact_id: bytes | str) -> bytes:
    return domain_hash("finding_occurrence_id", finding_fp, derive_artifact_id(artifact_id))


def derive_idempotency_key(
    job_type: str,
    artifact_id: bytes | str,
    profile: str,
    harness_version: str,
    ruleset_version: str,
    graph_schema_version: str,
    config_hash: str,
) -> bytes:
    return domain_hash(
        "idempotency_key",
        job_type,
        derive_artifact_id(artifact_id),
        profile,
        harness_version,
        ruleset_version,
        graph_schema_version,
        config_hash,
    )


def format_display_id(prefix: str, digest: bytes | str, *, short: bool = False) -> str:
    hx = digest.hex() if isinstance(digest, (bytes, bytearray)) else str(digest).lower()
    return f"{prefix}_{hx[:12] if short else hx}"


# ---------------------------------------------------------------------------
# WPHARNESS_HOME Layout (ADR Section 5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WPHarnessLayout:
    home: Path
    control_db: Path
    catalog_db: Path
    lake_data: Path
    blob_root: Path
    staging_root: Path
    work_root: Path
    shards_active: Path
    shards_completed: Path
    logs_dir: Path

    def to_dict(self) -> dict[str, str]:
        return {k: str(v) for k, v in asdict(self).items()}


def init_wpharness_home(home: Path | str | None = None) -> WPHarnessLayout:
    """Create the idempotent ADR-0001 directory layout under WPHARNESS_HOME."""
    base = Path(home or os.environ.get("WPHARNESS_HOME") or DEFAULT_WPHARNESS_HOME).expanduser().resolve()
    for rel in _LAYOUT_SUBDIRS:
        (base / rel).mkdir(parents=True, exist_ok=True)
    return WPHarnessLayout(
        home=base,
        control_db=Path(os.environ.get("WPHARNESS_CONTROL_DB") or base / "control" / "control.sqlite3").resolve(),
        catalog_db=Path(os.environ.get("WPHARNESS_CATALOG_DB") or base / "catalog" / "ducklake-catalog.sqlite3").resolve(),
        lake_data=Path(os.environ.get("WPHARNESS_LAKE_DATA") or base / "lake" / "data").resolve(),
        blob_root=Path(os.environ.get("WPHARNESS_BLOB_ROOT") or base / "blobs").resolve(),
        staging_root=Path(os.environ.get("WPHARNESS_STAGING_ROOT") or base / "staging").resolve(),
        work_root=Path(os.environ.get("WPHARNESS_WORK_ROOT") or base / "work").resolve(),
        shards_active=(base / "shards" / "active").resolve(),
        shards_completed=(base / "shards" / "completed").resolve(),
        logs_dir=(base / "logs").resolve(),
    )


# ---------------------------------------------------------------------------
# Content-Addressed Blob Store (ADR Section 6.4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlobReceipt:
    sha256: str
    size_bytes: int
    media_type: str
    compression: str
    storage_key: str
    role: str
    verified: bool
    created_at_us: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BlobStore:
    """Content-addressed filesystem blob store (`blobs/sha256/ab/cd/<full_sha256>`)."""

    def __init__(self, blob_root: Path) -> None:
        self.root = Path(blob_root).resolve()
        (self.root / "sha256").mkdir(parents=True, exist_ok=True)
        (self.root / "tmp").mkdir(parents=True, exist_ok=True)
        (self.root / "quarantine").mkdir(parents=True, exist_ok=True)

    @staticmethod
    def storage_key_for(sha256_hex: str) -> str:
        hx = sha256_hex.strip().lower()
        if len(hx) != 64:
            raise ValueError(f"Expected 64-char hex SHA-256, got {sha256_hex!r}")
        return f"sha256/{hx[:2]}/{hx[2:4]}/{hx}"

    def path_for(self, sha256_hex: str) -> Path:
        return self.root / self.storage_key_for(sha256_hex)

    def put_bytes(
        self,
        data: bytes,
        *,
        role: str = "plugin_archive",
        media_type: str = "application/octet-stream",
        compression: str = "none",
    ) -> BlobReceipt:
        tmp_path = self.root / "tmp" / f"{uuidv7_str()}.partial"
        digest = hashlib.sha256()
        with tmp_path.open("wb") as fh:
            fh.write(data)
            digest.update(data)
            fh.flush()
            os.fsync(fh.fileno())
        hx = digest.hexdigest()
        size = len(data)
        return self._commit_temp(tmp_path, hx, size, role=role, media_type=media_type, compression=compression)

    def put_file(
        self,
        src_path: Path,
        *,
        role: str = "plugin_archive",
        media_type: str = "application/octet-stream",
        compression: str = "none",
    ) -> BlobReceipt:
        tmp_path = self.root / "tmp" / f"{uuidv7_str()}.partial"
        digest = hashlib.sha256()
        size = 0
        with Path(src_path).open("rb") as src, tmp_path.open("wb") as dst:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                dst.write(chunk)
                digest.update(chunk)
                size += len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        return self._commit_temp(tmp_path, digest.hexdigest(), size, role=role, media_type=media_type, compression=compression)

    def _commit_temp(
        self,
        tmp_path: Path,
        sha256_hex: str,
        size: int,
        *,
        role: str,
        media_type: str,
        compression: str,
    ) -> BlobReceipt:
        key = self.storage_key_for(sha256_hex)
        dest = self.root / key
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            if dest.stat().st_size != size:
                tmp_path.unlink(missing_ok=True)
                raise ValueError(f"Blob size mismatch for existing key {key}")
            tmp_path.unlink(missing_ok=True)
        else:
            os.replace(tmp_path, dest)
        return BlobReceipt(
            sha256=sha256_hex,
            size_bytes=size,
            media_type=media_type,
            compression=compression,
            storage_key=key,
            role=role,
            verified=True,
            created_at_us=utc_now_us(),
        )

    def verify_blob(self, sha256_hex: str) -> bool:
        path = self.path_for(sha256_hex)
        if not path.is_file():
            return False
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest() == sha256_hex.strip().lower()

    def get_bytes(self, sha256_hex: str, *, verify: bool = True) -> bytes:
        path = self.path_for(sha256_hex)
        data = path.read_bytes()
        if verify and hashlib.sha256(data).hexdigest() != sha256_hex.strip().lower():
            raise ValueError(f"Blob integrity check failed for {sha256_hex}")
        return data

    def quarantine_blob(self, sha256_hex: str) -> Path | None:
        src = self.path_for(sha256_hex)
        if not src.exists():
            return None
        dst = self.root / "quarantine" / sha256_hex.strip().lower()
        os.replace(src, dst)
        return dst


# ---------------------------------------------------------------------------
# Control SQLite Database (ADR Section 6.1)
# ---------------------------------------------------------------------------

_CONTROL_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  INTEGER NOT NULL,
    checksum    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugins (
    slug            TEXT PRIMARY KEY,
    current_version TEXT,
    last_checked_at INTEGER,
    next_check_at   INTEGER,
    status          TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS fetcher_state (
    source               TEXT NOT NULL,
    slug                 TEXT NOT NULL,
    etag                 TEXT,
    last_modified        TEXT,
    last_success_at      INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source, slug)
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id   BLOB PRIMARY KEY,
    sha256        TEXT NOT NULL UNIQUE,
    size_bytes    INTEGER NOT NULL,
    media_type    TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS artifact_observations (
    observation_id        BLOB PRIMARY KEY,
    slug                  TEXT NOT NULL,
    version               TEXT NOT NULL,
    artifact_id           BLOB NOT NULL,
    upstream_last_updated TEXT,
    observed_at           INTEGER NOT NULL,
    source                TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id)
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id          BLOB PRIMARY KEY,
    job_type        TEXT NOT NULL,
    artifact_id     BLOB,
    priority        INTEGER NOT NULL DEFAULT 100,
    status          TEXT NOT NULL CHECK (status IN ('queued','leased','completed','failed','cancelled')),
    lease_owner     TEXT,
    lease_expires_at INTEGER,
    attempt_count   INTEGER NOT NULL DEFAULT 0,
    idempotency_key BLOB UNIQUE,
    payload_json    TEXT NOT NULL DEFAULT '{}',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS job_events (
    event_id     BLOB PRIMARY KEY,
    job_id       BLOB NOT NULL,
    event_type   TEXT NOT NULL,
    actor        TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (job_id) REFERENCES jobs(job_id)
);

CREATE TABLE IF NOT EXISTS audit_runs (
    run_id               BLOB PRIMARY KEY,
    artifact_id          BLOB NOT NULL,
    slug                 TEXT NOT NULL,
    version              TEXT NOT NULL,
    profile              TEXT NOT NULL DEFAULT 'default',
    harness_version      TEXT NOT NULL,
    ruleset_version      TEXT NOT NULL DEFAULT 'v1',
    graph_schema_version TEXT NOT NULL DEFAULT '1',
    config_hash          TEXT NOT NULL,
    status               TEXT NOT NULL,
    shard_blob_sha256    TEXT,
    created_at           INTEGER NOT NULL,
    finished_at          INTEGER,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id)
);

CREATE TABLE IF NOT EXISTS review_items (
    review_item_id        BLOB PRIMARY KEY,
    finding_occurrence_id BLOB NOT NULL,
    status                TEXT NOT NULL,
    assignee              TEXT,
    priority              INTEGER NOT NULL DEFAULT 100,
    updated_at            INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS label_events (
    label_event_id BLOB PRIMARY KEY,
    subject_type   TEXT NOT NULL,
    subject_id     TEXT NOT NULL,
    label          TEXT NOT NULL,
    actor_type     TEXT NOT NULL,
    actor_id       TEXT NOT NULL,
    reason_code    TEXT,
    created_at     INTEGER NOT NULL,
    payload_json   TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS suppression_events (
    suppression_event_id BLOB PRIMARY KEY,
    finding_fingerprint  BLOB NOT NULL,
    action               TEXT NOT NULL CHECK (action IN ('create','expire','revoke')),
    scope                TEXT NOT NULL,
    expires_at           INTEGER,
    actor_id             TEXT NOT NULL,
    created_at           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    sha256      TEXT PRIMARY KEY,
    size_bytes  INTEGER NOT NULL,
    media_type  TEXT NOT NULL,
    compression TEXT NOT NULL DEFAULT 'none',
    storage_key TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    verified_at INTEGER
);

CREATE TABLE IF NOT EXISTS blob_refs (
    sha256     TEXT NOT NULL,
    owner_type TEXT NOT NULL,
    owner_id   TEXT NOT NULL,
    role       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (sha256, owner_type, owner_id, role),
    FOREIGN KEY (sha256) REFERENCES blobs(sha256)
);

CREATE TABLE IF NOT EXISTS ingest_batches (
    batch_id             BLOB PRIMARY KEY,
    dataset              TEXT NOT NULL,
    schema_version       TEXT NOT NULL,
    row_count            INTEGER NOT NULL,
    checksum             TEXT NOT NULL,
    status               TEXT NOT NULL,
    ducklake_snapshot_id INTEGER,
    created_at           INTEGER NOT NULL,
    committed_at         INTEGER
);

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id       BLOB PRIMARY KEY,
    aggregate_type TEXT NOT NULL,
    aggregate_id   TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    payload_json   TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    published_at   INTEGER,
    attempt_count  INTEGER NOT NULL DEFAULT 0
);

CREATE VIEW IF NOT EXISTS label_current AS
SELECT le.subject_type, le.subject_id, le.label, le.actor_type, le.actor_id, le.reason_code, le.created_at
FROM label_events le
JOIN (
    SELECT subject_type, subject_id, MAX(created_at) AS max_ts
    FROM label_events
    GROUP BY subject_type, subject_id
) latest ON latest.subject_type = le.subject_type
        AND latest.subject_id = le.subject_id
        AND latest.max_ts = le.created_at;

CREATE VIEW IF NOT EXISTS suppression_current AS
SELECT se.finding_fingerprint, se.action, se.scope, se.expires_at, se.actor_id, se.created_at
FROM suppression_events se
JOIN (
    SELECT finding_fingerprint, MAX(created_at) AS max_ts
    FROM suppression_events
    GROUP BY finding_fingerprint
) latest ON latest.finding_fingerprint = se.finding_fingerprint
        AND latest.max_ts = se.created_at
WHERE se.action = 'create';

CREATE VIEW IF NOT EXISTS job_ready AS
SELECT * FROM jobs
WHERE status = 'queued'
  AND (lease_expires_at IS NULL OR lease_expires_at < CAST(strftime('%s','now') AS INTEGER) * 1000000)
ORDER BY priority ASC, created_at ASC;
"""

_REGISTRY_SCHEMA = """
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

_RUN_LIFECYCLE_SCHEMA = """
ALTER TABLE audit_runs ADD COLUMN idempotency_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS audit_runs_idempotency_key
    ON audit_runs(idempotency_key) WHERE idempotency_key IS NOT NULL;
ALTER TABLE outbox_events ADD COLUMN idempotency_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS outbox_events_idempotency_key
    ON outbox_events(idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS audit_run_events (
    event_id       BLOB PRIMARY KEY,
    run_id         BLOB NOT NULL,
    stage          TEXT,
    status         TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    payload_json   TEXT NOT NULL DEFAULT '{}',
    created_at     INTEGER NOT NULL,
    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id)
);
"""

_INGEST_SCHEMA = """
ALTER TABLE ingest_batches ADD COLUMN producer_run_id TEXT;
ALTER TABLE ingest_batches ADD COLUMN manifest_path TEXT;
ALTER TABLE ingest_batches ADD COLUMN started_at INTEGER;
ALTER TABLE ingest_batches ADD COLUMN ingester_id TEXT;
ALTER TABLE ingest_batches ADD COLUMN rejection_reason TEXT;
"""

_CONTROL_MIGRATIONS = (
    (1, _CONTROL_SCHEMA),
    (2, _REGISTRY_SCHEMA),
    (3, _RUN_LIFECYCLE_SCHEMA),
    (4, _INGEST_SCHEMA),
)


class ControlDB:
    """Single-host SQLite control plane (`control.sqlite3`) per ADR-0001."""

    def __init__(self, db_path: Path | str) -> None:
        self.path = Path(db_path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        try:
            self._init_schema()
        except BaseException:
            self._conn.close()
            raise

    def _configure_pragmas(self) -> None:
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        self._conn.execute("PRAGMA synchronous = FULL;")
        self._conn.execute("PRAGMA temp_store = MEMORY;")

    def _init_schema(self) -> None:
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL)"
        )
        for version, migration_sql in _CONTROL_MIGRATIONS:
            checksum = hashlib.sha256(migration_sql.encode("utf-8")).hexdigest()
            applied = self._conn.execute(
                "SELECT checksum FROM schema_migrations WHERE version = ?", (version,)
            ).fetchone()
            if applied is not None:
                if applied["checksum"] != checksum:
                    raise RuntimeError(
                        f"Control database migration {version} checksum mismatch; "
                        "refusing to open a modified migration."
                    )
                continue

            if version == 3:
                self._apply_lifecycle_migration()
            elif version == 4:
                self._apply_ingest_migration()
            else:
                self._conn.executescript(migration_sql)
            self._conn.execute(
                "INSERT INTO schema_migrations(version, applied_at, checksum) VALUES (?, ?, ?)",
                (version, utc_now_us(), checksum),
            )

    def _apply_lifecycle_migration(self) -> None:
        audit_columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(audit_runs)").fetchall()
        }
        if "idempotency_key" not in audit_columns:
            self._conn.execute("ALTER TABLE audit_runs ADD COLUMN idempotency_key TEXT")
        outbox_columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(outbox_events)").fetchall()
        }
        if "idempotency_key" not in outbox_columns:
            self._conn.execute("ALTER TABLE outbox_events ADD COLUMN idempotency_key TEXT")
        self._conn.executescript(
            "CREATE UNIQUE INDEX IF NOT EXISTS audit_runs_idempotency_key "
            "ON audit_runs(idempotency_key) WHERE idempotency_key IS NOT NULL;"
            "CREATE UNIQUE INDEX IF NOT EXISTS outbox_events_idempotency_key "
            "ON outbox_events(idempotency_key) WHERE idempotency_key IS NOT NULL;"
            "CREATE TABLE IF NOT EXISTS audit_run_events ("
            "event_id BLOB PRIMARY KEY, run_id BLOB NOT NULL, stage TEXT, status TEXT NOT NULL, "
            "idempotency_key TEXT NOT NULL UNIQUE, payload_json TEXT NOT NULL DEFAULT '{}', "
            "created_at INTEGER NOT NULL, FOREIGN KEY (run_id) REFERENCES audit_runs(run_id));"
        )

    def _apply_ingest_migration(self) -> None:
        columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(ingest_batches)").fetchall()
        }
        for name, column_type in (
            ("producer_run_id", "TEXT"),
            ("manifest_path", "TEXT"),
            ("started_at", "INTEGER"),
            ("ingester_id", "TEXT"),
            ("rejection_reason", "TEXT"),
        ):
            if name not in columns:
                self._conn.execute(f"ALTER TABLE ingest_batches ADD COLUMN {name} {column_type}")

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "ControlDB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _tx_immediate(self):
        return _ImmediateTx(self._conn)

    def register_blob(self, receipt: BlobReceipt, *, owner_type: str | None = None, owner_id: str | None = None) -> None:
        now = utc_now_us()
        with self._tx_immediate():
            self._conn.execute(
                """
                INSERT INTO blobs(sha256, size_bytes, media_type, compression, storage_key, created_at, verified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET verified_at = excluded.verified_at
                """,
                (receipt.sha256, receipt.size_bytes, receipt.media_type, receipt.compression, receipt.storage_key, now, now if receipt.verified else None),
            )
            if owner_type and owner_id:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO blob_refs(sha256, owner_type, owner_id, role, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (receipt.sha256, owner_type, owner_id, receipt.role, now),
                )

    def register_artifact(
        self,
        *,
        slug: str,
        version: str,
        sha256_hex: str,
        size_bytes: int,
        media_type: str = "application/zip",
        source: str = "local",
        upstream_last_updated: str | None = None,
    ) -> bytes:
        art_id = self.register_artifact_identity(
            sha256_hex=sha256_hex,
            size_bytes=size_bytes,
            media_type=media_type,
        )
        self.observe_artifact(
            artifact_id=art_id,
            slug=slug,
            version=version,
            source=source,
            upstream_last_updated=upstream_last_updated,
        )
        return art_id

    def register_artifact_identity(
        self,
        *,
        sha256_hex: str,
        size_bytes: int,
        media_type: str = "application/zip",
    ) -> bytes:
        if len(sha256_hex) != 64:
            raise ValueError("Artifact checksum must be a 64-character SHA-256 hex digest.")
        try:
            bytes.fromhex(sha256_hex)
        except ValueError as exc:
            raise ValueError("Artifact checksum must be a 64-character SHA-256 hex digest.") from exc
        if size_bytes < 0:
            raise ValueError("Artifact size cannot be negative.")
        art_id = derive_artifact_id(sha256_hex)
        now = utc_now_us()
        with self._tx_immediate():
            existing = self._conn.execute(
                "SELECT sha256, size_bytes FROM artifacts WHERE artifact_id = ?", (art_id,)
            ).fetchone()
            if existing is not None and (
                str(existing["sha256"]).lower() != sha256_hex.lower()
                or int(existing["size_bytes"]) != size_bytes
            ):
                raise ValueError("Artifact identity conflicts with previously registered checksum or size.")
            self._conn.execute(
                """
                INSERT INTO artifacts(artifact_id, sha256, size_bytes, media_type, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(artifact_id) DO UPDATE SET last_seen_at = excluded.last_seen_at
                """,
                (art_id, sha256_hex.lower(), size_bytes, media_type, now, now),
            )
        return art_id

    def observe_artifact(
        self,
        *,
        artifact_id: bytes,
        slug: str,
        version: str,
        source: str = "local",
        upstream_last_updated: str | None = None,
    ) -> None:
        now = utc_now_us()
        norm_slug = normalize_slug(slug)
        with self._tx_immediate():
            self._conn.execute(
                """
                INSERT INTO plugins(slug, current_version, last_checked_at, status)
                VALUES (?, ?, ?, 'active')
                ON CONFLICT(slug) DO UPDATE SET current_version = excluded.current_version, last_checked_at = excluded.last_checked_at
                """,
                (norm_slug, version, now),
            )
            existing = self._conn.execute(
                "SELECT 1 FROM artifact_observations WHERE slug = ? AND version = ? "
                "AND artifact_id = ? AND source = ? LIMIT 1",
                (norm_slug, version, artifact_id, source),
            ).fetchone()
            if existing is None:
                self._conn.execute(
                    """
                    INSERT INTO artifact_observations(observation_id, slug, version, artifact_id, upstream_last_updated, observed_at, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (generate_uuidv7(), norm_slug, version, artifact_id, upstream_last_updated, now, source),
                )

    def create_job(
        self,
        job_type: str,
        *,
        artifact_id: bytes | None = None,
        priority: int = 100,
        idempotency_key: bytes | None = None,
        payload: dict[str, Any] | None = None,
    ) -> bytes:
        now = utc_now_us()
        payload_json = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"))
        with self._tx_immediate():
            if idempotency_key is not None:
                existing = self._conn.execute(
                    "SELECT job_id FROM jobs WHERE idempotency_key = ?", (idempotency_key,)
                ).fetchone()
                if existing is not None:
                    return bytes(existing["job_id"])
            job_id = generate_uuidv7()
            self._conn.execute(
                """
                INSERT INTO jobs(job_id, job_type, artifact_id, priority, status, idempotency_key, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?)
                """,
                (job_id, job_type, artifact_id, priority, idempotency_key, payload_json, now, now),
            )
            self._conn.execute(
                "INSERT INTO job_events(event_id, job_id, event_type, actor, created_at, payload_json) VALUES (?, ?, 'created', 'scheduler', ?, '{}')",
                (generate_uuidv7(), job_id, now),
            )
        return job_id

    @staticmethod
    def _local_lease_owner_alive(owner: str | None) -> bool | None:
        """Return liveness only for our exact local worker-id format."""
        if not owner:
            return None
        parts = owner.split(":")
        if len(parts) != 3 or parts[0] != "wpharness" or not parts[1].isdigit():
            return None
        try:
            os.kill(int(parts[1]), 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError as exc:
            if getattr(exc, "winerror", None) == 87:
                return False
            return None
        return True

    def start_job(self, job_id: bytes, worker_id: str, *, lease_seconds: int = 86_400) -> bool:
        now = utc_now_us()
        expires = now + lease_seconds * 1_000_000
        with self._tx_immediate():
            row = self._conn.execute(
                "SELECT status, lease_owner, lease_expires_at, attempt_count FROM jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown job id: {uuidv7_str(job_id)}")
            lease_active = (
                row["status"] == "leased"
                and row["lease_expires_at"] is not None
                and int(row["lease_expires_at"]) >= now
            )
            if lease_active:
                owner_alive = self._local_lease_owner_alive(row["lease_owner"])
                if owner_alive is not False:
                    return False
                self._conn.execute(
                    "INSERT INTO job_events(event_id, job_id, event_type, actor, created_at, payload_json) "
                    "VALUES (?, ?, 'lease_recovered', ?, ?, ?)",
                    (generate_uuidv7(), job_id, worker_id, now,
                     json.dumps({"previous_owner": row["lease_owner"]})),
                )
            attempt = int(row["attempt_count"]) + 1
            self._conn.execute(
                "UPDATE jobs SET status = 'leased', lease_owner = ?, lease_expires_at = ?, "
                "attempt_count = ?, updated_at = ? WHERE job_id = ?",
                (worker_id, expires, attempt, now, job_id),
            )
            self._conn.execute(
                "INSERT INTO job_events(event_id, job_id, event_type, actor, created_at, payload_json) "
                "VALUES (?, ?, 'started', ?, ?, ?)",
                (generate_uuidv7(), job_id, worker_id, now, json.dumps({"attempt": attempt})),
            )
        return True

    def claim_job(self, worker_id: str, *, lease_seconds: int = 300) -> dict[str, Any] | None:
        now = utc_now_us()
        expires = now + lease_seconds * 1_000_000
        with self._tx_immediate():
            row = self._conn.execute(
                """
                SELECT job_id, job_type, artifact_id, priority, attempt_count, payload_json
                FROM jobs
                WHERE status = 'queued'
                   OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?)
                ORDER BY priority ASC, created_at ASC
                LIMIT 1
                """,
                (now,),
            ).fetchone()
            if row is None:
                return None
            job_id = row["job_id"]
            new_attempts = int(row["attempt_count"]) + 1
            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'leased', lease_owner = ?, lease_expires_at = ?, attempt_count = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (worker_id, expires, new_attempts, now, job_id),
            )
            self._conn.execute(
                "INSERT INTO job_events(event_id, job_id, event_type, actor, created_at, payload_json) VALUES (?, ?, 'claimed', ?, ?, ?)",
                (generate_uuidv7(), job_id, worker_id, now, json.dumps({"attempt": new_attempts})),
            )
            return {
                "job_id": bytes(job_id),
                "job_id_str": uuidv7_str(bytes(job_id)),
                "job_type": row["job_type"],
                "artifact_id": bytes(row["artifact_id"]) if row["artifact_id"] is not None else None,
                "priority": row["priority"],
                "attempt_count": new_attempts,
                "lease_expires_at": expires,
                "payload": json.loads(row["payload_json"]),
            }

    def heartbeat_job(self, job_id: bytes, worker_id: str, *, lease_seconds: int = 300) -> bool:
        now = utc_now_us()
        expires = now + lease_seconds * 1_000_000
        with self._tx_immediate():
            cur = self._conn.execute(
                "UPDATE jobs SET lease_expires_at = ?, updated_at = ? WHERE job_id = ? AND status = 'leased' AND lease_owner = ?",
                (expires, now, job_id, worker_id),
            )
            return cur.rowcount == 1

    def complete_job(self, job_id: bytes, worker_id: str) -> None:
        now = utc_now_us()
        with self._tx_immediate():
            self._conn.execute(
                "UPDATE jobs SET status = 'completed', lease_expires_at = NULL, updated_at = ? WHERE job_id = ? AND lease_owner = ?",
                (now, job_id, worker_id),
            )
            self._conn.execute(
                "INSERT INTO job_events(event_id, job_id, event_type, actor, created_at, payload_json) VALUES (?, ?, 'completed', ?, ?, '{}')",
                (generate_uuidv7(), job_id, worker_id, now),
            )

    def fail_job(self, job_id: bytes, worker_id: str, error: str) -> None:
        now = utc_now_us()
        with self._tx_immediate():
            self._conn.execute(
                "UPDATE jobs SET status = 'failed', lease_expires_at = NULL, updated_at = ? WHERE job_id = ?",
                (now, job_id),
            )
            self._conn.execute(
                "INSERT INTO job_events(event_id, job_id, event_type, actor, created_at, payload_json) VALUES (?, ?, 'failed', ?, ?, ?)",
                (generate_uuidv7(), job_id, worker_id, now, json.dumps({"error": error[:500]})),
            )

    def create_audit_run(
        self,
        *,
        artifact_id: bytes,
        slug: str,
        version: str,
        harness_version: str,
        config_hash: str,
        profile: str = "default",
        ruleset_version: str = "v1",
        graph_schema_version: str = "1",
        status: str = "running",
        idempotency_key: bytes | None = None,
    ) -> bytes:
        now = utc_now_us()
        with self._tx_immediate():
            if idempotency_key is not None:
                existing = self._conn.execute(
                    "SELECT run_id FROM audit_runs WHERE idempotency_key = ?", (idempotency_key.hex(),)
                ).fetchone()
                if existing is not None:
                    run_id = bytes(existing["run_id"])
                    self._conn.execute(
                        "UPDATE audit_runs SET artifact_id = ?, slug = ?, version = ?, "
                        "config_hash = ?, status = ?, finished_at = NULL WHERE run_id = ?",
                        (artifact_id, normalize_slug(slug), version, config_hash, status, run_id),
                    )
                    return run_id
            run_id = generate_uuidv7()
            self._conn.execute(
                """
                INSERT INTO audit_runs(
                    run_id, artifact_id, slug, version, profile, harness_version,
                    ruleset_version, graph_schema_version, config_hash, status, created_at, idempotency_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    artifact_id,
                    normalize_slug(slug),
                    version,
                    profile,
                    harness_version,
                    ruleset_version,
                    graph_schema_version,
                    config_hash,
                    status,
                    now,
                    idempotency_key.hex() if idempotency_key is not None else None,
                ),
            )
        return run_id

    def update_audit_run_identity(self, run_id: bytes, *, slug: str, version: str) -> None:
        with self._tx_immediate():
            self._conn.execute(
                "UPDATE audit_runs SET slug = ?, version = ? WHERE run_id = ?",
                (normalize_slug(slug), version, run_id),
            )

    def get_audit_run(self, run_id: bytes) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM audit_runs WHERE run_id = ?", (run_id,)).fetchone()
        return dict(row) if row is not None else None

    def get_ingest_batch(self, batch_id: bytes) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM ingest_batches WHERE batch_id = ?", (batch_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def register_ingest_batch(
        self,
        *,
        batch_id: bytes,
        dataset: str,
        schema_version: str,
        row_count: int,
        checksum: str,
        producer_run_id: str | None,
        manifest_path: str,
    ) -> dict[str, Any]:
        now = utc_now_us()
        with self._tx_immediate():
            existing = self._conn.execute(
                "SELECT * FROM ingest_batches WHERE batch_id = ?", (batch_id,)
            ).fetchone()
            if existing is not None:
                if (
                    str(existing["dataset"]) != dataset
                    or str(existing["schema_version"]) != schema_version
                    or int(existing["row_count"]) != row_count
                    or str(existing["checksum"]) != checksum
                ):
                    raise ValueError("Ingest batch ID is already registered with different content.")
                return dict(existing)
            self._conn.execute(
                "INSERT INTO ingest_batches(batch_id, dataset, schema_version, row_count, checksum, status, "
                "created_at, producer_run_id, manifest_path) VALUES (?, ?, ?, ?, ?, 'staged', ?, ?, ?)",
                (batch_id, dataset, schema_version, row_count, checksum, now, producer_run_id, manifest_path),
            )
            payload = {
                "batch_id": uuidv7_str(batch_id),
                "dataset": dataset,
                "schema_version": schema_version,
                "row_count": row_count,
                "checksum": checksum,
                "producer_run_id": producer_run_id,
            }
            self._conn.execute(
                "INSERT OR IGNORE INTO outbox_events(event_id, aggregate_type, aggregate_id, event_type, "
                "schema_version, payload_json, created_at, idempotency_key) "
                "VALUES (?, 'ingest_batch', ?, 'ingest_batch.staged', 1, ?, ?, ?)",
                (
                    generate_uuidv7(),
                    uuidv7_str(batch_id),
                    json.dumps(payload, sort_keys=True),
                    now,
                    f"{uuidv7_str(batch_id)}:staged",
                ),
            )
        return self.get_ingest_batch(batch_id) or {}

    def set_ingest_batch_status(
        self,
        batch_id: bytes,
        *,
        status: str,
        snapshot_id: int | None = None,
        ingester_id: str | None = None,
        rejection_reason: str | None = None,
    ) -> None:
        if status not in {"staged", "validating", "committed", "rejected"}:
            raise ValueError(f"Invalid ingest-batch status: {status!r}")
        now = utc_now_us()
        batch_id_str = uuidv7_str(batch_id)
        with self._tx_immediate():
            row = self._conn.execute(
                "SELECT status FROM ingest_batches WHERE batch_id = ?", (batch_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown ingest batch: {batch_id_str}")
            if row["status"] == "committed" and status != "committed":
                return
            self._conn.execute(
                "UPDATE ingest_batches SET status = ?, ducklake_snapshot_id = COALESCE(?, ducklake_snapshot_id), "
                "committed_at = CASE WHEN ? = 'committed' THEN COALESCE(committed_at, ?) ELSE committed_at END, "
                "started_at = CASE WHEN ? = 'validating' THEN COALESCE(started_at, ?) ELSE started_at END, "
                "ingester_id = COALESCE(?, ingester_id), rejection_reason = COALESCE(?, rejection_reason) "
                "WHERE batch_id = ?",
                (
                    status, snapshot_id, status, now, status, now, ingester_id, rejection_reason, batch_id,
                ),
            )
            payload = {
                "batch_id": batch_id_str,
                "status": status,
                "snapshot_id": snapshot_id,
                "ingester_id": ingester_id,
                "rejection_reason": rejection_reason,
            }
            self._conn.execute(
                "INSERT OR IGNORE INTO outbox_events(event_id, aggregate_type, aggregate_id, event_type, "
                "schema_version, payload_json, created_at, idempotency_key) "
                "VALUES (?, 'ingest_batch', ?, ?, 1, ?, ?, ?)",
                (
                    generate_uuidv7(), batch_id_str, f"ingest_batch.{status}",
                    json.dumps(payload, sort_keys=True), now, f"{batch_id_str}:{status}",
                ),
            )

    def record_audit_run_event(
        self,
        run_id: bytes,
        *,
        stage: str | None,
        status: str,
        payload: dict[str, Any] | None = None,
    ) -> bytes:
        event_key = f"{uuidv7_str(run_id)}:{stage or 'run'}:{status}"
        encoded = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"))
        now = utc_now_us()
        with self._tx_immediate():
            existing = self._conn.execute(
                "SELECT event_id FROM audit_run_events WHERE idempotency_key = ?", (event_key,)
            ).fetchone()
            if existing is not None:
                return bytes(existing["event_id"])
            event_id = generate_uuidv7()
            self._conn.execute(
                "INSERT INTO audit_run_events(event_id, run_id, stage, status, idempotency_key, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (event_id, run_id, stage, status, event_key, encoded, now),
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO outbox_events(event_id, aggregate_type, aggregate_id, event_type, "
                "schema_version, payload_json, created_at, idempotency_key) VALUES (?, 'audit_run', ?, ?, 1, ?, ?, ?)",
                (generate_uuidv7(), uuidv7_str(run_id), f"audit_run.{status}", encoded, now, event_key),
            )
        return event_id

    def finish_audit_run(self, run_id: bytes, *, status: str, shard_blob_sha256: str | None = None) -> None:
        now = utc_now_us()
        with self._tx_immediate():
            self._conn.execute(
                "UPDATE audit_runs SET status = ?, shard_blob_sha256 = COALESCE(?, shard_blob_sha256), finished_at = ? WHERE run_id = ?",
                (status, shard_blob_sha256, now, run_id),
            )
        self.record_audit_run_event(run_id, stage=None, status=status)

    def append_label(
        self,
        *,
        subject_type: str,
        subject_id: str,
        label: str,
        actor_type: str = "system",
        actor_id: str = "wp-audit-harness",
        reason_code: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> bytes:
        eid = generate_uuidv7()
        now = utc_now_us()
        with self._tx_immediate():
            self._conn.execute(
                """
                INSERT INTO label_events(label_event_id, subject_type, subject_id, label, actor_type, actor_id, reason_code, created_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, subject_type, subject_id, label, actor_type, actor_id, reason_code, now, json.dumps(payload or {}, sort_keys=True)),
            )
        return eid

    def append_suppression(
        self,
        *,
        finding_fingerprint: bytes,
        action: str,
        scope: str,
        actor_id: str,
        expires_at: int | None = None,
    ) -> bytes:
        eid = generate_uuidv7()
        now = utc_now_us()
        with self._tx_immediate():
            self._conn.execute(
                """
                INSERT INTO suppression_events(suppression_event_id, finding_fingerprint, action, scope, expires_at, actor_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, finding_fingerprint, action, scope, expires_at, actor_id, now),
            )
        return eid

    def append_outbox(
        self,
        *,
        aggregate_type: str,
        aggregate_id: str,
        event_type: str,
        payload: dict[str, Any],
        schema_version: int = 1,
        idempotency_key: str | None = None,
    ) -> bytes:
        eid = generate_uuidv7()
        now = utc_now_us()
        with self._tx_immediate():
            if idempotency_key is not None:
                existing = self._conn.execute(
                    "SELECT event_id FROM outbox_events WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if existing is not None:
                    return bytes(existing["event_id"])
            self._conn.execute(
                """
                INSERT INTO outbox_events(event_id, aggregate_type, aggregate_id, event_type, schema_version, payload_json, created_at, idempotency_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    aggregate_type,
                    aggregate_id,
                    event_type,
                    schema_version,
                    json.dumps(payload, sort_keys=True),
                    now,
                    idempotency_key,
                ),
            )
        return eid

    def pending_outbox(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT event_id, aggregate_type, aggregate_id, event_type, payload_json, created_at FROM outbox_events WHERE published_at IS NULL ORDER BY created_at ASC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "event_id": uuidv7_str(bytes(r["event_id"])),
                "aggregate_type": r["aggregate_type"],
                "aggregate_id": r["aggregate_id"],
                "event_type": r["event_type"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]


class _ImmediateTx:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def __enter__(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE;")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is None:
            self._conn.execute("COMMIT;")
        else:
            self._conn.execute("ROLLBACK;")


# ---------------------------------------------------------------------------
# Graph Shard Finalization & Corpus Batch Staging (ADR Sections 6.2 & 6.3)
# ---------------------------------------------------------------------------


_VOLATILE_INDEX_METADATA_KEYS = frozenset(
    {
        "incremental_fingerprint_v2",
        "incremental_fingerprint_components_v2",
        "php_bridge_crash_counts_v1",
    }
)


def _sqlite_logical_sha256(
    db_path: Path, *, exclude_volatile_index_metadata: bool = False
) -> str:
    digest = hashlib.sha256()
    conn = sqlite3.connect(str(db_path))
    try:
        schema_rows = conn.execute(
            "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL "
            "AND name NOT LIKE 'sqlite_%' AND name != 'graph_fts' "
            "AND name NOT LIKE 'graph_fts_%' ORDER BY type, name"
        ).fetchall()
        for object_type, name, sql in schema_rows:
            digest.update(json.dumps([object_type, name, sql], separators=(",", ":")).encode("utf-8"))
            digest.update(b"\n")
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "AND name != 'graph_fts' AND name NOT LIKE 'graph_fts_%' ORDER BY name"
        ).fetchall()
        for (table_name,) in tables:
            quoted_table = '"' + str(table_name).replace('"', '""') + '"'
            columns = [row[1] for row in conn.execute(f"PRAGMA table_info({quoted_table})")]
            if not columns:
                continue
            order_by = ", ".join('"' + str(column).replace('"', '""') + '"' for column in columns)
            rows = conn.execute(f"SELECT * FROM {quoted_table} ORDER BY {order_by}")
            if (
                exclude_volatile_index_metadata
                and table_name == "index_metadata"
                and "key" in columns
            ):
                key_index = columns.index("key")
                rows = [
                    row for row in rows
                    if row[key_index] not in _VOLATILE_INDEX_METADATA_KEYS
                ]
            for row in rows:
                canonical_values = [
                    {"blob": value.hex()} if isinstance(value, bytes) else value
                    for value in row
                ]
                digest.update(json.dumps(canonical_values, sort_keys=True, separators=(",", ":")).encode("utf-8"))
                digest.update(b"\n")
        has_fts = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'graph_fts'"
        ).fetchone()
        if has_fts:
            for entity_id, entity_type, content in conn.execute(
                "SELECT entity_id, entity_type, content FROM graph_fts "
                "ORDER BY entity_id, entity_type, content"
            ):
                digest.update(
                    json.dumps([entity_id, entity_type, content], separators=(",", ":")).encode("utf-8")
                )
                digest.update(b"\n")
    finally:
        conn.close()
    return digest.hexdigest()


def finalize_graph_shard(
    active_db: Path,
    completed_dir: Path,
    *,
    run_id_str: str,
    blob_store: BlobStore | None = None,
    control_db: ControlDB | None = None,
    run_id_bytes: bytes | None = None,
    compress: bool = False,
    artifact_id: bytes | None = None,
    artifact_sha256: str | None = None,
    artifact_size_bytes: int | None = None,
    slug: str | None = None,
    version: str | None = None,
    run_status: str = "completed",
) -> dict[str, Any]:
    """Verify and immutably publish a run shard, reusing an identical prior publication."""
    if artifact_id is not None and artifact_sha256 is not None:
        if derive_artifact_id(artifact_sha256) != artifact_id:
            raise ValueError("Graph shard artifact ID does not match its SHA-256 checksum.")
    if artifact_size_bytes is not None and artifact_size_bytes < 0:
        raise ValueError("Graph shard artifact size cannot be negative.")
    active_db = Path(active_db).resolve()
    dest_dir = Path(completed_dir).resolve() / run_id_str
    dest_dir.mkdir(parents=True, exist_ok=True)
    clean_path = dest_dir / "graph.sqlite3"
    manifest_path = dest_dir / "shard-manifest.json"
    temp_clean = dest_dir / f".graph-{uuid.uuid4().hex}.tmp.sqlite3"
    conn = sqlite3.connect(str(active_db))
    try:
        ic = conn.execute("PRAGMA integrity_check;").fetchone()
        if not ic or ic[0] != "ok":
            raise RuntimeError(f"Shard integrity check failed: {ic}")
        fk = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk:
            raise RuntimeError(f"Shard foreign key check failed: {fk[:3]}")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        conn.execute("VACUUM INTO ?", (str(temp_clean),))
    except BaseException:
        temp_clean.unlink(missing_ok=True)
        raise
    finally:
        conn.close()

    uncompressed_sha = hashlib.sha256(temp_clean.read_bytes()).hexdigest()
    reused_existing_graph = False
    if clean_path.exists():
        existing_sha = hashlib.sha256(clean_path.read_bytes()).hexdigest()
        if existing_sha != uncompressed_sha:
            if _sqlite_logical_sha256(
                clean_path, exclude_volatile_index_metadata=True
            ) != _sqlite_logical_sha256(
                temp_clean, exclude_volatile_index_metadata=True
            ):
                temp_clean.unlink(missing_ok=True)
                raise RuntimeError(f"Immutable graph shard conflict for run {run_id_str}.")
            uncompressed_sha = existing_sha
            reused_existing_graph = True
        temp_clean.unlink(missing_ok=True)
    else:
        os.replace(temp_clean, clean_path)

    compression = "gzip" if compress else "none"
    blob_target = clean_path
    if compress:
        blob_target = dest_dir / "graph.sqlite3.gz"
        compressed = gzip.compress(clean_path.read_bytes(), compresslevel=9, mtime=0)
        if blob_target.exists():
            if not reused_existing_graph and hashlib.sha256(blob_target.read_bytes()).digest() != hashlib.sha256(compressed).digest():
                raise RuntimeError(f"Immutable compressed graph shard conflict for run {run_id_str}.")
        else:
            temp_gzip = dest_dir / f".graph-{uuid.uuid4().hex}.tmp.gz"
            temp_gzip.write_bytes(compressed)
            os.replace(temp_gzip, blob_target)

    receipt: BlobReceipt | None = None
    if blob_store is not None:
        role = "graph_shard_sqlite_gz" if compress else "graph_shard_sqlite"
        receipt = blob_store.put_file(
            blob_target,
            role=role,
            media_type="application/x-sqlite3",
            compression=compression,
        )
    stored_sha = receipt.sha256 if receipt is not None else hashlib.sha256(blob_target.read_bytes()).hexdigest()
    result: dict[str, Any] = {
        "run_id": run_id_str,
        "clean_path": str(clean_path),
        "manifest_path": str(manifest_path),
        "compressed_path": str(blob_target) if compress else None,
        "uncompressed_sha256": uncompressed_sha,
        "stored_sha256": stored_sha,
        "compression": compression,
        "size_bytes": clean_path.stat().st_size,
        "run_status": run_status,
        "idempotent": manifest_path.exists(),
    }
    if receipt is not None:
        result["blob_key"] = receipt.storage_key

    manifest = {
        "schema_version": 1,
        "run_id": run_id_str,
        "artifact_id": artifact_id.hex() if artifact_id is not None else None,
        "artifact_sha256": artifact_sha256,
        "artifact_size_bytes": artifact_size_bytes,
        "slug": normalize_slug(slug) if slug else None,
        "version": version,
        "run_status": run_status,
        "graph_sha256": uncompressed_sha,
        "stored_sha256": stored_sha,
        "size_bytes": clean_path.stat().st_size,
        "compression": compression,
        "blob_key": receipt.storage_key if receipt is not None else None,
    }
    encoded_manifest = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    write_manifest = True
    if manifest_path.exists():
        previous_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if previous_manifest == manifest:
            write_manifest = False
        elif not (
            previous_manifest.get("run_status") == "incomplete"
            and manifest.get("run_status") == "completed"
            and {key: value for key, value in previous_manifest.items() if key != "run_status"}
            == {key: value for key, value in manifest.items() if key != "run_status"}
        ):
            raise RuntimeError(f"Immutable graph shard manifest conflict for run {run_id_str}.")
    if write_manifest:
        temp_manifest = dest_dir / f".shard-manifest-{uuid.uuid4().hex}.tmp"
        with temp_manifest.open("wb") as stream:
            stream.write(encoded_manifest)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_manifest, manifest_path)

    if receipt is not None and control_db is not None:
        control_db.register_blob(receipt, owner_type="audit_run", owner_id=run_id_str)
        control_db.append_outbox(
            aggregate_type="audit_run",
            aggregate_id=run_id_str,
            event_type="shard.finalized",
            payload={"shard_blob_sha256": receipt.sha256, "uncompressed_sha256": uncompressed_sha},
            idempotency_key=f"{run_id_str}:shard.finalized:{receipt.sha256}",
        )
    result["manifest"] = manifest
    return result


def rehydrate_graph_shard(
    blob_store: BlobStore,
    *,
    stored_sha256: str,
    manifest_path: Path | str,
    destination: Path | str,
) -> dict[str, Any]:
    """Restore a shard blob only when its manifest, checksum, and SQLite integrity agree."""
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise ValueError(f"Unsupported graph shard manifest version: {manifest.get('schema_version')!r}")
    if str(manifest.get("stored_sha256")) != stored_sha256:
        raise ValueError("Shard manifest does not match the requested blob checksum.")
    if not blob_store.verify_blob(stored_sha256):
        raise ValueError(f"Graph shard blob failed checksum verification: {stored_sha256}")
    source = blob_store.path_for(stored_sha256)
    destination = Path(destination).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        if manifest.get("compression") == "gzip":
            with gzip.open(source, "rb") as input_stream, temp_path.open("wb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream)
        elif manifest.get("compression") == "none":
            shutil.copyfile(source, temp_path)
        else:
            raise ValueError(f"Unsupported graph shard compression: {manifest.get('compression')!r}")
        restored_sha = hashlib.sha256(temp_path.read_bytes()).hexdigest()
        if restored_sha != manifest.get("graph_sha256"):
            raise ValueError("Rehydrated graph shard does not match the manifest checksum.")
        if int(manifest.get("size_bytes", -1)) != temp_path.stat().st_size:
            raise ValueError("Rehydrated graph shard size does not match the manifest.")
        conn = sqlite3.connect(str(temp_path))
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()
            foreign_keys = conn.execute("PRAGMA foreign_key_check").fetchall()
            if not integrity or integrity[0] != "ok" or foreign_keys:
                raise ValueError("Rehydrated graph shard failed SQLite integrity checks.")
        finally:
            conn.close()
        if destination.exists():
            existing_sha = hashlib.sha256(destination.read_bytes()).hexdigest()
            if existing_sha != restored_sha:
                raise FileExistsError(f"Refusing to overwrite a different shard at {destination}")
            temp_path.unlink(missing_ok=True)
        else:
            os.replace(temp_path, destination)
        return {
            "path": str(destination),
            "sha256": restored_sha,
            "size_bytes": destination.stat().st_size,
            "verified": True,
        }
    finally:
        temp_path.unlink(missing_ok=True)


def write_staging_batch(
    staging_root: Path,
    dataset: str,
    rows: Iterable[dict[str, Any]],
    *,
    schema_version: str = "1.0.0",
    producer_run_id: str | None = None,
    batch_id: str | None = None,
    require_parquet: bool = False,
) -> dict[str, Any]:
    """Write an immutable corpus batch with checksummed files and a manifest."""
    if not dataset or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in dataset.lower()):
        raise ValueError(f"Invalid corpus dataset name: {dataset!r}")
    dataset = dataset.lower()
    batch_id = str(uuid.UUID(batch_id)) if batch_id is not None else uuidv7_str()
    batches_root = Path(staging_root).resolve() / "parquet" / dataset
    batches_root.mkdir(parents=True, exist_ok=True)
    batch_dir = batches_root / batch_id
    temp_dir = batches_root / f".{batch_id}.{uuid.uuid4().hex}.partial"
    temp_dir.mkdir()
    row_list = list(rows)

    data_file = temp_dir / "part-00000.jsonl"
    fmt = "jsonl"
    try:
        import pyarrow as pa  # type: ignore[import-not-found]
        import pyarrow.parquet as pq  # type: ignore[import-not-found]

        if row_list:
            data_file = temp_dir / "part-00000.parquet"
            pq.write_table(pa.Table.from_pylist(row_list), data_file, compression="zstd")
            fmt = "parquet"
    except ImportError:
        if require_parquet:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise RuntimeError("Parquet staging requires PyArrow; install the 'lakehouse' optional extra.")

    if fmt == "jsonl":
        try:
            with data_file.open("w", encoding="utf-8") as fh:
                for row in row_list:
                    fh.write(json.dumps(_json_safe(row), sort_keys=True, separators=(",", ":")) + "\n")
        except BaseException:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise

    checksum = hashlib.sha256(data_file.read_bytes()).hexdigest()
    files = [{"name": data_file.name, "sha256": checksum, "size_bytes": data_file.stat().st_size}]
    producer_run_ids = [producer_run_id] if producer_run_id else []
    manifest = {
        "batch_id": batch_id,
        "dataset": dataset,
        "schema_version": schema_version,
        "format": fmt,
        "staging_only": fmt != "parquet",
        "row_count": len(row_list),
        "columns": sorted({str(key) for row in row_list for key in row}),
        "files": files,
        "checksum": checksum,
        "producer_run_id": producer_run_id,
        "producer_run_ids": producer_run_ids,
        "created_at": utc_now_iso(),
    }
    manifest_path = temp_dir / "batch-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if batch_dir.exists():
        existing_path = batch_dir / "batch-manifest.json"
        existing = json.loads(existing_path.read_text(encoding="utf-8")) if existing_path.is_file() else None
        comparable_keys = ("batch_id", "dataset", "schema_version", "row_count", "checksum", "producer_run_ids")
        if existing is None or any(existing.get(key) != manifest.get(key) for key in comparable_keys):
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise FileExistsError(f"Batch ID already exists with different content: {batch_id}")
        shutil.rmtree(temp_dir, ignore_errors=True)
    else:
        os.replace(temp_dir, batch_dir)
    data_file = batch_dir / data_file.name
    manifest_path = batch_dir / "batch-manifest.json"
    return {**manifest, "batch_dir": str(batch_dir), "manifest_path": str(manifest_path)}


def _json_safe(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"$bytes": bytes(value).hex()}
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


__all__ = [
    "BlobReceipt",
    "BlobStore",
    "ControlDB",
    "DEFAULT_WPHARNESS_HOME",
    "SCHEMA_VERSION",
    "WPHarnessLayout",
    "derive_artifact_id",
    "derive_entrypoint_id",
    "derive_file_id",
    "derive_finding_fingerprint",
    "derive_finding_occurrence_id",
    "derive_idempotency_key",
    "derive_pattern_fingerprint",
    "derive_plugin_version_key",
    "derive_symbol_id",
    "domain_hash",
    "domain_hash_hex",
    "finalize_graph_shard",
    "format_display_id",
    "generate_uuidv7",
    "init_wpharness_home",
    "normalize_php_symbol",
    "normalize_rel_path",
    "normalize_slug",
    "utc_now_iso",
    "utc_now_us",
    "uuidv7_str",
    "write_staging_batch",
]
