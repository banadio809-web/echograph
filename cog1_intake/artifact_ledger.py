"""Append-only intake history for plugin artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import Cog1Error

LEDGER_SCHEMA_VERSION = "1.0.0"
HEAD_BYTES = 65536


@dataclass(frozen=True)
class FileRecord:
    rel_path: str
    size: int
    sha256: str
    head_bytes: bytes = b""


@dataclass(frozen=True)
class TreeScan:
    records: tuple[FileRecord, ...] = ()
    symlink_warnings: tuple[str, ...] = ()
    dirs: tuple[str, ...] = ()
    total_size: int = 0
    tree_sha256: str = ""

    @property
    def by_rel(self) -> dict[str, FileRecord]:
        return {r.rel_path: r for r in self.records}


def scan_tree(root: Path, *, strict: bool = False) -> TreeScan:
    """Single discovery+hash pass: one open per file, streamed once.

    Per file (in tree_sha256's sorted-by-rel order) chunks feed both the
    per-file SHA-256 and the tree digest with the historical framing
    (8-byte len(rel) || rel || 8-byte size || raw bytes), so the tree
    digest stays byte-identical to the previous implementation. The
    first HEAD_BYTES are retained as head_bytes for header/vendor scans.

    Symlinks: strict=True (tree_sha256 path) raises ERR_UNSAFE_ARCHIVE;
    strict=False (intake) records skip warnings like noise_filter does.
    """
    records: list[FileRecord] = []
    warnings: list[str] = []
    dirs: list[str] = []
    total = 0
    tree = hashlib.sha256()
    root = Path(root)
    if root.is_dir():
        paths = sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix())
        for path in paths:
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                if strict:
                    raise Cog1Error(f"Symlink rejected while hashing artifact: {path}", code="ERR_UNSAFE_ARCHIVE")
                warnings.append(f"Skipped symlink {'directory' if path.is_dir() else 'file'}: {rel}")
                continue
            if path.is_dir():
                dirs.append(rel)
                continue
            if not path.is_file():
                continue
            relative = rel.encode("utf-8")
            size = path.stat().st_size
            tree.update(len(relative).to_bytes(8, "big"))
            tree.update(relative)
            tree.update(size.to_bytes(8, "big"))
            digest = hashlib.sha256()
            head = bytearray()
            with path.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
                    tree.update(chunk)
                    if len(head) < HEAD_BYTES:
                        head.extend(chunk[: HEAD_BYTES - len(head)])
            total += size
            records.append(FileRecord(rel, size, digest.hexdigest(), bytes(head)))
    return TreeScan(tuple(records), tuple(warnings), tuple(dirs), total, tree.hexdigest())


def tree_sha256(root: Path) -> str:
    """Hash a directory's file paths and bytes deterministically."""
    return scan_tree(Path(root), strict=True).tree_sha256


def tree_sha256_and_size(root: Path) -> tuple[str, int]:
    """Single-pass tree hash + total byte size (same pass as scan_tree)."""
    scan = scan_tree(Path(root), strict=True)
    return scan.tree_sha256, scan.total_size

def _read_events(ledger_path: Path) -> list[dict[str, Any]]:
    if not ledger_path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line_number, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise Cog1Error(
                f"Invalid intake ledger JSON on line {line_number}: {exc}",
                code="ERR_LEDGER_CORRUPT",
            ) from exc
        if not isinstance(event, dict) or event.get("schema_version") != LEDGER_SCHEMA_VERSION:
            raise Cog1Error(
                f"Unsupported intake ledger event on line {line_number}",
                code="ERR_LEDGER_CORRUPT",
            )
        events.append(event)
    return events


def read_intake_events(ledger_path: Path) -> list[dict[str, Any]]:
    """Return all validated intake events in append order."""
    return _read_events(ledger_path)


def plugin_intake_history(ledger_path: Path, slug: str) -> list[dict[str, Any]]:
    """Return the ordered intake history for one normalized plugin slug."""
    target = slug.strip().lower()
    return [event for event in _read_events(ledger_path) if event.get("slug") == target]


def intake_summary(ledger_path: Path) -> dict[str, Any]:
    """Summarize dispositions and distinct artifacts in the intake ledger."""
    events = _read_events(ledger_path)
    dispositions: dict[str, int] = {}
    slugs: set[str] = set()
    reuploads: list[dict[str, Any]] = []
    for event in events:
        disposition = str(event.get("disposition") or "unknown")
        dispositions[disposition] = dispositions.get(disposition, 0) + 1
        if event.get("slug"):
            slugs.add(str(event["slug"]))
        if disposition == "same_version_reupload":
            reuploads.append(event)
    return {
        "event_count": len(events),
        "slug_count": len(slugs),
        "dispositions": dispositions,
        "same_version_reuploads": reuploads,
    }


def append_intake_event(
    ledger_path: Path,
    *,
    run_id: str,
    slug: str,
    version: str,
    last_updated: str | None,
    source_url: str | None,
    zip_sha256: str | None,
    content_sha256: str,
    source_kind: str,
) -> dict[str, Any]:
    """Classify an intake observation and append it without rewriting prior events."""
    events = _read_events(ledger_path)
    previous = next((event for event in reversed(events) if event.get("slug") == slug), None)

    if previous is None:
        disposition = "new"
    elif previous.get("observed_version") != version:
        disposition = "version_bump"
    elif previous.get("content_sha256") == content_sha256:
        if previous.get("last_updated") != last_updated:
            disposition = "metadata_only"
        else:
            disposition = "unchanged"
    else:
        disposition = "same_version_reupload"

    event = {
        "event_id": str(uuid.uuid4()),
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "slug": slug,
        "observed_version": version,
        "last_updated": last_updated,
        "source_url": source_url,
        "zip_sha256": zip_sha256,
        "content_sha256": content_sha256,
        "source_kind": source_kind,
        "disposition": disposition,
        "prev_zip_sha256": previous.get("zip_sha256") if previous else None,
        "run_id": run_id,
        "schema_version": LEDGER_SCHEMA_VERSION,
    }

    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
    descriptor = os.open(ledger_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "a", encoding="utf-8", newline="") as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    return event