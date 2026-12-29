"""Append-only intake history for plugin artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import Cog1Error

LEDGER_SCHEMA_VERSION = "1.0.0"


def tree_sha256(root: Path) -> str:
    """Hash a directory's file paths and bytes deterministically."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        if path.is_symlink():
            raise Cog1Error(f"Symlink rejected while hashing artifact: {path}", code="ERR_UNSAFE_ARCHIVE")
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix().encode("utf-8")
        size = path.stat().st_size
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(size.to_bytes(8, "big"))
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    return digest.hexdigest()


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