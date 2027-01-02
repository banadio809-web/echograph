"""Corpus lifecycle & stable identity (§11) + data coherence (§12.5).

Fetcher state is the canonical record of what was fetched/scanned; candidate
identity derives from the root-cause spine (slug, component fingerprint,
entrypoint, missing-guard site, sink class) — NOT run directory, bookmark
order, or line number (line numbers drift on update).
"""
from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .decision import component_fingerprint, group_key, _get, _slugify


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stable_candidate_id(finding: Any) -> str:
    """Idempotent across scanner reruns and rule changes (§11.4)."""
    entry, guard, comp, sink = group_key(finding)
    slug = _slugify(str(_get(finding, "plugin_slug", "unknown") or "unknown"))
    raw = "|".join((slug, entry, guard, component_fingerprint(finding), sink))
    return "cand_" + hashlib.sha256(raw.encode()).hexdigest()[:20]


@dataclass
class FetcherRecord:
    slug: str
    version: str = ""
    sha256: str = ""
    active_installs: int | None = None
    last_updated: str = ""
    fetched_at: str = ""
    scan_state: str = "discovered"     # discovered|fetched|scanned|killed|failed|quarantined
    failure_kind: str = ""             # taxonomy §10.3

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def changed_vs(self) -> str:
        return f"{self.version}|{self.sha256}"


class FetcherStore:
    """SQLite canonical store: slug -> FetcherRecord (schema_version 1)."""

    SCHEMA_VERSION = 1

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fetcher(
              slug TEXT PRIMARY KEY, version TEXT NOT NULL DEFAULT '',
              sha256 TEXT NOT NULL DEFAULT '', active_installs INTEGER,
              last_updated TEXT NOT NULL DEFAULT '', fetched_at TEXT NOT NULL DEFAULT '',
              scan_state TEXT NOT NULL DEFAULT 'discovered', failure_kind TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT OR IGNORE INTO meta VALUES('schema_version','1');
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self): return self
    def __exit__(self, *_: object) -> None: self.close()

    def upsert(self, rec: FetcherRecord) -> None:
        self._conn.execute(
            """INSERT INTO fetcher VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(slug) DO UPDATE SET version=excluded.version,
                 sha256=excluded.sha256, active_installs=excluded.active_installs,
                 last_updated=excluded.last_updated, fetched_at=excluded.fetched_at,
                 scan_state=excluded.scan_state, failure_kind=excluded.failure_kind""",
            (rec.slug, rec.version, rec.sha256, rec.active_installs, rec.last_updated,
             rec.fetched_at or _now(), rec.scan_state, rec.failure_kind))
        self._conn.commit()

    def get(self, slug: str) -> FetcherRecord | None:
        row = self._conn.execute("SELECT * FROM fetcher WHERE slug=?", (slug,)).fetchone()
        return FetcherRecord(**dict(row)) if row else None

    def all_slugs(self) -> set[str]:
        return {r[0] for r in self._conn.execute("SELECT slug FROM fetcher")}

    def needs_scan(self, slug: str, version: str, sha256: str) -> bool:
        """Requeue only what changed (§11.2)."""
        cur = self.get(slug)
        if cur is None:
            return True
        if cur.scan_state in {"killed", "failed"}:
            return True
        return (cur.version, cur.sha256) != (version, sha256)

    def expire_stale(self, slug: str, current_version: str) -> bool:
        """Mark scanned record superseded when the plugin moved on (§11.2/11.3)."""
        cur = self.get(slug)
        if cur and cur.version and current_version and cur.version != current_version:
            self._conn.execute(
                "UPDATE fetcher SET scan_state='stale' WHERE slug=?", (slug,))
            self._conn.commit()
            return True
        return False


def reconcile_denominators(candidate_slugs: set[str], schedule_slugs: set[str]) -> dict[str, Any]:
    """§11.5: a 632-vs-648 gap must be a queryable diff, not a surprise."""
    return {
        "only_in_candidates": sorted(candidate_slugs - schedule_slugs),
        "only_in_schedule": sorted(schedule_slugs - candidate_slugs),
        "candidate_count": len(candidate_slugs),
        "schedule_count": len(schedule_slugs),
        "reconciled": candidate_slugs == schedule_slugs,
    }


def version_range(record: FetcherRecord, fixed_in: str = "") -> dict[str, str]:
    """Introduced/fixed bounds for a group at submission time (§11.3)."""
    return {"introduced": record.version, "fixed_in": fixed_in,
            "current_at_scan": record.version, "last_updated": record.last_updated}


def is_current(record: FetcherRecord, live_version: str) -> bool:
    return bool(record.version and live_version and record.version == live_version)


# --- §12.5 canonical example records (contract discipline) -----------------

def example_records() -> dict[str, Any]:
    return {
        "candidate": {"candidate_id": "cand_" + "0" * 20, "group_id": "grp_" + "0" * 16,
                      "slug": "demo", "schema_version": 1},
        "obligation": {"recipe_id": "rcp_" + "0" * 16, "oracle": "state",
                       "needs": ["canary_before", "unauthorised_replay"]},
        "joiner": {"label": "exposure_only", "never_confirms": True},
        "label": {"triage": "gated_by_capability", "outcome": "out_of_scope"},
        "verified_violation": {"verdict": "CONFIRMED", "requires": ["positive", "negative"]},
    }


def lineage(scanner: str = "", rules: str = "", wp: str = "", php: str = "", lab: str = "") -> dict[str, str]:
    """Per-receipt lineage stamps (§12.5)."""
    return {"scanner": scanner, "rules": rules, "wordpress": wp, "php": php, "lab": lab,
            "schema_version": FetcherStore.SCHEMA_VERSION if False else 1}

def _parse_version(v):
    parts=[]
    for tok in str(v or "").strip().split("."):
        num=""
        for ch in tok:
            if ch.isdigit():
                num+=ch
            else:
                break
        parts.append(int(num) if num else 0)
    return parts or [0]

def compare_versions(a,b):
    pa,pb=_parse_version(a),_parse_version(b)
    n=max(len(pa),len(pb))
    pa+=[0]*(n-len(pa))
    pb+=[0]*(n-len(pb))
    return (pa>pb)-(pa<pb)

def version_in_range(version, introduced=None, fixed=None):
    if not str(version or "").strip():
        return False
    if introduced and compare_versions(version, introduced) < 0:
        return False
    if fixed and compare_versions(version, fixed) >= 0:
        return False
    return True