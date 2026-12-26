"""Dedupe source interfaces for Cog 5 real triage (offline-safe, fail-closed).

Three read-only sources, each behind a small protocol so tests and
callers inject caches/fetchers instead of touching the network:

- Wordfence Intelligence feed **cache** (a previously downloaded feed
  snapshot on disk; this module never downloads it).
- OSV advisories (cache file or injected fetcher).
- GitHub issues/PRs (cache file or injected search callable) --
  upstream public issues count as duplicates, not just advisories.

Fail-closed contract: a source that is missing, stale, corrupt, or
unconfigured reports ``UNKNOWN`` -- never ``CLEAR``.  The aggregate is
``DUPLICATE`` if any source hits, else ``UNKNOWN`` if any source is
unknown, else ``CLEAR`` only when every configured source actually
checked fresh data and found nothing.  An explicitly present, fresh,
empty cache is a real check and can clear; an absent cache cannot.

Cache file format (all sources)::

    {"fetched_at": "<ISO-8601 UTC>", "entries": [ {...}, ... ]}

A bare JSON list is accepted as entries but has no fetch timestamp,
so it is treated as stale/unknown unless ``allow_undated=True`` is
passed explicitly (fixture use in tests).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

DEFAULT_MAX_AGE_HOURS = 24.0 * 7  # one week, matching mVDP cache TTL


@dataclass(frozen=True)
class DedupeQuery:
    slug: str
    version: str = ""
    vuln_class: str = ""
    keywords: tuple[str, ...] = ()
    file_path: str = ""


@dataclass(frozen=True)
class DedupeHit:
    source: str
    reference_id: str
    title: str
    url: str = ""
    kind: str = "public_issue"  # public_issue | incomplete_patch_tail

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "reference_id": self.reference_id,
            "title": self.title,
            "url": self.url,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class SourceResult:
    source: str
    status: str  # CLEAR | DUPLICATE | UNKNOWN
    hits: tuple[DedupeHit, ...] = ()
    detail: str = ""
    cache_age_hours: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status": self.status,
            "hits": [h.to_dict() for h in self.hits],
            "detail": self.detail,
            "cache_age_hours": self.cache_age_hours,
        }


@dataclass(frozen=True)
class DedupeVerdict:
    status: str  # CLEAR | DUPLICATE | UNKNOWN
    stamp: str  # "" | "DO-NOT-SUBMIT"
    sources: tuple[SourceResult, ...] = ()
    checked_at: str = ""

    @property
    def hits(self) -> tuple[DedupeHit, ...]:
        return tuple(h for s in self.sources for h in s.hits)

    @property
    def blocks_packet(self) -> bool:
        return self.status != "CLEAR"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "stamp": self.stamp,
            "sources": [s.to_dict() for s in self.sources],
            "checked_at": self.checked_at,
        }


class DedupeSource(Protocol):
    source_name: str

    def check(self, query: DedupeQuery) -> SourceResult:
        """Read-only duplicate check; UNKNOWN on any inability to check."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class _CacheLoad:
    entries: list[dict[str, Any]] | None
    age_hours: float | None
    error: str = ""


def load_cache(
    cache_path: Path | str | None,
    *,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: datetime | None = None,
    allow_undated: bool = False,
) -> _CacheLoad:
    """Load a dedupe cache fail-closed: missing/stale/corrupt -> error."""
    if cache_path is None:
        return _CacheLoad(None, None, "no cache configured (offline check impossible)")
    path = Path(cache_path)
    if not path.is_file():
        return _CacheLoad(None, None, f"cache missing: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return _CacheLoad(None, None, f"cache corrupt: {exc}")
    if isinstance(raw, list):
        entries, fetched = raw, None
    elif isinstance(raw, dict):
        entries = raw.get("entries", raw.get("vulns", raw.get("items")))
        fetched = _parse_ts(raw.get("fetched_at") or raw.get("updated_at"))
        if entries is None and all(isinstance(v, dict) for v in raw.values()):
            entries = list(raw.values())  # WF feed shape: id -> advisory
    else:
        return _CacheLoad(None, None, "cache root is not a list/object")
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return _CacheLoad(None, None, "cache entries are not a list of objects")
    if fetched is None:
        if allow_undated:
            return _CacheLoad(entries, None, "")
        return _CacheLoad(None, None, "cache has no fetched_at timestamp; freshness unproven")
    age = ((now or _utc_now()) - fetched).total_seconds() / 3600.0
    if age < -1.0:
        return _CacheLoad(None, age, "cache fetched_at is in the future; untrusted")
    if age > max_age_hours:
        return _CacheLoad(
            None, age,
            f"cache stale: {age:.1f}h old (> {max_age_hours:.0f}h TTL)",
        )
    return _CacheLoad(entries, age, "")


def _is_tail(text: str) -> bool:
    low = text.lower()
    return "incomplete" in low or "bypass" in low or "regression" in low


def _slug_matches(query: DedupeQuery, entry: dict[str, Any]) -> bool:
    slug = query.slug.strip().lower()
    if not slug:
        return False
    for key in ("slug", "package", "name"):
        val = entry.get(key)
        if isinstance(val, str) and val.strip().lower() == slug:
            return True
        if isinstance(val, dict) and str(val.get("name", "")).strip().lower() == slug:
            return True
    for sw in entry.get("software") or []:
        if isinstance(sw, dict) and str(sw.get("slug", "")).strip().lower() == slug:
            return True
    for aff in entry.get("affected") or []:
        if isinstance(aff, dict):
            pkg = aff.get("package") or {}
            if isinstance(pkg, dict) and str(pkg.get("name", "")).strip().lower() == slug:
                return True
    return slug in json.dumps(entry).lower()


def _class_overlaps(query: DedupeQuery, text: str) -> bool:
    """True when the entry plausibly describes the same root cause class."""
    low = text.lower()
    needles = [query.vuln_class, *query.keywords]
    if query.file_path:
        needles.append(Path(query.file_path).name)
    needles = [n.strip().lower().replace("_", " ") for n in needles if n and n.strip()]
    if not needles:
        return True  # slug-only query: any same-slug advisory blocks
    return any(n in low or n.replace(" ", "_") in low or n.replace(" ", "") in low.replace(" ", "")
               for n in needles)


class _CacheSource:
    source_name = "cache"

    def __init__(
        self,
        cache_path: Path | str | None = None,
        *,
        entries: list[dict[str, Any]] | None = None,
        max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
        now: datetime | None = None,
        allow_undated: bool = False,
    ) -> None:
        self.cache_path = cache_path
        # entries=[] is an explicit fresh empty check; None = not provided.
        self.entries = entries
        self.max_age_hours = max_age_hours
        self.now = now
        self.allow_undated = allow_undated

    def _load(self) -> _CacheLoad:
        if self.entries is not None:
            return _CacheLoad(list(self.entries), 0.0, "")
        return load_cache(
            self.cache_path, max_age_hours=self.max_age_hours,
            now=self.now, allow_undated=self.allow_undated,
        )

    def _match(self, query: DedupeQuery, entries: list[dict[str, Any]]) -> list[DedupeHit]:
        """Default fuzzy match across cached entries."""
        hits = []
        for entry in entries:
            if not _slug_matches(query, entry):
                continue
            title = str(entry.get("title", "") or entry.get("summary", ""))
            text = f"{title} {entry.get('description', '')} {entry.get('details', '')} {entry.get('body', '')}"
            if not _class_overlaps(query, text):
                continue
            hits.append(DedupeHit(
                self.source_name,
                str(entry.get("id") or entry.get("cve") or entry.get("number") or "UNKNOWN"),
                title or f"Potential duplicate for {query.slug}",
                str(entry.get("url") or entry.get("reference") or entry.get("html_url") or ""),
                "incomplete_patch_tail" if _is_tail(text) else "public_issue",
            ))
        return hits

    def check(self, query: DedupeQuery) -> SourceResult:
        loaded = self._load()
        if loaded.entries is None:
            return SourceResult(self.source_name, "UNKNOWN", (), loaded.error, loaded.age_hours)
        hits = self._match(query, loaded.entries)
        return SourceResult(
            self.source_name,
            "DUPLICATE" if hits else "CLEAR",
            tuple(hits),
            f"checked {len(loaded.entries)} cached entries",
            loaded.age_hours,
        )


class WordfenceFeedCacheSource(_CacheSource):
    """Wordfence Intelligence feed snapshot from a local cache file only."""

    source_name = "wordfence_feed_cache"

    def _match(self, query: DedupeQuery, entries: list[dict[str, Any]]) -> list[DedupeHit]:
        hits = []
        for item in entries:
            if not _slug_matches(query, item):
                continue
            title = str(item.get("title", ""))
            text = f"{title} {item.get('description', '')}"
            if not _class_overlaps(query, text) and not item.get("exact_match"):
                continue
            hits.append(DedupeHit(
                self.source_name,
                str(item.get("id") or item.get("cve") or "WF-UNKNOWN"),
                title or f"Wordfence advisory for {query.slug}",
                str(item.get("reference") or item.get("url") or ""),
                "incomplete_patch_tail" if _is_tail(text) else "public_issue",
            ))
        return hits


class OSVSource(_CacheSource):
    """OSV advisories from cache, or an injected read-only fetcher.

    The fetcher (if given) is called with the query and must return a
    list of advisory dicts; any exception or non-list -> UNKNOWN.
    Unversioned/GIT-range advisories are matched deliberately: an
    exact-version query misses incomplete-patch tails.
    """

    source_name = "osv"

    def __init__(self, *args: Any, fetcher: Callable[[DedupeQuery], Any] | None = None, **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.fetcher = fetcher

    def check(self, query: DedupeQuery) -> SourceResult:
        if self.fetcher is not None and self.entries is None and self.cache_path is None:
            try:
                entries = self.fetcher(query)
            except Exception as exc:  # fail-closed, never CLEAR on error
                return SourceResult(self.source_name, "UNKNOWN", (), f"OSV fetch failed: {exc}")
            if not isinstance(entries, list):
                return SourceResult(self.source_name, "UNKNOWN", (), "OSV fetch returned non-list")
            hits = self._match(query, [e for e in entries if isinstance(e, dict)])
            return SourceResult(
                self.source_name, "DUPLICATE" if hits else "CLEAR",
                tuple(hits), f"checked {len(entries)} fetched advisories", 0.0,
            )
        return super().check(query)

    def _match(self, query: DedupeQuery, entries: list[dict[str, Any]]) -> list[DedupeHit]:
        hits = []
        for adv in entries:
            if not _slug_matches(query, adv):
                continue
            summary = str(adv.get("summary") or adv.get("title") or "")
            has_git = any(
                str(r.get("type", "")).upper() == "GIT"
                for a in (adv.get("affected") or []) if isinstance(a, dict)
                for r in (a.get("ranges") or []) if isinstance(r, dict)
            )
            if not _class_overlaps(query, f"{summary} {adv.get('details', '')}") and not has_git:
                continue
            tail = has_git or bool(adv.get("incomplete_patch_tail")) or _is_tail(summary)
            hits.append(DedupeHit(
                self.source_name,
                str(adv.get("id", "OSV-UNKNOWN")),
                summary or f"OSV advisory for {query.slug}",
                str(adv.get("url") or f"https://osv.dev/vulnerability/{adv.get('id', '')}"),
                "incomplete_patch_tail" if tail else "public_issue",
            ))
        return hits


class GitHubIssuesSource(_CacheSource):
    """GitHub issues/PRs from cache, or an injected read-only search.

    Upstream public issues are duplicates even when no advisory exists
    yet (the mammoth/quill lesson); sink-specific keywords must overlap
    so a same-repo unrelated issue does not block.
    """

    source_name = "github_issues"

    def __init__(self, *args: Any, searcher: Callable[[DedupeQuery], Any] | None = None, **kw: Any) -> None:
        super().__init__(*args, **kw)
        self.searcher = searcher

    def check(self, query: DedupeQuery) -> SourceResult:
        if self.searcher is not None and self.entries is None and self.cache_path is None:
            try:
                entries = self.searcher(query)
            except Exception as exc:
                return SourceResult(self.source_name, "UNKNOWN", (), f"GitHub search failed: {exc}")
            if not isinstance(entries, list):
                return SourceResult(self.source_name, "UNKNOWN", (), "GitHub search returned non-list")
            hits = self._match(query, [e for e in entries if isinstance(e, dict)])
            return SourceResult(
                self.source_name, "DUPLICATE" if hits else "CLEAR",
                tuple(hits), f"checked {len(entries)} fetched issues/PRs", 0.0,
            )
        return super().check(query)

    def _match(self, query: DedupeQuery, entries: list[dict[str, Any]]) -> list[DedupeHit]:
        hits = []
        for item in entries:
            title = str(item.get("title", ""))
            text = f"{title} {item.get('body', '')}"
            if query.slug and query.slug.lower() not in text.lower() and not _slug_matches(query, item):
                # Repo-scoped caches may omit the slug; keyword overlap decides.
                if not _class_overlaps(query, text):
                    continue
            elif not _class_overlaps(query, text):
                continue
            hits.append(DedupeHit(
                self.source_name,
                str(item.get("number") or item.get("id") or "GH-ITEM"),
                title,
                str(item.get("html_url") or item.get("url") or ""),
                "incomplete_patch_tail" if _is_tail(text) else "public_issue",
            ))
        return hits


@dataclass
class DedupeChecker:
    """Aggregate the three sources fail-closed."""

    sources: list[DedupeSource] = field(default_factory=list)

    @classmethod
    def from_caches(
        cls,
        *,
        wordfence_cache: Path | str | None = None,
        osv_cache: Path | str | None = None,
        github_cache: Path | str | None = None,
        max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
        now: datetime | None = None,
    ) -> "DedupeChecker":
        return cls(sources=[
            WordfenceFeedCacheSource(wordfence_cache, max_age_hours=max_age_hours, now=now),
            OSVSource(osv_cache, max_age_hours=max_age_hours, now=now),
            GitHubIssuesSource(github_cache, max_age_hours=max_age_hours, now=now),
        ])

    def check(self, query: DedupeQuery) -> DedupeVerdict:
        if not self.sources:
            return DedupeVerdict(
                "UNKNOWN", "",
                (SourceResult("dedupe", "UNKNOWN", (), "no dedupe sources configured"),),
                _utc_now().isoformat(timespec="seconds"),
            )
        results = []
        for source in self.sources:
            try:
                results.append(source.check(query))
            except Exception as exc:  # a broken source is UNKNOWN, never CLEAR
                results.append(SourceResult(
                    getattr(source, "source_name", "unknown"), "UNKNOWN", (),
                    f"source raised: {exc}",
                ))
        if any(r.status == "DUPLICATE" for r in results):
            status, stamp = "DUPLICATE", "DO-NOT-SUBMIT"
        elif any(r.status != "CLEAR" for r in results):
            status, stamp = "UNKNOWN", ""
        else:
            status, stamp = "CLEAR", ""
        return DedupeVerdict(
            status, stamp, tuple(results), _utc_now().isoformat(timespec="seconds")
        )
