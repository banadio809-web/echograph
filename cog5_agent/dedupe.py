"""Cog 5 cache-only dedupe sources — thin shim over the Cog 6 engine.

The full matching implementation lives in cog6_export.dedupe (canonical).
This module only adapts its connectors to the old Cog 5 source protocol
(source_name / entries / cache_path / fetcher-or-searcher) so triage and
export share one fail-closed cache loader and one matcher.
"""

from __future__ import annotations

from types import SimpleNamespace

from cog6_export.dedupe import (
    DEFAULT_CACHE_MAX_AGE_HOURS,
    DedupeChecker,
    DedupeQuery,
    GitHubIssuesConnector,
    OSVAdvisoryConnector,
    WordfenceFeedConnector,
    _HitRow,
)
from cog6_export.models import SurvivorFinding, WorkspaceManifest

__all__ = [
    "DedupeChecker",
    "DedupeQuery",
    "GitHubIssuesSource",
    "OSVSource",
    "WordfenceFeedCacheSource",
    "load_cache",
]


def _finding(query):
    return SurvivorFinding(
        finding_id="triage-query", plugin_slug=query.slug,
        version=query.version or "0.0.0", file_path=query.file_path or "",
        line_start=1, line_end=1, sink_type=query.vuln_class or "unknown",
        missing_control="", auth_context="unauthenticated",
        cwe_candidate="", code_slice="", vulnerability_type=query.vuln_class,
        keywords=tuple(query.keywords),
    )


class _CacheSource:
    source_name = "cache"

    def __init__(self, cache_path=None, *, entries=None,
                 max_age_hours=DEFAULT_CACHE_MAX_AGE_HOURS, now=None,
                 allow_undated=False, fetcher=None, searcher=None):
        self.cache_path = cache_path
        self.entries = entries
        self.max_age_hours = max_age_hours
        self.now = now
        self.allow_undated = allow_undated
        self.fetcher = fetcher
        self.searcher = searcher

    def _connector(self):
        raise NotImplementedError

    def check(self, query):
        conn = self._connector()
        try:
            resp = conn.check(_finding(query), WorkspaceManifest(workspace_id="triage", archive_sha256=""))
        except Exception as exc:
            return SimpleNamespace(status="UNKNOWN", hits=(), detail=f"source raised: {exc}")
        hits = tuple(_HitRow(m.source, m.reference_id, m.title, m.url, m.match_kind) for m in resp.matches)
        status = "DUPLICATE" if hits else ("CLEAR" if resp.status == "ok" else "UNKNOWN")
        return SimpleNamespace(status=status, hits=hits, detail=resp.gap_note or "checked")


class WordfenceFeedCacheSource(_CacheSource):
    source_name = "wordfence_feed_cache"

    def _connector(self):
        return WordfenceFeedConnector(offline=True, cache_path=self.cache_path,
                                      fixtures=self.entries,
                                      cache_max_age_hours=self.max_age_hours,
                                      allow_undated=self.allow_undated)


class OSVSource(_CacheSource):
    source_name = "osv"

    def __init__(self, *args, fetcher=None, **kw):
        super().__init__(*args, fetcher=fetcher, **kw)

    def _connector(self):
        fn = self.fetcher
        wrapped = (lambda finding: fn(_to_query(finding))) if fn else None
        return OSVAdvisoryConnector(offline=True, cache_path=self.cache_path,
                                    fixtures=self.entries,
                                    cache_max_age_hours=self.max_age_hours,
                                    allow_undated=self.allow_undated, fetcher=wrapped)


class GitHubIssuesSource(_CacheSource):
    source_name = "github_issues"

    def __init__(self, *args, searcher=None, **kw):
        super().__init__(*args, searcher=searcher, **kw)

    def _connector(self):
        fn = self.searcher
        wrapped = (lambda finding: fn(_to_query(finding))) if fn else None
        return GitHubIssuesConnector(offline=True, cache_path=self.cache_path,
                                     fixtures=self.entries,
                                     cache_max_age_hours=self.max_age_hours,
                                     allow_undated=self.allow_undated, fetcher=wrapped)


def _to_query(finding):
    return DedupeQuery(slug=finding.plugin_slug, version=finding.version,
                       vuln_class=finding.vulnerability_type or finding.sink_type,
                       keywords=tuple(finding.keywords), file_path=finding.file_path)


def load_cache(cache_path, *, max_age_hours=DEFAULT_CACHE_MAX_AGE_HOURS, now=None, allow_undated=False):
    """Compatibility wrapper over cog6 load_dedupe_cache."""
    from cog6_export.dedupe import load_dedupe_cache

    entries, err = load_dedupe_cache(cache_path, max_age_hours=max_age_hours,
                                     allow_undated=allow_undated, now=now)
    return SimpleNamespace(entries=entries, error=err, age_hours=None)
