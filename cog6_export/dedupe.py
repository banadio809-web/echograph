"""Multi-source read-only deduplication engine for Cog 6.

Strictly read-only advisory/issue checks with HTTP 429 rate-limit backoff,
unversioned OSV/GIT-range incomplete-patch-tail detection, connector gap
tracking (PSKEY / WPSCAN_API_TOKEN), and automatic DO-NOT-SUBMIT stamping.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import hashlib
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
import copy
import random
import re
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from cog6_export.models import SurvivorFinding, WorkspaceManifest

# Cache freshness: a dedupe cache older than this cannot clear a finding.
DEFAULT_CACHE_MAX_AGE_HOURS = 24.0 * 7
# §7: parsed dedupe-cache payloads keyed by (resolved path, mtime_ns, size).
# Bounded: stale keys evicted on insert.
_dedupe_cache_parse_cache: dict = {}
# Cog6 online per-URL response cache bound (clear-on-overflow, like the parse cache above).
_URL_CACHE_MAX_ENTRIES = 512


class _BoundedUrlCache:
    """Thread-safe per-connector cache: key -> (http_status, parsed payload).
    Only 2xx parsed payloads are stored (enforced by callers); 429/errors are never cached,
    so a transient failure cannot poison a run. Clear-on-overflow at the bound."""
    def __init__(self, max_entries: int = _URL_CACHE_MAX_ENTRIES) -> None:
        self._max = max_entries
        self._lock = threading.Lock()
        self._data: dict[Any, tuple[int, Any]] = {}
    def get(self, key: Any):
        with self._lock:
            hit = self._data.get(key)
            if hit is None:
                return None
            status, payload = hit
            return status, copy.deepcopy(payload)
    def put(self, key: Any, status: int, payload: Any) -> None:
        with self._lock:
            if len(self._data) >= self._max:
                self._data.clear()
            self._data[key] = (status, copy.deepcopy(payload))
OSV_SNAPSHOT_SCHEMA_VERSION = "1.0.0"
_OSV_SNAPSHOT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "osv_snapshot.schema.json"
_osv_snapshot_schema_cache: Any = None

def validate_osv_snapshot(snapshot: dict[str, Any]) -> None:
    (
        "Validate an OSV snapshot dict against schema/osv_snapshot.schema.json "
        "(fail-closed when jsonschema is present)."
    )
    global _osv_snapshot_schema_cache
    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        return
    if _osv_snapshot_schema_cache is None:
        try:
            _osv_snapshot_schema_cache = json.loads(_OSV_SNAPSHOT_SCHEMA_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
    jsonschema.validate(instance=snapshot, schema=_osv_snapshot_schema_cache)



def _canonical_json_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def write_osv_snapshot(
    snapshot_path: str | os.PathLike[str],
    entries: list[dict[str, Any]],
    *,
    fetched_at: str | None = None,
) -> Path:
    """Write a deterministic, integrity-checked offline OSV advisory snapshot."""
    from datetime import datetime, timezone

    if not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("OSV snapshot entries must be JSON objects.")
    timestamp = fetched_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    snapshot = {
        "schema_version": OSV_SNAPSHOT_SCHEMA_VERSION,
        "fetched_at": timestamp,
        "content_sha256": _canonical_json_hash(entries),
        "entries": entries,
    }
    validate_osv_snapshot(snapshot)
    target = Path(snapshot_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def clear_dedupe_cache_parse_cache() -> None:
    """Drop parsed dedupe-cache payloads (feed-refresh entrypoints call
    this after rewriting a cache file; belt-and-braces on top of the
    (path, mtime_ns, size) key, which already misses on any rewrite
    except a same-tick same-size one on coarse-timestamp media)."""
    _dedupe_cache_parse_cache.clear()


def load_dedupe_cache(
    cache_path: str | Any | None,
    *,
    max_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
    allow_undated: bool = False,
    now: Any = None,
) -> tuple[list[dict[str, Any]] | None, str]:
    """Load a {fetched_at, entries} dedupe cache fail-closed.

    Returns (entries, "") only for a present, parseable, fresh cache;
    (None, reason) for missing/stale/corrupt/undated -- the caller must
    report UNKNOWN, never CLEAR.  A bare list is undated and rejected.
    """
    from pathlib import Path

    if cache_path is None:
        return None, (
            "no dedupe cache configured (offline check impossible); "
            "pass --wordfence-cache/--osv-cache or run online to refresh"
        )
    path = Path(str(cache_path))
    if not path.is_file():
        return None, f"dedupe cache missing: {path}; refresh the feed or pass a valid cache path"
    # §7: the raw file is parsed once per (path, mtime, size); freshness
    # below is still evaluated on every call from the cached parse.
    _stat = path.stat()
    _ckey = (str(path.resolve()), _stat.st_mtime_ns, _stat.st_size)
    _hit = _dedupe_cache_parse_cache.get(_ckey)
    if _hit is not None:
        _kind, _payload = _hit
        if _kind == "error":
            return None, _payload
        entries, fetched_raw = _payload
        return _dedupe_cache_freshness(
            entries,
            fetched_raw,
            allow_undated=allow_undated,
            max_age_hours=max_age_hours,
            now=now,
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _dedupe_cache_parse_cache[_ckey] = ("error", f"dedupe cache corrupt: {exc}")
        return None, f"dedupe cache corrupt: {exc}"
    if isinstance(raw, dict):
        versioned_snapshot = "schema_version" in raw
        if versioned_snapshot:
            if raw.get("schema_version") != OSV_SNAPSHOT_SCHEMA_VERSION:
                return None, f"unsupported OSV snapshot schema: {raw.get('schema_version')!r}"
            entries = raw.get("entries")
            expected_hash = raw.get("content_sha256")
            if not isinstance(entries, list) or not isinstance(expected_hash, str):
                return None, "versioned OSV snapshot is missing entries or content_sha256"
            try:
                validate_osv_snapshot(raw)
            except Exception as exc:
                return None, f"OSV snapshot violates osv_snapshot.schema.json: {exc}"
            if _canonical_json_hash(entries) != expected_hash:
                return None, "OSV snapshot content hash mismatch; snapshot is corrupt"
        else:
            entries = raw.get("entries", raw.get("vulns", raw.get("items")))
            if entries is None and raw and all(isinstance(v, dict) for v in raw.values()):
                entries = list(raw.values())
        fetched_raw = raw.get("fetched_at") or raw.get("updated_at")
    else:
        entries, fetched_raw = raw, None
    if len(_dedupe_cache_parse_cache) > 16:
        _dedupe_cache_parse_cache.clear()
    _dedupe_cache_parse_cache[_ckey] = ("ok", (entries, fetched_raw))
    return _dedupe_cache_freshness(
        entries,
        fetched_raw,
        allow_undated=allow_undated,
        max_age_hours=max_age_hours,
        now=now,
    )


def _dedupe_cache_freshness(entries, fetched_raw, *, allow_undated, max_age_hours, now):
    """Entry-shape + freshness gate, evaluated per call (cheap, no I/O)."""
    from datetime import datetime, timezone

    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return None, "dedupe cache entries are not a list of objects"
    if not isinstance(fetched_raw, str) or not fetched_raw.strip():
        if allow_undated:
            return entries, ""
        return None, (
            "dedupe cache has no fetched_at timestamp; freshness unproven "
            "(re-fetch or pass --allow-undated-dedupe-cache)"
        )
    try:
        fetched = datetime.fromisoformat(fetched_raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None, f"dedupe cache fetched_at unparseable: {fetched_raw!r}"
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    _now = now or datetime.now(timezone.utc)
    if _now.tzinfo is None:
        _now = _now.replace(tzinfo=timezone.utc)
    age_hours = (_now - fetched).total_seconds() / 3600.0
    if age_hours < -1.0:
        return None, "dedupe cache fetched_at is in the future; untrusted"
    if age_hours > max_age_hours:
        return None, f"dedupe cache stale: {age_hours:.1f}h old (> {max_age_hours:.0f}h TTL); re-run online to refresh"
    return entries, ""


class DedupeVerdict(StrEnum):
    """Normalized deduplication verdicts emitted by Cog 6."""

    CLEAR = "DEDUPE_CLEAR"
    PUBLIC_ISSUE = "DEDUPE_PUBLIC_ISSUE"
    INCOMPLETE_PATCH_TAIL = "DEDUPE_INCOMPLETE_PATCH_TAIL"
    UNKNOWN = "DEDUPE_UNKNOWN"


@dataclass(frozen=True)
class DedupeMatch:
    """Matched advisory, CVE, issue, or PR from a read-only connector."""

    source: str
    reference_id: str
    title: str
    url: str = ""
    match_kind: str = "public_issue"  # public_issue | incomplete_patch_tail | unknown
    confidence: float = 0.8
    affected_range: str = ""
    advisory_group_id: str = ""
    aliases: tuple[str, ...] = ()
    ecosystem: str = ""
    package_name: str = ""
    installed_version: str = ""
    applicability: str = "unknown"
    applicability_key: str = ""
    related_links: tuple[str, ...] = ()
    upstream_links: tuple[str, ...] = ()


def _normalize_package_name(value: str) -> str:
    normalized = value.strip().lower().replace("_", "-")
    for prefix in ("wordpress-plugins/", "wordpress-plugin/", "plugins/"):
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix):]
            break
    return normalized


def _mentions_slug_exact(adv: dict[str, Any], slug: str) -> bool:
    """True when the advisory mentions *slug* as a delimited token, never
    as a prefix of a longer slug (get-a-quote-button is not mentioned by
    get-a-quote-button-for-woocommerce)."""
    text = json.dumps(adv, sort_keys=True).lower()
    return re.search(r"(?<![a-z0-9-])" + re.escape(slug) + r"(?![a-z0-9-])", text) is not None


def _parse_numeric_version(value: str) -> tuple[int, ...] | None:
    match = re.fullmatch(r"v?(\d+(?:\.\d+){0,3})", value.strip(), re.IGNORECASE)
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    lhs = left + (0,) * (width - len(left))
    rhs = right + (0,) * (width - len(right))
    return (lhs > rhs) - (lhs < rhs)


def _version_in_range(version: str, affected_range: dict[str, Any]) -> bool | None:
    range_type = str(affected_range.get("type", "")).upper()
    if range_type == "GIT" or range_type not in {"SEMVER", "ECOSYSTEM"}:
        return None
    current = _parse_numeric_version(version)
    if current is None:
        return None
    events = affected_range.get("events") or []
    lower: tuple[int, ...] | None = None
    saw_interval = False
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        key, value = next(iter(event.items()))
        if key == "introduced":
            parsed = (0,) if str(value) == "0" else _parse_numeric_version(str(value))
            if parsed is None:
                return None
            lower = parsed
        elif key in {"fixed", "last_affected"}:
            upper = _parse_numeric_version(str(value))
            if upper is None:
                return None
            start = lower if lower is not None else (0,)
            lower_cmp = _compare_versions(current, start)
            upper_cmp = _compare_versions(current, upper)
            if lower_cmp >= 0 and (upper_cmp < 0 or (key == "last_affected" and upper_cmp == 0)):
                return True
            saw_interval = True
            lower = None
        elif key == "limit":
            return None
        else:
            return None
    if lower is not None:
        return _compare_versions(current, lower) >= 0
    return False if saw_interval else None


def _affected_applicability(affected: dict[str, Any], version: str) -> str:
    normalized_version = version.strip().lower()
    listed_versions = [str(item).strip().lower() for item in affected.get("versions", [])]
    if normalized_version and normalized_version in listed_versions:
        return "affected"
    ranges = affected.get("ranges") or []
    if not ranges:
        return "unaffected" if listed_versions and normalized_version else "unknown"
    statuses = [_version_in_range(version, item) for item in ranges if isinstance(item, dict)]
    if any(status is True for status in statuses):
        return "affected"
    if any(status is None for status in statuses) or not statuses:
        return "unknown"
    return "unaffected"


def _advisory_group_id(aliases: tuple[str, ...]) -> str:
    return hashlib.sha256("\0".join(alias.lower() for alias in aliases).encode("utf-8")).hexdigest()[:24]


def _merge_dedupe_matches(matches: list[DedupeMatch]) -> list[DedupeMatch]:
    grouped: dict[tuple[str, ...], DedupeMatch] = {}
    priority = {"unknown": 0, "public_issue": 1, "incomplete_patch_tail": 2}
    for match in matches:
        if match.advisory_group_id:
            key = (
                "alias",
                match.advisory_group_id,
                match.ecosystem.lower(),
                _normalize_package_name(match.package_name),
                match.installed_version.lower(),
            )
        else:
            key = ("reference", match.source, match.reference_id)
        current = grouped.get(key)
        if current is None:
            grouped[key] = match
            continue
        kind = max((current.match_kind, match.match_kind), key=lambda item: priority.get(item, 0))
        grouped[key] = DedupeMatch(
            source=current.source,
            reference_id=current.reference_id,
            title=current.title or match.title,
            url=current.url or match.url,
            match_kind=kind,
            confidence=max(current.confidence, match.confidence),
            affected_range="; ".join(sorted({
                value
                for value in (current.affected_range, match.affected_range)
                if value
            })),
            advisory_group_id=current.advisory_group_id or match.advisory_group_id,
            aliases=tuple(sorted(set(current.aliases) | set(match.aliases))),
            ecosystem=current.ecosystem or match.ecosystem,
            package_name=current.package_name or match.package_name,
            installed_version=current.installed_version or match.installed_version,
            applicability=(
                "affected"
                if "affected" in {current.applicability, match.applicability}
                else current.applicability
            ),
            applicability_key=current.applicability_key or match.applicability_key,
            related_links=tuple(sorted(set(current.related_links) | set(match.related_links))),
            upstream_links=tuple(sorted(set(current.upstream_links) | set(match.upstream_links))),
        )
    return [grouped[key] for key in sorted(grouped)]


@dataclass(frozen=True)
class ConnectorResponse:
    """Raw normalized response from a single read-only dedupe connector."""

    source: str
    status: str  # "ok" | "rate_limited" | "error" | "skipped_unconnected"
    matches: tuple[DedupeMatch, ...] = field(default_factory=tuple)
    http_status: int | None = None
    attempts: int = 1
    gap_note: str = ""


@dataclass(frozen=True)
class DedupeResult:
    """Aggregated verdict across all configured dedupe connectors."""

    finding_id: str
    verdict: DedupeVerdict
    stamp: str  # "" or "DO-NOT-SUBMIT"
    re_audit_watch: str  # "" or "bypass_fix"
    matches: tuple[DedupeMatch, ...]
    connector_gaps: tuple[str, ...]
    connector_statuses: dict[str, str]
    checked_offline: bool

    @property
    def should_block_submission(self) -> bool:
        return self.stamp == "DO-NOT-SUBMIT" or self.verdict != DedupeVerdict.CLEAR

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "verdict": self.verdict.value,
            "stamp": self.stamp,
            "re_audit_watch": self.re_audit_watch,
            "matches": [asdict(m) for m in self.matches],
            "connector_gaps": list(self.connector_gaps),
            "connector_statuses": dict(self.connector_statuses),
            "checked_offline": self.checked_offline,
        }


HttpFetchFn = Callable[[str, dict[str, str], float], tuple[int, dict[str, str], str]]
SleepFn = Callable[[float], None]


def default_http_get(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
    """Read-only HTTP GET helper returning (status, lowercased_headers, body)."""
    req = Request(url, headers=headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310
            body = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, body
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return int(exc.code), hdrs, body
    except URLError as exc:
        return 0, {}, str(exc.reason)


class DedupeConnector(ABC):
    """Abstract interface for read-only deduplication connectors."""

    source_name: str = "generic"

    @abstractmethod
    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        """Execute a read-only dedupe query for a single static survivor finding."""


class WordfenceFeedConnector(DedupeConnector):
    """Read-only Wordfence Intelligence feed connector with HTTP 429 backoff."""

    source_name = "wordfence_feed"

    def __init__(
        self,
        *,
        offline: bool = False,
        fixtures: list[dict[str, Any]] | None = None,
        cache_path: str | None = None,
        cache_max_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
        allow_undated: bool = False,
        feed_url: str = "https://www.wordfence.com/api/intelligence/v2/vulnerabilities/scanner",
        http_get: HttpFetchFn | None = None,
        sleep_fn: SleepFn | None = None,
        max_retries: int = 3,
        base_backoff: float = 0.5,
        timeout: float = 10.0,
    ) -> None:
        self.offline = offline
        # fixtures=None means "no cache supplied" (UNKNOWN offline);
        # fixtures=[] is an explicit fresh empty check (can CLEAR).
        self.fixtures = fixtures
        self.cache_path = cache_path
        self.cache_max_age_hours = cache_max_age_hours
        self.allow_undated = allow_undated
        self.feed_url = feed_url
        self.http_get = http_get or default_http_get
        self.sleep_fn = sleep_fn or time.sleep
        self.max_retries = max_retries
        self.base_backoff = base_backoff
        self.timeout = timeout
        # One feed download serves every finding in a run (was: full feed
        # re-fetched sequentially per candidate). Cached entries keep the
        # original http_status/attempts of the successful fetch.
        self._feed_cache: tuple[list[dict[str, Any]], int, int] | None = None
        self._feed_lock = threading.Lock()

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        # A supplied cache/fixtures wins in online mode too (batch runs
        # pass a fresh cache alongside live flags; connectors used to
        # ignore it and hit dead live endpoints). The offline entries
        # are used only when fixtures was explicitly given, or when a
        # cache_path load *succeeds* -- a stale cache still fails closed
        # online (no silent live fallback, no silent CLEAR).
        if self.offline or self.fixtures is not None:
            entries, err = self._offline_entries()
            if entries is None:
                return ConnectorResponse(
                    source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_entries(finding, entries, attempts=1, http_status=None)

        if self.cache_path is not None and self.fixtures is None:
            entries, err = load_dedupe_cache(
                self.cache_path, max_age_hours=self.cache_max_age_hours, allow_undated=self.allow_undated)
            if entries is None:
                # Explicitly configured but stale/invalid: fail closed.
                return ConnectorResponse(
                    source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_entries(finding, entries, attempts=1, http_status=None)

        if self._feed_cache is not None:
            entries, attempts, http_status = self._feed_cache
            return self._match_entries(finding, entries, attempts=attempts, http_status=http_status)

        with self._feed_lock:
            if self._feed_cache is not None:
                entries, attempts, http_status = self._feed_cache
                return self._match_entries(finding, entries, attempts=attempts, http_status=http_status)
            headers = {"Accept": "application/json", "User-Agent": "cog6-export/0.1 (defensive-dedupe)"}
            last_status: int | None = None
            for attempt in range(1, self.max_retries + 1):
                status, resp_headers, body = self.http_get(self.feed_url, headers, self.timeout)
                last_status = status
                if status == 429:
                    if attempt == self.max_retries:
                        return ConnectorResponse(
                            source=self.source_name,
                            status="rate_limited",
                            http_status=429,
                            attempts=attempt,
                            gap_note="Wordfence feed HTTP 429 persisted after retry budget",
                        )
                    retry_after = resp_headers.get("retry-after")
                    delay = (
                        float(retry_after)
                        if retry_after and retry_after.replace(".", "", 1).isdigit()
                        else self.base_backoff * (2 ** (attempt - 1)) + random.uniform(0.0, 0.2)
                    )
                    self.sleep_fn(delay)
                    continue
                if 200 <= status < 300:
                    try:
                        payload = json.loads(body)
                    except json.JSONDecodeError:
                        return ConnectorResponse(
                            source=self.source_name,
                            status="error",
                            http_status=status,
                            attempts=attempt,
                            gap_note="Invalid JSON returned by Wordfence feed",
                        )
                    entries = list(payload.values()) if isinstance(payload, dict) else list(payload)
                    self._feed_cache = (entries, attempt, status)
                    return self._match_entries(finding, entries, attempts=attempt, http_status=status)
                return ConnectorResponse(
                    source=self.source_name,
                    status="error",
                    http_status=status,
                    attempts=attempt,
                    gap_note=f"Wordfence feed returned HTTP {status}",
                )

            return ConnectorResponse(
                source=self.source_name,
                status="rate_limited",
                http_status=last_status,
                attempts=self.max_retries,
                gap_note="Wordfence feed exhausted retries",
            )

    def _offline_entries(self) -> tuple[list[dict[str, Any]] | None, str]:
        if self.fixtures is not None:
            return self.fixtures, ""
        return load_dedupe_cache(
            self.cache_path,
            max_age_hours=self.cache_max_age_hours,
            allow_undated=self.allow_undated,
        )

    def _match_entries(
        self,
        finding: SurvivorFinding,
        entries: list[dict[str, Any]],
        *,
        attempts: int,
        http_status: int | None,
    ) -> ConnectorResponse:
        matches: list[DedupeMatch] = []
        slug_lower = finding.plugin_slug.lower()
        vuln_hint = (finding.vulnerability_type or finding.sink_type).lower()
        for item in entries:
            sw_list = item.get("software") or []
            matched_sw = any(str(sw.get("slug", "")).lower() == slug_lower for sw in sw_list)
            if not matched_sw and str(item.get("slug", "")).lower() != slug_lower:
                continue
            title = str(item.get("title", ""))
            title_lower = title.lower()
            is_tail = "incomplete" in title_lower or "bypass" in title_lower
            kind = "incomplete_patch_tail" if is_tail else "public_issue"
            if vuln_hint and vuln_hint not in title_lower and not item.get("exact_match", False):
                # Still record slug match if CVE/file path keyword overlaps.
                # Normalize underscores/spaces and stem plurals so a query
                # class like "options_update" matches "Options Update".
                def _tokens(text):
                    toks = re.findall(r"[a-z0-9]+", text.lower())
                    return {t[:-1] if len(t) > 3 and t.endswith("s") else t for t in toks}
                desc = str(item.get("description", "")).lower()
                haystack = f"{title_lower} {desc}"
                hay_tokens = _tokens(haystack)
                hint_tokens = _tokens(vuln_hint)
                kw_tokens = (
                    set().union(*(_tokens(kw) for kw in finding.sink_keywords))
                    if finding.sink_keywords
                    else set()
                )
                if (
                    vuln_hint.replace("_", " ") not in haystack
                    and not (hint_tokens & hay_tokens)
                    and not (kw_tokens & hay_tokens)
                ):
                    continue
            matches.append(
                DedupeMatch(
                    source=self.source_name,
                    reference_id=str(item.get("id") or item.get("cve") or "WF-UNKNOWN"),
                    title=title or f"Wordfence advisory for {finding.plugin_slug}",
                    url=str(item.get("reference") or item.get("url") or ""),
                    match_kind=kind,
                    confidence=0.92 if is_tail else 0.88,
                    affected_range=str(item.get("affected_versions", "")),
                )
            )
        return ConnectorResponse(
            source=self.source_name,
            status="ok",
            matches=tuple(matches),
            http_status=http_status,
            attempts=attempts,
        )


class OSVAdvisoryConnector(DedupeConnector):
    """Unversioned OSV / advisory DB connector catching GIT-range CVEs & patch tails."""

    source_name = "osv_unversioned"

    def __init__(
        self,
        *,
        offline: bool = False,
        fixtures: list[dict[str, Any]] | None = None,
        cache_path: str | None = None,
        cache_max_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
        allow_undated: bool = False,
        fetcher: Any = None,
        http_get: HttpFetchFn | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.offline = offline
        self.fixtures = fixtures
        self.cache_path = cache_path
        self.cache_max_age_hours = cache_max_age_hours
        self.allow_undated = allow_undated
        self.fetcher = fetcher
        self.http_get = http_get or default_http_get
        self.timeout = timeout
        self._url_cache = _BoundedUrlCache()

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        # Supplied fixtures (or a fresh, loadable cache) win online: see
        # WordfenceFeedConnector.check. A stale cache fails closed.
        if self.offline or self.fixtures is not None:
            entries = self.fixtures
            if entries is None:
                entries, err = load_dedupe_cache(
                    self.cache_path,
                    max_age_hours=self.cache_max_age_hours,
                    allow_undated=getattr(self, 'allow_undated', False),
                )
                if entries is None:
                    return ConnectorResponse(
                        source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_advisories(finding, entries, http_status=None)

        if self.cache_path is not None and self.fixtures is None:
            entries, err = load_dedupe_cache(
                self.cache_path,
                max_age_hours=self.cache_max_age_hours,
                allow_undated=getattr(self, 'allow_undated', False),
            )
            if entries is None:
                return ConnectorResponse(
                    source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_advisories(finding, entries, http_status=None)

        # Read-only query omitting upper version pin to catch GIT-range / tail advisories.
        query = urlencode({"q": finding.plugin_slug})
        url = f"https://api.osv.dev/v1/vulns?{query}"
        cached = self._url_cache.get(url)
        if cached is not None:
            status, payload = cached
        else:
            status, _, body = self.http_get(url, {"Accept": "application/json"}, self.timeout)
            if not (200 <= status < 300):
                return ConnectorResponse(
                    source=self.source_name,
                    status="error",
                    http_status=status,
                    gap_note=f"OSV unversioned query returned HTTP {status}",
                )
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                return ConnectorResponse(
                    source=self.source_name,
                    status="error",
                    http_status=status,
                    gap_note="Invalid JSON returned by OSV endpoint",
                )
            self._url_cache.put(url, status, payload)
        vulns = payload.get("vulns", []) if isinstance(payload, dict) else []
        return self._match_advisories(finding, vulns, http_status=status)

    def _match_advisories(
        self,
        finding: SurvivorFinding,
        advisories: list[dict[str, Any]],
        *,
        http_status: int | None,
    ) -> ConnectorResponse:
        matches: list[DedupeMatch] = []
        uncertainty: list[str] = []
        slug = _normalize_package_name(finding.plugin_slug)
        for adv in advisories:
            if not isinstance(adv, dict):
                continue
            summary = str(adv.get("summary") or adv.get("title") or "")
            advisory_id = str(adv.get("id", "OSV-UNKNOWN"))
            affected = adv.get("affected") or []
            matching_packages = [
                item for item in affected
                if isinstance(item, dict)
                and _normalize_package_name(str((item.get("package") or {}).get("name", ""))) == slug
            ]
            if not matching_packages:
                if slug and _mentions_slug_exact(adv, slug):
                    uncertainty.append(
                        f"OSV advisory {advisory_id} mentions the plugin slug "
                        "but lacks an exact affected package record."
                    )
                continue

            alias_values = {advisory_id}
            alias_values.update(str(alias) for alias in (adv.get("aliases") or []) if str(alias).strip())
            aliases = tuple(sorted(alias_values, key=str.lower))
            group_id = _advisory_group_id(aliases)
            references = adv.get("references") or []
            related_links = tuple(sorted({
                str(reference.get("url", ""))
                for reference in references
                if isinstance(reference, dict)
                and str(reference.get("type", "")).upper() not in {"FIX", "PACKAGE"}
                and reference.get("url")
            }))
            upstream_links = tuple(sorted({
                str(reference.get("url", ""))
                for reference in references
                if isinstance(reference, dict)
                and str(reference.get("type", "")).upper() in {"FIX", "PACKAGE"}
                and reference.get("url")
            }))
            reference_url = str(adv.get("url") or f"https://osv.dev/vulnerability/{advisory_id}")
            for package_record in matching_packages:
                package = package_record.get("package") or {}
                ecosystem = str(package.get("ecosystem", ""))
                package_name = str(package.get("name", ""))
                applicability = _affected_applicability(package_record, finding.version)
                if applicability == "unaffected":
                    continue
                ranges = package_record.get("ranges") or []
                range_descriptions = [
                    f"{item.get('type', 'unknown')}:{json.dumps(item.get('events', []), sort_keys=True)}"
                    for item in ranges if isinstance(item, dict)
                ]
                version_key = _canonical_json_hash(
                    {
                        "advisory_group": group_id,
                        "ecosystem": ecosystem.lower(),
                        "package": _normalize_package_name(package_name),
                        "version": finding.version,
                    }
                )
                _summary_lower = summary.lower()
                _is_tail_upper = (
                    bool(adv.get("incomplete_patch_tail", False))
                    or any(
                        term in _summary_lower
                        for term in ("incomplete", "bypass", "regression")
                    )
                    or any(
                        "last_affected" in event
                        for range_item in ranges if isinstance(range_item, dict)
                        for event in (range_item.get("events") or [])
                        if isinstance(event, dict)
                    )
                )
                if applicability == "unknown":
                    uncertainty.append(
                        f"OSV advisory {advisory_id} matches {package_name} but version applicability is unknown."
                    )
                    matches.append(
                        DedupeMatch(
                            source=self.source_name,
                            reference_id=advisory_id,
                            title=summary or f"OSV advisory for {finding.plugin_slug}",
                            url=reference_url,
                            match_kind=(
                                "incomplete_patch_tail"
                                if (
                                    _is_tail_upper
                                    and finding.version.strip() in ("", "0.0.0")
                                )
                                else "unknown"
                            ),
                            confidence=0.9 if (_is_tail_upper and finding.version.strip() in ("", "0.0.0")) else 0.4,
                            affected_range="; ".join(range_descriptions),
                            advisory_group_id=group_id,
                            aliases=aliases,
                            ecosystem=ecosystem,
                            package_name=package_name,
                            installed_version=finding.version,
                            applicability="unknown",
                            applicability_key=version_key,
                            related_links=related_links,
                            upstream_links=upstream_links,
                        )
                    )
                    continue
                is_tail = bool(adv.get("incomplete_patch_tail", False)) or any(
                    "last_affected" in event
                    for range_item in ranges if isinstance(range_item, dict)
                    for event in (range_item.get("events") or []) if isinstance(event, dict)
                ) or any(term in summary.lower() for term in ("incomplete", "bypass", "regression"))
                matches.append(
                    DedupeMatch(
                        source=self.source_name,
                        reference_id=advisory_id,
                        title=summary or f"OSV advisory for {finding.plugin_slug}",
                        url=reference_url,
                        match_kind="incomplete_patch_tail" if is_tail else "public_issue",
                        confidence=0.90 if is_tail else 0.85,
                        affected_range="; ".join(range_descriptions),
                        advisory_group_id=group_id,
                        aliases=aliases,
                        ecosystem=ecosystem,
                        package_name=package_name,
                        installed_version=finding.version,
                        applicability="affected",
                        applicability_key=version_key,
                        related_links=related_links,
                        upstream_links=upstream_links,
                    )
                )
        matches = _merge_dedupe_matches(matches)
        return ConnectorResponse(
            source=self.source_name,
            status="skipped_unconnected" if uncertainty else "ok",
            matches=tuple(matches),
            http_status=http_status,
            gap_note=" ".join(sorted(set(uncertainty))),
        )


class GitHubIssuesConnector(DedupeConnector):
    """Read-only GitHub issues/PR search using sink-specific keywords."""

    source_name = "github_issues_prs"

    def __init__(
        self,
        *,
        offline: bool = False,
        fixtures: list[dict[str, Any]] | None = None,
        cache_path: str | None = None,
        cache_max_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
        allow_undated: bool = False,
        fetcher: Any = None,
        token: str | None = None,
        http_get: HttpFetchFn | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.offline = offline
        self.fixtures = fixtures
        self.cache_path = cache_path
        self.cache_max_age_hours = cache_max_age_hours
        self.allow_undated = allow_undated
        self.fetcher = fetcher
        self.token = token or os.environ.get("GITHUB_TOKEN")
        self.http_get = http_get or default_http_get
        self.timeout = timeout
        self._url_cache = _BoundedUrlCache()

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        if self.offline:
            entries = self.fixtures
            if entries is None:
                entries, err = load_dedupe_cache(
                    self.cache_path,
                    max_age_hours=self.cache_max_age_hours,
                    allow_undated=getattr(self, 'allow_undated', False),
                )
                if entries is None:
                    return ConnectorResponse(
                        source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_items(finding, entries, http_status=None)

        keywords = " ".join(finding.sink_keywords[:4])
        query = urlencode({"q": f"{keywords} in:title,body"})
        url = f"https://api.github.com/search/issues?{query}"
        cache_key = (url, self.token or "")
        cached = self._url_cache.get(cache_key)
        if cached is not None:
            status, payload = cached
        else:
            headers = {"Accept": "application/vnd.github+json", "User-Agent": "cog6-export/0.1"}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            status, _, body = self.http_get(url, headers, self.timeout)
            if status == 429 or status == 403:
                return ConnectorResponse(
                    source=self.source_name,
                    status="rate_limited",
                    http_status=status,
                    gap_note=f"GitHub read-only search throttled (HTTP {status})",
                )
            if not (200 <= status < 300):
                return ConnectorResponse(
                    source=self.source_name,
                    status="error",
                    http_status=status,
                    gap_note=f"GitHub issues/PR search returned HTTP {status}",
                )
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                return ConnectorResponse(
                    source=self.source_name,
                    status="error",
                    http_status=status,
                    gap_note="Invalid JSON returned by GitHub search",
                )
            self._url_cache.put(cache_key, status, payload)
        items = payload.get("items", []) if isinstance(payload, dict) else []
        return self._match_items(finding, items, http_status=status)

    def _match_items(
        self,
        finding: SurvivorFinding,
        items: list[dict[str, Any]],
        *,
        http_status: int | None,
    ) -> ConnectorResponse:
        matches: list[DedupeMatch] = []
        keywords = [k.lower() for k in finding.sink_keywords]
        for item in items:
            text = f"{item.get('title', '')} {item.get('body', '')}".lower()
            if not any(kw in text for kw in keywords if kw != finding.plugin_slug.lower()):
                continue
            title = str(item.get("title", ""))
            is_tail = "incomplete" in title.lower() or "bypass" in title.lower() or "regression" in title.lower()
            matches.append(
                DedupeMatch(
                    source=self.source_name,
                    reference_id=str(item.get("number") or item.get("id") or "GH-ITEM"),
                    title=title,
                    url=str(item.get("html_url") or item.get("url") or ""),
                    match_kind="incomplete_patch_tail" if is_tail else "public_issue",
                    confidence=0.82,
                )
            )
        return ConnectorResponse(
            source=self.source_name,
            status="ok",
            matches=tuple(matches),
            http_status=http_status,
        )


class WebSearchFallbackConnector(DedupeConnector):
    """Optional read-only web search fallback when primary feeds miss or degrade."""

    source_name = "web_search_fallback"

    def __init__(
        self,
        *,
        offline: bool = True,
        fixtures: list[dict[str, Any]] | None = None,
    ) -> None:
        self.offline = offline
        self.fixtures = fixtures

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        if self.fixtures is None:
            return ConnectorResponse(
                source=self.source_name, status="skipped_unconnected",
                gap_note="web search fallback not configured (no fixtures/searcher)")
        if not self.fixtures:
            return ConnectorResponse(source=self.source_name, status="ok", matches=())
        matches: list[DedupeMatch] = []
        slug_lower = finding.plugin_slug.lower()
        for item in self.fixtures:
            text = f"{item.get('title', '')} {item.get('snippet', '')}".lower()
            if slug_lower not in text:
                continue
            is_tail = "incomplete" in text or "bypass" in text
            matches.append(
                DedupeMatch(
                    source=self.source_name,
                    reference_id=str(item.get("id", "WEB-REF")),
                    title=str(item.get("title", "")),
                    url=str(item.get("url", "")),
                    match_kind="incomplete_patch_tail" if is_tail else "public_issue",
                    confidence=0.70,
                )
            )
        return ConnectorResponse(source=self.source_name, status="ok", matches=tuple(matches))


class DedupeEngine:
    """Runs read-only connectors and produces normalized dedupe verdicts.

    Authority: Cog6 is the authoritative dedupe stage. Cog5's DedupeChecker
    (cog5_agent/real_adapter.py) is an offline/cache advisory pass that can
    kill a candidate early but never final-CLEARs it: Cog6 re-checks every
    survivor against the live feeds. The passes are deliberately not merged
    (different freshness/trust: cached snapshots vs live 2xx responses), so
    a Cog5 CLEAR is never a reason to skip a Cog6 check. Per-URL 2xx caches
    on the OSV/GitHub connectors make the repeated live checks cheap.
    """

    def __init__(
        self,
        connectors: list[DedupeConnector] | None = None,
        *,
        offline: bool = False,
        pskey: str | None = None,
        wpscan_token: str | None = None,
        require_optional_tokens: bool = False,
        wordfence_cache: str | None = None,
        osv_cache: str | None = None,
        github_cache: str | None = None,
        cache_max_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
    ) -> None:
        self.offline = offline
        self.pskey = pskey if pskey is not None else os.environ.get("PSKEY")
        self.wpscan_token = wpscan_token if wpscan_token is not None else os.environ.get("WPSCAN_API_TOKEN")
        self.require_optional_tokens = require_optional_tokens
        if connectors is not None:
            self.connectors = connectors
        else:
            self.connectors = [
                WordfenceFeedConnector(offline=offline, cache_path=wordfence_cache,
                                       cache_max_age_hours=cache_max_age_hours),
                OSVAdvisoryConnector(offline=offline, cache_path=osv_cache,
                                     cache_max_age_hours=cache_max_age_hours),
            ]
            # GitHub is included only when a cache is actually configured:
            # an unconfigured source that always answers
            # skipped_unconnected would poison every verdict to UNKNOWN.
            if github_cache is not None:
                self.connectors.append(
                    GitHubIssuesConnector(offline=offline, cache_path=github_cache,
                                          cache_max_age_hours=cache_max_age_hours))

    def run(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> DedupeResult:
        all_matches: list[DedupeMatch] = []
        connector_statuses: dict[str, str] = {}
        connector_gaps: list[str] = []

        if not self.pskey:
            connector_gaps.append(
                "PSKEY not configured (Patchstack private advisory feed skipped); "
                "set PSKEY env var or accept UNKNOWN-heavy runs"
            )
        if not self.wpscan_token:
            connector_gaps.append(
                "WPSCAN_API_TOKEN not configured (WPScan API feed skipped); "
                "set WPSCAN_API_TOKEN env var or accept UNKNOWN-heavy runs"
            )

        had_degraded = False
        # Connectors are independent I/O-bound HTTP checks: run concurrently
        # (bounded at one worker per connector). Results are collected in
        # connector order, preserving statuses/gaps/degraded semantics exactly.
        if len(self.connectors) > 1:
            with ThreadPoolExecutor(max_workers=min(3, len(self.connectors))) as _ex:
                responses = list(_ex.map(lambda c: c.check(finding, manifest), self.connectors))
        else:
            responses = [c.check(finding, manifest) for c in self.connectors]
        for connector, resp in zip(self.connectors, responses):
            connector_statuses[connector.source_name] = resp.status
            if resp.status in {"rate_limited", "error", "skipped_unconnected"}:
                had_degraded = True
                # Item 5: prefix every gap with its source so a bare
                # "dedupe cache stale" reader knows which feed to fix.
                if resp.gap_note:
                    connector_gaps.append(f"{connector.source_name}: {resp.gap_note}")
                else:
                    connector_gaps.append(f"{connector.source_name}: {resp.status}")
            if resp.matches:
                all_matches.extend(resp.matches)

        all_matches = _merge_dedupe_matches(all_matches)
        has_tail = any(m.match_kind == "incomplete_patch_tail" for m in all_matches)
        has_public = any(m.match_kind == "public_issue" for m in all_matches)

        if has_tail:
            verdict = DedupeVerdict.INCOMPLETE_PATCH_TAIL
            stamp = "DO-NOT-SUBMIT"
            re_audit_watch = "bypass_fix"
        elif has_public:
            verdict = DedupeVerdict.PUBLIC_ISSUE
            stamp = "DO-NOT-SUBMIT"
            re_audit_watch = ""
        elif had_degraded or (self.require_optional_tokens and (not self.pskey or not self.wpscan_token)):
            verdict = DedupeVerdict.UNKNOWN
            stamp = ""
            re_audit_watch = ""
        else:
            verdict = DedupeVerdict.CLEAR
            stamp = ""
            re_audit_watch = ""

        return DedupeResult(
            finding_id=finding.finding_id,
            verdict=verdict,
            stamp=stamp,
            re_audit_watch=re_audit_watch,
            matches=tuple(all_matches),
            connector_gaps=tuple(connector_gaps),
            connector_statuses=connector_statuses,
            checked_offline=self.offline,
        )

@dataclass(frozen=True)
class DedupeQuery:
    slug: str
    version: str = ''
    vuln_class: str = ''
    keywords: tuple[str, ...] = ()
    file_path: str = ''


@dataclass(frozen=True)
class DedupeCheckResult:
    status: str
    sources: tuple
    hits: tuple = ()
    stamp: str = ''
    @property
    def verdict(self):
        # One dedupe vocabulary (item 3): Cog5 cache pass and Cog6 live pass
        # both report via DedupeVerdict; .status is the legacy short form.
        if self.status == 'CLEAR':
            return DedupeVerdict.CLEAR
        if self.status == 'UNKNOWN':
            return DedupeVerdict.UNKNOWN
        if self.hits and any(getattr(h, 'match_kind', '') == 'incomplete_patch_tail' for h in self.hits):
            return DedupeVerdict.INCOMPLETE_PATCH_TAIL
        if self.hits:
            return DedupeVerdict.PUBLIC_ISSUE
        return DedupeVerdict.UNKNOWN
    @property
    def blocks_packet(self):
        return self.status != 'CLEAR'
    @property
    def verdict_str(self):
        return self.verdict.value
    def __getitem__(self, key):
        return getattr(self, key)
    def get(self, key, default=None):
        return getattr(self, key, default)


@dataclass(frozen=True)
class _SourceRow:
    source: str
    status: str
    detail: str = ''
    def __getitem__(self, key):
        return getattr(self, key)


@dataclass(frozen=True)
class _HitRow:
    source: str
    reference_id: str
    title: str = ''
    url: str = ''
    kind: str = 'public_issue'
    def __getitem__(self, key):
        return getattr(self, key)


class _Entries:
    def __init__(self, entries):
        self.entries = entries


def _as_connector(src):
    if isinstance(src, (WordfenceFeedConnector, OSVAdvisoryConnector, GitHubIssuesConnector)):
        return src
    name = getattr(src, 'source_name', '') or ''
    entries = getattr(src, 'entries', None)
    path = getattr(src, 'cache_path', None)
    fetcher = getattr(src, 'fetcher', None) or getattr(src, 'searcher', None)
    base = dict(offline=True, cache_path=path, fixtures=entries,
                cache_max_age_hours=getattr(src, 'max_age_hours', DEFAULT_CACHE_MAX_AGE_HOURS),
                allow_undated=getattr(src, 'allow_undated', False))
    if 'wordfence' in name:
        return WordfenceFeedConnector(**base)
    if 'github' in name:
        return GitHubIssuesConnector(token=None, **base)
    kw = dict(base)
    kw['fetcher'] = fetcher
    return OSVAdvisoryConnector(**kw)


class DedupeChecker:
    """Cog5 advisory checker: offline cache snapshots only.

    ADVISORY, not authoritative: a CLEAR here only lets a candidate reach
    Cog6; Cog6 (DedupeEngine, live connectors) is the final dedupe verdict.
    Do not short-circuit Cog6 on a Cog5 CLEAR (see DedupeEngine docstring).
    """
    def __init__(self, *, wordfence_cache=None, osv_cache=None, github_cache=None,
                 max_age_hours=DEFAULT_CACHE_MAX_AGE_HOURS, allow_undated=False, now=None, sources=None):
        self.sources = sources
        self.kwargs = dict(wordfence_cache=wordfence_cache, osv_cache=osv_cache,
                           github_cache=github_cache,
                           cache_max_age_hours=max_age_hours, allow_undated=allow_undated, now=now)

    @classmethod
    def from_caches(cls, *, wordfence_cache=None, osv_cache=None, github_cache=None,
                    max_age_hours=DEFAULT_CACHE_MAX_AGE_HOURS, allow_undated=False, now=None):
        return cls(wordfence_cache=wordfence_cache, osv_cache=osv_cache,
                   github_cache=github_cache, max_age_hours=max_age_hours,
                   allow_undated=allow_undated, now=now)

    def _connectors(self):
        if getattr(self, '_connectors_cache', None) is not None:
            return self._connectors_cache
        if self.sources is not None:
            conns = [_as_connector(s) for s in self.sources]
            self._connectors_cache = conns
            return conns
        kw = self.kwargs
        conns = [
            WordfenceFeedConnector(
                offline=True,
                cache_path=kw['wordfence_cache'],
                cache_max_age_hours=kw['cache_max_age_hours'],
                allow_undated=kw['allow_undated'],
            ),
            OSVAdvisoryConnector(
                offline=True,
                cache_path=kw['osv_cache'],
                cache_max_age_hours=kw['cache_max_age_hours'],
                allow_undated=kw['allow_undated'],
            ),
            GitHubIssuesConnector(
                offline=True,
                cache_path=kw['github_cache'],
                cache_max_age_hours=kw['cache_max_age_hours'],
                allow_undated=kw['allow_undated'],
            ),
        ]
        self._connectors_cache = conns
        return conns

    def check(self, query):
        from cog6_export.models import SurvivorFinding, WorkspaceManifest
        finding = SurvivorFinding(
            finding_id='triage-query', plugin_slug=query.slug,
            version=query.version or '0.0.0', file_path=query.file_path or '',
            line_start=1, line_end=1, sink_type=query.vuln_class or 'unknown',
            missing_control='', auth_context='unauthenticated',
            cwe_candidate='', code_slice='', vulnerability_type=query.vuln_class,
            keywords=tuple(query.keywords),
        )
        manifest = WorkspaceManifest(workspace_id='triage', archive_sha256='')
        rows, hits, degraded = [], [], False
        for conn in self._connectors():
            try:
                resp = conn.check(finding, manifest)
            except Exception as exc:
                rows.append(
                    _SourceRow(
                        getattr(conn, 'source_name', 'unknown'),
                        'UNKNOWN',
                        'source raised: ' + str(exc),
                    )
                )
                degraded = True
                continue
            status = 'DUPLICATE' if resp.matches else ('CLEAR' if resp.status == 'ok' else 'UNKNOWN')
            rows.append(_SourceRow(resp.source, status, resp.gap_note or 'checked'))
            if resp.matches:
                hits.extend(_HitRow(m.source, m.reference_id, m.title, m.url, m.match_kind) for m in resp.matches)
            elif resp.status != 'ok':
                degraded = True
        if hits:
            overall = 'DUPLICATE'
        elif degraded or not rows:
            overall = 'UNKNOWN'
        else:
            overall = 'CLEAR'
        return DedupeCheckResult(
            status=overall,
            sources=tuple(rows),
            hits=tuple(hits),
            stamp='DO-NOT-SUBMIT' if overall == 'DUPLICATE' else '',
        )
