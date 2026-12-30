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
OSV_SNAPSHOT_SCHEMA_VERSION = "1.0.0"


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
    target = Path(snapshot_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def load_dedupe_cache(
    cache_path: str | Any | None,
    *,
    max_age_hours: float = DEFAULT_CACHE_MAX_AGE_HOURS,
) -> tuple[list[dict[str, Any]] | None, str]:
    """Load a {fetched_at, entries} dedupe cache fail-closed.

    Returns (entries, "") only for a present, parseable, fresh cache;
    (None, reason) for missing/stale/corrupt/undated -- the caller must
    report UNKNOWN, never CLEAR.  A bare list is undated and rejected.
    """
    from datetime import datetime, timezone
    from pathlib import Path

    if cache_path is None:
        return None, "no dedupe cache configured (offline check impossible)"
    path = Path(str(cache_path))
    if not path.is_file():
        return None, f"dedupe cache missing: {path}"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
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
            if _canonical_json_hash(entries) != expected_hash:
                return None, "OSV snapshot content hash mismatch; snapshot is corrupt"
        else:
            entries = raw.get("entries", raw.get("vulns", raw.get("items")))
            if entries is None and raw and all(isinstance(v, dict) for v in raw.values()):
                entries = list(raw.values())
        fetched_raw = raw.get("fetched_at") or raw.get("updated_at")
    else:
        entries, fetched_raw = raw, None
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return None, "dedupe cache entries are not a list of objects"
    if not isinstance(fetched_raw, str) or not fetched_raw.strip():
        return None, "dedupe cache has no fetched_at timestamp; freshness unproven"
    try:
        fetched = datetime.fromisoformat(fetched_raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None, f"dedupe cache fetched_at unparseable: {fetched_raw!r}"
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=timezone.utc)
    age_hours = (datetime.now(timezone.utc) - fetched).total_seconds() / 3600.0
    if age_hours < -1.0:
        return None, "dedupe cache fetched_at is in the future; untrusted"
    if age_hours > max_age_hours:
        return None, f"dedupe cache stale: {age_hours:.1f}h old (> {max_age_hours:.0f}h TTL)"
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
            affected_range="; ".join(sorted({value for value in (current.affected_range, match.affected_range) if value})),
            advisory_group_id=current.advisory_group_id or match.advisory_group_id,
            aliases=tuple(sorted(set(current.aliases) | set(match.aliases))),
            ecosystem=current.ecosystem or match.ecosystem,
            package_name=current.package_name or match.package_name,
            installed_version=current.installed_version or match.installed_version,
            applicability=("affected" if "affected" in {current.applicability, match.applicability} else current.applicability),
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
        self.feed_url = feed_url
        self.http_get = http_get or default_http_get
        self.sleep_fn = sleep_fn or time.sleep
        self.max_retries = max_retries
        self.base_backoff = base_backoff
        self.timeout = timeout

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        # A supplied cache (or fixtures) is authoritative even in online
        # mode: the live v2 scanner feed is dead (HTTP 410), and silently
        # ignoring a fresh cache degraded every finding to UNKNOWN.
        # A supplied-but-missing/stale cache still fails closed.
        if self.offline or self.fixtures is not None or self.cache_path is not None:
            entries, err = self._offline_entries()
            if entries is None:
                return ConnectorResponse(
                    source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_entries(finding, entries, attempts=1, http_status=None)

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
        return load_dedupe_cache(self.cache_path, max_age_hours=self.cache_max_age_hours)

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
                # Still record slug match if CVE/file path keyword overlaps
                desc = str(item.get("description", "")).lower()
                if not any(kw.lower() in f"{title_lower} {desc}" for kw in finding.sink_keywords):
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
        http_get: HttpFetchFn | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.offline = offline
        self.fixtures = fixtures
        self.cache_path = cache_path
        self.cache_max_age_hours = cache_max_age_hours
        self.http_get = http_get or default_http_get
        self.timeout = timeout

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        # Supplied cache/fixtures win over the (broken-shape) live query
        # even when offline=False; missing/stale cache fails closed.
        if self.offline or self.fixtures is not None or self.cache_path is not None:
            entries = self.fixtures
            if entries is None:
                entries, err = load_dedupe_cache(
                    self.cache_path, max_age_hours=self.cache_max_age_hours)
                if entries is None:
                    return ConnectorResponse(
                        source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_advisories(finding, entries, http_status=None)

        # Read-only query omitting upper version pin to catch GIT-range / tail advisories.
        query = urlencode({"q": finding.plugin_slug})
        url = f"https://api.osv.dev/v1/vulns?{query}"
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
                # Mention-uncertainty only when the advisory plausibly
                # targets THIS package: (a) it has no affected packages at
                # all, so ownership is genuinely unclear, or (b) some
                # affected package name tokenizes to exactly this slug.
                # A different plugin that merely shares a word (e.g. the
                # plugin slug `stripe` vs advisories for
                # payment-gateway-stripe-and-woocommerce-integration)
                # must not force UNKNOWN. Prefix-guard is retained: a
                # shorter slug that prefixes a longer package name
                # (get-a-quote-button vs
                # get-a-quote-button-for-woocommerce) does not count.
                has_any_package = any(
                    isinstance(item, dict) and (item.get("package") or {}).get("name")
                    for item in affected
                )
                if slug and not has_any_package:
                    adv_text = json.dumps(adv, sort_keys=True).lower()
                    if re.search(rf"(?<![a-z0-9-]){re.escape(slug)}(?![a-z0-9-])", adv_text):
                        uncertainty.append(
                            f"OSV advisory {advisory_id} mentions the plugin slug but lacks an exact affected package record."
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
                            match_kind="unknown",
                            confidence=0.4,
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
        token: str | None = None,
        http_get: HttpFetchFn | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.offline = offline
        self.fixtures = fixtures
        self.cache_path = cache_path
        self.cache_max_age_hours = cache_max_age_hours
        self.token = token or os.environ.get("GITHUB_TOKEN")
        self.http_get = http_get or default_http_get
        self.timeout = timeout

    def check(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> ConnectorResponse:
        if self.offline or self.fixtures is not None or self.cache_path is not None:
            entries = self.fixtures
            if entries is None:
                entries, err = load_dedupe_cache(
                    self.cache_path, max_age_hours=self.cache_max_age_hours)
                if entries is None:
                    return ConnectorResponse(
                        source=self.source_name, status="skipped_unconnected", gap_note=err)
            return self._match_items(finding, entries, http_status=None)

        keywords = " ".join(finding.sink_keywords[:4])
        query = urlencode({"q": f"{keywords} in:title,body"})
        url = f"https://api.github.com/search/issues?{query}"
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
    """Runs read-only connectors and produces normalized dedupe verdicts."""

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
            # Source policy: only build connectors for sources that were
            # actually configured (cache path given, or online mode).
            # An unconfigured source silently degrading every finding to
            # UNKNOWN was the batch-wide bug (no GitHub cache existed).
            # With no caches and offline=False all three live connectors
            # are built (legacy behavior); with caches supplied, only
            # those sources participate. A supplied-but-missing/stale
            # cache still degrades to UNKNOWN via skipped_unconnected.
            any_cache = any(
                c is not None for c in (wordfence_cache, osv_cache, github_cache))
            self.connectors = []
            if wordfence_cache is not None or not any_cache:
                self.connectors.append(WordfenceFeedConnector(
                    offline=offline, cache_path=wordfence_cache,
                    cache_max_age_hours=cache_max_age_hours))
            if osv_cache is not None or not any_cache:
                self.connectors.append(OSVAdvisoryConnector(
                    offline=offline, cache_path=osv_cache,
                    cache_max_age_hours=cache_max_age_hours))
            if github_cache is not None or not any_cache:
                self.connectors.append(GitHubIssuesConnector(
                    offline=offline, cache_path=github_cache,
                    cache_max_age_hours=cache_max_age_hours))

    def run(self, finding: SurvivorFinding, manifest: WorkspaceManifest) -> DedupeResult:
        all_matches: list[DedupeMatch] = []
        connector_statuses: dict[str, str] = {}
        connector_gaps: list[str] = []

        if not self.pskey:
            connector_gaps.append("PSKEY not configured (Patchstack private advisory feed skipped)")
        if not self.wpscan_token:
            connector_gaps.append("WPSCAN_API_TOKEN not configured (WPScan API feed skipped)")

        # Fail-closed: an engine with no sources can never CLEAR.
        had_degraded = not self.connectors
        if had_degraded:
            connector_gaps.append("no dedupe connectors configured")
        for connector in self.connectors:
            resp = connector.check(finding, manifest)
            connector_statuses[connector.source_name] = resp.status
            if resp.status in {"rate_limited", "error", "skipped_unconnected"}:
                had_degraded = True
                if resp.gap_note:
                    connector_gaps.append(resp.gap_note)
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
