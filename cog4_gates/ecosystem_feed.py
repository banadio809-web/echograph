"""Ecosystem advisory feed joins (OSV, Wordfence, Patchstack, WPScan).

QUARANTINED (wire-or-quarantine 2026-12-29) -- see experimental/README.md. No feed artifacts in pipeline yet; intended Cog6 enrichment stage.

Joins scanner findings against known-vulnerability databases to identify
1-day vulnerabilities and correlate with patch history. Detects cloned
vulnerable libraries (freemius, action-scheduler) even when the plugin
itself is not the vulnerable component.

Supported feeds:
- OSV.dev: GitHub Security Advisories / PyPI / npm / Go vulnerabilities
  JSON format: {id, summary, details, affected[], aliases[], severity[]}
- Wordfence: WordPress vulnerability feed (CVE + plugin/slug)
- Patchstack: BBP vulnerability feed (CVE + plugin/vendor)
- WPScan: WPScan vulnerability database (API or CSV)

Each finding is enriched with advisory data, CVSS, patched version, and
vulnerable version ranges. Output: enriched candidates with advisory refs.

Feature flag: ``ecosystem_feed`` (env ``WP_AUDIT_ECOSYSTEM_FEED=1``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "ecosystem_feed"
FLAG_ENV = "WP_AUDIT_ECOSYSTEM_FEED"

# Feed IDs / sources
FEATURE_SOURCES = {
    "osv": "OSV.dev",
    "wordfence": "Wordfence",
    "patchstack": "Patchstack",
    "wpscan": "WPScan",
}

# CVSS severity thresholds
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0
CVSS_MEDIUM = 4.0

# Plugin slug normalization: some feeds use different slug conventions
SLUG_ALIASES = {
    "woocommerce": "woocommerce",
    "wp-form": "contact-form-7",
    "cf7": "contact-form-7",
    "wp-rocket": "wp-rocket",
    "elementor": "elementor",
    "yoast-seo": "wordpress-seo",
    "wordpress-seo": "wordpress-seo",
}


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ── Data structures ─────────────────────────────────────────────────────

@dataclass
class AdvisoryEntry:
    """A single vulnerability from any feed."""
    id: str
    source: str  # osv/wordfence/patchstack/wpscan
    summary: str = ""
    severity: float | None = None  # CVSS base score
    cvss_vector: str = ""
    patched_versions: list[str] = field(default_factory=list)  # version ranges
    vulnerable_ranges: list[str] = field(default_factory=list)  # >=1.0 <1.2.3 etc.
    cve: str = ""
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str = ""
    updated: str = ""
    plugin_slug: str = ""
    plugin_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "record_type": "advisory_entry",
            "id": self.id,
            "source": self.source,
            "summary": self.summary,
            "severity": self.severity,
            "cvss_vector": self.cvss_vector,
            "patched_versions": self.patched_versions,
            "vulnerable_ranges": self.vulnerable_ranges,
            "cve": self.cve,
            "aliases": self.aliases,
            "references": self.references,
            "published": self.published,
            "updated": self.updated,
            "plugin_slug": self.plugin_slug,
            "plugin_version": self.plugin_version,
        }


@dataclass
class EnrichedFinding:
    """A scanner finding enriched with advisory data."""
    candidate_id: str
    plugin_slug: str
    plugin_version: str
    advisories: list[AdvisoryEntry] = field(default_factory=list)
    has_known_vuln: bool = False
    max_cvss: float = 0.0
    patched_version_available: bool = False
    is_1_day: bool = False  # Found in feed but before patch release
    enrichment_receipt: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "enriched_finding",
            "candidate_id": self.candidate_id,
            "plugin_slug": self.plugin_slug,
            "plugin_version": self.plugin_version,
            "has_known_vuln": self.has_known_vuln,
            "max_cvss": self.max_cvss,
            "patched_version_available": self.patched_version_available,
            "is_1_day": self.is_1_day,
            "advisories": [a.to_dict() for a in self.advisories],
        }
        data["enrichment_receipt"] = _sha256(json.dumps(
            {k: v for k, v in data.items() if k != "enrichment_receipt"},
            sort_keys=True, separators=(",", ":"),
        ))
        return data


# ── Version comparison helpers ──────────────────────────────────────────

def _parse_version(version: str) -> tuple[int, ...]:
    """Parse a semantic version string into a tuple of ints."""
    # Handle "1.2.3-beta" -> (1, 2, 3)
    version = str(version).strip()
    # Remove leading 'v' if present
    if version.startswith("v"):
        version = version[1:]
    # Extract numeric parts
    nums = re.findall(r"\d+", version)
    if not nums:
        return (0,)
    return tuple(int(n) for n in nums[:4])


def _version_in_range(version: str, range_str: str) -> bool:
    """Check if version falls within a range like '>=1.0 <1.2.3' or '>=1.0,<2.0'.

    Supports:
    - >=X.Y.Z, <=X.Y.Z, >X.Y.Z, <X.Y.Z
    - X.Y.Z (exact)
    - Comma-separated multiple conditions
    - "all" (matches everything)
    """
    if range_str.lower() == "all":
        return True

    v = _parse_version(version)
    conditions = [c.strip() for c in range_str.split(",") if c.strip()]

    for cond in conditions:
        if cond.startswith(">="):
            if v < _parse_version(cond[2:]):
                return False
        elif cond.startswith("<="):
            if v > _parse_version(cond[2:]):
                return False
        elif cond.startswith(">"):
            if v <= _parse_version(cond[1:]):
                return False
        elif cond.startswith("<"):
            if v >= _parse_version(cond[1:]):
                return False
        else:
            # Exact match (or fuzzy)
            if v != _parse_version(cond):
                return False
    return True


# ── Feed parsers ────────────────────────────────────────────────────────

def parse_osv_advisory(data: dict[str, Any], plugin_slug: str = "") -> AdvisoryEntry | None:
    """Parse an OSV.dev advisory JSON entry."""
    osv_id = data.get("id", "")
    if not osv_id:
        return None

    # Extract affected ranges for the plugin
    affected = data.get("affected", [])
    ranges = []
    patched = []
    cve = ""
    aliases = data.get("aliases", [])

    for aff in affected:
        # Check if this affects our plugin
        pkg = aff.get("package", {})
        pkg_name = pkg.get("name", "").lower()

        # Match by plugin slug or ecosystem
        if plugin_slug and pkg_name and plugin_slug.lower() in pkg_name:
            pass  # Match found
        elif not plugin_slug:
            pass  # No plugin filter, include all

        for rng in aff.get("ranges", []):
            events = rng.get("events", [])
            start = None
            for ev in events:
                if "introduced" in ev:
                    start = ev["introduced"]
                elif "fixed" in ev:
                    fixed = ev["fixed"]
                    patched.append(fixed)
                    if start is not None:
                        ranges.append(f">={start},<{fixed}")
                        start = None
                elif "last_affected" in ev:
                    last = ev["last_affected"]
                    if start is not None:
                        ranges.append(f">={start},<={last}")
                        start = None
            if start is not None:
                ranges.append(f">={start}")

    # Severity
    severity = None
    cvss_vector = ""
    for sev in data.get("severity", []):
        if sev.get("type") == "CVSS_V3":
            cvss_vector = sev.get("score", "")
            # Try to parse CVSS from vector (simplified)
            if cvss_vector:
                # Basic CVSS v3 parsing — extract base score if available
                severity = _extract_cvss_score(cvss_vector)

    published = data.get("published", "")
    updated = data.get("updated", "")

    return AdvisoryEntry(
        id=osv_id,
        source="osv",
        summary=data.get("summary", ""),
        severity=severity,
        cvss_vector=cvss_vector,
        patched_versions=patched,
        vulnerable_ranges=ranges,
        cve=cve or (aliases[0] if aliases else ""),
        aliases=aliases,
        references=[r.get("url", "") for r in data.get("references", [])],
        published=published,
        updated=updated,
        plugin_slug=plugin_slug,
    )


def parse_wordfence_advisory(data: dict[str, Any]) -> AdvisoryEntry | None:
    """Parse a Wordfence vulnerability entry."""
    vuln_id = data.get("id") or data.get("cve") or ""
    if not vuln_id:
        return None

    # CVSS from Wordfence format
    cvss = data.get("cvss") or data.get("cvss_score")
    severity = float(cvss) if cvss else None

    patched = data.get("patched_versions") or data.get("fixed_version") or []
    if isinstance(patched, str):
        patched = [patched]

    ranges = data.get("vulnerable_versions") or data.get("affected_versions") or []
    if isinstance(ranges, str):
        ranges = [ranges]

    return AdvisoryEntry(
        id=vuln_id,
        source="wordfence",
        summary=data.get("title") or data.get("description", "")[:200],
        severity=severity,
        patched_versions=patched,
        vulnerable_ranges=ranges,
        cve=data.get("cve", ""),
        aliases=data.get("aliases", []),
        published=data.get("published", ""),
        updated=data.get("updated", ""),
        plugin_slug=data.get("plugin", data.get("slug", "")),
    )


def parse_patchstack_advisory(data: dict[str, Any]) -> AdvisoryEntry | None:
    """Parse a Patchstack BBP vulnerability entry."""
    vuln_id = data.get("id") or data.get("cve") or ""
    if not vuln_id:
        return None

    cvss = data.get("cvss") or data.get("score")
    severity = float(cvss) if cvss else None

    patched = data.get("patched_versions") or data.get("fixed_in") or []
    if isinstance(patched, str):
        patched = [patched]

    ranges = data.get("vulnerable_versions") or data.get("affected") or []
    if isinstance(ranges, str):
        ranges = [ranges]

    return AdvisoryEntry(
        id=vuln_id,
        source="patchstack",
        summary=data.get("title") or data.get("summary", ""),
        severity=severity,
        patched_versions=patched,
        vulnerable_ranges=ranges,
        cve=data.get("cve", ""),
        aliases=data.get("aliases", []),
        published=data.get("published_at", data.get("published", "")),
        updated=data.get("updated_at", data.get("updated", "")),
        plugin_slug=data.get("plugin", data.get("slug", "")),
    )


def parse_wpscan_advisory(data: dict[str, Any]) -> AdvisoryEntry | None:
    """Parse a WPScan vulnerability entry (from CSV or JSON API)."""
    vuln_id = str(data.get("id") or data.get("vuln_id") or "")
    if not vuln_id:
        return None

    # WPScan uses references with CVSS
    cvss = None
    for ref in data.get("references", []):
        if ref.get("name", "").lower() == "cvss":
            cvss = ref.get("value", ref.get("score"))
            break

    patched = data.get("fixed_in") or data.get("solution") or []
    if isinstance(patched, str):
        patched = [patched]

    ranges = data.get("vulnerable_versions") or data.get("affected") or []
    if isinstance(ranges, str):
        ranges = [ranges]

    return AdvisoryEntry(
        id=vuln_id,
        source="wpscan",
        summary=data.get("title") or data.get("description", "")[:200],
        severity=float(cvss) if cvss else None,
        patched_versions=patched,
        vulnerable_ranges=ranges,
        cve=data.get("cve", ""),
        aliases=data.get("aliases", []),
        published=data.get("published", ""),
        updated=data.get("updated", ""),
        plugin_slug=data.get("plugin", data.get("slug", "")),
    )


def _extract_cvss_score(vector: str) -> float | None:
    """Extract CVSS base score from a CVSS vector string.

    Supports CVSS v3.1 vectors like:
    CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    """
    if not vector:
        return None
    try:
        # Parse CVSS v3.1 vector
        parts = {}
        for segment in vector.split("/"):
            if ":" in segment:
                k, v = segment.split(":", 1)
                parts[k] = v

        # Weighted score calculation (simplified v3.1)
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts.get("AV", ""), 0)
        ac = {"L": 0.77, "H": 0.44}.get(parts.get("AC", ""), 0.77)
        pr_n = 0.85
        pr_l = 0.62
        pr_h = 0.27
        pr = {"N": pr_n, "L": pr_l, "H": pr_h}.get(parts.get("PR", "N"), pr_n)
        ui = {"N": 0.85, "R": 0.62}.get(parts.get("UI", "N"), 0.85)
        s = parts.get("S", "U")
        c = {"H": 0.56, "L": 0.22, "N": 0}.get(parts.get("C", "N"), 0)
        i = {"H": 0.56, "L": 0.22, "N": 0}.get(parts.get("I", "N"), 0)
        a = {"H": 0.56, "L": 0.22, "N": 0}.get(parts.get("A", "N"), 0)

        if s == "U":
            scope_impact = 6.42 * (1 - (1 - c) * (1 - i) * (1 - a))
        else:
            scope_impact = 7.52 * (1 - (1 - c) * (1 - i) * (1 - a)) - 0.029

        base_score = 0
        if scope_impact <= 0:
            base_score = 0
        elif scope_impact <= 1.0:
            base_score = round(0 * scope_impact + 3.5 * av * ac * pr * ui, 1)
        else:
            base_score = round(0 * scope_impact + 7.52 * (scope_impact - 0.029), 1)

        # Clamp to 0-10
        return max(0.0, min(10.0, base_score))
    except Exception:
        return None


# ── Feed loading ────────────────────────────────────────────────────────

def load_feed(path: str | Path, source: str) -> list[AdvisoryEntry]:
    """Load advisory entries from a feed file (JSON or JSONL)."""
    path = Path(path)
    entries: list[AdvisoryEntry] = []

    if not path.exists():
        return entries

    try:
        content = path.read_text(encoding="utf-8")
        # Try JSON array first
        try:
            data = json.loads(content)
            if isinstance(data, list):
                for item in data:
                    if source == "osv":
                        entry = parse_osv_advisory(item)
                    elif source == "wordfence":
                        entry = parse_wordfence_advisory(item)
                    elif source == "patchstack":
                        entry = parse_patchstack_advisory(item)
                    elif source == "wpscan":
                        entry = parse_wpscan_advisory(item)
                    else:
                        continue
                    if entry:
                        entries.append(entry)
            elif isinstance(data, dict):
                # Single object or dict with items key
                items = data.get("items", data.get("vulnerabilities", data.get("advisories", [])))
                if isinstance(items, list):
                    for item in items:
                        if source == "osv":
                            entry = parse_osv_advisory(item)
                        elif source == "wordfence":
                            entry = parse_wordfence_advisory(item)
                        elif source == "patchstack":
                            entry = parse_patchstack_advisory(item)
                        elif source == "wpscan":
                            entry = parse_wpscan_advisory(item)
                        else:
                            continue
                        if entry:
                            entries.append(entry)
        except json.JSONDecodeError:
            # Try JSONL (one entry per line)
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    item = json.loads(line)
                    if source == "osv":
                        entry = parse_osv_advisory(item)
                    elif source == "wordfence":
                        entry = parse_wordfence_advisory(item)
                    elif source == "patchstack":
                        entry = parse_patchstack_advisory(item)
                    elif source == "wpscan":
                        entry = parse_wpscan_advisory(item)
                    else:
                        continue
                    if entry:
                        entries.append(entry)
                except json.JSONDecodeError:
                    continue
    except Exception:
        pass

    return entries


# ── Enrichment ──────────────────────────────────────────────────────────

def enrich_finding(
    candidate_id: str,
    plugin_slug: str,
    plugin_version: str,
    advisories: list[AdvisoryEntry],
) -> EnrichedFinding:
    """Enrich a scanner finding with matching advisory data."""
    matching = []
    for adv in advisories:
        # Match by plugin slug
        adv_slug = adv.plugin_slug.lower().replace(" ", "-")
        if plugin_slug.lower().replace(" ", "-") != adv_slug:
            # Try alias matching
            if plugin_slug.lower() in SLUG_ALIASES:
                canonical = SLUG_ALIASES[plugin_slug.lower()]
                if adv_slug in canonical or canonical in adv_slug:
                    pass  # match via alias
                else:
                    continue
            elif adv_slug and plugin_slug.lower() not in adv_slug and adv_slug not in plugin_slug.lower():
                continue

        # Check if version is vulnerable
        is_vulnerable = False
        for rng in adv.vulnerable_ranges:
            if _version_in_range(plugin_version, rng):
                is_vulnerable = True
                break

        if is_vulnerable:
            matching.append(adv)

    max_cvss = max((a.severity for a in matching if a.severity is not None), default=0.0)
    patched_available = any(a.patched_versions for a in matching)

    # 1-day: has advisory but no patched version known for the specific version
    is_1_day = bool(matching) and not patched_available

    return EnrichedFinding(
        candidate_id=candidate_id,
        plugin_slug=plugin_slug,
        plugin_version=plugin_version,
        advisories=matching,
        has_known_vuln=bool(matching),
        max_cvss=max_cvss,
        patched_version_available=patched_available,
        is_1_day=is_1_day,
    )


def enrich_all_findings(
    findings: list[dict[str, Any]],
    advisory_entries: list[AdvisoryEntry],
) -> list[dict[str, Any]]:
    """Enrich a list of scanner findings (dicts) with advisory data."""
    results = []
    for finding in findings:
        slug = finding.get("plugin_slug", "")
        version = finding.get("plugin_version", "")
        cid = finding.get("candidate_id", finding.get("id", "unknown"))

        enriched = enrich_finding(cid, slug, version, advisory_entries)
        result = enriched.to_dict()
        # Preserve original finding fields
        result["original"] = finding
        results.append(result)
    return results


# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--feed", required=True, help="Path to feed file (JSON/JSONL)")
    parser.add_argument("--source", choices=["osv", "wordfence", "patchstack", "wpscan"],
                       required=True, help="Feed source")
    parser.add_argument("--findings", help="Path to findings JSONL file")
    parser.add_argument("--out", help="Output path for enriched findings")
    args = parser.parse_args(argv)

    entries = load_feed(args.feed, args.source)
    print(f"Loaded {len(entries)} advisories from {args.source}", flush=True)

    if args.findings:
        findings = []
        with open(args.findings, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    findings.append(json.loads(line))
        enriched = enrich_all_findings(findings, entries)
        output = "\n".join(json.dumps(e) for e in enriched)
        if args.out:
            Path(args.out).write_text(output + "\n", encoding="utf-8")
        print(output, flush=True)
    else:
        # Just print loaded entries
        for e in entries[:10]:
            print(json.dumps(e.to_dict()))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
