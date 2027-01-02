"""Decision layer: root-cause collapse, known/dup control, EV queue (report §9).

Turns sink-shaped survivor rows into *groups* (one report per root cause),
checks known-vulnerability/duplicate state, applies the Wordfence/Patchstack
routing matrix, and ranks groups by expected value instead of CVSS alone.

Fail-closed discipline mirrors the rest of the harness: unknown evidence
stays unknown (None), never an optimistic default. A group with
known_check == "unrun" cannot be marked ready-to-prove.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable, Mapping, Protocol


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _slugify(text: str) -> str:
    text = unicodedata.normalize("NFKD", str(text or "unknown")).lower()
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return text[:80] or "unknown"


# ---------------------------------------------------------------------------
# Root-cause grouping (§9.2)
# ---------------------------------------------------------------------------

_VENDOR_PATH_RE = re.compile(
    r"(?:^|[\\/])(vendor|libs?|lib|includes[\\/]google|third[-_]?party)(?:[\\/]|$)",
    re.IGNORECASE,
)


def component_of(finding: Any) -> str:
    """Affected component: enclosing library dir if vendored, else plugin file stem."""
    path = str(_get(finding, "file_path", "") or "").replace("\\", "/")
    parts = [p for p in path.split("/")] if path else []
    for i, part in enumerate(parts):
        if part.lower() in {"vendor", "lib", "libs", "library", "third-party", "third_party"}:
            return "/".join(parts[i:i + 2]) or part
    name = parts[-1] if parts else ""
    return name[:-4] if name.lower().endswith(".php") else (name or "unknown")


def is_library_code(finding: Any) -> bool:
    path = str(_get(finding, "file_path", "") or "").replace("\\", "/")
    return bool(_VENDOR_PATH_RE.search("/" + path))


def component_fingerprint(finding: Any) -> str:
    """Stable cross-plugin fingerprint of the affected component.

    Normalized (slug/version/whitespace stripped) file identity so the same
    bundled library shipped in two plugins correlates (§9.2 clone case: the
    google-apps-login / google-sitemap-plugin Google-client rows).
    """
    path = str(_get(finding, "file_path", "") or "").replace("\\", "/").lower()
    stem = path.rsplit("/", 1)[-1]
    return hashlib.sha256(_slugify(stem).encode()).hexdigest()[:16]


def group_key(finding: Any) -> tuple[str, str, str, str]:
    """(entrypoint, missing guard, component, sink class) — NOT file:line."""
    entry = _slugify(str(_get(finding, "entrypoint", "") or _get(finding, "entry_point", "") or "unknown-entry"))
    guard = _slugify(str(_get(finding, "missing_control", "") or "unknown-guard"))
    comp = _slugify(component_of(finding))
    sink = _slugify(str(_get(finding, "sink_type", "") or _get(finding, "vulnerability_type", "") or "unknown-sink"))
    return (entry, guard, comp, sink)


def group_id_for(key: tuple[str, str, str, str]) -> str:
    return "grp_" + hashlib.sha256("|".join(key).encode()).hexdigest()[:16]


@dataclass
class RootCauseGroup:
    group_id: str
    key: tuple[str, str, str, str]
    plugin_slug: str
    component: str
    component_fingerprint: str
    finding_ids: list[str] = field(default_factory=list)
    vuln_class: str = "unknown"
    actors: list[str] = field(default_factory=list)
    is_library: bool = False
    cross_plugin_slugs: list[str] = field(default_factory=list)
    representative_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["key"] = list(self.key)
        return d


def collapse_root_causes(findings: Iterable[Any]) -> list[RootCauseGroup]:
    """Collapse sink rows into root-cause groups (one report per group)."""
    groups: dict[tuple[str, str, str, str], RootCauseGroup] = {}
    fp_to_slugs: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        key = group_key(f)
        slug = str(_get(f, "plugin_slug", "unknown") or "unknown")
        fid = str(_get(f, "finding_id", "") or _get(f, "path_id", "") or "")
        if key not in groups:
            groups[key] = RootCauseGroup(
                group_id=group_id_for(key), key=key, plugin_slug=slug,
                component=component_of(f),
                component_fingerprint=component_fingerprint(f),
                vuln_class=str(_get(f, "vulnerability_type", "") or _get(f, "sink_type", "unknown")),
                is_library=is_library_code(f),
            )
        g = groups[key]
        if fid and fid not in g.finding_ids:
            g.finding_ids.append(fid)
        actor = str(_get(f, "actor", "") or _get(f, "auth_context", "") or "unknown")
        if actor not in g.actors:
            g.actors.append(actor)
        fp_to_slugs[g.component_fingerprint].add(slug)
        if slug not in g.cross_plugin_slugs:
            g.cross_plugin_slugs.append(slug)
    for g in groups.values():
        # Representative-only-when-library rule is applied at reporting-target
        # selection; keep every sibling id for evidence either way.
        g.representative_id = g.finding_ids[0] if g.finding_ids else ""
    return sorted(groups.values(), key=lambda g: (-len(g.finding_ids), g.group_id))


def correlate_components(groups: Iterable[RootCauseGroup]) -> dict[str, list[str]]:
    """component_fingerprint -> group_ids sharing that component across plugins."""
    out: dict[str, list[str]] = defaultdict(list)
    for g in groups:
        out[g.component_fingerprint].append(g.group_id)
    return {k: sorted(v) for k, v in out.items() if len(v) > 1}


def select_reporting_target(group_ids: Iterable[str], groups: Iterable[RootCauseGroup],
                            installs: Mapping[str, int | None]) -> str | None:
    """Pick ONE plugin to report a shared-component bug against (§9.2):
    highest installs wins; unknown installs lose to known; tie -> first slug."""
    by_id = {g.group_id: g for g in groups}
    cands = [by_id[g] for g in group_ids if g in by_id]
    if not cands:
        return None
    def rank(g: RootCauseGroup):
        n = installs.get(g.plugin_slug)
        return (n is not None, n or -1, g.plugin_slug)
    return max(cands, key=rank).plugin_slug


# ---------------------------------------------------------------------------
# Known-vulnerability & duplicate control (§9.4)
# ---------------------------------------------------------------------------

class KnownIndex(Protocol):
    def lookup(self, slug: str, vuln_class: str, version: str) -> Mapping[str, Any] | None: ...


class InMemoryKnownIndex:
    """Advisory/CVE + submitted-duplicate index over plain dict records."""

    def __init__(self, records: Iterable[Mapping[str, Any]] = ()) -> None:
        self._rows = [dict(r) for r in records]

    def lookup(self, slug: str, vuln_class: str, version: str) -> Mapping[str, Any] | None:
        for r in self._rows:
            if str(r.get("slug", "")).lower() != slug.lower():
                continue
            if vuln_class and str(r.get("vuln_class", "")).lower() not in (vuln_class.lower(), "", "*"):
                continue
            # version range: [introduced, fixed)
            lo, hi = str(r.get("introduced", "")), str(r.get("fixed_in", ""))
            if lo and _ver(version) < _ver(lo):
                continue
            if hi and _ver(version) >= _ver(hi) and version:
                continue
            return r
        return None


def _ver(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", str(v or ""))
    return tuple(int(p) for p in parts) if parts else (0,)


@dataclass
class KnownCheck:
    status: str = "unrun"          # unrun|clear|known|duplicate|fixed
    advisory: str = ""
    fixed_in: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def known_check(group: RootCauseGroup, finding: Any, index: KnownIndex | None) -> KnownCheck:
    """Run advisory + duplicate + changelog checks for one group."""
    if index is None:
        return KnownCheck(status="unrun", detail="no advisory/dup index configured")
    slug = str(_get(finding, "plugin_slug", group.plugin_slug) or group.plugin_slug)
    rec = index.lookup(slug, group.vuln_class, str(_get(finding, "version", "") or ""))
    if rec is None:
        return KnownCheck(status="clear", detail="no advisory/dup match")
    if str(rec.get("kind", "")).lower() == "duplicate":
        return KnownCheck(status="duplicate", advisory=str(rec.get("id", "")),
                          fixed_in=str(rec.get("fixed_in", "")), detail=str(rec.get("detail", "")))
    if rec.get("fixed_in"):
        return KnownCheck(status="fixed", advisory=str(rec.get("id", "")),
                          fixed_in=str(rec["fixed_in"]), detail="patched in fixed_in; route to bypass-retest")
    return KnownCheck(status="known", advisory=str(rec.get("id", "")), detail=str(rec.get("detail", "")))


# ---------------------------------------------------------------------------
# Scope routing matrix (§9.5) — data-driven, no hard-coded thresholds here
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScopeRule:
    program: str                     # wordfence|patchstack
    min_installs: int | None = None
    classes: frozenset[str] | None = None   # None = any class
    max_privilege: str = "subscriber"       # none<customer<subscriber<...<admin


_PRIV_ORDER = {"none": 0, "unauthenticated": 0, "customer": 1, "subscriber": 2,
               "contributor": 3, "author": 4, "editor": 5, "shop_manager": 6,
               "administrator": 7, "admin": 8, "unknown": -1}


def route_group(vuln_class: str, actor: str, installs: int | None,
                rules: Iterable[ScopeRule]) -> str:
    """Return wordfence|patchstack|both|neither|unknown from the matrix.

    Unknown installs/actor never route to a program (fail-closed, §9.5):
    they return "unknown" so the group is held for evidence, not dropped.
    """
    if actor not in _PRIV_ORDER or actor == "unknown":
        return "unknown"
    allowed: list[str] = []
    for rule in rules:
        if rule.classes is not None and vuln_class.lower() not in rule.classes:
            continue
        if _PRIV_ORDER.get(actor, -1) > _PRIV_ORDER.get(rule.max_privilege, 99):
            continue
        if rule.min_installs is not None:
            if installs is None:
                return "unknown"
            if installs < rule.min_installs:
                continue
        allowed.append(rule.program)
    if len(allowed) == 2:
        return "both"
    return allowed[0] if allowed else "neither"


# ---------------------------------------------------------------------------
# Expected-value queue (§9.3)
# ---------------------------------------------------------------------------

# Conservative P(real) priors by triage mode/class until §12 labels calibrate.
P_REAL_PRIOR: dict[str, float] = {
    "authenticated_rce": 0.35, "auth_bypass": 0.30, "sqli": 0.25,
    "options_update": 0.15, "file_upload": 0.20, "file_read": 0.10,
    "file_delete": 0.10, "xss": 0.20, "idor": 0.15, "auth_session": 0.10,
}
MOCK_P_REAL_CAP = 0.15


@dataclass
class EVTerms:
    p_real: float
    p_not_known: float
    p_in_scope: float
    payout_usd: float
    proof_minutes: float
    hourly_cost_usd: float = 0.0
    slot_cost_usd: float = 0.0

    @property
    def ev_usd(self) -> float:
        return (self.p_real * self.p_not_known * self.p_in_scope * self.payout_usd
                - (self.proof_minutes / 60.0) * self.hourly_cost_usd - self.slot_cost_usd)

    def to_dict(self) -> dict[str, float]:
        return {**asdict(self), "ev_usd": round(self.ev_usd, 4)}


def payout_band(vuln_class: str, actor: str, installs: int | None,
                table: Mapping[str, float] | None = None) -> float:
    """Configurable payout table; unknown class/installs -> 0 (no invented money)."""
    if table:
        for key in (vuln_class.lower(), f"{vuln_class.lower()}:{actor.lower()}", "*"):
            if key in table:
                return float(table[key])
    return 0.0


def score_group(group: RootCauseGroup, finding: Any, *, installs: int | None,
                known_status: str, routing: str,
                payout_table: Mapping[str, float] | None = None,
                proof_minutes: float = 60.0, hourly_cost_usd: float = 0.0,
                slot_cost_usd: float = 0.0, p_real: float | None = None) -> EVTerms:
    vuln = str(_get(finding, "vulnerability_type", "") or group.vuln_class or "").lower()
    pri = p_real if p_real is not None else P_REAL_PRIOR.get(vuln, 0.10)
    if str(_get(finding, "triage_mode", "")) == "mock" or not _get(finding, "reachability_evaluated", False):
        pri = min(pri, MOCK_P_REAL_CAP)
    p_known = {"clear": 0.9, "known": 0.05, "duplicate": 0.0, "fixed": 0.1, "unrun": 0.5}.get(known_status, 0.5)
    p_scope = {"wordfence": 0.9, "patchstack": 0.9, "both": 0.95, "neither": 0.0, "unknown": 0.3}.get(routing, 0.3)
    actor = str(_get(finding, "actor", "") or _get(finding, "auth_context", "unknown"))
    return EVTerms(
        p_real=round(max(0.0, min(1.0, pri)), 4), p_not_known=p_known, p_in_scope=p_scope,
        payout_usd=payout_band(vuln, actor, installs, payout_table),
        proof_minutes=float(proof_minutes), hourly_cost_usd=float(hourly_cost_usd),
        slot_cost_usd=float(slot_cost_usd))


def rank_groups(scored: Iterable[tuple[RootCauseGroup, EVTerms]]) -> list[tuple[RootCauseGroup, EVTerms]]:
    return sorted(scored, key=lambda t: (-t[1].ev_usd, t[0].group_id))


def queue_summary(groups: Iterable[RootCauseGroup], evs: Mapping[str, EVTerms]) -> dict[str, Any]:
    sizes = [len(g.finding_ids) for g in groups]
    return {
        "groups": len(sizes),
        "findings": sum(sizes),
        "collapse_ratio": round(sum(sizes) / len(sizes), 2) if sizes else 0.0,
        "top_ev": [gid for gid, _ in sorted(((k, v.ev_usd) for k, v in evs.items()), key=lambda t: -t[1])[:20]],
    }
