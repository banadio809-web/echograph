"""Declarative policy loading, date-window selection, and fail-closed mVDP cache handling."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, replace
from datetime import date, datetime, timezone
from pathlib import Path
from functools import cached_property
from typing import Any


class PolicyLoadError(RuntimeError):
    """Raised when required policy JSON files are missing or malformed."""


@dataclass(frozen=True)
class MvdpCacheState:
    """Validated state of the local Patchstack mVDP index cache."""

    status: str  # "OK" | "MISSING" | "CORRUPT" | "STALE"
    slugs: frozenset[str]
    updated_at: date | None
    age_days: int | None
    warning: str | None = None

    def lookup_slug(self, slug: str) -> str:
        """Return mvdp_status enum value for a normalized plugin slug."""
        if self.status == "OK":
            return "LISTED" if slug.strip().lower() in self.slugs else "UNLISTED"
        if self.status == "STALE":
            # Preserve the last-known fact without granting eligibility.
            return "STALE_LISTED" if slug.strip().lower() in self.slugs else "STALE"
        return self.status


@dataclass(frozen=True)
class PolicyBundle:
    """Loaded policy bundle pinned to an explicit evaluation date.

    The policy dicts inside a bundle are immutable-by-convention:
    ``policy_version`` is a cached_property over them, so mutating a dict
    in place after first access leaves the cached version stale (no error).
    Use ``dataclasses.replace(bundle, ...)`` to change a bundle — that
    creates a fresh instance whose version recomputes once, then caches.
    """

    as_of: date
    wordfence_active: dict[str, Any]
    wordfence_window_name: str
    wordfence_normal: dict[str, Any]
    wordfence_slowdown: dict[str, Any]
    patchstack_standard: dict[str, Any]
    patchstack_mvdp: dict[str, Any]
    own_bounty: dict[str, Any]
    automattic: dict[str, Any]
    mvdp_cache: MvdpCacheState
    npm_stub: dict[str, Any] | None = None

    @cached_property
    def policy_version(self) -> str:
        wf_id = self.wordfence_active.get("policy_id", "wf")
        wf_ver = self.wordfence_active.get("version", "unknown")
        ps_ver = self.patchstack_standard.get("version", "unknown")
        mvdp_ver = self.patchstack_mvdp.get("version", "unknown")
        policies = {
            "wordfence_normal": self.wordfence_normal,
            "wordfence_slowdown": self.wordfence_slowdown,
            "patchstack_standard": self.patchstack_standard,
            "patchstack_mvdp": self.patchstack_mvdp,
            "own_bounty": self.own_bounty,
            "automattic": self.automattic,
            "npm_stub": self.npm_stub,
            "mvdp_cache": {
                "status": self.mvdp_cache.status,
                "updated_at": (self.mvdp_cache.updated_at.isoformat()
                               if self.mvdp_cache.updated_at else None),
                "slugs": sorted(self.mvdp_cache.slugs),
            },
        }
        snapshot = json.dumps(policies, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(snapshot.encode("utf-8")).hexdigest()[:16]
        return (f"{wf_id}:{wf_ver}+ps-std:{ps_ver}+ps-mvdp:{mvdp_ver}"
                f"+snapshot:{digest}")

    def routing_matrix(self) -> dict[str, Any]:
        """Return the active, version-pinned routing rules for review/tools."""
        return routing_matrix(self)


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise PolicyLoadError(f"Required policy file missing ({label}): {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyLoadError(
            f"Failed to parse policy JSON ({label}): {path}: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise PolicyLoadError(
            f"Policy file must contain a JSON object ({label}): {path}"
        )
    return data


def parse_iso_date(value: str) -> date:
    """Parse YYYY-MM-DD, ISO-8601, or WP.org Plugin Info dates to a UTC date.

    WP.org ``last_updated`` looks like ``"2026-12-19 2:59am GMT"`` (also
    ``"2026-12-19 14:59"`` in some payloads). Shadow-3 recall bug: that
    format raised ValueError, so Patchstack-standard freshness always
    read "unknown" and every non-mVDP plugin lost its Patchstack classes
    (stored XSS/SQLi/...), leaving only Wordfence slow-down high-threat.
    """
    raw = value.strip()
    if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
        return date.fromisoformat(raw)
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        dt = None
        for fmt in (
            "%Y-%m-%d %I:%M%p %Z",  # 2026-12-19 2:59am GMT (WP.org API)
            "%Y-%m-%d %I:%M %p %Z",
            "%Y-%m-%d %H:%M %Z",
            "%Y-%m-%d %I:%M%p",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
        ):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            raise
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.date()


def load_mvdp_cache(
    cache_path: Path, as_of: date, max_age_days: int = 7
) -> MvdpCacheState:
    """Load and validate mvdp-index.json with strict fail-closed semantics."""
    if not cache_path.is_file():
        return MvdpCacheState(
            status="MISSING",
            slugs=frozenset(),
            updated_at=None,
            age_days=None,
            warning=(
                f"MVDP_CACHE_FAIL_CLOSED: missing cache at {cache_path}; "
                "assuming NO mVDP eligibility."
            ),
        )

    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return MvdpCacheState(
            status="CORRUPT",
            slugs=frozenset(),
            updated_at=None,
            age_days=None,
            warning=(
                f"MVDP_CACHE_FAIL_CLOSED: corrupt cache ({exc}); "
                "assuming NO mVDP eligibility."
            ),
        )

    if not isinstance(raw, dict):
        return MvdpCacheState(
            status="CORRUPT",
            slugs=frozenset(),
            updated_at=None,
            age_days=None,
            warning=(
                "MVDP_CACHE_FAIL_CLOSED: cache root is not a JSON object; "
                "assuming NO mVDP eligibility."
            ),
        )

    updated_raw = raw.get("updated_at")
    slugs_raw = raw.get("slugs")
    if not isinstance(updated_raw, str) or not isinstance(slugs_raw, list):
        return MvdpCacheState(
            status="CORRUPT",
            slugs=frozenset(),
            updated_at=None,
            age_days=None,
            warning=(
                "MVDP_CACHE_FAIL_CLOSED: cache missing valid 'updated_at' or "
                "'slugs' list; assuming NO mVDP eligibility."
            ),
        )

    if not all(isinstance(s, str) for s in slugs_raw):
        return MvdpCacheState(
            status="CORRUPT",
            slugs=frozenset(),
            updated_at=None,
            age_days=None,
            warning=(
                "MVDP_CACHE_FAIL_CLOSED: non-string entry in 'slugs'; "
                "assuming NO mVDP eligibility."
            ),
        )

    try:
        updated_date = parse_iso_date(updated_raw)
    except ValueError as exc:
        return MvdpCacheState(
            status="CORRUPT",
            slugs=frozenset(),
            updated_at=None,
            age_days=None,
            warning=(
                f"MVDP_CACHE_FAIL_CLOSED: invalid 'updated_at' timestamp ({exc}); "
                "assuming NO mVDP eligibility."
            ),
        )

    age_days = (as_of - updated_date).days
    normalized_slugs = frozenset(
        s.strip().lower() for s in slugs_raw if s.strip()
    )
    if age_days > max_age_days:
        # Stale != absent: keep last-known slugs so evaluators can tell
        # listed-in-stale-cache from never-listed and route via REVIEW
        # instead of silently PARK-ing everything (offline cliff).
        # Stale listings are never auto-eligible (lookup -> STALE_LISTED).
        return MvdpCacheState(
            status="STALE",
            slugs=normalized_slugs,
            updated_at=updated_date,
            age_days=age_days,
            warning=(
                f"MVDP_CACHE_STALE: cache is {age_days}d old "
                f"(> {max_age_days}d TTL); last-known listings kept for "
                "provenance but NOT auto-eligible -- refresh mVDP index."
            ),
        )

    return MvdpCacheState(
        status="OK",
        slugs=normalized_slugs,
        updated_at=updated_date,
        age_days=age_days,
        warning=None,
    )


def select_wordfence_window(
    wordfence_normal: dict[str, Any],
    wordfence_slowdown: dict[str, Any],
    as_of: date,
) -> tuple[dict[str, Any], str]:
    """Return active Wordfence policy dict and window label for ``as_of``."""
    window = wordfence_slowdown.get("active_window")
    if isinstance(window, dict):
        start_raw = window.get("start_date")
        end_raw = window.get("end_date")
        if isinstance(start_raw, str) and isinstance(end_raw, str):
            start_d = parse_iso_date(start_raw)
            end_d = parse_iso_date(end_raw)
            if start_d <= as_of <= end_d:
                return wordfence_slowdown, "wordfence-slowdown"
    return wordfence_normal, "wordfence-normal"


_BUNDLE_FILES = (
    "wordfence-normal.json", "wordfence-slowdown.json",
    "patchstack-standard.json", "patchstack-mvdp.json",
    "own-bounty.json", "automattic-prefixes.json", "npm-scope-v2-stub.json",
)

_BUNDLE_CACHE: dict[tuple, PolicyBundle] = {}


def _file_stamp_sha(path: Path) -> tuple:
    try:
        st = path.stat()
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        return (st.st_mtime_ns, st.st_size, sha)
    except OSError:
        return (None, None, None)


def _copy_bundle(bundle: PolicyBundle) -> PolicyBundle:
    return replace(
        bundle,
        wordfence_active=copy.deepcopy(bundle.wordfence_active),
        wordfence_normal=copy.deepcopy(bundle.wordfence_normal),
        wordfence_slowdown=copy.deepcopy(bundle.wordfence_slowdown),
        patchstack_standard=copy.deepcopy(bundle.patchstack_standard),
        patchstack_mvdp=copy.deepcopy(bundle.patchstack_mvdp),
        own_bounty=copy.deepcopy(bundle.own_bounty),
        automattic=copy.deepcopy(bundle.automattic),
        npm_stub=copy.deepcopy(bundle.npm_stub),
    )


def clear_policy_bundle_cache() -> None:
    _BUNDLE_CACHE.clear()


def load_policy_bundle(
    policy_dir: Path | str,
    as_of: date | None = None,
    mvdp_index_path: Path | str | None = None,
) -> PolicyBundle:
    """Cached wrapper (S8 step 3): stamp+hash-keyed per (dir, as_of, mvdp path).

    Returns a deep-copied bundle so callers may mutate policy dicts
    without poisoning the cached pristine copy; any file edit changes
    the key and reloads.
    """
    base = Path(policy_dir)
    eval_date = as_of or date.today()
    cache_path = (
        Path(mvdp_index_path) if mvdp_index_path is not None
        else base / "mvdp-index.json"
    )
    files_key = tuple(_file_stamp_sha(base / name) for name in _BUNDLE_FILES)
    key = (str(base.resolve()), eval_date.isoformat(), str(cache_path.resolve())
           if cache_path.is_file() else str(cache_path),
           _file_stamp_sha(cache_path), files_key)
    cached = _BUNDLE_CACHE.get(key)
    if cached is not None:
        return _copy_bundle(cached)
    bundle = _load_policy_bundle_uncached(policy_dir, as_of, mvdp_index_path)
    _BUNDLE_CACHE[key] = _copy_bundle(bundle)
    return bundle


def _load_policy_bundle_uncached(
    policy_dir: Path | str,
    as_of: date | None = None,
    mvdp_index_path: Path | str | None = None,
) -> PolicyBundle:
    """Load all declarative policy JSON files from ``policy_dir``.

    Every file is schema-validated fail-closed through the single policy
    plane (policies/manifest.json + schema/policies/*.schema.json): a
    typo'd key or missing required key raises PolicyLoadError instead of
    being silently ignored.
    """
    base = Path(policy_dir)
    eval_date = as_of or date.today()
    from policies.loader import PolicyValidationError as _PlanePolicyValidationError
    from policies.loader import load_policy as _plane_load_policy
    _eligibility = ("wordfence-normal", "wordfence-slowdown",
                    "patchstack-standard", "patchstack-mvdp")
    try:
        for _name in _eligibility:
            _plane_load_policy(_name, policies_dir=base)
        for _name in ("own-bounty", "automattic-prefixes"):
            _plane_load_policy(_name, policies_dir=base)
    except _PlanePolicyValidationError as exc:
        raise PolicyLoadError(str(exc)) from exc

    wf_normal = _read_json_object(
        base / "wordfence-normal.json", "wordfence-normal"
    )
    wf_slowdown = _read_json_object(
        base / "wordfence-slowdown.json", "wordfence-slowdown"
    )
    ps_std = _read_json_object(
        base / "patchstack-standard.json", "patchstack-standard"
    )
    ps_mvdp = _read_json_object(
        base / "patchstack-mvdp.json", "patchstack-mvdp"
    )
    own_bounty = _read_json_object(base / "own-bounty.json", "own-bounty")
    automattic = _read_json_object(
        base / "automattic-prefixes.json", "automattic-prefixes"
    )

    wf_active, wf_window_name = select_wordfence_window(
        wf_normal, wf_slowdown, eval_date
    )

    max_age_days = int(ps_mvdp.get("cache_max_age_days", 7))
    cache_path = (
        Path(mvdp_index_path)
        if mvdp_index_path is not None
        else base / "mvdp-index.json"
    )
    mvdp_cache = load_mvdp_cache(
        cache_path, eval_date, max_age_days=max_age_days
    )

    npm_stub_path = base / "npm-scope-v2-stub.json"
    npm_stub: dict[str, Any] | None = None
    if npm_stub_path.is_file():
        try:
            _plane_load_policy("npm-scope-v2-stub", policies_dir=base)
        except _PlanePolicyValidationError as exc:
            raise PolicyLoadError(str(exc)) from exc
        npm_stub = _read_json_object(npm_stub_path, "npm-scope-v2-stub")

    return PolicyBundle(
        as_of=eval_date,
        wordfence_active=wf_active,
        wordfence_window_name=wf_window_name,
        wordfence_normal=wf_normal,
        wordfence_slowdown=wf_slowdown,
        patchstack_standard=ps_std,
        patchstack_mvdp=ps_mvdp,
        own_bounty=own_bounty,
        automattic=automattic,
        mvdp_cache=mvdp_cache,
        npm_stub=npm_stub,
    )


def routing_matrix(bundle: PolicyBundle) -> dict[str, Any]:
    """Expose policy inputs without reimplementing Cog 2 decision logic."""
    def route(policy: dict[str, Any], decision: str) -> dict[str, Any]:
        keys = (
            "policy_id", "version", "program", "tier", "allowed_roles",
            "excluded_roles", "class_tiers", "install_floors",
            "install_rules", "accepted_classes", "rejected_classes",
            "near_default_required", "max_attack_complexity",
            "max_staleness_days", "active_window", "conditional_classes",
            "own_bounty_closes_scope")
        return {
            key: policy[key] for key in keys if key in policy
        } | {"decision": decision}

    return {
        "as_of": bundle.as_of.isoformat(),
        "policy_version": bundle.policy_version,
        "active_wordfence_window": bundle.wordfence_window_name,
        "mvdp_cache": {
            "status": bundle.mvdp_cache.status,
            "updated_at": (bundle.mvdp_cache.updated_at.isoformat()
                           if bundle.mvdp_cache.updated_at else None),
            "age_days": bundle.mvdp_cache.age_days,
            "warning": bundle.mvdp_cache.warning,
        },
        "precedence": [
            "Automattic ownership routes to HackerOne",
            "own-program match routes to that program",
            "high attacker privilege and rejected classes park",
            "fresh listed mVDP is evaluated before Wordfence/standard",
            "Wordfence active policy is evaluated before Patchstack Standard",
        ],
        "route_semantics": (
            "Each row is a conditional policy route, not a final decision; "
            "the Cog 2 evaluator resolves all plugin, class, privilege, "
            "install, date, and cache conditions."),
        "routes": [
            {**route(bundle.wordfence_active, "ROUTE_WORDFENCE"),
             "condition": "active Wordfence window and all policy gates pass"},
            {**route(bundle.patchstack_standard, "ROUTE_PATCHSTACK"),
             "condition": "mVDP is not an active matching route and standard gates pass"},
            {**route(bundle.patchstack_mvdp, "ROUTE_PATCHSTACK"),
             "condition": "mVDP cache is fresh, valid, lists the slug, and gates pass"},
            {
                "policy_id": bundle.automattic.get("matcher_id"),
                "version": bundle.automattic.get("version", "unknown"),
                "exact_slugs": bundle.automattic.get("exact_slugs", []),
                "prefixes": bundle.automattic.get("prefixes", []),
                "decision": "ROUTE_HACKERONE",
                "condition": "component ownership matcher succeeds",
            },
            {
                "policy_id": bundle.own_bounty.get("registry_id"),
                "version": bundle.own_bounty.get("version", "unknown"),
                "programs": sorted(
                    bundle.own_bounty.get("programs", {}).keys()),
                "decision": "ROUTE_OWN_PROGRAM",
                "condition": "plugin slug matches a registered own-program entry",
            },
            {"decision": "PARK",
             "condition": "no active route qualifies after policy evaluation"},
        ],
        "routing_authority": "Cog 2 evaluator; research ranking is separate",
    }
