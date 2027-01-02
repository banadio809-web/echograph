"""Exact Patchstack npm scope list loading + validation.

Ground truth: ``policies/patchstack-npm-packages-2026-12-01.json``,
copied from APEX ``tools/eligibility/policies/patchstack/
npm-packages-2026-12-01.json`` (Brendan's exact form list pasted
2026-12-19).  Exactly 110 packages are fileable.  Patchstack's live
rules page lists 12 more (122 total) that were NOT in the form list;
they are recorded here as unverified and never pass the gate until
the form shows them.
"""

from __future__ import annotations

import json
from functools import lru_cache
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EXPECTED_PACKAGE_COUNT = 110
SUPPLY_CHAIN_MIN_WEEKLY_DOWNLOADS = 100_000

# Rules-page-only (122-list) packages absent from the 110 form list.
RULES_PAGE_ONLY_UNVERIFIED: tuple[str, ...] = (
    "@tanstack/react-router",
    "@hono/node-server",
    "@auth/core",
    "@clerk/backend",
    "@clerk/nextjs",
    "@neondatabase/serverless",
    "@prisma/client",
    "@modelcontextprotocol/sdk",
    "@modelcontextprotocol/server",
    "@modelcontextprotocol/core",
    "@react-router/node",
    "@react-router/express",
)

_DEFAULT_POLICY = (
    Path(__file__).resolve().parent.parent
    / "policies"
    / "patchstack-npm-packages-2026-12-01.json"
)


class NpmScopeError(ValueError):
    """Raised when the npm scope policy is missing/malformed/not exact."""


@dataclass(frozen=True)
class NpmScope:
    policy_id: str
    effective_from: str
    packages: frozenset[str]
    families: dict[str, tuple[str, ...]]
    rules: dict[str, Any]
    source_path: str

    def is_listed(self, package: str) -> bool:
        """Exact match only: no case-folding, no prefix/family expansion."""
        return package.strip() in self.packages

    def is_rules_page_only(self, package: str) -> bool:
        return package.strip() in RULES_PAGE_ONLY_UNVERIFIED

    def family_of(self, package: str) -> str | None:
        for family, members in self.families.items():
            if package.strip() in members:
                return family
        return None


@lru_cache(maxsize=8)
def _load_npm_scope_cached(path_str: str, _mtime_ns: int, _size: int) -> NpmScope:
    return _load_npm_scope_uncached(Path(path_str))


def clear_npm_scope_cache() -> None:
    """Drop cached scope lists (batch/feed-refresh entrypoints call this
    after rewriting the policy file, so a long-lived process never gates
    against a stale list even if the mtime stamp collides)."""
    _load_npm_scope_cached.cache_clear()


def load_npm_scope(policy_path: Path | str | None = None) -> NpmScope:
    # Default path (99% of calls, incl. per-candidate gate) is cached keyed
    # by (resolved path, mtime_ns, size): a mid-process correction of the
    # scope file is picked up on the next lookup (one stat, no read).
    _p = Path(policy_path) if policy_path is not None else _DEFAULT_POLICY
    try:
        _key = str(_p.resolve())
    except OSError:
        _key = str(_p)
    try:
        _st = _p.stat()
        _stamp = (_st.st_mtime_ns, _st.st_size)
    except OSError:
        _stamp = (0, -1)
    return _load_npm_scope_cached(_key, _stamp[0], _stamp[1])


def _load_npm_scope_uncached(policy_path: Path | str | None = None) -> NpmScope:
    """Load and strictly validate the exact-110 npm scope policy.

    Fail-closed: any count/duplication/family inconsistency raises
    NpmScopeError instead of gating against a guessed list.
    """
    path = Path(policy_path) if policy_path is not None else _DEFAULT_POLICY
    if not path.is_file():
        raise NpmScopeError(f"npm scope policy missing: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise NpmScopeError(f"npm scope policy corrupt: {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise NpmScopeError("npm scope policy root is not an object")
    try:
        from policies.loader import load_json_object as _plane_load_json_object
        from policies.loader import validate_against_schema as _plane_validate
        from policies.loader import default_schema_dir as _plane_schema_dir
        _schema = _plane_load_json_object(
            _plane_schema_dir() / "policies" / "npm_packages.schema.json",
            "npm packages schema")
        _plane_validate(raw, _schema, label="patchstack-npm-packages")
    except Exception as exc:  # fail closed: typo'd key must not silently gate
        raise NpmScopeError(f"npm scope policy failed schema validation: {exc}") from exc
    packages = raw.get("packages")
    if not isinstance(packages, list) or not all(
        isinstance(p, str) and p.strip() == p and p for p in packages
    ):
        raise NpmScopeError("npm scope 'packages' is not a list of clean names")
    if len(packages) != EXPECTED_PACKAGE_COUNT:
        raise NpmScopeError(
            f"npm scope must list exactly {EXPECTED_PACKAGE_COUNT} packages, "
            f"found {len(packages)}; refusing to gate against a non-exact list"
        )
    if len(set(packages)) != len(packages):
        raise NpmScopeError("npm scope packages contain duplicates")
    declared = raw.get("package_count")
    if declared != EXPECTED_PACKAGE_COUNT:
        raise NpmScopeError(
            f"npm scope package_count={declared!r} != {EXPECTED_PACKAGE_COUNT}"
        )
    overlap = set(packages) & set(RULES_PAGE_ONLY_UNVERIFIED)
    if overlap:
        raise NpmScopeError(
            f"rules-page-only unverified packages leaked into the 110 list: {sorted(overlap)}"
        )
    families_raw = raw.get("families") or {}
    families: dict[str, tuple[str, ...]] = {}
    if isinstance(families_raw, dict):
        for family, members in families_raw.items():
            if isinstance(members, list):
                unknown = [m for m in members if m not in packages]
                if unknown:
                    raise NpmScopeError(
                        f"family {family!r} lists non-scope packages: {unknown}"
                    )
                families[str(family)] = tuple(str(m) for m in members)
    rules = raw.get("rules") if isinstance(raw.get("rules"), dict) else {}
    return NpmScope(
        policy_id=str(raw.get("id", "patchstack-npm-packages-2026-12-01")),
        effective_from=str(raw.get("effective_from", "")),
        packages=frozenset(packages),
        families=families,
        rules=rules,
        source_path=str(path),
    )
