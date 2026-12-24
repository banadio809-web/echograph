"""Declarative policy loading, date-window selection, and fail-closed mVDP cache handling."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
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
        if self.status != "OK":
            return self.status
        return "LISTED" if slug.strip().lower() in self.slugs else "UNLISTED"


@dataclass(frozen=True)
class PolicyBundle:
    """Loaded policy bundle pinned to an explicit evaluation date."""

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

    @property
    def policy_version(self) -> str:
        wf_id = self.wordfence_active.get("policy_id", "wf")
        wf_ver = self.wordfence_active.get("version", "unknown")
        ps_ver = self.patchstack_standard.get("version", "unknown")
        mvdp_ver = self.patchstack_mvdp.get("version", "unknown")
        return f"{wf_id}:{wf_ver}+ps-std:{ps_ver}+ps-mvdp:{mvdp_ver}"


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
    if age_days > max_age_days:
        return MvdpCacheState(
            status="STALE",
            slugs=frozenset(),
            updated_at=updated_date,
            age_days=age_days,
            warning=(
                f"MVDP_CACHE_FAIL_CLOSED: cache is {age_days}d old "
                f"(> {max_age_days}d TTL); assuming NO mVDP eligibility."
            ),
        )

    normalized_slugs = frozenset(
        s.strip().lower() for s in slugs_raw if s.strip()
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


def load_policy_bundle(
    policy_dir: Path | str,
    as_of: date | None = None,
    mvdp_index_path: Path | str | None = None,
) -> PolicyBundle:
    """Load all declarative policy JSON files from ``policy_dir``."""
    base = Path(policy_dir)
    eval_date = as_of or date.today()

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
