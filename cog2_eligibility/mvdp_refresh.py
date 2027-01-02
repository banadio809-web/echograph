"""Refresh the local Patchstack mVDP slug index (policies/mvdp-index.json).

Source: https://vdp.patchstack.com/api/database/vdp?page=N
Response shape: {"featured": {"results": [...]},
    "recentlyAdded": {"results": [...], "pagination": {"last_page": N, "total": N}},
    "total": N}
Each result: {"slug": ..., "kind": "Plugin"|"Theme", ...}
Plugins only (themes excluded, matching the existing index contract).
Fail-closed: refuses to write a truncated/empty index on any page error.
"""
from __future__ import annotations
import json
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

API_URL = "https://vdp.patchstack.com/api/database/vdp"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
INDEX_ID = "patchstack-mvdp-index"

def _fetch_page(page: int, timeout: float = 30.0) -> dict[str, Any]:
    req = urllib.request.Request(f"{API_URL}?page={page}", headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))

def fetch_mvdp_slugs(fetch_page: Callable[[int], dict[str, Any]] | None = None) -> tuple[list[str], dict[str, Any]]:
    fetch_page = fetch_page or _fetch_page
    slugs: set[str] = set()
    first = fetch_page(1)
    def harvest(payload: dict[str, Any]) -> None:
        for section in ("featured", "recentlyAdded"):
            block = payload.get(section) or {}
            for row in block.get("results") or []:
                if not isinstance(row, dict):
                    continue
                if str(row.get("kind", "Plugin")).lower() != "plugin":
                    continue
                slug = str(row.get("slug") or "").strip().lower()
                if slug:
                    slugs.add(slug)
    harvest(first)
    pag = (first.get("recentlyAdded") or {}).get("pagination") or {}
    last_page = int(pag.get("last_page") or 1)
    total = first.get("total")
    for page in range(2, last_page + 1):
        harvest(fetch_page(page))
    if total is not None and len(slugs) > int(total) + 500:
        raise ValueError(f"mVDP slug count {len(slugs)} implausibly exceeds API total {total}")
    return sorted(slugs), {"last_page": last_page, "total": total, "pages_fetched": last_page}

def refresh_mvdp_index(
    index_path: str | Path | None = None,
    *,
    fetch_page=None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Fetch, validate, atomically write policies/mvdp-index.json. Returns summary."""
    root = Path(__file__).resolve().parent.parent
    target = Path(index_path) if index_path else root / "policies" / "mvdp-index.json"
    slugs, meta = fetch_mvdp_slugs(fetch_page)
    if len(slugs) < 100:
        raise ValueError(f"Refusing to write mVDP index with only {len(slugs)} slugs (truncated fetch?)")
    ts = (now or datetime.now(timezone.utc)).isoformat()
    payload = {
        "index_id": INDEX_ID,
        "updated_at": ts,
        "source": f"{API_URL}?page=N (featured + recentlyAdded, plugins only)",
        "note": (
            "Live index refreshed by cog2_eligibility.mvdp_refresh; fail-closed >7d. "
            "Run scripts/watch_feeds.py --refresh-mvdp-installs "
            "(or the daily scheduled workflow) to refresh."
        ),
        "slug_count": len(slugs),
        "slugs": slugs,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(target)
    return {"path": str(target), "slug_count": len(slugs), "updated_at": ts, **meta}

def is_index_stale(
    index_path: str | Path | None = None,
    *,
    max_age_days: int = 7,
    as_of: datetime | None = None,
) -> dict[str, Any]:
    root = Path(__file__).resolve().parent.parent
    target = Path(index_path) if index_path else root / "policies" / "mvdp-index.json"
    if not target.is_file():
        return {"stale": True, "reason": f"missing: {target}", "age_days": None, "updated_at": None}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        updated = raw.get("updated_at")
        from .policy_loader import parse_iso_date
        updated_date = parse_iso_date(updated) if isinstance(updated, str) else None
    except Exception as exc:
        return {"stale": True, "reason": f"corrupt: {exc}", "age_days": None, "updated_at": None}
    if updated_date is None:
        return {"stale": True, "reason": "missing/invalid updated_at", "age_days": None, "updated_at": None}
    age = ((as_of or datetime.now(timezone.utc)).date() - updated_date).days
    return {
        "stale": age > max_age_days,
        "age_days": age,
        "updated_at": updated_date.isoformat(),
        "reason": (
            f"{age}d old (> {max_age_days}d TTL)"
            if age > max_age_days
            else "fresh"
        ),
    }

def main(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="cog2-mvdp-refresh", description=__doc__)
    p.add_argument("--index", type=Path, default=None, help="Target mvdp-index.json (default policies/mvdp-index.json)")
    p.add_argument("--check", action="store_true", help="Only report staleness; exit 1 if stale/missing/corrupt")
    args = p.parse_args(argv)
    if args.check:
        st = is_index_stale(args.index)
        print(json.dumps(st, indent=2))
        return 1 if st["stale"] else 0
    try:
        summary = refresh_mvdp_index(args.index)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    print(json.dumps(summary, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
