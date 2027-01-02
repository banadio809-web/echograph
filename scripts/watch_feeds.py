#!/usr/bin/env python3
"""Feed watcher + cache refresher for wp-audit-harness (stdlib only).

Watches the things that actually go stale:
- policies/mvdp-index.json (Patchstack mVDP, 7-day TTL) -> auto-refresh
- installs cache (WP.org enrichment cache, 7-day TTL) -> auto-refresh when stale
- Psalm / Opengrep / PHP-Parser releases, arXiv (research feeds, hash-deduped)

Scheduler: --loop --interval-hours N (default 24h) polls forever; --once
(default) does a single pass and exits nonzero on failure. Scheduled use:
.github/workflows/feed-watch.yml (daily cron) or a local Task Scheduler /
systemd timer invoking --once --refresh-stale.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import sys as _sys
from pathlib import Path as _P
_root = _P(__file__).resolve().parent.parent
if str(_root) not in _sys.path:
    _sys.path.insert(0, str(_root))

FEEDS: dict[str, str] = {
    "psalm_releases": "https://api.github.com/repos/vimeo/psalm/releases?per_page=3",
    "opengrep_releases": "https://api.github.com/repos/opengrep/opengrep/releases?per_page=3",
    "php_parser_releases": "https://api.github.com/repos/nikic/PHP-Parser/releases?per_page=3",
    "arxiv_php_security": "https://export.arxiv.org/api/query?search_query=all:PHP+AND+all:vulnerability&sortBy=submittedDate&max_results=5",
}
MVDP_TTL_DAYS = 7
INSTALLS_CACHE = Path(".wp-audit-cache/installs_cache.json")
INSTALLS_TTL_DAYS = 7.0

def load_state(state_path: Path) -> dict[str, str]:
    if state_path.is_file():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(
                f"WARNING: corrupt feed state at {state_path}: {exc}; starting fresh",
                file=sys.stderr,
            )
            return {}
        if not isinstance(data, dict):
            print(
                f"WARNING: corrupt feed state at {state_path}: not a JSON object; starting fresh",
                file=sys.stderr,
            )
            return {}
        return {str(k): str(v) for k, v in data.items()}
    return {}

def save_state(state_path: Path, state: dict[str, str]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + chr(10), encoding="utf-8")

def mvdp_staleness() -> dict:
    try:
        from cog2_eligibility.mvdp_refresh import is_index_stale
        return is_index_stale(max_age_days=MVDP_TTL_DAYS)
    except Exception as exc:
        return {"stale": True, "reason": f"check failed: {exc}", "age_days": None, "updated_at": None}

def installs_staleness(cache_path: Path = INSTALLS_CACHE) -> dict:
    if not cache_path.is_file():
        return {"stale": True, "reason": f"missing: {cache_path}", "age_days": None}
    try:
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"stale": True, "reason": f"corrupt: {exc}", "age_days": None}
    stamps = []
    for entry in (cache or {}).values():
        if isinstance(entry, dict) and entry.get("fetched_at"):
            try:
                stamps.append(
                    datetime.fromisoformat(
                        str(entry["fetched_at"]).replace("Z", "+00:00")
                    )
                )
            except ValueError:
                pass
    if not stamps:
        return {"stale": True, "reason": "no fetched_at in cache", "age_days": None}
    newest = max(stamps)
    if newest.tzinfo is None:
        newest = newest.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - newest).total_seconds() / 86400.0
    return {
        "stale": age > INSTALLS_TTL_DAYS,
        "age_days": round(age, 2),
        "reason": (
            f"{age:.1f}d old (> {INSTALLS_TTL_DAYS}d TTL)"
            if age > INSTALLS_TTL_DAYS
            else "fresh"
        ),
    }

def refresh_mvdp() -> dict[str, str]:
    try:
        from cog2_eligibility.mvdp_refresh import refresh_mvdp_index
        s = refresh_mvdp_index()
        # Long-running --loop process: drop caches that pin policy files.
        for _mod, _fn in (("npm_leg.scope", "clear_npm_scope_cache"),
                          ("cog2_eligibility.policy_loader", "clear_policy_bundle_cache"),
                          ("policies.loader", "clear_policy_caches"),
                          ("cog6_export.dedupe", "clear_dedupe_cache_parse_cache")):
            try:
                getattr(__import__(_mod, fromlist=[_fn]), _fn)()
            except Exception:
                pass
        return {"mvdp": f"refreshed: {s['slug_count']} slugs at {s['updated_at']}"}
    except Exception as exc:
        return {"mvdp": f"error: {exc}"[:300]}

def refresh_installs(cache_path: Path = INSTALLS_CACHE) -> dict[str, str]:
    try:
        from wp_audit_harness.echograph import installs as _installs
    except Exception as exc:
        return {"installs": f"error: echograph.installs unavailable: {exc}"[:300]}
    refresh = getattr(_installs, "refresh_installs_cache", None)
    if refresh is None:
        st = installs_staleness(cache_path)
        if st["stale"]:
            return {"installs": f"stale: {st['reason']}; run wp_audit_harness.echograph.installs to refresh"}
        return {"installs": "fresh"}
    try:
        return {"installs": f"refreshed: {refresh()}"[:300]}
    except Exception as exc:
        return {"installs": f"error: {exc}"[:300]}

def refresh_mvdp_and_installs() -> dict[str, str]:
    out: dict[str, str] = {}
    out.update(refresh_mvdp())
    out.update(refresh_installs())
    return out

def poll_feeds(state_path: Path, *, dry_run: bool = False, timeout: int = 15) -> list[dict[str, str]]:
    state = load_state(state_path)
    updates: list[dict[str, str]] = []
    for name, url in FEEDS.items():
        if dry_run:
            updates.append({"feed": name, "url": url, "status": "dry_run"})
            continue
        req = urllib.request.Request(url, headers={"User-Agent": "wp-audit-harness-feed-watcher/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read()
            digest = hashlib.sha256(body).hexdigest()
            if state.get(name) != digest:
                state[name] = digest
                updates.append(
                    {
                        "feed": name,
                        "url": url,
                        "status": "updated",
                        "sha256": digest,
                        "checked_at": (
                            datetime.now(timezone.utc)
                            .isoformat()
                            .replace("+00:00", "Z")
                        ),
                    }
                )
        except Exception as exc:
            updates.append({"feed": name, "url": url, "status": f"error: {exc}"})
    if not dry_run:
        save_state(state_path, state)
    return updates

def run_once(state_path: Path, *, dry_run: bool, refresh_stale: bool, force_refresh: bool) -> tuple[dict, bool]:
    updates = poll_feeds(state_path, dry_run=dry_run)
    payload: dict = {"feeds": updates, "mvdp": mvdp_staleness(), "installs": installs_staleness()}
    failed = [u for u in updates if str(u.get("status", "")).startswith("error")]
    want_mvdp = force_refresh or (refresh_stale and payload["mvdp"].get("stale"))
    want_installs = force_refresh or (refresh_stale and payload["installs"].get("stale"))
    if (want_mvdp or want_installs) and not dry_run:
        refreshed: dict[str, str] = {}
        if want_mvdp:
            refreshed.update(refresh_mvdp())
        if want_installs:
            refreshed.update(refresh_installs())
        payload["refresh"] = refreshed
        state = load_state(state_path)
        state.update({f"refresh:{k}": v for k, v in refreshed.items()})
        save_state(state_path, state)
        failed += [{"status": v} for v in refreshed.values() if str(v).startswith("error")]
        payload["mvdp"] = mvdp_staleness()
        payload["installs"] = installs_staleness()
    return payload, bool(failed)

def main() -> int:
    parser = argparse.ArgumentParser(description="Poll feeds and keep mVDP/installs caches fresh.")
    parser.add_argument("--state", type=Path, default=Path(".wp-audit-cache/feed_state.json"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--refresh-stale",
        action="store_true",
        help="Refresh mVDP/installs caches only when stale (>7d TTL).",
    )
    parser.add_argument("--refresh-mvdp-installs", action="store_true", help="Force-refresh mVDP + installs caches.")
    parser.add_argument("--check-only", action="store_true", help="Report staleness only; exit 1 if anything stale.")
    parser.add_argument("--loop", action="store_true", help="Poll forever on an interval (scheduler).")
    parser.add_argument("--interval-hours", type=float, default=24.0, help="Loop interval in hours (default 24).")
    parser.add_argument("--once", action="store_true", help="Single pass (default).")
    args = parser.parse_args()
    force = bool(args.refresh_mvdp_installs)
    stale = bool(args.refresh_stale) or force
    if args.check_only:
        payload = {"mvdp": mvdp_staleness(), "installs": installs_staleness()}
        print(json.dumps(payload, indent=2))
        return 1 if (payload["mvdp"].get("stale") or payload["installs"].get("stale")) else 0
    if args.loop:
        interval = max(1.0, args.interval_hours * 3600.0)
        while True:
            payload, failed = run_once(args.state, dry_run=args.dry_run, refresh_stale=True, force_refresh=force)
            print(json.dumps(payload, indent=2), flush=True)
            time.sleep(interval)
    payload, failed = run_once(args.state, dry_run=args.dry_run, refresh_stale=stale, force_refresh=force)
    print(json.dumps(payload, indent=2))
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
