#!/usr/bin/env python3
"""Lightweight stdlib-only feed watcher for wp-audit-harness dependencies & research (Item #100).

Polls upstream GitHub releases / Packagist / arXiv Atom feeds with JSON state deduplication.
Default mode (`--dry-run`) prints configured feeds without making network calls.

Quick-wins S8.8: guards corrupt state, can refresh mVDP/installs caches
(--refresh-mvdp-installs), and exits nonzero on any failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

FEEDS: dict[str, str] = {
    "psalm_releases": "https://api.github.com/repos/vimeo/psalm/releases?per_page=3",
    "opengrep_releases": "https://api.github.com/repos/opengrep/opengrep/releases?per_page=3",
    "php_parser_releases": "https://api.github.com/repos/nikic/PHP-Parser/releases?per_page=3",
    "arxiv_php_security": "https://export.arxiv.org/api/query?search_query=all:PHP+AND+all:vulnerability&sortBy=submittedDate&max_results=5",
}


def load_state(state_path: Path) -> dict[str, str]:
    if state_path.is_file():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"WARNING: corrupt feed state at {state_path}: {exc}; starting fresh", file=sys.stderr)
            return {}
        if not isinstance(data, dict):
            print(f"WARNING: corrupt feed state at {state_path}: not a JSON object; starting fresh", file=sys.stderr)
            return {}
        return {str(k): str(v) for k, v in data.items()}
    return {}


def save_state(state_path: Path, state: dict[str, str]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def refresh_mvdp_and_installs() -> dict[str, str]:
    """Refresh local mVDP index / installs cache via echograph enrichment."""
    try:
        from wp_audit_harness.echograph import installs as _installs
    except Exception as exc:
        return {"installs": f"error: echograph.installs unavailable: {exc}"[:300]}
    refresh = getattr(_installs, "refresh_installs_cache", None)
    if refresh is None:
        return {"installs": "unavailable: no refresh_installs_cache() in echograph.installs"}
    try:
        result = refresh()
        return {"installs": f"refreshed: {result}"[:300]}
    except Exception as exc:
        return {"installs": f"error: {exc}"[:300]}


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
                updates.append({
                    "feed": name,
                    "url": url,
                    "status": "updated",
                    "sha256": digest,
                    "checked_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                })
        except Exception as exc:
            updates.append({"feed": name, "url": url, "status": f"error: {exc}"})
    if not dry_run:
        save_state(state_path, state)
    return updates


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll wp-audit-harness upstream security/tool feeds.")
    parser.add_argument("--state", type=Path, default=Path(".wp-audit-cache/feed_state.json"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--refresh-mvdp-installs", action="store_true",
                        help="Also refresh local mVDP index / installs cache after polling.")
    args = parser.parse_args()
    updates = poll_feeds(args.state, dry_run=args.dry_run)
    payload: dict = {"feeds": updates}
    if args.refresh_mvdp_installs and not args.dry_run:
        payload["mvdp_installs_refresh"] = refresh_mvdp_and_installs()
        state = load_state(args.state)
        state.update({f"refresh:{k}": v for k, v in payload["mvdp_installs_refresh"].items()})
        save_state(args.state, state)
    print(json.dumps(payload, indent=2))
    failed = [u for u in updates if str(u.get("status", "")).startswith("error")]
    if payload.get("mvdp_installs_refresh"):
        failed += [{"status": v} for v in payload["mvdp_installs_refresh"].values() if str(v).startswith("error")]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())