"""Active-installs enrichment for the slow-down scope gate.

The fetcher state records slug, version, last_updated, filename,
and SHA-256, but not active installs, and scope.py refuses to
count a candidate without them. This module resolves slugs from
the fetcher state, a plugins directory, a candidates file, or an
explicit list, queries the WordPress.org plugin_information API,
caches results, and writes installs.json in the exact shape the
scope CLI consumes: {slug: active_installs}.

Closed or removed plugins come back from the API as an error;
those slugs are reported as missing, never as zero installs,
because zero would silently fail the 1,000 gate for the wrong
reason.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

API_URL = "https://api.wordpress.org/plugins/info/1.2/"
THEME_API_URL = "https://api.wordpress.org/themes/info/1.2/"
USER_AGENT = "wp-audit-harness/echograph installs enrichment"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]*$")


def parse_plugin_info(payload: Any) -> dict[str, Any] | None:
    """Normalize a plugin_information response, or None if closed."""
    if not isinstance(payload, dict):
        return None
    if payload.get("error") or not payload.get("slug"):
        return None
    installs = payload.get("active_installs")
    return {
        "slug": payload["slug"],
        "active_installs": int(installs)
        if installs is not None else None,
        "version": payload.get("version"),
        "last_updated": payload.get("last_updated"),
        "rating": payload.get("rating"),
        "num_ratings": payload.get("num_ratings"),
        "downloaded": payload.get("downloaded"),
    }


def fetch_plugin_info(slug: str, timeout: float = 20.0,
                      kind: str = "plugin") -> dict[str, Any] | None:
    action = "plugin_information" if kind == "plugin" \
        else "theme_information"
    base = API_URL if kind == "plugin" else THEME_API_URL
    query = urllib.parse.urlencode({
        "action": action,
        "request[slug]": slug,
        "request[fields][active_installs]": "1",
        "request[fields][version]": "1",
        "request[fields][last_updated]": "1",
        "request[fields][rating]": "1",
        "request[fields][num_ratings]": "1",
        "request[fields][downloaded]": "1",
        "request[fields][sections]": "0",
        "request[fields][description]": "0",
        "request[fields][short_description]": "0",
    })
    request = urllib.request.Request(
        base + "?" + query, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))
    return parse_plugin_info(payload)


def slugs_from_state(payload: Any) -> list[str]:
    """Extract slugs from any plausible fetcher-state shape."""
    slugs: list[str] = []

    def add(value: Any):
        if isinstance(value, str) and SLUG_RE.match(value) \
                and value not in slugs:
            slugs.append(value)

    def walk(node: Any):
        if isinstance(node, dict):
            if isinstance(node.get("slug"), str):
                add(node["slug"])
            for key, value in node.items():
                if isinstance(value, dict) and (
                        "version" in value or "sha256" in value
                        or "filename" in value
                        or "last_updated" in value):
                    add(key)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    return slugs


def slug_from_filename(name: str) -> str | None:
    stem = Path(name).name
    if stem.endswith(".zip"):
        stem = stem[:-4]
    # slug.1.2.3 version suffix (WordPress.org zip naming). A
    # hyphen-number is part of the slug (contact-form-7), and
    # slug-1.2.3 is indistinguishable from it, so it stays.
    stem = re.sub(r"\.\d+(\.\d+)*$", "", stem)
    return stem if SLUG_RE.match(stem) else None


def slugs_from_dir(path: str | Path) -> list[str]:
    slugs: list[str] = []
    for entry in sorted(Path(path).iterdir()):
        if entry.name.startswith("."):
            continue
        slug = slug_from_filename(entry.name)
        if slug and slug not in slugs:
            slugs.append(slug)
    return slugs


def slugs_from_candidates(path: str | Path) -> list[str]:
    from .scope import load_records
    slugs: list[str] = []
    for record in load_records(path):
        slug = record.get("plugin_slug") or record.get("slug")
        if slug and slug not in slugs:
            slugs.append(slug)
    return slugs


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_cache(path: str | Path | None) -> dict[str, Any]:
    if not path or not Path(path).exists():
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def cache_fresh(entry: dict[str, Any], ttl_days: float,
                now: datetime | None = None) -> bool:
    fetched = entry.get("fetched_at")
    if not fetched:
        return False
    try:
        when = datetime.fromisoformat(str(fetched))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    age = ((now or datetime.now(timezone.utc)) - when).total_seconds()
    return age <= ttl_days * 86400


def enrich(slugs: list[str],
           fetch: Callable[[str], dict[str, Any] | None] | None = None,
           cache: dict[str, Any] | None = None,
           ttl_days: float = 7.0,
           delay: float = 0.25,
           min_installs: int = 1000) -> dict[str, Any]:
    """Resolve installs for slugs; returns installs + detail."""
    fetch = fetch or (lambda slug: fetch_plugin_info(slug))
    cache = cache if cache is not None else {}
    installs: dict[str, int] = {}
    detail: dict[str, Any] = {}
    missing: list[str] = []
    errors: dict[str, str] = {}
    cached = 0
    for slug in slugs:
        entry = cache.get(slug)
        if entry and cache_fresh(entry, ttl_days):
            info = entry
            cached += 1
        else:
            try:
                info = fetch(slug)
            except Exception as exc:  # network, HTTP, JSON
                errors[slug] = "%s: %s" % (type(exc).__name__, exc)
                continue
            if delay:
                time.sleep(delay)
            if info is None:
                missing.append(slug)
                continue
            info = {**info, "fetched_at": _now(),
                    "source": "wordpress.org"}
            cache[slug] = info
        detail[slug] = info
        if info.get("active_installs") is not None:
            installs[slug] = int(info["active_installs"])
        else:
            missing.append(slug)
    summary = {
        "requested": len(slugs),
        "enriched": len(installs),
        "at_or_above_min": sum(
            1 for v in installs.values() if v >= min_installs),
        "below_min": sum(
            1 for v in installs.values() if v < min_installs),
        "min_installs": min_installs,
        "missing_or_closed": sorted(set(missing)),
        "errors": errors,
        "from_cache": cached,
    }
    return {"installs": installs, "detail": detail,
            "cache": cache, "summary": summary}


def refresh_installs_cache(cache_path: str | Path = "installs_cache.json",
                             *, ttl_days: float = 7.0,
                             timeout: float = 20.0) -> dict[str, Any]:
    """Re-fetch every slug already in the cache (WP.org) and rewrite it.

    This is the function scripts/watch_feeds.py looks for. Raises
    FileNotFoundError when the cache does not exist (nothing to refresh;
    seed it via ``python -m wp_audit_harness.echograph.installs --slugs ...``)
    so callers fail loudly instead of silently reporting "stale".
    Returns a summary dict with refreshed/missing/error counts.
    """
    cache_file = Path(cache_path)
    if not cache_file.is_file():
        raise FileNotFoundError(
            f"installs cache not found: {cache_file}; seed it with "
            "python -m wp_audit_harness.echograph.installs --slugs <slug,...> "
            "--cache <path>"
        )
    cache = load_cache(cache_file)
    slugs = sorted(str(k) for k in cache.keys())
    if not slugs:
        raise ValueError(f"installs cache is empty: {cache_file}; nothing to refresh")
    result = enrich(
        slugs,
        fetch=lambda slug: fetch_plugin_info(slug, timeout=timeout),
        cache={}, ttl_days=ttl_days, delay=0.0)
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(
        json.dumps(result["cache"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    summary = dict(result["summary"])
    summary["cache_path"] = str(cache_file)
    summary["refreshed_at"] = _now()
    return summary


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="echograph-installs")
    parser.add_argument("--state", default=None,
                        help="fetcher state JSON")
    parser.add_argument("--dir", default=None,
                        help="plugins directory of zips/folders")
    parser.add_argument("--candidates", default=None,
                        help="candidates .jsonl or hypotheses .json")
    parser.add_argument("--slugs", default=None,
                        help="comma-separated slugs")
    parser.add_argument("--kind", choices=("plugin", "theme"),
                        default="plugin")
    parser.add_argument("--out", default="installs.json")
    parser.add_argument("--detail", default="installs_detail.json")
    parser.add_argument("--cache", default="installs_cache.json")
    parser.add_argument("--ttl-days", type=float, default=7.0)
    parser.add_argument("--delay", type=float, default=0.25)
    parser.add_argument("--min-installs", type=int, default=1000)
    parser.add_argument("--refresh", action="store_true",
                        help="ignore cache freshness")
    args = parser.parse_args(argv)

    slugs: list[str] = []
    if args.state:
        payload = json.loads(Path(args.state).read_text(
            encoding="utf-8"))
        slugs.extend(slugs_from_state(payload))
    if args.dir:
        slugs.extend(slugs_from_dir(args.dir))
    if args.candidates:
        slugs.extend(slugs_from_candidates(args.candidates))
    if args.slugs:
        slugs.extend(s.strip() for s in args.slugs.split(",")
                     if s.strip())
    slugs = list(dict.fromkeys(slugs))
    if not slugs:
        parser.error("no slugs found; pass --state, --dir, "
                     "--candidates, or --slugs")

    cache = {} if args.refresh else load_cache(args.cache)
    result = enrich(
        slugs,
        fetch=lambda slug: fetch_plugin_info(slug, kind=args.kind),
        cache=cache, ttl_days=args.ttl_days, delay=args.delay,
        min_installs=args.min_installs)
    Path(args.out).write_text(
        json.dumps(result["installs"], indent=2, sort_keys=True)
        + "\n", encoding="utf-8")
    Path(args.detail).write_text(
        json.dumps(result["detail"], indent=2, sort_keys=True)
        + "\n", encoding="utf-8")
    Path(args.cache).write_text(
        json.dumps(result["cache"], indent=2, sort_keys=True)
        + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
