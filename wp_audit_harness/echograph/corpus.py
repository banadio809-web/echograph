"""Scope-filtered corpus acquisition for the slow-down window.

The recent-plugins fetcher brought back 105 plugins of which 9
clear 1,000 active installs. Recently updated is mostly tiny.
This pages the WordPress.org query_plugins updated list, filters
on active_installs at scan time, skips slugs already known, and
downloads only in-scope zips. Scanning is cheap; downloading
96 sub-threshold plugins was the waste.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from .models import (
    normalize_plugin_slug, plugin_identity, source_version_identity)
from .store import LifecycleStore, connect
try:
    from .lifecycle import version_in_range, compare_versions  # noqa: F401
except Exception:
    version_in_range=None  # type: ignore
    compare_versions=None  # type: ignore

API_URL = "https://api.wordpress.org/plugins/info/1.2/"
USER_AGENT = "wp-audit-harness/echograph corpus"


def parse_query_page(payload: Any) -> tuple[list[dict], dict]:
    if not isinstance(payload, dict):
        return [], {}
    plugins = []
    for item in payload.get("plugins") or []:
        if not isinstance(item, dict) or not item.get("slug"):
            continue
        installs = item.get("active_installs")
        plugins.append({
            "slug": item["slug"],
            "version": item.get("version"),
            "active_installs": int(installs)
            if installs is not None else None,
            "last_updated": item.get("last_updated"),
            "download_link": item.get("download_link"),
            "rating": item.get("rating"),
            "num_ratings": item.get("num_ratings"),
        })
    return plugins, payload.get("info") or {}


def fetch_query_page(page: int, per_page: int = 100,
                     browse: str = "updated",
                     timeout: float = 30.0) -> tuple[list[dict], dict]:
    query = urllib.parse.urlencode({
        "action": "query_plugins",
        "request[browse]": browse,
        "request[page]": page,
        "request[per_page]": per_page,
        "request[fields][active_installs]": "1",
        "request[fields][version]": "1",
        "request[fields][last_updated]": "1",
        "request[fields][download_link]": "1",
        "request[fields][rating]": "1",
        "request[fields][num_ratings]": "1",
        "request[fields][sections]": "0",
        "request[fields][description]": "0",
        "request[fields][short_description]": "0",
    })
    request = urllib.request.Request(
        API_URL + "?" + query, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))
    return parse_query_page(payload)


def scan(fetch_page: Callable[[int], tuple[list[dict], dict]],
         min_installs: int = 1000,
         limit: int = 50,
         max_pages: int = 20,
         known: set[str] | None = None,
         refresh_known: bool = False) -> dict[str, Any]:
    """Page until limit new in-scope plugins found or pages run out."""
    known_slugs = set()
    for known_slug in known or set():
        try:
            known_slugs.add(normalize_plugin_slug(known_slug))
        except ValueError:
            continue
    selected: list[dict] = []
    seen: set[str] = set()
    scanned = 0
    below = 0
    skipped_known = 0
    pages = 0
    for page in range(1, max_pages + 1):
        if len(selected) >= limit:
            break
        plugins, info = fetch_page(page)
        pages = page
        if not plugins:
            break
        for plugin in plugins:
            scanned += 1
            slug = normalize_plugin_slug(plugin["slug"])
            if slug in seen:
                continue
            seen.add(slug)
            installs = plugin.get("active_installs")
            if installs is None or installs < min_installs:
                below += 1
                continue
            if slug in known_slugs and not refresh_known:
                skipped_known += 1
                continue
            selected.append({**plugin, "slug": slug})
            if len(selected) >= limit:
                break
        total_pages = info.get("pages")
        if total_pages and page >= int(total_pages):
            break
    selected.sort(key=lambda p: -(p.get("active_installs") or 0))
    return {
        "selected": selected,
        "summary": {
            "pages_scanned": pages,
            "plugins_scanned": scanned,
            "below_min": below,
            "skipped_known": skipped_known,
            "selected": len(selected),
            "min_installs": min_installs,
            "limit": limit,
        },
    }


def download_zip(url: str, dest: Path,
                 timeout: float = 60.0) -> str:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT})
    digest = hashlib.sha256()
    with urllib.request.urlopen(request, timeout=timeout) as resp, \
            open(dest, "wb") as handle:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            digest.update(chunk)
            handle.write(chunk)
    return digest.hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest()


def acquire(selected: list[dict], out_dir: str | Path,
            download: Callable[[str, Path], str] | None = None,
            delay: float = 0.25,
            lifecycle_db: str | Path | None = None,
            refresh: bool = False) -> dict[str, Any]:
    download = download or download_zip
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    store = None
    conn = None
    if lifecycle_db:
        lifecycle_path = Path(lifecycle_db)
        lifecycle_path.parent.mkdir(parents=True, exist_ok=True)
        conn = connect(str(lifecycle_path))
        store = LifecycleStore(conn)
    records = []
    errors: dict[str, str] = {}
    try:
        for plugin in selected:
            slug = plugin["slug"]
            normalized_slug = normalize_plugin_slug(slug)
            version = plugin.get("version") or "unknown"
            filename = "%s.%s.zip" % (normalized_slug, version)
            dest = out / filename
            record = {**plugin, "slug": normalized_slug,
                      "plugin_id": plugin_identity(normalized_slug),
                      "filename": filename}
            if dest.exists() and not refresh:
                record["status"] = "already_present"
                record["sha256"] = _file_sha256(dest)
            elif not plugin.get("download_link"):
                if dest.exists():
                    record["status"] = "already_present"
                    record["sha256"] = _file_sha256(dest)
                else:
                    record["status"] = "no_download_link"
            else:
                temp_dest = out / (filename + "." + uuid.uuid4().hex + ".tmp")
                try:
                    download(plugin["download_link"], temp_dest)
                    if not temp_dest.is_file():
                        raise OSError("download adapter did not create an archive")
                    os.replace(temp_dest, dest)
                    record["sha256"] = _file_sha256(dest)
                    record["status"] = "downloaded"
                except Exception as exc:
                    if temp_dest.exists():
                        temp_dest.unlink()
                    errors[normalized_slug] = "%s: %s" % (
                        type(exc).__name__, exc)
                    record["status"] = "error"
                    record["error"] = errors[normalized_slug]
                if delay:
                    time.sleep(delay)
            if record.get("sha256"):
                record["source_sha256"] = record["sha256"]
                record["source_version_id"] = source_version_identity(
                    normalized_slug, version, record["sha256"])
                if store:
                    change = store.record_source(record)
                    record["source_changed"] = change["changed"]
                    record["requeue"] = change["requeue"]
                    record["previous_source_version_id"] = \
                        change["previous_source_version_id"]
            elif store:
                store.record_fetch(record)
                conn.commit()
            records.append(record)
    finally:
        if conn:
            conn.close()
    reconciliation = None
    try:
        from .lifecycle import reconcile_denominators as _reconcile
        _cand = {r.get("slug") for r in records if r.get("slug")}
        _sched = set(_cand)
        reconciliation = _reconcile(_cand, _sched)
    except Exception:
        reconciliation = {"reconciled": False, "error": "reconcile_unavailable"}
    return {"records": records, "errors": errors, "reconciliation": reconciliation}


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="echograph-corpus")
    parser.add_argument("--out-dir", required=True,
                        help="plugins directory for zips")
    parser.add_argument("--limit", type=int, default=50,
                        help="new in-scope plugins to collect")
    parser.add_argument("--min-installs", type=int, default=1000)
    parser.add_argument("--max-pages", type=int, default=20)
    parser.add_argument("--per-page", type=int, default=100)
    parser.add_argument("--browse", default="updated",
                        choices=("updated", "popular", "new"))
    parser.add_argument("--known", default=None,
                        help="installs.json; its slugs are skipped")
    parser.add_argument("--installs", default=None,
                        help="installs.json to merge new slugs into")
    parser.add_argument("--manifest", default="scope_corpus.json")
    parser.add_argument("--lifecycle-db", default=None,
                        help="canonical corpus/candidate lifecycle SQLite DB")
    parser.add_argument("--refresh-known", action="store_true",
                        help="re-fetch known slugs and compare archive hashes")
    parser.add_argument("--delay", type=float, default=0.25)
    parser.add_argument("--dry-run", action="store_true",
                        help="scan and report, download nothing")
    args = parser.parse_args(argv)

    known: set[str] = set()
    installs: dict[str, int] = {}
    for path in (args.known, args.installs):
        if path and Path(path).exists():
            data = json.loads(Path(path).read_text(
                encoding="utf-8"))
            if isinstance(data, dict):
                known.update(data.keys())
                installs.update({k: int(v) for k, v in data.items()
                                 if isinstance(v, (int, float))})

    result = scan(
        lambda page: fetch_query_page(page, args.per_page,
                                      args.browse),
        min_installs=args.min_installs, limit=args.limit,
        max_pages=args.max_pages, known=known,
        refresh_known=args.refresh_known)
    summary = result["summary"]
    records = result["selected"]
    errors: dict[str, str] = {}
    if not args.dry_run:
        lifecycle_db = args.lifecycle_db or str(
            Path(args.out_dir) / "echograph-lifecycle.sqlite3")
        acquired = acquire(records, args.out_dir,
                           delay=args.delay, lifecycle_db=lifecycle_db,
                           refresh=args.refresh_known)
        records = acquired["records"]
        errors = acquired["errors"]
    summary["downloaded"] = sum(
        1 for r in records if r.get("status") == "downloaded")
    summary["already_present"] = sum(
        1 for r in records if r.get("status") == "already_present")
    summary["errors"] = errors
    summary["dry_run"] = args.dry_run
    try:
        summary["reconciliation"] = acquired.get("reconciliation") if not args.dry_run else None
    except Exception:
        summary["reconciliation"] = None
    summary["source_changed"] = sum(
        1 for r in records if r.get("source_changed"))
    summary["requeued"] = sum(1 for r in records if r.get("requeue"))
    summary["selected_slugs"] = [
        {"slug": r["slug"],
         "plugin_id": r.get("plugin_id"),
         "source_version_id": r.get("source_version_id"),
         "source_sha256": r.get("source_sha256"),
         "active_installs": r.get("active_installs"),
         "version": r.get("version"),
         "last_updated": r.get("last_updated")}
        for r in records]

    Path(args.manifest).write_text(
        json.dumps({"summary": summary, "records": records},
                   indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    if args.installs and not args.dry_run:
        for record in records:
            if record.get("active_installs") is not None:
                installs[record["slug"]] = int(
                    record["active_installs"])
        Path(args.installs).write_text(
            json.dumps(installs, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        summary["installs_total"] = len(installs)
        summary["installs_at_or_above_min"] = sum(
            1 for v in installs.values()
            if v >= args.min_installs)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
