"""Batch driver: queue + WP.org metadata cache + checkpoint + cleanup.

Turns the single-plugin pipeline into a catalogue-capable runner:

- Queue: JSON list / JSONL / plain-text slugs, entries may carry a local
  ``zip_path`` (offline) or just a slug (metadata + zip fetched).
- Metadata: WP.org Plugin Info API via Cog 1 fetcher, cached on disk
  with TTL (default 24h). Offline mode reads cache only and flags
  stale entries; a cache miss offline is an explicit per-plugin error,
  never a silent installs=0 PARK.
- Checkpoint: atomic JSON state after every plugin; ``--resume``
  skips slugs completed at the same version.
- Cleanup: per-plugin Cog 1 extracted workspace removed after the run
  unless ``--keep-workspaces``; summaries/receipts/DBs retained.
- Triage hooks: open Cog 4 candidates exported ranked to
  ``triage_queue.jsonl``; optional external command hook receives the
  file path in ``$TRIAGE_QUEUE`` / argv[1]. In-process callers may pass
  ``triage_hook`` callable and/or a Cog 5 ``triage_adapter``.

No filing, disclosure, or live-site probing. Downloads are WP.org
plugin zips + metadata only.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from cog1_intake.fetcher import (
    download_zip,
    evict_cached_zip,
    fetch_plugin_metadata,
    is_valid_zip_archive,
    make_writable_tree,
)

from .pipeline import TRIAGE_MODES_SORTED, PipelineConfig, run_pipeline, validate_triage_mode, warn_if_mock_triage

_CLASS_WEIGHT = {
    "privilege_escalation": 100,
    "exec": 95,
    "arbitrary_options_update": 90,
    "sql_injection": 85,
    "unserialize": 80,
    "local_file_inclusion": 70,
    "xss": 60,
    "arbitrary_file_upload": 92,
    "broken_access_control": 75,
    "info_disclosure": 65,
}


@dataclass
class BatchConfig:
    out_dir: Path
    cache_dir: Path
    queue: list[dict[str, Any]]
    offline: bool = False
    metadata_ttl_hours: float = 24.0
    stop_after: str = "cog4"
    as_of: str | None = None
    keep_workspaces: bool = False
    resume: bool = True
    max_open_per_plugin: int = 500
    triage_cmd: str | None = None
    triage_hook: Callable[[list[dict[str, Any]]], None] | None = None
    triage_adapter: Any | None = None
    timeout: int = 60
    workers: int = 1
    skip_parked: bool = False
    registry_url: str | None = None
    run_php_worker: bool = False
    run_echograph: bool = False
    wpharness_home: Path | None = None
    # Divergence closure: bridge + policy overrides expressible in batch
    # (CLI flags below; default None = PipelineConfig defaults). Per-plugin
    # triage_mode forces "adapter" when a triage_adapter is configured.
    triage_mode: str | None = None
    prefer_php_bridge: bool = True
    require_php_bridge: bool = False
    allow_python_fallback: bool = True
    allow_tree_sitter_fallback: bool = False
    program_policy: Path | None = None
    own_bounty: bool = False
    mvdp_index: Path | None = None

    def __post_init__(self) -> None:
        if self.triage_mode is not None:
            validate_triage_mode(self.triage_mode)
            warn_if_mock_triage(self.triage_mode, surface="batch")


@dataclass
class BatchResult:
    completed: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)
    triage_queue_path: str = ""


class MetadataCache:
    """Disk cache for WP.org metadata with TTL + stale flagging."""

    def __init__(self, cache_dir: Path, ttl_hours: float = 24.0, offline: bool = False):
        self.dir = cache_dir / "metadata"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_hours * 3600
        self.offline = offline

    def _path(self, slug: str) -> Path:
        return self.dir / f"{slug}.json"

    def get(self, slug: str, *, timeout: int = 60) -> dict[str, Any]:
        path = self._path(slug)
        cached: dict[str, Any] | None = None
        if path.is_file():
            try:
                cached = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                cached = None
        if cached is not None:
            age = time.time() - float(cached.get("fetched_at_epoch", 0))
            if age <= self.ttl or self.offline:
                cached["metadata_stale"] = age > self.ttl
                return cached
        if self.offline:
            raise FileNotFoundError(
                f"offline metadata cache miss for {slug!r} (no silent installs=0)"
            )
        meta = fetch_plugin_metadata(slug, timeout=timeout)
        record = {
            "slug": meta.slug,
            "name": meta.name,
            "version": meta.version,
            "active_installs": meta.active_installs,
            "active_installs_live": meta.active_installs,
            "last_updated": meta.last_updated,
            "download_link": meta.download_link,
            "wp_org_listed": meta.wp_org_listed,
            "fetched_at_epoch": time.time(),
            "metadata_stale": False,
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        tmp.replace(path)
        return record


def load_queue(path: Path) -> list[dict[str, Any]]:
    """Load queue from JSON list, JSONL, or one-slug-per-line text."""
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        return [e if isinstance(e, dict) else {"slug": str(e)} for e in data]
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("{"):
            entries.append(json.loads(line))
        else:
            entries.append({"slug": line})
    return entries


def rank_open_candidates(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministic triage ranking: class weight + taint/render signals."""

    def score(row: dict[str, Any]) -> int:
        s = _CLASS_WEIGHT.get(str(row.get("class_id", "")), 10)
        src = str(row.get("source_node", ""))
        if src.startswith("$_") or "get_param" in src:
            s += 30
        elif src.startswith("stored:"):
            s += 20
        inter = str(row.get("intermediates", ""))
        if "return_sprintf" in inter or "return_html" in inter:
            s += 15
        if "nopriv" in str(row.get("hook", "")).lower():
            s += 25
        return s

    ranked = [dict(r, triage_score=score(r)) for r in rows]
    return sorted(ranked, key=lambda r: (-r["triage_score"], r.get("slug", ""), r.get("line", 0)))


def _export_open_candidates(db_path: Path, slug: str, cap: int) -> list[dict[str, Any]]:
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id,class_id,canonical_file,line,source_node,intermediates,"
            "sink_node,snippet,hook FROM candidate_paths WHERE status='OPEN' "
            "ORDER BY class_id,canonical_file,line LIMIT ?",
            (cap,),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return [dict(r, slug=slug) for r in rows]


def _receipt_counts(completed: list[dict[str, Any]], errors: list[dict[str, Any]]) -> dict[str, int]:
    """S7 aggregate receipt status for batch_summary.json.

    The batch summary is an index, NOT a chain of record: counts only
    link each plugin to its own run_receipt.json present/verified state.
    Errors never count as verified.
    """
    counts = {"present": 0, "verified": 0, "unverified": 0, "missing": 0}
    for rec in completed:
        st = rec.get("run_receipt_status") or {}
        if st.get("present"):
            counts["present"] += 1
        if st.get("verified"):
            counts["verified"] += 1
        elif st.get("present"):
            counts["unverified"] += 1
        else:
            counts["missing"] += 1
    counts["missing"] += len(errors)
    return counts


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def run_batch(config: BatchConfig) -> BatchResult:
    # Fresh policy state per batch: drop npm scope / Cog2 schema / dedupe
    # parse caches so a long batch never gates on yesterday's files.
    try:
        from npm_leg.scope import clear_npm_scope_cache as _clear_npm
        _clear_npm()
    except Exception:
        pass
    try:
        from cog2_eligibility.policy_loader import clear_policy_bundle_cache as _clear_bundle
        _clear_bundle()
        from policies.loader import clear_policy_caches as _clear_plane
        _clear_plane()
    except Exception:
        pass
    try:
        from cog6_export.dedupe import clear_dedupe_cache_parse_cache as _clear_dd
        _clear_dd()
    except Exception:
        pass
    # Report §2.1/§5: fail fast before plugin 1 on missing requested engines;
    # per-plugin failures below are recorded and the queue continues (never 0/N silent).
    from .pipeline import missing_requested_engines as _mre
    _probe = PipelineConfig(out_dir=config.out_dir, run_php_worker=config.run_php_worker)
    _missing = _mre(_probe)
    if _missing:
        raise RuntimeError("Requested engine(s) missing on PATH: " + ", ".join(_missing))
    out_dir = config.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    cache = MetadataCache(config.cache_dir, config.metadata_ttl_hours, config.offline)
    zip_cache = config.cache_dir / "zips"
    zip_cache.mkdir(parents=True, exist_ok=True)
    state_path = out_dir / "batch_state.json"
    state: dict[str, Any] = {"done": {}}
    if config.resume and state_path.is_file():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = {"done": {}}
    result = BatchResult()
    all_open: list[dict[str, Any]] = []

    def _process_entry(entry: dict[str, Any]) -> tuple[str, str, Any, list[dict[str, Any]]]:
        slug = str(entry.get("slug", "")).strip().lower()
        if not slug:
            return ("error", "", {"entry": entry, "error": "missing slug"}, [])
        try:
            metadata = None
            if not entry.get("skip_metadata"):
                metadata = cache.get(slug, timeout=config.timeout)
            version = str(entry.get("version") or (metadata or {}).get("version") or "")
            done = state.get("done", {}).get(slug)
            if config.resume and done and done.get("version") == version and version:
                return ("skipped", slug, None, [])

            zip_path = entry.get("zip_path")
            if zip_path:
                zip_path = Path(str(zip_path))
                if not is_valid_zip_archive(zip_path):
                    raise FileNotFoundError(f"local zip_path is not a valid zip: {zip_path}")
            else:
                if metadata is None or not metadata.get("download_link"):
                    raise FileNotFoundError(f"no zip_path or download_link for {slug}")
                zip_path = zip_cache / f"{slug}.{version}.zip"
                if zip_path.is_file() and not is_valid_zip_archive(zip_path):
                    evict_cached_zip(zip_path)
                if not zip_path.is_file():
                    if config.offline:
                        raise FileNotFoundError(f"offline zip cache miss for {slug}")
                    download_zip(str(metadata["download_link"]), zip_path, timeout=config.timeout)

            plugin_out = out_dir / slug
            summary = run_pipeline(
                PipelineConfig(
                    out_dir=plugin_out,
                    plugin_zip=Path(zip_path),
                    slug=slug,
                    expected_version=version or None,
                    offline=True,  # metadata already resolved by driver
                    triage_mode=config.triage_mode or ("adapter" if config.triage_adapter else "real"),
                    triage_adapter=config.triage_adapter,
                    stop_after=config.stop_after,
                    as_of=config.as_of,
                    prefer_php_bridge=config.prefer_php_bridge,
                    require_php_bridge=config.require_php_bridge,
                    allow_python_fallback=config.allow_python_fallback,
                    allow_tree_sitter_fallback=config.allow_tree_sitter_fallback,
                    program_policy=config.program_policy,
                    own_bounty=config.own_bounty,
                    mvdp_index=config.mvdp_index,
                    metadata_override=metadata,
                    skip_parked=config.skip_parked,
                    registry_url=config.registry_url,
                    skip_if_seen=config.resume,
                    run_php_worker=config.run_php_worker,
                    run_echograph=config.run_echograph,
                    wpharness_home=config.wpharness_home,
                    launcher="batch",
                )
            )
            open_rows = _export_open_candidates(
                plugin_out / "cog4" / "gates.db", slug, config.max_open_per_plugin
            )
            # S7: truthful receipt status per plugin (present != verified).
            # The batch summary itself is NOT a chain of record — each
            # plugin's run_receipt.json stage_chain is.
            try:
                from .run_receipt import load_receipt_status as _load_rs
                _rc_status = _load_rs(plugin_out)
            except Exception as _exc:
                _rc_status = {"present": False, "verified": False, "status": "missing",
                              "broken_at": None, "chain_entries": 0, "reason": "receipt status check failed: " + str(_exc)}
            record = {
                "slug": slug,
                "run_receipt": summary.artifacts.get("run_receipt"),
                "run_receipt_status": _rc_status,
                "degraded": bool(getattr(summary, "degraded", False)),
                "degraded_reasons": list(getattr(summary, "degraded_reasons", []) or []),
                "degraded_label": getattr(summary, "degraded_label", "degraded" if getattr(summary, "degraded", False) else "canonical"),
                "stop_after": config.stop_after,
                "triage_mode": getattr(summary, "triage_mode", None) or (config.triage_mode or ("adapter" if config.triage_adapter else "real")),
                "mock_warning": getattr(summary, "mock_warning", None),
                "contracts_digest": getattr(summary, "contracts_digest", ""),
                "run_id": getattr(summary, "run_id", ""),
                "version": summary.plugin_version,
                "decision": summary.counts.get("eligibility_verdict"),
                "candidates": summary.counts.get("graph_paths"),
                "open": summary.counts.get("open_paths_after_cog4"),
                "chain": summary.receipt_chain.get("status"),
                "metadata_stale": bool((metadata or {}).get("metadata_stale")),
                "active_installs": (metadata or {}).get("active_installs"),
                "php_worker_status": summary.stages.get("cog4", {}).get("engines", {}).get(
                    "php_worker", "not_requested"
                ),
            }
            if not config.keep_workspaces:
                ws = summary.stages.get("cog1", {}).get("workspace_path")
                if ws and Path(str(ws)).exists():
                    make_writable_tree(Path(str(ws)))  # cog1 locks RO
                    shutil.rmtree(str(ws), ignore_errors=True)
            # A degraded run whose EchoSpider stage blocked on setup is
            # incomplete, not done: do not bookmark it, so resume retries.
            _degraded = bool(getattr(summary, "degraded", False))
            _echo_blocked = any(
                str(r).startswith("echospider_blocked_setup")
                for r in (getattr(summary, "degraded_reasons", []) or []))
            if _echo_blocked:
                return ("error", slug, {
                    "slug": slug,
                    "error": "echospider_blocked_setup: snapshot/restore provider missing; not marked done",
                    "degraded_reasons": list(getattr(summary, "degraded_reasons", []) or []),
                }, [])
            return ("completed", slug, record, open_rows)
        except Exception as exc:  # per-plugin isolation; queue continues
            return ("error", slug, {"slug": slug, "error": f"{type(exc).__name__}: {exc}"}, [])

    def _apply_outcome(kind: str, slug: str, payload: Any, open_rows: list[dict[str, Any]]) -> None:
        if kind == "skipped":
            result.skipped.append(slug)
        elif kind == "completed":
            all_open.extend(open_rows)
            result.completed.append(payload)
            state.setdefault("done", {})[slug] = payload
            _atomic_write_json(state_path, state)
        else:
            result.errors.append(payload)
            _atomic_write_json(state_path, state)

    if config.workers > 1 and len(config.queue) > 1:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        with ThreadPoolExecutor(max_workers=config.workers) as pool:
            futures = [pool.submit(_process_entry, entry) for entry in config.queue]
            for fut in as_completed(futures):
                _apply_outcome(*fut.result())
    else:
        for entry in config.queue:
            _apply_outcome(*_process_entry(entry))

    ranked = rank_open_candidates(all_open)
    triage_path = out_dir / "triage_queue.jsonl"
    with triage_path.open("w", encoding="utf-8") as fh:
        for row in ranked:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    result.triage_queue_path = str(triage_path)
    if config.triage_hook is not None:
        config.triage_hook(ranked)
    if config.triage_cmd:
        env = dict(os.environ, TRIAGE_QUEUE=str(triage_path))
        subprocess.run(
            [config.triage_cmd, str(triage_path)],
            env=env, timeout=600, check=False,
        )
    _degraded_completed = [r for r in result.completed if r.get("degraded")]
    _atomic_write_json(
        out_dir / "batch_summary.json",
        {
            "stop_after": config.stop_after,
            "degraded_count": len(_degraded_completed),
            "degraded_reasons": {r.get("slug"): r.get("degraded_reasons", []) for r in _degraded_completed},
            "triage_mode": (str(next((r.get("triage_mode") for r in result.completed if r.get("triage_mode")), "")) or config.triage_mode or ("adapter" if config.triage_adapter else "real")),
            "completed": result.completed,
            "skipped": result.skipped,
            "errors": result.errors,
            "receipts": _receipt_counts(result.completed, result.errors),
            "open_candidates": len(ranked),
            "triage_queue": str(triage_path),
        },
    )
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wp-audit-batch")
    ap.add_argument("--queue", required=True, type=Path)
    ap.add_argument("--verbose", action="store_true", help="Enable DEBUG logging to stderr.")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--wpharness-home", type=Path, default=None)
    ap.add_argument("--cache-dir", type=Path, default=Path(".wp-audit-cache"))
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--metadata-ttl-hours", type=float, default=24.0)
    ap.add_argument("--stop-after", default="cog4")
    ap.add_argument("--as-of", default=None)
    ap.add_argument("--keep-workspaces", action="store_true")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--triage-cmd", default=None)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--skip-parked", action="store_true")
    ap.add_argument("--registry-url", default=None)
    ap.add_argument(
        "--run-php-worker",
        action="store_true",
        help="Run the optional static PHP AST worker for each plugin; incomplete coverage is reported.",
    )
    ap.add_argument("--triage-mode", choices=list(TRIAGE_MODES_SORTED), default=None,
                    help="Cog 5 triage mode (default: real; adapter only via in-process triage_adapter).")
    ap.add_argument("--no-php-bridge", action="store_true",
                    help="Disable the canonical PHP bridge; every plugin is labelled degraded.")
    ap.add_argument("--require-php-bridge", action="store_true",
                    help="Fail closed: refuse any file the PHP bridge cannot parse (per-plugin failure).")
    ap.add_argument("--no-python-fallback", action="store_true",
                    help="Disable the Python fallback parser for every plugin.")
    ap.add_argument("--allow-tree-sitter-fallback", action="store_true",
                    help="Opt in to the tree-sitter PHP fallback.")
    ap.add_argument("--program-policy", type=Path, default=None,
                    help="Custom policy directory or single policy JSON file overlay for Cog 2.")
    ap.add_argument("--own-bounty", action="store_true",
                    help="Mark every queued plugin as operating its own public bounty in Cog 2.")
    ap.add_argument("--mvdp-index", type=Path, default=None,
                    help="Explicit Patchstack mVDP index cache JSON for Cog 2.")
    args = ap.parse_args(argv)
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%%(asctime)s %%(levelname)s %%(name)s %%(message)s", stream=sys.stderr)
    result = run_batch(
        BatchConfig(
            out_dir=args.out_dir,
            cache_dir=args.cache_dir,
            queue=load_queue(args.queue),
            offline=args.offline,
            metadata_ttl_hours=args.metadata_ttl_hours,
            stop_after=args.stop_after,
            as_of=args.as_of,
            keep_workspaces=args.keep_workspaces,
            resume=not args.no_resume,
            triage_cmd=args.triage_cmd,
            workers=max(1, args.workers),
            skip_parked=args.skip_parked,
            registry_url=args.registry_url,
            run_php_worker=bool(args.run_php_worker),
            wpharness_home=args.wpharness_home,
            triage_mode=args.triage_mode,
            prefer_php_bridge=not args.no_php_bridge,
            require_php_bridge=bool(args.require_php_bridge),
            allow_python_fallback=not args.no_python_fallback,
            allow_tree_sitter_fallback=bool(args.allow_tree_sitter_fallback),
            program_policy=args.program_policy,
            own_bounty=bool(args.own_bounty),
            mvdp_index=args.mvdp_index,
        )
    )
    print(json.dumps({
        "completed": len(result.completed),
        "skipped": result.skipped,
        "errors": result.errors,
        "triage_queue": result.triage_queue_path,
        "stop_after": args.stop_after,
        "triage_mode": args.triage_mode or "real",
    }, indent=2))
    # Divergence closure (exit codes): partial failure is failure.
    return 1 if result.errors or not result.completed else 0


if __name__ == "__main__":
    sys.exit(main())
