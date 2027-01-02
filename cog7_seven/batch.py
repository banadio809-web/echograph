"""Resumable EchoSpider batch runner over scanner findings.

For each plugin with scanner findings: activate, role crawl, label, join with
that plugin's static candidates, and append joiners to a global file. Bookmark
is updated after every plugin so the run can resume and progress is visible.
"""

from __future__ import annotations

import argparse
import json
import sys
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from .echospider_pipeline import EchoSpiderConfig, run_echospider_pipeline
from .resolver import resolve_container, resolve_daemon, resolve_docker_bin, resolve_worker


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _repo_policies() -> Path:
    return Path(__file__).resolve().parents[1] / "policies"


def _emit_plugin_receipt(
    plugin_out: Path,
    *,
    slug: str,
    version: str,
    status: str,
    warnings: list[str],
    exported_count: int,
    exported_labels: list[str],
    started: str,
) -> str:
    """Milestone 3: canonical not-applicable receipt per cog7 plugin."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from wp_audit_harness.run_receipt import build_not_applicable_receipt as _build
        finished = _now()
        receipt = _build(
            run_id=f"cog7-{slug}-{version or 'unknown'}",
            slug=slug, version=version, out_dir=plugin_out,
            policy_dir=_repo_policies(), launcher="cog7_batch", status=status,
            started_at=started, finished_at=finished, warnings=warnings,
            exported_count=exported_count, exported_labels=exported_labels,
        )
        _write_json_atomic(plugin_out / "run_receipt.json", receipt)
        return str(plugin_out / "run_receipt.json")
    except Exception as exc:  # noqa: BLE001 - receipt failure must be visible, not silent
        (_write_json_atomic(plugin_out / "run_receipt.json", {"error": f"receipt_build_failed: {exc}"}))
        return ""


def _load_json(path: Path) -> dict[str, Any]:
    if path.is_file():
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {}


def _read_findings(path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                findings.append(item)
    return findings


def run_batch(
    findings_path: Path,
    plugins_dir: Path,
    out_dir: Path,
    accounts_path: Path | None,
    daemon_path: Path | None = None,
    worker_path: Path | None = None,
    base_url: str = "http://localhost:8089",
    container: str | None = None,
    roles: Sequence[str] = ("anonymous", "subscriber", "administrator"),
    limit: int = 0,
    budget_ms: int = 30000,
    baseline_url: str | None = None,
    state_snapshot: Callable[[], dict[str, Any]] | None = None,
    state_restore: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    state_observe: Callable[[str], dict[str, Any]] | None = None,
    state_provider: Any = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    daemon_path = resolve_daemon(daemon_path)
    if daemon_path is None:
        _bm = {
            "status": "unavailable",
            "cog7": "unavailable",
            "reason": (
                "echospider daemon not found "
                "(set WP_AUDIT_ECHOSPIDER_BIN or build tools/echospider/daemon)"
            ),
            "plugins_processed": 0,
        }
        _write_json_atomic(out_dir / "bookmark.json", _bm)
        return _bm
    worker_path = resolve_worker(worker_path)
    container = resolve_container(container)
    docker_bin = resolve_docker_bin()
    bookmark_path = out_dir / "bookmark.json"
    joiners_path = out_dir / "joiners.jsonl"
    labels_all_path = out_dir / "labels_all.jsonl"

    bookmark = _load_json(bookmark_path)
    processed: set[str] = set(bookmark.get("processed_plugin_keys") or [])
    joiners_count = int(bookmark.get("joiners_found") or 0)
    labels_count = int(bookmark.get("labels_found") or 0)
    obligations_count = int(bookmark.get("obligations") or 0)
    skipped_no_zip = int(bookmark.get("skipped_no_zip") or 0)
    blocked_setup_count = int(bookmark.get("blocked_setup") or 0)
    errors = int(bookmark.get("errors") or 0)

    findings = _read_findings(findings_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        slug = str(finding.get("plugin_slug") or "unknown")
        version = str(finding.get("plugin_version") or "")
        grouped.setdefault(f"{slug}@{version}", []).append(finding)

    keys = sorted(grouped)
    if limit > 0:
        keys = keys[:limit]

    started = time.time()
    new_done = 0
    new_joiners = 0
    attempted = 0
    for key in keys:
        if key in processed:
            continue
        attempted += 1
        group = grouped[key]
        slug = str(group[0].get("plugin_slug") or "unknown")
        version = str(group[0].get("plugin_version") or "")
        zip_path = plugins_dir / f"{slug}.{version}.zip"
        plugin_out = out_dir / "plugins" / _safe(f"{slug}_{version}")
        plugin_out.mkdir(parents=True, exist_ok=True)
        per_findings = plugin_out / "findings.ndjson"
        with per_findings.open("w", encoding="utf-8") as fh:
            for f in group:
                fh.write(json.dumps(f) + "\n")

        if not zip_path.is_file():
            # Divergence closure: zip-missing is NOT processed — a later run
            # retries it once the zip arrives. Not added to processed keys.
            skipped_no_zip += 1
            _rlabels = [str(f.get("label") or f.get("candidate_id") or "") for f in group]
            _emit_plugin_receipt(plugin_out, slug=slug, version=version, status="incomplete",
                                   warnings=[
                                       "zip_missing: plugin zip not found; NOT marked processed — "
                                       "will retry when the zip appears"
                                   ],
                                   exported_count=len(group),
                                   exported_labels=[x for x in _rlabels if x],
                                   started=_now(),
            )
            bookmark.update({
                "updated_at": _now(), "plugins_seen": len(grouped),
                "plugins_processed": len(processed), "skipped_no_zip": skipped_no_zip,
                "last_plugin": key, "last_result": "skipped_no_zip",
                "processed_plugin_keys": sorted(processed),
            })
            _write_json_atomic(bookmark_path, bookmark)
            continue

        try:
            cfg = EchoSpiderConfig(
                base_url=base_url,
                baseline_url=baseline_url,
                state_snapshot=state_snapshot,
                state_restore=state_restore,
                state_observe=state_observe,
                state_provider=state_provider,
                plugin_slug=slug,
                plugin_version=version,
                out_dir=plugin_out,
                daemon_path=daemon_path,
                worker_path=worker_path,
                roles=tuple(roles),
                accounts_path=accounts_path,
                path="/",
                budget_ms=budget_ms,
                container=container,
                plugin_zip=zip_path,
                findings_path=per_findings,
            )
            result = run_echospider_pipeline(cfg)
            status = result.summary.get("status", "unknown")
            labels_n = int(result.summary.get("labels", 0) or 0)
            joins_n = int(result.summary.get("static_join_matches", 0) or 0)
            obls_n = int(result.summary.get("obligations", 0) or 0)
            labels_count += labels_n
            obligations_count += obls_n

            if labels_n:
                labels_path = plugin_out / "labels.jsonl"
                if labels_path.is_file():
                    with labels_all_path.open("a", encoding="utf-8") as fh:
                        fh.write(labels_path.read_text(encoding="utf-8"))
            if joins_n:
                joined_path = plugin_out / "joined_candidates.jsonl"
                if joined_path.is_file():
                    with joiners_path.open("a", encoding="utf-8") as fh:
                        for line in joined_path.read_text(encoding="utf-8").splitlines():
                            if not line.strip():
                                continue
                            rec = json.loads(line)
                            if rec.get("static_candidate_id"):
                                fh.write(json.dumps(rec, sort_keys=True) + "\n")
                                new_joiners += 1
                joiners_count += joins_n
            if status != "ok":
                errors += 1
            # Deactivate the plugin to keep the lab from accumulating active plugins.
            import subprocess
            try:
                # derive folder name from plugin zip stem piece; harmless if missing
                subprocess.run(
                    [docker_bin or "docker", "exec", container, "wp", "plugin", "deactivate",
                     slug.split(".", 1)[0], "--allow-root"],
                    capture_output=True, text=True, timeout=30,
                )
            except Exception:
                pass
        except Exception as exc:  # noqa: BLE001
            errors += 1
            status = f"error:{type(exc).__name__}"

        _labels: list[str] = []
        try:
            _jp = plugin_out / "joined_candidates.jsonl"
            if _jp.is_file():
                for _line in _jp.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if _line.strip():
                        _rec = json.loads(_line)
                        _lab = str(_rec.get("label") or _rec.get("static_candidate_id") or "")
                        if _lab:
                            _labels.append(_lab)
        except Exception:
            _labels = []
        _rcpt_status = "completed" if status == "ok" else "incomplete"
        _rcpt_path = _emit_plugin_receipt(
            plugin_out, slug=slug, version=version, status=_rcpt_status,
            warnings=[] if _rcpt_status == "completed" else [f"cog7 status: {status}"],
            exported_count=len(_labels) if _labels else int(locals().get("labels_n", 0) or 0),
            exported_labels=_labels, started=_now(),
        )
        if status != "blocked_setup" and not status.startswith("error:"):
            # Finished run (ok or incomplete_baseline): record processed so
            # resume does not redo a completed plugin. blocked_setup/error
            # retry (below) — never bookmarked as done.
            processed.add(key)
            new_done += 1
        else:
            # Not processed: blocked_setup / errors must retry on resume,
            # never be bookmarked as done (this was the batch trap).
            failed = bookmark.get("failed_plugins")
            if not isinstance(failed, list):
                failed = []
            if key not in failed:
                failed.append(key)
            bookmark["failed_plugins"] = failed
        is_blocked = status == "blocked_setup" or status.startswith("error:")
        if is_blocked:
            blocked_setup_count += 1
            print(
                f"BLOCKED_SETUP: plugin {key} not marked processed; "
                f"will retry on rerun (reason={status}). "
                "Configure snapshot/restore providers to proceed.",
                flush=True,
            )
        bookmark.update({
            "schema_version": "1.0.0",
            "record_type": "echospider_batch_bookmark",
            "source_findings": str(findings_path),
            "out_dir": str(out_dir),
            "joiners_path": str(joiners_path),
            "labels_all_path": str(labels_all_path),
            "updated_at": _now(),
            "plugins_seen": len(grouped),
            "plugins_total": len(grouped),
            "plugins_processed": len(processed),
            "new_this_run": new_done,
            "findings_total": len(findings),
            "labels_found": labels_count,
            "joiners_found": joiners_count,
            "new_joiners_this_run": new_joiners,
            "obligations": obligations_count,
            "skipped_no_zip": skipped_no_zip,
            "blocked_setup": blocked_setup_count,
            "errors": errors,
            "last_plugin": key,
            "last_run_receipt": locals().get("_rcpt_path", ""),
            "last_result": status,
            "processed_plugin_keys": sorted(processed),
            "elapsed_s": round(time.time() - started, 1),
        })
        _write_json_atomic(bookmark_path, bookmark)

    bookmark.update({
        "updated_at": _now(),
        "plugins_seen": len(grouped),
        "plugins_total": len(grouped),
        "plugins_processed": len(processed),
        "new_this_run": new_done,
        "labels_found": labels_count,
        "joiners_found": joiners_count,
        "new_joiners_this_run": new_joiners,
        "obligations": obligations_count,
        "skipped_no_zip": skipped_no_zip,
        "blocked_setup": blocked_setup_count,
        "errors": errors,
        "processed_plugin_keys": sorted(processed),
        "elapsed_s": round(time.time() - started, 1),
    })
    _write_json_atomic(bookmark_path, bookmark)
    return bookmark


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="echospider-batch")
    p.add_argument("--findings", required=True)
    p.add_argument("--plugins-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--accounts", default=None)
    p.add_argument(
        "--daemon",
        default=None,
        help="daemon path (default: WP_AUDIT_ECHOSPIDER_BIN > PATH > bundled build)",
    )
    p.add_argument("--worker", default=None)
    p.add_argument("--base-url", default="http://localhost:8089")
    p.add_argument(
        "--container",
        default=None,
        help="lab container (default: WP_AUDIT_ECHOSPIDER_CONTAINER or resolver default)",
    )
    p.add_argument("--roles", default="anonymous,subscriber,administrator")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--budget-ms", type=int, default=30000)
    p.add_argument("--baseline-url", default=None,
                   help="separate plugin-free lab; leave unset for no-baseline capped labels")
    args = p.parse_args(argv)

    result = run_batch(
        findings_path=Path(args.findings),
        plugins_dir=Path(args.plugins_dir),
        out_dir=Path(args.out),
        accounts_path=Path(args.accounts) if args.accounts else None,
        daemon_path=Path(args.daemon) if args.daemon else None,
        worker_path=Path(args.worker) if args.worker else None,
        base_url=args.base_url,
        container=args.container,
        roles=tuple(r.strip() for r in args.roles.split(",") if r.strip()),
        limit=args.limit,
        budget_ms=args.budget_ms,
        baseline_url=args.baseline_url,
    )
    print(json.dumps({
        "plugins_total": result.get("plugins_total"),
        "plugins_processed": result.get("plugins_processed"),
        "new_this_run": result.get("new_this_run"),
        "labels_found": result.get("labels_found"),
        "joiners_found": result.get("joiners_found"),
        "new_joiners_this_run": result.get("new_joiners_this_run"),
        "skipped_no_zip": result.get("skipped_no_zip"),
        "errors": result.get("errors"),
        "blocked_setup": result.get("blocked_setup"),
        "bookmark": str(Path(args.out) / "bookmark.json"),
    }, indent=2))
    # Divergence closure (exit codes): blocked_setup, any error, or zip-missing skip is non-zero; clean run is 0.
    return 1 if result.get("blocked_setup") or result.get("errors") or result.get("skipped_no_zip") else 0


if __name__ == "__main__":
    raise SystemExit(main())
