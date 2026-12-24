"""Dashboard data export: one JSON snapshot with counts, queues, data age.

Aggregates the artefacts the other drivers already write — catalogue
checkpoint, batch state/summary, scope-tag split queues, hourly
annotation sidecar, APEX receipts migration manifest — into a single
dashboard.json. Honesty rules baked in:

- It is a SNAPSHOT, never realtime: ``is_realtime`` is always False
  and every source carries its mtime + age in seconds, with the
  oldest source age and a stale flag against a caller threshold.
- Missing sources are listed under ``missing_sources`` and their
  counts are null — never faked as zero.
- Receipt counts are labelled kills-only (receipts record killed
  signals, not findings).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
DEFAULT_STALE_AFTER_SECONDS = 3600


def _read_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _count_jsonl(path: Path) -> int | None:
    try:
        return sum(1 for line in path.read_text(encoding="utf-8").splitlines()
                   if line.strip())
    except OSError:
        return None


def build_dashboard(
    *,
    catalogue_state: str | Path | None = None,
    batch_state: str | Path | None = None,
    batch_summary: str | Path | None = None,
    queues_dir: str | Path | None = None,
    annotations_sidecar: str | Path | None = None,
    receipts_manifest: str | Path | None = None,
    stale_after_seconds: float = DEFAULT_STALE_AFTER_SECONDS,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Build the dashboard snapshot dict from whichever sources exist."""
    now = time.time() if now_epoch is None else now_epoch
    sources: dict[str, Any] = {}
    missing: list[str] = []

    def register(name: str, path: str | Path | None) -> Path | None:
        if path is None:
            return None
        p = Path(path)
        if not p.is_file():
            missing.append(name)
            sources[name] = {"path": str(p), "present": False,
                             "mtime_epoch": None, "age_seconds": None}
            return None
        mtime = p.stat().st_mtime
        sources[name] = {"path": str(p), "present": True,
                         "mtime_epoch": mtime,
                         "age_seconds": round(max(0.0, now - mtime), 1)}
        return p

    counts: dict[str, Any] = {}
    queues: dict[str, Any] = {}

    cat_path = register("catalogue_state", catalogue_state)
    if cat_path is not None:
        state = _read_json(cat_path) or {}
        done = state.get("done") or {}
        counts["catalogue"] = {
            "total": state.get("catalogue_total"),
            "done": len(done),
            "errors": len(state.get("errors") or {}),
            "remaining": state.get("remaining"),
            "parked": state.get("parked_count"),
            "band_counts": state.get("band_counts") or {},
            "in_flight": (state.get("in_flight") or {}).get("slug"),
            "updated_at": state.get("updated_at"),
        }
    else:
        counts["catalogue"] = None

    bs_path = register("batch_state", batch_state)
    bsum_path = register("batch_summary", batch_summary)
    if bs_path is not None or bsum_path is not None:
        done = ((_read_json(bs_path) or {}).get("done") or {}) if bs_path else {}
        summary = (_read_json(bsum_path) or {}) if bsum_path else {}
        counts["batch"] = {
            "done": len(done) if bs_path else None,
            "completed": len(summary.get("completed") or [])
            if bsum_path else None,
            "skipped": len(summary.get("skipped") or []) if bsum_path else None,
            "errors": len(summary.get("errors") or []) if bsum_path else None,
            "open_candidates": summary.get("open_candidates"),
        }
    else:
        counts["batch"] = None

    if queues_dir is not None:
        qdir = Path(queues_dir)
        for key, fname in (("wordfence_main", "priority-queue.json"),
                           ("patchstack_only", "patchstack-only-queue.json"),
                           ("parked", "parked-queue.json")):
            p = register(f"queue:{key}", qdir / fname)
            rows = _read_json(p) if p is not None else None
            if isinstance(rows, list):
                queues[key] = {
                    "count": len(rows),
                    "path": str(qdir / fname),
                    "class_breakdown": dict(sorted(Counter(
                        str(r.get("vulnerability_class") or r.get("vuln_class")
                            or r.get("class_id") or r.get("class")
                            or "unclassified")
                        for r in rows if isinstance(r, dict)).items())),
                }
            else:
                queues[key] = {"count": None, "path": str(qdir / fname),
                               "class_breakdown": None}
    counts["queues"] = {k: v["count"] for k, v in queues.items()} or None

    ann_path = register("annotations_sidecar", annotations_sidecar)
    counts["annotations"] = _count_jsonl(ann_path) if ann_path else None

    man_path = register("receipts_manifest", receipts_manifest)
    if man_path is not None:
        manifest = _read_json(man_path) or {}
        chain = manifest.get("chain") or {}
        counts["apex_receipts"] = {
            "count": chain.get("count"),
            "tip_hash": chain.get("tip_hash"),
            "genesis_signal_id": chain.get("genesis_signal_id"),
            "verdict_counts": chain.get("verdict_counts"),
            "semantics": "kills only — killed signals, not findings",
            "imported_at": manifest.get("imported_at"),
        }
    else:
        counts["apex_receipts"] = None

    ages = [s["age_seconds"] for s in sources.values()
            if s["age_seconds"] is not None]
    oldest = max(ages) if ages else None
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "wp_audit_dashboard_snapshot",
        "generated_at": datetime.fromtimestamp(
            now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_at_epoch": now,
        "is_realtime": False,
        "note": "Snapshot export. Data age is per-source below; "
                "never present as realtime.",
        "data_age": {
            "oldest_source_age_seconds": oldest,
            "newest_source_age_seconds": min(ages) if ages else None,
            "stale_after_seconds": stale_after_seconds,
            "stale": bool(oldest is not None and oldest > stale_after_seconds),
        },
        "counts": counts,
        "queues": queues,
        "sources": sources,
        "missing_sources": missing,
    }


def export_dashboard(out_path: str | Path, **kwargs: Any) -> dict[str, Any]:
    """Build + atomically write dashboard JSON; return the snapshot."""
    snapshot = build_dashboard(**kwargs)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
                   encoding="utf-8")
    tmp.replace(out)
    return snapshot


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wp-audit-dashboard-export")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--catalogue-state", type=Path)
    ap.add_argument("--batch-state", type=Path)
    ap.add_argument("--batch-summary", type=Path)
    ap.add_argument("--queues-dir", type=Path)
    ap.add_argument("--annotations-sidecar", type=Path)
    ap.add_argument("--receipts-manifest", type=Path)
    ap.add_argument("--stale-after-seconds", type=float,
                    default=DEFAULT_STALE_AFTER_SECONDS)
    args = ap.parse_args(argv)
    snapshot = export_dashboard(
        args.out,
        catalogue_state=args.catalogue_state,
        batch_state=args.batch_state,
        batch_summary=args.batch_summary,
        queues_dir=args.queues_dir,
        annotations_sidecar=args.annotations_sidecar,
        receipts_manifest=args.receipts_manifest,
        stale_after_seconds=args.stale_after_seconds,
    )
    print(json.dumps({"out": str(args.out), "counts": snapshot["counts"],
                      "data_age": snapshot["data_age"],
                      "missing_sources": snapshot["missing_sources"]},
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
