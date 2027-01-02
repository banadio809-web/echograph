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
import csv
import json
import sys
import time
from collections import Counter, defaultdict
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


def _main_snapshot(argv: list[str] | None = None) -> int:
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


# --- Test-round scorecard (merged from wp_audit_harness.scorecard) ---

def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def build_scorecard(runs_root: Path | str, sets: list[str] | None = None) -> dict[str, Any]:
    root = Path(runs_root)
    base = root.parent
    csv_path = root / "phase1_runs.csv"
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8"))) if csv_path.is_file() else []
    selected_sets = set(sets) if sets else None

    per_set: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "total": 0,
            "ok": 0,
            "failed": 0,
            "survivors": 0,
            "total_seconds": 0.0,
            "failures": [],
            "warnings": Counter(),
            "features": Counter(),
            "guard_verdicts": Counter(),
            "triage_priority": Counter(),
            "validity_flags": Counter(),
            "actors": Counter(),
            "classes": Counter(),
            "plugins": [],
            "slowest": [],
            "top_survivors": [],
        }
    )

    for row in rows:
        set_name = row.get("set") or "unknown"
        if selected_sets is not None and set_name not in selected_sets:
            continue
        bucket = per_set[set_name]
        bucket["total"] += 1
        try:
            duration = float(row.get("duration_seconds") or 0.0)
        except ValueError:
            duration = 0.0
        bucket["total_seconds"] += duration
        exit_code = row.get("exit_code")
        if exit_code == "0":
            bucket["ok"] += 1
        else:
            bucket["failed"] += 1
            bucket["failures"].append(
                {"filename": row.get("filename"), "error": (row.get("error") or "")[:300]}
            )
        try:
            survivors = int(row.get("candidate_count") or 0)
        except ValueError:
            survivors = 0
        bucket["survivors"] += survivors
        bucket["slowest"].append(
            {"filename": row.get("filename"), "seconds": round(duration, 2), "survivors": survivors}
        )
        bucket["top_survivors"].append({"filename": row.get("filename"), "survivors": survivors})

        out_dir = Path(row.get("out_dir") or "")
        if not out_dir.is_absolute():
            out_dir = base / out_dir
        summary = _load_json(out_dir / "pipeline_summary.json") or {}
        for key, value in (summary.get("counts") or {}).items():
            if isinstance(value, (int, float)):
                bucket["features"][key] += value
        manifest = _load_json(out_dir / "run_manifest.json") or {}
        for warning in manifest.get("warnings") or []:
            bucket["warnings"][str(warning)[:160]] += 1
        slices = _load_jsonl(out_dir / "cog6" / "triage_slices.jsonl")
        for item in slices:
            gv = (item.get("guard_verdict") or {}).get("verdict", "unknown")
            bucket["guard_verdicts"][str(gv)] += 1
            se = item.get("sink_evidence") or {}
            bucket["triage_priority"][str(se.get("triage_priority") or "normal")] += 1
            for flag in se.get("validity_flags") or []:
                bucket["validity_flags"][str(flag)] += 1
            bucket["actors"][str(item.get("actor") or "unknown")] += 1
            bucket["classes"][str(se.get("class") or "unknown")] += 1

    result_sets: dict[str, Any] = {}
    overall = Counter()
    overall_guard: Counter = Counter()
    overall_flags: Counter = Counter()
    overall_actors: Counter = Counter()
    for set_name, bucket in per_set.items():
        bucket["slowest"] = sorted(bucket["slowest"], key=lambda x: x["seconds"], reverse=True)[:5]
        bucket["top_survivors"] = sorted(
            bucket["top_survivors"], key=lambda x: x["survivors"], reverse=True
        )[:5]
        success_rate = (bucket["ok"] / bucket["total"]) if bucket["total"] else 0.0
        result = {
            "total": bucket["total"],
            "ok": bucket["ok"],
            "failed": bucket["failed"],
            "success_rate": round(success_rate, 4),
            "survivors": bucket["survivors"],
            "total_seconds": round(bucket["total_seconds"], 2),
            "average_seconds": round(bucket["total_seconds"] / bucket["total"], 2) if bucket["total"] else 0.0,
            "failures": bucket["failures"],
            "warnings": dict(bucket["warnings"].most_common(10)),
            "features": dict(bucket["features"]),
            "guard_verdicts": dict(bucket["guard_verdicts"]),
            "triage_priority": dict(bucket["triage_priority"]),
            "validity_flags": dict(bucket["validity_flags"]),
            "actors": dict(bucket["actors"]),
            "classes": dict(bucket["classes"].most_common(12)),
            "slowest": bucket["slowest"],
            "top_survivors": bucket["top_survivors"],
        }
        result["false_positive_reasons"] = _false_positive_reasons(result)
        result_sets[set_name] = result
        overall.update(
            {
                "total": bucket["total"],
                "ok": bucket["ok"],
                "failed": bucket["failed"],
                "survivors": bucket["survivors"],
            }
        )
        overall_guard.update(bucket["guard_verdicts"])
        overall_flags.update(bucket["validity_flags"])
        overall_actors.update(bucket["actors"])

    actor_unknown = int(overall_actors.get("unknown", 0))
    actor_known = sum(v for k, v in overall_actors.items() if k != "unknown")
    summary = {
        "schema_version": SCHEMA_VERSION,
        "sets": result_sets,
        "overall": {
            **dict(overall),
            "success_rate": round(overall["ok"] / overall["total"], 4) if overall["total"] else 0.0,
            "guard_verdicts": dict(overall_guard),
            "validity_flags": dict(overall_flags),
            "actors": dict(overall_actors),
            "actor_unknown_rate": round(actor_unknown / (actor_unknown + actor_known), 4)
            if (actor_unknown + actor_known)
            else 0.0,
        },
    }
    summary["overall"]["false_positive_reasons"] = _false_positive_reasons(summary["overall"])
    return summary


def _false_positive_reasons(data: dict[str, Any]) -> dict[str, int]:
    reasons: Counter = Counter()
    for verdict, count in (data.get("guard_verdicts") or {}).items():
        if verdict == "dominating_guard":
            reasons["dominating_guard"] += int(count)
    for flag, count in (data.get("validity_flags") or {}).items():
        reasons[f"sink_flag:{flag}"] += int(count)
    actors = data.get("actors") or {}
    if actors.get("unknown"):
        reasons["actor_unknown"] += int(actors["unknown"])
    return dict(reasons)


def render_markdown(scorecard: dict[str, Any]) -> str:
    lines: list[str] = ["# EchoGraph Test Scorecard", ""]
    overall = scorecard.get("overall") or {}
    lines.append(
        f"**Overall:** {overall.get('ok', 0)}/{overall.get('total', 0)} ok "
        f"({float(overall.get('success_rate', 0)) * 100:.1f}%), "
        f"{overall.get('survivors', 0)} survivors, "
        f"actor unknown rate {float(overall.get('actor_unknown_rate', 0)) * 100:.1f}%"
    )
    lines.append("")
    lines.append("| Set | Ok / Total | Survivors | Avg sec | Dominating guards | Actor unknown |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: |")
    for set_name, data in sorted((scorecard.get("sets") or {}).items()):
        lines.append(
            f"| {set_name} | {data['ok']} / {data['total']} | {data['survivors']} | "
            f"{data['average_seconds']} | {(data.get('guard_verdicts') or {}).get('dominating_guard', 0)} | "
            f"{(data.get('actors') or {}).get('unknown', 0)} |"
        )
    lines.append("")
    for set_name, data in sorted((scorecard.get("sets") or {}).items()):
        lines.append(f"## {set_name}")
        if data.get("failures"):
            lines.append("")
            lines.append("### Failures")
            for failure in data["failures"]:
                lines.append(f"- `{failure.get('filename')}` — {failure.get('error')}")
        lines.append("")
        lines.append("### False-positive / review reasons")
        for reason, count in sorted((data.get("false_positive_reasons") or {}).items(), key=lambda kv: -kv[1]):
            lines.append(f"- {reason}: {count}")
        if data.get("validity_flags"):
            lines.append("")
            lines.append("### Validity flags")
            for flag, count in sorted(data["validity_flags"].items(), key=lambda kv: -kv[1]):
                lines.append(f"- {flag}: {count}")
        if data.get("slowest"):
            lines.append("")
            lines.append("### Slowest plugins")
            for item in data["slowest"]:
                lines.append(f"- `{item['filename']}` — {item['seconds']}s ({item['survivors']} survivors)")
        if data.get("top_survivors"):
            lines.append("")
            lines.append("### Highest survivor plugins")
            for item in data["top_survivors"]:
                lines.append(f"- `{item['filename']}` — {item['survivors']} survivors")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"

# --- Live test-round dashboard (merged from live_dashboard.py) ---

OUTPUT_ROOT: Path | None = None
REFRESH_SECONDS = 5

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>wp-audit-harness — Live Test Round Dashboard</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; background: #f5f5f7; color: #1d1d1f; }
  header { background: #1d1d1f; color: #fff; padding: 16px 24px; }
  header h1 { margin: 0; font-size: 18px; font-weight: 600; }
  header .subtitle { margin-top: 4px; font-size: 13px; opacity: 0.8; }
  .container { max-width: 1400px; margin: 0 auto; padding: 20px 24px; }
  .stats { display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }
  .stat-card { background: #fff; border-radius: 12px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); flex: 1; min-width: 150px; }
  .stat-card .label { font-size: 12px; color: #86868b; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 6px; }
  .stat-card .value { font-size: 32px; font-weight: 700; }
  .stat-card .value.ok { color: #34c759; }
  .stat-card .value.fail { color: #ff3b30; }
  .stat-card .value.run { color: #0984e3; }
  .stat-card .value.skip { color: #ff9500; }
  .progress-wrap { background: #fff; border-radius: 12px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-bottom: 24px; }
  .progress-wrap .label { font-size: 12px; color: #86868b; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }
  .progress-bar { height: 8px; background: #e5e5ea; border-radius: 4px; overflow: hidden; }
  .progress-fill { height: 100%; background: #007aff; width: 0%; transition: width 0.3s ease; }
  .progress-text { font-size: 13px; margin-top: 6px; color: #1d1d1f; }
  .table-wrap { background: #fff; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); overflow: hidden; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #e5e5ea; }
  th { background: #f2f2f7; font-weight: 600; color: #1d1d1f; position: sticky; top: 0; z-index: 1; }
  tr:hover { background: #f9f9f9; }
  tr.completed { background: #f0fdf4; }
  tr.failed { background: #fdf2f2; }
  tr.running { background: #eef4ff; }
  tr.skipped { background: #fff3e0; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; }
  .badge-ok { background: #e7f7ea; color: #2e7d32; }
  .badge-fail { background: #fdecea; color: #c62828; }
  .badge-run { background: #e3f2fd; color: #1565c0; }
  .badge-skip { background: #fff3e0; color: #ef6c00; }
  .log-wrap { background: #fff; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-top: 24px; overflow: hidden; }
  .log-wrap .label { font-size: 12px; color: #86868b; text-transform: uppercase; letter-spacing: 0.5px; padding: 12px 16px; border-bottom: 1px solid #e5e5ea; display: flex; justify-content: space-between; align-items: center; }
  .log-content { font-family: 'Menlo', 'Monaco', monospace; font-size: 11px; line-height: 1.4; padding: 12px 16px; max-height: 300px; overflow-y: auto; background: #1e1e1e; color: #d4d4d4; }
  .log-line { white-space: pre-wrap; margin: 0; padding: 2px 0; }
  .log-info { color: #9cdcfe; }
  .log-warn { color: #ce9178; }
  .log-error { color: #f48771; }
  .log-success { color: #b5cea8; }
  .refresh-indicator { font-size: 11px; color: #86868b; }
</style>
</head>
<body>
<header>
  <h1>wp-audit-harness — Live Test Round Dashboard</h1>
  <div class="subtitle">Real-time progress across all plugin × mode scan combinations</div>
</header>
<div class="container">
  <div class="stats">
    <div class="stat-card"><div class="label">Total combinations</div><div class="value" id="stat-total">0</div></div>
    <div class="stat-card"><div class="label">Completed</div><div class="value ok" id="stat-completed">0</div></div>
    <div class="stat-card"><div class="label">Running</div><div class="value run" id="stat-running">0</div></div>
    <div class="stat-card"><div class="label">Failed</div><div class="value fail" id="stat-failed">0</div></div>
    <div class="stat-card"><div class="label">Skipped</div><div class="value skip" id="stat-skipped">0</div></div>
  </div>

  <div class="progress-wrap">
    <div class="label">Overall progress</div>
    <div class="progress-bar"><div class="progress-fill" id="progress-fill"></div></div>
    <div class="progress-text" id="progress-text">0 / 0 (0%)</div>
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th style="width: 22%;">Plugin</th>
          <th style="width: 14%;">Mode</th>
          <th style="width: 10%;">Status</th>
          <th style="width: 12%;">Exit code</th>
          <th style="width: 12%;">Duration (s)</th>
          <th style="width: 18%;">Start time</th>
          <th style="width: 14%;">End time</th>
          <th style="width: 10%;">Findings</th>
        </tr>
      </thead>
      <tbody id="runs-table-body">
        <!-- rows injected by JS -->
      </tbody>
    </table>
  </div>

  <div class="log-wrap">
    <div class="label">Live master log <span class="refresh-indicator" id="refresh-indicator">refreshing every 5s</span></div>
    <div class="log-content" id="log-content">
      <!-- log lines injected by JS -->
    </div>
  </div>
</div>

<script>
const REFRESH_MS = {{ refresh_ms }};
let lastLogLine = 0;

async function fetchJson(path) {
  const res = await fetch(path);
  if (!res.ok) return null;
  return res.json();
}

async function update() {
  const meta = await fetchJson('/api/meta');
  const log = await fetchJson('/api/log');

  if (meta) {
    document.getElementById('stat-total').textContent = meta.total || 0;
    document.getElementById('stat-completed').textContent = meta.completed || 0;
    document.getElementById('stat-running').textContent = meta.running || 0;
    document.getElementById('stat-failed').textContent = meta.failed || 0;
    document.getElementById('stat-skipped').textContent = meta.skipped || 0;

    const total = meta.total || 1;
    const done = (meta.completed || 0) + (meta.failed || 0) + (meta.skipped || 0);
    const pct = Math.round((done / total) * 100);
    document.getElementById('progress-fill').style.width = pct + '%';
    document.getElementById('progress-text').textContent = done + ' / ' + total + ' (' + pct + '%)';

    const tbody = document.getElementById('runs-table-body');
    tbody.innerHTML = '';
    (meta.runs || []).forEach(r => {
      const tr = document.createElement('tr');
      const status = r.completed ? 'completed' : (r.exit_code === null ? 'running' : 'failed');
      if (!r.completed && r.exit_code === null) tr.className = 'running';
      else if (r.completed) tr.className = 'completed';
      else tr.className = 'failed';

      let badge = '<span class="badge badge-ok">OK</span>';
      if (!r.completed && r.exit_code === null) badge = '<span class="badge badge-run">RUNNING</span>';
      else if (r.completed === false) badge = '<span class="badge badge-fail">FAIL</span>';
      else if (r.skipped) badge = '<span class="badge badge-skip">SKIP</span>';

      const findings = r.cog6_findings !== undefined ? r.cog6_findings : (r.survivors_count !== undefined ? r.survivors_count : '-');

      tr.innerHTML = `
        <td>${escapeHtml(r.plugin_slug || '-')}</td>
        <td>${escapeHtml(r.scan_mode || '-')}</td>
        <td>${badge}</td>
        <td>${r.exit_code !== undefined ? r.exit_code : '-'}</td>
        <td>${r.duration_seconds !== undefined ? r.duration_seconds : '-'}</td>
        <td>${escapeHtml(r.start_time || '-')}</td>
        <td>${escapeHtml(r.end_time || '-')}</td>
        <td>${findings}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  if (log && log.lines) {
    const content = document.getElementById('log-content');
    const lines = log.lines.slice(-200);
    content.innerHTML = lines.map(l => {
      const cls = l.includes('ERROR') ? 'log-error' : (l.includes('WARN') ? 'log-warn' : (l.includes('OK') ? 'log-success' : 'log-info')));
      return `<div class="log-line ${cls}">${escapeHtml(l)}</div>`;
    }).join('');
    content.scrollTop = content.scrollHeight;
  }
}

function escapeHtml(text) {
  if (!text) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

setInterval(update, REFRESH_MS);
update();
</script>
</body>
</html>
"""


def load_test_round_meta(output_root: Path | None = None) -> dict[str, Any]:
    """Load master_meta.json from the output root."""
    root = output_root if output_root is not None else OUTPUT_ROOT
    if root is None:
        return {}
    meta_files = sorted(root.glob("master_meta_*.json"))
    if not meta_files:
        return {}
    latest = meta_files[-1]
    try:
        data = json.loads(latest.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError):
        return {}
    runs = data.get("runs", []) or []
    completed = sum(1 for r in runs if r.get("completed"))
    failed = sum(1 for r in runs if not r.get("completed") and r.get("exit_code") not in (None, 0))
    running = sum(1 for r in runs if r.get("exit_code") is None and not r.get("completed"))
    # Better running estimate: exit_code None and not completed
    running = sum(1 for r in runs if r.get("exit_code") is None and not r.get("completed"))
    return {
        "total": data.get("total_combinations", 0),
        "completed": completed,
        "failed": failed,
        "running": running,
        "skipped": data.get("skipped_count", 0),
        "runs": runs,
        "timestamp": data.get("timestamp", ""),
    }


def load_test_round_log(output_root: Path | None = None) -> dict[str, Any]:
    """Load recent lines from the master run log."""
    root = output_root if output_root is not None else OUTPUT_ROOT
    if root is None:
        return {"lines": []}
    log_files = sorted(root.glob("master_run_*.log"))
    if not log_files:
        return {"lines": []}
    latest = log_files[-1]
    try:
        lines = latest.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return {"lines": []}
    return {"lines": lines}

def create_live_dashboard_app(output_root: Path | str, refresh_seconds: int = 5):
    """Build the Flask live dashboard app (lazy import; errors clearly if Flask missing)."""
    try:
        from flask import Flask, jsonify, render_template_string
    except ImportError as exc:
        raise RuntimeError("Flask is not installed. Install it with: pip install flask") from exc
    root = Path(output_root)
    app = Flask(__name__)
    @app.route("/")
    def index():
        return render_template_string(DASHBOARD_HTML, refresh_ms=refresh_seconds * 1000)
    @app.route("/api/meta")
    def api_meta():
        return jsonify(load_test_round_meta(root))
    @app.route("/api/log")
    def api_log():
        return jsonify(load_test_round_log(root))
    return app



def main(argv: list[str] | None = None) -> int:
    """Unified dashboard CLI: snapshot (default), scorecard, serve."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scorecard":
        ap = argparse.ArgumentParser(prog="wp-audit-dashboard-export scorecard", description="Test-round scorecard")
        ap.add_argument("--runs-root", required=True, type=Path)
        ap.add_argument("--sets", nargs="*", default=None)
        ap.add_argument("--out", type=Path, default=None)
        args = ap.parse_args(argv[1:])
        card = build_scorecard(args.runs_root, sets=args.sets)
        out_json = args.out or (args.runs_root / "scorecard.json")
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(card, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        out_md = out_json.with_suffix(".md")
        out_md.write_text(render_markdown(card), encoding="utf-8")
        print(json.dumps({"json": str(out_json), "markdown": str(out_md)}, sort_keys=True))
        return 0
    if argv and argv[0] == "serve":
        ap = argparse.ArgumentParser(prog="wp-audit-dashboard-export serve", description="Live test-round dashboard")
        ap.add_argument("output_root", help="Root directory of test round outputs")
        ap.add_argument("--host", default="127.0.0.1")
        ap.add_argument("--port", type=int, default=8080)
        ap.add_argument("--refresh", type=int, default=5)
        args = ap.parse_args(argv[1:])
        if not Path(args.output_root).is_dir():
            print(f"ERROR: {args.output_root} is not a directory", file=sys.stderr)
            return 1
        print(f"Live dashboard serving on http://{args.host}:{args.port}")
        serve_live_dashboard(args.output_root, host=args.host, port=args.port, refresh_seconds=args.refresh)
        return 0
    if argv and argv[0] == "snapshot":
        argv = argv[1:]
    return _main_snapshot(argv)

if __name__ == "__main__":
    sys.exit(main())

def serve_live_dashboard(output_root: Path | str, host: str = "127.0.0.1", port: int = 8080, refresh_seconds: int = 5) -> None:
    app = create_live_dashboard_app(output_root, refresh_seconds=refresh_seconds)
    app.run(host=host, port=port, debug=False, threaded=True)
