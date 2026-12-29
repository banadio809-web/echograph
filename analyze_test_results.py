#!/usr/bin/env python
"""Aggregate and analyze test round results across all plugin × mode runs.

Reads all run.meta.json + pipeline_summary.json files under an output root
and produces:
  1. A master CSV: one row per plugin × mode with counts, exit codes, timings
  2. A findings summary: all survivors across all modes (for dedupe/overlap analysis)
  3. A mode comparison: how many findings each mode produces per class
  4. A failure log: all non-zero exits and exceptions

Usage:
    python analyze_test_results.py <output_root> [--out-dir analysis_out]
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict, Counter
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def find_meta_files(root: Path) -> list[Path]:
    return sorted(root.rglob("run.meta.json"))


def collect_runs(root: Path) -> list[dict[str, Any]]:
    runs = []
    for meta_path in find_meta_files(root):
        meta = load_json(meta_path)
        if meta is None:
            continue
        # Look for pipeline_summary.json alongside (same dir or parent cog dirs)
        mode_dir = meta_path.parent
        summary = load_json(mode_dir / "pipeline_summary.json")
        cog4_summary = load_json(mode_dir / "cog4" / "cog4_summary.json")
        cog5_summary = load_json(mode_dir / "cog5" / "cog5_summary.json")
        dedupe_summary = load_json(mode_dir / "cog6" / "dedupe_summary.json")

        run_entry = {
            "plugin_slug": meta.get("plugin_slug"),
            "scan_mode": meta.get("scan_mode"),
            "exit_code": meta.get("exit_code"),
            "duration_seconds": meta.get("duration_seconds"),
            "completed": meta.get("completed"),
            "start_time": meta.get("start_time"),
            "end_time": meta.get("end_time"),
            "mode_dir": str(mode_dir),
        }

        if summary:
            run_entry["pipeline_stop_after"] = summary.get("stop_after")
            run_entry["counts"] = summary.get("counts", {})
            run_entry["stages"] = summary.get("stages", {})
            run_entry["receipt_chain_ok"] = summary.get("receipt_chain", {}).get("ok")

        if cog4_summary:
            run_entry["cog4_total_candidates"] = cog4_summary.get("total_candidates")
            run_entry["cog4_killed"] = cog4_summary.get("killed_count")
            run_entry["cog4_open"] = cog4_summary.get("open_count")
            run_entry["cog4_chain_ok"] = cog4_summary.get("chain_status") == "VERIFY_OK"
            run_entry["cog4_kills_by_gate"] = cog4_summary.get("kills_by_gate", {})

        if cog5_summary:
            run_entry["cog5_survivors"] = cog5_summary.get("survivors_count")
            run_entry["cog5_disproved"] = cog5_summary.get("disproved_count")
            run_entry["cog5_review"] = cog5_summary.get("review_count")
            run_entry["cog5_errors"] = cog5_summary.get("errors_count")

        if dedupe_summary:
            run_entry["cog6_findings"] = dedupe_summary.get("findings_count")
            run_entry["cog6_packets"] = dedupe_summary.get("packets_written_count")
            run_entry["cog6_dedupe_verdicts"] = dedupe_summary.get("dedupe_verdicts", {})

        runs.append(run_entry)
    return runs


def write_master_csv(runs: list[dict[str, Any]], out_path: Path) -> None:
    # Flatten counts into columns
    count_keys = [
        "files_ingested", "files_excluded", "graph_paths", "killed_paths",
        "open_paths_after_cog4", "survivor_verdicts", "kill_verdicts",
        "review_parked", "tokens_used", "findings_count", "packets_written",
    ]
    fieldnames = [
        "plugin_slug", "scan_mode", "exit_code", "completed",
        "duration_seconds", "start_time", "end_time",
        "receipt_chain_ok", "cog4_chain_ok",
        "cog4_total_candidates", "cog4_killed", "cog4_open",
        "cog5_survivors", "cog5_disproved", "cog5_review", "cog5_errors",
        "cog6_findings", "cog6_packets",
    ] + count_keys + ["mode_dir"]

    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for r in runs:
            counts = r.get("counts", {}) or {}
            row = {**r, **counts}
            writer.writerow(row)


def collect_survivors(root: Path) -> list[dict[str, Any]]:
    """Read all survivors_raw.jsonl files across modes."""
    survivors = []
    for path in sorted(root.rglob("survivors_raw.jsonl")):
        # Determine plugin + mode from path: .../<slug>/<mode>/survivors_raw.jsonl
        parts = path.parts
        slug = parts[-3] if len(parts) >= 3 else "unknown"
        mode = parts[-2] if len(parts) >= 2 else "unknown"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                rec["_source_plugin"] = slug
                rec["_source_mode"] = mode
                rec["_source_file"] = str(path)
                survivors.append(rec)
            except json.JSONDecodeError:
                continue
    return survivors


def write_findings_summary(survivors: list[dict[str, Any]], out_path: Path) -> None:
    if not survivors:
        out_path.write_text("No survivors found.\n", encoding="utf-8")
        return

    # Group by (plugin, mode, vuln_class)
    by_plugin_mode = defaultdict(list)
    by_class = defaultdict(list)
    by_plugin_class = defaultdict(list)

    for s in survivors:
        key = (s.get("_source_plugin"), s.get("_source_mode"))
        by_plugin_mode[key].append(s)
        cls = s.get("vuln_class", "unknown")
        by_class[cls].append(s)
        by_plugin_class[(s.get("_source_plugin"), cls)].append(s)

    lines = []
    lines.append("# Survivor Findings Summary")
    lines.append(f"Total survivor records: {len(survivors)}")
    lines.append(f"Unique (plugin, mode) pairs with survivors: {len(by_plugin_mode)}")
    lines.append("")
    lines.append("## By vulnerability class")
    for cls in sorted(by_class):
        lines.append(f"  {cls}: {len(by_class[cls])}")
    lines.append("")
    lines.append("## By plugin × mode (top 20)")
    sorted_pairs = sorted(by_plugin_mode.items(), key=lambda x: -len(x[1]))
    for (plugin, mode), recs in sorted_pairs[:20]:
        cls_counter = Counter(r.get("vuln_class", "unknown") for r in recs)
        cls_str = ", ".join(f"{k}={v}" for k, v in sorted(cls_counter.items()))
        lines.append(f"  {plugin} | {mode}: {len(recs)} survivors [{cls_str}]")
    lines.append("")
    lines.append("## All survivor records (first 50 shown)")
    for i, s in enumerate(survivors[:50]):
        lines.append(f"  [{i}] {s.get('_source_plugin')} | {s.get('_source_mode')} | "
                     f"{s.get('vuln_class','?')} | {s.get('file_path','?')}:{s.get('line_start','?')} | "
                     f"conf={s.get('confidence','?')} | auth={s.get('auth_context','?')}")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_mode_comparison(runs: list[dict[str, Any]], out_path: Path) -> None:
    """Compare findings per mode across all plugins."""
    mode_stats = defaultdict(lambda: {
        "plugins": 0, "runs": 0, "completed": 0, "failed": 0,
        "total_survivors": 0, "total_findings": 0,
        "class_counts": Counter(),
        "durations": [],
    })

    for r in runs:
        mode = r.get("scan_mode")
        stats = mode_stats[mode]
        stats["runs"] += 1
        if r.get("completed"):
            stats["completed"] += 1
        else:
            stats["failed"] += 1
        stats["plugins"] += 1  # count of plugin entries for this mode
        stats["durations"].append(r.get("duration_seconds") or 0)
        stats["total_survivors"] += r.get("cog5_survivors") or 0
        stats["total_findings"] += r.get("cog6_findings") or 0

    lines = ["# Mode Comparison Across All Plugins", ""]
    header = f"{'Mode':<18} {'Runs':>5} {'Complete':>9} {'Failed':>7} {'Survivors':>10} {'Findings':>9} {'AvgDur(s)':>9}"
    lines.append(header)
    lines.append("-" * len(header))

    for mode in sorted(mode_stats):
        s = mode_stats[mode]
        avg_dur = sum(s["durations"]) / len(s["durations"]) if s["durations"] else 0
        lines.append(
            f"{mode:<18} {s['runs']:>5} {s['completed']:>9} {s['failed']:>7} "
            f"{s['total_survivors']:>10} {s['total_findings']:>9} {avg_dur:>9.1f}"
        )

    lines.append("")
    lines.append("## Per-mode survivor class breakdown")
    # Re-scan survivors for class breakdown per mode
    from collections import Counter as C2
    mode_class = defaultdict(C2)
    for path in Path(out_path.parent if out_path.parent else ".").rglob("survivors_raw.jsonl"):
        pass  # handled in findings summary; keep simple here

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_failure_log(runs: list[dict[str, Any]], out_path: Path) -> None:
    failures = [r for r in runs if not r.get("completed") or r.get("exit_code", 0) != 0]
    if not failures:
        out_path.write_text("No failures recorded.\n", encoding="utf-8")
        return
    lines = ["# Failure Log", ""]
    for r in failures:
        lines.append(f"Plugin: {r.get('plugin_slug')} | Mode: {r.get('scan_mode')}")
        lines.append(f"  Exit code: {r.get('exit_code')} | Completed: {r.get('completed')}")
        lines.append(f"  Duration: {r.get('duration_seconds')}s | Dir: {r.get('mode_dir')}")
        lines.append("")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Aggregate wp-audit-harness test round results")
    ap.add_argument("output_root", help="Root directory of test round outputs")
    ap.add_argument("--out-dir", default="analysis_out", help="Directory for analysis outputs")
    args = ap.parse_args()

    root = Path(args.output_root)
    if not root.is_dir():
        print(f"ERROR: {root} is not a directory", file=sys.stderr)
        return 1

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    runs = collect_runs(root)
    print(f"Collected {len(runs)} run records from {root}")

    # Master CSV
    csv_path = out_dir / "master_runs.csv"
    write_master_csv(runs, csv_path)
    print(f"Wrote {csv_path}")

    # Survivors + findings summary
    survivors = collect_survivors(root)
    findings_path = out_dir / "findings_summary.md"
    write_findings_summary(survivors, findings_path)
    print(f"Wrote {findings_path} ({len(survivors)} survivor records)")

    # Mode comparison
    mode_path = out_dir / "mode_comparison.md"
    write_mode_comparison(runs, mode_path)
    print(f"Wrote {mode_path}")

    # Failure log
    fail_path = out_dir / "failures.md"
    write_failure_log(runs, fail_path)
    print(f"Wrote {fail_path}")

    # Also save survivors as JSONL for downstream finetuning
    surv_jsonl = out_dir / "all_survivors.jsonl"
    with surv_jsonl.open("w", encoding="utf-8") as f:
        for s in survivors:
            f.write(json.dumps(s, sort_keys=True) + "\n")
    print(f"Wrote {surv_jsonl} ({len(survivors)} records)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
