"""Scorecard and false-positive reason report for active test rounds.

Reads `runs/phase1_runs.csv` plus per-run pipeline summaries, manifests, and
triage slices, then emits JSON and Markdown reports.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", required=True, type=Path)
    parser.add_argument("--sets", nargs="*", default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    scorecard = build_scorecard(args.runs_root, sets=args.sets)
    out_json = args.out or (args.runs_root / "scorecard.json")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(scorecard, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    out_md = out_json.with_suffix(".md")
    out_md.write_text(render_markdown(scorecard), encoding="utf-8")
    print(json.dumps({"json": str(out_json), "markdown": str(out_md)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
