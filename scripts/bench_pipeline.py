"""Opt-in wall-clock benchmark for the full audit pipeline (not a CI test).

Runs wp_audit_harness.pipeline.run_pipeline offline on a frozen plugin
fixture and reports: total wall time, the pipeline's own per-stage
durations (cog1..cog6), process peak RSS, tracemalloc peak, and
file/byte counts scanned. Evidence wiring runs inside the cog1 window
(wire_optional_evidence is called right after intake), so there is no
separate evidence stage in the summary.

Memory: peak RSS via psutil when available, else tracemalloc; on Windows
also GetProcessMemoryInfo (peak working set) via ctypes; Unix ru_maxrss.

Usage:
  python scripts/bench_pipeline.py benchmarks/fixtures/large-funnel-builder --label post-s7
  python scripts/bench_pipeline.py <dir-or-zip> --label baseline --out benchmarks/baseline.json --repeats 2
"""
from __future__ import annotations

import argparse
import ctypes
import json
import platform
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _peak_rss_bytes() -> dict:
    out: dict = {}
    try:
        import psutil  # type: ignore
        out["psutil_rss_bytes"] = psutil.Process().memory_info().rss
        return out
    except Exception:
        pass
    if sys.platform.startswith("win"):
        try:
            class PMC(ctypes.Structure):
                _fields_ = [("cb", ctypes.c_ulong), ("page_faults", ctypes.c_ulong),
                            ("peak_ws", ctypes.c_size_t), ("ws", ctypes.c_size_t),
                            ("peak_pagefile", ctypes.c_size_t), ("pagefile", ctypes.c_size_t),
                            ("peak_paged_pool", ctypes.c_size_t), ("paged_pool", ctypes.c_size_t),
                            ("peak_nonpaged_pool", ctypes.c_size_t), ("nonpaged_pool", ctypes.c_size_t),
                            ("pagefile2", ctypes.c_size_t), ("peak_pagefile2", ctypes.c_size_t)]
            counters = PMC()
            counters.cb = ctypes.sizeof(PMC)
            ok = ctypes.windll.psapi.GetProcessMemoryInfo(
                ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb)
            if ok:
                out["win_peak_working_set_bytes"] = int(counters.peak_ws)
                out["win_working_set_bytes"] = int(counters.ws)
        except Exception as exc:  # noqa: BLE001
            out["win_error"] = str(exc)
    else:
        try:
            import resource
            ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            out["ru_maxrss_bytes"] = int(ru * (1024 if sys.platform == "darwin" else 1))
        except Exception as exc:  # noqa: BLE001
            out["ru_error"] = str(exc)
    return out


def _fixture_stats(path: Path) -> dict:
    if path.is_file():
        return {"input": str(path), "input_bytes": path.stat().st_size}
    php = [p for p in path.rglob("*.php") if p.is_file()]
    all_files = [p for p in path.rglob("*") if p.is_file()]
    return {
        "input": str(path),
        "files_total": len(all_files),
        "bytes_total": sum(p.stat().st_size for p in all_files),
        "php_files": len(php),
        "php_bytes": sum(p.stat().st_size for p in php),
    }


def bench_one(source: Path, label: str, out_root: Path, repeats: int, stop_after: str) -> dict:
    from wp_audit_harness.pipeline import PipelineConfig, run_pipeline

    results = []
    for i in range(repeats):
        out_dir = out_root / f"run{i}"
        tracemalloc.start()
        t0 = time.perf_counter()
        rss0 = _peak_rss_bytes()
        try:
            cfg = PipelineConfig(
                out_dir=out_dir,
                plugin_zip=source if source.is_file() else None,
                plugin_dir=source if source.is_dir() else None,
                offline=True,
                stop_after=stop_after,
            )
            summary = run_pipeline(cfg)
            status = "ok"
        except Exception as exc:  # noqa: BLE001 - bench must record failure, not crash
            summary = None
            status = f"FAILED: {type(exc).__name__}: {exc}"
        wall = time.perf_counter() - t0
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rss = _peak_rss_bytes()
        row = {
            "repeat": i,
            "status": status,
            "wall_seconds": round(wall, 3),
            "tracemalloc_peak_bytes": int(peak),
            "rss": rss,
            "rss_start": rss0,
        }
        if summary is not None:
            d = summary.to_dict()
            stages = d.get("stages") or {}
            row["stages_seconds"] = {
                k: (v.get("duration_seconds") if isinstance(v, dict) else None)
                for k, v in stages.items()
            }
            row["pipeline_wall_seconds"] = (d.get("artifacts") or {}).get("wall_seconds")
            row["counts"] = d.get("counts") or {}
            row["slug"] = d.get("plugin_slug")
            row["version"] = d.get("plugin_version")
        results.append(row)
    walls = [r["wall_seconds"] for r in results]
    return {
        "label": label,
        "fixture": _fixture_stats(source),
        "stop_after": stop_after,
        "repeats": results,
        "wall_seconds_min": min(walls) if walls else None,
        "wall_seconds_median": sorted(walls)[len(walls) // 2] if walls else None,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", help="plugin dir or zip to benchmark")
    ap.add_argument("--label", default="run")
    ap.add_argument("--out", help="JSON output path (default: benchmarks/<label>.json)")
    ap.add_argument("--out-root", help="scratch output root (default: temp benchmark out)")
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--stop-after", default="cog6")
    args = ap.parse_args()

    repo = Path(__file__).resolve().parent.parent
    source = Path(args.source)
    if not source.is_absolute():
        source = (repo / source) if (repo / source).exists() else Path.cwd() / source
    if not source.exists():
        print(f"source not found: {source}", file=sys.stderr)
        return 2
    out_root_base = Path(args.out_root) if args.out_root else repo / "benchmarks" / "out" / args.label
    result = bench_one(source, args.label, out_root_base, args.repeats, args.stop_after)
    out_path = Path(args.out) if args.out else repo / "benchmarks" / f"{args.label}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, default=str))
    print(f"saved: {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())