#!/usr/bin/env python
"""Batch runner for wp-audit-harness test rounds.

Runs every scan mode on every plugin in a test plugins directory and
preserves full logs + findings for each mode.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent

SCAN_MODES: list[str] = [
    "full",
    "quick",
    "decjan",
    "rest-api",
    "ajax",
    "shortcode",
    "file-ops",
    "database",
    "auth",
    "xss",
    "deserialization",
]


def extract_slug(zip_path: Path) -> str:
    name = zip_path.stem
    parts = name.split(".")
    if len(parts) >= 3 and parts[-2].isdigit() and parts[-1].isdigit():
        return ".".join(parts[:-2])
    return name


def _safe_write(path: Path, content: str) -> None:
    """Write text to a file, creating parent directories as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def run_single(
    zip_path: Path,
    mode: str,
    out_root: Path,
    harness_dir: Path,
) -> dict[str, Any]:
    """Run a single plugin × mode combination."""
    slug = extract_slug(zip_path)
    plugin_out = out_root / slug
    mode_dir = plugin_out / mode
    run_out = plugin_out / f"{mode}_run"

    # Always ensure directories exist
    mode_dir.mkdir(parents=True, exist_ok=True)
    run_out.mkdir(parents=True, exist_ok=True)

    start_time = time.time()
    exit_code = 0
    stdout_lines: list[str] = []
    stderr_lines: list[str] = []

    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "wp_audit_harness",
                "--plugin-zip",
                str(zip_path),
                "--out-dir",
                str(run_out),
                "--offline",
                "--scan-mode",
                mode,
                "--stop-after",
                "cog6",
            ],
            cwd=str(harness_dir),
            capture_output=True,
            text=True,
            timeout=300,  # 5 minute timeout per plugin×mode
        )
        exit_code = proc.returncode
        stdout_lines = proc.stdout.splitlines()
        stderr_lines = proc.stderr.splitlines()
    except subprocess.TimeoutExpired:
        exit_code = -1
        stderr_lines = ["TIMEOUT: plugin×mode exceeded 300s"]
    except Exception as exc:  # noqa: BLE001
        exit_code = -1
        stderr_lines = [f"EXCEPTION: {exc}"]

    end_time = time.time()
    duration = round(end_time - start_time, 2)

    # Write logs (each individually protected)
    try:
        _safe_write(mode_dir / "run.log", "\n".join(stdout_lines) + "\n")
    except Exception as exc:
        print(f"  WARN: could not write run.log: {exc}")

    try:
        _safe_write(mode_dir / "run.err.log", "\n".join(stderr_lines) + "\n")
    except Exception as exc:
        print(f"  WARN: could not write run.err.log: {exc}")

    # Copy harness output artifacts into mode_dir
    if run_out.exists():
        for item in run_out.iterdir():
            dest = mode_dir / item.name
            if item.is_dir():
                if dest.exists():
                    shutil.rmtree(dest)
                shutil.copytree(item, dest)
            else:
                try:
                    shutil.copy2(item, dest)
                except Exception as exc:
                    print(f"  WARN: could not copy {item.name}: {exc}")

    # Write run.meta.json
    meta = {
        "plugin_slug": slug,
        "plugin_zip": str(zip_path),
        "scan_mode": mode,
        "mode_out_dir": str(mode_dir),
        "start_time": datetime.fromtimestamp(start_time).isoformat(),
        "end_time": datetime.fromtimestamp(end_time).isoformat(),
        "duration_seconds": duration,
        "exit_code": exit_code,
        "completed": exit_code == 0,
    }
    try:
        _safe_write(mode_dir / "run.meta.json", json.dumps(meta, indent=2) + "\n")
    except Exception as exc:
        print(f"  WARN: could not write run.meta.json: {exc}")

    return meta


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Batch runner for wp-audit-harness test rounds")
    parser.add_argument("--plugin-dir", default="C:/Users/ACER/Downloads/wp-audit-harness-complete-2026-12-20/test plugins")
    parser.add_argument("--out-root", default="C:/Users/ACER/AppData/Local/Temp/opencode/test_rounds_results")
    parser.add_argument("--scan-modes", nargs="+", default=SCAN_MODES)
    parser.add_argument("--harness-dir", default=str(SCRIPT_DIR))
    args = parser.parse_args()

    plugin_dir = Path(args.plugin_dir)
    out_root = Path(args.out_root)
    modes = args.scan_modes
    harness_dir = Path(args.harness_dir)

    if not plugin_dir.is_dir():
        print(f"ERROR: Plugin dir not found: {plugin_dir}")
        return 1

    plugin_zips = sorted(plugin_dir.glob("*.zip"))
    if not plugin_zips:
        print(f"ERROR: No .zip files found in {plugin_dir}")
        return 1

    out_root.mkdir(parents=True, exist_ok=True)

    total = len(plugin_zips) * len(modes)
    print(f"Discovered {len(plugin_zips)} plugin zips")
    print(f"Scan modes: {', '.join(modes)}")
    print(f"Total combinations: {total}")
    print(f"Output root: {out_root}")
    print()

    completed = 0
    failed = 0
    runs: list[dict[str, Any]] = []
    start_all = time.time()

    for zip_path in plugin_zips:
        slug = extract_slug(zip_path)
        plugin_out = out_root / slug
        plugin_out.mkdir(parents=True, exist_ok=True)

        for mode in modes:
            completed += 1
            print(
                f"[{completed}/{total}] RUN: {slug} | {mode} ...",
                end="",
                flush=True,
            )

            try:
                meta = run_single(zip_path, mode, out_root, harness_dir)
            except Exception as exc:  # noqa: BLE001
                meta = {
                    "plugin_slug": slug,
                    "plugin_zip": str(zip_path),
                    "scan_mode": mode,
                    "mode_out_dir": str(plugin_out / mode),
                    "start_time": datetime.now().isoformat(),
                    "end_time": datetime.now().isoformat(),
                    "duration_seconds": 0,
                    "exit_code": -1,
                    "completed": False,
                    "script_error": str(exc),
                }
                mode_dir = plugin_out / mode
                mode_dir.mkdir(parents=True, exist_ok=True)
                try:
                    _safe_write(mode_dir / "run.meta.json", json.dumps(meta, indent=2) + "\n")
                except Exception:
                    pass
                try:
                    _safe_write(
                        mode_dir / "run.err.log", f"SCRIPT_ERROR: {exc}\n"
                    )
                except Exception:
                    pass

            runs.append(meta)

            status = "OK" if meta["completed"] else f"FAIL(exit={meta['exit_code']})"
            print(f" {status} ({meta['duration_seconds']}s)")

            if not meta["completed"]:
                failed += 1

            # Write master meta periodically
            if completed % 10 == 0 or completed == total:
                master_meta = {
                    "timestamp": datetime.now().strftime("%Y%m%d-%H%M%S"),
                    "total_combinations": total,
                    "completed_count": completed,
                    "failed_count": failed,
                    "skipped_count": 0,
                    "runs": runs,
                }
                try:
                    meta_path = out_root / f"master_meta_{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
                    _safe_write(
                        meta_path,
                        json.dumps(master_meta, indent=2) + "\n",
                    )
                except Exception as exc:
                    print(f"  WARN: could not write master meta: {exc}")

    # Write final master meta
    master_meta = {
        "timestamp": datetime.now().strftime("%Y%m%d-%H%M%S"),
        "plugin_dir": str(plugin_dir),
        "out_root": str(out_root),
        "scan_modes": modes,
        "total_combinations": total,
        "completed_count": completed,
        "failed_count": failed,
        "skipped_count": 0,
        "runs": runs,
    }
    try:
        meta_path = out_root / f"master_meta_{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
        _safe_write(meta_path, json.dumps(master_meta, indent=2) + "\n")
    except Exception as exc:
        print(f"  WARN: could not write final master meta: {exc}")

    # Write master log
    try:
        log_path = out_root / f"master_run_{datetime.now().strftime('%Y%m%d-%H%M%S')}.log"
        lines = [
            "Test rounds complete",
            f"Total: {total} | Completed: {completed} | Failed: {failed}",
            f"Output root: {out_root}",
            "",
        ]
        for r in runs:
            status = "OK" if r["completed"] else f"FAIL({r['exit_code']})"
            lines.append(
                f"[{r['scan_mode']}] {r['plugin_slug']}: {status} ({r['duration_seconds']}s)"
            )
        _safe_write(log_path, "\n".join(lines) + "\n")
    except Exception as exc:
        print(f"  WARN: could not write master log: {exc}")

    elapsed = round(time.time() - start_all, 1)
    print()
    print("=" * 50)
    print("TEST ROUNDS COMPLETE")
    print(f"Total: {total} | Completed: {completed} | Failed: {failed}")
    print(f"Elapsed: {elapsed}s")
    print(f"Output root: {out_root}")
    print(f"Master meta: {meta_path}")
    print(f"Master log: {log_path}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
