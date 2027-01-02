"""Resumable candidate pipeline: scanner findings -> EchoGraph candidates + obligations.

Consumes the Go/PHP scanner's findings.ndjson, groups by plugin, maps each
finding group through cog7_seven.scanner_bridge, and appends candidate +
obligation records. A bookmark JSON is rewritten after each plugin so runs can
resume and progress is visible at any time.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from .obligations import obligation_candidate
from .scanner_bridge import findings_to_candidates, obligations_for_candidates


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _plugin_key(finding: dict[str, Any]) -> str:
    slug = str(finding.get("plugin_slug") or "unknown")
    version = str(finding.get("plugin_version") or "")
    return f"{slug}@{version}"


def _load_bookmark(path: Path) -> dict[str, Any]:
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _write_bookmark(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _read_findings(path: Path) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    bad_lines = 0
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if isinstance(item, dict):
                findings.append(item)
    return findings, bad_lines


def run_candidate_pipeline(findings_path: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    bookmark_path = out_dir / "bookmark.json"
    candidates_path = out_dir / "candidates.jsonl"
    obligations_path = out_dir / "obligations.jsonl"
    summary_path = out_dir / "summary.json"

    bookmark = _load_bookmark(bookmark_path)
    processed: set[str] = set(bookmark.get("processed_plugin_keys") or [])
    candidate_count = int(bookmark.get("candidate_records") or 0)
    obligation_count = int(bookmark.get("obligation_records") or 0)
    errors = int(bookmark.get("errors") or 0)
    finding_count = int(bookmark.get("findings_processed") or 0)

    findings, bad_lines = _read_findings(findings_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        grouped.setdefault(_plugin_key(finding), []).append(finding)

    started = time.time()
    new_plugins = 0
    for key in sorted(grouped):
        if key in processed:
            continue
        group = grouped[key]
        try:
            candidates, unknown = findings_to_candidates(group)
            specs = obligations_for_candidates(candidates)
        except Exception:
            errors += 1
            continue
        if candidates:
            with candidates_path.open("a", encoding="utf-8") as fh:
                for cand in candidates:
                    fh.write(json.dumps(cand, sort_keys=True) + "\n")
            candidate_count += len(candidates)
        if specs:
            with obligations_path.open("a", encoding="utf-8") as fh:
                for spec in specs:
                    fh.write(json.dumps(obligation_candidate(spec), sort_keys=True) + "\n")
            obligation_count += len(specs)
        finding_count += len(group)
        processed.add(key)
        new_plugins += 1
        errors += len(unknown)
        bookmark = {
            "schema_version": "1.0.0",
            "record_type": "candidate_pipeline_bookmark",
            "source_findings": str(findings_path),
            "out_dir": str(out_dir),
            "candidates_path": str(candidates_path),
            "obligations_path": str(obligations_path),
            "updated_at": _now(),
            "total_findings_seen": len(findings),
            "findings_processed": finding_count,
            "bad_lines": bad_lines,
            "plugins_seen": len(grouped),
            "plugins_processed": len(processed),
            "new_plugins_this_run": new_plugins,
            "candidate_records": candidate_count,
            "obligation_records": obligation_count,
            "errors": errors,
            "processed_plugin_keys": sorted(processed),
            "elapsed_s": round(time.time() - started, 2),
        }
        _write_bookmark(bookmark_path, bookmark)

    # Final bookmark/summary even when no new plugins were processed.
    bookmark.update({
        "schema_version": "1.0.0",
        "record_type": "candidate_pipeline_bookmark",
        "source_findings": str(findings_path),
        "out_dir": str(out_dir),
        "candidates_path": str(candidates_path),
        "obligations_path": str(obligations_path),
        "updated_at": _now(),
        "total_findings_seen": len(findings),
        "findings_processed": finding_count,
        "bad_lines": bad_lines,
        "plugins_seen": len(grouped),
        "plugins_processed": len(processed),
        "new_plugins_this_run": new_plugins,
        "candidate_records": candidate_count,
        "obligation_records": obligation_count,
        "errors": errors,
        "processed_plugin_keys": sorted(processed),
        "elapsed_s": round(time.time() - started, 2),
    })
    _write_bookmark(bookmark_path, bookmark)
    summary_path.write_text(json.dumps(bookmark, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return bookmark


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="candidate-pipeline")
    parser.add_argument("--findings", required=True, help="scanner findings.ndjson")
    parser.add_argument("--out", required=True, help="output directory (bookmark + artifacts)")
    args = parser.parse_args(argv)
    result = run_candidate_pipeline(Path(args.findings), Path(args.out))
    print(json.dumps({
        "plugins_seen": result.get("plugins_seen"),
        "plugins_processed": result.get("plugins_processed"),
        "new_plugins_this_run": result.get("new_plugins_this_run"),
        "findings_seen": result.get("total_findings_seen"),
        "findings_processed": result.get("findings_processed"),
        "candidate_records": result.get("candidate_records"),
        "obligation_records": result.get("obligation_records"),
        "errors": result.get("errors"),
        "bookmark": str(Path(args.out) / "bookmark.json"),
    }, indent=2))
    # S2 unified exit codes: 1 = any record error; clean run = 0.
    return 1 if result.get("errors") else 0


if __name__ == "__main__":
    raise SystemExit(main())
