"""Core pipeline hooks with no Cog7 dependency.

These functions are safe for the core pipeline (Cogs 1-6) to import.
Cog7-dependent functions (_apply_cog7_dynamic_feedback, _run_echospider,
_run_scanner_bridge) live in cog7_seven.pipeline_integration and are NOT
imported by core modules. Core ends at Cog 6; lab confirmation is an
external, explicit input.
"""
from __future__ import annotations

import json as json
import shutil
from pathlib import Path as Path
from typing import Any

from .observability import tracer_from_env
from .pipeline_config import PipelineConfig, PipelineSummary


def _handlers_label(records: list[dict[str, Any]]) -> list[str]:
    return sorted({str(r.get("entry_point") or r.get("path_id") or "") for r in records if (r.get("entry_point") or r.get("path_id"))})


def _record_stage_spans(
    config: PipelineConfig,
    run_manifest: dict[str, Any],
    summary: PipelineSummary,
) -> None:
    """Write per-stage spans when WP_AUDIT_TRACE_FILE is configured."""
    tracer = tracer_from_env()
    if tracer.path is None:
        return
    from datetime import datetime as _dt

    fmt = "%Y-%m-%dT%H:%M:%SZ"
    for stage, info in (run_manifest.get("stages") or {}).items():
        if not isinstance(info, dict):
            continue
        duration_ms = 0.0
        started = info.get("started_at")
        finished = info.get("finished_at")
        if started and finished:
            try:
                duration_ms = (
                    _dt.strptime(finished, fmt) - _dt.strptime(started, fmt)
                ).total_seconds() * 1000.0
            except ValueError:
                duration_ms = 0.0
        tracer.record(
            stage=str(stage),
            name=f"{stage}.run",
            duration_ms=duration_ms,
            attrs={
                "plugin_slug": summary.plugin_slug,
                "status": info.get("status"),
                "warnings": len(info.get("warnings") or []),
            },
        )


def split_mock_survivors(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mock rows never become Cog 6 findings: (verified, mock) partition."""
    verified, mock = [], []
    for rec in records:
        (mock if rec.get("triage_mode") == "mock" or rec.get("reachability_evaluated") is False else verified).append(rec)
    return verified, mock


def stamp_survivor_provenance(
    records: list[dict[str, Any]], *, triage_mode: str, config_fingerprint: str,
    engine_set: list[str],
) -> list[dict[str, Any]]:
    """Stamp report §1 provenance on every Cog 5 survivor row (copies, no mutation)."""
    evaluated = triage_mode in ("real", "adapter")
    out: list[dict[str, Any]] = []
    for rec in records:
        row = dict(rec)
        # Stamp the mode that actually executed this run, not an
        # adapter-supplied claim, so fallback-to-mock cannot read as real.
        row["triage_mode"] = triage_mode
        row["engine_set"] = list(engine_set)
        row["config_fingerprint"] = config_fingerprint
        row["reachability_evaluated"] = evaluated
        out.append(row)
    return out


def engine_binary_status(config: PipelineConfig) -> dict[str, Any]:
    """Resolve requested external engines BEFORE Cog 1 (fail-fast, report §2).

    Returns {engine: {requested, binary, found}}; opengrep accepts the
    semgrep fallback binary, as the cog4 runner does.
    """
    specs = {
        "psalm": (config.run_psalm, ("psalm", "psalm.phar")),
        "opengrep": (config.run_opengrep, ("opengrep", "semgrep")),
        "phpstan": (config.run_phpstan, ("phpstan", "phpstan.phar")),
        "php_worker": (config.run_php_worker, ("php",)),
    }
    status: dict[str, Any] = {}
    for name, (requested, candidates) in specs.items():
        binary = next((b for b in candidates if shutil.which(b)), None)
        status[name] = {"requested": bool(requested), "binary": binary, "found": binary is not None}
    return status


def missing_requested_engines(config: PipelineConfig) -> list[str]:
    return [n for n, s in engine_binary_status(config).items() if s["requested"] and not s["found"]]
