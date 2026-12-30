"""Cog 7 hooks for the wp_audit_harness pipeline (S5).

Verbatim extraction from pipeline.py: scanner-bridge runners,
EchoSpider streamline, Cog7 dynamic feedback into Cog 5 survivors,
mock-survivor splitting, stage-span recording and survivor
provenance stamping. pipeline.py re-exports these names so public
imports are unchanged. No behaviour change.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .observability import tracer_from_env
from .pipeline_config import PipelineConfig, PipelineSummary


def _apply_cog7_dynamic_feedback(records, out_dir):
    """Item 6: feed Cog7 dynamic labels/closure back into Cog5 survivors.

    EchoSpider labels are candidate signals only (never promote alone);
    Cog7 closure verifications with a matching receipt promote (confirmed /
    verified_violation) or demote (refuted) the survivors whose entrypoint
    matches the label/closure entrypoint substring. Returns (kept, review, info).
    """
    info = {"labels": 0, "closure_verifications": 0, "promoted": 0, "demoted": 0}
    labels = []
    joined_path = Path(out_dir) / "cog7" / "echospider" / "joined_candidates.jsonl"
    if joined_path.is_file():
        for _line in joined_path.read_text(encoding="utf-8").splitlines():
            if _line.strip():
                try:
                    _rec = json.loads(_line)
                except ValueError:
                    continue
                if isinstance(_rec, dict):
                    labels.append(_rec.get("label_record") or _rec)
    labels_path = Path(out_dir) / "cog7" / "echospider" / "labels.jsonl"
    if labels_path.is_file() and not labels:
        for _line in labels_path.read_text(encoding="utf-8").splitlines():
            if _line.strip():
                try:
                    _rec = json.loads(_line)
                except ValueError:
                    continue
                if isinstance(_rec, dict):
                    labels.append(_rec)
    info["labels"] = len(labels)
    verifications = []
    closure_path = Path(out_dir) / "cog7" / "closure.json"
    if closure_path.is_file():
        try:
            _closure = json.loads(closure_path.read_text(encoding="utf-8"))
            if isinstance(_closure, dict):
                verifications = [v for v in (_closure.get("verifications") or []) if isinstance(v, dict)]
        except ValueError:
            verifications = []
    info["closure_verifications"] = len(verifications)
    if not labels and not verifications:
        return list(records), [], info
    from cog7_seven.echospider_pipeline import candidate_matches_label
    kept, review = [], []
    for rec in records:
        row = dict(rec)
        entry_txt = str(row.get("entry_point") or row.get("entrypoint") or "")
        cand = {"entrypoint": {"id": entry_txt, "callback": entry_txt}}
        matched_label = None
        for _lab in labels:
            try:
                if candidate_matches_label(cand, _lab):
                    matched_label = _lab
                    break
            except Exception:
                continue
        if matched_label is not None:
            row.setdefault("echospider_label", matched_label.get("label") or "")
            row.setdefault("dynamic_verdict", row.get("dynamic_verdict") or "unknown")
        verdict = None
        receipt = None
        for _v in verifications:
            _oid = str(_v.get("obligation_id") or "")
            _ep = _v.get("entrypoint") or {}
            _ep_id = str(_ep.get("id") or _ep.get("callback") or "") if isinstance(_ep, dict) else str(_ep or "")
            if (_ep_id and _ep_id in entry_txt) or (matched_label is not None and _oid and _v.get("matches_obligation")):
                _verdict = str(_v.get("verdict") or "").lower()
                if _verdict in {"confirmed", "verified_violation"} and _v.get("receipt"):
                    verdict = "confirmed"
                    receipt = {"source": "cog7_closure", "lab_id": _v.get("lab_id"), "receipt": _v.get("receipt"), "obligation_id": _oid}
                    break
                if _verdict in {"refuted", "refuted_by_lab"} and _v.get("receipt"):
                    verdict = "refuted"
                    receipt = {"source": "cog7_closure", "lab_id": _v.get("lab_id"), "receipt": _v.get("receipt"), "obligation_id": _oid}
                    break
        if verdict == "refuted":
            info["demoted"] += 1
            row["dynamic_verdict"] = "refuted"
            row["lab_receipt"] = receipt
            review.append({"path_id": str(row.get("path_id") or ""), "disposition": "REVIEW",
                           "reasons": ["cog7 closure refutation: " + str(receipt)],
                           "file_path": str(row.get("file_path") or ""),
                           "sink_symbol": str(row.get("sink_symbol") or ""),
                           "entry_point": entry_txt})
            continue
        if verdict == "confirmed":
            info["promoted"] += 1
            row["dynamic_verdict"] = "confirmed"
            row["lab_receipt"] = receipt
            try:
                row["confidence"] = max(float(row.get("confidence") or 0), 0.95)
            except (TypeError, ValueError):
                pass
            _poc = str(receipt)
            if not row.get("poc_text"):
                row["poc_text"] = "Cog7 closure CONFIRMED (lab_id=" + str(receipt.get("lab_id")) + " receipt=" + str(receipt.get("receipt"))[:16] + "...)"
            if not row.get("poc_environment"):
                row["poc_environment"] = "isolated local lab (Cog7 closure)"
        kept.append(row)
    return kept, review, info

def split_mock_survivors(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mock rows never become Cog 6 findings: (verified, mock) partition."""
    verified, mock = [], []
    for rec in records:
        (mock if rec.get("triage_mode") == "mock" or rec.get("reachability_evaluated") is False else verified).append(rec)
    return verified, mock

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

def _run_echospider(
    config: PipelineConfig,
    out_dir: Path,
    summary: "PipelineSummary",
    plugin_slug: str,
    plugin_version: str,
    plugin_zip: Path | None = None,
) -> None:
    """Run EchoSpider streamline (activation/crawl/labels/join) into cog7."""
    import os

    enabled = config.echospider_enable or os.environ.get("WP_AUDIT_ECHOSPIDER", "").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if not enabled:
        summary.counts["cog7"] = "not_requested"
        return
    from cog7_seven.echospider_pipeline import EchoSpiderConfig, run_echospider_pipeline
    from cog7_seven.resolver import daemon_status as _daemon_status, resolve_container as _resolve_container

    cfg = EchoSpiderConfig(
        base_url=config.echospider_base_url,
        plugin_slug=plugin_slug,
        plugin_version=plugin_version,
        out_dir=out_dir / "cog7" / "echospider",
        roles=tuple(config.echospider_roles),
        accounts_path=config.echospider_accounts,
        path=config.echospider_path,
        budget_ms=config.echospider_budget_ms,
        container=_resolve_container(config.echospider_container),
        plugin_zip=plugin_zip,
        findings_path=config.echospider_findings,
    )
    if config.echospider_daemon is not None:
        cfg.daemon_path = config.echospider_daemon
    if config.echospider_worker is not None:
        cfg.worker_path = config.echospider_worker
    _ds = _daemon_status(config.echospider_daemon)
    if _ds["status"] != "available":
        summary.counts["cog7"] = "unavailable"
        summary.counts["echospider_status"] = "unavailable"
        summary.stages["echospider"] = {"status": "unavailable", "reason": _ds["reason"]}
        return
    result = run_echospider_pipeline(cfg)
    summary.counts["cog7"] = "ran" if (result.summary or {}).get("status") != "unavailable" else "unavailable"
    summary.stages["echospider"] = result.summary
    s = result.summary
    summary.counts["echospider_status"] = s.get("status", "unknown")
    summary.counts["echospider_events"] = int(s.get("events", 0) or 0)
    summary.counts["echospider_labels"] = int(s.get("labels", 0) or 0)
    summary.counts["echospider_joined"] = int(s.get("static_join_matches", 0) or 0)
    summary.counts["echospider_obligations"] = int(s.get("obligations", 0) or 0)
    for key, value in result.artifacts.items():
        summary.artifacts[f"echospider_{key}"] = value
    # H2 batch trap: a blocked_setup EchoSpider run must not look like a
    # completed pipeline to the batch driver (which would bookmark the
    # slug as done and never retry it). Stamp degraded + reason; batch
    # treats degraded echospider runs as incomplete.
    if s.get("status") == "blocked_setup":
        summary.degraded = True
        reason = "echospider_blocked_setup: snapshot/restore provider missing"
        if reason not in summary.degraded_reasons:
            summary.degraded_reasons.append(reason)

def _run_scanner_bridge(config: PipelineConfig, out_dir: Path, summary: "PipelineSummary") -> None:
    """Run the optional fast scanner and map findings into EchoGraph candidates.

    Writes cog7/scanner_findings.ndjson, cog7/scanner_candidates.jsonl,
    cog7/obligations.jsonl, and cog7/closure.json when lab results are supplied.
    Never promotes a scanner candidate to verified; closure requires a matching
    isolated-lab receipt and binding.
    """
    import os

    from cog7_seven.closure import close_from_lab_results
    from cog7_seven.scanner_bridge import (
        bindings_for_lab,
        findings_to_candidates,
        load_findings,
        obligations_for_candidates,
        run_scanner_binary,
    )

    enabled = config.scanner_enable or os.environ.get("WP_AUDIT_SCANNER_BRIDGE", "").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if not enabled:
        return

    cog7_out = out_dir / "cog7"
    cog7_out.mkdir(parents=True, exist_ok=True)
    findings_path = config.scanner_findings
    if findings_path is None and config.scanner_binary is not None and config.scanner_manifest is not None:
        findings_path = cog7_out / "scanner_findings.ndjson"
        proc = run_scanner_binary(config.scanner_binary, config.scanner_manifest, findings_path)
        if proc.returncode != 0:
            summary.stages["scanner_bridge"] = {
                "status": "FAILED",
                "error": (proc.stderr or proc.stdout)[:500],
            }
            return
    if findings_path is None or not Path(findings_path).is_file():
        summary.stages["scanner_bridge"] = {"status": "SKIPPED", "reason": "no findings input"}
        return

    findings = load_findings(findings_path)
    candidates, unknown = findings_to_candidates(findings)
    candidates_path = cog7_out / "scanner_candidates.jsonl"
    with candidates_path.open("w", encoding="utf-8") as handle:
        for candidate in candidates:
            handle.write(json.dumps(candidate, sort_keys=True) + "\n")

    specs = obligations_for_candidates(candidates)
    obligations_path = cog7_out / "obligations.jsonl"
    with obligations_path.open("w", encoding="utf-8") as handle:
        for spec in specs:
            from cog7_seven.obligations import obligation_candidate
            handle.write(json.dumps(obligation_candidate(spec), sort_keys=True) + "\n")

    closure_path = cog7_out / "closure.json"
    if config.scanner_lab_results is not None and Path(config.scanner_lab_results).is_file():
        lab = json.loads(Path(config.scanner_lab_results).read_text(encoding="utf-8"))
        if isinstance(lab, dict):
            lab = [lab]
        bindings = bindings_for_lab(lab, candidates)
        graph, obligation_records, closure = close_from_lab_results(
            lab, specs, bindings,
            trusted_keys=config.scanner_lab_trusted_keys)
        closure_path.write_text(json.dumps(closure.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary.counts["scanner_candidates"] = len(candidates)
        summary.counts["scanner_obligations"] = len(specs)
        summary.counts["scanner_verified"] = int(closure.summary.get("verified", 0))
        summary.stages["scanner_bridge"] = {
            "status": "OK",
            "findings": len(findings),
            "candidates": len(candidates),
            "obligations": len(specs),
            "verified": int(closure.summary.get("verified", 0)),
            "unknown_reasons": list(closure.summary.get("unknown_reasons", [])),
            "artifacts": [str(candidates_path), str(obligations_path), str(closure_path)],
        }
    else:
        summary.counts["scanner_candidates"] = len(candidates)
        summary.counts["scanner_obligations"] = len(specs)
        summary.stages["scanner_bridge"] = {
            "status": "OK",
            "findings": len(findings),
            "candidates": len(candidates),
            "obligations": len(specs),
            "verified": 0,
            "artifacts": [str(candidates_path), str(obligations_path)],
        }
    if unknown:
        summary.stages["scanner_bridge"]["unknown_reasons"] = unknown
    summary.artifacts["scanner_candidates"] = str(candidates_path)
    summary.artifacts["scanner_obligations"] = str(obligations_path)
    if closure_path.is_file():
        summary.artifacts["scanner_closure"] = str(closure_path)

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
