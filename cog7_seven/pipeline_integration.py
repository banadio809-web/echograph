"""Cog 7 pipeline integration hooks (optional extension).

These functions couple the core wp_audit_harness pipeline (Cogs 1-6) to
Cog 7 / EchoSpider / runtime lab. They are NOT imported by the core
pipeline modules. Core ends at Cog 6; lab confirmation is an external,
explicit input.

Consumers who want Cog 7 dynamic feedback or EchoSpider scanning should
import from this module explicitly, never from wp_audit_harness.pipeline
or wp_audit_harness.pipeline_orchestrator.

Data contract for lab confirmation input (signed, bound, fingerprint-matched
isolated-lab confirmation, per Cog7 closure semantics):

    {
        "obligation_id": "<str>",            # names the obligation
        "lab_id": "<str>",                   # isolated lab run identifier
        "entrypoint": {"id": "<str>", "callback": "<str>"},  # binds to static candidate
        "verdict": "confirmed" | "refuted" | "unknown",
        "receipt": "<receipt dict or str>",  # signed, bound receipt
        "fingerprint": "<str>",              # fingerprint matching the static candidate
        "signed_by": "<str>",                # lab signing key identifier
        "signature": "<str>",                # detached signature over the receipt
    }

A confirmation is valid only when: verdict == "confirmed", the receipt
verifies, the fingerprint matches the static candidate's fingerprint, and
the entrypoint binds to the same actor/resource/effect/trace.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def apply_cog7_dynamic_feedback(records: list[dict[str, Any]], out_dir: str | Path):
    """Item 6: feed Cog7 dynamic labels/closure back into Cog5 survivors.

    EchoSpider labels are candidate signals only (never promote alone);
    Cog7 closure verifications with a matching receipt promote (confirmed /
    verified_violation) or demote (refuted) the survivors whose entrypoint
    matches the label/closure entrypoint substring. Returns (kept, review, info).

    This function imports cog7_seven modules and must only be called when
    Cog7 is explicitly opted in (cog7_dynamic_feedback=True).
    """
    info = {"labels": 0, "closure_verifications": 0, "promoted": 0, "demoted": 0}
    labels: list[dict[str, Any]] = []
    out = Path(out_dir)
    joined_path = out / "cog7" / "echospider" / "joined_candidates.jsonl"
    if joined_path.is_file():
        for _line in joined_path.read_text(encoding="utf-8").splitlines():
            if _line.strip():
                try:
                    _rec = json.loads(_line)
                except ValueError:
                    continue
                if isinstance(_rec, dict):
                    labels.append(_rec.get("label_record") or _rec)
    labels_path = out / "cog7" / "echospider" / "labels.jsonl"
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
    verifications: list[dict[str, Any]] = []
    closure_path = out / "cog7" / "closure.json"
    if closure_path.is_file():
        try:
            _closure = json.loads(closure_path.read_text(encoding="utf-8"))
            if isinstance(_closure, dict):
                verifications = [
                    v for v in (_closure.get("verifications") or []) if isinstance(v, dict)
                ]
        except ValueError:
            verifications = []
    info["closure_verifications"] = len(verifications)
    if not labels and not verifications:
        return list(records), [], info

    from cog7_seven.echospider_pipeline import candidate_matches_label

    kept: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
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
            _ep_id = (
                str(_ep.get("id") or _ep.get("callback") or "")
                if isinstance(_ep, dict)
                else str(_ep or "")
            )
            if (_ep_id and _ep_id in entry_txt) or (
                matched_label is not None and _oid and _v.get("matches_obligation")
            ):
                _verdict = str(_v.get("verdict") or "").lower()
                if _verdict in {"confirmed", "verified_violation"} and _v.get("receipt"):
                    verdict = "confirmed"
                    receipt = {
                        "source": "cog7_closure",
                        "lab_id": _v.get("lab_id"),
                        "receipt": _v.get("receipt"),
                        "obligation_id": _oid,
                    }
                    break
                if _verdict in {"refuted", "refuted_by_lab"} and _v.get("receipt"):
                    verdict = "refuted"
                    receipt = {
                        "source": "cog7_closure",
                        "lab_id": _v.get("lab_id"),
                        "receipt": _v.get("receipt"),
                        "obligation_id": _oid,
                    }
                    break
        if verdict == "refuted":
            info["demoted"] += 1
            row["dynamic_verdict"] = "refuted"
            row["lab_receipt"] = receipt
            review.append(
                {
                    "path_id": str(row.get("path_id") or ""),
                    "disposition": "REVIEW",
                    "reasons": ["cog7 closure refutation: " + str(receipt)],
                    "file_path": str(row.get("file_path") or ""),
                    "sink_symbol": str(row.get("sink_symbol") or ""),
                    "entry_point": entry_txt,
                }
            )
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
                row["poc_text"] = (
                    "Cog7 closure CONFIRMED (lab_id="
                    + str(receipt.get("lab_id"))
                    + " receipt="
                    + str(receipt.get("receipt"))[:16]
                    + "...)"
                )
            if not row.get("poc_environment"):
                row["poc_environment"] = "isolated local lab (Cog7 closure)"
        kept.append(row)
    return kept, review, info


def run_echospider_integration(
    config: Any,
    out_dir: Path,
    summary: Any,
    plugin_slug: str,
    plugin_version: str,
    plugin_zip: Path | None = None,
) -> None:
    """Run EchoSpider streamline (activation/crawl/labels/join) into cog7.

    This is an optional Cog 7 extension. The core pipeline does not call it.
    """
    enabled = getattr(config, "echospider_enable", False) or (
        os.environ.get("WP_AUDIT_ECHOSPIDER", "").strip().lower() in {"1", "true", "yes", "on"}
    )
    if not enabled:
        summary.counts["cog7"] = "not_requested"
        return
    from cog7_seven.echospider_pipeline import EchoSpiderConfig, run_echospider_pipeline
    from cog7_seven.resolver import (
        daemon_status as _daemon_status,
        resolve_container as _resolve_container,
    )

    cfg = EchoSpiderConfig(
        base_url=getattr(config, "echospider_base_url", "http://localhost:8089"),
        plugin_slug=plugin_slug,
        plugin_version=plugin_version,
        out_dir=out_dir / "cog7" / "echospider",
        roles=tuple(getattr(config, "echospider_roles", ())),
        accounts_path=getattr(config, "echospider_accounts", None),
        path=getattr(config, "echospider_path", None),
        budget_ms=getattr(config, "echospider_budget_ms", None),
        container=_resolve_container(getattr(config, "echospider_container", None)),
        plugin_zip=plugin_zip,
        findings_path=getattr(config, "echospider_findings", None),
    )
    if getattr(config, "echospider_daemon", None) is not None:
        cfg.daemon_path = config.echospider_daemon
    if getattr(config, "echospider_worker", None) is not None:
        cfg.worker_path = config.echospider_worker
    _ds = _daemon_status(getattr(config, "echospider_daemon", None))
    if _ds["status"] != "available":
        summary.counts["cog7"] = "unavailable"
        summary.counts["echospider_status"] = "unavailable"
        summary.stages["echospider"] = {"status": "unavailable", "reason": _ds["reason"]}
        return
    result = run_echospider_pipeline(cfg)
    summary.counts["cog7"] = (
        "ran" if (result.summary or {}).get("status") != "unavailable" else "unavailable"
    )
    summary.stages["echospider"] = result.summary
    s = result.summary
    summary.counts["echospider_status"] = s.get("status", "unknown")
    summary.counts["echospider_events"] = int(s.get("events", 0) or 0)
    summary.counts["echospider_labels"] = int(s.get("labels", 0) or 0)
    summary.counts["echospider_joined"] = int(s.get("static_join_matches", 0) or 0)
    summary.counts["echospider_obligations"] = int(s.get("obligations", 0) or 0)
    for key, value in result.artifacts.items():
        summary.artifacts[f"echospider_{key}"] = value
    if s.get("status") == "blocked_setup":
        summary.degraded = True
        reason = "echospider_blocked_setup: snapshot/restore provider missing"
        if reason not in summary.degraded_reasons:
            summary.degraded_reasons.append(reason)


def run_scanner_bridge_integration(
    config: Any, out_dir: Path, summary: Any
) -> None:
    """Run the optional fast scanner and map findings into EchoGraph candidates.

    Writes cog7/scanner_findings.ndjson, cog7/scanner_candidates.jsonl,
    cog7/obligations.jsonl, and cog7/closure.json when lab results are supplied.
    Never promotes a scanner candidate to verified; closure requires a matching
    isolated-lab receipt and binding.

    This is an optional Cog 7 extension. The core pipeline does not call it.
    """
    from cog7_seven.closure import close_from_lab_results
    from cog7_seven.scanner_bridge import (
        bindings_for_lab,
        findings_to_candidates,
        load_findings,
        obligations_for_candidates,
        run_scanner_binary,
    )
    from cog7_seven.obligations import obligation_candidate

    enabled = getattr(config, "scanner_enable", False) or (
        os.environ.get("WP_AUDIT_SCANNER_BRIDGE", "").strip().lower() in {"1", "true", "yes", "on"}
    )
    if not enabled:
        return

    cog7_out = out_dir / "cog7"
    cog7_out.mkdir(parents=True, exist_ok=True)
    findings_path = getattr(config, "scanner_findings", None)
    if findings_path is None and getattr(config, "scanner_binary", None) and getattr(
        config, "scanner_manifest", None
    ):
        findings_path = cog7_out / "scanner_findings.ndjson"
        proc = run_scanner_binary(
            config.scanner_binary, config.scanner_manifest, findings_path
        )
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
            handle.write(
                json.dumps(obligation_candidate(spec), sort_keys=True) + "\n"
            )

    closure_path = cog7_out / "closure.json"
    lab_results = getattr(config, "scanner_lab_results", None)
    if lab_results is not None and Path(lab_results).is_file():
        lab = json.loads(Path(lab_results).read_text(encoding="utf-8"))
        if isinstance(lab, dict):
            lab = [lab]
        bindings = bindings_for_lab(lab, candidates)
        trusted_keys = getattr(config, "scanner_lab_trusted_keys", None)
        graph, obligation_records, closure = close_from_lab_results(
            lab, specs, bindings, trusted_keys=trusted_keys
        )
        closure_path.write_text(
            json.dumps(closure.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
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
