"""Closure-completeness and prerequisite solver (Plan 07 foundation)."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

SCHEMA_VERSION = "1.0.0"
FLAG_ENV = "WP_AUDIT_CLOSURE_COMPLETENESS_SOLVER"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def evaluate_closure(
    candidate_id: str,
    *,
    feature_name: str | None = None,
    feature_state: str = "unknown",
    unresolved_calls: list[str] | None = None,
    dependencies: list[dict[str, Any]] | None = None,
    guard_evidence: bool = True,
    closure_complete: bool = True,
) -> dict[str, Any]:
    """Assess how complete the reachability closure is and what is missing."""
    unresolved = list(unresolved_calls or [])
    deps = list(dependencies or [])
    reasons: list[str] = []
    if feature_name and str(feature_state).lower() in {"off", "disabled", "false", "0"}:
        reasons.append(f"feature_disabled:{feature_name}")
    if unresolved:
        reasons.append("unresolved_variable_or_dynamic_call")
    for dep in deps:
        if dep.get("required", True) and not dep.get("present", False):
            reasons.append(f"prerequisite_missing:{dep.get('plugin', dep.get('name', 'unknown'))}")
    if not closure_complete:
        reasons.append("closure_incomplete")
    completeness = 1.0
    if feature_name and str(feature_state).lower() in {"off", "disabled", "false", "0"}:
        completeness -= 0.4
    if unresolved:
        completeness -= 0.35
    if not closure_complete:
        completeness -= 0.25
    completeness -= 0.15 * sum(
        1 for d in deps if d.get("required", True) and not d.get("present", False)
    )
    completeness = max(0.0, min(1.0, round(completeness, 3)))
    downgraded = bool(reasons)
    verdict = "downgraded" if downgraded else "complete"
    record: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "closure_assessment",
        "candidate_id": candidate_id,
        "feature_name": feature_name,
        "feature_state": feature_state,
        "unresolved_calls": unresolved,
        "prerequisites": deps,
        "completeness": completeness,
        "auto_ready": completeness >= 1.0 and not reasons,
        "verdict": verdict,
        "unknown_reasons": reasons,
        "negative_evidence_certificate": None,
    }
    if not reasons and not guard_evidence:
        record["negative_evidence_certificate"] = {
            "searched_closure": True,
            "sufficient_guard_found": False,
            "certificate": "closure_complete_without_dominating_guard",
        }
    record["receipt"] = _receipt(record)
    return record


def validate_closure_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "candidate_id", "feature_name", "feature_state",
        "unresolved_calls", "prerequisites", "completeness", "auto_ready", "verdict",
        "unknown_reasons", "negative_evidence_certificate",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"closure record missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported closure schema_version")
