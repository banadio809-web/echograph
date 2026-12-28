"""Type-juggling comparison oracle (Plan 11 foundation)."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

SCHEMA_VERSION = "1.0.0"
FLAG_ENV = "WP_AUDIT_TYPE_JUGGLING_ORACLE"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def analyze_comparison(
    candidate_id: str,
    *,
    operator: str = "==",
    left: str = "request_value",
    right: str = "stored_secret",
    helper: str | None = None,
    strict: bool | None = None,
    input_type: str = "string",
) -> dict[str, Any]:
    """Classify a comparison for PHP type-juggling risk.

    helper examples: ``hash_equals``, ``strcmp``, ``in_array``.
    """
    op = operator.strip()
    if helper == "hash_equals":
        verdict, reason = "killed", "timing_safe_hash_equals"
    elif helper == "strcmp":
        if input_type == "array" and op in {"==", "!="}:
            verdict, reason = "candidate", "strcmp_array_loose_comparison"
        elif op in {"==", "!="}:
            verdict, reason = "candidate", "strcmp_loose_comparison"
        else:
            verdict, reason = "killed", "strict_comparison"
    elif helper == "in_array":
        if strict is True:
            verdict, reason = "killed", "strict_in_array"
        else:
            verdict, reason = "candidate", "loose_in_array_type_juggling"
    else:
        if op in {"==", "!="}:
            verdict, reason = "candidate", "loose_comparison"
        elif op in {"===", "!=="}:
            verdict, reason = "killed", "strict_comparison"
        else:
            verdict, reason = "candidate", "unmodeled_comparison"
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "type_juggling_candidate",
        "candidate_id": candidate_id,
        "operator": op,
        "left": left,
        "right": right,
        "helper": helper,
        "strict": strict,
        "input_type": input_type,
        "verdict": verdict,
        "reason": reason,
    }
    record["receipt"] = _receipt(record)
    return record


def validate_type_juggling_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "candidate_id", "operator", "left",
        "right", "helper", "strict", "input_type", "verdict", "reason",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"type-juggling record missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported type-juggling schema_version")
