"""Differential sibling-handler asymmetry (Plan 16 foundation)."""

from __future__ import annotations

import hashlib
import json
import os
from collections import defaultdict
from typing import Any

SCHEMA_VERSION = "1.0.0"
FLAG_ENV = "WP_AUDIT_SIBLING_ASYMMETRY"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compare_siblings(handlers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare handlers with the same operation and flag missing guards."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for handler in handlers:
        operation = str(handler.get("operation") or "")
        if operation:
            groups[operation].append(handler)
    records: list[dict[str, Any]] = []
    for operation, group in sorted(groups.items()):
        if len(group) < 2:
            continue
        all_guards = set()
        for handler in group:
            all_guards.update(handler.get("guards") or [])
        if not all_guards:
            continue
        for handler in group:
            guards = set(handler.get("guards") or [])
            missing = sorted(all_guards - guards)
            if not missing:
                continue
            record = {
                "schema_version": SCHEMA_VERSION,
                "record_type": "sibling_candidate",
                "candidate_id": "sib_" + hashlib.sha256(
                    f"{handler.get('name')}:{operation}:{handler.get('actor')}".encode()
                ).hexdigest()[:20],
                "handler": handler.get("name"),
                "operation": operation,
                "actor": handler.get("actor", "unknown"),
                "missing_guards": missing,
                "protected_siblings": sorted(str(h.get("name")) for h in group if h is not handler),
                "verdict": "candidate",
            }
            record["receipt"] = _receipt(record)
            records.append(record)
    return records


def validate_sibling_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "candidate_id", "handler", "operation",
        "actor", "missing_guards", "protected_siblings", "verdict",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"sibling record missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported sibling schema_version")
