"""Patch-pair variant miner and clone amplification (Plan 17 foundation)."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

SCHEMA_VERSION = "1.0.0"
FLAG_ENV = "WP_AUDIT_PATCH_VARIANT_MINER"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def mine_patch_variants(
    handlers: list[dict[str, Any]],
    clones: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Find patched-path siblings still missing guards, plus clone amplification.

    Each handler/clone dict may include: name, operation, guards, reachable,
    plugin, function, installs, status.
    """
    records: list[dict[str, Any]] = []
    groups: dict[str, list[dict[str, Any]]] = {}
    for handler in handlers:
        operation = str(handler.get("operation") or handler.get("name") or "")
        groups.setdefault(operation, []).append(handler)
    for operation, group in sorted(groups.items()):
        if len(group) < 2:
            continue
        all_guards = set()
        for handler in group:
            all_guards.update(handler.get("guards") or [])
        for handler in group:
            guards = set(handler.get("guards") or [])
            missing = sorted(all_guards - guards)
            if not missing:
                continue
            record = {
                "schema_version": SCHEMA_VERSION,
                "record_type": "variant_candidate",
                "candidate_id": "var_" + hashlib.sha256(
                    f"handler:{operation}:{handler.get('name')}".encode()
                ).hexdigest()[:20],
                "scope": "sibling_handler",
                "plugin": handler.get("plugin"),
                "function": handler.get("name"),
                "operation": operation,
                "installs": handler.get("installs"),
                "missing_guards": missing,
                "status": "candidate" if handler.get("reachable", True) else "parked",
                "reason": "sibling remains unguarded after patch",
            }
            record["receipt"] = _receipt(record)
            records.append(record)

    for clone in clones or []:
        guards = list(clone.get("guards") or [])
        if guards:
            # Patched clone with the guard present is excluded.
            continue
        reachable = bool(clone.get("reachable", True))
        record = {
            "schema_version": SCHEMA_VERSION,
            "record_type": "variant_candidate",
            "candidate_id": "var_" + hashlib.sha256(
                f"clone:{clone.get('plugin')}:{clone.get('function')}".encode()
            ).hexdigest()[:20],
            "scope": "clone",
            "plugin": clone.get("plugin"),
            "function": clone.get("function"),
            "operation": clone.get("operation"),
            "installs": clone.get("installs"),
            "missing_guards": clone.get("missing_guards") or ["capability"],
            "status": "candidate" if reachable else "parked",
            "reason": "vulnerable clone" if reachable else "copied function is unreachable",
        }
        record["receipt"] = _receipt(record)
        records.append(record)
    return records


def validate_variant_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "candidate_id", "scope", "plugin",
        "function", "status", "reason",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"variant record missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported variant schema_version")
