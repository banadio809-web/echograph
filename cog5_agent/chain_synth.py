"""Chain-to-compromise synthesizer (Plan 15 foundation)."""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

SCHEMA_VERSION = "1.0.0"
FLAG_ENV = "WP_AUDIT_CHAIN_SYNTHESIZER"


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _receipt(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "receipt"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _chain(chain_id: str, primitives: list[str], impact: str, verdict: str, reason: str, prerequisites: list[str] | None = None) -> dict[str, Any]:
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "chain_candidate",
        "chain_id": chain_id,
        "primitives": primitives,
        "impact_class": impact,
        "verdict": verdict,
        "prerequisites": list(prerequisites or []),
        "reason": reason,
    }
    record["receipt"] = _receipt(record)
    return record


def synthesize_chains(primitives: list[str], *, prerequisites: list[str] | None = None) -> list[dict[str, Any]]:
    """Return synthesized compromise chains from primitive capability labels."""
    prim = set(primitives)
    prereq = set(prerequisites or [])
    records: list[dict[str, Any]] = []
    if {"option_write:users_can_register", "option_write:default_role"} <= prim:
        records.append(_chain(
            "ch_register_role", sorted(prim), "administrator_creation", "chain",
            "registration enablement plus default role write creates administrator accounts",
        ))
    if "php_upload" in prim:
        records.append(_chain(
            "ch_php_upload", ["php_upload"], "rce", "chain",
            "attacker-controlled PHP upload executes code",
        ))
    critical_delete = any(p.startswith("file_delete") and ("wp-config" in p or "critical" in p) for p in prim)
    if critical_delete and "unserialize" not in prim:
        if "reinstall" in prereq:
            records.append(_chain(
                "ch_file_delete_reinstall", sorted(prim), "rce", "chain",
                "critical config deletion becomes code execution after reinstall prerequisite",
                prerequisites=list(prereq),
            ))
        else:
            records.append(_chain(
                "ch_file_delete_reinstall", sorted(prim), "rce", "parked",
                "critical config deletion needs reinstall prerequisite before chaining",
                prerequisites=list(prereq),
            ))
    if "unserialize" in prim:
        if any(p.startswith("file_delete") for p in prim):
            records.append(_chain(
                "ch_unserialize_delete", sorted(prim), "rce", "chain",
                "unserialize with file-delete gadget chains to code execution",
            ))
        else:
            records.append(_chain(
                "ch_unserialize_only", ["unserialize"], "none", "no_chain",
                "unserialize without a reachable gadget does not chain",
            ))
    return records


def validate_chain_record(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "chain_id", "primitives", "impact_class",
        "verdict", "prerequisites", "reason",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"chain record missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported chain schema_version")
