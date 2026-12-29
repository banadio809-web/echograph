"""Versioned adapter for the WordPress source-evidence component vocabulary.

Records observations and extraction gaps only; this vocabulary is not a
vulnerability verdict or runtime proof.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

SCHEMA_VERSION = "1.0.0"
CONFIDENCE_LEVELS = {"declared", "heuristic", "unknown"}
SOURCE_COMPONENTS = {
    1: "entry_point", 2: "exposure", 3: "actor_privilege",
    4: "control_dominance", 5: "capability_guard", 6: "nonce_guard",
    7: "ownership_guard", 8: "validation_sanitization",
    9: "taint_source", 10: "taint_sensitivity", 11: "injection_sink",
    12: "output_encoding", 13: "indirection_sink", 14: "trust_boundary",
    15: "open_redirect_uri_handling", 16: "hostname_trust_ssrf",
    17: "xxe_includes", 18: "csrf", 19: "cors_misconfiguration",
    20: "broken_object_authorization", 21: "access_control_enforcement",
    22: "session_fixation", 23: "excessive_privilege",
    24: "memory_leak", 25: "side_channel_exfiltration",
    26: "weak_cryptography", 27: "error_handling_fail_open",
    28: "cache_semantics", 29: "response_exfiltration_oracle",
    30: "data_sensitivity_blast_radius", 31: "resource_consumption",
    32: "environment_runtime_configuration",
    33: "multisite_tenant_boundary", 34: "dependency_gadget_chain",
    35: "sibling_patch_variant",
}


def _record(candidate_id: str, component_id: int, evidence_type: str,
            status: str, detail: Any, source_ref: str,
            confidence: str) -> dict[str, Any]:
    confidence = confidence if confidence in CONFIDENCE_LEVELS else "unknown"
    payload = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "source_evidence",
        "candidate_id": candidate_id,
        "component_id": component_id,
        "component": SOURCE_COMPONENTS[component_id],
        "evidence_type": evidence_type,
        "status": status,
        "detail": detail,
        "source_ref": source_ref,
        "confidence": confidence,
        "proof_level": "static_non_proof",
    }
    key = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    payload["evidence_id"] = "SE-" + hashlib.sha256(
        key.encode("utf-8")).hexdigest()[:24]
    return payload


def make_source_evidence_record(candidate_id: str, component_id: int,
                                evidence_type: str, status: str, detail: Any,
                                source_ref: str,
                                confidence: str = "heuristic") -> dict[str, Any]:
    if component_id not in SOURCE_COMPONENTS:
        raise ValueError("unknown source-evidence component id")
    if status not in {"observed", "not_observed", "unknown"}:
        raise ValueError("invalid source-evidence observation status")
    return _record(candidate_id, component_id, evidence_type, status, detail,
                   source_ref, confidence)


def extract_source_evidence(candidate: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize typed taint, source/sink, guard and sanitizer observations."""
    candidate_id = str(candidate.get("candidate_id") or
                       candidate.get("hypothesis_id") or "unknown")
    entry = candidate.get("entrypoint") or {}
    source = candidate.get("source") or {}
    sink = candidate.get("sink") or {}
    scanner = candidate.get("scanner_evidence") or {}
    refs = [str(value) for value in candidate.get("evidence_refs") or []]
    source_ref = refs[0] if refs else "candidate:" + candidate_id
    records = []

    if entry.get("kind") or entry.get("id"):
        records.append(_record(
            candidate_id, 1, "registered_entrypoint", "observed",
            {"kind": entry.get("kind"), "id": entry.get("id"),
             "callback": entry.get("callback")}, source_ref, "declared"))
    else:
        records.append(_record(candidate_id, 1, "registered_entrypoint",
                               "unknown", "entry point not extracted",
                               source_ref, "unknown"))

    taint_sources = scanner.get("taint_sources") or []
    if not taint_sources and source.get("path"):
        taint_sources = [source.get("path")]
    for item in taint_sources:
        records.append(_record(
            candidate_id, 9, "taint_source", "observed", item,
            source_ref, "declared" if scanner.get("taint_sources")
            else "heuristic"))
    if not taint_sources:
        records.append(_record(candidate_id, 9, "taint_source", "unknown",
                               "no source expression extracted", source_ref,
                               "unknown"))

    contexts = scanner.get("taint_contexts") or []
    for context in contexts:
        records.append(_record(candidate_id, 10, "taint_context", "observed",
                               context, source_ref, "declared"))
    if not contexts:
        records.append(_record(candidate_id, 10, "taint_context", "unknown",
                               "sink context not extracted", source_ref,
                               "unknown"))

    if sink.get("target"):
        records.append(_record(
            candidate_id, 11, "sink", "observed",
            {"target": sink.get("target"), "site": sink.get("site"),
             "kind": sink.get("kind")}, source_ref, "declared"))
    else:
        records.append(_record(candidate_id, 11, "sink", "unknown",
                               "sink not extracted", source_ref, "unknown"))

    guards = candidate.get("guards_observed") or []
    for guard in guards:
        if not isinstance(guard, dict):
            continue
        kind = str(guard.get("kind") or "unknown")
        component_id = {"capability": 5, "nonce": 6, "ownership": 7}.get(kind, 4)
        dominance = ("observed" if guard.get("dominates") is True else
                     "not_observed" if guard.get("dominates") is False
                     else "unknown")
        records.append(_record(
            candidate_id, 4, "guard_dominance", dominance, guard,
            source_ref,
            str(guard.get("confidence") or "heuristic")))
        if component_id != 4:
            records.append(_record(
                candidate_id, component_id, "guard", dominance, guard,
                source_ref, str(guard.get("confidence") or "heuristic")))
    if not guards:
        records.append(_record(candidate_id, 4, "guard_dominance", "unknown",
                               "guard dominance not extracted", source_ref,
                               "unknown"))

    sanitizers = candidate.get("sanitizers_observed") or []
    for sanitizer in sanitizers:
        records.append(_record(candidate_id, 8, "sanitizer", "observed",
                               sanitizer, source_ref, "declared"))
    if not sanitizers:
        records.append(_record(candidate_id, 8, "sanitizer", "unknown",
                               "sanitizer context not extracted", source_ref,
                               "unknown"))

    for item in candidate.get("source_evidence") or []:
        if (isinstance(item, dict)
                and item.get("component_id") in SOURCE_COMPONENTS):
            records.append(dict(item))
    unique = {}
    for record in records:
        unique.setdefault(str(record.get("evidence_id") or
                              json.dumps(record, sort_keys=True)), record)
    return list(unique.values())


def validate_source_evidence(record: dict[str, Any]) -> None:
    required = {"schema_version", "record_type", "evidence_id", "candidate_id",
                "component_id", "component", "evidence_type", "status",
                "detail", "source_ref", "confidence", "proof_level"}
    missing = sorted(required - set(record))
    if missing:
        raise ValueError("source evidence missing fields: " + ", ".join(missing))
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported source evidence schema version")
    component_id = record.get("component_id")
    if component_id not in SOURCE_COMPONENTS \
            or record.get("component") != SOURCE_COMPONENTS[component_id]:
        raise ValueError("source evidence component id/name mismatch")
    if record.get("status") not in {"observed", "not_observed", "unknown"}:
        raise ValueError("invalid source evidence status")
    if record.get("proof_level") != "static_non_proof":
        raise ValueError("static source evidence cannot claim proof")