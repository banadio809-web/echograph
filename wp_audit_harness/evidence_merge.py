"""Shared evidence merge layer for detector outputs (M1).

Collects per-candidate detector records into one receipt-backed evidence block
without promoting UNKNOWN into a clean/confirmed result.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

ARTIFACT_GLOBS = (
    "cog5/guard_proofs.jsonl",
    "cog4/mass_assignment.jsonl",
    "cog4/value_domain.jsonl",
    "cog4/file_model.jsonl",
    "cog4/sql_context.jsonl",
    "cog4/state_flow.jsonl",
    "cog4/taint_map.jsonl",
    "cog4/escaping_state.jsonl",
    "cog4/template_engine.jsonl",
    "cog4/ssrf_gate.jsonl",
    "cog3/type_juggling.jsonl",
    "cog4/nonce_graph.jsonl",
    "cog4/type_juggling.jsonl",
    "cog5/closure.jsonl",
    "cog5/chain_synth.jsonl",
    "cog5/sibling_diff.jsonl",
    "cog5/variant_miner.jsonl",
)


def _sha256(value: Any) -> str:
    body = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _normalize_entry(module: str, record: dict[str, Any]) -> dict[str, Any]:
    verdict = str(record.get("verdict") or "unknown")
    decision = str(record.get("decision") or ("kill" if verdict in {"kill", "killed", "dominating_guard"} else "keep"))
    return {
        "module": module,
        "record_type": record.get("record_type", "unknown"),
        "verdict": verdict,
        "decision": decision,
        "unknown_reason": record.get("unknown_reason"),
        "receipt": record.get("receipt"),
        "record": record,
    }


def merge_candidate_evidence(
    candidate_id: str,
    entries: list[tuple[str, dict[str, Any]]] | list[dict[str, Any]] | None = None,
    source_evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a deterministic evidence block for one candidate.

    Entries may be ``(module, record)`` pairs or already-normalized dicts.
    """
    normalized: list[dict[str, Any]] = []
    for item in entries or []:
        if isinstance(item, tuple) and len(item) == 2:
            module, record = item
            if isinstance(record, dict):
                normalized.append(_normalize_entry(str(module), record))
        elif isinstance(item, dict):
            if "module" in item and "record_type" in item:
                normalized.append(dict(item))
            else:
                normalized.append(_normalize_entry("unknown", item))
    normalized.sort(key=lambda e: (e.get("module", ""), e.get("record_type", ""), str(e.get("receipt", ""))))
    from .source_evidence import validate_source_evidence

    typed_source_evidence = []
    for evidence in source_evidence or []:
        if not isinstance(evidence, dict):
            continue
        validate_source_evidence(evidence)
        if evidence.get("candidate_id") == candidate_id:
            typed_source_evidence.append(dict(evidence))
    typed_source_evidence.sort(key=lambda item: (
        item.get("component_id", 0), item.get("evidence_id", "")))
    summary = {
        "total": len(normalized),
        "kill": sum(1 for e in normalized if e.get("decision") == "kill"),
        "keep": sum(1 for e in normalized if e.get("decision") != "kill"),
        "unknown": sum(1 for e in normalized if e.get("verdict") == "unknown"),
        "modules": sorted({str(e.get("module")) for e in normalized}),
        "source_evidence_total": len(typed_source_evidence),
        "source_evidence_unknown": sum(
            1 for evidence in typed_source_evidence
            if evidence.get("status") == "unknown"),
    }
    record = {
        "schema_version": SCHEMA_VERSION,
        "record_type": "candidate_evidence",
        "candidate_id": candidate_id,
        "entries": normalized,
        "source_evidence": typed_source_evidence,
        "summary": summary,
    }
    record["receipt"] = _sha256(record)
    return record


def attach_evidence(record: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Attach an evidence block to a candidate/slice and refresh its receipt."""
    updated = dict(record)
    updated["evidence"] = evidence
    body = {k: v for k, v in updated.items() if k != "receipt"}
    updated["receipt"] = _sha256(body)
    return updated


def load_artifact_entries(out_dir: Path) -> dict[str, list[tuple[str, dict[str, Any]]]]:
    """Read known detector JSONL artifacts and group records by candidate_id."""
    by_candidate: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for rel in ARTIFACT_GLOBS:
        path = out_dir / rel
        if not path.is_file():
            continue
        module = path.parent.name + "/" + path.stem
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            cid = str(record.get("candidate_id") or record.get("id") or "")
            if cid:
                by_candidate.setdefault(cid, []).append((module, record))
    return by_candidate


def merge_slices_with_artifacts(
    out_dir: Path,
    slices: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_candidate = load_artifact_entries(out_dir)
    merged: list[dict[str, Any]] = []
    for slice_record in slices:
        cid = str(slice_record.get("candidate_id") or "")
        entries = by_candidate.get(cid, [])
        source_evidence = slice_record.get("source_evidence") or []
        if not entries and not source_evidence:
            merged.append(slice_record)
            continue
        evidence = merge_candidate_evidence(
            cid, entries, source_evidence=source_evidence)
        merged.append(attach_evidence(slice_record, evidence))
    return merged


def write_evidence_bundle(out_dir: Path, records: list[dict[str, Any]]) -> Path:
    path = out_dir / "cog6" / "evidence_bundle.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    return path


def summarize_evidence(records: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"candidates": 0, "entries": 0, "kills": 0, "unknowns": 0}
    for record in records:
        evidence = record.get("evidence")
        if not isinstance(evidence, dict):
            continue
        counts["candidates"] += 1
        summary = evidence.get("summary") or {}
        counts["entries"] += int(summary.get("total", 0) or 0)
        counts["kills"] += int(summary.get("kill", 0) or 0)
        counts["unknowns"] += (int(summary.get("unknown", 0) or 0)
                                + int(summary.get("source_evidence_unknown", 0)
                                      or 0))
    return counts


def validate_candidate_evidence(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "record_type", "candidate_id", "entries", "summary", "receipt",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"candidate evidence missing fields: {', '.join(missing)}")
    if record.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported candidate evidence schema_version")
    body = {key: value for key, value in record.items() if key != "receipt"}
    if _sha256(body) != record.get("receipt"):
        raise ValueError("candidate evidence receipt mismatch")
    from .source_evidence import validate_source_evidence

    for evidence in record.get("source_evidence") or []:
        validate_source_evidence(evidence)
